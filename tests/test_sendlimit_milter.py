"""
The Postfix sending limit (SERV-139, requirement 3).

On a plain Linux server with Postfix nothing limited how much one account
could send: one compromised site could mail until the server's address was
blacklisted. A policy service would not have helped -- PHP mail() goes
through pickup and never meets smtpd's checks -- so the limit is a milter on
both smtpd_milters and non_smtpd_milters. These tests drive it over the real
milter protocol on a local port, as Postfix does.

Decided 18 Dec 2026: SMTP mail is the SASL login's, local mail is the uid in
the Received header Postfix adds (the first one; a forged one further down
or X-PHP-Originating-Script changes nothing); over the limit the message is
held, then released as the hour allows; never bounced, never deleted.
"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'backend', 'daemon'))
import sendlimit_milter as M  # noqa: E402

FAILS = []


def ok(cond, what):
    if not cond:
        FAILS.append(what)
    print(('PASS ' if cond else 'FAIL ') + what)


def eq(want, got, what):
    ok(want == got, what + ('' if want == got else ' -- expected %r, got %r' % (want, got)))


names = {1001: 'acctone', 1002: 'accttwo', 33: 'www-data'}
uid = lambda u: names.get(u, 'uid %d' % u)  # noqa: E731
RCV = lambda u: 'Received: by host.test (Postfix, from userid %d)\n\tid 4F00000001; Fri, 18 Dec 2026 10:00:00 -0500' % u  # noqa: E731

# -- Who sent it ---------------------------------------------------------------
eq('auth:info@shop.test', M.identify('info@shop.test', None, uid)['key'], 'SMTP-authenticated mail is the SASL login\'s')
eq('user:acctone', M.identify('', RCV(1001), uid)['key'], 'PHP mail() is the uid Postfix put in its own Received header')
ok(M.identify('', RCV(33), uid)['shared'], 'www-data is a shared pool: limited as one, and said to be shared')
ok(not M.identify('', RCV(1001), uid)['shared'], 'a per-user pool is not shared')
eq(None, M.identify('', 'Received: from mx.other.test (mx.other.test [192.0.2.7]) by host.test (Postfix) with ESMTP', uid),
   'inbound mail from another server is not a local send and is not limited')

# -- The decision ---------------------------------------------------------------
tmp = tempfile.mkdtemp()
lim = M.Limits(db=os.path.join(tmp, 'none.db'))
lim.read_at = 9e18   # do not read a database in these tests
lim.default = 5
st = M.State(os.path.join(tmp, 'state.json'))
D = M.Decider(lim, st)
s1 = M.identify('', RCV(1001), uid)
now = 1797600000
verdicts = [D.decide(s1, 'Q%d' % i, now + i) for i in range(8)]
eq(['continue'] * 5 + ['hold'] * 3, verdicts, 'over 5 an hour, the 6th to 8th are held, not refused')
eq(3, len(st.held), 'and remembered for release')
eq('continue', D.decide(M.identify('', RCV(1002), uid), 'Q99', now), 'another account has its own count')
eq('continue', D.decide(M.identify('', RCV(0), lambda u: 'root'), 'Q98', now), 'root (cron mail) is never limited')
lim.exempt = {'accttwo'}
eq('continue', D.decide(M.identify('', RCV(1002), uid), 'Q97', now), 'nor an exempt account')
lim.per = {'acctone': 100}
eq('continue', D.decide(s1, 'Q96', now + 20), 'a higher limit set for one account applies to it')
lim.per = {}

# -- Release as the hour allows --------------------------------------------------
calls = []


def run(args):
    calls.append(args)
    if args[:2] == ['postqueue', '-j']:
        return 0, '\n'.join(json.dumps({'queue_name': 'hold', 'queue_id': q}) for q in ['Q5', 'Q6', 'Q7'])
    return 0, 'postsuper: Released from hold: n messages'


eq(0, M.release_due(lim, st, run, now + 60), 'within the same hour nothing is released')
eq(3, M.release_due(lim, st, run, now + 3700), 'an hour later the held mail is released')
ok(any(a[0] == 'postsuper' and '-H' in a for a in calls), 'with postsuper -H: released, never deleted (no -d anywhere)')
ok(not any(a[0] == 'postsuper' and '-d' in a for a in calls), 'nothing is deleted')
eq(0, len(st.held), 'and forgotten once released')

# -- Reading Postfix's own Received header from the queue file -------------------
def rec(t, data):
    n, ln = len(data), b''
    while True:
        b = n & 0x7f
        n >>= 7
        ln += bytes([b | (0x80 if n else 0)])
        if not n:
            return t + ln + data


def queue_file(qdir, qid, lines):
    os.makedirs(os.path.join(qdir, 'incoming'), exist_ok=True)
    body = rec(b'C', b'             315              63               1               0') + rec(b'T', b'1797600000 0')
    body += rec(b'S', b'x@host.test') + rec(b'M', b'')
    for l in lines:
        body += rec(b'N', l.encode())
    with open(os.path.join(qdir, 'incoming', qid), 'wb') as f:
        f.write(body)


qdir = os.path.join(tmp, 'spool')
M.QUEUE_DIR = qdir
queue_file(qdir, 'F1', ['Received: by host.test (Postfix, from userid 1001)', '\tid F1; Fri, 18 Dec 2026', 'Received: by fake (Postfix, from userid 1002)', 'Subject: x', '', 'body'])
ok('from userid 1001' in (M.postfix_received('F1') or ''), 'the first Received in the queue file is the one Postfix wrote')
eq('user:acctone', M.identify('', M.postfix_received('F1'), uid)['key'], 'and a forged one below it is ignored')
queue_file(qdir, 'F2', ['Subject: x', 'Received: by fake (Postfix, from userid 1001)', '', 'b'])
eq(None, M.postfix_received('F2'), 'a Received that is not the top header is never read, even in Postfix\'s form')
eq('unknown', M.identify('', M.postfix_received('F2'), uid)['key'],
   'so with no pickup line the message is from an "unknown sender", limited as one, not credited to uid 1001')

# Pickup's log line comes first (decided 18 Dec).
logf = os.path.join(tmp, 'maillog')
with open(logf, 'w') as f:
    f.write('Dec 18 15:08:21 host postfix/pickup[4335]: C29F0C08FBEA: uid=1002 from=<x@host.test>\n')
eq(1002, M.pickup_uid('C29F0C08FBEA', [logf], 0), 'pickup\'s "QID: uid=N" line is found by queue id')
eq('user:accttwo', M.identify('', RCV(1001), uid, pickup=lambda: M.pickup_uid('C29F0C08FBEA', [logf], 0))['key'],
   'and wins over the Received header when both are there')
slept = []
eq(None, M.pickup_uid('NOTLOGGED1', [logf], 0.3, sleep=lambda t: slept.append(t) or time.sleep(t)),
   'no line for this queue id: none, after the wait')
ok(1 <= len(slept) <= 10, 'the wait is bounded (tries every 0.1 s, then gives up)')
eq('user:acctone', M.identify('', RCV(1001), uid, pickup=lambda: None)['key'],
   'no pickup line: the top Received in Postfix\'s own form is used')
called = []
eq(None, M.identify('', 'Received: from mx.other.test (mx.other.test [192.0.2.7]) by host.test (Postfix) with ESMTP id X',
                    uid, pickup=lambda: called.append(1)), 'inbound SMTP mail is not a send and is not limited')
eq([], called, 'and does not wait 2 s for a pickup line that will never come')
U = M.identify('', None, uid, pickup=lambda: None)
eq('unknown', U['key'], 'neither: "unknown sender"')
D2 = M.Decider(lim, M.State(os.path.join(tmp, 'state-u.json')))
eq(['continue'] * 5 + ['hold'], [D2.decide(dict(U), 'U%d' % i, now) for i in range(6)],
   'and unknown senders are limited together, as one sender')
eq(None, M.postfix_received('../etc/passwd'), 'a queue id that is not a queue id is never opened')
eq(None, M.postfix_received('NOSUCH'), 'no queue file: no identity, the message goes through')

# -- Over the real milter protocol -----------------------------------------------
lim.default = 2
st2 = M.State(os.path.join(tmp, 'state2.json'))
M.Session.decider = M.Decider(lim, st2)
srv = M.Server(('127.0.0.1', 0), M.Session)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]


def pkt(cmd, data=b''):
    return struct.pack('!I', len(data) + 1) + cmd + data


def recv(s):
    n = struct.unpack('!I', s.recv(4))[0]
    d = b''
    while len(d) < n:
        d += s.recv(n - len(d))
    return d[:1], d[1:]


def message(s, qid, auth='', headers=()):
    s.sendall(pkt(b'D', b'M' + (b'{auth_authen}\0' + auth.encode() + b'\0' if auth else b'')))
    s.sendall(pkt(b'M', b'<x@host.test>\0'))
    recv(s)
    for n, v in headers:
        s.sendall(pkt(b'L', n.encode() + b'\0' + v.encode() + b'\0'))
        recv(s)
    s.sendall(pkt(b'N'))
    recv(s)
    s.sendall(pkt(b'D', b'E{i}\0' + qid.encode() + b'\0'))
    s.sendall(pkt(b'E'))
    out = []
    while True:
        c, d = recv(s)
        out.append(c)
        if c in (b'c', b'a', b'r', b't'):
            return out, d


c = socket.create_connection(('127.0.0.1', port))
c.sendall(pkt(b'O', struct.pack('!III', 6, 0x1ff, 0x1fffff)))
cmd, data = recv(c)
ver, act, proto = struct.unpack('!III', data[:12])
ok(cmd == b'O' and ver == 6 and act & M.SMFIF_QUARANTINE, 'option negotiation: milter v6, asks for the quarantine (hold) action')
ok(proto & M.SMFIP_NOBODY, 'and never asks for message bodies')
orig_user_of = M.user_of
M.user_of = uid
try:
    # Postfix shows the milter only the sender's headers; its own Received is
    # in the queue file. A sender forging a Received into the stream gains nothing.
    hdrs = [('Received', RCV(1002)), ('X-PHP-Originating-Script', '0:mailer.php')]
    for i in range(3):
        queue_file(qdir, 'A%d' % i, ['Received: by host.test (Postfix, from userid 1001)', 'Subject: x', '', 'b'])
    r = [message(c, 'A%d' % i, headers=hdrs)[0] for i in range(3)]
    eq([[b'c'], [b'c'], [b'q', b'c']], r, 'PHP mail() over the limit is quarantined (held) on the 3rd, through the protocol')
    eq('user:acctone', st2.held.get('A2', {}).get('sender'), 'counted against Postfix\'s uid, not the Received the sender wrote')
    forged = [('Received', RCV(1002)), ('X-PHP-Originating-Script', '1001:fake.php')]
    queue_file(qdir, 'B1', ['Received: by host.test (Postfix, from userid 1002)', '', 'b'])
    eq([b'c'], message(c, 'B1', headers=forged)[0], 'a forged X-PHP-Originating-Script does not move the count')
    eq([b'c'], message(c, 'S1', auth='info@shop.test')[0], 'SMTP-authenticated mail counts against its login')
finally:
    M.user_of = orig_user_of
c.sendall(pkt(b'Q'))
c.close()

# A milter fault lets mail through.
class Broken(object):
    limits = lim

    def decide(self, *a):
        raise RuntimeError('boom')


M.Session.decider = Broken()
c = socket.create_connection(('127.0.0.1', port))
c.sendall(pkt(b'O', struct.pack('!III', 6, 0x1ff, 0x1fffff)))
recv(c)
queue_file(qdir, 'Z1', ['Received: by host.test (Postfix, from userid 1001)', '', 'b'])
eq([b'c'], message(c, 'Z1')[0], 'if the milter itself fails, the message goes through (fail open)')
c.close()
srv.shutdown()

# State survives a restart.
st.add('user:acctone', 4, now)
st.save(now)
st3 = M.State(st.path)
eq(st.sent_last_hour('user:acctone', now + 10), st3.sent_last_hour('user:acctone', now + 10), 'counts are kept across a restart of the milter')

print('%d failed' % len(FAILS))
sys.exit(1 if FAILS else 0)
