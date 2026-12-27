"""
Mail Shield on Postfix (SERV-144), driven over the real milter protocol.

On a plain Linux server with Postfix, Mail Shield said "not available:
Exim is not installed": no attachment policy, no quarantine, no outbound
check, while the same product on cPanel had all of it. The user: "there
should be absolutely no difference in both installations".

The Exim inspector (mailshield_inspect.decide) now runs inside ServerScrub's
Postfix milter, with the same policy file. These tests send messages through
the milter as Postfix would and check what Postfix is told: deliver, add a
header and change the subject, hold (quarantine), or refuse -- and that every
fault ends in delivery (fail open), with a log line that never says
"scanned" when it was not.

No malware sample is written anywhere: the attachments are a few harmless
bytes with names and headers that the policy rules act on. ClamAV is not
running here, so every message is "scan=none" (no engine), never "ok".
"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading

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


tmp = tempfile.mkdtemp()
pending = os.path.join(tmp, 'pending')
os.makedirs(pending)
policy_path = os.path.join(tmp, 'policy.json')


def write_policy(**kw):
    p = {'v': 1, 'enabled': True, 'rules': {}, 'feeds': {}, 'flag_prefix': '[Warning: {reason}]',
         'phish_prefix': '[Possible phishing]', 'allow': {}, 'held': [], 'store_full': False,
         'clamd_socket': '', 'learned_file': '', 'pending_dir': pending, 'max_bytes': 52428800}
    p.update(kw)
    with open(policy_path, 'w') as f:
        json.dump(p, f)
    # The gate re-reads on mtime+size; make every write look new.
    st = os.stat(policy_path)
    os.utime(policy_path, (st.st_atime, st.st_mtime + len(FAILS) + write_policy.n))
    write_policy.n += 1


write_policy.n = 1
logged = []
gate = M.MailShieldGate(policy_path=policy_path, work=os.path.join(tmp, 'work'), logger=logged.append)


class Limits(object):
    enabled = False
    def limit_for(self, s):
        return 500


class NoLimit(object):
    limits = Limits()
    def decide(self, *a, **k):
        return 'continue'


M.Session.decider = NoLimit()
M.Session.shield = gate
srv = M.Server(('127.0.0.1', 0), M.Session)
threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT = srv.server_address[1]
M.QUEUE_DIR = os.path.join(tmp, 'spool')     # no queue file: not inbound, and no pickup line
M.PICKUP_WAIT = 0


def pkt(cmd, data=b''):
    return struct.pack('!I', len(data) + 1) + cmd + data


def recv(s):
    n = struct.unpack('!I', s.recv(4))[0]
    d = b''
    while len(d) < n:
        d += s.recv(n - len(d))
    return d[:1], d[1:]


def connect():
    c = socket.create_connection(('127.0.0.1', PORT))
    c.sendall(pkt(b'O', struct.pack('!III', 6, 0x1ff, 0x1fffff)))
    cmd, data = recv(c)
    return c, struct.unpack('!III', data[:12])


def mime(name, ctype, payload_b64, subject='Order 1234'):
    hdrs = [('From', 'shop@example.test'), ('To', 'buyer@example.test'), ('Subject', subject),
            ('MIME-Version', '1.0'), ('Content-Type', 'multipart/mixed; boundary="b1"')]
    body = ('--b1\r\nContent-Type: text/plain\r\n\r\nHello\r\n'
            '--b1\r\nContent-Type: %s; name="%s"\r\nContent-Disposition: attachment; filename="%s"\r\n'
            'Content-Transfer-Encoding: base64\r\n\r\n%s\r\n--b1--\r\n') % (ctype, name, name, payload_b64)
    return hdrs, body.encode()


def send(c, qid, hdrs, body, auth='', chunk=65000):
    """One message through the milter; returns Postfix's instructions."""
    s = c
    s.sendall(pkt(b'D', b'M' + (b'{auth_authen}\0' + auth.encode() + b'\0' if auth else b'')))
    s.sendall(pkt(b'M', b'<shop@example.test>\0'))
    recv(s)
    s.sendall(pkt(b'R', b'<buyer@example.test>\0'))
    recv(s)
    for n, v in hdrs:
        s.sendall(pkt(b'L', n.encode() + b'\0' + v.encode() + b'\0'))
        recv(s)
    s.sendall(pkt(b'N'))
    recv(s)
    for i in range(0, len(body), chunk):
        s.sendall(pkt(b'B', body[i:i + chunk]))
        recv(s)
    s.sendall(pkt(b'D', b'E{i}\0' + qid.encode() + b'\0'))
    s.sendall(pkt(b'E'))
    out = []
    while True:
        cmd, data = recv(s)
        out.append((cmd, data))
        if cmd in (b'c', b'a', b'r', b't', b'y'):
            return out


import base64  # noqa: E402
b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
cmds = lambda r: [x[0] for x in r]  # noqa: E731

write_policy()
c, (ver, act, proto) = connect()
ok(act & M.SMFIF_ADDHDRS and act & M.SMFIF_CHGHDRS and act & M.SMFIF_QUARANTINE,
   'with Mail Shield on, the milter asks to add and change headers and to hold')
ok(not proto & M.SMFIP_NOBODY, 'and asks for message bodies (it cannot inspect attachments without them)')

# A plain transactional message: delivered untouched (acceptance 12).
r = send(c, 'AAAAAA0001', *mime('invoice.pdf', 'application/pdf', b64(b'%PDF-1.4 harmless')))
eq([b'c'], cmds(r), 'a PDF invoice is delivered untouched: no header, no subject change')
ok('a=deliver' in logged[-1] and 'scan=none' in logged[-1],
   'logged as delivered with "scan=none": no engine here, never claimed as scanned')
ok(logged[-1].startswith('AAAAAA0001: ServerScrub-MailShield: v=1'), 'in the form Spam Monitor counts, keyed by the Postfix queue id')

# Disguised executable: quarantined = held, with the note the store reads (req 7, D4).
# Inbound: the queue file's top header is Postfix's own SMTP Received.
def queue_file(qid, top):
    d = os.path.join(M.QUEUE_DIR, 'incoming')
    os.makedirs(d, exist_ok=True)
    data = top.encode()
    with open(os.path.join(d, qid), 'wb') as f:
        f.write(b'M\0' + b'N' + bytes([len(data)]) + data + b'N\0')


queue_file('AAAAAA0002', 'Received: from mx.other.test (mx.other.test [192.0.2.7]) by host.test (Postfix) with ESMTP id AAAAAA0002')
r = send(c, 'AAAAAA0002', *mime('invoice.pdf.exe', 'application/octet-stream', b64(b'MZ' + b'\0' * 64)))
eq([b'h', b'q', b'c'], cmds(r), 'invoice.pdf.exe is put on Postfix\'s hold queue (quarantine), headered for when it is released')
ok(b'ServerScrub-MailShield quarantine' in r[1][1], 'with a hold reason that names Mail Shield in the mail log')
note = os.path.join(pending, 'AAAAAA0002.json')
ok(os.path.isfile(note), 'and the same quarantine note Exim\'s path leaves, for the store to record')
if os.path.isfile(note):
    n = json.load(open(note))
    eq('in', n.get('dir'), 'unauthenticated, not local: inbound')
    eq('buyer@example.test', n.get('rcpts'), 'with the envelope recipient')

# Macro document from outside: flagged and delivered, header and subject prefix (req 9, 10, D1).
queue_file('AAAAAA0003', 'Received: from mx.other.test (mx.other.test [192.0.2.7]) by host.test (Postfix) with ESMTP id AAAAAA0003')
r = send(c, 'AAAAAA0003', *mime('report.docm', 'application/vnd.ms-word.document.macroEnabled.12', b64(b'PK\x03\x04 harmless')))
eq([b'h', b'm', b'c'], cmds(r), 'a .docm is flagged: a header added, the subject changed, then delivered')
ok(r[0][1].startswith(b'X-ServerScrub-MailShield\0'), 'the header is X-ServerScrub-MailShield, as on Exim')
idx, rest = struct.unpack('!I', r[1][1][:4])[0], r[1][1][4:]
eq(1, idx, 'the first Subject header is the one changed')
ok(rest.startswith(b'Subject\0[Warning: document with macros] Order 1234'), 'to "[Warning: <reason>] <subject>", Exim\'s wording')

# Refuse, when the operator sets a rule to refuse: Exim's non-revealing words (req 16).
write_policy(rules={'exec': 'refuse', 'double_ext': 'refuse', 'bytes_mismatch': 'refuse'})
r = send(c, 'AAAAAA0004', *mime('setup.exe', 'application/octet-stream', b64(b'MZ' + b'\0' * 64)), auth='box@shop.test')
eq([b'y'], cmds(r), 'a rule set to refuse makes Postfix refuse the message')
ok(r[0][1].startswith(b'550 5.7.1 Message refused by content policy'), 'with Exim\'s words, which reveal nothing to the sender')
ok('dir=out' in logged[-1] and 'mbox=box@shop.test' in logged[-1], 'an SMTP-authenticated send is outbound, against its mailbox')

# Outbound hold of a mailbox (req 18): its mail is held, and script mail never is.
write_policy(held=['box@shop.test'])
eq([b'h', b'q', b'c'], cmds(send(c, 'AAAAAA0005', [('Subject', 'hi')], b'hello\r\n', auth='box@shop.test')),
   'a mailbox on hold has its next message held')
r = send(c, 'AAAAAA0006', [('Subject', 'New form submission')], b'hello\r\n')
eq([b'c'], cmds(r), 'script mail (no login, not inbound) is never held, with hold on')
ok('dir=out' in logged[-1] and 'mbox=-' in logged[-1], 'and it is scanned and counted as outbound, with no mailbox')

# Script mail (SERV-146, decided 18 Dec): held ONLY for confirmed malware.
queue_file('AAAAAA0011', 'Received: by host.test (Postfix, from userid 1001)')
r = send(c, 'AAAAAA0011', *mime('invoice.pdf.exe', 'application/octet-stream', b64(b'MZ' + b'\0' * 64)))
eq([b'h', b'c'], cmds(r), 'script mail with invoice.pdf.exe is delivered with the header, not held (not confirmed malware)')
ok(r[0][1].startswith(b'X-ServerScrub-MailShield\0script mail: '), 'the header says it is script mail and why')
ok('src=script uid=1001' in logged[-1], 'the log line names the sending user id for the alert')
mod = gate.inspector()
real_scan = mod.clamd_scan
mod.clamd_scan = lambda *a: ('found', 'Win.Trojan.Agent-123456')     # a stand-in verdict, no sample
queue_file('AAAAAA0012', 'Received: by host.test (Postfix, from userid 1001)')
r = send(c, 'AAAAAA0012', *mime('invoice.zip', 'application/zip', b64(b'harmless')))
eq([b'h', b'q', b'c'], cmds(r), 'script mail with a ClamAV official signature is HELD on the hold queue')
ok(os.path.isfile(os.path.join(pending, 'AAAAAA0012.json')), 'with a quarantine note for one-click release')
mod.clamd_scan = lambda *a: ('found', '{HEX}test.test.eicar.1040.UNOFFICIAL')
queue_file('AAAAAA0013', 'Received: by host.test (Postfix, from userid 1001)')
eq([b'h', b'c'], cmds(send(c, 'AAAAAA0013', *mime('a.php', 'text/plain', b64(b'x')))),
   'a third-party UNOFFICIAL signature on script mail: delivered with the header')
mod.clamd_scan = real_scan

# Fail open.
write_policy()
orig = gate.inspector


class Boom(object):
    def decide(self, *a):
        raise RuntimeError('inspector bug')
    def log_line(self, args, r):
        return 'v=1 id=%s a=%s scan=%s' % (args.get('id'), r['a'], r['scan'])
    def write_pending(self, *a):
        pass


gate.inspector = lambda: Boom()
r = send(c, 'AAAAAA0007', *mime('setup.exe', 'application/octet-stream', b64(b'MZ' + b'\0' * 64)))
eq([b'c'], cmds(r), 'an inspector fault delivers the message (fail open)')
ok('scan=error' in logged[-1], 'and logs it as not scanned (error), never as scanned')
gate.inspector = orig

gate.sem = threading.BoundedSemaphore(1)
gate.sem.acquire()
M.MS_WAIT = 0.2
r = send(c, 'AAAAAA0008', *mime('setup.exe', 'application/octet-stream', b64(b'MZ' + b'\0' * 64)))
eq([b'c'], cmds(r), 'every inspector busy: delivered, not delayed past the wait')
ok('scan=timeout' in logged[-1], 'and counted "not scanned (timeout)"')
gate.sem.release()

write_policy(max_bytes=1000)
r = send(c, 'AAAAAA0009', [('Subject', 'big')], b'x' * 5000 + b'\r\n')
eq([b'c'], cmds(r), 'a message over the size limit is delivered')
ok('scan=size' in logged[-1], 'counted "not scanned (size)"')
ok(not os.listdir(os.path.join(tmp, 'work')), 'and no spooled copy is left behind')
c.sendall(pkt(b'Q'))
c.close()

# Off: the milter does not even ask for bodies, and logs nothing.
write_policy(enabled=False)
n0 = len(logged)
c, (ver, act, proto) = connect()
ok(proto & M.SMFIP_NOBODY, 'Mail Shield off: no message bodies are asked for')
eq([b'c'], cmds(send(c, 'AAAAAA0010', *mime('setup.exe', 'application/octet-stream', b64(b'MZ')))), 'and a message goes through')
eq(n0, len(logged), 'with no Mail Shield log line (nothing was inspected, so nothing is claimed)')
c.close()
srv.shutdown()

print('%d failed' % len(FAILS))
sys.exit(1 if FAILS else 0)
