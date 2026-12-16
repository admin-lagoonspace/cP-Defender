#!/usr/bin/env python3
"""The standalone panel's network side: limits, refusals, and no root.

Before 4.41.0 PHP's built-in web server answered on 0.0.0.0:31150 as root:
no limit on headers, body or connections, any Host header, any visitor, and
`Access-Control-Allow-Origin: *` on every API answer. backend/daemon/panel_web.py
replaces it, as the user serverscrub-web. These assertions hold it to spec
R3.10-13: an address the owner did not open gets no byte back and no panel
code runs for it; 16 KB of headers, 1 MB of body and 10 s to send are hard
limits; 32 connections and 8 root requests at once, refused beyond; pages
come only from frontend/, never ../database; no cross-origin header; TLS 1.2
or newer; and it will not run as root.
"""
import importlib.util
import json
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, 'backend', 'daemon', 'panel_web.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_panel_web', SRC)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


def pair():
    a, b = socket.socketpair()
    return a, b


def read_with(raw, seconds=2.0, close=True):
    a, b = pair()
    b.sendall(raw)
    if close:
        b.shutdown(socket.SHUT_WR)
    try:
        return w.read_request(a, time.monotonic() + seconds)
    finally:
        a.close()
        b.close()


def code_of(raw, seconds=2.0, close=True):
    try:
        read_with(raw, seconds, close)
        return 0
    except w.HttpError as e:
        return e.code


# ── 1. Request limits ─────────────────────────────────────────────────────────
ok(code_of(b'GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ' + b'a' * (17 << 10) + b'\r\n\r\n') == 431,
   'headers over 16 KB are refused 431 before any of the request is used')
ok(code_of(b'POST /backend/api/?r=a/b HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n' % ((1 << 20) + 1)) == 413,
   'a body over 1 MB is refused 413 from its Content-Length, before it is read')
ok(code_of(b'POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n') == 411,
   'chunked bodies are refused 411: a length must be declared so the limit applies')
ok(code_of(b'GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 50\r\n\r\n') == 400,
   'two Content-Length headers are refused (request smuggling)')
ok(code_of(b'GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n') == 400, 'two Host headers are refused')
ok(code_of(b'GET / HTTP/1.1\r\n Host: x\r\n\r\n') == 400, 'a folded or space-led header is refused')
ok(code_of(b'GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n') == 400, 'a negative Content-Length is refused')
ok(code_of(b'GET / HTTP/2.0\r\nHost: x\r\n\r\n') == 400, 'only HTTP/1.x is spoken')
t0 = time.monotonic()
ok(code_of(b'GET / HTTP/1.1\r\nHost: x\r\n', seconds=1.0, close=False) == 408 and time.monotonic() - t0 < 3,
   'a request not finished in time is refused 408 (the 10 s limit, shortened here to 1 s)')
t0 = time.monotonic()
ok(code_of(b'POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc', seconds=1.0, close=False) == 408,
   'a body that trickles in past the limit is refused 408 too')
m, target, hd, body = read_with(b'POST /backend/api/index.php?r=auth/login HTTP/1.1\r\nHost: localhost\r\n'
                                b'Content-Length: 5\r\n\r\nhello')
ok((m, target, hd['host'], body) == ('POST', '/backend/api/index.php?r=auth/login', 'localhost', b'hello'),
   'a request inside the limits is read whole')
ok((w.MAX_CONNECTIONS, w.MAX_ROOT_REQUESTS, w.MAX_HEADERS, w.MAX_BODY, w.SEND_SECONDS, w.ANSWER_SECONDS)
   == (32, 8, 16384, 1048576, 10, 300), 'the limits are the ones in the spec (R3.13)')

# ── 2. Who may connect, and by what name ──────────────────────────────────────
ip = w.client_ip
ok(not w.allowed(ip(('203.0.113.9', 1)), []), 'with nothing opened, another machine is refused')
ok(w.allowed(ip(('127.0.0.1', 1)), []) and w.allowed(ip(('::1', 1, 0, 0)), []),
   'this server itself (the SSH tunnel) is always let in')
ok(w.allowed(ip(('198.51.100.20', 1)), ['198.51.100.0/24']) and not w.allowed(ip(('198.51.101.20', 1)), ['198.51.100.0/24']),
   'open --from a range lets in that range and nothing beside it')
ok(w.allowed(ip(('::ffff:198.51.100.20', 1, 0, 0)), ['198.51.100.20/32']),
   'an IPv4 visitor arriving on an IPv6 socket is judged by the IPv4 address')
ok(not w.allowed(ip(('::ffff:203.0.113.9', 1, 0, 0)), ['198.51.100.20/32']), 'and refused by it')
loop_cfg = dict(w.defaults(), hosts=['localhost', '127.0.0.1'])
ok(not w.host_ok('attacker.example', loop_cfg), 'a page elsewhere cannot rebind its own name onto the panel (Host refused)')
ok(w.host_ok('localhost:31150', loop_cfg) and w.host_ok('127.0.0.1:31150', loop_cfg) and w.host_ok('[::1]:31150', loop_cfg),
   'the tunnel names are accepted, with a port')
ok(w.host_ok('203.0.113.5:31150', dict(w.defaults(), hosts=[])), 'an install that kept its old reach still accepts its IP')

cfgf = os.path.join(tempfile.mkdtemp(prefix='sg-webcfg-'), 'web.json')
ok(w.load_config(cfgf)['bind'] == '127.0.0.1' and w.load_config(cfgf)['allow_from'] == [],
   'no settings file means this server only, not open')
with open(cfgf, 'w') as fh:
    fh.write('{"bind": "0.0.0.0; rm -rf /", "allow_from": ["nonsense", "198.51.100.0/24"], "port": 22}')
c = w.load_config(cfgf)
ok(c['bind'] == '127.0.0.1' and c['allow_from'] == ['198.51.100.0/24'] and c['port'] == 31150,
   'bad values in the settings fall back to the closed defaults, one by one')

# ── 3. Pages come from frontend/ and nowhere else ─────────────────────────────
root = tempfile.mkdtemp(prefix='sg-webroot-')
os.makedirs(os.path.join(root, 'frontend', 'js'))
os.makedirs(os.path.join(root, 'database'))
with open(os.path.join(root, 'frontend', 'index.html'), 'w') as fh:
    fh.write('<html>panel</html>')
with open(os.path.join(root, 'frontend', 'js', 'app.js'), 'w') as fh:
    fh.write('var a=1;')
with open(os.path.join(root, 'frontend', '.secret.js'), 'w') as fh:
    fh.write('hidden')
with open(os.path.join(root, 'database', 'session.key'), 'w') as fh:
    fh.write('SECRET-KEY')
ok(w.static_file('/js/app.js', root)[1] == b'var a=1;', 'a page file is served')
for bad in ('/../database/session.key', '/%2e%2e/database/session.key', '/js/../../database/session.key',
            '/js/%2E%2E/%2E%2E/database/session.key', '/..%2fdatabase%2fsession.key', '/.secret.js',
            '/js\\..\\..\\database\\session.key', '/%00/x'):
    try:
        got = w.static_file(bad, root)[1]
        ok(b'SECRET' not in got and b'hidden' not in got, 'never outside frontend/: %s' % bad)
    except w.HttpError as e:
        ok(e.code == 400, 'never outside frontend/: %s (400)' % bad)
if hasattr(os, 'symlink'):
    try:
        os.symlink(os.path.join(root, 'database', 'session.key'), os.path.join(root, 'frontend', 'js', 'k.js'))
        ok(b'SECRET' not in w.static_file('/js/k.js', root)[1], 'a link in frontend/ to a file outside it is not followed out')
    except OSError:
        pass
ok(w.static_file('/scanner/results', root)[1] == b'<html>panel</html>', 'app routes get the app page')

# ── 4. API requests become helper requests; the helper checks them again ──────
r = w.helper_request('GET', '/backend/api/index.php?r=auth/status', {'authorization': 'Bearer x.y.z'}, b'', '203.0.113.4')
ok(r == {'v': 1, 'op': 'status', 'client_ip': '203.0.113.4'}, 'status goes as the status operation, no session sent')
try:
    w.helper_request('GET', '/backend/api/?r=auth/login', {}, b'', '1.1.1.1')
    ok(False, 'sign-in by GET is refused')
except w.HttpError as e:
    ok(e.code == 405, 'sign-in by GET is refused 405')
r = w.helper_request('POST', '/backend/api/index.php?r=scanner/start&page=2&ids[]=1&ids[]=2',
                     {'authorization': 'Bearer aa.bb.cc'}, b'{"path":"/home"}', '198.51.100.7')
ok(r['op'] == 'api' and r['route'] == 'scanner/start' and r['token'] == 'aa.bb.cc'
   and r['query'] == {'page': '2', 'ids[]': ['1', '2']} and r['client_ip'] == '198.51.100.7',
   'an API call carries route, session, query and the visitor\'s real address')
r = w.helper_request('GET', '/backend/api/dashboard', {}, b'', '127.0.0.1')
ok(r['route'] == 'dashboard/index', 'a path-style route still works (/backend/api/dashboard)')

hspec = importlib.util.spec_from_file_location('sg_panel_helper_w', os.path.join(REPO, 'backend', 'daemon', 'panel_helper.py'))
hh = importlib.util.module_from_spec(hspec)
hspec.loader.exec_module(hh)
for target, why in (('/backend/api/?r=auth/auto-login', 'cPanel sign-on'),
                    ('/backend/api/?r=../../x/y', 'a climbing route'),
                    ('/backend/api/?r=dashboard/index&r=update/start', 'two routes')):
    req = w.helper_request('GET', target, {}, b'', '127.0.0.1')
    try:
        hh.validate(req, key=b'0' * 64)
        ok(False, 'web + helper refuse %s' % why)
    except hh.Refused:
        ok(True, 'web + helper refuse %s' % why)

# ── 5. Whole connections ──────────────────────────────────────────────────────
calls = []


def fake_helper(req, path):
    calls.append(req)
    return 200, json.dumps({'success': True, 'route': req.get('route')})


panel = w.Panel(w.defaults(), call=fake_helper, root=root)


def converse(raw, addr=('127.0.0.1', 5000)):
    a, b = pair()
    panel.conns.acquire()
    t = threading.Thread(target=panel.serve, args=(a, addr))
    t.start()
    try:
        b.sendall(raw)
    except OSError:      # refused: the panel closed it before reading anything
        pass
    b.settimeout(5)
    out = b''
    try:
        while True:
            c = b.recv(65536)
            if not c:
                break
            out += c
    except (socket.timeout, OSError):   # a refused connection may be reset rather than closed
        pass
    t.join(5)
    b.close()
    return out


out = converse(b'GET /backend/api/index.php?r=auth/status HTTP/1.1\r\nHost: localhost\r\n\r\n',
               addr=('203.0.113.66', 4444))
ok(out == b'' and not calls, 'an address that was not opened gets no byte back, and nothing reaches the helper')
out = converse(b'GET /backend/api/index.php?r=dashboard/index HTTP/1.1\r\nHost: localhost\r\n\r\n')
head = out.split(b'\r\n\r\n')[0].lower()
ok(out.startswith(b'HTTP/1.1 200') and calls and calls[-1]['op'] == 'api', 'an API call from the tunnel reaches the helper')
ok(b'access-control-allow-origin' not in head, 'no Access-Control-Allow-Origin: another website cannot read the answers')
ok(b'x-content-type-options: nosniff' in head and b'cache-control: no-store' in head,
   'API answers are nosniff and never cached')
n = len(calls)
panel.root_slots = threading.BoundedSemaphore(1)
panel.root_slots.acquire()
out = converse(b'GET /backend/api/index.php?r=dashboard/index HTTP/1.1\r\nHost: localhost\r\n\r\n')
ok(out.startswith(b'HTTP/1.1 503') and len(calls) == n, 'with every root slot taken the answer is 503 and the helper is not asked')
ok(b'"busy": true' in out, 'that 503 says busy, so the panel knows it may ask again (Shakaal 4, finding 5)')
api_js = open(os.path.join(REPO, 'frontend', 'js', 'api.js'), encoding='utf-8').read()
ok('busy === true' in api_js and 'for (const wait of [400, 1200])' in api_js,
   'api.js asks again, twice, after a busy 503 and only then')
panel.root_slots = threading.BoundedSemaphore(w.MAX_ROOT_REQUESTS)
out = converse(b'GET /js/../../database/session.key HTTP/1.1\r\nHost: localhost\r\n\r\n')
ok(b'SECRET' not in out, 'a whole request for ../database gets no secret')
panel2 = w.Panel(dict(w.defaults(), hosts=['localhost']), call=fake_helper, root=root)
a, b = pair()
panel2.conns.acquire()
th = threading.Thread(target=panel2.serve, args=(a, ('127.0.0.1', 1)))
th.start()
b.sendall(b'GET / HTTP/1.1\r\nHost: rebind.attacker.example\r\n\r\n')
b.settimeout(5)
ok(b.recv(100).startswith(b'HTTP/1.1 421'), 'a foreign Host header is answered 421 Misdirected Request')
th.join(5)
b.close()

full = w.Panel(w.defaults(), call=fake_helper, root=root)
for _ in range(w.MAX_CONNECTIONS):
    full.conns.acquire()
a, b = pair()
ok(full.accept_one(a, ('127.0.0.1', 1)) is None and b.recv(100).startswith(b'HTTP/1.1 503'),
   'the 33rd connection is answered 503 at once, not queued')
b.close()

ok('except BlockingIOError' in open(SRC, encoding='utf-8').read(),
   'a full helper queue (EAGAIN on connect) is answered busy, not "the helper is not running"')

# ── 6. TLS 1.2 or newer, and never root ───────────────────────────────────────
ctx_opts = 0
for o in ('OP_NO_SSLv3', 'OP_NO_TLSv1', 'OP_NO_TLSv1_1'):
    ctx_opts |= getattr(ssl, o, 0)
src = open(SRC, encoding='utf-8').read()
ok(all(o in src for o in ("'OP_NO_TLSv1'", "'OP_NO_TLSv1_1'", "'OP_NO_SSLv3'")),
   'the TLS context switches off SSLv3, TLS 1.0 and TLS 1.1')
ok('if os.geteuid() == 0 and user is None' in src and 'drop_to(user)' in src,
   'started as root without --user it refuses; with --user it drops root after binding')
if hasattr(os, 'geteuid') and os.geteuid() == 0:
    ok(w.main(['panel_web.py', '--config', cfgf]) == 1, 'run as root without --user, it exits instead of serving')
else:
    print('NEEDS-LINUX running as root needs the Docker step')

# ── Through the tunnel, and opened for a while ──────────────────────────────
# Through the tunnel the browser is the owner's: only a loopback name, even
# when no names are configured (an install that kept its old reach).
legacy = dict(w.defaults(), bind='0.0.0.0', allow_from=['0.0.0.0/0', '::/0'], hosts=[])
lo = ip(('127.0.0.1', 1))
ok(not w.host_ok('rebind.attacker.example', legacy, lo), 'a foreign name on the loopback is refused with no names configured')
ok(w.host_ok('localhost:31150', legacy, lo) and w.host_ok('[::1]:31150', legacy, ip(('::1', 1, 0, 0))), 'and localhost still works')
ok(not w.host_ok('localhost:31150@x', legacy, lo) and not w.host_ok('localhost:31150@x', loop_cfg), 'a name with something after the port is refused')
ok(w.host_ok('203.0.113.5:31150', legacy, ip(('198.51.100.9', 1))), 'from another machine the kept reach is as before')
now = 1800000000
ok(w.allowed(ip(('198.51.100.20', 1)), ['198.51.100.20/32'], now + 1, now), 'an opened address is let in until its end')
ok(not w.allowed(ip(('198.51.100.20', 1)), ['198.51.100.20/32'], now, now), 'and not from its end, before anything restarts')
ok(w.allowed(lo, [], now - 5, now), 'the tunnel is never closed by it')
cf2 = os.path.join(root, 'until.json')
with open(cf2, 'w') as fh:
    json.dump({'allow_from': ['198.51.100.20/32'], 'open_until': now}, fh)
ok(w.load_config(cf2)['open_until'] == now, 'the end is read from the settings')
with open(cf2, 'w') as fh:
    json.dump({'allow_from': ['198.51.100.20/32'], 'open_until': 'never'}, fh)
ok(w.load_config(cf2)['open_until'] == 0, 'an end that is not a time is not read as one')
srv_s = socket.socket()
srv_s.bind(('127.0.0.1', 0))
srv_s.listen(1)
cl = socket.create_connection(srv_s.getsockname())
acc, addr = srv_s.accept()
e = w.connection_ends(acc, addr)
ok(e == {'client_port': cl.getsockname()[1], 'server_ip': '127.0.0.1', 'server_port': srv_s.getsockname()[1]},
   'both ends of a TCP connection are handed on: %r' % e)
ok(w.helper_request('POST', '/backend/api/index.php?r=auth/login', {}, b'{}', '127.0.0.1', e)['client_port'] == e['client_port'],
   'with the sign-in')
for x in (cl, acc, srv_s):
    x.close()
if hasattr(socket, 'AF_UNIX'):     # on Windows socketpair() is TCP
    ua, ub = socket.socketpair(socket.AF_UNIX)
    ok(w.connection_ends(ua, ('', 0)) == {}, 'and nothing for a connection that is not TCP')
    ua.close(); ub.close()

shutil.rmtree(root, ignore_errors=True)
print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
