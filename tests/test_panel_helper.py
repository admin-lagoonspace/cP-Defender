#!/usr/bin/env python3
"""The standalone panel's root helper does three things and nothing else.

Until 4.41.0 the standalone panel was PHP's built-in web server running as
root on port 31150, on every address: whatever reached the port talked to a
root process, and every parser on the way ran as root. Now the network side
runs as serverscrub-web and asks backend/daemon/panel_helper.py, over a local
socket, for exactly one of: status, login, or one API route for a valid
signed session. These assertions are the attempts to make it do anything
else -- an unknown operation, a forged or expired session, a module that is
not the router's, a path with .., a field it does not know, a body too large,
cPanel's REMOTE_USER sign-on -- and the proof that what does pass reaches PHP
through one fixed command, with no shell.

Part 2 runs the real socket on Linux (Docker step): the peer check, a
refused request that starts no PHP at all, a background child holding the
answer pipe, the 300 s limit and the 8-at-once limit.
"""
import ast
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, 'backend', 'daemon', 'panel_helper.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_panel_helper', SRC)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

KEY = b'0123456789abcdef' * 4
# Part 1 checks the request rules; the real path guard (pathguard.py, Linux)
# is exercised in part 2. Everything below goes through this stand-in.
REAL_GUARD = h.guard_path
h.guard_path = lambda p, create=False: None


def token(sub='admin', role='admin', exp=None, key=KEY):
    """Made exactly as Auth::generateToken makes it."""
    hd = base64.b64encode(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode()).decode()
    pl = base64.b64encode(json.dumps({'sub': sub, 'role': role, 'iat': int(time.time()),
                                      'exp': int(time.time()) + 3600 if exp is None else exp}).encode()).decode()
    sig = base64.b64encode(hmac.new(key, (hd + '.' + pl).encode(), hashlib.sha256).digest()).decode()
    return hd + '.' + pl + '.' + sig


def api(**kw):
    r = {'v': 1, 'op': 'api', 'client_ip': '203.0.113.7', 'token': token(),
         'method': 'GET', 'route': 'dashboard/index', 'query': {}, 'body': ''}
    r.update(kw)
    return r


def refused(req, why, code=None):
    try:
        h.validate(req, key=KEY)
    except h.Refused as e:
        ok(code is None or e.code == code, 'refused (%s): %s [%d: %s]' % (why, '' if code is None else code, e.code, e))
        return
    ok(False, 'refused: ' + why + ' -- it was ACCEPTED, and would have run as root')


# ── 1. The router's modules, and no other ─────────────────────────────────────
router = open(os.path.join(REPO, 'backend', 'api', 'index.php'), encoding='utf-8').read()
disp = router[router.index('// ── Route dispatcher'):]
disp = disp[:disp.index('default:')]
# EVERY case label in the dispatcher, not only the one-line
# `case 'x': $response = routeX(...)` shape. SERV-261: 'protection' is routed
# as `case 'protection':` followed by Auth::requireRole on the next line, the
# old pattern did not see it, and the helper's list went without it -- so the
# dashboard's Protection tile said "Could not check" on every standalone
# install while this assertion passed.
mods = set(re.findall(r"^\s*case '([a-z]+)':", disp, re.M))
ok(len(mods) >= 20 and mods == set(h.MODULES),
   'the helper opens exactly the router\'s %d modules (a new module stays closed until added on purpose); '
   'only in router: %s, only in helper: %s' % (len(mods), sorted(mods - h.MODULES), sorted(h.MODULES - mods)))

# ── 2. Everything outside the three operations ────────────────────────────────
# Both ends of the visitor's connection travel for the sign-in limit, checked.
lg = {'v': 1, 'op': 'login', 'client_ip': '127.0.0.1', 'body': '{"username":"a","password":"b"}'}
got = h.validate(dict(lg, client_port=40000, server_ip='127.0.0.1', server_port=31150), key=KEY)
ok(got.get('client_port') == 40000 and got.get('server_ip') == '127.0.0.1' and got.get('server_port') == 31150,
   'the ends of the connection reach PHP, so root\'s tunnel can be told from a local account')
ok('client_port' not in h.validate(lg, key=KEY), 'and are left out when not given')
refused(dict(lg, client_port='40000'), 'a port that is not a number')
refused(dict(lg, client_port=0), 'port 0')
refused(dict(lg, server_port=70000), 'a port past 65535')
refused(dict(lg, client_port=True), 'true is not a port')
refused(dict(lg, server_ip='127.0.0.1; id'), 'a server address that is not one')
refused({'v': 1, 'op': 'exec', 'client_ip': '1.2.3.4', 'cmd': 'id'}, 'an operation that is not one of the three', 403)
refused({'v': 1, 'op': 'shell', 'client_ip': '1.2.3.4'}, 'op "shell"', 403)
refused({'v': 1, 'op': 'quarantine', 'client_ip': '1.2.3.4', 'path': '/etc/shadow'}, 'a file action asked for directly', 403)
refused({'v': 2, 'op': 'status', 'client_ip': '1.2.3.4'}, 'an unknown protocol version')
refused({'op': 'status', 'client_ip': '1.2.3.4'}, 'no protocol version')
refused(['status'], 'not an object')
refused({'v': 1, 'op': 'status', 'client_ip': '1.2.3.4', 'php': '/tmp/evil'}, 'status with a field naming a program')
refused(api(php='/tmp/evil'), 'api with a "php" field: the program is never the caller\'s to name')
refused(api(env={'LD_PRELOAD': '/tmp/x.so'}), 'api with an environment')
refused(api(argv=['-r', 'system("id");']), 'api with arguments for PHP')
refused(api(cwd='/tmp'), 'api with a working directory')
refused(api(client_ip='not-an-ip'), 'a client address that is not an address')
refused(api(client_ip=None), 'no client address (the sign-in limit needs the real one)')

# ── 3. Sessions: checked before anything else, in Python, before any PHP ──────
refused(api(token=''), 'api with no session', 401)
refused(api(token=token(key=b'f' * 64)), 'a session signed with another key', 401)
refused(api(token=token(exp=int(time.time()) - 1)), 'an expired session', 401)
t = token()
hd, pl, sg = t.split('.')
forged = base64.b64encode(json.dumps({'sub': 'admin', 'role': 'admin', 'exp': 9999999999}).encode()).decode()
refused(api(token=hd + '.' + forged + '.' + sg), 'a session whose payload was changed after signing', 401)
refused(api(token=t + '.x'), 'a session with four parts', 401)
refused(api(token='Bearer ' + t), 'a session with junk around it', 401)
h.SG_ROOT = tempfile.mkdtemp(prefix='sg-nokey-')
try:
    h.validate(api(), key=None)
    ok(False, 'a valid-looking session when the server has no session key -- ACCEPTED')
except h.Refused as e:
    ok(e.code == 401, 'with no database/session.key on the server, no session is accepted')
ok(h.verify_token(t, None) is None, 'with no session key on the server no session is valid (deleting it signs everybody out)')
refused(dict(api(method='TRACE')), 'method TRACE', 405)
refused(dict(api(method='get')), 'method in lower case', 405)

# ── 4. The route ──────────────────────────────────────────────────────────────
refused(api(route='../../etc/passwd'), 'a route that climbs')
refused(api(route='shell/run'), 'a module the router does not have', 404)
refused(api(route='scanner/../update/start'), 'a route with ..')
refused(api(route='scanner'), 'a route without an action')
refused(api(route='scanner/start/1/2'), 'a route with four parts')
refused(api(route='scanner/St art'), 'an action with a space')
refused(api(route='scanner/start/..'), 'an id of ..')
refused(api(route='scanner/start/a\x00b'), 'an id with NUL')
refused(api(route='auth/auto-login'), 'cPanel sign-on, which trusts REMOTE_USER: no such route in standalone', 404)
refused(api(route='auth/login'), 'sign-in through the api operation')

# ── 5. Query and body ─────────────────────────────────────────────────────────
refused(api(query={'r': 'update/start'}), 'a second route smuggled in the query')
refused(api(query={'a b': 'x'}), 'a query name with a space')
refused(api(query={'x': ['a', 'b']}), 'a list for a plain query name')
refused(api(query={'x': 'a' * 5000}), 'a query value over 4096 characters')
refused(api(query={'k%d' % i: 'v' for i in range(65)}), 'more than 64 query entries')
refused(api(query={'path': '/home/a/../../etc/shadow'}), 'a query path with ..')
refused(api(method='POST', route='scanner/quarantine-move', body=json.dumps({'path': '/home/../root'})),
        'a body path with ..')
refused(api(method='POST', route='scanner/start', body=json.dumps({'path': '/home/a/./x'})), 'a body path with .')
refused(api(method='POST', route='scanner/start', body=json.dumps({'path': '/home//a'})), 'a body path with //')
refused(api(method='POST', route='scanner/start', body=json.dumps({'path': '/home/a\nb'})), 'a body path with a newline')
refused(api(method='POST', route='exclusions/add-many', body=json.dumps({'paths': ['/home/a', '/home/b/../../c']})),
        'a path with .. inside a list')
refused(api(method='POST', route='settings/save', body=json.dumps({'a': {'b': {'c': '/x/../y'}}})),
        'a path with .. nested in objects')
deep = 'null'
for _ in range(20):
    deep = '[' + deep + ']'
refused(api(method='POST', body=deep), 'a body nested 20 deep')
refused(api(method='POST', body='{"a":"' + 'x' * (1 << 20) + '"}'), 'a body over 1 MB', 413)
refused(api(method='POST', body='not json'), 'a body that is not JSON')
refused(api(method='POST', body='"just a string"'), 'a body that is a bare string')
refused(api(method='POST', body={'a': 1}), 'a body that is not text')

# ── 5b. Shakaal 4, 2026-12-15: spellings the first rule did not see ─────────
# The rule only looked at values starting with "/". The router trims, so
# " /home/../root/x" passed the helper and storage/quarantine-check made
# /root/x as root. Every value that names a path is now held to one plain
# spelling, whatever it starts with.
for v in (' /home/../root/r3-pwn-b', '/home/a ', '\t/etc', '~root/.ssh', 'etc/../../etc/shadow',
          '\\/etc/shadow', '/home/a\\..\\..\\etc', '/home/a\r', ' /etc/r3-pwn-c'):
    refused(api(method='POST', route='storage/quarantine-check', body=json.dumps({'path': v})),
            'quarantine-check with %r' % v)
refused(api(method='POST', route='exclusions/save', body=json.dumps({'raw': '/home/a/vendor\n /home/../root'})),
        'a line of a multi-line field with a leading space and ..')
refused(api(method='POST', route='settings/save', body=json.dumps({'note': '/home/a\n/home/b'})),
        'a newline in a path that is not a multi-line field')
# What the exclusions box really sends (frontend saveExclusions -> exclusions/save {raw}).
for raw in ('/home/someone/public_html/vendor\n/opt/mytool\n*/cache/*',
            '# comment\n/home/a/vendor\n\n*.log\n/home/*/tmp/',
            ''):
    try:
        h.validate(api(method='POST', route='exclusions/save', body=json.dumps({'raw': raw})), key=KEY,
                   guard=lambda p, create=False: None)
        ok(True, 'the exclusions box saves, one path per line: %r' % raw[:40])
    except h.Refused as e:
        ok(False, 'the exclusions box saves, one path per line: %r -- refused: %s' % (raw[:40], e))
# Malformed envelopes answer 400 instead of dropping the connection.
for bad in ({'v': 1, 'op': ['status'], 'client_ip': '1.1.1.1'}, {'v': 1, 'op': {'a': 1}, 'client_ip': '1.1.1.1'},
            {'v': True, 'op': 'status', 'client_ip': '1.1.1.1'}):
    try:
        h.validate(bad, key=KEY)
        ok(False, 'malformed envelope %r -- ACCEPTED' % (bad,))
    except h.Refused as e:
        ok(e.code in (400, 403), 'malformed envelope %r is refused, not a crash (%d)' % (bad, e.code))
    except Exception as e:
        ok(False, 'malformed envelope %r crashed the handler: %r' % (bad, e))
try:
    h.parse_request(b'[' * 100000 + b']' * 100000 + b'\n')
    ok(False, '100k-deep JSON -- accepted')
except h.Refused as e:
    ok(e.code == 400, '100k-deep JSON is a 400, not a dropped connection')
except Exception as e:
    ok(False, '100k-deep JSON crashed the handler: %r' % (e,))
# Every path in a request reaches the path guard, and the root-acting routes ask it to create.
seen = []
h.validate(api(method='POST', route='storage/quarantine-check', body=json.dumps({'path': '/backup/q'})),
           key=KEY, guard=lambda p, create=False: seen.append((p, create)))
h.validate(api(method='POST', route='scanner/start', body=json.dumps({'path': '/home/alice', 'x': {'y': ['/var/www/a']}})),
           key=KEY, guard=lambda p, create=False: seen.append((p, create)))
ok(('/backup/q', True) in seen and ('/home/alice', False) in seen and ('/var/www/a', False) in seen,
   'every path, however deep in the body, goes to the path guard; folder-making routes as create: %s' % seen)

try:
    h.validate({'v': 1, 'op': ['status'], 'client_ip': '1.1.1.1'}, key=KEY)
    ok(False, 'an operation that is a list -- ACCEPTED')
except h.Refused as e:
    ok(e.code == 400, 'an operation that is not a name is malformed (400), not an unknown name (403): %d' % e.code)

# ── 5c. Shakaal 4 retest, 2026-12-15: a comma is a list separator ────────────
# scanner/start {"path": "/home/u2,/home/u1/public_html/to-etc"} passed: the
# guard walked the whole string as one path, stopped at "u2," (absent), and
# never judged the second element. The scanner splits on the comma and walked
# 261 files of /etc through u1's link. Where the router splits a list, every
# element is judged; anywhere else a comma in a path is refused.
def seen_paths(route, body):
    got = []
    h.validate(api(method='POST', route=route, body=json.dumps(body)), key=KEY,
               guard=lambda p, create=False: got.append((p, create)))
    return got
got = seen_paths('scanner/start', {'path': '/home/u2,/home/u1/public_html/to-etc'})
ok(('/home/u1/public_html/to-etc', False) in got and ('/home/u2', False) in got,
   'each element of a scan list goes to the path guard on its own: %s' % got)
got = seen_paths('scanner/start', {'path': '/home/u2, /home/u1/x'})
ok(('/home/u1/x', False) in got, 'with the spaces the scanner trims taken off first: %s' % got)
for v in ('u2,/home/u1/x', '/home/u2,home/u1/x', '/home/u2,~u1', '/home/u2,/home/u1/../../etc'):
    refused(api(method='POST', route='scanner/start', body=json.dumps({'path': v})),
            'a scan list whose every element is not a plain absolute path: %r' % v, 400)
got = seen_paths('settings/save', {'scan_paths': '/home,/home/u1/to-etc'})
ok(('/home/u1/to-etc', False) in got, 'scan_paths, the other list the scanner and monitor split: %s' % got)
for route, body in (('storage/quarantine-check', {'path': '/srv/a,/b'}),
                    ('integrity/baseline', {'path': '/home/u1/a,/etc'}),
                    ('monitor/add-path', {'path': '/home/u1/x,/etc'}),
                    ('integrity/baseline', {'path': 'x,/etc'})):
    refused(api(method='POST', route=route, body=json.dumps(body)),
            'a comma in a path where the router does not split a list: %s %r' % (route, body), 400)

# ── 6. Sign-in: a user name and a password, nothing else ──────────────────────
login = {'v': 1, 'op': 'login', 'client_ip': '198.51.100.4'}
refused(dict(login, body=json.dumps({'username': 'admin'})), 'sign-in without a password')
refused(dict(login, body=json.dumps({'username': 'root', 'password': 'x', 'token': 'whm'})),
        'sign-in with a WHM token field (cPanel only)')
refused(dict(login, body=json.dumps({'username': 'a', 'password': 'b'}), token=token()),
        'sign-in carrying a session field')
refused(dict(login, body=json.dumps({'username': ['a'], 'password': 'b'})), 'a user name that is a list')
refused(dict(login, body=json.dumps({'username': 'a', 'password': 'p' * 600})), 'a password over 512 characters')

# ── 7. What does pass, and the exact shape PHP receives ───────────────────────
got = h.validate({'v': 1, 'op': 'status', 'client_ip': '::ffff:203.0.113.9'}, key=KEY)
ok(got['route'] == 'auth/status' and got['token'] == '' and got['method'] == 'GET',
   'status needs no session and is always auth/status')
got = h.validate(dict(login, body=json.dumps({'username': 'admin', 'password': "it's \"$ q"})), key=KEY)
ok(got['route'] == 'auth/login' and got['method'] == 'POST' and json.loads(got['body'])['password'] == "it's \"$ q",
   'sign-in passes every character of the password through unchanged')
got = h.validate(api(method='POST', route='scanner/start', query={'page': '2', 'ids[]': ['1', '2']},
                     body=json.dumps({'path': '/home/alice/public_html', 'type': 'quick'})), key=KEY)
ok(set(got) == {'method', 'route', 'query', 'body', 'token', 'client_ip'},
   'PHP receives method, route, query, body, session and address -- nothing else from the request')
ok(got['client_ip'] == '203.0.113.7', 'the visitor\'s real address reaches PHP (the sign-in limit counts it)')
for r in ('scanner/start', 'firewall/block', 'update/start', 'scanner/quarantine-move', 'rootkit/run/12'):
    try:
        h.validate(api(method='POST', route=r), key=KEY)
        ok(True, 'a signed-in administrator still reaches %s (scans, firewall, quarantine, updates)' % r)
    except h.Refused as e:
        ok(False, 'a signed-in administrator still reaches %s -- refused: %s' % (r, e))

# ── 8. One fixed command, no shell, no file actions of its own ────────────────
a1 = h.php_argv('/usr/bin/php')
ok(a1[0] == '/usr/bin/php' and a1[-1].endswith('/backend/cli/panel-dispatch.php') and len(a1) == 6,
   'the command is PHP, two fixed settings and the dispatcher: %s' % a1)
ok(set(h.php_env()) == {'PATH', 'LANG', 'SG_ROOT', 'SG_PANEL_HELPER'},
   'PHP gets a fixed environment: nothing like LD_PRELOAD or REMOTE_USER can be passed in')
tree = ast.parse(open(SRC, encoding='utf-8').read())
calls = []
for node in ast.walk(tree):
    if isinstance(node, ast.Call):
        f = node.func
        name = (f.value.id + '.' + f.attr) if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else \
            (f.id if isinstance(f, ast.Name) else '')
        calls.append((name, node))
ok(not any(kw.arg == 'shell' for _n, c in calls for kw in c.keywords), 'no subprocess call has shell=')
ok(not any(n in ('os.system', 'os.popen', 'os.execv', 'os.execvp', 'os.spawnv', 'subprocess.call',
                 'subprocess.check_output', 'subprocess.run') for n, _c in calls),
   'the helper starts programs in one place only (Popen in run_php)')
popen = [c for n, c in calls if n == 'subprocess.Popen']
ok(len(popen) == 1 and isinstance(popen[0].args[0], ast.Call) and getattr(popen[0].args[0].func, 'id', '') == 'php_argv',
   'that one place runs php_argv(), which takes nothing from the request')
ok(not any(n in ('os.remove', 'os.rename', 'os.replace', 'os.rmdir', 'os.symlink', 'os.link', 'os.truncate',
                 'shutil.move', 'shutil.rmtree', 'shutil.copy', 'shutil.copyfile') for n, _c in calls),
   'the helper moves, deletes and copies no file itself: file actions are the router\'s, through PathGuard')
def sval(n):
    return n.value if type(n).__name__ == 'Constant' else getattr(n, 's', None)


writes = [c for n, c in calls if n == 'open' and len(c.args) > 1 and sval(c.args[1]) != 'rb']
ok(len(writes) == 1 and sval(writes[0].args[1]) == 'ab', 'the only file it opens to write is its own log, appended')

ok(h.Server.request_queue_size >= 1024,
   'the accept queue holds far more than the web side ever opens (32): 300 idle connections did not '
   'stop status from answering (Shakaal 4)')

# ── Part 2: the real socket, on Linux ─────────────────────────────────────────
if not hasattr(socket, 'AF_UNIX') or not hasattr(os, 'geteuid') or shutil.which('php') is None:
    print('NEEDS-LINUX the socket, peer check and PHP run need Linux: run in the Docker step')
    print('%d failure(s)' % _failed)
    sys.exit(1 if _failed else 0)

# /var/tmp: /tmp is often mounted noexec, and the stand-in for PHP must run.
tmp = tempfile.mkdtemp(prefix='sg-helper-', dir='/var/tmp' if os.path.isdir('/var/tmp') else None)
mark = os.path.join(tmp, 'php-ran')


def fake_php(body, name):
    """A stand-in for PHP that records it ran, then does `body`."""
    p = os.path.join(tmp, name)
    with open(p, 'w') as fh:
        fh.write('#!%s\nimport os, sys, time, subprocess\nopen(%r, "a").write("x")\n'
                 'fd = int(os.environ["SG_PANEL_FD"])\n%s\n' % (sys.executable, mark, body))
    os.chmod(p, 0o755)
    return p


ANSWER = 'os.write(fd, b\'{"status": 200, "body": "{\\\\"success\\\\": true}"}\\n\')'
php_ok = fake_php(ANSWER, 'php-ok')
php_bg = fake_php('subprocess.Popen(["sleep", "30"], pass_fds=(fd,))\n' + ANSWER, 'php-bg')
php_slow = fake_php('time.sleep(60)', 'php-slow')
php_mid = fake_php('time.sleep(2)\n' + ANSWER, 'php-mid')
key_root = os.path.join(tmp, 'root')
os.makedirs(os.path.join(key_root, 'database'))
with open(os.path.join(key_root, 'database', 'session.key'), 'wb') as fh:
    fh.write(KEY)
h.SG_ROOT = key_root

sock_path = os.path.join(tmp, 'h.sock')
srv = h.bind(sock_path, os.getgid(), php_ok, {0, os.getuid()})
threading.Thread(target=srv.serve_forever, daemon=True).start()


def ask(req, raw=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    s.connect(sock_path)
    s.sendall(raw if raw is not None else json.dumps(req).encode() + b'\n')
    buf = b''
    while not buf.endswith(b'\n'):
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    return json.loads(buf.decode()) if buf else None


st = os.stat(sock_path)
ok(oct(st.st_mode & 0o777) == oct(0o660), 'the socket is 0660: root and the panel\'s group only')
ok(oct(os.stat(tmp + '/h.sock').st_mode & 0o007) == '0o0', 'nobody else can even open it')

if os.path.exists(mark):
    os.unlink(mark)
r = ask(dict(api(), token=''))
ok(r and r['status'] == 401 and not os.path.exists(mark),
   'a request without a session is answered 401 and starts no PHP at all')
r = ask(None, raw=b'{"v":1,"op":"exec","client_ip":"1.2.3.4","cmd":"id"}\n')
ok(r and r['status'] == 403 and not os.path.exists(mark), 'an unknown operation over the socket: 403, no PHP')
r = ask(None, raw=b'x' * (h.MAX_REQUEST + 10))
ok(r and r['status'] == 413 and not os.path.exists(mark), 'a request larger than 1 MB plus envelope: 413, no PHP')
r = ask({'v': 1, 'op': 'status', 'client_ip': '127.0.0.1'})
ok(r and r['status'] == 200 and os.path.exists(mark), 'status runs PHP and relays its answer')
r = ask(api(token=token()))
ok(r and r['status'] == 200, 'a signed session (key read from database/session.key) reaches PHP')

srv.php = php_bg
t0 = time.time()
r = ask({'v': 1, 'op': 'status', 'client_ip': '127.0.0.1'})
ok(r and r['status'] == 200 and time.time() - t0 < 5,
   'a background child holding the answer pipe (a scan, an update) does not hold the request: %.1fs' % (time.time() - t0))

srv.php = php_mid
srv.slots = threading.BoundedSemaphore(1)
res = []
ths = [threading.Thread(target=lambda: res.append(ask({'v': 1, 'op': 'status', 'client_ip': '127.0.0.1'})['status']))
       for _ in range(2)]
for x in ths:
    x.start()
    time.sleep(0.3)
for x in ths:
    x.join()
ok(sorted(res) == [200, 503], 'beyond the limit of root requests at once the answer is 503, not a queue: %s' % res)
srv.slots = threading.BoundedSemaphore(h.MAX_AT_ONCE)

t0 = time.time()
code, body = h.run_php(php_slow, {'method': 'GET'}, timeout=2)
ok(code == 504 and time.time() - t0 < 6, 'a request over its time limit is stopped and answered 504 (%.1fs)' % (time.time() - t0))

# The peer check: another user, even with the socket opened to it, is refused.
nobody = 65534
os.chmod(sock_path, 0o666)
os.chmod(tmp, 0o755)
rfd, wfd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(rfd)
    try:
        os.setgid(nobody)
        os.setuid(nobody)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(sock_path)
        s.sendall(b'{"v":1,"op":"status","client_ip":"127.0.0.1"}\n')
        os.write(wfd, s.recv(65536))
    except Exception as e:
        os.write(wfd, ('ERR %s' % e).encode())
    os._exit(0)
os.close(wfd)
os.waitpid(pid, 0)
out = os.read(rfd, 65536).decode()
ok('"status": 403' in out, 'a process of another user is refused by the peer check even if the socket mode is widened: %s' % out[:80])

# The real path guard (pathguard.py), for a folder made as root.
h.guard_path = REAL_GUARD
import pwd as _pwd
acct = os.path.join(tmp, 'acct')
for want_refused, p, why in (
        (True, '/root/r3-pwn', 'a folder under /root'),
        (True, '/etc/r3-pwn', 'a folder under /etc'),
        (True, '/usr/local/serverscrub/database/x', 'inside the database folder'),
        (False, '/var/.serverscrub/quarantine', 'the standalone default quarantine')):
    try:
        h.guard_path(p, create=True)
        ok(not want_refused, '%s: %s %s' % (why, p, 'ACCEPTED' if want_refused else 'accepted'))
    except h.Refused as e:
        ok(want_refused, '%s: %s refused (%s)' % (why, p, e))
lnk = '/sg-r3-link-%d' % os.getpid()
try:
    os.makedirs('/var/tmp/sg-r3-target', exist_ok=True)
    os.symlink('/var/tmp/sg-r3-target', lnk)
    os.lchown(lnk, 65534, 65534)
    try:
        h.guard_path(lnk + '/q', create=True)
        ok(False, 'a link above the homes that root did not make -- ACCEPTED')
    except h.Refused as e:
        ok(True, 'a link above the homes that root did not make is refused by PathGuard (%s)' % e)
finally:
    if os.path.lexists(lnk):
        os.unlink(lnk)
nob = _pwd.getpwnam('nobody')
home = '/home/sgr3acct%d' % os.getpid()
os.makedirs(home)
os.chown(home, 1500, 1500)
try:
    try:
        h.guard_path(home + '/q', create=True)
        ok(False, 'a quarantine folder inside a folder an account owns -- ACCEPTED')
    except h.Refused as e:
        ok(True, 'a folder made as root inside a folder an account owns is refused (%s)' % e)
    try:
        h.guard_path(home + '/public_html', create=False)
        ok(True, 'a scan path in an account home passes the guard')
    except h.Refused as e:
        ok(False, 'a scan path in an account home passes the guard -- refused: %s' % e)
finally:
    shutil.rmtree(home, ignore_errors=True)

# Shakaal 4 retest, finding 10: the default quarantine could not be chosen
# again ("does not make folders under /usr"); finding 11: a new top-level
# folder was refused as "not a plain path".
fake_root = '/usr/local/sg-r3-root-%d' % os.getpid()
os.makedirs(fake_root + '/quarantine', mode=0o700)
os.makedirs(fake_root + '/database')
os.chmod(fake_root, 0o750)
saved_root = h.SG_ROOT
h.SG_ROOT = fake_root
try:
    for want_refused, p, why in (
            (False, fake_root + '/quarantine', 'the install\'s own quarantine, chosen again'),
            (False, fake_root + '/quarantine/sub', 'a folder inside it'),
            (True, fake_root + '/database/q', 'another folder of the install'),
            (True, '/usr/local/other-q', 'elsewhere under /usr'),
            (False, '/sg-r3-new-%d/q' % os.getpid(), 'a new folder at the top level')):
        try:
            h.guard_path(p, create=True)
            ok(not want_refused, '%s: %s %s' % (why, p, 'ACCEPTED' if want_refused else 'accepted'))
        except h.Refused as e:
            ok(want_refused, '%s: %s refused (%s)' % (why, p, e))
finally:
    h.SG_ROOT = saved_root
    shutil.rmtree(fake_root, ignore_errors=True)

# Shakaal 4, 6d290d5: a 1.2 MB line was cut off mid-send, and the sender got
# a broken pipe instead of the 413 the helper meant to give.
try:
    a = ask(None, raw=b'{"v":1,"op":"api","body":"' + b'x' * (4 << 20) + b'"}\n')
    ok(a is not None and a.get('status') == 413, 'an oversized request (4 MB) is answered 413, readable: %r' % (a and a.get('status')))
except OSError as e:
    ok(False, 'an oversized request (4 MB) is answered 413, readable -- got %s' % e)

srv.shutdown()
shutil.rmtree(tmp, ignore_errors=True)
print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
