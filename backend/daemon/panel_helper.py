#!/usr/bin/env python3
"""The root half of the standalone panel.

Until 4.41.0 the standalone panel was PHP's built-in web server running as
root on a network port: every page, every request parser and every bug in
them ran with the power to change the whole server, for anybody who could
reach the port. Now the network side is panel_web.py, running as the
unprivileged user serverscrub-web, which cannot read the database, the
session key or the quarantine. It hands each API request to this helper over
a local socket that only root and that user can open.

The helper does exactly three things, and nothing else is accepted:

  status   the panel's "is it alive" answer          (no session needed)
  login    sign-in, with a user name and a password  (no session needed)
  api      one API route, for a valid signed session

and, for site owners (SERV-142), the same three in their own shape:

  owner_login  a site owner's sign-in                (no session needed)
  owner_setpw  a one-time set-password link, used    (no session needed)
  api          with an OWNER session: owner/<action> and nothing else

An owner session is signed with its own key (database/owner-session.key).
It is checked here against that key, and an owner session asking for any
route outside owner/ is refused before PHP runs. An administrator's session
cannot reach owner/ either: the module is not in MODULES.

Every field of a request is checked here before anything runs: the
operation, the address, the method, the module (a fixed list), the action,
the query, the body (JSON, at most 1 MB), and every absolute path in them.
Unknown fields are refused rather than ignored. The work itself is done by
the same PHP router as in cPanel mode, started with a fixed argument list --
never a shell, never a path or a program named by the caller. File actions
inside that router go through PathGuard, as in cPanel mode; the helper itself
touches no file but the session key, which it only reads.

Run by systemd as root:

    python3 -I -S -B panel_helper.py --php /usr/bin/php

Python 3.6 (AlmaLinux 8).
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import select
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time

SG_ROOT = os.environ.get('SG_ROOT', '/usr/local/serverscrub')
SOCKET = '/run/serverscrub/helper.sock'
WEB_USER = 'serverscrub-web'

MAX_REQUEST = (1 << 20) + (64 << 10)   # 1 MB body plus the envelope around it
DRAIN_BYTES = 16 << 20                 # after a 413, at most this much more is read and dropped
DRAIN_SECONDS = 5
MAX_BODY = 1 << 20                     # spec R3.13
MAX_RESPONSE = 32 << 20                # a log page can be large; this is the cap
MAX_AT_ONCE = 8                        # root requests at once (spec R3.13)
SEND_SECONDS = 10                      # to send the request
ANSWER_SECONDS = 300                   # to answer it

# The modules of the API router, and only those. A module added to the
# router later is closed here until somebody adds it on purpose.
# tests/test_panel_helper.py keeps this equal to the router's own list.
MODULES = frozenset((
    'auth', 'license', 'dashboard', 'scanner', 'firewall', 'waf', 'iprep',
    'events', 'settings', 'logs', 'monitor', 'storage', 'botshield',
    'cmsguard', 'wpscan', 'exclusions', 'verdicts', 'netguard', 'mailguard',
    'mailqueue', 'mailshield', 'httpflood', 'rootkit', 'bruteforce', 'overview',
    'integrity', 'phphard', 'update', 'prevent',
    # SERV-137: the site list on Settings (admin only, read-only).
    'sites',
    # SERV-142: the administrator's list of site-owner logins.
    'owners',
    # SERV-194: the planted-mailbox report (admin only, as routed).
    'mailboxes',
    # SERV-261: the dashboard's Protection tile (admin only, as routed). It
    # was missing, so standalone answered 404 and the tile said "Could not
    # check" on every plain-Linux install.
    'protection',
))
# The site-owner module (SERV-142): reached only with an owner session.
OWNER_MODULE = 'owner'
# Its two routes that need no session come as their own operations.
OWNER_PUBLIC = frozenset(('login', 'set-password'))
# cPanel single sign-on trusts a header that cPanel's own web server sets.
# There is no such server in standalone mode, so the route does not exist.
CLOSED_ROUTES = frozenset(('auth/auto-login',))
METHODS = frozenset(('GET', 'POST', 'PUT', 'DELETE'))
OPS = frozenset(('status', 'login', 'api', 'owner_login', 'owner_setpw'))
# Optional: both ends of the visitor's connection, for the sign-in limit.
CONN = ('client_port', 'server_ip', 'server_port')
FIELDS = {
    'status': frozenset(('v', 'op', 'client_ip') + CONN),
    'login': frozenset(('v', 'op', 'client_ip', 'body') + CONN),
    'api': frozenset(('v', 'op', 'client_ip', 'token', 'method', 'route', 'query', 'body') + CONN),
    'owner_login': frozenset(('v', 'op', 'client_ip', 'body') + CONN),
    'owner_setpw': frozenset(('v', 'op', 'client_ip', 'body') + CONN),
}
LOGIN_KEYS = frozenset(('username', 'password'))
SETPW_KEYS = frozenset(('token', 'password'))

ACTION_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
ID_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$')
QKEY_RE = re.compile(r'^[A-Za-z0-9_]{1,64}(\[\])?$')
TOKEN_RE = re.compile(r'^[A-Za-z0-9+/=]{1,512}\.[A-Za-z0-9+/=]{1,2048}\.[A-Za-z0-9+/=]{1,128}$')
CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')
MAX_QUERY = 64
MAX_QVALUE = 4096
MAX_PATH = 4096
MAX_DEPTH = 12


class Refused(Exception):
    """The request is not one of the three, or one of its fields is wrong."""

    def __init__(self, msg, code=400):
        Exception.__init__(self, msg)
        self.code = code


# ── Checking a request ────────────────────────────────────────────────────────

# Fields that are a box of lines in the panel. Only there may a value hold a
# newline, and then each line is held to the path rule on its own.
MULTILINE = frozenset((('exclusions/save', 'raw'),))
# Fields naming a folder the router CREATES or moves the quarantine into, as root.
CREATE = frozenset((('storage/quarantine-check', 'path'), ('storage/quarantine-move', 'path')))
# Never made as root, through a field: system folders, web roots, temporary space.
NO_CREATE = ('/etc', '/usr', '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/boot', '/root', '/proc',
             '/sys', '/dev', '/run', '/tmp', '/var/tmp', '/var/lib', '/var/log', '/var/run',
             '/var/spool', '/var/www', '/var/cache', '/srv/www')
GLOB = re.compile(r'[*?\[]')
MAX_PATHS = 500


# Fields the router splits on commas into several paths (Scanner::
# resolveScanPaths, scanRoots, RealTimeMonitor). Each element is judged on its
# own, as the router will use it: trimmed. Anywhere else a comma in a path is
# refused, so no later split can turn one judged path into two unjudged ones.
LIST_FIELDS = frozenset((('scanner/start', 'path'),))
LIST_KEYS = frozenset(('scan_paths',))


def _one_path_like(t):
    t = t.strip()
    if t[:1] in ('/', '~', '\\'):
        return True
    return ('/' in t or '\\' in t) and '..' in re.split(r'[\\/]', t)


def _path_like(s):
    """Does this value name a path, in any spelling the router might trim,
    split or join?"""
    return any(_one_path_like(e) for e in s.split(','))


def _check_path(s, where):
    """One plain absolute spelling, or refused. Nothing odd is let through
    for a later layer to trim, join or expand into something else."""
    if len(s) > MAX_PATH:
        raise Refused('%s: path too long' % where)
    if s != s.strip():
        raise Refused('%s: spaces around a path' % where)
    if CONTROL_RE.search(s):
        raise Refused('%s: control character in a path' % where)
    if not s.startswith('/'):
        raise Refused('%s: a path must be absolute, starting with /' % where)
    if '\\' in s:
        raise Refused('%s: a path may not contain a backslash' % where)
    parts = s.split('/')
    if '..' in parts or '.' in parts[1:]:
        raise Refused('%s: a path may not contain . or .. parts' % where)
    if '//' in s:
        raise Refused('%s: a path may not contain //' % where)


def _check_string(s, where, field, found):
    if '\x00' in s:
        raise Refused('%s: NUL in a value' % where)
    if field in MULTILINE:
        for n, line in enumerate(s.split('\n')):
            t = line.strip()
            if t == '' or t.startswith('#') or not _path_like(line):
                continue
            _check_path(line, '%s line %d' % (where, n + 1))
            found.append((line, False))
        return
    if field in LIST_FIELDS or field[1] in LIST_KEYS:
        if s.strip() == '':
            return
        for n, e in enumerate(s.split(',')):
            e = e.strip()
            if e == '':
                continue
            _check_path(e, '%s element %d' % (where, n + 1))
            found.append((e, False))
        return
    if not _path_like(s):
        return
    if ',' in s:
        raise Refused('%s: a path may not contain a comma' % where)
    _check_path(s, where)
    found.append((s, field in CREATE))


def _check_value(v, where, depth=0, route='', key='', found=None):
    """Strings, numbers, booleans, null, lists and objects; nothing deeper than
    MAX_DEPTH. Every path met on the way is added to `found`."""
    found = [] if found is None else found
    if depth > MAX_DEPTH:
        raise Refused('%s: nested too deeply' % where)
    if isinstance(v, str):
        _check_string(v, where, (route, key), found)
    elif v is None or isinstance(v, (bool, int, float)):
        pass
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _check_value(x, '%s[%d]' % (where, i), depth + 1, route, key, found)
    elif isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str) or '\x00' in k or len(k) > 256:
                raise Refused('%s: bad key' % where)
            _check_value(x, '%s.%s' % (where, k), depth + 1, route, k, found)
    else:
        raise Refused('%s: unsupported value' % where)
    if len(found) > MAX_PATHS:
        raise Refused('%s: more than %d paths in one request' % (where, MAX_PATHS))
    return found


_PG = []


def _pathguard():
    """daemon/pathguard.py, the product's one judge of a path, loaded once."""
    if not _PG:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'sg_pathguard_helper', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pathguard.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PG.append(mod)
    return _PG[0]


def guard_path(path, create=False):
    """PathGuard on every path in a request, before the router sees it.

    The part of the path that exists is opened one folder at a time with no
    link followed except those PathGuard admits (root's own, or an account's
    inside its own home). For a folder the router will make as root, more:
    not in a system folder, not in an account's home, and every folder on the
    way root's own and writable by nobody else -- so nobody can change the
    path between this check and the router's mkdir."""
    try:
        pg = _pathguard()
    except Exception as e:      # missing or broken: refuse, never wave through
        raise Refused('the path guard could not be loaded (%s)' % e.__class__.__name__, 500)
    parts = path.split('/')[1:]
    keep = []
    for c in parts:
        if GLOB.search(c):
            break
        keep.append(c)
    exist = ''
    for c in keep:
        if not os.path.lexists(exist + '/' + c):
            break
        exist += '/' + c
    exist = exist or '/'
    own_q = SG_ROOT + '/quarantine'
    ours = path == own_q or path.startswith(own_q + '/')
    if create and not ours:
        for base in NO_CREATE:
            if path == base or path.startswith(base + '/'):
                raise Refused('%s: ServerScrub does not make folders under %s' % (path, base))
        if path in ('/', '/home') or re.match(r'^/home\d*$', path) or \
                (path.startswith(SG_ROOT + '/') and not (path + '/').startswith(SG_ROOT + '/quarantine/')):
            raise Refused('%s: not a place for the quarantine' % path)
    if exist == '/':
        # Nothing of the path exists below /: there is no folder to judge but
        # / itself, which PathGuard does not open as a path.
        st = os.lstat('/')
        if create and (st.st_uid != 0 or st.st_mode & 0o022):
            raise Refused('%s: / is not root\'s own, or others can write it' % path)
        return
    pl = None
    try:
        pl = pg.open_path(exist, link_ok=True)
        if pl.st is not None and stat.S_ISLNK(pl.st.st_mode):
            pl.close()
            pl = pg.open_path(exist + '/.sg-guard-walk')   # judge where the link leads
        if create:
            if pl.user:
                raise Refused('%s is in the home of %s: the quarantine is not made in an account' % (path, pl.user))
            fds = [fd for fd, _ in pl.dirs] + ([pl.fd] if pl.fd >= 0 else [])
            for fd in fds:
                st = os.fstat(fd)
                if stat.S_ISDIR(st.st_mode) and (st.st_uid != 0 or st.st_mode & 0o022):
                    raise Refused('%s: a folder on the way is not root\'s own, or others can write it' % path)
            real = pl.real if pl.st is not None else pl.dirs[-1][1]
            real_q = os.path.realpath(SG_ROOT) + '/quarantine'
            if ours and (real == real_q or real.startswith(real_q + '/') or
                         (real + '/').startswith(os.path.realpath(SG_ROOT) + '/') and
                         (real_q + '/').startswith(real + '/')):
                return      # the walk stopped at, or on the way to, our own quarantine
            for base in NO_CREATE:
                if real == base or real.startswith(base + '/'):
                    raise Refused('%s leads into %s' % (path, base))
    except pg.Refused as e:
        raise Refused('%s: %s' % (path, e))
    except OSError as e:
        raise Refused('%s: %s' % (path, e.strerror or e))
    finally:
        if pl is not None:
            pl.close()


def _check_ip(ip):
    if not isinstance(ip, str) or len(ip) > 64:
        raise Refused('client_ip: missing')
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise Refused('client_ip: not an address')


def _check_conn(req):
    """The visitor's port and the panel's own end of the connection, when given."""
    out = {}
    for f in ('client_port', 'server_port'):
        if f in req:
            v = req[f]
            if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 65536:
                raise Refused('%s: not a port' % f)
            out[f] = v
    if 'server_ip' in req:
        out['server_ip'] = _check_ip(req['server_ip'])
    return out


def _check_body(body, route='', found=None):
    """The request body: empty, or one JSON object or list of at most 1 MB."""
    if body is None or body == '':
        return ''
    if not isinstance(body, str):
        raise Refused('body: must be a JSON text')
    if len(body.encode('utf-8', 'surrogatepass')) > MAX_BODY:
        raise Refused('body: larger than 1 MB', 413)
    try:
        val = json.loads(body)
    except (ValueError, RecursionError):
        raise Refused('body: not JSON, or nested too deeply')
    if not isinstance(val, (dict, list)):
        raise Refused('body: must be a JSON object or list')
    _check_value(val, 'body', route=route, found=found)
    return body


def _check_route(route):
    if not isinstance(route, str) or not 0 < len(route) <= 256:
        raise Refused('route: missing')
    parts = route.split('/')
    if not 2 <= len(parts) <= 3:
        raise Refused('route: must be module/action[/id]')
    module, action = parts[0], parts[1]
    if module not in MODULES:
        raise Refused('route: unknown module', 404)
    if not ACTION_RE.match(action):
        raise Refused('route: bad action')
    if len(parts) == 3 and not ID_RE.match(parts[2]):
        raise Refused('route: bad id')
    if module + '/' + action in CLOSED_ROUTES:
        raise Refused('route: not available in standalone mode', 404)
    return route


def _check_query(q, route='', found=None):
    if q is None:
        return {}
    if not isinstance(q, dict) or len(q) > MAX_QUERY:
        raise Refused('query: must be an object of at most %d entries' % MAX_QUERY)
    out = {}
    for k, v in q.items():
        if not isinstance(k, str) or not QKEY_RE.match(k):
            raise Refused('query: bad name')
        if k == 'r':
            raise Refused('query: the route travels in "route", not in the query')
        vals = v if isinstance(v, list) and k.endswith('[]') else [v]
        for x in vals:
            if not isinstance(x, str) or len(x) > MAX_QVALUE:
                raise Refused('query: values are strings of at most %d characters' % MAX_QVALUE)
            _check_value(x, 'query.' + k, route=route, key=k.rstrip('[]'), found=found)
        out[k] = v
    return out


def session_key(root=None):
    """The key PHP signs sessions with (Auth::key). Read only, never made here."""
    f = os.path.join(root or SG_ROOT, 'database', 'session.key')
    try:
        with open(f, 'rb') as fh:
            k = fh.read(65)
    except OSError:
        return None
    return k if re.match(rb'^[0-9a-f]{64}$', k) else None


def owner_session_key(root=None):
    """The key owner sessions are signed with (OwnerLogins::key). Never the admin key."""
    f = os.path.join(root or SG_ROOT, 'database', 'owner-session.key')
    try:
        with open(f, 'rb') as fh:
            k = fh.read(65)
    except OSError:
        return None
    return k if re.match(rb'^[0-9a-f]{64}$', k) else None


def _check_owner_route(route):
    """owner/<action>, nothing else: no id, no other module, not the sign-in routes."""
    if not isinstance(route, str) or not 0 < len(route) <= 256:
        raise Refused('route: missing')
    parts = route.split('/')
    if len(parts) != 2 or parts[0] != OWNER_MODULE:
        raise Refused('route: a site owner may use owner/ routes only', 403)
    if not ACTION_RE.match(parts[1]) or parts[1] in OWNER_PUBLIC:
        raise Refused('route: bad action')
    return route


def _check_pair(body, keys, what):
    """A login-shaped body: exactly these string fields, each 1..512 long."""
    body = _check_body(body)
    val = json.loads(body) if body else None
    if not isinstance(val, dict) or set(val) != keys \
            or not all(isinstance(val.get(k), str) and 0 < len(val[k]) <= 512 for k in keys):
        raise Refused('%s: %s, nothing else' % (what, ' and '.join(sorted(keys))))
    return body


def verify_token(token, key, now=None):
    """Auth::verifyToken, in Python, so no PHP runs for a request without a session."""
    if not isinstance(token, str) or not TOKEN_RE.match(token) or key is None:
        return None
    h, p, sig = token.split('.')
    want = base64.b64encode(hmac.new(key, (h + '.' + p).encode('ascii'), hashlib.sha256).digest())
    if not hmac.compare_digest(want, sig.encode('ascii')):
        return None
    try:
        data = json.loads(base64.b64decode(p).decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get('exp'), int):
        return None
    if data['exp'] < (now if now is not None else time.time()):
        return None
    return data


def validate(req, key=None, now=None, guard=None, owner_key=None):
    """One request in, one checked request out -- or Refused.

    The result is all PHP ever sees: method, route, query, body, token and
    the visitor's address. Nothing else from the request reaches it."""
    if not isinstance(req, dict):
        raise Refused('not a request')
    if type(req.get('v')) is not int or req.get('v') != 1:
        raise Refused('unknown protocol version')
    op = req.get('op')
    if not isinstance(op, str):
        raise Refused('malformed request: the operation is not a name')
    if op not in OPS:
        raise Refused('unknown operation', 403)
    extra = set(req) - FIELDS[op]
    if extra:
        raise Refused('unknown field: %s' % sorted(extra)[0])
    ip = _check_ip(req.get('client_ip'))
    conn = _check_conn(req)

    if op == 'status':
        return dict({'method': 'GET', 'route': 'auth/status', 'query': {}, 'body': '',
                     'token': '', 'client_ip': ip}, **conn)

    if op == 'login':
        body = _check_body(req.get('body'))
        val = json.loads(body) if body else None
        if not isinstance(val, dict) or set(val) - LOGIN_KEYS \
                or not all(isinstance(val.get(k), str) and 0 < len(val[k]) <= 512 for k in LOGIN_KEYS):
            raise Refused('login: a user name and a password, nothing else')
        return dict({'method': 'POST', 'route': 'auth/login', 'query': {}, 'body': body,
                     'token': '', 'client_ip': ip}, **conn)

    if op in ('owner_login', 'owner_setpw'):
        if op == 'owner_login':
            body = _check_pair(req.get('body'), LOGIN_KEYS, 'owner login')
        else:
            body = _check_pair(req.get('body'), SETPW_KEYS, 'owner set-password')
        return dict({'method': 'POST', 'route': 'owner/' + ('login' if op == 'owner_login' else 'set-password'),
                     'query': {}, 'body': body, 'token': '', 'client_ip': ip}, **conn)

    # op == 'api': a signed, unexpired session first, before anything is looked at.
    token = req.get('token')
    owner = False
    if verify_token(token, key if key is not None else session_key(), now) is None:
        od = verify_token(token, owner_key if owner_key is not None else owner_session_key(), now)
        if od is None or od.get('kind') != 'owner':
            raise Refused('sign in first', 401)
        owner = True
    method = req.get('method')
    if method not in METHODS:
        raise Refused('method not allowed', 405)
    route = _check_owner_route(req.get('route')) if owner else _check_route(req.get('route'))
    if route in ('auth/login', 'auth/status'):
        raise Refused('route: use the login or status operation')
    found = []
    rk = '/'.join(route.split('/')[:2])
    query = _check_query(req.get('query'), rk, found)
    body = _check_body(req.get('body'), rk, found)
    for p, create in found:
        (guard or guard_path)(p, create=create)
    return dict({'method': method, 'route': route, 'query': query,
                 'body': body, 'token': token, 'client_ip': ip}, **conn)


# ── Running a checked request ─────────────────────────────────────────────────

def php_argv(php):
    """The one command this helper runs. Nothing in it comes from a request."""
    return [php, '-d', 'display_errors=0', '-d', 'html_errors=0',
            SG_ROOT + '/backend/cli/panel-dispatch.php']


def php_env():
    return {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'LANG': 'C', 'SG_ROOT': SG_ROOT, 'SG_PANEL_HELPER': '1'}


def run_php(php, checked, timeout=ANSWER_SECONDS, log=None):
    """(status, body) from the PHP router for one checked request.

    The answer comes back on its own pipe (SG_PANEL_FD), not on stdout:
    scans and updates that the router starts in the background inherit
    stdout, and a pipe they keep open must not hold this request until they
    finish."""
    rfd, wfd = os.pipe()
    out = log if log is not None else subprocess.DEVNULL
    env = php_env()
    env['SG_PANEL_FD'] = str(wfd)
    try:
        p = subprocess.Popen(php_argv(php), stdin=subprocess.PIPE, stdout=out, stderr=out,
                             env=env, cwd=SG_ROOT, close_fds=True, pass_fds=(wfd,),
                             start_new_session=True)
    except OSError as e:
        os.close(rfd)
        os.close(wfd)
        return 500, json.dumps({'success': False, 'error': 'The panel helper could not start PHP: %s' % e})
    os.close(wfd)
    try:
        p.stdin.write(json.dumps(checked).encode('utf-8'))
        p.stdin.close()
    except OSError:
        pass
    deadline = time.monotonic() + timeout
    buf = b''
    while not buf.endswith(b'\n') and len(buf) <= MAX_RESPONSE:
        if p.poll() is not None:
            # PHP has finished. Whatever it wrote is in the pipe already; a
            # background child that inherited the pipe must not keep us here.
            deadline = min(deadline, time.monotonic() + 2)
        left = deadline - time.monotonic()
        if left <= 0:
            break
        r, _w, _x = select.select([rfd], [], [], min(left, 0.5))
        if not r:
            continue
        chunk = os.read(rfd, 65536)
        if not chunk:
            break
        buf += chunk
    os.close(rfd)
    if not buf.endswith(b'\n'):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()
            return 504, json.dumps({'success': False, 'error': 'The request took longer than %d seconds and was stopped.' % timeout})
        return 500, json.dumps({'success': False, 'error': 'The panel helper got no answer from PHP (exit %s). See logs/php-error.log.' % p.returncode})
    try:
        p.wait(timeout=10)      # it has answered; it is only finishing
    except subprocess.TimeoutExpired:
        pass
    try:
        env = json.loads(buf.decode('utf-8'))
        status = int(env['status'])
        body = env['body']
        if not isinstance(body, str) or not 100 <= status <= 599:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return 500, json.dumps({'success': False, 'error': 'The panel helper got an answer it could not read.'})
    return status, body


# ── The socket ────────────────────────────────────────────────────────────────

def peer_uid(sock):
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    return struct.unpack('3i', creds)[1]


def read_request(sock, limit=MAX_REQUEST, seconds=SEND_SECONDS):
    """One JSON line, sent within `seconds`, of at most `limit` bytes."""
    deadline = time.monotonic() + seconds
    buf = b''
    while not buf.endswith(b'\n'):
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refused('the request was not sent in time', 408)
        sock.settimeout(left)
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            raise Refused('the request was not sent in time', 408)
        if not chunk:
            raise Refused('the request ended early')
        buf += chunk
        if len(buf) > limit:
            raise Refused('the request is too large', 413)
    return parse_request(buf)


def parse_request(buf):
    try:
        return json.loads(buf.decode('utf-8'))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refused('not JSON, or nested too deeply')


def answer(sock, status, body):
    data = json.dumps({'status': status, 'body': body}).encode('utf-8') + b'\n'
    sock.settimeout(30)
    try:
        sock.sendall(data)
    except OSError:
        pass


def drain(sock, limit=DRAIN_BYTES, seconds=DRAIN_SECONDS):
    """Read and drop what the sender still sends, up to a bound.

    Closing with unread data makes the kernel reset the connection, and the
    sender of a too-large request got a broken pipe instead of the 413 it was
    answered (Shakaal 4, 6d290d5).
    """
    deadline = time.monotonic() + seconds
    got = 0
    try:
        sock.shutdown(socket.SHUT_WR)
        while got < limit:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            sock.settimeout(left)
            c = sock.recv(65536)
            if not c or c.endswith(b'\n'):
                return
            got += len(c)
    except OSError:
        pass


def refusal(e):
    return e.code, json.dumps({'success': False, 'error': str(e), 'code': e.code})


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        sock = self.request
        try:
            uid = peer_uid(sock)
        except OSError:
            return
        if uid not in srv.allowed_uids:
            # Socket permissions already keep everybody else out; this is the
            # second lock, in case they are ever changed.
            return answer(sock, *refusal(Refused('not allowed', 403)))
        try:
            checked = validate(read_request(sock))
        except Refused as e:
            srv.note('refused: %s' % e)
            answer(sock, *refusal(e))
            if e.code == 413:
                drain(sock)
            return
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError) as e:
            srv.note('refused, malformed: %s' % e.__class__.__name__)
            return answer(sock, *refusal(Refused('malformed request')))
        if not srv.slots.acquire(blocking=False):
            return answer(sock, 503, json.dumps({'success': False, 'code': 503, 'busy': True,
                          'error': 'The panel is busy with %d requests. Try again in a moment.' % MAX_AT_ONCE}))
        try:
            answer(sock, *run_php(srv.php, checked, log=srv.log))
        finally:
            srv.slots.release()


# Linux has Unix sockets; the name is only looked up so the checks above can be
# imported and tested on a development machine without them.
_UNIX = getattr(socketserver, 'UnixStreamServer', socketserver.TCPServer)


class Server(socketserver.ThreadingMixIn, _UNIX):
    daemon_threads = True
    # Room for every connection the web side can hold (32) many times over:
    # a full queue makes a connect fail at once with EAGAIN.
    request_queue_size = 1024

    def __init__(self, path, php, allowed_uids, log=None):
        self.php = php
        self.allowed_uids = allowed_uids
        self.slots = threading.BoundedSemaphore(MAX_AT_ONCE)
        self.log = log
        _UNIX.__init__(self, path, Handler)

    def note(self, msg):
        if self.log is not None:
            try:
                self.log.write(('[panel-helper] %s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)).encode('utf-8'))
                self.log.flush()
            except OSError:
                pass


def bind(path, gid, php, allowed_uids, log=None):
    """The socket, made where only root and the panel's group can reach it."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    os.chown(d, 0, gid)
    os.chmod(d, 0o750)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    old = os.umask(0o117)
    try:
        srv = Server(path, php, allowed_uids, log)
    finally:
        os.umask(old)
    os.chown(path, 0, gid)
    os.chmod(path, 0o660)
    return srv


def main(argv):
    import pwd
    php = '/usr/bin/php'
    path = SOCKET
    user = WEB_USER
    i = 1
    while i < len(argv):
        if argv[i] == '--php' and i + 1 < len(argv):
            php = argv[i + 1]
            i += 2
        elif argv[i] == '--socket' and i + 1 < len(argv):
            path = argv[i + 1]
            i += 2
        elif argv[i] == '--user' and i + 1 < len(argv):
            user = argv[i + 1]
            i += 2
        else:
            sys.stderr.write('usage: panel_helper.py [--php PATH] [--socket PATH] [--user NAME]\n')
            return 2
    if os.geteuid() != 0:
        sys.stderr.write('panel_helper.py runs as root; it is started by serverscrub-helper.service\n')
        return 1
    if not os.path.isabs(php) or not os.access(php, os.X_OK):
        sys.stderr.write('PHP not found at %s\n' % php)
        return 1
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        sys.stderr.write('user %s does not exist; run install.sh --register-only\n' % user)
        return 1
    try:
        log = open(os.path.join(SG_ROOT, 'logs', 'web.log'), 'ab')
    except OSError:
        log = None
    srv = bind(path, pw.pw_gid, php, {0, pw.pw_uid}, log)
    srv.note('listening on %s for %s (uid %d)' % (path, user, pw.pw_uid))
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown).start())
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        try:
            os.unlink(path)
        except OSError:
            pass
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
