#!/usr/bin/env python3
"""The network half of the standalone panel, run as the user serverscrub-web.

It serves the panel's pages, speaks HTTPS when the owner has opened the panel
to another address, refuses every address it was not told to accept, and
hands each API request to the root helper (panel_helper.py) over a local
socket. It holds no secret: it cannot read the database, the session key or
the quarantine, so a fault in here is a fault in a process that can do
nothing on its own. Sessions are checked by the helper, not here.

Limits (spec R3.13), each refused rather than queued:

    32 connections, 8 requests to the helper at once, 16 KB of headers,
    1 MB of body, 10 s to send a request, 300 s to answer it.

Settings: /etc/serverscrub/panel/web.json, written by panel_setup.py.

Python 3.6 (AlmaLinux 8).
"""
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from urllib.parse import parse_qsl, unquote, urlsplit

SG_ROOT = os.environ.get('SG_ROOT', '/usr/local/serverscrub')
CONFIG = '/etc/serverscrub/panel/web.json'
HELPER = '/run/serverscrub/helper.sock'

MAX_CONNECTIONS = 32
MAX_ROOT_REQUESTS = 8
MAX_HEADERS = 16 << 10
MAX_BODY = 1 << 20
SEND_SECONDS = 10
ANSWER_SECONDS = 300
MAX_ANSWER = (32 << 20) + 4096

LOOPBACK = (ipaddress.ip_network('127.0.0.0/8'), ipaddress.ip_network('::1/128'))
API_PATHS = ('/backend/api', '/backend/api/', '/backend/api/index.php')
MIME = {
    'css': 'text/css; charset=UTF-8', 'js': 'application/javascript; charset=UTF-8',
    'html': 'text/html; charset=UTF-8', 'json': 'application/json', 'png': 'image/png',
    'jpg': 'image/jpeg', 'jpeg': 'image/jpeg', 'gif': 'image/gif', 'svg': 'image/svg+xml',
    'ico': 'image/x-icon', 'woff': 'font/woff', 'woff2': 'font/woff2', 'ttf': 'font/ttf',
    'map': 'application/json',
}
REASONS = {200: 'OK', 204: 'No Content', 400: 'Bad Request', 401: 'Unauthorized',
           402: 'Payment Required', 403: 'Forbidden', 404: 'Not Found',
           405: 'Method Not Allowed', 408: 'Request Timeout', 411: 'Length Required',
           413: 'Payload Too Large', 421: 'Misdirected Request',
           431: 'Request Header Fields Too Large', 500: 'Internal Server Error',
           502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout'}


class HttpError(Exception):
    def __init__(self, code, msg):
        Exception.__init__(self, msg)
        self.code = code


# ── Settings ──────────────────────────────────────────────────────────────────

def defaults():
    return {'bind': '127.0.0.1', 'port': 31150, 'allow_from': [], 'hosts': [], 'tls': None,
            'open_until': 0}


def load_config(path=CONFIG):
    """The settings, checked. A file that cannot be read is not a reason to open up."""
    cfg = defaults()
    try:
        with open(path) as fh:
            got = json.load(fh)
    except (OSError, ValueError):
        return cfg
    if not isinstance(got, dict):
        return cfg
    try:
        cfg['bind'] = str(ipaddress.ip_address(got.get('bind', cfg['bind'])))
    except ValueError:
        pass
    p = got.get('port')
    if isinstance(p, int) and 1024 < p < 65536:
        cfg['port'] = p
    nets = []
    for a in got.get('allow_from') or []:
        try:
            nets.append(str(ipaddress.ip_network(str(a), strict=False)))
        except ValueError:
            continue
    cfg['allow_from'] = nets
    cfg['hosts'] = [str(h).lower() for h in (got.get('hosts') or []) if isinstance(h, str) and h]
    t = got.get('tls')
    if isinstance(t, dict) and isinstance(t.get('cert'), str) and isinstance(t.get('key'), str):
        cfg['tls'] = {'cert': t['cert'], 'key': t['key']}
    u = got.get('open_until')
    if isinstance(u, int) and not isinstance(u, bool) and u > 0:
        cfg['open_until'] = u
    return cfg


def client_ip(addr):
    ip = ipaddress.ip_address(addr[0].split('%')[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def is_loopback(ip):
    return any(ip in n for n in LOOPBACK)


def allowed(ip, nets, until=0, now=None):
    """Loopback always (the SSH tunnel arrives there); otherwise only what the owner opened,
    and only until the time it was opened for (open_until; 0 = an install that kept its
    old reach, which R1's move narrows)."""
    if is_loopback(ip):
        return True
    if until and (time.time() if now is None else now) >= until:
        return False
    for n in nets:
        net = ipaddress.ip_network(n, strict=False)
        if ip.version == net.version and ip in net:
            return True
    return False


LOOPBACK_NAMES = ('localhost', '127.0.0.1', '::1')


def host_name(host):
    """The name in a Host header, without its port; None when it is not just a name and a port."""
    h = (host or '').strip().lower()
    if h.startswith('['):
        end = h.find(']')
        name, rest = (h[1:end], h[end + 1:]) if end > 0 else ('', '')
    elif h.count(':') <= 1:
        name, _c, port = h.partition(':')
        rest = ':' + port if _c else ''
    else:
        return None
    if rest and not (rest[0] == ':' and rest[1:].isdigit()):
        return None
    return name or None


def host_ok(host, cfg, ip=None):
    """The Host header names this panel, so a page elsewhere cannot rebind a name onto it.

    Through the tunnel (a loopback visitor) only a loopback name, whatever the
    settings say: there the browser is the owner's, on the owner's machine."""
    h = host_name(host)
    if ip is not None and is_loopback(ip):
        return h in LOOPBACK_NAMES
    if not cfg['hosts']:
        return True
    return h is not None and (h in LOOPBACK_NAMES or h == cfg['bind'] or h in cfg['hosts'])


# ── Reading a request ─────────────────────────────────────────────────────────

def read_request(sock, deadline):
    """(method, target, headers, body), within the limits, or HttpError."""
    buf = b''
    while b'\r\n\r\n' not in buf:
        if len(buf) > MAX_HEADERS:
            raise HttpError(431, 'Request headers larger than 16 KB')
        left = deadline - time.monotonic()
        if left <= 0:
            raise HttpError(408, 'The request was not sent within %d seconds' % SEND_SECONDS)
        sock.settimeout(left)
        try:
            chunk = sock.recv(8192)
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408, 'The request was not sent within %d seconds' % SEND_SECONDS)
        if not chunk:
            raise HttpError(400, 'Connection closed')
        buf += chunk
    head, _sep, rest = buf.partition(b'\r\n\r\n')
    if len(head) > MAX_HEADERS:
        raise HttpError(431, 'Request headers larger than 16 KB')
    try:
        lines = head.decode('iso-8859-1').split('\r\n')
        method, target, version = lines[0].split(' ')
    except ValueError:
        raise HttpError(400, 'Malformed request line')
    if not version.startswith('HTTP/1.'):
        raise HttpError(400, 'HTTP/1.x only')
    headers = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(':')
        if not sep or not k or k != k.strip():
            raise HttpError(400, 'Malformed header')
        k = k.lower()
        if k in headers and k in ('content-length', 'host', 'authorization', 'transfer-encoding'):
            raise HttpError(400, 'Repeated %s header' % k)
        headers[k] = v.strip()
    if 'transfer-encoding' in headers:
        raise HttpError(411, 'Send a Content-Length')
    cl = headers.get('content-length', '0')
    if not cl.isdigit():
        raise HttpError(400, 'Bad Content-Length')
    n = int(cl)
    if n > MAX_BODY:
        raise HttpError(413, 'Request body larger than 1 MB')
    body = rest
    while len(body) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise HttpError(408, 'The request was not sent within %d seconds' % SEND_SECONDS)
        sock.settimeout(left)
        try:
            chunk = sock.recv(min(65536, n - len(body)))
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408, 'The request was not sent within %d seconds' % SEND_SECONDS)
        if not chunk:
            raise HttpError(400, 'Connection closed')
        body += chunk
    if len(body) > n:
        raise HttpError(400, 'More body than Content-Length')
    return method, target, headers, body


# ── API requests ──────────────────────────────────────────────────────────────

def helper_request(method, target, headers, body, ip, ends=None):
    """The helper's request for one API call. The helper checks it again, fully.

    `ends`: the visitor's port and this process's own address and port on the
    connection, so the sign-in limit can tell whose connection it is."""
    req = _helper_request(method, target, headers, body, ip)
    req.update(ends or {})
    return req


def connection_ends(conn, addr):
    """{client_port, server_ip, server_port} for a TCP connection; {} for anything else."""
    if conn.family not in (socket.AF_INET, socket.AF_INET6):
        return {}
    try:
        here = conn.getsockname()
    except OSError:
        return {}
    return {'client_port': int(addr[1]), 'server_ip': str(client_ip(here)), 'server_port': int(here[1])}


def _helper_request(method, target, headers, body, ip):
    parts = urlsplit(target)
    query = {}
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if k.endswith('[]'):
            query.setdefault(k, []).append(v)
        else:
            query[k] = v
    route = query.pop('r', '')
    if not isinstance(route, str):
        raise HttpError(400, 'Bad route')
    route = route.strip('/')
    if route == '':
        path = unquote(parts.path)
        rest = path[len('/backend/api'):].strip('/')
        if rest.startswith('index.php'):
            rest = rest[len('index.php'):].strip('/')
        route = rest
    if route.count('/') == 0 and route:
        route += '/index'
    auth = headers.get('authorization', '')
    token = auth[7:].strip() if auth.startswith('Bearer ') else ''
    if route == 'auth/status':
        return {'v': 1, 'op': 'status', 'client_ip': ip}
    try:
        text = body.decode('utf-8') if body else ''
    except UnicodeDecodeError:
        raise HttpError(400, 'The body is not UTF-8')
    if route == 'auth/login':
        if method != 'POST':
            raise HttpError(405, 'Sign in with POST')
        return {'v': 1, 'op': 'login', 'client_ip': ip, 'body': text}
    # Site owners (SERV-142): their sign-in and set-password link are
    # operations of their own at the helper, never an API route.
    if route in ('owner/login', 'owner/set-password'):
        if method != 'POST':
            raise HttpError(405, 'Sign in with POST')
        return {'v': 1, 'op': 'owner_login' if route == 'owner/login' else 'owner_setpw',
                'client_ip': ip, 'body': text}
    return {'v': 1, 'op': 'api', 'client_ip': ip, 'token': token, 'method': method,
            'route': route, 'query': query, 'body': text}


def call_helper(req, path=HELPER, timeout=ANSWER_SECONDS):
    """(status, body) from the helper."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(5)
        # A connect with a timeout is non-blocking underneath, and a Unix
        # socket whose queue is momentarily full answers EAGAIN at once.
        # That is "busy", not "not running": ask again briefly.
        for attempt in range(20):
            try:
                s.connect(path)
                break
            except BlockingIOError:
                if attempt == 19:
                    return 503, json.dumps({'success': False, 'code': 503, 'busy': True,
                                            'error': 'The panel is busy. Try again in a moment.'})
                time.sleep(0.05)
        s.sendall(json.dumps(req).encode('utf-8') + b'\n')
        deadline = time.monotonic() + timeout + 5
        buf = b''
        while not buf.endswith(b'\n'):
            left = deadline - time.monotonic()
            if left <= 0:
                return 504, json.dumps({'success': False, 'error': 'No answer within %d seconds' % timeout})
            s.settimeout(left)
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_ANSWER:
                return 502, json.dumps({'success': False, 'error': 'The answer was too large'})
    except (OSError, socket.timeout) as e:
        return 502, json.dumps({'success': False, 'error': 'The panel helper is not running (%s). '
                                'Check: systemctl status serverscrub-helper' % e.__class__.__name__})
    finally:
        s.close()
    try:
        ans = json.loads(buf.decode('utf-8'))
        return int(ans['status']), str(ans['body'])
    except (ValueError, KeyError, TypeError):
        return 502, json.dumps({'success': False, 'error': 'The panel helper gave no readable answer'})


# ── Static pages ──────────────────────────────────────────────────────────────

def static_file(path, root=None):
    """(content type, bytes, cacheable) for a page under frontend/; index.html for app routes."""
    front = os.path.realpath(os.path.join(root or SG_ROOT, 'frontend'))
    p = unquote(path)
    if '\x00' in p or '..' in p.split('/') or '\\' in p:
        raise HttpError(400, 'Bad path')
    name = p.lstrip('/')
    if name and not any(seg.startswith('.') for seg in name.split('/')):
        f = os.path.realpath(os.path.join(front, name))
        ext = f.rsplit('.', 1)[-1].lower() if '.' in os.path.basename(f) else ''
        if f.startswith(front + os.sep) and ext in MIME and os.path.isfile(f):
            with open(f, 'rb') as fh:
                return MIME[ext], fh.read(), ext in ('css', 'js', 'png', 'jpg', 'ico', 'woff', 'woff2')
    with open(os.path.join(front, 'index.html'), 'rb') as fh:
        return MIME['html'], fh.read(), False


# ── Answering ─────────────────────────────────────────────────────────────────

def respond(sock, code, ctype, body, cache=False, tls=False):
    hdr = ['HTTP/1.1 %d %s' % (code, REASONS.get(code, 'Status')),
           'Content-Type: ' + ctype,
           'Content-Length: %d' % len(body),
           'Connection: close',
           'X-Content-Type-Options: nosniff',
           'X-Frame-Options: SAMEORIGIN',
           'Referrer-Policy: no-referrer',
           'Cache-Control: ' + ('public, max-age=3600' if cache else 'no-store')]
    if tls:
        hdr.append('Strict-Transport-Security: max-age=31536000')
    data = ('\r\n'.join(hdr) + '\r\n\r\n').encode('ascii') + body
    try:
        sock.settimeout(30)
        sock.sendall(data)
    except (OSError, socket.timeout):
        pass


def error_json(code, msg):
    out = {'success': False, 'error': msg, 'code': code}
    if code == 503:
        out['busy'] = True      # refused before anything ran: the panel may ask again
    return json.dumps(out).encode('utf-8')


class Panel(object):
    def __init__(self, cfg, helper=HELPER, call=None, root=None):
        self.cfg = cfg
        self.helper = helper
        self.call = call or call_helper
        self.root = root
        self.conns = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.root_slots = threading.BoundedSemaphore(MAX_ROOT_REQUESTS)
        self.ctx = None
        if cfg['tls']:
            self.ctx = tls_context(cfg['tls']['cert'], cfg['tls']['key'])

    def serve(self, conn, addr):
        try:
            ip = client_ip(addr)
            if not allowed(ip, self.cfg['allow_from'], self.cfg.get('open_until', 0)):
                return   # refused before a byte is read: no panel code runs for it
            ends = connection_ends(conn, addr)
            deadline = time.monotonic() + SEND_SECONDS
            if self.ctx is not None:
                conn.settimeout(SEND_SECONDS)
                try:
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError, socket.timeout):
                    return
            self.handle(conn, ip, deadline, ends)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.conns.release()

    def handle(self, conn, ip, deadline, ends=None):
        tls = self.ctx is not None
        try:
            method, target, headers, body = read_request(conn, deadline)
            if not host_ok(headers.get('host'), self.cfg, ip):
                raise HttpError(421, 'This panel does not answer to that host name')
            path = urlsplit(target).path or '/'
            if path in API_PATHS or path.startswith('/backend/api/'):
                if method == 'OPTIONS':
                    return respond(conn, 204, 'text/plain', b'', tls=tls)
                req = helper_request(method, target, headers, body, str(ip), ends)
                if not self.root_slots.acquire(blocking=False):
                    raise HttpError(503, 'The panel is busy. Try again in a moment.')
                try:
                    code, text = self.call(req, self.helper)
                finally:
                    self.root_slots.release()
                return respond(conn, code, 'application/json', text.encode('utf-8'), tls=tls)
            if method not in ('GET', 'HEAD'):
                raise HttpError(405, 'Pages are read with GET')
            ctype, data, cache = static_file(path, self.root)
            return respond(conn, 200, ctype, b'' if method == 'HEAD' else data, cache, tls=tls)
        except HttpError as e:
            respond(conn, e.code, 'application/json', error_json(e.code, str(e)), tls=tls)
        except OSError:
            pass

    def accept_one(self, conn, addr):
        """A thread for the connection, or 503 at once when 32 are open."""
        if not self.conns.acquire(blocking=False):
            try:
                conn.sendall(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
            except OSError:
                pass
            conn.close()
            return None
        t = threading.Thread(target=self.serve, args=(conn, addr))
        t.daemon = True
        t.start()
        return t

    def accept_loop(self, lsock):
        while True:
            try:
                conn, addr = lsock.accept()
            except OSError:
                continue
            self.accept_one(conn, addr)


def tls_context(cert, key):
    """TLS 1.2 or newer, nothing older (spec R3.11)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if hasattr(ssl, 'PROTOCOL_TLS_SERVER') \
        else ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    for opt in ('OP_NO_SSLv2', 'OP_NO_SSLv3', 'OP_NO_TLSv1', 'OP_NO_TLSv1_1', 'OP_NO_COMPRESSION'):
        ctx.options |= getattr(ssl, opt, 0)
    ctx.load_cert_chain(cert, key)
    return ctx


def listen(cfg):
    ip = ipaddress.ip_address(cfg['bind'])
    s = socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((cfg['bind'], cfg['port']))
    s.listen(64)
    return s


def drop_to(user):
    import grp
    import pwd
    pw = pwd.getpwnam(user)
    os.setgroups([g.gr_gid for g in grp.getgrall() if user in g.gr_mem] + [pw.pw_gid])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise SystemExit('could not drop root')


def main(argv):
    cfgpath, user = CONFIG, None
    i = 1
    while i < len(argv):
        if argv[i] == '--config' and i + 1 < len(argv):
            cfgpath = argv[i + 1]
            i += 2
        elif argv[i] == '--user' and i + 1 < len(argv):
            user = argv[i + 1]
            i += 2
        else:
            sys.stderr.write('usage: panel_web.py [--config PATH] [--user NAME]\n')
            return 2
    if os.geteuid() == 0 and user is None:
        sys.stderr.write('panel_web.py does not run as root. Start it as serverscrub-web, '
                         'or as root with --user serverscrub-web.\n')
        return 1
    cfg = load_config(cfgpath)
    lsock = listen(cfg)
    panel = Panel(cfg)          # certificates are read before root is given up
    if os.geteuid() == 0:
        drop_to(user)
    sys.stderr.write('[panel-web] %s listening on %s:%d (%s), uid %d\n' % (
        time.strftime('%Y-%m-%d %H:%M:%S'), cfg['bind'], cfg['port'],
        'https' if cfg['tls'] else 'http', os.geteuid()))
    sys.stderr.flush()
    panel.accept_loop(lsock)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
