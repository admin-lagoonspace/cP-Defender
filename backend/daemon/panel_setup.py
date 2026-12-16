#!/usr/bin/env python3
"""Sets up, moves and opens the standalone panel. Run as root.

    panel_setup.py install --php PATH     install.sh, on install and on every update
    panel_setup.py switch [--after-update]
    panel_setup.py status
    panel_setup.py open --from ADDRESS [--hours N] [--cert FILE --key FILE]
    panel_setup.py close

The panel is two processes since 4.41.0: panel_web.py as the user
serverscrub-web on the network, and panel_helper.py as root behind a local
socket. Before that it was one root PHP process on a port.

Moving an existing install must not lock its owner out, so:

  * the panel keeps the address and the reach it had. Moving it to 127.0.0.1
    is a separate step with its own checks, not a side effect of this one;
  * an update started from the old panel runs inside the old panel's service,
    and restarting that service would kill the update. The move then waits,
    in its own systemd unit, until the update has finished;
  * after the move the panel must answer within 10 seconds, from a process
    that is not root. If it does not, the old service file comes back and is
    started again, and the reason is written to logs/panel-switch.json.

Python 3.6.
"""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

try:
    import pwd
except ImportError:     # a development machine; servers are Linux
    pwd = None

SG_ROOT = os.environ.get('SG_ROOT', '/usr/local/serverscrub')
USER = 'serverscrub-web'
CONF_DIR = '/etc/serverscrub/panel'
CONFIG = CONF_DIR + '/web.json'
SETUP = CONF_DIR + '/setup.json'
PREV_UNIT = CONF_DIR + '/serverscrub-web.service.prev'
UNIT_DIR = '/etc/systemd/system'
WEB_UNIT = UNIT_DIR + '/serverscrub-web.service'
HELPER_UNIT = UNIT_DIR + '/serverscrub-helper.service'
HELPER_SOCK = '/run/serverscrub/helper.sock'
# What the web process reads: its own program and the panel's pages, copied
# out of the install directory. The install directory is root:nobody 0750 --
# install.sh and update.sh set that on the whole tree, update.sh AFTER it has
# run install.sh --register-only -- so nothing in it can be opened to another
# user in a way that survives the next update.
WEB_ROOT = '/usr/local/lib/serverscrub-panel'
PORT = 31150
ANSWER_WITHIN = 10          # seconds, after a restart (spec R1.6)
UPDATE_WAIT = 3600          # seconds a deferred move waits for an update to finish
LOOPBACK_ONLY = {'bind': '127.0.0.1', 'port': PORT, 'allow_from': [],
                 'hosts': ['localhost', '127.0.0.1'], 'tls': None}
OPEN_TO_ALL = ['0.0.0.0/0', '::/0']
# Opening the panel to another machine is for its owner, for a while: one
# address or a small range (a phone's network), HTTPS only, and it closes by
# itself. panel_web.py refuses the address after open_until; the hourly
# scheduler (PanelAccess::housekeeping) then puts the listener back.
OPEN_HOURS = 24
OPEN_HOURS_MAX = 168
WIDEST = {4: 24, 6: 56}


def say(msg):
    sys.stdout.write(msg + '\n')
    sys.stdout.flush()


def run(argv, timeout=60):
    """(exit code, output). Never a shell."""
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, universal_newlines=True)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def has_systemd():
    return os.path.isdir('/run/systemd/system') and shutil.which('systemctl') is not None


def read_json(path, default=None):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_file(path, text, mode=0o644, gid=0):
    tmp = '%s.tmp%d' % (path, os.getpid())
    with open(tmp, 'w') as fh:
        fh.write(text)
    os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def record(result, detail):
    """What the last move did, for the panel and for whoever looks next."""
    try:
        write_file(os.path.join(SG_ROOT, 'logs', 'panel-switch.json'),
                   json.dumps({'at': int(time.time()), 'result': result, 'detail': detail}), 0o640)
    except OSError:
        pass


# ── The user and the files it may and may not read ────────────────────────────

def ensure_user():
    try:
        return pwd.getpwnam(USER)
    except KeyError:
        pass
    shell = '/sbin/nologin' if os.path.exists('/sbin/nologin') else '/usr/sbin/nologin'
    code, out = run(['useradd', '--system', '--user-group', '--no-create-home',
                     '--home-dir', '/nonexistent', '--shell', shell,
                     '--comment', 'ServerScrub panel (no root)', USER])
    if code != 0:
        raise SystemExit('Could not create the user %s: %s' % (USER, out.strip()))
    return pwd.getpwnam(USER)


def lock_private(root=None):
    """The database, session key, quarantine records and logs: root only.

    The web process runs as another user precisely so that it cannot read
    these. Returns what was changed."""
    root = root or SG_ROOT
    changed = []
    for d in ('database', 'quarantine', 'logs'):
        p = os.path.join(root, d)
        if not os.path.isdir(p) or os.path.islink(p):
            continue
        st = os.stat(p)
        if st.st_uid != 0 or st.st_gid != 0 or st.st_mode & 0o007:
            os.chown(p, 0, 0)
            os.chmod(p, (st.st_mode & 0o770) | 0o700)
            changed.append(p)
    return changed


def readable_by(path, pw):
    """Could this user open the path for reading? (From the modes; root can always.)"""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if st.st_uid == pw.pw_uid:
        bit = 0o400
    elif st.st_gid == pw.pw_gid:
        bit = 0o040
    else:
        bit = 0o004
    if not st.st_mode & bit:
        return False
    parent = os.path.dirname(path)
    while parent and parent != '/':
        pst = os.stat(parent)
        x = 0o100 if pst.st_uid == pw.pw_uid else (0o010 if pst.st_gid == pw.pw_gid else 0o001)
        if not pst.st_mode & x:
            return False
        parent = os.path.dirname(parent)
    return True


# ── Settings ──────────────────────────────────────────────────────────────────

def legacy_reach(unit_text):
    """Where a pre-4.41 root PHP panel listened, read from its service file."""
    m = re.search(r'-S\s+\[?([0-9A-Fa-f:.]+?)\]?:(\d+)\s', unit_text or '')
    if not m:
        return None
    try:
        ip = str(ipaddress.ip_address(m.group(1)))
    except ValueError:
        return None
    return ip, int(m.group(2))


def is_legacy_unit(text):
    return bool(text) and ('php -S' in text or 'standalone-router.php' in text) and 'panel_web.py' not in text


def initial_config(old_unit_text):
    """The panel's reach after the move: the same as before it.

    A panel that answered on every address keeps answering on every address,
    now from a process that is not root. Narrowing it is R1's step, with the
    SSH check and the notice page, and is not done here as a side effect."""
    legacy = legacy_reach(old_unit_text) if is_legacy_unit(old_unit_text) else None
    if legacy is None:
        return dict(LOOPBACK_ONLY)
    ip, port = legacy
    loop = ipaddress.ip_address(ip).is_loopback
    return {'bind': ip, 'port': port,
            'allow_from': [] if loop else list(OPEN_TO_ALL),
            'hosts': ['localhost', '127.0.0.1'] if loop else [], 'tls': None}


def save_config(cfg, gid):
    write_file(CONFIG, json.dumps(cfg, indent=2) + '\n', 0o640, gid)


def python_bin():
    for c in ('/usr/bin/python3', '/usr/libexec/platform-python', shutil.which('python3') or ''):
        if c and os.access(c, os.X_OK):
            return c
    raise SystemExit('python3 not found')


def helper_unit(py, php, root=None):
    root = root or SG_ROOT
    return """[Unit]
Description=ServerScrub panel helper (root, local socket only)
After=network.target

[Service]
Type=simple
User=root
Environment="SG_ROOT={root}"
WorkingDirectory={root}
ExecStart={py} -I -S -B {root}/backend/daemon/panel_helper.py --php {php}
Restart=always
RestartSec=2
# Scans and updates started from the panel are this unit's children. Restarting
# the helper -- which every update does -- must not kill them.
KillMode=process

[Install]
WantedBy=multi-user.target
""".format(root=root, py=py, php=php)


def web_unit(py, root=None):
    root = root or WEB_ROOT
    return """[Unit]
Description=ServerScrub web panel (user {user}, no root)
After=network.target serverscrub-helper.service
Wants=serverscrub-helper.service

[Service]
Type=simple
User={user}
Group={user}
Environment="SG_ROOT={root}"
WorkingDirectory=/
ExecStart={py} -I -S -B {root}/panel_web.py
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
""".format(root=root, py=py, user=USER)


def sync_web_files(gid, src_root=None, dest=None):
    """Copy panel_web.py and frontend/ to WEB_ROOT, readable by the panel's group only.

    Built beside the old copy and swapped in, so a running panel never reads
    half of one version and half of another."""
    src_root = src_root or SG_ROOT
    dest = dest or WEB_ROOT
    new, old = dest + '.new', dest + '.old'
    for d in (new, old):
        if os.path.lexists(d):
            shutil.rmtree(d)
    os.makedirs(new)
    shutil.copytree(os.path.join(src_root, 'frontend'), os.path.join(new, 'frontend'), symlinks=False)
    shutil.copyfile(os.path.join(src_root, 'backend', 'daemon', 'panel_web.py'), os.path.join(new, 'panel_web.py'))
    for base, dirs, files in os.walk(new):
        os.chown(base, 0, gid)
        os.chmod(base, 0o750)
        for f in files:
            p = os.path.join(base, f)
            os.chown(p, 0, gid)
            os.chmod(p, 0o640)
    if os.path.lexists(dest):
        os.rename(dest, old)
    os.rename(new, dest)
    if os.path.lexists(old):
        shutil.rmtree(old)


# ── Is it answering? ──────────────────────────────────────────────────────────

def probe(cfg, timeout=2.0):
    """True when auth/status answers through web process, helper and PHP."""
    host = '127.0.0.1' if cfg['bind'] in ('0.0.0.0', '127.0.0.1') else ('::1' if cfg['bind'] == '::' else cfg['bind'])
    try:
        s = socket.create_connection((host, cfg['port']), timeout=timeout)
    except OSError:
        return False
    try:
        if cfg.get('tls'):
            ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s)
        s.settimeout(timeout)
        s.sendall(b'GET /backend/api/index.php?r=auth/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        data = b''
        while len(data) < 65536:
            chunk = s.recv(8192)
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError, socket.timeout):
        return False
    finally:
        s.close()
    head, _s, body = data.partition(b'\r\n\r\n')
    if not head.startswith(b'HTTP/1.1 200'):
        return False
    try:
        return json.loads(body.decode('utf-8')).get('success') is True
    except ValueError:
        return False


def main_pid_uid(unit):
    code, out = run(['systemctl', 'show', '-p', 'MainPID', '--value', unit])
    pid = out.strip()
    if code != 0 or not pid.isdigit() or pid == '0':
        return None
    try:
        with open('/proc/%s/status' % pid) as fh:
            for ln in fh:
                if ln.startswith('Uid:'):
                    return int(ln.split()[1])
    except OSError:
        return None
    return None


def answers(cfg, seconds=ANSWER_WITHIN, unit='serverscrub-web'):
    """Within `seconds`: the panel answers, and not from root. Else the reason."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if probe(cfg):
            uid = main_pid_uid(unit) if has_systemd() else None
            if uid == 0:
                return 'the web panel answered, but as root'
            return None
        time.sleep(0.5)
    return 'the panel did not answer within %d seconds' % seconds


# ── Moving ────────────────────────────────────────────────────────────────────

def in_web_service():
    """Is this process inside the old web service (an update started from the panel)?"""
    try:
        with open('/proc/self/cgroup') as fh:
            return 'serverscrub-web.service' in fh.read()
    except OSError:
        return False


def defer_switch(py):
    """Run the move in its own unit, once the update that started us has finished."""
    unit = 'serverscrub-panel-switch-%d' % int(time.time())
    code, out = run(['systemd-run', '--unit', unit, '--collect',
                     '--description', 'ServerScrub: move the panel after the update',
                     '--setenv', 'SG_ROOT=' + SG_ROOT,
                     py, '-I', '-S', '-B', os.path.abspath(__file__), 'switch', '--after-update'])
    if code != 0:
        record('postponed', 'could not start the move after the update: ' + out.strip()[:300])
        say('  The panel could not be moved after this update (%s).' % out.strip()[:200])
        say('  It keeps running as before. The next update tries again, or run: serverscrub panel switch')
        return False
    say('  The panel moves to its new service when this update has finished (%s).' % unit)
    return True


def wait_for_update(seconds=UPDATE_WAIT):
    """The update's own state file: 'success', 'failed', 'rolled_back', or 'running' at timeout."""
    f = os.environ.get('SG_STATE_DIR', '/var/lib/serverscrub') + '/update-state.json'
    end = time.monotonic() + seconds
    while True:
        st = (read_json(f, {}) or {}).get('status', '')
        if st != 'running' or time.monotonic() >= end:
            return st or 'unknown'
        time.sleep(2)


def switch_systemd(cfg, py, php, pw):
    """New units in, old one kept; started; checked; the old one back if it fails."""
    old = ''
    try:
        with open(WEB_UNIT) as fh:
            old = fh.read()
    except OSError:
        pass
    # The old root unit is a way back from the FIRST move only: from the panel
    # the owner had before this version, with the reach it had. Once the panel
    # has moved, putting it back would bring root onto a network port --
    # possibly a wider one than the owner has since chosen (panel close).
    first = is_legacy_unit(old)
    if first:
        write_file(PREV_UNIT, old, 0o600)
    elif os.path.exists(PREV_UNIT):
        os.unlink(PREV_UNIT)
    had_helper = os.path.exists(HELPER_UNIT)
    write_file(HELPER_UNIT, helper_unit(py, php))
    write_file(WEB_UNIT, web_unit(py))
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', 'serverscrub-helper', 'serverscrub-web'])
    run(['systemctl', 'restart', 'serverscrub-helper'])
    run(['systemctl', 'restart', 'serverscrub-web'])
    why = answers(cfg)
    if why is None:
        if os.path.exists(PREV_UNIT):
            os.unlink(PREV_UNIT)
        record('ok', 'web panel as %s on %s:%d, root helper on %s' % (USER, cfg['bind'], cfg['port'], HELPER_SOCK))
        say('  Panel: %s on %s:%d, root helper behind %s' % (USER, cfg['bind'], cfg['port'], HELPER_SOCK))
        return True
    _, journal = run(['journalctl', '-u', 'serverscrub-web', '-u', 'serverscrub-helper', '-n', '20', '--no-pager'])
    prev = ''
    if first:
        try:
            with open(PREV_UNIT) as fh:
                prev = fh.read()
        except OSError:
            pass
    if not first:
        how = ('there was no previous panel service to put back' if not old else
               'the panel had already moved, so the old root panel was not put back')
        record('failed', '%s; %s: the non-root services stay installed and systemd keeps restarting them. %s'
               % (why, how, journal.strip()[-1500:]))
        say('  WARNING: the panel did not start after this update: %s.' % why)
        say('  The old root panel was not put back. See: journalctl -u serverscrub-web -u serverscrub-helper')
        return False
    if prev:
        write_file(WEB_UNIT, prev)
        run(['systemctl', 'stop', 'serverscrub-helper'])
        if not had_helper:
            run(['systemctl', 'disable', 'serverscrub-helper'])
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'restart', 'serverscrub-web'])
        back = 'the previous panel service was put back'
    else:
        back = 'there was no previous panel service to put back'
    record('rolled_back' if prev else 'failed', '%s; %s. %s' % (why, back, journal.strip()[-1500:]))
    say('  WARNING: the new panel did not start: %s.' % why)
    say('  %s. Details: %s/logs/panel-switch.json' % (back[0].upper() + back[1:], SG_ROOT))
    return False


def start_without_systemd(cfg, py, php):
    """No systemd: the helper as root, the web process dropping to its user at once."""
    for name in ('helper', 'web'):
        pidf = os.path.join(SG_ROOT, name + '.pid')
        pid = (open(pidf).read().strip() if os.path.exists(pidf) else '')
        if pid.isdigit():
            try:
                os.kill(int(pid), 15)
            except OSError:
                pass
    log = open(os.path.join(SG_ROOT, 'logs', 'web.log'), 'ab')
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'SG_ROOT': SG_ROOT}
    h = subprocess.Popen([py, '-I', '-S', '-B', SG_ROOT + '/backend/daemon/panel_helper.py', '--php', php],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env, start_new_session=True)
    time.sleep(1)
    w = subprocess.Popen([py, '-I', '-S', '-B', WEB_ROOT + '/panel_web.py', '--user', USER],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=dict(env, SG_ROOT=WEB_ROOT),
                         start_new_session=True)
    write_file(os.path.join(SG_ROOT, 'helper.pid'), str(h.pid))
    write_file(os.path.join(SG_ROOT, 'web.pid'), str(w.pid))
    why = answers(cfg, unit='')
    record('ok' if why is None else 'failed', why or 'started without systemd')
    say('  Panel started without systemd (web pid %d, helper pid %d)%s'
        % (w.pid, h.pid, '' if why is None else ': WARNING ' + why))
    return why is None


def switch(after_update=False):
    setup = read_json(SETUP, {}) or {}
    py, php = setup.get('python') or python_bin(), setup.get('php') or '/usr/bin/php'
    if after_update:
        st = wait_for_update()
        if st != 'success':
            record('postponed', 'the update ended as "%s"; the panel was not moved' % st)
            return 0
    pw = ensure_user()
    cfg = read_json(CONFIG)
    if not isinstance(cfg, dict):
        return 1
    if has_systemd():
        return 0 if switch_systemd(cfg, py, php, pw) else 1
    return 0 if start_without_systemd(cfg, py, php) else 1


def install(php):
    if os.geteuid() != 0:
        raise SystemExit('Run as root.')
    if not os.path.isabs(php) or not os.access(php, os.X_OK):
        raise SystemExit('PHP not found at %s' % php)
    py = python_bin()
    pw = ensure_user()
    os.makedirs(CONF_DIR, exist_ok=True)
    os.chown(os.path.dirname(CONF_DIR), 0, 0)
    os.chmod(os.path.dirname(CONF_DIR), 0o755)
    os.chown(CONF_DIR, 0, pw.pw_gid)
    os.chmod(CONF_DIR, 0o750)
    write_file(SETUP, json.dumps({'php': php, 'python': py}) + '\n', 0o600)
    sync_web_files(pw.pw_gid)
    for p in lock_private():
        say('  Made root-only: %s' % p)
    for p in ('database/serverscrub.db', 'database/session.key'):
        if readable_by(os.path.join(SG_ROOT, p), pw):
            raise SystemExit('%s would be readable by %s; refusing to continue' % (p, USER))
    old = ''
    try:
        with open(WEB_UNIT) as fh:
            old = fh.read()
    except OSError:
        pass
    if not os.path.exists(CONFIG):
        save_config(initial_config(old), pw.pw_gid)
    cfg = read_json(CONFIG)
    if has_systemd() and in_web_service() and is_legacy_unit(old):
        defer_switch(py)
        return 0
    rc = switch()
    if rc == 0 and cfg and cfg.get('bind') == '127.0.0.1':
        say('  The panel answers on this server only. From your computer:')
        say('    ssh -N -L %d:127.0.0.1:%d root@THIS-SERVER   then open http://localhost:%d'
            % (cfg['port'], cfg['port'], cfg['port']))
    return rc


# ── Opening it to another address ─────────────────────────────────────────────

def fingerprint(cert_path):
    with open(cert_path) as fh:
        der = ssl.PEM_cert_to_DER_cert(fh.read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def make_self_signed(dest_cert, dest_key):
    openssl = shutil.which('openssl')
    if not openssl:
        raise SystemExit('openssl is needed to make a certificate. Install it, or pass --cert and --key.')
    code, out = run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '825',
                     '-subj', '/CN=serverscrub-panel', '-keyout', dest_key, '-out', dest_cert])
    if code != 0:
        raise SystemExit('openssl could not make a certificate: ' + out.strip()[-300:])


def apply_config(cfg, gid):
    """Write, restart, check; the old settings back if the panel does not answer."""
    old = read_json(CONFIG)
    save_config(cfg, gid)
    if has_systemd():
        run(['systemctl', 'restart', 'serverscrub-web'])
    else:
        setup = read_json(SETUP, {}) or {}
        start_without_systemd(cfg, setup.get('python') or python_bin(), setup.get('php') or '/usr/bin/php')
    why = answers(cfg)
    if why is None:
        record('ok', 'panel on %s:%d (%s), reachable from %s' % (cfg['bind'], cfg['port'],
               'https' if cfg.get('tls') else 'http', ', '.join(cfg.get('allow_from') or []) or 'this server only'))
        return True
    record('failed', 'new panel settings did not answer (%s); previous settings restored' % why)
    if isinstance(old, dict):
        save_config(old, gid)
        if has_systemd():
            run(['systemctl', 'restart', 'serverscrub-web'])
    say('The panel did not answer with the new settings (%s); the previous settings are back.' % why)
    return False


def still_legacy():
    """Is the pre-4.41 root panel what is installed? Then settings here change nothing."""
    try:
        with open(WEB_UNIT) as fh:
            return is_legacy_unit(fh.read())
    except OSError:
        return False


def refuse_legacy():
    say('The panel has not moved off root yet, so this setting would change nothing that runs.')
    say('Move it first: serverscrub panel switch   (then see: serverscrub panel status)')
    return 1


def cmd_open(args):
    if still_legacy():
        return refuse_legacy()
    src = cert = key = None
    hours = OPEN_HOURS
    i = 0
    while i < len(args):
        a = args[i]
        if a in ('--from', '--cert', '--key', '--hours') and i + 1 < len(args):
            if a == '--from':
                src = args[i + 1]
            elif a == '--cert':
                cert = args[i + 1]
            elif a == '--key':
                key = args[i + 1]
            else:
                if not args[i + 1].isdigit() or not 0 < int(args[i + 1]) <= OPEN_HOURS_MAX:
                    say('--hours is a whole number from 1 to %d.' % OPEN_HOURS_MAX)
                    return 2
                hours = int(args[i + 1])
            i += 2
        else:
            say('Unknown argument: %s' % a)
            return 2
    if not src:
        say('serverscrub panel open needs --from ADDRESS: the address you will open the panel from.')
        say('For a phone or a changing address, a range works: --from 203.0.113.0/24')
        return 2
    try:
        net = ipaddress.ip_network(src, strict=False)
    except ValueError:
        say('Not an address or a range: %s' % src)
        return 2
    if net.prefixlen < WIDEST[net.version] or net.is_loopback or net.is_unspecified:
        say('That is wider than one owner: at most a /%d (IPv4) or /%d (IPv6).' % (WIDEST[4], WIDEST[6]))
        say('For every address, use the SSH tunnel instead: serverscrub panel')
        return 2
    nets = [str(net)]
    if bool(cert) != bool(key):
        say('--cert and --key go together.')
        return 2
    pw = ensure_user()
    tls_dir = CONF_DIR + '/tls'
    os.makedirs(tls_dir, exist_ok=True)
    os.chown(tls_dir, 0, pw.pw_gid)
    os.chmod(tls_dir, 0o750)
    dc, dk = tls_dir + '/panel.crt', tls_dir + '/panel.key'
    if cert:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
            ctx.load_cert_chain(cert, key)
        except (OSError, ssl.SSLError) as e:
            say('That certificate and key do not load: %s' % e)
            return 2
        shutil.copyfile(cert, dc)
        shutil.copyfile(key, dk)
    elif not (os.path.exists(dc) and os.path.exists(dk)):
        make_self_signed(dc, dk)
    for f, m in ((dc, 0o644), (dk, 0o640)):
        os.chown(f, 0, pw.pw_gid)
        os.chmod(f, m)
    cfg = read_json(CONFIG) or dict(LOOPBACK_ONLY)
    until = int(time.time()) + hours * 3600
    cfg.update({'bind': '0.0.0.0', 'allow_from': nets, 'hosts': [],
                'tls': {'cert': dc, 'key': dk}, 'open_until': until})
    if not apply_config(cfg, pw.pw_gid):
        return 1
    say('The panel answers over HTTPS on port %d, to %s and to this server, until %s UTC.'
        % (cfg['port'], nets[0], time.strftime('%Y-%m-%d %H:%M', time.gmtime(until))))
    say('It closes by itself then. To close it now: serverscrub panel close')
    say('Certificate SHA-256 fingerprint (check it when the browser asks):')
    say('  ' + fingerprint(dc))
    say('Your firewall must also let %s reach port %d.' % (src, cfg['port']))
    return 0


def cmd_close():
    if still_legacy():
        return refuse_legacy()
    pw = ensure_user()
    cfg = read_json(CONFIG) or {}
    cfg.update(LOOPBACK_ONLY)
    cfg.pop('open_until', None)
    cfg['port'] = (read_json(CONFIG) or {}).get('port', PORT)
    if not apply_config(cfg, pw.pw_gid):
        return 1
    say('The panel answers on this server only. Use: ssh -N -L %d:127.0.0.1:%d root@THIS-SERVER'
        % (cfg['port'], cfg['port']))
    return 0


def listening(port):
    """[(address, user, program)] listening on the port, or None when that cannot be found out."""
    ss = shutil.which('ss') or ('/usr/sbin/ss' if os.path.exists('/usr/sbin/ss') else None)
    if not ss:
        return None
    code, out = run([ss, '-ltnpH', 'sport = :%d' % port])
    if code != 0:
        return None
    found = []
    for ln in out.splitlines():
        f = ln.split()
        if len(f) < 4:
            continue
        m = re.search(r'\("([^"]+)",pid=(\d+)', ln)
        user = '?'
        if m:
            try:
                with open('/proc/%s/status' % m.group(2)) as fh:
                    for sl in fh:
                        if sl.startswith('Uid:'):
                            uid = int(sl.split()[1])
                            user = pwd.getpwuid(uid).pw_name if pwd else str(uid)
            except (OSError, KeyError, ValueError):
                pass
        found.append((f[3], user, m.group(1) if m else '?'))
    return found


def describe(cfg, unit_text, listeners):
    """What is installed and what listens, from what IS there, not from the settings file."""
    port = cfg.get('port', PORT)
    if is_legacy_unit(unit_text):
        legacy = legacy_reach(unit_text) or ('?', port)
        say('Running:   the old root panel (php -S %s:%s, as root): the move to the non-root panel '
            'has not happened or failed' % legacy)
        loop = legacy[0] != '?' and ipaddress.ip_address(legacy[0]).is_loopback
        say('Reachable: %s' % ('this server only' if loop else 'every address'))
    else:
        reach = 'this server only' if cfg.get('bind') == '127.0.0.1' else \
            ('every address' if set(cfg.get('allow_from') or []) & set(OPEN_TO_ALL) else
             ', '.join(cfg.get('allow_from') or []) + ' and this server')
        say('Address:   %s:%s (%s)' % (cfg.get('bind'), port, 'https' if cfg.get('tls') else 'http'))
        say('Reachable: %s (from the settings)' % reach)
    if listeners is None:
        say('Listening: could not be checked (no ss command)')
    elif not listeners:
        say('Listening: nothing is listening on port %s' % port)
    else:
        for addr, user, prog in listeners:
            say('Listening: %s as %s (%s)' % (addr, user, prog))
            if user == 'root':
                say('WARNING:   a root process holds the panel port')


def cmd_status():
    cfg = read_json(CONFIG)
    if not isinstance(cfg, dict):
        cfg = dict(LOOPBACK_ONLY)
        say('No settings for the non-root panel yet (%s).' % CONFIG)
    try:
        with open(WEB_UNIT) as fh:
            unit = fh.read()
    except OSError:
        unit = ''
    describe(cfg, unit, listening(cfg.get('port', PORT)))
    if cfg.get('open_until') and not is_legacy_unit(unit):
        say('Closes:    %s UTC' % time.strftime('%Y-%m-%d %H:%M', time.gmtime(int(cfg['open_until']))))
    if cfg.get('tls') and not is_legacy_unit(unit):
        try:
            say('Certificate SHA-256: %s' % fingerprint(cfg['tls']['cert']))
        except (OSError, ValueError):
            say('Certificate: cannot be read (%s)' % cfg['tls']['cert'])
    if has_systemd():
        for u in ('serverscrub-web', 'serverscrub-helper'):
            uid = main_pid_uid(u)
            name = (pwd.getpwuid(uid).pw_name if pwd else str(uid)) if uid is not None else 'not running'
            say('%-19s %s' % (u + ':', name))
    last = read_json(os.path.join(SG_ROOT, 'logs', 'panel-switch.json'))
    if isinstance(last, dict):
        say('Last change: %s (%s)' % (last.get('result'), str(last.get('detail', ''))[:200]))
    say('From your computer: ssh -N -L %s:127.0.0.1:%s root@THIS-SERVER   then http://localhost:%s'
        % (cfg.get('port'), cfg.get('port'), cfg.get('port')))
    return 0


def main(argv):
    if len(argv) < 2:
        say(__doc__.split('\n\n')[1])
        return 2
    cmd, args = argv[1], argv[2:]
    if os.geteuid() != 0:
        say('Run as root.')
        return 1
    if cmd == 'install':
        if len(args) != 2 or args[0] != '--php':
            say('usage: panel_setup.py install --php PATH')
            return 2
        return install(args[1])
    if cmd == 'switch':
        return switch(after_update='--after-update' in args)
    if cmd == 'status':
        return cmd_status()
    if cmd == 'open':
        return cmd_open(args)
    if cmd == 'close':
        return cmd_close()
    say('Unknown command: %s' % cmd)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
