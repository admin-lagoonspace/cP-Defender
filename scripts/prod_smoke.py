#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ServerScrub post-install smoke check (SERV-255 b). Read-only.

Run by the main session right after every production install, through
scripts/prod-smoke.sh (which holds the 5-minute hard limit). Each check prints
one line: PASS, FAIL, UNKNOWN or N/A. A check that could not run is UNKNOWN,
never PASS. Exit 1 on any FAIL, 2 on any UNKNOWN without a FAIL, else 0.

What it never does: write a file on the server, change a setting, restart a
service, send mail, or send attack or EICAR traffic. The Mail Shield check
hands the inspector a harmless message held in an anonymous memory file (no
name on any disk, gone when the process exits); clean mail makes no file.

Nothing about a particular server is in this file. Hosts, URLs and addresses
come from a conf file (--conf, default tests/private/prod-smoke.conf), one
"key = value" per line, keys repeatable:
    site = https://...          a site that must answer 200, 301 or 302
    whmcs = https://...         same, the billing system
    clientarea = https://...    same, its client area
    licence_url = https://...   licence server base (default: read from the install)
    mail_host = name            SMTP banner host (default 127.0.0.1)
    mail_port = 25              repeatable; 465 is implicit TLS
    own_ip = a.b.c.d            this server's addresses (never printed)
    owner_ips_file = path       one owner address per line (never printed)
    ss_dir = /usr/local/serverscrub
Python 3.6 (AlmaLinux 8's platform-python), standard library only.
"""
import calendar
import http.client
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

# Bounds. The sum stays well under the wrapper's 300 s limit.
T_SELFCHECK = 90        # test.sh
T_INSPECT = 50          # the inspector has its own 45 s overall limit
T_HTTP = 10             # per URL
T_SMTP = 10             # per port
MAX_URLS = 20           # per conf
WAF_WINDOW = 1800       # "the last 30 minutes"
WAF_ROWS = 20000        # refusals read at most
SCHED_MAX_AGE = 1200    # the scheduler runs every 15 min: 20 min without a run is a miss
CRON_BYTES = 262144     # /etc/cron.d read at most
LOG_TAIL = 65536        # cron.log read at most, from its end

# Paths and commands; tests point these at fixtures.
P = {
    'proc_loadavg': '/proc/loadavg',
    'proc': '/proc',
    'cron_d': '/etc/cron.d',
    'mailshield_etc': '/etc/serverscrub-mailshield',
    'mailshield_libexec': '/usr/local/libexec/serverscrub-mailshield',
    'exim_acls': '/usr/local/cpanel/etc/exim/acls',
    'sendlimit_unit': 'serverscrub-sendlimit',
    'sched_lock': '/tmp/serverscrub/scheduler.lock',
}
GETENT_GROUP = None     # tests: the text of `getent group`
RUN_AS = True           # tests: False = run the inspector as the current user
SELFCHECK_CMD = None    # tests: [python, fake_test.py]
NOW = None              # tests: fixed clock
MTA = None              # tests: 'postfix', a fake exim path, or '' for none
EXIM_IDS = None         # tests: ['user', 'group'] instead of asking exim

# Refusals that look like the server's own or the owner's traffic: a human judges.
GENUINE = [
    ('licence check', re.compile(r'/modules/servers/licensing/verify\.php', re.I)),
    ('wp-admin', re.compile(r'^/wp-admin/', re.I)),
    ('admin-ajax', re.compile(r'/admin-ajax\.php', re.I)),
    ('Elementor', re.compile(r'elementor', re.I)),
    ('WooCommerce', re.compile(r'(wc-ajax=|/wp-json/wc/|/wc-api/|woocommerce)', re.I)),
    ('WHMCS client area', re.compile(r'/clientarea\.php', re.I)),
]

SMOKE_MESSAGE = (b'From: ServerScrub smoke check <smoke@localhost.invalid>\r\n'
                 b'To: nobody@localhost.invalid\r\n'
                 b'Subject: ServerScrub smoke check\r\n'
                 b'Message-ID: <serverscrub-smoke@localhost.invalid>\r\n'
                 b'Content-Type: text/plain; charset=us-ascii\r\n\r\n'
                 b'A harmless message for the Mail Shield inspector. It is never sent.\r\n')


def now():
    return NOW if NOW is not None else int(time.time())


def read_conf(path):
    c = {}
    try:
        with open(path, 'r') as fh:
            for line in fh.read(65536).splitlines():
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                k, v = line.split('=', 1)
                c.setdefault(k.strip().lower(), []).append(v.strip())
    except (IOError, OSError):
        return None
    return c


def one(conf, k, default=''):
    v = conf.get(k) or []
    return v[0] if v else default


def run(cmd, timeout, stdin=None, **kw):
    """(rc, stdout) or (None, why). Never raises."""
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **kw)
        return p.returncode, p.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        return None, 'timed out after %d s' % timeout
    except (OSError, ValueError) as e:
        return None, 'could not run: %s' % e.__class__.__name__


# ── 1. the self-check ──────────────────────────────────────────────────────
def check_selfcheck(conf):
    d = one(conf, 'ss_dir', '/usr/local/serverscrub')
    cmd = SELFCHECK_CMD or ['bash', os.path.join(d, 'test.sh')]
    if not os.path.isfile(cmd[-1]):
        return 'UNKNOWN', 'no self-check at ' + cmd[-1]
    rc, out = run(cmd, T_SELFCHECK, stdin=b'')
    if rc is None:
        return 'UNKNOWN', 'self-check ' + out
    out = re.sub(r'\x1b\[[0-9;]*m', '', out)
    m = re.search(r'PASS:\s*(\d+)\s+FAIL:\s*(\d+)', out)
    if not m:
        return 'UNKNOWN', 'self-check printed no PASS/FAIL summary (exit %d)' % rc
    fails = [l.strip() for l in out.splitlines() if l.strip().startswith('[FAIL]')]
    if int(m.group(2)) > 0 or rc != 0:
        return 'FAIL', '%s failed: %s' % (m.group(2), '; '.join(fails[:3])[:300])
    return 'PASS', '%s passed, 0 failed' % m.group(1)


# ── 2. WAF refusals in the last 30 minutes ─────────────────────────────────
def _ips(conf):
    own = set(conf.get('own_ip') or [])
    owner = set()
    f = one(conf, 'owner_ips_file')
    if f:
        try:
            with open(f, 'r') as fh:
                owner = {l.strip() for l in fh.read(65536).splitlines() if l.strip() and not l.startswith('#')}
        except (IOError, OSError):
            pass
    return own, owner


def check_waf(conf):
    db = os.path.join(one(conf, 'ss_dir', '/usr/local/serverscrub'), 'database', 'serverscrub.db')
    if not os.path.isfile(db):
        return 'UNKNOWN', 'no database at ' + db
    try:
        c = sqlite3.connect('file:%s?mode=ro' % db, uri=True, timeout=5)
        rows = c.execute('SELECT rule_id, method, uri, ip_address FROM waf_events '
                         "WHERE action = 'block' AND timestamp >= ? ORDER BY id DESC LIMIT ?",
                         (now() - WAF_WINDOW, WAF_ROWS)).fetchall()
        c.close()
    except sqlite3.Error as e:
        return 'UNKNOWN', 'could not read the WAF events: ' + str(e)[:120]
    own, owner = _ips(conf)
    rules, paths, flagged, reasons = {}, {}, [], {}
    for rule, method, uri, ip in rows:
        path = (uri or '').split('?', 1)[0][:80]
        rules[rule] = rules.get(rule, 0) + 1
        paths[path] = paths.get(path, 0) + 1
        why = []
        if ip in owner:
            why.append('owner IP')
        if ip in own:
            why.append("server's own IP")
        if (method or '').upper() == 'PURGE' and ip in own:
            why.append('cache PURGE')
        for name, rx in GENUINE:
            if rx.search(uri or ''):
                why.append(name)
                break
        for r in why:
            reasons[r] = reasons.get(r, 0) + 1
        if why:
            who = 'owner IP' if ip in owner else ("own IP" if ip in own else (ip or '-'))
            flagged.append('%s %s %s rule %s (%s)' % (who, method or '-', path, rule, ', '.join(why)))
    top = lambda d: ', '.join('%s x%d' % (k, n) for k, n in sorted(d.items(), key=lambda x: -x[1])[:5])
    detail = '%d refused in 30 min%s' % (len(rows), ('; rules: %s; paths: %s' % (top(rules), top(paths))) if rows else '')
    if flagged:
        return 'FAIL', '%s; %d look genuine, a human must judge (%s): %s' % (
            detail, len(flagged), ', '.join('%s x%d' % kv for kv in sorted(reasons.items())), ' | '.join(flagged[:5]))
    return 'PASS', detail + '; none look genuine'


# ── 3. the Mail Shield inspector, as the MTA runs it ───────────────────────
def _mta():
    if MTA is not None:
        return MTA or None
    if os.path.isfile('/etc/postfix/main.cf') and not os.path.exists('/usr/sbin/exim'):
        return 'postfix'
    for e in ('/usr/sbin/exim', '/usr/local/sbin/exim'):
        if os.path.exists(e):
            return e
    return None


def _acl_python(inspector):
    """The python the installed ACL runs (bounded search), else None."""
    base = P['exim_acls']
    try:
        for d in sorted(os.listdir(base))[:50]:
            dd = os.path.join(base, d)
            if not os.path.isdir(dd):
                continue
            for f in sorted(os.listdir(dd))[:50]:
                try:
                    with open(os.path.join(dd, f), 'r') as fh:
                        m = re.search(r'\$\{run\{(\S+) -IS ' + re.escape(inspector), fh.read(262144))
                    if m:
                        return m.group(1)
                except (IOError, OSError, UnicodeDecodeError):
                    continue
    except OSError:
        pass
    return None


def _exim_groups(user, group):
    """exim_group plus every group listing exim_user as a member, as Exim's
    initgroups gives ${run} (SERV-251: on EL, exim reaches clamd's socket
    through such a group). Not the user's own primary group. '' if unreadable."""
    if GETENT_GROUP is not None:
        out = GETENT_GROUP
    else:
        rc, out = run(['getent', 'group'], 10)
        if rc != 0:
            return ''
    gids = []
    for line in out.splitlines()[:5000]:
        f = line.strip().split(':')
        if len(f) < 4:
            continue
        if f[0] == group or f[2] == group or user in [m.strip() for m in f[3].split(',')]:
            if f[2] not in gids:
                gids.append(f[2])
    if group.isdigit() and group not in gids:
        gids.append(group)
    return ','.join(gids)


def _exim_ids(exim):
    ids = []
    for k in ('exim_user', 'exim_group'):
        rc, out = run([exim, '-bP', k], 10)
        m = re.search(r'=\s*(\S+)', out or '') if rc == 0 else None
        if not m:
            return None
        ids.append(m.group(1))
    return ids


# The child: holds the message in an anonymous memory file (O_TMPFILE, never
# named, freed at exit) and hands its /proc path to the inspector, which opens
# it twice (parse, then clamd INSTREAM), as it does a spool file.
_CHILD = r'''
import os, subprocess, sys, tempfile
d = '/dev/shm' if os.path.isdir('/dev/shm') else None
fh = tempfile.TemporaryFile(dir=d)
fh.write(sys.stdin.buffer.read(65536)); fh.flush()
n = fh.fileno()
p = subprocess.run(sys.argv[1:] + ['--eml', '/proc/self/fd/%d' % n], stdout=subprocess.PIPE, pass_fds=(n,), timeout=48)
sys.stdout.write(p.stdout.decode('utf-8', 'replace'))
'''


def check_mailshield(conf):
    etc, lib = P['mailshield_etc'], P['mailshield_libexec']
    policy = os.path.join(etc, 'policy.json')
    inspector = os.path.join(lib, 'inspect.py')
    mta = _mta()
    if mta is None:
        return 'N/A', 'no Exim or Postfix on this server'
    if not os.path.isfile(policy) or not os.path.isfile(inspector):
        return 'N/A', 'Mail Shield is not set up (no policy.json or inspector)'
    try:
        with open(policy, 'r') as fh:
            if json.load(fh).get('enabled') is False:
                return 'N/A', 'Mail Shield is switched off'
    except (IOError, OSError, ValueError):
        return 'UNKNOWN', 'policy.json unreadable'
    if mta == 'postfix':
        # The milter imports the inspector in-process as its unit's user (root).
        python, user, group = '/usr/bin/python3', 'root', 'root'
    else:
        python = _acl_python(inspector) or ('/usr/libexec/platform-python' if os.path.exists('/usr/libexec/platform-python') else 'python3')
        ids = EXIM_IDS or _exim_ids(mta)
        if not ids:
            return 'UNKNOWN', 'exim -bP exim_user/exim_group gave no answer'
        user, group = ids
    cmd = [python, '-I', '-c', _CHILD, python, '-IS', inspector, '--policy', policy,
           '--id', 'smoke-check', '--sender', '-', '--auth', '-']
    if RUN_AS and os.name == 'posix':
        if not os.path.exists('/usr/bin/setpriv'):
            return 'UNKNOWN', 'setpriv missing: cannot run the inspector as ' + user
        grp = _exim_groups(user, group)
        cmd = ['/usr/bin/setpriv', '--reuid=' + user, '--regid=' + group,
               ('--groups=' + grp) if grp else '--clear-groups', '--'] + cmd
    rc, out = run(cmd, T_INSPECT, stdin=SMOKE_MESSAGE)
    if rc is None:
        return 'UNKNOWN', 'inspector ' + out
    m = re.search(r'\bscan=([^\s"]+)', out)   # the log value may end right after it
    if not m:
        return 'UNKNOWN', 'inspector printed no verdict: ' + out.strip()[:160]
    a = re.search(r'\ba="([^"]*)"', out)
    if m.group(1) != 'ok':
        return 'FAIL', 'inspector as %s:%s: scan=%s (a=%s)' % (user, group, m.group(1), a.group(1) if a else '?')
    return 'PASS', 'inspector as %s:%s: scan=ok, a=%s' % (user, group, a.group(1) if a else '?')


# ── 4. sites, WHMCS, client area, mail banners ─────────────────────────────
def http_status(url, method='GET', body=None):
    u = urlsplit(url)
    try:
        cls = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
        kw = {'timeout': T_HTTP}
        if u.scheme == 'https':
            kw['context'] = ssl.create_default_context()
        c = cls(u.hostname, u.port, **kw)
        path = (u.path or '/') + ('?' + u.query if u.query else '')
        hdr = {'User-Agent': 'ServerScrub-smoke/1'}
        if body is not None:
            hdr['Content-Type'] = 'application/x-www-form-urlencoded'
        c.request(method, path, body=body, headers=hdr)
        st = c.getresponse().status
        c.close()
        return st, ''
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
        return None, e.__class__.__name__


def check_urls(conf):
    urls = []
    for k in ('site', 'whmcs', 'clientarea'):
        urls += [(k, u) for u in conf.get(k) or []]
    if not urls:
        return 'UNKNOWN', 'no site, whmcs or clientarea in the conf'
    bad, good = [], 0
    for i, (k, u) in enumerate(urls[:MAX_URLS]):
        st, why = http_status(u)
        if st in (200, 301, 302):
            good += 1
        else:
            bad.append('%s #%d: %s' % (k, i + 1, st if st is not None else why))
    if bad:
        return 'FAIL', '%d of %d answer; %s' % (good, len(urls[:MAX_URLS]), '; '.join(bad[:5]))
    return 'PASS', '%d of %d answer 200/301/302' % (good, good)


def smtp_banner(host, port):
    try:
        s = socket.create_connection((host, port), timeout=T_SMTP)
        if port == 465:
            ctx = ssl.create_default_context()
            if re.match(r'^[0-9.:]+$', host):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE   # an address has no name to check; the banner is the point
            s = ctx.wrap_socket(s, server_hostname=host)
        s.settimeout(T_SMTP)
        b = s.recv(512).decode('ascii', 'replace')
        try:
            s.sendall(b'QUIT\r\n')
        except OSError:
            pass
        s.close()
        return b
    except (OSError, ssl.SSLError) as e:
        return 'error: ' + e.__class__.__name__


def check_mail(conf):
    if _mta() is None and not conf.get('mail_port'):
        return 'N/A', 'no mail server on this server'
    host = one(conf, 'mail_host', '127.0.0.1')
    ports = [int(p) for p in (conf.get('mail_port') or ['25', '465', '587']) if p.isdigit()][:5]
    bad = []
    for p in ports:
        b = smtp_banner(host, p)
        if not b.startswith('220'):
            bad.append('%d: %s' % (p, b.strip()[:60] or 'no banner'))
    if bad:
        return 'FAIL', 'SMTP banner missing on ' + '; '.join(bad)
    return 'PASS', 'SMTP 220 banner on ' + ', '.join(str(p) for p in ports)


# ── 5. the licence check ───────────────────────────────────────────────────
def licence_url(conf):
    u = one(conf, 'licence_url')
    if u:
        return u
    try:
        with open(os.path.join(one(conf, 'ss_dir', '/usr/local/serverscrub'), 'backend', 'lib', 'License.php'), 'r') as fh:
            m = re.search(r"const WHMCS_URL\s*=\s*'([^']+)'", fh.read(400000))
        return m.group(1) if m else ''
    except (IOError, OSError):
        return ''


def check_licence(conf):
    base = licence_url(conf)
    if not base:
        return 'UNKNOWN', 'licence server address not found'
    # No licence key is sent: the point is that the endpoint answers.
    st, why = http_status(base.rstrip('/') + '/modules/servers/licensing/verify.php', 'POST', 'check_token=smoke')
    if st == 200:
        return 'PASS', 'licence check POST answered 200'
    return 'FAIL', 'licence check POST: %s' % (st if st is not None else why)


# ── 6. load ────────────────────────────────────────────────────────────────
def check_load(conf):
    try:
        with open(P['proc_loadavg'], 'r') as fh:
            load = float(fh.read(200).split()[0])
    except (IOError, OSError, ValueError, IndexError):
        return 'UNKNOWN', 'no load average'
    try:
        n = len(os.sched_getaffinity(0))
    except AttributeError:
        n = os.cpu_count() or 0
    n = int(one(conf, 'nproc', str(n)) or n)
    if n <= 0:
        return 'UNKNOWN', 'no CPU count'
    return ('PASS' if load <= n else 'FAIL'), 'load %.2f, nproc %d' % (load, n)


# ── 7. the scheduler ───────────────────────────────────────────────────────
def _cron_running():
    try:
        for pid in os.listdir(P['proc']):
            if pid.isdigit():
                try:
                    with open(os.path.join(P['proc'], pid, 'comm'), 'r') as fh:
                        if fh.read(64).strip() in ('crond', 'cron'):
                            return True
                except (IOError, OSError):
                    continue
    except OSError:
        return None
    return False


def check_scheduler(conf):
    d = one(conf, 'ss_dir', '/usr/local/serverscrub')
    entry, left = False, CRON_BYTES
    try:
        for f in sorted(os.listdir(P['cron_d']))[:200]:
            try:
                with open(os.path.join(P['cron_d'], f), 'r') as fh:
                    t = fh.read(min(left, 65536))
                left -= len(t)
                if re.search(r'^[^#\n]*backend/cron/scheduler\.php', t, re.M):
                    entry = True
                    break
            except (IOError, OSError, UnicodeDecodeError):
                continue
    except OSError:
        return 'UNKNOWN', 'cannot read ' + P['cron_d']
    if not entry:
        return 'FAIL', 'no cron entry for the scheduler'
    cr = _cron_running()
    if cr is False:
        return 'FAIL', 'cron entry present, but no cron daemon running'
    # SERV-255 #15: judged on the last tick that RAN, not the last that started.
    # A tick that gets the lock writes its pid into scheduler.lock (so its
    # mtime moves); a tick that finds the lock held only opens it and logs
    # "skipped: another scheduler run is still going". license_flag_at is
    # written before the lock, so it moved on every skipped tick too.
    try:
        age = now() - int(os.stat(P['sched_lock']).st_mtime)
    except OSError:
        return 'UNKNOWN', 'no scheduler lock file: no record of a tick that ran'
    skipped, holder = 0, ''
    try:
        log = os.path.join(d, 'logs', 'cron.log')
        with open(log, 'rb') as fh:
            fh.seek(max(0, os.path.getsize(log) - LOG_TAIL))
            tail = fh.read(LOG_TAIL).decode('utf-8', 'replace')
        for m in re.finditer(r'^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\] skipped: another scheduler run is still going(?: \(pid (\d+)\))?', tail, re.M):
            t = calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S'))   # slog() writes UTC
            if t >= now() - age:
                skipped += 1
                holder = m.group(2) or holder
    except (IOError, OSError):
        pass
    held = ('; %d tick(s) since skipped on a held lock%s' % (skipped, ' (pid %s)' % holder if holder else '')) if skipped else ''
    if age > SCHED_MAX_AGE:
        return 'FAIL', 'last scheduler tick that ran jobs: %d min ago (it runs every 15)%s' % (age // 60, held)
    return 'PASS', 'last scheduler tick that ran jobs: %d min ago%s%s' % (age // 60, held, '' if cr else '; cron daemon not checked')


CHECKS = [('self-check', check_selfcheck), ('WAF refusals', check_waf), ('Mail Shield inspector', check_mailshield),
          ('sites', check_urls), ('mail', check_mail), ('licence check', check_licence),
          ('load', check_load), ('scheduler', check_scheduler)]


def main(argv):
    conf_path = 'tests/private/prod-smoke.conf'
    if '--conf' in argv and argv.index('--conf') + 1 < len(argv):
        conf_path = argv[argv.index('--conf') + 1]
    conf = read_conf(conf_path)
    if conf is None:
        print('UNKNOWN conf: cannot read ' + conf_path)
        return 2
    worst = 0
    for name, fn in CHECKS:
        try:
            st, detail = fn(conf)
        except Exception as e:      # a bug here is not a pass
            st, detail = 'UNKNOWN', 'check crashed: ' + e.__class__.__name__
        print('%-7s %s: %s' % (st, name, detail))
        sys.stdout.flush()
        worst = max(worst, {'FAIL': 2, 'UNKNOWN': 1}.get(st, 0))
    return {2: 1, 1: 2, 0: 0}[worst]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
