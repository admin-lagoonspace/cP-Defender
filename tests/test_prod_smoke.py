#!/usr/bin/env python3
"""scripts/prod_smoke.py: the post-install smoke check (SERV-255 b).

Why it exists: after an install, the only thing that told us prod was healthy
was someone clicking around. The check must be read-only, finish in minutes,
and above all never call something PASS that it could not see: every check
here is run once healthy (PASS) and once broken (FAIL or UNKNOWN), and a check
that cannot run must say UNKNOWN. The WAF part must surface refusals of our
own traffic (the licence check, admin-ajax, Elementor, the owner's address)
for a human, because a WAF that refuses its own licence check looks fine
everywhere else. All fixtures are local: 127.0.0.1 servers, temp files.
"""
import contextlib
import http.server
import io
import importlib.util
import os
import re
import socket
import sqlite3
import sys
import tempfile
import threading

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = 0


def ok(cond, what):
    global FAILS
    print(('PASS ' if cond else 'FAIL ') + what)
    if not cond:
        FAILS += 1


def load():
    spec = importlib.util.spec_from_file_location('prod_smoke', os.path.join(REPO, 'scripts', 'prod_smoke.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


S = load()
T = tempfile.mkdtemp(prefix='sg-smoke-')
NOW = 1767000000
S.NOW = NOW


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as fh:
        fh.write(text)
    return path


# ── fixture install: database with WAF events and the scheduler's flag ────
SS = os.path.join(T, 'ss')
os.makedirs(os.path.join(SS, 'database'))
DB = os.path.join(SS, 'database', 'serverscrub.db')
c = sqlite3.connect(DB)
c.executescript("CREATE TABLE waf_events (id INTEGER PRIMARY KEY, rule_id TEXT, method TEXT, uri TEXT, "
                "ip_address TEXT, action TEXT, timestamp INTEGER);"
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);")
c.commit()
c.close()


def waf(rows, flag_at=None):
    c = sqlite3.connect(DB)
    c.execute('DELETE FROM waf_events')
    c.executemany('INSERT INTO waf_events (rule_id, method, uri, ip_address, action, timestamp) VALUES (?,?,?,?,?,?)', rows)
    if flag_at is not None:
        c.execute("INSERT OR REPLACE INTO settings VALUES ('license_flag_at', ?)", (str(flag_at),))
    c.commit()
    c.close()


OWNERS = w(os.path.join(T, 'owner-ips.txt'), '198.51.100.7\n')
conf = {'ss_dir': [SS], 'own_ip': ['192.0.2.10'], 'owner_ips_file': [OWNERS]}

# ── 2. WAF ─────────────────────────────────────────────────────────────────
waf([('930120', 'GET', '/etc/passwd', '203.0.113.5', 'block', NOW - 60),
     ('930120', 'GET', '/x.php?a=1', '203.0.113.6', 'block', NOW - 120),
     ('941100', 'GET', '/old', '203.0.113.7', 'block', NOW - 4000),          # outside 30 min
     ('941100', 'GET', '/wp-admin/admin-ajax.php', '203.0.113.8', 'detect', NOW - 30)])  # not a refusal
st, d = S.check_waf(conf)
ok(st == 'PASS' and d.startswith('2 refused'), 'WAF: two attacker refusals in 30 min, none of ours, is a PASS with the count (%s)' % d)
ok('930120 x2' in d and '/etc/passwd' in d, 'WAF: top rules and paths are listed')
ok('a=1' not in d, 'WAF: paths are printed without their query string')

waf([('949110', 'POST', '/modules/servers/licensing/verify.php', '192.0.2.10', 'block', NOW - 60),
     ('949110', 'PURGE', '/', '192.0.2.10', 'block', NOW - 60),
     ('942100', 'POST', '/wp-admin/admin-ajax.php?action=elementor_ajax', '203.0.113.9', 'block', NOW - 60),
     ('942100', 'GET', '/shop/?wc-ajax=get_refreshed_fragments', '203.0.113.9', 'block', NOW - 60),
     ('942100', 'GET', '/clientarea.php', '203.0.113.9', 'block', NOW - 60),
     ('930120', 'GET', '/index.php', '198.51.100.7', 'block', NOW - 60),
     ('930120', 'GET', '/etc/passwd', '203.0.113.5', 'block', NOW - 60)])
st, d = S.check_waf(conf)
ok(st == 'FAIL' and '6 look genuine' in d, 'WAF: our own licence check, PURGE, admin-ajax, WooCommerce, client area and the owner are flagged for a human (%s)' % d[:160])
ok('cache PURGE' in d and 'licence check' in d, 'WAF: the reason is named: cache PURGE from our own address, the licence check')
ok('198.51.100.7' not in d and '192.0.2.10' not in d, 'WAF: owner and server addresses are never printed, only labelled')

os.rename(DB, DB + '.x')
st, d = S.check_waf(conf)
ok(st == 'UNKNOWN', 'WAF: no database means UNKNOWN, never PASS (%s)' % st)
os.rename(DB + '.x', DB)

# ── 7. scheduler ───────────────────────────────────────────────────────────
S.P['cron_d'] = os.path.join(T, 'cron.d')
S.P['proc'] = os.path.join(T, 'proc')
w(os.path.join(T, 'proc', '1', 'comm'), 'systemd\n')
w(os.path.join(T, 'proc', '812', 'comm'), 'crond\n')
w(os.path.join(S.P['cron_d'], 'serverscrub'), '*/15 * * * * root php %s/backend/cron/scheduler.php >> /x 2>&1\n' % SS)
LOCK = os.path.join(T, 'scheduler.lock')
S.P['sched_lock'] = LOCK
CRONLOG = os.path.join(SS, 'logs', 'cron.log')


def tick_ran(ago):
    """A tick that got the lock writes its pid there: the file's mtime is that tick."""
    w(LOCK, '4242')
    os.utime(LOCK, (NOW - ago, NOW - ago))


def utc(ago):
    import time as _t
    return _t.strftime('%Y-%m-%dT%H:%M:%SZ', _t.gmtime(NOW - ago))


tick_ran(300)
w(CRONLOG, '')
waf([], flag_at=NOW - 60)
st, d = S.check_scheduler(conf)
ok(st == 'PASS' and '5 min ago' in d, 'scheduler: cron entry, crond running and a tick that ran 5 min ago is a PASS (%s)' % d)

# Shakaal #15: with scheduler.lock held, every tick logs "skipped" and exits,
# but license_flag_at is written before the lock, so it said "0 min ago".
tick_ran(3600)
waf([], flag_at=NOW - 30)
w(CRONLOG, ''.join('[%s] skipped: another scheduler run is still going (pid 777) — declining to run everything twice\n' % utc(a)
                   for a in (2700, 1800, 900, 30)))
st, d = S.check_scheduler(conf)
ok(st == 'FAIL' and '60 min ago' in d, 'scheduler: ticks skipping on a held lock for an hour are a FAIL, though a tick started 30 s ago (%s)' % d)
ok('4 tick(s) since skipped on a held lock (pid 777)' in d, 'scheduler: and the FAIL says the ticks are skipping on a held lock, and who holds it')
tick_ran(600)
w(CRONLOG, '[%s] skipped: another scheduler run is still going (pid 777) — x\n' % utc(60))
st, d = S.check_scheduler(conf)
ok(st == 'PASS' and '1 tick(s) since skipped' in d, 'scheduler: one skipped tick after a real one 10 min ago is still a PASS, and is mentioned (%s)' % d)
os.remove(LOCK)
ok(S.check_scheduler(conf)[0] == 'UNKNOWN', 'scheduler: no lock file is no record of a tick that ran: UNKNOWN')
tick_ran(300)
os.remove(os.path.join(T, 'proc', '812', 'comm'))
st, d = S.check_scheduler(conf)
ok(st == 'FAIL' and 'no cron daemon' in d, 'scheduler: an entry with no cron daemon running is a FAIL')
w(os.path.join(T, 'proc', '812', 'comm'), 'crond\n')
w(os.path.join(S.P['cron_d'], 'serverscrub'), '# */15 * * * * root php %s/backend/cron/scheduler.php\n' % SS)
st, d = S.check_scheduler(conf)
ok(st == 'FAIL' and 'no cron entry' in d, 'scheduler: a commented-out entry is no entry')

# ── 6. load ────────────────────────────────────────────────────────────────
S.P['proc_loadavg'] = w(os.path.join(T, 'loadavg'), '1.50 1.20 1.00 2/300 999\n')
ok(S.check_load(dict(conf, nproc=['4']))[0] == 'PASS', 'load: 1.5 on 4 CPUs is a PASS')
w(S.P['proc_loadavg'], '9.00 8.00 7.00 2/300 999\n')
ok(S.check_load(dict(conf, nproc=['4']))[0] == 'FAIL', 'load: 9 on 4 CPUs is a FAIL')
S.P['proc_loadavg'] = os.path.join(T, 'missing')
ok(S.check_load(conf)[0] == 'UNKNOWN', 'load: no /proc/loadavg is UNKNOWN')

# ── 1. self-check ──────────────────────────────────────────────────────────
good = w(os.path.join(T, 'sc-good.py'), "print('  \\x1b[0;32m[PASS]\\x1b[0m db')\nprint('  PASS: 41   FAIL: 0   WARN: 2')\n")
bad = w(os.path.join(T, 'sc-bad.py'), "import sys\nprint('  [FAIL] Table missing: scan_jobs')\nprint('  PASS: 40   FAIL: 1   WARN: 0')\nsys.exit(1)\n")
mute = w(os.path.join(T, 'sc-mute.py'), "pass\n")
S.SELFCHECK_CMD = [sys.executable, good]
ok(S.check_selfcheck(conf)[0] == 'PASS', 'self-check: FAIL 0 is a PASS')
S.SELFCHECK_CMD = [sys.executable, bad]
st, d = S.check_selfcheck(conf)
ok(st == 'FAIL' and 'scan_jobs' in d, 'self-check: a failing line is a FAIL and is named (%s)' % d)
S.SELFCHECK_CMD = [sys.executable, mute]
ok(S.check_selfcheck(conf)[0] == 'UNKNOWN', 'self-check: no summary printed is UNKNOWN, not PASS')
S.SELFCHECK_CMD = [sys.executable, os.path.join(T, 'nope.py')]
ok(S.check_selfcheck(conf)[0] == 'UNKNOWN', 'self-check: missing is UNKNOWN')


# ── 4/5. HTTP: sites, licence check; SMTP banners ──────────────────────────
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _answer(self):
        code = 500 if self.path.startswith('/broken') else (302 if self.path.startswith('/login') else 200)
        if self.command == 'POST':
            n = int(self.headers.get('Content-Length') or 0)
            body = self.rfile.read(n).decode()
            H.posted.append(body)
            code = 200 if self.path == '/modules/servers/licensing/verify.php' else 404
        self.send_response(code)
        self.send_header('Content-Length', '0')
        self.end_headers()
    do_GET = _answer
    do_POST = _answer


H.posted = []
srv = http.server.HTTPServer(('127.0.0.1', 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = 'http://127.0.0.1:%d' % srv.server_address[1]

st, d = S.check_urls({'site': [base + '/', base + '/login'], 'whmcs': [base + '/'], 'clientarea': [base + '/clientarea.php']})
ok(st == 'PASS', 'sites: 200 and 302 answers are a PASS (%s)' % d)
st, d = S.check_urls({'site': [base + '/', base + '/broken']})
ok(st == 'FAIL' and '500' in d, 'sites: a 500 is a FAIL and the code is shown (%s)' % d)
st, d = S.check_urls({'site': ['http://127.0.0.1:1/']})
ok(st == 'FAIL', 'sites: a site that does not answer is a FAIL')
ok(S.check_urls({})[0] == 'UNKNOWN', 'sites: nothing configured is UNKNOWN, not PASS')

st, d = S.check_licence({'licence_url': [base]})
ok(st == 'PASS', 'licence: the verify.php POST answering 200 is a PASS (%s)' % d)
ok(H.posted and 'licensekey' not in H.posted[-1], 'licence: no licence key is sent by the smoke check')
ok(S.check_licence({'licence_url': [base + '/elsewhere']})[0] == 'FAIL', 'licence: a 404 is a FAIL')
w(os.path.join(SS, 'backend', 'lib', 'License.php'), "<?php class License { const WHMCS_URL = '%s'; }\n" % base)
ok(S.check_licence({'ss_dir': [SS]})[0] == 'PASS', 'licence: the address is read from the installed License.php when the conf has none')


def banner_server(text):
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    s.listen(5)

    def loop():
        while True:
            try:
                k, _ = s.accept()
            except OSError:
                return
            if text:
                k.sendall(text)
            k.close()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


p_ok = banner_server(b'220 mail ESMTP ready\r\n')
p_bad = banner_server(b'')
S.MTA = '/usr/sbin/exim'
st, d = S.check_mail({'mail_host': ['127.0.0.1'], 'mail_port': [str(p_ok)]})
ok(st == 'PASS', 'mail: a 220 banner is a PASS (%s)' % d)
st, d = S.check_mail({'mail_host': ['127.0.0.1'], 'mail_port': [str(p_ok), str(p_bad)]})
ok(st == 'FAIL' and str(p_bad) in d, 'mail: a port with no banner is a FAIL and is named')
S.MTA = ''
ok(S.check_mail({})[0] == 'N/A', 'mail: no mail server and nothing configured is N/A (plain Linux)')

# ── 3. Mail Shield inspector ───────────────────────────────────────────────
S.P['mailshield_etc'] = os.path.join(T, 'ms-etc')
S.P['mailshield_libexec'] = os.path.join(T, 'ms-lib')
S.P['exim_acls'] = os.path.join(T, 'acls')
S.MTA = ''
ok(S.check_mailshield(conf)[0] == 'N/A', 'Mail Shield: no Exim and no Postfix is N/A')
S.MTA = '/usr/sbin/exim'
ok(S.check_mailshield(conf)[0] == 'N/A', 'Mail Shield: not set up is N/A')
w(os.path.join(S.P['mailshield_etc'], 'policy.json'), '{"enabled": false}')
w(os.path.join(S.P['mailshield_libexec'], 'inspect.py'), 'x')
ok(S.check_mailshield(conf)[0] == 'N/A', 'Mail Shield: switched off is N/A, not PASS')
w(os.path.join(S.P['mailshield_etc'], 'policy.json'), '{"enabled": true}')
S.EXIM_IDS = None
S.MTA = os.path.join(T, 'no-exim')
ok(S.check_mailshield(conf)[0] == 'UNKNOWN', 'Mail Shield: exim -bP not answering is UNKNOWN')

# Shakaal #17: --clear-groups dropped exim's real groups; on EL exim reaches
# clamd's socket through group clamscan, so the probe said scan=down while
# real Exim scanned. The groups are exim_group plus every group listing
# exim_user (Exim's initgroups), never the user's own primary group.
S.GETENT_GROUP = 'root:x:0:\nexim:x:93:\nclamscan:x:983:clamd,exim\nmail:x:12:postfix\nnobody:x:65534:\n'
ok(S._exim_groups('exim', 'exim') == '93,983', 'groups: exim_group plus clamscan, which lists exim, as Exim gives ${run}')
ok(S._exim_groups('mailnull', 'mail') == '12', 'groups: on cPanel, mail only; mailnull is in no other list')
ok(S._exim_groups('exim', '93') == '93,983', 'groups: a numeric exim_group works too')
S.GETENT_GROUP = None
seen = []
real_run, real_exists = S.run, S.os.path.exists
S.run = lambda cmd, t, stdin=None, **kw: (seen.append(cmd), (0, 'log="v=1 scan=ok" a="deliver"'))[1] if cmd[0].endswith('setpriv') else ((0, 'clamscan:x:983:exim\nexim:x:93:\n') if cmd[0] == 'getent' else real_run(cmd, t, stdin, **kw))
S.os.path.exists = lambda p: True if p == '/usr/bin/setpriv' else real_exists(p)
S.RUN_AS, S.EXIM_IDS, keep_os = True, ['exim', 'exim'], S.os.name
w(os.path.join(S.P['mailshield_libexec'], 'inspect.py'), 'x')
st, d = S.check_mailshield(conf) if os.name == 'posix' else ('PASS', 'skipped off Linux')
ok(os.name != 'posix' or (seen and '--groups=983,93' in seen[-1] and '--clear-groups' not in seen[-1]),
   'groups: the inspector runs with --groups from getent, not --clear-groups (%s)' % (seen[-1][:5] if seen else '-'))
S.run, S.os.path.exists, S.RUN_AS, S.EXIM_IDS = real_run, real_exists, True, None

if os.name != 'posix':
    print('NEEDS-LINUX Mail Shield inspector run: the message is handed over as /proc/self/fd')
else:
    # The fake inspector opens --eml twice (parse, then clamd), as the real one does.
    insp = w(os.path.join(S.P['mailshield_libexec'], 'inspect.py'), r'''
import sys
a = sys.argv[1:]
e = a[a.index('--eml') + 1]
one = open(e, 'rb').read(); two = open(e, 'rb').read()
v = 'ok' if (one == two and b'smoke check' in one and open(sys.argv[0]).read().find('BRO' + 'KEN') < 0) else 'error'
print('a="deliver" hdr="" pfx="" log="v=1 id=smoke a=deliver dir=in scan=%s"' % v)
''')
    w(os.path.join(S.P['exim_acls'], 'ACL_EXISCAN_BLOCK', 'custom_begin_exiscan'),
      '  set acl_m_ssms = ${run{%s -IS %s --policy x' % (sys.executable, insp))
    S.RUN_AS = False
    S.EXIM_IDS = ['mailnull', 'mail']
    st, d = S.check_mailshield(conf)
    ok(st == 'PASS' and 'scan=ok' in d, 'Mail Shield: the inspector reads the message twice and says scan=ok: PASS (%s)' % d)
    ok('mailnull:mail' in d, "Mail Shield: the line says which uid/gid it ran as (exim's)")
    with open(insp, 'a') as fh:
        fh.write('# BROKEN\n')
    st, d = S.check_mailshield(conf)
    ok(st == 'FAIL' and 'scan=error' in d, 'Mail Shield: an inspector that cannot scan is a FAIL (%s)' % d)
    w(insp, 'print("nothing")\n')
    ok(S.check_mailshield(conf)[0] == 'UNKNOWN', 'Mail Shield: no verdict printed is UNKNOWN')
    ok(not [f for f in os.listdir(S.P['mailshield_libexec']) if f != 'inspect.py'], 'Mail Shield: the check leaves no file behind')

# ── whole run: exit codes ──────────────────────────────────────────────────
saved = S.CHECKS
S.CHECKS = [('a', lambda c: ('PASS', '')), ('b', lambda c: ('N/A', ''))]
cf = w(os.path.join(T, 'c.conf'), 'site = http://127.0.0.1/\n')


def quiet_main(argv):
    # The check's own PASS/FAIL lines must not reach the test runner, which reads them as ours.
    with contextlib.redirect_stdout(io.StringIO()):
        return S.main(argv)
ok(quiet_main(['--conf', cf]) == 0, 'exit 0 when everything passes or does not apply')
S.CHECKS = [('a', lambda c: ('PASS', '')), ('b', lambda c: ('UNKNOWN', ''))]
ok(quiet_main(['--conf', cf]) == 2, 'exit 2 on UNKNOWN: a check that could not run is not a pass')
S.CHECKS = [('a', lambda c: ('UNKNOWN', '')), ('b', lambda c: ('FAIL', ''))]
ok(quiet_main(['--conf', cf]) == 1, 'exit 1 on any FAIL')
S.CHECKS = [('a', lambda c: 1 / 0)]
ok(quiet_main(['--conf', cf]) == 2, 'a check that crashes is UNKNOWN, not PASS')
ok(quiet_main(['--conf', os.path.join(T, 'none.conf')]) == 2, 'no conf file is UNKNOWN')
S.CHECKS = saved
ok([n for n, _ in S.CHECKS] == ['self-check', 'WAF refusals', 'Mail Shield inspector', 'sites', 'mail',
                                 'licence check', 'load', 'scheduler'], 'all seven checks of the spec are run (mail split from sites)')

# ── public-safe and read-only, from the source ─────────────────────────────
src = open(os.path.join(REPO, 'scripts', 'prod_smoke.py')).read()
sh = open(os.path.join(REPO, 'scripts', 'prod-smoke.sh')).read()
ips = set(re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', src + sh)) - {'127.0.0.1'}
ok(not ips, 'public repo: no address in the scripts but 127.0.0.1 (%s)' % sorted(ips))
ok(not re.search(r'https?://(?!\.\.\.)[a-z0-9]', src + sh), 'public repo: no host name in the scripts; hosts come from the conf')
ok('set -euo pipefail' in sh and 'timeout --kill-after=10 300' in sh, 'the wrapper cannot abort silently and holds the 5-minute limit')
ok(not re.search(r"open\([^)]*'[wa]'|\.write\(|os\.(remove|unlink|rename|chmod)", src.split('_CHILD = ')[0] + src.split("'''", 2)[-1]),
   'read-only: the check itself opens nothing for writing and removes nothing')
ok("mode=ro" in src and src.count('sqlite3.connect(') == src.count('mode=ro'), 'read-only: every database open is mode=ro')

print('%d failure(s)' % FAILS)
sys.exit(1 if FAILS else 0)
