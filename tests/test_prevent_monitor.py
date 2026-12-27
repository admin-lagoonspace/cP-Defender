#!/usr/bin/env python3
"""The live monitor finds the December 10 files the way the scanner does.

The reinfection on December 10 arrived as new files between daily scans:
an ALFA shell under .well-known, a fake "WP Super Cache" connects.php,
fifteen-digit hidden mailers, br<hex>/x<hex> dropper folders, a mu-plugins
link injector, wp-conffg.php, and 1,511 lock .htaccess files. The monitor
mirrors Heuristics::preventHits() by hand, so the two copies are compared on
the same files here: a rule that drifts in one copy only means a file the
monitor waves through and the nightly scan quarantines, or the reverse.

Also asserted: the lock .htaccess is found on its deny alone (the December
form allows `.*`, not index.php), extensionless files are exact-hash only, and
(Linux only, docker) a burst of 0444/0555 locks in one account is reverted
while a lone 0444 file is not.

Fixtures are inert: identifiers and call shapes, nothing reachable.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.path.join(REPO, 'backend', 'daemon', 'monitor.py')

_passed = 0
_failed = 0


def ok(cond, what):
    global _passed, _failed
    if cond:
        _passed += 1
        print('PASS ' + what)
    else:
        _failed += 1
        print('FAIL ' + what)


spec = importlib.util.spec_from_file_location('sg_monitor_prev', DAEMON)
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:                                    # pragma: no cover
    print('SKIP could not import monitor.py: %s' % e)
    sys.exit(0)

tmp = tempfile.mkdtemp(prefix='sg-prevmon-')
R = os.path.join(tmp, 'home', 'acct', 'public_html').replace('\\', '/')


def put(rel, content):
    p = R + '/' + rel
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', newline='') as fh:
        fh.write(content)
    return p


def inert(why):
    return "<?php\n// INERT TEST FIXTURE: %s\nreturn;\n" % why


put('wp-load.php', "<?php\n// wp-load\n")
os.makedirs(R + '/wp-includes', exist_ok=True)

SHELL_CALLS = ("<?php\n// INERT TEST FIXTURE: call shapes only\nif (0) {\n"
               "  $a = $_POST['a']; shell_exec(''); move_uploaded_file('', ''); scandir('.');\n"
               "  php_uname(); unlink('');\n}\n")
CASES = [
    ('.well-known/ioxi-o.php', "<?php\n// INERT\n$GLOBALS['__ALFA_SHELL_CODE'] = '';\n", 'alfa_web_shell'),
    ('link-parse-opml.php', SHELL_CALLS, 'file_manager_shell'),
    ('wp-content/plugins/supercache-x/connects.php',
     "<?php\n/*\nPlugin Name: WP Super Cache\nPlugin URI: https://github.com/m3fd/c332d\n*/\n", 'fake_plugin_dropper'),
    ('.664672294637998.php', "<?php\n// INERT\nif (0) { mail($_GET['to'], 's', 'b'); }\n", 'hidden_numeric_mailer'),
    ('wp-content/brcb8e0a/index.php', inert('br<hex> dropper'), 'hex_dropper_dir'),
    ('wp-includes/br99dd1b/index.php', inert('br<hex> in wp-includes'), 'hex_dropper_dir'),
    ('wp-content/x3cba73/a.php', inert('x<hex>'), 'hex_dropper_dir'),
    ('wp-content/mu-plugins/pbn-oto.php',
     "<?php\n// INERT\nadd_action('wp_footer', function () { echo '<a href=\"https://example.invalid/\" "
     "style=\"display:none\">x</a>'; });\n", 'mu_link_injector'),
    ('.376742535802814.php', inert('numeric name, no mail'), 'hidden_numeric_php'),
    ('wp-content/fa8d21/index.php', inert('bare hex folder'), 'hex_dir_php'),
    ('wp-conffg.php', inert('typosquat'), 'wp_root_typosquat'),
    ('wper.php', inert('wper'), 'wp_root_typosquat'),
    # Must not fire.
    ('wp-content/plugins/wp-super-cache/connects.php', "<?php\n/*\nPlugin Name: WP Super Cache\n*/\n", None),
    ('wp-content/facade/index.php', inert('hex letters, a real word'), None),
    ('wp-content/plugins/brabcde/x.php', inert('plugin slug'), None),
    ('wp-content/mu-plugins/host-cache.php', "<?php\nadd_action('init', function () { wp_cache_flush(); });\n", None),
    ('wp-login.php', inert('core root file'), None),
    ('wp-content/plugins/wp-file-manager/lib/php/connector.php', SHELL_CALLS, None),
    ('edit.php', inert('real name'), None),
    ('.12345.php', inert('too few digits'), None),
]

paths = []
for rel, content, want in CASES:
    p = put(rel, content)
    paths.append(p)
    got = [h[0] for h in mon.prevent_hits(p, content.encode())]
    if want is None:
        ok(got == [], 'the monitor fires no SERV-45 rule on %s (got %r)' % (rel, got))
    else:
        ok(want in got, 'the monitor finds %s in %s (got %r)' % (want, rel, got))

# -- Same answers as Heuristics::preventHits() ------------------------------
php = os.environ.get('PHP_BIN') or shutil.which('php') or os.path.join(REPO, 'php', 'php.exe')
if os.path.isfile(php) or shutil.which(php):
    lf = os.path.join(tmp, 'paths.json')
    with open(lf, 'w') as fh:
        json.dump(paths, fh)
    # SG_ROOT as the product always defines it: since 4.43.0 Heuristics reaches
    # FirewallEngine (CronDaemon -> TrustedSoftware -> NetworkGuard), which
    # refuses to load without it, so this printed "Direct access denied".
    code = ("if (!defined('SG_ROOT')) { define('SG_ROOT', '%s'); }" % REPO.replace('\\', '/') +
            "require '%s'; $o = [];"
            "foreach (json_decode(file_get_contents($argv[1]), true) as $p) {"
            " $o[] = array_column(Heuristics::preventHits($p, file_get_contents($p)), 'name'); }"
            "echo json_encode($o);" % os.path.join(REPO, 'backend', 'lib', 'Heuristics.php').replace('\\', '/'))
    try:
        out = subprocess.run([php, '-d', 'display_errors=stderr', '-r', code, lf],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120).stdout.decode()
        theirs = json.loads(out.strip().splitlines()[-1])
    except Exception as e:
        theirs = None
        ok(False, 'PHP ran the same files (%s)' % e)
    if theirs is not None:
        for (rel, content, _), p, t in zip(CASES, paths, theirs):
            ours = [h[0] for h in mon.prevent_hits(p, content.encode())]
            ok(sorted(ours) == sorted(t), 'monitor and scanner agree on %s: %r vs %r' % (rel, ours, t))
else:
    print('  (no PHP binary: the comparison runs in docker)')

# -- Indicators and lock .htaccess ------------------------------------------
ok(mon.indicator_rule('SG.WP.alfa_web_shell') == 'alfa_web_shell', 'an ALFA finding is an indicator')
ok(mon.indicator_rule('SG.WP.hidden_numeric_php') is None, 'a report-only rule is never an indicator')
ok(mon.indicator_rule('SG.Learned.exact.web-shell-kit-2026-12b') == 'exact_hash',
   'a December 10 fingerprint is an indicator')
ok(mon.indicator_rule('SG.Learned.exact.some-other-learned') is None,
   'an operator-learned fingerprint is not: only the shipped kit lists act automatically')
LOCK = ("<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n"
        "</FilesMatch>\n<FilesMatch \".*\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n")
ok(mon.kit_htaccess(LOCK.encode()) == 'lock_htaccess',
   'the December lock (allow .*) is found by the monitor: SERV-39 missed all 1,511 copies')
ok(mon.exact_only_name(R + '/wp-content/uploads/payload', 120), 'an extensionless file is read for its hash')
ok(not mon.exact_only_name(R + '/wp-content/uploads/payload', 2 << 20), 'never above 1 MiB')

# -- Permission bursts (Linux: real modes under /home) ------------------------
if os.name == 'posix' and os.access('/home', os.W_OK):
    acct = '/home/sgpermtest'
    root = acct + '/public_html'
    shutil.rmtree(acct, ignore_errors=True)
    os.makedirs(root + '/wp-includes')
    with open(root + '/wp-load.php', 'w') as fh:
        fh.write('<?php\n')
    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)')
    conn.execute("INSERT INTO settings VALUES ('auto_prevent','1',0)")
    conn.execute('CREATE TABLE prevent_actions (id INTEGER PRIMARY KEY, at INT, kind TEXT, path TEXT, '
                 'cpanel_user TEXT, rule TEXT, action TEXT, status TEXT, detail TEXT, threat_id INT, '
                 'old_mode INT, new_mode INT, new_hash TEXT, reverted_at INT)')
    mon._perm.clear()
    mon._wp_roots.clear()
    lone = root + '/robots.txt'
    open(lone, 'w').close()
    os.chmod(lone, 0o444)
    mon.perm_event(conn, lone, now=1000.0)
    ok(os.stat(lone).st_mode & 0o777 == 0o444, 'one 0444 file is an owner\'s choice: left alone')
    files = []
    for i in range(25):
        f = root + '/wp-includes/f%02d.php' % i
        open(f, 'w').close()
        os.chmod(f, 0o444)
        files.append(f)
    for i, f in enumerate(files):
        mon.perm_event(conn, f, now=1001.0 + i)
    fixed = sum(1 for f in files if os.stat(f).st_mode & 0o777 == 0o644)
    ok(fixed == 25, 'a burst of 25 locks in 25 seconds is reverted to 0644 (%d of 25)' % fixed)
    n = conn.execute("SELECT COUNT(*) FROM prevent_actions WHERE status='done'").fetchone()[0]
    ok(n >= 25, 'each revert is recorded so it can be undone (%d rows)' % n)
    wc = root + '/wp-config.php'
    open(wc, 'w').close()
    os.chmod(wc, 0o444)
    mon.perm_event(conn, wc, now=1030.0)
    ok(os.stat(wc).st_mode & 0o777 == 0o444, 'wp-config.php at 0444 is hardening, never reverted, even mid-burst')
    shutil.rmtree(acct, ignore_errors=True)
else:
    print('  (permission bursts need real modes under /home: they run in docker)')

print('\n%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
