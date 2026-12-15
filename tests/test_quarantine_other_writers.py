#!/usr/bin/env python3
"""The two places outside PHP that put files in quarantine, or move it.

monitor.py quarantines by itself when the PHP policy cannot be reached. It
recorded no path and no time, and a second quarantine of the same finding on
one day overwrote the first copy.

install.sh moves an old quarantine off the root partition on every update that
finds one. Without rsync it copied the tree and then ran rm -rf on the source,
so anything quarantined between the two was deleted without ever having been
copied. With or without rsync it overwrote files already at the destination.
"""
import hashlib
import importlib.util
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


# monitor.py loads daemon/pathguard.py, which imports pwd: a Unix module the
# product needs and has (servers are Linux only). On a host without it this
# file cannot exercise anything. It says so on a NEEDS-LINUX line, which
# tests/run.php does not count as a pass, and scripts/preflight.py fails the
# run unless the Docker step ran this file and it passed there.
if importlib.util.find_spec('pwd') is None:
    print('NEEDS-LINUX needs Linux: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from _bash import find_bash  # noqa: E402

_failed = 0


def ok(cond, what):
    global _failed
    print(('PASS ' if cond else 'FAIL ') + what)
    if not cond:
        _failed += 1


def eq(expected, actual, what):
    ok(expected == actual, what if expected == actual
       else '%s - expected %r, got %r' % (what, expected, actual))


tmp = tempfile.mkdtemp(prefix='sgq-')
os.environ['SG_ROOT'] = tmp
spec = importlib.util.spec_from_file_location(
    'sg_monitor_q', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:
    print('FAIL monitor.py could not be imported - %s' % e)
    sys.exit(1)


def conn(new):
    c = sqlite3.connect(':memory:')
    c.row_factory = sqlite3.Row
    c.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
    c.execute("INSERT INTO settings VALUES ('quarantine_dir', ?)", (os.path.join(tmp, 'q'),))
    c.execute('CREATE TABLE threats (id INTEGER PRIMARY KEY, file_path TEXT, status TEXT, '
              'action_taken TEXT, resolved_at INTEGER'
              + (', quarantined_at INTEGER, quarantine_path TEXT, quarantine_expires_at INTEGER,'
                 ' quarantine_state TEXT, quarantine_note TEXT' if new else '') + ')')
    return c


def put(c, n, text='x'):
    p = os.path.join(tmp, 'site', 'm%d.php' % n)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as fh:
        fh.write(text)
    os.utime(p, (time.time() - 30 * 86400,) * 2)
    c.execute("INSERT OR REPLACE INTO threats (id, file_path, status) VALUES (?, ?, 'active')", (n, p))
    c.commit()
    return p


c = conn(True)
p = put(c, 1)
mon.quarantine(c, p, 1)
r = c.execute('SELECT * FROM threats WHERE id=1').fetchone()
eq('quarantined', r['status'], 'the monitor quarantines')
ok(r['quarantine_path'] and os.path.isfile(r['quarantine_path']), 'and records exactly where')
ok(isinstance(r['quarantined_at'], int) and abs(r['quarantined_at'] - time.time()) < 60,
   'and when, as a number, whatever the file mtime')
eq(None, r['quarantine_state'], 'leaving the deadline to the PHP policy')

first = r['quarantine_path'] or os.path.join(
    tmp, 'q', time.strftime('%Y-%m-%d'), 'm1.php_1.quarantine')
with open(p, 'w') as fh:
    fh.write('second')
mon.quarantine(c, p, 1)
held = sorted(open(os.path.join(os.path.dirname(first), f)).read()
              for f in os.listdir(os.path.dirname(first)) if f.startswith('m1.php_1.'))
eq(['second', 'x'], held, 'a file that comes back the same day does not overwrite the first copy')

p = put(c, 2)
mon.quarantine(c, p, 2)
eq('quarantined', c.execute('SELECT status FROM threats WHERE id=2').fetchone()[0],
   'a second finding is recorded too')
eq([], [f for f in os.listdir(os.path.dirname(p)) if f.startswith('m2.')],
   'and nothing is left where the file was')

c = conn(False)
p = put(c, 3)
mon.quarantine(c, p, 3)
eq('quarantined', c.execute('SELECT status FROM threats WHERE id=3').fetchone()[0],
   'and on a database no newer PHP has opened, it still records what it can')

# The restore needs the mode, owner and group. The monitor recorded none of
# them, so whatever it took came back with a guess.
c = conn(True)
for col in ('orig_uid', 'orig_gid', 'prev_mode'):
    c.execute('ALTER TABLE threats ADD COLUMN %s INTEGER' % col)
p = put(c, 4)
os.chmod(p, 0o640)
if os.name == 'posix' and os.geteuid() == 0:
    os.chown(p, 1501, 1502)
was = os.stat(p)
mon.quarantine(c, p, 4)
r = c.execute('SELECT * FROM threats WHERE id=4').fetchone()
eq((was.st_mode & 0o7777, was.st_uid, was.st_gid), (r['prev_mode'], r['orig_uid'], r['orig_gid']),
   'the monitor records mode, owner and group')
if os.name == 'posix':
    # The policy disabled the file, recorded its mode, and then timed out.
    p = put(c, 5)
    c.execute('UPDATE threats SET prev_mode=420 WHERE id=5')
    os.chmod(p, 0)
    mon.quarantine(c, p, 5)
    eq(420, c.execute('SELECT prev_mode FROM threats WHERE id=5').fetchone()[0],
       'and keeps the mode from before the file was disabled')

# The hash of what was taken, not of what was detected, and the real path.
for col in ('quarantine_hash', 'orig_real', 'restore_refused'):
    c.execute('ALTER TABLE threats ADD COLUMN %s TEXT' % col)
p = put(c, 6, 'edited since it was detected')
c.execute("UPDATE threats SET quarantine_hash='old', restore_refused='old' WHERE id=6")
where = os.path.realpath(p)
mon.quarantine(c, p, 6)
r = c.execute('SELECT * FROM threats WHERE id=6').fetchone()
eq(hashlib.sha256(b'edited since it was detected').hexdigest(), r['quarantine_hash'], 'the monitor records the hash of the bytes it took')
eq((where, None), (r['orig_real'], r['restore_refused']), 'and where the file really was')

# ── The upgrade step runs on an update ──────────────────────────────────────
# An update runs `install.sh --register-only`. The first placement was inside
# an `if ! $REGISTER_ONLY` block, which a real update showed by printing
# nothing. Any block that skips it is closed before the step, and the code copy
# comes first.
ins = open(os.path.join(REPO, 'install.sh'), encoding='utf-8').read().replace('\r\n', '\n')
step = ins.index(' quarantine reconcile ')
ok(ins.index('section "Initialising database"') < step, 'the records are dated after the code and database are in place')
guards = []
heredoc = None
for line in ins[:step].split('\n'):
    if heredoc:                                 # PHP and config, not shell
        if line.strip() == heredoc:
            heredoc = None
        continue
    m = re.search(r"<<-?\s*['\"]?([A-Za-z_]+)['\"]?", line)
    if m and not line.lstrip().startswith('#') and '<<<' not in line:
        heredoc = m.group(1)
    if re.match(r'if\b', line) and not re.search(r'\bfi\s*(#.*)?$', line):
        guards.append(line.strip())
    elif re.match(r'fi\b', line) and guards:
        guards.pop()
ok(not any('REGISTER_ONLY' in g for g in guards),
   'and not inside anything --register-only skips (%r)' % [g for g in guards if 'REGISTER_ONLY' in g])

# ── The installer's move ────────────────────────────────────────────────────
src = open(os.path.join(REPO, 'install.sh'), encoding='utf-8').read()
a = src.index('  if [[ -d "$_SG_QUAR_OLD" && "$_SG_OLD_DEV" != "$_SG_NEW_DEV" ]]; then')
b = src.index('  # Record the location so the app writes there')
block = src[a:b]
bash = find_bash()
bash = bash[0] if isinstance(bash, tuple) else bash
if not bash:
    print('FAIL no bash to run the installer block with')
    sys.exit(1)


def run(rsync, during='', clash=True):
    """Run the real block. `during` runs when the copy step first touches a file."""
    d = tempfile.mkdtemp(prefix='sgqi-', dir=tmp).replace('\\', '/')
    for rel, text in (('old/2026-01-01/a_1.quarantine', 'a'),
                      ('old/2026-01-01/clash_2.quarantine', 'old-copy'),
                      ('new/2026-01-01/clash_2.quarantine', 'new-copy'),
                      ('old/.serverscrub-quarantine', 'id')):
        if not clash and 'clash' in rel:
            continue
        os.makedirs(os.path.dirname(d + '/' + rel), exist_ok=True)
        with open(d + '/' + rel, 'w') as fh:
            fh.write(text)
    script = '''
set -euo pipefail
info(){ :; }; ok(){ echo "OK $*"; }; warn(){ echo "WARN $*"; }
command(){ if [[ "${2:-}" == rsync ]]; then %s; fi; builtin command "$@"; }
_SG_QUAR_OLD="%s/old"; _SG_QUAR_NEW="%s/new"; _SG_OLD_DEV=1; _SG_NEW_DEV=2
%s
%s
echo DONE
''' % ('builtin command -v rsync >/dev/null' if rsync else 'return 1', d, d,
       during.replace('DIRX', d), block)
    if rsync:
        script = script.replace('if [[ "${2:-}" == rsync ]]; then builtin command -v rsync >/dev/null; fi; ', '')
    r = subprocess.run([bash, '-c', script], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, universal_newlines=True)
    tree = {}
    for base, _, files in os.walk(d):
        for f in files:
            full = os.path.join(base, f)
            tree[os.path.relpath(full, d).replace('\\', '/')] = open(full).read()
    return r, tree


modes = [False] + ([True] if shutil.which('rsync') else [])
for rs in modes:
    w = 'with rsync' if rs else 'without rsync'
    r, t = run(rs)
    ok('DONE' in r.stdout, 'the installer block finishes ' + w + ('' if 'DONE' in r.stdout else ': ' + r.stdout))
    eq('a', t.get('new/2026-01-01/a_1.quarantine'), w + ': the file is moved')
    eq('new-copy', t.get('new/2026-01-01/clash_2.quarantine'),
       w + ': a file already at the destination is not overwritten')
    eq('old-copy', t.get('old/2026-01-01/clash_2.quarantine'),
       w + ': and the one it could not move is still there')
    ok('OK ' not in r.stdout and 'WARN ' in r.stdout,
       w + ': and the installer does not print [OK] for a move that left a file behind (%r)' % r.stdout)
    r, t = run(rs, clash=False)
    ok('OK ' in r.stdout and 'WARN ' not in r.stdout, w + ': a complete move does print [OK] (%r)' % r.stdout)

# ── [OK] only for work that was finished ────────────────────────────────────
# The real step, with the real CLI, against a quarantine that is not there.
a = ins.rindex('\nif [[', 0, ins.index('section "Quarantine records"')) + 1
block2 = ins[a:ins.index('\nfi\n', a) + 4]
php = os.environ.get('SG_TEST_PHP') or shutil.which('php')
if php and os.name != 'nt':
    d = tempfile.mkdtemp(prefix='sgqr-', dir=tmp)
    shutil.copytree(os.path.join(REPO, 'backend'), d + '/backend')
    os.makedirs(d + '/database')
    os.makedirs(d + '/q')

    def step_out():
        return subprocess.run([bash, '-c', 'set -o pipefail\nsection(){ :; }; ok(){ echo "OK $*"; }; '
                               'warn(){ echo "WARN $*"; }\nINSTALL_DIR=%s\nSG_PHP=%s\n%s' % (d, php, block2)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
    step_out()                                  # makes the database
    dbp = [os.path.join(d, 'database', x) for x in os.listdir(d + '/database') if x.endswith('.db')]
    ok(len(dbp) == 1, 'the step ran the real CLI (%r)' % dbp)
    c = sqlite3.connect(dbp[0])
    c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('quarantine_dir',?)", (d + '/q',))
    c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('quarantine_dir_id','')")
    c.commit()
    o = step_out()
    ok('OK ' in o and 'WARN ' not in o, 'a finished pass prints [OK] (%r)' % o)
    c.execute("INSERT INTO threats(file_path,threat_name,threat_type,severity,status) VALUES('/x/a.php','T','t','low','quarantined')")
    c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('quarantine_dir',?)", (d + '/q2',))
    c.commit()
    o = step_out()
    ok('Not finished' in o and 'OK ' not in o and 'WARN ' in o,
       'with the quarantine unavailable the installer warns, and prints no [OK] (%r)' % o)
else:
    print('SKIP the installer step needs php and Linux')

# Quarantined while the move is running: must survive somewhere.
r, t = run(False, '''
mv(){ command mv "$@"; [[ -e "DIRX/old/late_9.quarantine" || -e "DIRX/fired" ]] || { touch "DIRX/fired"; echo late > "DIRX/old/late_9.quarantine"; }; }
cp(){ command cp "$@"; [[ -e "DIRX/fired" ]] || { touch "DIRX/fired"; echo late > "DIRX/old/late_9.quarantine"; }; }
''')
ok('late\n' in (t.get('old/late_9.quarantine', ''), t.get('new/late_9.quarantine', '')),
   'a file quarantined while the installer is moving is not deleted uncopied')

shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if _failed else 0)
