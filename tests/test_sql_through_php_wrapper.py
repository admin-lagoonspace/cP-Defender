#!/usr/bin/env python3
"""Finding 32 (Shakaal 2, 4.41.3 early test): on cPanel, uninstall lost the
list of original paths.

SERV-124 made install.sh and uninstall.sh read the database through PHP
instead of the sqlite3 command, with `php -r '<multi-line script>'`. On cPanel
`php` on PATH is often the ea_php_cli Perl wrapper, which dies on any argument
containing a newline -- install.sh's own comment says so. Through it uninstall
printed "The database could not be read, so no list of original paths was
written; 2 files are in quarantine" about a database that was readable. That
list is the only way to put back a false positive after uninstall. install.sh
failed the same way, silently: the quarantine_dir check and the containment
count were skipped.

Now the script goes in on stdin and the PHP is one that answered "cli". This
runs each script's own _sg_sql through a stand-in wrapper that exits 1 on a
newline argument, as the Perl one does.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


def func(src, name):
    m = re.search(r'^%s\(\) \{.*?^\}\n' % re.escape(name), src, re.S | re.M)
    return m.group(0) if m else ''


SRC = {}
for script in ('install.sh', 'uninstall.sh'):
    with open(os.path.join(REPO, script), encoding='utf-8') as fh:
        SRC[script] = fh.read()
    body = func(SRC[script], '_sg_sql')
    ok(body != '', '%s defines _sg_sql()' % script)
    ok(not re.search(r"-r '\s*\n", body),
       '%s: _sg_sql passes no multi-line script as an argument' % script)

php = shutil.which('php')
bash = shutil.which('bash')
real_cli = False
if php and bash and os.name == 'posix':
    pr = subprocess.run([php, '-r', 'echo PHP_SAPI, extension_loaded("pdo_sqlite") ? "+" : "-";'],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    real_cli = pr.stdout.decode() == 'cli+'
if not real_cli:
    print('  NOTE  the wrapper half needs Linux, bash and a CLI php with pdo_sqlite; it runs in docker')
    sys.exit(1 if _failed else 0)

tmp = tempfile.mkdtemp(prefix='sg-sqlwrap-')
db = os.path.join(tmp, 'serverscrub.db')
subprocess.run([php, '-r', '$d=new PDO("sqlite:".$argv[1]); $d->exec("CREATE TABLE settings (key TEXT, value TEXT)");'
                ' $d->exec("INSERT INTO settings VALUES (\'quarantine_dir\', \'/home/.serverscrub/quarantine\')");',
                db], check=True)

# cPanel's ea_php_cli wrapper, in the one respect that matters here.
wbin = os.path.join(tmp, 'bin')
os.makedirs(wbin)
with open(os.path.join(wbin, 'php'), 'w', newline='\n') as fh:
    fh.write('#!/bin/bash\nfor a in "$@"; do case "$a" in *$\'\\n\'*) echo "wrapper: bad argument" >&2; exit 1;; esac; done\n'
             'exec %s "$@"\n' % php)
os.chmod(os.path.join(wbin, 'php'), 0o755)
env = dict(os.environ, PATH=wbin + ':' + os.environ.get('PATH', ''))

sql = "SELECT value FROM settings WHERE key='quarantine_dir';"
for script in ('install.sh', 'uninstall.sh'):
    pre = func(SRC[script], '_sg_find_php') if script == 'install.sh' else ''
    code = pre + func(SRC[script], '_sg_sql') + '_sg_sql "$1" "$2"\n'
    pr = subprocess.run([bash, '-c', code, 'x', db, sql], stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, env=env, timeout=60)
    out = pr.stdout.decode().strip()
    ok(pr.returncode == 0 and out == '/home/.serverscrub/quarantine',
       '%s READS THE DATABASE THROUGH THE WRAPPER (got rc=%d %r %s)'
       % (script, pr.returncode, out, pr.stderr.decode().strip()[:80]))
    pr = subprocess.run([bash, '-c', code, 'x', os.path.join(tmp, 'none.db'), sql],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60)
    ok(pr.returncode == 3, '%s: a missing database is still status 3, not an empty answer' % script)
    pr = subprocess.run([bash, '-c', code, 'x', db, 'SELECT nope FROM nothing'],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60)
    ok(pr.returncode == 3, '%s: a query that fails is status 3, never read as "no rows"' % script)

shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if _failed else 0)
