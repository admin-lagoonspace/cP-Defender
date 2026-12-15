#!/usr/bin/env python3
"""The daemon's fallback containment must not move a site's .htaccess.

When the PHP policy cannot be reached the daemon falls back to a plain move.
For .htaccess that takes the site's rewrites, handler and access rules away on
the strength of a failed subprocess. It is left in place and logged; every
other file is still contained.
"""
import os
import sys
import logging
import sqlite3
import tempfile
import importlib.util


# monitor.py loads daemon/pathguard.py, which imports pwd: a Unix module the
# product needs and has (servers are Linux only). On a host without it this
# file cannot exercise anything. It says so on a NEEDS-LINUX line, which
# tests/run.php does not count as a pass, and scripts/preflight.py fails the
# run unless the Docker step ran this file and it passed there.
if importlib.util.find_spec('pwd') is None:
    print('NEEDS-LINUX needs Linux: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('sg_monitor_htaccess', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

logged = []


class Grab(logging.Handler):
    def emit(self, record):
        logged.append(record.getMessage())


mon.log.addHandler(Grab())
mon._php_binary = lambda: None          # the policy cannot be reached

tmp = tempfile.mkdtemp()
conn = sqlite3.connect(':memory:')
conn.row_factory = sqlite3.Row
conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
conn.execute('CREATE TABLE threats (id INTEGER PRIMARY KEY, status TEXT, '
             'action_taken TEXT, resolved_at INTEGER)')
conn.execute("INSERT INTO settings VALUES('auto_quarantine','1')")
conn.execute("INSERT INTO settings VALUES('quarantine_dir',?)", (tmp + '/q',))

names = ['.htaccess', '.HTACCESS', 'foo.htaccess', '.htaccess.php', '.htaccess.bak']
for tid, name in enumerate(names, 1):
    for fn in ('apply_policy', 'quarantine'):
        conn.execute("INSERT OR REPLACE INTO threats(id,status) VALUES(?,'active')", (tid,))
        path = '%s/%s%d/%s' % (tmp, fn, tid, name)
        os.makedirs(os.path.dirname(path))
        with open(path, 'w') as f:
            f.write('x')
        del logged[:]
        if fn == 'apply_policy':
            r = mon.apply_policy(conn, path, tid, 'critical')
        else:
            r = mon.quarantine(conn, path, tid)
        status = conn.execute('SELECT status FROM threats WHERE id=?', (tid,)).fetchone()[0]
        if name.lower() == '.htaccess':
            ok(os.path.isfile(path), '%s: %s is left in place' % (fn, name))
            ok(status == 'active', '%s: %s stays active' % (fn, name))
            ok(any('LEFT IN PLACE' in m and path in m for m in logged),
               '%s: %s is logged as left in place' % (fn, name))
            if fn == 'apply_policy':
                ok(r == 'flagged', 'apply_policy does not claim %s was quarantined' % name)
        else:
            ok(not os.path.exists(path), '%s: %s is contained as before' % (fn, name))

sys.exit(1 if _failed else 0)
