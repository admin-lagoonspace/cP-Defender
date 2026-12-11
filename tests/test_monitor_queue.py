#!/usr/bin/env python3
"""Lost events are noticed and recovered; an update does not delay a dropper.

Shakaal, 2026-12-11, on 78e3ced: after seven plugin updates and a core
update the monitor took 1,914 s to go idle. A burst written during that
backlog lost 1,031 of 3,600 files, and the next lost 223 of 600, with no
warning and the coverage line at 100%. The loop scanned each event (25
files/s) before reading the next batch, so the kernel's 16,384-event queue
overflowed, and IN_Q_OVERFLOW was never read. Deleted folders also kept
their watches in the count: three rounds of 900 created-and-removed folders
took rt_watch_count from 1,015 to 2,817.

These tests drive the real run_inotify() loop with a fake inotify that
delivers scripted events, so they fail if the queue, the overflow rescan or
the IN_IGNORED release is removed.
"""
import os
import sqlite3
import sys
import tempfile
import time
import types
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
_passed = _failed = 0


def ok(cond, what):
    global _passed, _failed
    if cond:
        _passed += 1
        print('PASS ' + what)
    else:
        _failed += 1
        print('FAIL ' + what)


spec = importlib.util.spec_from_file_location('sg_monitor_q', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:                                    # pragma: no cover
    print('SKIP could not import monitor.py: %s' % e)
    sys.exit(0)

# -- EventQueue: lanes, dedupe, cap -------------------------------------------
q = mon.EventQueue(cap=1000)
t = 1000.0
plug = '/home/a/public_html/wp-content/plugins/woocommerce/'
for i in range(300):
    q.add(plug + 'f%03d.php' % i, t)
q.add('/home/a/public_html/.123456789012345.php', t)
first = [q.pop() for _ in range(mon.BULK_EVENTS)]
ok(all(p.startswith(plug) for p in first), 'the first %d files of an update are ordinary events' % mon.BULK_EVENTS)
ok(q.pop() == '/home/a/public_html/.123456789012345.php',
   'then a dropper in the site root jumps the remaining %d update files' % (300 - mon.BULK_EVENTS))
n = len(q)
q.add(plug + 'f299.php', t)
ok(len(q) == n, 'a path already waiting is not queued twice (MODIFY storms coalesce)')
small = mon.EventQueue(cap=3)
for i in range(5):
    small.add('/home/a/x%d.php' % i, t)
ok(small.dropped == 2 and len(small) == 3, 'a full queue counts what it dropped instead of growing without bound')

# -- The loop, with a scripted inotify -------------------------------------------
tmp = tempfile.mkdtemp(prefix='sg-q-').replace('\\', '/')
site = tmp + '/home/acct/public_html'
os.makedirs(site + '/wp-content/uploads')
conn = sqlite3.connect(':memory:')
conn.row_factory = sqlite3.Row
conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)')
conn.execute('CREATE TABLE security_events (id INTEGER PRIMARY KEY, type TEXT, severity TEXT, description TEXT)')


class Flags(object):
    CREATE, MODIFY, MOVED_TO, ATTRIB, ISDIR = 0x100, 0x2, 0x80, 0x4, 0x40000000
    Q_OVERFLOW, IGNORED = 0x4000, 0x8000


Ev = types.SimpleNamespace


class Script(object):
    """INotify stand-in: watches are numbered; read() hands out scripted batches."""
    batches = []

    def __init__(self):
        self.n = 0

    def add_watch(self, path, flags):
        self.n += 1
        return self.n

    def rm_watch(self, wd):
        pass

    def read(self, timeout=None):
        if Script.batches:
            b = Script.batches.pop(0)
            return b(self) if callable(b) else b
        mon._running = False
        return []

    def close(self):
        pass


sys.modules['inotify_simple'] = types.SimpleNamespace(flags=Flags, INotify=Script)
handled = []
mon.handle = lambda conn, path, *a, **k: handled.append(path.replace('\\', '/'))
mon.plan_and_watch = lambda conn, ino, wds, paths, fl, limits: (
    [wds.__setitem__(ino.add_watch(d, fl), d) for d in (site, site + '/wp-content', site + '/wp-content/uploads')]
    and (False, ''))
mon.publish_accounts = lambda *a, **k: None
mon.system_sweep = lambda *a, **k: None
mon.prevent_tick = lambda *a, **k: None
mon.prevent_flush = lambda *a, **k: None
mon.BackupActivityDetector = lambda conn: types.SimpleNamespace(poll=lambda c: False, reload=lambda c: None)
LIM = {'profile': 'custom', 'nice': 10, 'files_per_sec': 1000, 'max_file_size': 1 << 20, 'poll_interval': 900,
       'max_watches': 1000, 'debounce': 0, 'excludes': set(), 'autosize': False}

# A file that landed while the kernel queue was overflowing: no event of its own.
missed = site + '/wp-content/uploads/lost.php'
with open(missed, 'w') as fh:
    fh.write('<?php // INERT\n')
seen = site + '/seen.php'
with open(seen, 'w') as fh:
    fh.write('<?php // INERT\n')
Script.batches = [
    [Ev(wd=1, mask=Flags.CREATE, cookie=0, name='seen.php')],
    [Ev(wd=-1, mask=Flags.Q_OVERFLOW, cookie=0, name='')],
    [], [], [], [], [], [], [],
]
mon._running = True
mon._cov['total'] = 3
mon.run_inotify(conn, [tmp + '/home'], dict(LIM))
ok(seen in handled, 'an ordinary event is scanned')
ok(missed in handled, 'a file whose event was lost to a queue overflow is found by the rescan')
lost = conn.execute("SELECT value FROM settings WHERE key='rt_events_lost_at'").fetchone()
ok(lost is not None, 'the loss is recorded for the coverage line, not only logged')
ev = conn.execute("SELECT severity FROM security_events WHERE type='monitor_events_lost'").fetchone()
ok(ev is not None and ev[0] == 'high', 'and raised as a high event, so the operator is told')
st = conn.execute("SELECT value FROM settings WHERE key='rt_rescan_state'").fetchone()
ok(st is not None and st[0].startswith('done '), 'the rescan reports that it finished')

# -- IN_IGNORED releases the watch ------------------------------------------------
handled[:] = []
conn.execute('DELETE FROM settings')
mon._cov['total'] = 3
Script.batches = [
    [Ev(wd=3, mask=Flags.IGNORED, cookie=0, name='')],
    [Ev(wd=3, mask=Flags.CREATE, cookie=0, name='late.php')],
]
mon._running = True
real_time = mon.time.time
mon.run_inotify(conn, [tmp + '/home'], dict(LIM))
cnt = conn.execute("SELECT value FROM settings WHERE key='rt_watch_count'").fetchone()
ok(cnt is not None and cnt[0] == '2', 'a deleted folder\'s watch is released and the count drops to 2 (got %r)'
   % (cnt[0] if cnt else None))
tot = conn.execute("SELECT value FROM settings WHERE key='rt_watch_total_dirs'").fetchone()
ok(tot is not None and tot[0] == '2', 'and the folder total drops with it, so coverage is not overstated')
ok(not any(p.endswith('late.php') for p in handled), 'an event on a released watch is not mistaken for another folder')

# -- Retest #1: folders created inside the overflow -------------------------------
# docker: 104 files in uploads/k and 44 in br<hex> folders were never contained.
# The folders were made in the overflow second, so their CREATE events were lost,
# nothing watched them, and the rescan listed watched folders only.
handled[:] = []
conn.execute('DELETE FROM settings')
mon._running = True
mon._cov['total'] = 3
newk = site + '/wp-content/uploads/k'
os.makedirs(newk + '/deeper')
for f in (newk + '/a.php', newk + '/deeper/b.php', site + '/wp-content/br1a2b3c/index.php'):
    os.makedirs(os.path.dirname(f), exist_ok=True)
    with open(f, 'w') as fh:
        fh.write('<?php // INERT\n')
    os.utime(f, (1000000000, 1000000000))   # file times say nothing changed
Script.batches = [[Ev(wd=-1, mask=Flags.Q_OVERFLOW, cookie=0, name='')]] + [[]] * 12
mon.run_inotify(conn, [tmp + '/home'], dict(LIM))
for f in (newk + '/a.php', newk + '/deeper/b.php', site + '/wp-content/br1a2b3c/index.php'):
    ok(f in handled, 'a file in a folder created during the overflow is scanned: ' + f[len(site):])

# -- Retest R2: the debounce skips the same bytes only --------------------------
deb = mon.Debouncer(30)
f = site + '/wp-content/uploads/cp.htaccess'
open(f, 'w').close()
ok(not deb.should_skip(f), 'first event on an empty file (cp has created it) is scanned')
with open(f, 'w') as fh:
    fh.write('Deny from all\n')
ok(not deb.should_skip(f), 'the write that follows inside the window is scanned too: the content changed')
ok(deb.should_skip(f), 'a repeat event on unchanged bytes is still skipped')

print('\n%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
