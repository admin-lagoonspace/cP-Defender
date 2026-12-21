"""SERV-50: new malware waited behind a WordPress update's own files.

4.40.0 measured 34 s from write to quarantine for a dropper written during
the standard backlog (7 plugins x install/update/delete + a core update),
against a 10 s target. Two reasons, both in EventQueue:
  - a core update writes ~3,000 files into wp-includes/ and wp-admin/,
    which were never "bulk", so they filled the fast lane ahead of it;
  - each updating folder's first 50 files stayed in the fast lane after the
    folder turned out to be updating.
And a dropper written INTO an updating folder waited behind every file of
the update, first in first out.

This models the queue at the monitor's 25 files/s (one pop = 40 ms); the
real write-to-quarantine times are measured in docker (spec AC-A..AC-F).
"""
import os
import sys
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('sg_monitor_bl', os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
_p = [0, 0]


def ok(c, what):
    _p[0 if c else 1] += 1
    print(('PASS ' if c else 'FAIL ') + what)


RATE = 25.0
S = '/home/acct/public_html'
PLUGINS = ['elementor', 'woocommerce', 'wpforms-lite', 'jetpack', 'updraftplus', 'wpvivid-backuprestore', 'wp-file-manager']


def backlog(q, t0):
    """The standard backlog's writes, interleaved as an upgrader writes them."""
    n = 0
    for i in range(600):
        for p in PLUGINS:
            q.add('%s/wp-content/upgrade/%s-x/%s/f%04d.php' % (S, p, p, i), t0)
            q.add('%s/wp-content/plugins/%s/f%04d.php' % (S, p, i), t0)
            n += 2
    for i in range(1500):
        q.add('%s/wp-includes/blocks/f%04d.php' % (S, i), t0)
        q.add('%s/wp-admin/includes/f%04d.php' % (S, i), t0)
        n += 2
    return n


def drain_until(q, target, limit=200000):
    """Pops (at 25/s) until target is read; returns (pops, seen set)."""
    seen = []
    for i in range(limit):
        p = q.pop()
        if p is None:
            return None, seen
        seen.append(p)
        if p == target:
            return i + 1, seen
    return None, seen


# AC-A: outside the updating folders, written 30 s into the backlog.
q = mon.EventQueue()
n = backlog(q, 0.0)
for _ in range(int(30 * RATE)):         # 30 s of reading before it is written
    q.pop()
drop = S + '/wp-content/uploads/2026/12/x8f3a.php'
q.add(drop, 30.0)
pops, _ = drain_until(q, drop)
ok(pops is not None and pops / RATE <= 10, 'AC-A model: a dropper outside the updating folders is read %.2f s after it is written (<= 10 s)' % ((pops or 1e9) / RATE))
ok(pops == 1, 'it is the very next file read: no update file is left in the fast lane')

# The same in the first second, before any folder has turned bulk.
q = mon.EventQueue()
for i in range(mon.BULK_EVENTS):
    q.add('%s/wp-includes/js/f%03d.js' % (S, i), 0.0)
q.add(drop, 0.0)
for i in range(mon.BULK_EVENTS, 3000):
    q.add('%s/wp-includes/js/f%03d.js' % (S, i), 0.0)
pops, _ = drain_until(q, drop)
ok(pops == 1, 'a core update\'s first %d files, queued before the dropper, no longer go ahead of it' % mon.BULK_EVENTS)

# AC-B: inside an updating plugin's folder, after the update's files.
q = mon.EventQueue()
n = backlog(q, 0.0)
for _ in range(int(30 * RATE)):
    q.pop()
inside = S + '/wp-content/plugins/woocommerce/includes/zq9.php'
q.add(inside, 30.0)
pops, _ = drain_until(q, inside)
ok(pops is not None and pops / RATE <= 60, 'AC-B model: a dropper inside an updating plugin is read %.2f s after it is written (<= 60 s)' % ((pops or 1e9) / RATE))

# AC-D: every file read exactly once, the dropper included.
q = mon.EventQueue()
n = backlog(q, 0.0)
q.add(drop, 1.0)
q.add(inside, 1.0)
_, seen = drain_until(q, '/never', limit=10 ** 6)
ok(len(seen) == n + 2 and len(set(seen)) == len(seen), 'after the backlog drains every queued file was read once: %d of %d, no repeats, none lost' % (len(seen), n + 2))

# Failure behaviour: classification error -> fast lane.
q = mon.EventQueue()
def boom(path):
    raise ValueError('bad path')
q._key = boom
q.add(S + '/wp-content/plugins/x/a.php', 0.0)
ok(len(q.high) == 1 and not q.low, 'a path that cannot be classified is read early, not late')

# Counters for the panel: the oldest wait, including files moved to the slow lane.
q = mon.EventQueue()
for i in range(mon.BULK_EVENTS + 5):
    q.add('%s/wp-content/plugins/p/f%03d.php' % (S, i), 100.0 + i)
q.add(drop, 500.0)
ok(q.oldest() == 100.0, 'oldest() is the longest-waiting file (%r), the ones moved to the slow lane included' % q.oldest())
ok(mon.EventQueue().oldest() == 0.0, 'an empty queue has no oldest file')

print('\n%d passed, %d failed' % (_p[0], _p[1]))
sys.exit(1 if _p[1] else 0)
