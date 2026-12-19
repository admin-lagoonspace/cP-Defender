"""SERV-87: the folder-watch limit's guards always apply.

4.40.2's watch_ceiling() returned the stored setting whenever it was above
the guard and called the reason "setting": a setting of 5,000,000 switched
the 10% memory guard off, and with automatic sizing off the guard was not
applied at all. The guard also counted kernel memory only, while the
monitor keeps every folder path itself (203 bytes a folder measured over
200,000 paths).

Asserted (AC5): with 5,000,000 stored, a low-memory host and then a
low-kernel host, automatic sizing on and off, the limit in use is the
guard's value with the right reason, and the stored value is still
5,000,000. Unreadable memory or kernel limit: at most 2,000,000, reason
"unknown". A reload (rewatch_to_cap) cannot take watches past the guard.
Less than 5% of RAM available stops the walk adding watches, reason memory.
"""
import os
import sqlite3
import sys
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
_p = [0, 0]


def ok(cond, what):
    _p[0 if cond else 1] += 1
    print(('PASS ' if cond else 'FAIL ') + what)


def eq(e, a, what):
    ok(e == a, what + ('' if e == a else '  (expected %r, got %r)' % (e, a)))


spec = importlib.util.spec_from_file_location('sg_monitor_wl', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)


def proc(watches=None, mem_kb=None, avail_kb=None):
    root = tempfile.mkdtemp(prefix='sg-wl-proc-')
    os.makedirs(os.path.join(root, 'proc', 'sys', 'fs', 'inotify'))
    if watches is not None:
        with open(os.path.join(root, 'proc', 'sys', 'fs', 'inotify', 'max_user_watches'), 'w') as fh:
            fh.write('%d\n' % watches)
    if mem_kb is not None:
        with open(os.path.join(root, 'proc', 'meminfo'), 'w') as fh:
            fh.write('MemTotal:       %d kB\n' % mem_kb
                     + ('MemAvailable:   %d kB\n' % avail_kb if avail_kb is not None else ''))
    return root


def db(stored):
    conn = sqlite3.connect(os.path.join(tempfile.mkdtemp(prefix='sg-wl-'), 'sg.db'))
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)')
    for k, v in stored.items():
        conn.execute('INSERT INTO settings (key, value) VALUES (?, ?)', (k, v))
    conn.commit()
    return conn


def get(conn, k):
    r = conn.execute('SELECT value FROM settings WHERE key=?', (k,)).fetchone()
    return r[0] if r else None


eq(5000000, mon.WATCH_BOUND, 'the highest accepted limit is 5,000,000')
eq(100, mon.WATCH_MIN, 'the lowest stays 100')
eq(6000000, mon.WATCH_COUNT_MAX, 'counting stops at 6,000,000, so "more than 5,000,000" can be said')

GiB = 1024 * 1024        # kB
for autosize in (True, False):
    conn = db({'rt_profile': 'custom', 'rt_max_watches': '5000000',
               'rt_watch_autosize': '1' if autosize else '0'})
    mon._autosize[0] = 0
    lim = mon.load_profile(conn)
    eq(5000000, lim['max_watches'], 'the stored 5,000,000 is read as the setting (autosize %s)' % autosize)
    tag = 'automatic sizing %s' % ('on' if autosize else 'off')

    # Low memory: 4 GiB, kernel roomy -> 10% / 1,324 bytes.
    mon.PROC_ROOT = proc(watches=10000000, mem_kb=4 * GiB)
    want = int(4 * GiB * 1024 * 0.10 / (1024 + 300))
    n, why, detail = mon.limit_in_use(lim)
    eq((want, 'memory'), (n, why), '%s, 4 GB RAM: the memory guard decides, never "setting"' % tag)
    ok('RAM' in detail, '%s: and the panel gets the RAM figure (%s)' % (tag, detail))
    c, cwhy = mon.watch_ceiling(lim)
    eq((want, 'memory'), (c, cwhy), '%s: the walk itself may not pass the memory guard' % tag)

    # Low kernel limit: 200,000 less headroom.
    mon.PROC_ROOT = proc(watches=200000, mem_kb=512 * GiB)
    n, why, detail = mon.limit_in_use(lim)
    eq((200000 - mon.WATCH_KERNEL_HEADROOM, 'kernel'), (n, why), '%s, kernel 200,000: the kernel decides' % tag)
    ok('200000' in detail, '%s: with the kernel\'s value for the panel' % tag)

    # Unreadable: at most 2,000,000 and the reason says so.
    mon.PROC_ROOT = proc(watches=None, mem_kb=None)
    n, why, detail = mon.limit_in_use(lim)
    eq((2000000, 'unknown'), (n, why), '%s, nothing readable: at most 2,000,000, reason unknown' % tag)

    # Publishing never touches the stored value.
    mon.PROC_ROOT = proc(watches=200000, mem_kb=512 * GiB)
    mon.publish_watch_limit(conn, lim)
    eq('5000000', get(conn, 'rt_max_watches'), '%s: the stored value is still 5,000,000' % tag)
    eq(str(200000 - mon.WATCH_KERNEL_HEADROOM), get(conn, 'rt_effective_max_watches'),
       '%s: the panel is told the limit in use, not the stored number' % tag)
    eq('kernel', get(conn, 'rt_watch_ceiling_reason'), '%s: and what decides it' % tag)

# A value stored above the range (an older build, a hand edit) is clamped in
# use and not rewritten.
conn = db({'rt_profile': 'custom', 'rt_max_watches': '9000000', 'rt_watch_autosize': '0'})
mon.PROC_ROOT = proc(watches=100000000, mem_kb=1024 * GiB)
lim = mon.load_profile(conn)
n, why, _d = mon.limit_in_use(lim)
eq((5000000, 'setting'), (n, why), 'a stored 9,000,000 is used as 5,000,000')
eq('9000000', get(conn, 'rt_max_watches'), 'and the stored value is not rewritten')

# A preset profile: the stored number is not used, and the reason says profile.
conn = db({'rt_profile': 'thorough', 'rt_max_watches': '1000000', 'rt_watch_autosize': '0'})
lim = mon.load_profile(conn)
eq((100000, 'profile'), mon.limit_in_use(lim)[:2], 'Thorough uses its own 100,000 and says the profile decides')


# Reload: raising the setting cannot take watches past the guard.
class Ino(object):
    def __init__(self):
        self.n = 0

    def add_watch(self, p, f):
        self.n += 1
        return self.n

    def rm_watch(self, wd):
        pass


base = tempfile.mkdtemp(prefix='sg-wl-tree-')
for i in range(300):
    os.makedirs(os.path.join(base, 'd%03d' % i))
    with open(os.path.join(base, 'd%03d' % i, 'f.txt'), 'w') as fh:
        fh.write('x')
mon.USERDATA_DIR = os.path.join(base, 'no-userdata')
mon._docroots = None
conn = db({})
mon.PROC_ROOT = proc(watches=mon.WATCH_KERNEL_HEADROOM + 120, mem_kb=512 * GiB)
lim = {'profile': 'custom', 'nice': 10, 'files_per_sec': 25, 'max_file_size': 1 << 20, 'poll_interval': 900,
       'max_watches': 5000000, 'watch_src': 'setting', 'autosize': False, 'debounce': 5,
       'excludes': set(mon.DEFAULT_EXCLUDES)}
wds = {}
added, capped, reason = mon.rewatch_to_cap(conn, Ino(), wds, [base], 0, lim)
eq(120, len(wds), 'a settings reload with 5,000,000 stops at the kernel guard (120 here), not at the setting')
eq((True, 'kernel'), (capped, reason), 'and says the kernel stopped it')

# Memory runs low during the walk: stop adding, keep running.
mon.PROC_ROOT = proc(watches=100000000, mem_kb=512 * GiB, avail_kb=GiB)   # 0.2% available
ok(mon.memory_low(), 'less than 5% of RAM available is "memory low"')
mon.PROC_ROOT = proc(watches=100000000, mem_kb=512 * GiB, avail_kb=100 * GiB)
ok(not mon.memory_low(), 'a fifth of RAM available is not')

print('\n%d passed, %d failed' % (_p[0], _p[1]))
sys.exit(1 if _p[1] else 0)
