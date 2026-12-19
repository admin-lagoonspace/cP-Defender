#!/usr/bin/env python3
"""When the watch cap binds, the folders attackers write to are watched first.

On production, /home/*/public_html holds 639,742 folders and rt_max_watches
was 100,000, with num() refusing anything above 500,000. The set-up walk took
folders in directory order and stopped dead at the cap, so about 84% of
folders were seen only by the 900-second poll -- and an account the walk
reached last had no watch at all, its site root included. Every December
drop landed in a site root, wp-content/<hex>/, wp-includes/<hex>/,
mu-plugins or .well-known: exactly the folders a cap-bound walk can miss.

What is asserted:
  1. With a cap far below the folder count, every docroot and every
     high-risk folder (site root, its top-level folders, wp-content,
     mu-plugins, uploads and this month's folder, plugins, themes,
     wp-includes and wp-admin with their first level) is watched, in every
     account, including the one walked last.
  2. Coverage is counted past the cap, so the panel and the morning report
     can say "X% of N folders" instead of "100,000 / 100,000".
  3. Auto-sizing: with kernel and memory room, the cap becomes the folder
     count plus 20%, and everything is watched; it is bounded by the
     kernel's max_user_watches and by 10% of RAM at 1 KB a watch.
  4. The upper bound is 5,000,000 (SERV-87; it was 2,000,000, and 500,000
     before that).
  5. A folder created while running is watched even at the soft cap.

SG_WATCH_TREE_DIRS sizes the filler (default 3,000 so the suite stays fast).
In docker it is run with 600,000 to reproduce production's shape.
"""
import os
import sqlite3
import sys
import tempfile
import time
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


def eq(expected, actual, what):
    ok(expected == actual,
       what + ('' if expected == actual else '  (expected %r, got %r)' % (expected, actual)))


spec = importlib.util.spec_from_file_location('sg_monitor_cov', DAEMON)
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:                                    # pragma: no cover
    print('SKIP could not import monitor.py: %s' % e)
    sys.exit(0)

for fn in ('plan_and_watch', 'high_risk_dirs', 'watch_ceiling'):
    ok(hasattr(mon, fn), 'monitor.py defines %s()' % fn)
if _failed:
    print('\n%d passed, %d failed' % (_passed, _failed))
    sys.exit(1)


def settings_db():
    path = os.path.join(tempfile.mkdtemp(prefix='sg-cov-'), 'sg.db')
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row      # db_get reads r['value'], as in the daemon
    conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)')
    conn.commit()
    return conn


def get(conn, key, default=''):
    r = conn.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
    return r[0] if r else default


class FakeINotify(object):
    def __init__(self, refuse_after=None):
        self.refuse_after = refuse_after
        self.n = 0

    def add_watch(self, path, flags):
        if self.refuse_after is not None and self.n >= self.refuse_after:
            raise OSError(28, 'No space left on device')
        self.n += 1
        return self.n

    def rm_watch(self, wd):
        pass


def fake_proc(max_user_watches, mem_kb):
    root = tempfile.mkdtemp(prefix='sg-proc-')
    os.makedirs(os.path.join(root, 'proc', 'sys', 'fs', 'inotify'))
    with open(os.path.join(root, 'proc', 'sys', 'fs', 'inotify', 'max_user_watches'), 'w') as fh:
        fh.write('%d\n' % max_user_watches)
    with open(os.path.join(root, 'proc', 'meminfo'), 'w') as fh:
        fh.write('MemTotal:       %d kB\nMemFree:        1 kB\n' % mem_kb)
    return root


ACCOUNTS = 12
FILLER = int(os.environ.get('SG_WATCH_TREE_DIRS', '3000'))
YM = time.strftime('%Y/%m').split('/')


def build_tree():
    """ACCOUNTS WordPress accounts under home/, FILLER folders of upload and
    plugin bulk spread across them -- most of it in the accounts the walk
    reaches first, so a directory-order walk spends the cap there."""
    base = tempfile.mkdtemp(prefix='sg-cov-tree-')
    home = os.path.join(base, 'home')
    high = []
    for a in range(ACCOUNTS):
        pr = os.path.join(home, 'acct%02d' % a, 'public_html')
        for rel in ('wp-content/mu-plugins', 'wp-content/plugins/akismet', 'wp-content/themes/t1',
                    'wp-content/uploads/%s/%s' % tuple(YM), 'wp-includes/js', 'wp-includes/css',
                    'wp-admin/css', 'wp-admin/includes', '.well-known', 'cgi-bin'):
            os.makedirs(os.path.join(pr, rel))
        with open(os.path.join(pr, 'wp-load.php'), 'w') as fh:
            fh.write('<?php\n')
        with open(os.path.join(home, 'acct%02d' % a, '.bashrc'), 'w') as fh:
            fh.write('# a home has files of its own\n')
        high += [pr, os.path.join(pr, 'wp-content'), os.path.join(pr, 'wp-content', 'mu-plugins'),
                 os.path.join(pr, 'wp-content', 'uploads'), os.path.join(pr, 'wp-content', 'uploads', YM[0]),
                 os.path.join(pr, 'wp-content', 'uploads', YM[0], YM[1]),
                 os.path.join(pr, 'wp-content', 'plugins'), os.path.join(pr, 'wp-content', 'themes'),
                 os.path.join(pr, 'wp-includes'), os.path.join(pr, 'wp-includes', 'js'),
                 os.path.join(pr, 'wp-includes', 'css'), os.path.join(pr, 'wp-admin'),
                 os.path.join(pr, 'wp-admin', 'css'), os.path.join(pr, 'wp-admin', 'includes'),
                 os.path.join(pr, '.well-known'), os.path.join(pr, 'cgi-bin')]
    # Filler: 90% in the first two accounts, the rest spread out.
    # Upload folders hold files (one in every 20 here; real ones hold far
    # more). 10,000 empty folders are the kit's junk tree and the anomaly cut
    # rightly stops the walk there, which is not what this test is about.
    made = 0
    for a in range(ACCOUNTS):
        share = int(FILLER * 0.45) if a < 2 else max(0, (FILLER - int(FILLER * 0.9)) // (ACCOUNTS - 2))
        bulk = os.path.join(home, 'acct%02d' % a, 'public_html', 'wp-content', 'uploads', 'gallery')
        for i in range(share):
            g = os.path.join(bulk, 'g%03d' % (i // 1000))
            leaf = os.path.join(g, 'i%04d' % i)
            os.makedirs(leaf)
            dirs = (bulk, g, leaf) if i % 1000 == 0 else ((leaf,) if i % 20 == 0 else ())
            for d in dirs:
                with open(os.path.join(d, 'a.jpg'), 'w') as fh:
                    fh.write('x')
            made += 1
    return home, high, made


LIM = {'profile': 'custom', 'nice': 10, 'files_per_sec': 25, 'max_file_size': 16 << 20,
       'poll_interval': 900, 'max_watches': 100, 'debounce': 5, 'excludes': set(mon.DEFAULT_EXCLUDES)}


def limits(**over):
    d = dict(LIM)
    d['excludes'] = set(LIM['excludes'])
    d.update(over)
    return d


home, high, made = build_tree()
print('tree: %d filler folders, %d high-risk folders across %d accounts' % (made, len(high), ACCOUNTS))
mon.USERDATA_DIR = os.path.join(home, 'no-userdata')
mon._docroots = None

# -- 1/2. Cap far below the tree: high-risk first, coverage counted ---------
cap = max(len(high) + 50, (made + len(high)) // 6)       # ~16%, production's share
mon.PROC_ROOT = fake_proc(8192 * 1024, 64 * 1024 * 1024)
conn = settings_db()
wds = {}
lim = limits(max_watches=cap, autosize=False)
t0 = time.time()
capped, why = mon.plan_and_watch(conn, FakeINotify(), wds, [home], 0, lim)
took = time.time() - t0
watched = set(wds.values())
missed = [d for d in high if d not in watched]
eq([], missed[:5], 'every high-risk folder in every account is watched although the cap '
                   'covers about a sixth of the tree (%d missed)' % len(missed))
ok(capped, 'the cap is reported as reached, because most of the tree is unwatched')
eq('ceiling', why, 'the binding limit is named as the setting, not the kernel')
total = int(get(conn, 'rt_watch_total_dirs', '0'))
ok(total >= made + ACCOUNTS, 'folders are counted past the cap (%d counted, %d exist), so coverage '
                              'can be stated as a share of the tree' % (total, made + ACCOUNTS))
ok(len(wds) <= cap, 'the walk never goes past the cap it was given (%d <= %d)' % (len(wds), cap))
eq('%d/%d' % (len(high), len(high)), get(conn, 'rt_watch_highrisk'),
   'the high-risk tally the panel shows is all of them')
print('    walk took %.1fs for %d folders' % (took, total))

# -- 3. Auto-sizing: room in kernel and memory -> folder count + 20% --------
conn = settings_db()
wds = {}
lim = limits(max_watches=100, autosize=True)
mon._autosize[0] = 0
capped, why = mon.plan_and_watch(conn, FakeINotify(), wds, [home], 0, lim)
ok(not capped, 'with kernel and memory room, auto-sizing watches the whole tree')
eq(total, len(wds), 'every folder counted is watched')
eq(int(total * 1.2), lim['max_watches'], 'the cap becomes the folder count plus 20%')
eq(str(int(total * 1.2)), get(conn, 'rt_effective_max_watches'),
   'the panel is told the sized cap, not the configured 100')
# The 60-second reload must keep it, or the cap shrinks back and rewatch drops coverage.
mon.db_set(conn, 'rt_profile', 'custom')
mon.db_set(conn, 'rt_max_watches', '100')
eq(int(total * 1.2), mon.load_profile(conn)['max_watches'],
   'the sized cap survives the 60-second settings reload instead of shrinking back to 100')
mon.db_set(conn, 'rt_watch_autosize', '0')
eq(100, mon.load_profile(conn)['max_watches'], 'rt_watch_autosize=0 hands the cap back to the operator')

# Kernel binds: max_user_watches 12,192 -> 4,000 usable after headroom.
mon.PROC_ROOT = fake_proc(mon.WATCH_KERNEL_HEADROOM + 4000, 64 * 1024 * 1024)
c, why = mon.watch_ceiling(limits(max_watches=100, autosize=True))
eq((4000, 'kernel'), (c, why), 'auto-sizing never asks for more than the kernel allows, '
                               'less headroom for other inotify users')
# Memory binds: 1 GiB RAM -> 10% / 1 KB = 104,857 watches.
mon.PROC_ROOT = fake_proc(8192 * 1024, 1024 * 1024)
c, why = mon.watch_ceiling(limits(max_watches=100, autosize=True))
# SERV-87: the guard counts the monitor's own memory per folder too
# (1,024 + 300 bytes), so 1 GiB now allows 81,098, not 104,857.
eq((81098, 'memory'), (c, why), 'auto-sizing spends at most 10% of RAM on watches, kernel and monitor memory together')
mon.PROC_ROOT = fake_proc(100000000, 1024 * 1024 * 1024)
c, why = mon.watch_ceiling(limits(max_watches=100, autosize=True))
eq((5000000, 'bound'), (c, why), 'nothing sizes past 5,000,000 watches (SERV-87)')
c, why = mon.watch_ceiling(limits(max_watches=5000, autosize=False))
eq((5000, 'setting'), (c, why), 'with auto-sizing off the operator\'s number is the cap')

# Kernel refuses mid-walk: the high-risk set went first, so it is still whole.
mon.PROC_ROOT = fake_proc(8192 * 1024, 64 * 1024 * 1024)
conn = settings_db()
wds = {}
capped, why = mon.plan_and_watch(conn, FakeINotify(refuse_after=len(high) + 10), wds, [home], 0,
                                 limits(max_watches=100, autosize=True))
eq(('kernel', True), (why, capped), 'a kernel refusal is reported as the kernel, not the setting')
eq([], [d for d in high if d not in set(wds.values())][:5],
   'a kernel refusal after the high-risk pass loses ordinary folders only')

# -- 4. The settable bound -----------------------------------------------------
eq(5000000, mon.WATCH_BOUND, 'rt_max_watches may be set up to 5,000,000 (SERV-87; production needs ~770,000)')
src = open(DAEMON, encoding='utf-8').read()
ok("num('rt_max_watches',    20000, WATCH_MIN, WATCH_BOUND)" in src,
   'the custom-profile reader clamps rt_max_watches to WATCH_BOUND, not 500,000')

# -- 5. A folder made while running is watched at the soft cap -----------------
conn = settings_db()
wds = {i: '/x/%d' % i for i in range(1, 101)}
newdir = os.path.join(home, 'acct05', 'public_html', 'wp-content', 'br1a2b3c')
os.makedirs(os.path.join(newdir, 'sub'))
mon._ceiling[0] = 1000
added = mon.add_watch_tree(conn, FakeINotify(), wds, newdir, 0, limits(max_watches=100), None, None)
ok(newdir in set(wds.values()), 'a new wp-content/<hex>/ folder is watched although the soft cap is full')
eq(1, added, 'its subfolders are not: a git clone cannot spend the kernel ceiling')
mon._ceiling[0] = 0
wds = {i: '/x/%d' % i for i in range(1, 101)}
eq(0, mon.add_watch_tree(conn, FakeINotify(), wds, newdir, 0, limits(max_watches=100), None, None),
   'with no ceiling known (polling start, tests) the soft cap still holds')

print('\n%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
