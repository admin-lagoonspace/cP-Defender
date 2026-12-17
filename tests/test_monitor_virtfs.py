"""The real-time monitor never watches cPanel's /home/virtfs jail mirrors.

They are bind mounts of system folders, one per jailed user. On a production
server the monitor flagged /home/virtfs/<user>/usr/local/backuply/license.php
and Softaculous's enduser/license.php, and quarantining them through the mirror
moved the REAL system files. The vendors re-downloaded them, and it happened
again: 33 times. The scheduled scanner already pruned virtfs; the monitor did not.
"""
import os
import sys
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('sg_monitor_virtfs', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

for p in ('/home/virtfs/srvacct/usr/local/backuply/license.php',
          '/home/virtfs/newinfoblog/usr/local/cpanel/whostmgr/docroot/cgi/softaculous/enduser/license.php',
          '/home2/virtfs/u/usr/local/x.php', '/home/virtfs'):
    ok(bool(mon.BUILTIN_SKIP.search(p)), 'skipped: ' + p)
    ok(mon._excluded(p), 'excluded before any file is opened: ' + p)
for p in ('/home/alice/public_html/virtfs/index.php', '/home/virtfsuser/public_html/a.php',
          '/home/alice/public_html/wp-content/plugins/x/license.php'):
    ok(not mon.BUILTIN_SKIP.search(p), 'still watched: ' + p)

ok(mon.add_watch_tree(None, None, {}, '/home/virtfs/srvacct', 0,
                      {'excludes': set(), 'max_watches': 10}, None, None) == 0,
   'no watch is ever added under /home/virtfs')

src = open(DAEMON).read()
ok(src.count('BUILTIN_SKIP.search(os.path.join(') == 4,
   'every directory walk in the monitor prunes the skipped trees (4 walks)')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
