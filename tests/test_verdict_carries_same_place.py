"""The monitor carries a not-malware verdict to the same place on another site.

Mirror of tests/test_verdict_carries_same_place.php for backend/daemon/
monitor.py (is_cleared / site_relative). Prod, 16 Dec 2026: GoDaddy's SSO
mu-plugin was cleared on three sites and reported on a fourth with the same
hash. Same hash + same site-relative path under any /homeN/<user>/ is
covered; the same bytes elsewhere, or outside /home, are not.
"""
import os
import sys
import sqlite3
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


os.environ['SG_ROOT'] = tempfile.mkdtemp()
spec = importlib.util.spec_from_file_location('sg_monitor_verdict', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

c = sqlite3.connect(':memory:')
c.execute("CREATE TABLE file_verdicts (id INTEGER PRIMARY KEY, file_path TEXT, sha256 TEXT, verdict TEXT DEFAULT 'not_malware')")
H = 'a' * 64
H2 = 'b' * 64
for p in ('/home/alpha/public_html/wp-content/mu-plugins/sso.php', '/home/beta/public_html/wp-content/mu-plugins/sso.php'):
    c.execute("INSERT INTO file_verdicts (file_path, sha256) VALUES (?, ?)", (p, H))
F = '/home/delta/public_html/wp-content/mu-plugins/sso.php'
ok(mon.is_cleared(c, F, H), 'the fourth site, same bytes, same place: covered')
ok(mon.is_cleared(c, '/home2/eps/addon.test/blog/wp-content/mu-plugins/sso.php', H), 'addon domain, subfolder, /home2: covered')
ok(not mon.is_cleared(c, F, H2), 'other bytes there: reported')
ok(not mon.is_cleared(c, '/home/delta/public_html/wp-content/uploads/sso.php', H), 'same bytes in uploads/: reported')
ok(not mon.is_cleared(c, '/tmp/home/delta/public_html/wp-content/mu-plugins/sso.php', H), 'outside /homeN: never carried')
ok(not mon.is_cleared(c, '/home/delta/public_html/x/../wp-content/mu-plugins/sso.php', H), 'a path with ../ never matches')
ok(not mon.is_cleared(c, F, ''), 'no hash, no verdict')
ok(mon.site_relative('/home/a/public_html/wp-content/x.php') == 'wp-content/x.php' and mon.site_relative('/home/a/public_html/old.php') == 'public_html/old.php',
   'site_relative agrees with Verdicts::siteRelative')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
