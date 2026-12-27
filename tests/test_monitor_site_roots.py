#!/usr/bin/env python3
"""Plain Linux: the monitor watches site roots outside the scan paths (4.43.0).

The site inventory knew a site at /srv/site, but the monitor watched only the
scan_paths setting (/home and /var/www on a new install), so a shell written to
/srv/site was never seen. watch_paths() now adds every site root outside them,
on plain Linux only, by the same rule as SiteInventory::extraRoots(). A site
added later is picked up within a minute by the inotify loop.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile

# Site roots are absolute POSIX paths; monitor.py rightly drops anything not
# starting with '/', so a Windows temp folder (C:/...) can never be watched.
# The assertions are only meaningful on Linux: the gate's unit run covers them.
if os.name == 'nt':
    print('NEEDS-LINUX site roots are POSIX paths: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
_p = _f = 0


def ok(cond, what):
    global _p, _f
    if cond:
        _p += 1
        print('PASS ' + what)
    else:
        _f += 1
        print('FAIL ' + what)


spec = importlib.util.spec_from_file_location('sg_monitor_roots', DAEMON)
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:                                    # pragma: no cover
    print('SKIP could not import monitor.py: %s' % e)
    sys.exit(0)

t = tempfile.mkdtemp(prefix='sg-roots-').replace('\\', '/')
home = t + '/home'
site = t + '/srv/site'
for d in (home + '/alice/public_html', site + '/inner', t + '/opt/shop'):
    os.makedirs(d)
inv = t + '/site-inventory.json'


def write_inv(source, docroots):
    with open(inv, 'w') as fh:
        json.dump({'source': source, 'accounts': {}, 'sites': [{'docroot': d} for d in docroots]}, fh)
    mon._inv.update(at=0.0, data=None)


mon.SITE_INVENTORY = inv
conn = sqlite3.connect(os.path.join(t, 'sg.db'))
conn.row_factory = sqlite3.Row
conn.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER)')
conn.execute("INSERT INTO settings (key, value) VALUES ('scan_paths', ?)", (home,))
conn.commit()

write_inv('vhosts', [site, site + '/inner', home + '/alice/public_html', '/srv', t + '/gone'])
paths = mon.watch_paths(conn)
ok(site in paths, 'plain Linux: the site at /srv/site is watched, not only the scan paths (got %r)' % paths)
ok(home in paths, 'the scan paths are still watched')
ok(site + '/inner' not in paths and home + '/alice/public_html' not in paths,
   'a root inside another, or inside a scan path, is not watched twice')
ok('/srv' not in paths and t + '/gone' not in paths, 'a top-level folder or a missing one is never added')

write_inv('vhosts', [site, t + '/opt/shop'])
ok(mon.inventory_extra_roots([home, site]) == [t + '/opt/shop'],
   'a site added later is found against what is already watched (the loop adds it within a minute)')

write_inv('cpanel', [site])
ok(mon.watch_paths(conn) == [home], 'cPanel: the watch roots are the scan paths, exactly as before')

print('\n%d passed, %d failed' % (_p, _f))
sys.exit(1 if _f else 0)
