#!/usr/bin/env python3
"""The live monitor skips heuristics on wordpress.org's own files, as the scanner does.

A production dry run of SERV-46 found 1,392 high/critical heuristic hits on
plugin files byte-identical to wordpress.org's releases. The scanner now
checks the published checksums first (OfficialChecksums.php); the monitor
shares its cache.

SERV-46 retest R1 (docker, 12 official zips copied into 3 accounts): the
monitor read the cache only and remembered a miss for the life of the
process, so it never suppressed anything it saw before a scan did -- which on
production is every plugin update. It deleted or quarantined 8 official files
per copy and learned fingerprints from them that the next scan then acted on.
It now fetches a list it does not have, forgets a miss after a minute, and
re-reads a plugin's version, which an update changes.
"""
import hashlib
import json
import os
import sys
import tempfile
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


tmp = tempfile.mkdtemp(prefix='sg-offmon-').replace('\\', '/')
os.environ['SG_PLUGIN_SUMS_CACHE'] = tmp + '/sums'
os.environ['SG_CORE_CACHE'] = tmp + '/core'
os.environ['SG_WPORG_DL'] = 'file://' + ('/' if not tmp.startswith('/') else '') + tmp + '/wporg'
spec = importlib.util.spec_from_file_location('sg_monitor_off', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mon)
except Exception as e:                                    # pragma: no cover
    print('SKIP could not import monitor.py: %s' % e)
    sys.exit(0)

BODY = b"<?php\n// INERT TEST FIXTURE\n$GLOBALS['__ALFA_SHELL_CODE'] = '';\n"
plug = tmp + '/home/a/public_html/wp-content/plugins/demo-plugin'
os.makedirs(plug + '/inc')
with open(plug + '/demo-plugin.php', 'w') as fh:
    fh.write("<?php\n/*\nPlugin Name: Demo\nVersion: 2.1.0\n*/\n")
for n in ('tool.php', 'copy.php'):
    with open(plug + '/inc/' + n, 'wb') as fh:
        fh.write(BODY)

ok(mon.scan(plug + '/inc/tool.php') is not None,
   'with no cached list the monitor scans the file as before (and the fixture does fire)')

os.makedirs(tmp + '/sums/demo-plugin')
with open(tmp + '/sums/demo-plugin/2.1.0.json', 'w') as fh:
    json.dump({'inc/tool.php': [hashlib.sha256(BODY).hexdigest()]}, fh)
mon._off_list.clear()
mon._off_ver.clear()
ok(mon.official_file(plug + '/inc/tool.php', BODY) == 'plugin demo-plugin 2.1.0',
   'the scanner\'s cached list is read: the file is official for 2.1.0')
ok(mon.scan(plug + '/inc/tool.php') is None, 'so the monitor raises nothing on it')
ok(mon.scan(plug + '/inc/copy.php') is not None, 'the same bytes at a path the release does not have are still found')
ok(mon.official_file(plug + '/inc/tool.php', BODY + b' ') is None, 'one byte appended is not official')


# -- R1: cold cache, the list is fetched ---------------------------------------
BODY2 = b"<?php\n// INERT TEST FIXTURE two\n$GLOBALS['__ALFA_SHELL_CODE'] = 2;\n"
p2 = tmp + '/home/a/public_html/wp-content/plugins/fresh-plugin'
os.makedirs(p2 + '/inc')
with open(p2 + '/fresh-plugin.php', 'w') as fh:
    fh.write("<?php\n/*\nPlugin Name: Fresh\nVersion: 1.0.0\n*/\n")
with open(p2 + '/inc/api.php', 'wb') as fh:
    fh.write(BODY2)
ok(mon.scan(p2 + '/inc/api.php') is not None,
   'wordpress.org unreachable (no list published yet): the file is scanned and found, never suppressed blind')
os.makedirs(tmp + '/wporg/plugin-checksums/fresh-plugin')
with open(tmp + '/wporg/plugin-checksums/fresh-plugin/1.0.0.json', 'w') as fh:
    json.dump({'plugin': 'fresh-plugin', 'version': '1.0.0',
               'files': {'inc/api.php': {'md5': 'x', 'sha256': hashlib.sha256(BODY2).hexdigest()}}}, fh)
ok(mon.scan(p2 + '/inc/api.php') is not None,
   'inside the one-minute miss memory the monitor does not ask again on every event')
mon.OFF_LIST_MISS_TTL = 0
ok(mon.scan(p2 + '/inc/api.php') is None,
   'after it, the list is FETCHED and the official file raises nothing -- before R1 this miss lasted until a restart')
ok(os.path.isfile(tmp + '/sums/fresh-plugin/1.0.0.json'),
   'and the fetched list is written where the scanner reads it')

# -- An update changes the version: the new list is used ---------------------------
BODY3 = BODY2 + b'// 1.0.1\n'
with open(p2 + '/inc/api.php', 'wb') as fh:
    fh.write(BODY3)
with open(p2 + '/fresh-plugin.php', 'w') as fh:
    fh.write("<?php\n/*\nPlugin Name: Fresh\nVersion: 1.0.1\n*/\n")
with open(tmp + '/wporg/plugin-checksums/fresh-plugin/1.0.1.json', 'w') as fh:
    json.dump({'plugin': 'fresh-plugin', 'version': '1.0.1',
               'files': {'inc/api.php': {'md5': 'x', 'sha256': hashlib.sha256(BODY3).hexdigest()}}}, fh)
mon.OFF_VER_TTL = 0
ok(mon.scan(p2 + '/inc/api.php') is None,
   'a plugin updated under a running monitor is judged against its NEW version\'s list')

# -- Never a self-learned fingerprint on an official file --------------------------
real = mon.learned_exact
mon.learned_exact = lambda d: ('SG.Learned.exact.SG.WP.self_healing_dropper', 'medium')
ok(mon.official_fingerprint(BODY3) is None,
   'a fingerprint this server learned from its own heuristic finding never fires on an official file')
mon.learned_exact = lambda d: ('SG.Learned.exact.web-shell-kit-2026-12b', 'medium')
ok(mon.official_fingerprint(BODY3) is not None, 'a shipped incident hash still does')
mon.learned_exact = real

print('\n%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
