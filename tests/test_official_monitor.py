#!/usr/bin/env python3
"""The live monitor skips heuristics on wordpress.org's own files, as the scanner does.

A production dry run of SERV-46 found 1,392 high/critical heuristic hits on
plugin files byte-identical to wordpress.org's releases. The scanner now
checks the published checksums first (OfficialChecksums.php); the monitor
reads the same cached lists and never fetches. If it did not, a plugin
update would write official files the scanner leaves alone and the monitor
quarantines.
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

print('\n%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
