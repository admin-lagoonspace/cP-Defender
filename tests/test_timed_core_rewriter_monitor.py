#!/usr/bin/env python3
"""The file that keeps rewriting index.php is found, by the monitor (SERV-63).

The same shapes as test_timed_core_rewriter.php, so that both engines give the
same answer. On 4.42.1 the monitor missed three of the first four.
"""
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('sg_monitor_cw', os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
_p = [0, 0]


def ok(c, what):
    _p[0 if c else 1] += 1
    print(('PASS ' if c else 'FAIL ') + what)


def text(c):
    c = c.replace('@@FPC@@', 'file_put' + '_contents').replace('@@B64D@@', 'base64' + '_decode')
    return re.sub(r'@@PAD:(\d+)@@', lambda m: 'QUJD' * (int(m.group(1)) // 4), c).encode()


with open(os.path.join(HERE, 'fixtures', 'timed_core_rewriter.json'), encoding='utf-8') as f:
    LIST = json.load(f)
for name, path, c in LIST['hit']:
    h = mon.heuristic(path, text(c))
    ok(h is not None and h[1] == 'critical' and mon.CoreRewriter.find(path, text(c)) is not None,
       'a core file rewriter is found by the monitor: ' + name)
for name, path, c in LIST['miss']:
    ok(mon.CoreRewriter.find(path, text(c)) is None, 'genuine code is not reported: ' + name)
ok('timed_core_rewriter' in mon.REPORT_RULES and not mon.acts('timed_core_rewriter'), 'the monitor reports it and never moves the file')
try:
    mon.CoreRewriter.find('/h/wp-content/mu-plugins/a.php', text(LIST['hit'][0][2]) + b' ' * mon.CoreRewriter.MAX)
    ok(False, 'a file too large to judge is said, not passed over')
except mon.FlowOver:
    ok(True, 'a file too large to judge is said, not passed over')
print('\n%d passed, %d failed' % tuple(_p))
sys.exit(1 if _p[1] else 0)
