"""One crafted file must not stall the monitor either (SERV-72).

The same file that killed a scan is read by the monitor, which shares the
check. It must use the same bounds, say that it could not judge the file, and
go on: an exception out of the check would end the daemon's loop.
"""
import os
import sys
import time
import tempfile
import importlib.util

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


tmp = tempfile.mkdtemp()
os.environ['SG_ROOT'] = tmp
os.environ['SG_LEARNED_FILE'] = os.path.join(tmp, 'learned.json')
spec = importlib.util.spec_from_file_location('sg_monitor_72', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

said = []
mon.log.warning = lambda fmt, *a: said.append(fmt % a)
P = '/home/a/public_html/wp-content/plugins/z/z.php'
HEAD = b'<?php file_put_contents($p, $q); $z = get_option("x"); '
SHAPES = {
    'assignments': HEAD + b'$a=1;' * 80000,
    'same-named functions': HEAD + b'function f($a,$b,$c){} f(1,$x,g());' * 3000,
    'unfinished heredocs': HEAD + b'<<<A\n' * 60000,
}
for name, data in sorted(SHAPES.items()):
    del said[:]
    t = time.time()
    hit = mon.heuristic(P, data)
    ok(hit is None or hit[0] in mon.REPORT_RULES, name + ': accused of nothing')
    ok(any('NOT FULLY CHECKED' in s for s in said), name + ': and the log says it was not fully checked')
    ok(time.time() - t < 30, name + ': in bounded time')
DROP = (b'<?php $v = base64_decode(get_option("cache_blob")); '
        b'file_put_contents(WP_CONTENT_DIR . "/mu-plugins/a.php", $v); ')
hit = mon.heuristic(P, DROP + b'$a=1;' * 5000)
ok(hit is not None and hit[0] == 'self_healing_dropper', 'a padded stored-payload dropper is still found')

# The two engines stop at the same place, or one clears what the other counts.
php = open(os.path.join(REPO, 'backend', 'lib', 'Heuristics.php'), encoding='utf-8').read()
import re
for c in ('BYTES', 'RECS', 'REFS', 'WORK', 'BRACES', 'HEREDOCS'):
    m = re.search(r'FLOW_%s\s*=\s*(\d+)' % c, php)
    ok(bool(m) and int(m.group(1)) == getattr(mon, '_FLOW_' + c), 'both engines use the same FLOW_' + c)
sys.exit(1 if fails else 0)
