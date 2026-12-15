"""The monitor half of the plugin gate (SERV-44 R9, SERV-45 R6.2).

Runs monitor.interesting() and monitor.scan() -- the daemon's own functions,
same rule order -- on every file under the tree, with the learned store as
shipped. One JSON line per finding; the last line is a summary.

Usage: python tests/gate/gate_monitor.py <tree>
"""
import os
import sys
import json
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
tmp = tempfile.mkdtemp()
os.environ.setdefault('SG_ROOT', tmp)
os.environ['SG_LEARNED_FILE'] = os.path.join(tmp, 'learned.json')
os.environ['SG_LEARNED_SEED'] = os.path.join(REPO, 'backend', 'data', 'learned-seed.json')
spec = importlib.util.spec_from_file_location('sg_monitor_gate', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

root = sys.argv[1].replace('\\', '/').rstrip('/') if len(sys.argv) > 1 else ''
if not root or not os.path.isdir(root):
    sys.stderr.write('usage: gate_monitor.py <tree>\n')
    sys.exit(2)
files = read = 0
for d, _, fs in os.walk(root):
    for n in fs:
        p = os.path.join(d, n).replace('\\', '/')
        if os.path.islink(p):
            continue
        files += 1
        if not mon.interesting(p):
            continue
        read += 1
        mon._KIT_DIR_CACHE.clear()
        hit = mon.scan(p)
        if hit:
            name = hit[0]
            short = name[6:] if name.startswith('SG.WP.') else name
            print(json.dumps({'engine': 'monitor', 'path': p[len(root) + 1:], 'rule': name, 'severity': hit[1],
                              'serv45': bool(mon.indicator_rule(name)) or short in mon.PREVENT_REPORT,
                              'acts': name.startswith('SG.WP.') and mon.acts(short)}))
print(json.dumps({'summary': True, 'engine': 'monitor', 'files': files, 'read': read}))
