"""own_files.php, for the monitor's rules: own_files.py <monitor.py> <json>"""
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location('m', sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.log.disabled = True
hits = []
for name, path in json.load(open(sys.argv[2], encoding='utf-8')):
    with open(path, 'rb') as fh:
        c = fh.read()
    for at in ('/home/a/pkg/serverscrub/', '/home/a/public_html/serverscrub/', '/usr/local/serverscrub/'):
        h = m.heuristic(at + name, c)
        if h:
            hits.append('%s %s' % (h[0], name))
    hits += ['%s %s' % (n, name) for n, r in m.PATTERNS if r.search(c)]
print('\n'.join(sorted(set(hits))) + '\n-- done')
