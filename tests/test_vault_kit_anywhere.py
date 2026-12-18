"""Monitor mirror of tests/test_vault_kit_anywhere.php (second site, 17 Dec 2026).

Manifest in var/cache/.<random>/ under another name, backups it names in
runtime/cache/.26inj_bak/ and uploads/.static/vendor/, payload cache/.sys.ttc,
pseudo_php as .woff2/.webp in nested .<6 hex> folders. Inert stand-ins.
"""
import os
import sys
import json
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
spec = importlib.util.spec_from_file_location('sg_monitor_vka', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
site = tempfile.mkdtemp().replace('\\', '/') + '/home/acct2/public_html'
v = site + '/var/cache/.k3j9x2m7q1p0'
for d in (v, site + '/runtime/cache/.26inj_bak/2026', site + '/wp-content/uploads/.static/vendor', site + '/cache',
          site + '/wp-content/themes/t/assets/.0f9e8d/.7c6b5a', site + '/wp-content/themes/t/assets/.abcdef', site + '/var/cache/.git'):
    os.makedirs(d)


def put(p, c):
    with open(p, 'wb') as fh:
        fh.write(c if isinstance(c, bytes) else c.encode())


put(v + '/state.json', json.dumps({'v': 4, 'vault_relpath': 'var/cache/.k3j9x2m7q1p0', 'files': [
    {'role': 'index', 'target': 'index.php', 'pre_md5': 'a' * 32, 'post_md5': 'b' * 32, 'backup_blob': site + '/runtime/cache/.26inj_bak/2026/s.bin'},
    {'role': 'ttc_dashicons', 'target': 'x', 'pre_md5': 'x', 'post_md5': 'y', 'backup_blob': site + '/wp-content/uploads/.static/vendor/d.bin'}]}))
kit = {v + '/state.json': 'vault_kit_manifest', site + '/runtime/cache/.26inj_bak/2026/s.bin': 'vault_kit_file',
       site + '/wp-content/uploads/.static/vendor/d.bin': 'vault_kit_file', site + '/cache/.sys.ttc': 'vault_kit_payload',
       site + '/wp-content/themes/t/assets/.0f9e8d/.7c6b5a/icons.woff2': 'vault_kit_file'}
for f in kit:
    if not f.endswith('state.json'):
        put(f, '<?php /* inert */\n' if not f.endswith('.ttc') else 'synthetic payload text\n')
keep = {site + '/var/cache/.git/config.json': json.dumps({'files': [{'role': 'index'}]}),
        site + '/wp-content/themes/t/assets/.abcdef/logo.png': b'\x89PNG synthetic',
        site + '/wp-content/themes/t/assets/.realfont.woff2': b'wOF2 synthetic font'}
for f, c in keep.items():
    put(f, c)
ok(mon.vault_kit(v + '/state.json') == ('vault_kit_manifest', 'critical'), 'a manifest under any name in any dot-folder')
for f, rule in kit.items():
    ok(mon.vault_kit_place(f), f[len(site):] + ': the monitor looks at it')
    ok((mon.vault_kit(f) or (None,))[0] == rule, f[len(site):] + ': ' + rule)
for f in keep:
    ok(mon.vault_kit(f) is None, f[len(site):] + ': not the kit')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
