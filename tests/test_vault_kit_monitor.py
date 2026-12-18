"""The monitor recognises the "vault" kit and PHP in core twin folders.

Prod, 16 Dec 2026. (1) The vault kit in wp-content/uploads/.<random>/
(manifest_latest.json by structure, LATEST, history/, 0444 blobs as
.jpeg/.old/.dat), its payload .static/fonts/.core.ttc and its snapshots four
.<6 hex> folders deep: vault_kit() mirrors VaultKit::judge(). (2) PHP with old
mtimes moved into new folders named like their parent in wp-admin and
wp-includes (ocean/ocean/, jcrop/jcrop/, Collections/Collections/) as
.wmv/.mp3/.svg/.fla: php_in_core_twin_dir, high, even when nothing harmful
is seen in the code. Synthetic, inert stand-ins.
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
spec = importlib.util.spec_from_file_location('sg_monitor_vault', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

root = tempfile.mkdtemp().replace('\\', '/')
up = root + '/home/acct/public_html/wp-content/uploads'
v = up + '/.q7w3e9'
nest = up + '/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f'
for d in (v + '/history', up + '/.static/fonts', nest, up + '/.wellknown', up + '/2026/12'):
    os.makedirs(d)
man = json.dumps({'v': 3, 'cms': 'wordpress', 'vault_relpath': 'wp-content/uploads/.q7w3e9', 'vault_abs': v, 'ts': 1, 'ts_close': 2,
                  'files': [{'role': 'index', 'target': 'index.php', 'pre_md5': 'a' * 32, 'post_md5': 'b' * 32, 'backup_blob': 'b1.jpeg'}]})


def put(p, c):
    with open(p, 'wb') as fh:
        fh.write(c if isinstance(c, bytes) else c.encode())


put(v + '/manifest_latest.json', man)
put(v + '/LATEST', '2\n')
put(v + '/b1.jpeg', '<?php /* inert blob */ ?>\n')
put(v + '/b2.old', '<?php /* inert blob */ ?>\n')
put(up + '/.static/fonts/.core.ttc', 'synthetic payload text\n')
put(up + '/.static/fonts/real.ttc', b'ttcf\x00\x01\x00\x00')
put(nest + '/post_sed_20261216_9f8e7d6c.zip', b'PK\x03\x04')
put(up + '/.wellknown/manifest_latest.json', json.dumps({'files': [{'path': 'a.css'}]}))
put(up + '/2026/12/photo.jpeg', b'\xff\xd8\xff\xe0')

want = {v + '/manifest_latest.json': 'vault_kit_manifest', v + '/LATEST': 'vault_kit_file', v + '/b1.jpeg': 'vault_kit_file',
        v + '/b2.old': 'vault_kit_file', up + '/.static/fonts/.core.ttc': 'vault_kit_payload',
        nest + '/post_sed_20261216_9f8e7d6c.zip': 'vault_kit_snapshot'}
for p, n in sorted(want.items()):
    ok(mon.interesting(p), os.path.basename(p) + ': the monitor opens it')
    ok(mon.scan(p) == ('SG.WP.' + n, 'high' if n == 'vault_kit_snapshot' else 'critical'), os.path.basename(p) + ': ' + n)
    ok(mon.acts(n), n + ': handed to the policy (quarantine, copy kept)')
for p in (up + '/.static/fonts/real.ttc', up + '/.wellknown/manifest_latest.json', up + '/2026/12/photo.jpeg'):
    ok(mon.vault_kit(p) is None, p.split('/uploads/')[1] + ': a look-alike is not the kit')

code = b"<?php\n$k = 'x'; echo strrev($k);\n"
site = root + '/home/acct/public_html'
for rel in ('wp-admin/css/colors/ocean/ocean/a.wmv', 'wp-includes/js/jcrop/jcrop/b.svg',
            'wp-includes/php-ai-client/src/Providers/Http/Collections/Collections/c.fla', 'wp-admin/css/colors/ocean/ocean/d.php'):
    p = site + '/' + rel
    os.makedirs(os.path.dirname(p), exist_ok=True)
    put(p, code)
    h = mon.scan(p)
    ok(h == ('SG.WP.php_in_core_twin_dir', 'high'), rel + ': PHP in a twin folder of WordPress core is high (' + str(h) + ')')
for rel in ('wp-admin/css/colors/ocean/e.wmv', 'wp-content/plugins/elementor/elementor/f.php'):
    p = site + '/' + rel
    os.makedirs(os.path.dirname(p), exist_ok=True)
    put(p, code)
    h = mon.scan(p)
    ok(h is None or h[0] != 'SG.WP.php_in_core_twin_dir', rel + ': not a twin of core, not this rule')
ok('php_in_core_twin_dir' in mon.PREVENT_RULES and mon.acts('php_in_core_twin_dir'), 'the twin rule acts, as a reinfection indicator')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
