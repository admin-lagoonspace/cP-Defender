"""The monitor knows the entry-registry kit, the shell stash and WP-Optimize's tester.

Prod, 17 Dec 2026, mirrored from tests/test_entry_registry_and_stash.php:
(1) docroot/image/g_entry_registry.json listed the shells it planted at
docroot/<random>/index.php; (2) hex-named eval + base64 + str_rot13 +
$_POST files and an uploader in a random top-level folder were only
reported, as eval_decoded_payload, for three days; (3) WP-Optimize's
uploads/wpo/server-signature/{on,off}/test.php were php_in_uploads.
Synthetic, inert stand-ins, never executed.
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
spec = importlib.util.spec_from_file_location('sg_monitor_registry', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

root = tempfile.mkdtemp().replace('\\', '/')
site = root + '/home/acctr/public_html'
for d in ('wp-includes', 'image', 'qz', 'x9f3a', 'legit', 'wp-content/uploads/wpo/server-signature/on'):
    os.makedirs(site + '/' + d)


def put(p, c):
    with open(p, 'wb') as fh:
        fh.write(c.encode('latin-1') if isinstance(c, str) else c)


E = 'ev' + 'al'
put(site + '/wp-includes/version.php', "<?php\n$wp_version = '6.4.3';\n")
put(site + '/index.php', "<?php /* synthetic */ define('WP_USE_THEMES', true);\n")
put(site + '/qz/index.php', "<?php /* inert planted stand-in */ echo 1;\n")
reg = site + '/image/g_entry_registry.json'
put(reg, json.dumps({'version': 2, 'entries': [
    {'slot': 1, 'action': 'created', 'dir': 'qz', 'path': '', 'rel_path': 'qz/index.php', 'url': 'https://example.invalid/qz/'},
    {'slot': 2, 'action': 'created', 'dir': '', 'path': site + '/index.php', 'rel_path': 'index.php', 'url': 'https://example.invalid/'}]}, indent=2))
put(site + '/legit/composer.json', json.dumps({'version': '1.0', 'entries': [{'name': 'x'}]}))

ok(mon.interesting(reg), 'the monitor opens a .json outside a dot-folder now')
ok(mon.scan(reg) == ('SG.WP.entry_registry', 'critical'), 'the registry, by structure')
ok(mon.scan(site + '/qz/index.php') == ('SG.WP.entry_registry_shell', 'critical'), 'a shell it lists as created')
ok(mon.scan(site + '/index.php') is None or mon.scan(site + '/index.php')[0] != 'SG.WP.entry_registry_shell',
   'the site root index.php it names is not acted on')
ok(mon.scan(site + '/legit/composer.json') is None, 'another JSON is not the registry, and no other rule reads it')

stash = ("<?php /* inert stand-in */ if (isset($_POST['k'])) { %s(str_rot13(base64_decode($_POST['k']))); }\n" % E) + '// pad\n' * 6000
upl = ("<?php /* inert uploader stand-in */ $d = $_GET['d'] ?? '.'; $n = $_POST['n'] ?? ''; $m = $_GET['m'] ?? '';\n"
       "if (isset($_FILES['f'])) { move_uploaded_file($_FILES['f']['tmp_name'], $d . '/' . $_FILES['f']['name']); }\n")
for h in ('0a1b2c3d', '4e5f6a7b'):
    put(site + '/x9f3a/' + h + '.php', stash)
put(site + '/x9f3a/index.php', upl)
put(site + '/legit/index.php', upl)
ok(mon.heuristic(site + '/x9f3a/0a1b2c3d.php', stash.encode()) == ('shell_stash_dir', 'critical'), 'a hex-named stash file: the acting rule')
ok(mon.shell_stash(site + '/x9f3a/index.php', upl.encode()), 'the uploader beside two stash files')
ok(not mon.shell_stash(site + '/legit/index.php', upl.encode()), 'the same uploader alone is not this rule')
ok(not mon.shell_stash(site + '/wp-content/0a1b2c3d.php', stash.encode()), 'never in a wp-* folder')

won = "<?php\nif (isset($_SERVER['SERVER_SIGNATURE']) && ($_SERVER['SERVER_SIGNATURE'] != '')) {\n    echo 1;\n} else {\n    echo 0;\n}\n"
h = mon.heuristic(site + '/wp-content/uploads/wpo/server-signature/on/test.php', won.encode())
ok(h is None or h[0] != 'php_in_uploads', "WP-Optimize's server-signature test.php is genuine")
h = mon.heuristic(site + '/wp-content/uploads/wpo/server-signature/on/test.php', (won + "$x = $_GET['a'];\n").encode())
ok(h is not None and h[0] == 'php_in_uploads', 'one line more and it is reported again')

print('%d failed' % fails if fails else 'all passed')
sys.exit(1 if fails else 0)
