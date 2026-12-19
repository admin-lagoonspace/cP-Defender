"""Monitor mirror of tests/test_twin_dir_backdoors.php (prod, 16 Dec 2026).

php_in_twin_dir acts only for a file the plugin's official list does not
have (guzzle/guzzle stays); no list: review. eval_layered_decode and
one_variable_obfuscation by shape. Inert fixtures, built by concatenation.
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


root = tempfile.mkdtemp().replace('\\', '/')
os.environ['SG_ROOT'] = tempfile.mkdtemp()
os.environ['SG_PLUGIN_SUMS_CACHE'] = root + '/sums'
spec = importlib.util.spec_from_file_location('sg_monitor_twin', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

pl = root + '/home/acct/public_html/wp-content/plugins/wpforms-lite'
pr = root + '/home/acct/public_html/wp-content/plugins/premium-x'
for d in (pl + '/includes/includes', pl + '/vendor/guzzle/guzzle', pr + '/assets/assets', pr + '/src/T/T', root + '/sums/wpforms-lite'):
    os.makedirs(d)


def put(p, c):
    with open(p, 'wb') as fh:
        fh.write(c if isinstance(c, bytes) else c.encode())


put(pl + '/wpforms-lite.php', '<?php\n/*\nPlugin Name: WPForms Lite\nVersion: 1.9.2\n*/\n')
put(pr + '/premium-x.php', '<?php\n/*\nPlugin Name: P\nVersion: 2.0\n*/\n')
put(root + '/sums/wpforms-lite/1.9.2.json', json.dumps({'wpforms-lite.php': ['0' * 64], 'includes/index.php': ['1' * 64],
                                                        'vendor/guzzle/guzzle/phar-stub.php': ['2' * 64]}))
plain = b'<?php\n// Silence is golden.\n'
# Changed on purpose, SERV-132 (18 Dec 2026): a comment-only guard is no longer
# left for review, so the review case now holds code that runs something.
runs = b"<?php\ninclude __DIR__ . '/x.php';\n"
for f, want in ((pl + '/includes/includes/index.php', 'php_in_twin_dir'), (pl + '/vendor/guzzle/guzzle/phar-stub.php', None),
                (pr + '/assets/assets/index.php', 'php_in_twin_dir_review'), (pr + '/src/T/T/T.php', None), (pl + '/includes/index.php', None)):
    body = runs if '/assets/assets/' in f else plain
    put(f, body)
    names = [h[0] for h in mon.prevent_hits(f, body) if h[0].startswith('php_in_twin_dir')]
    ok((names[0] if names else None) == want, f.split('/plugins/')[1] + ': ' + str(want))
e = 'ev' + 'al'
layered = ('<?php ' + ('$zq = "' + 'A' * 250 + '"; ') * 4 + "%s(str_rot13('rpub 1;')); %s(hex2bin('6563686f20313b')); "
           "%s(base64_decode('ZWNobyAxOw==')); %s(base64_decode('x'));\n" % (e, e, e, e)).encode()
v = 'qzxkvbnm'
onevar = ('<?php\n$%s = \'\';\n' % v + ("$%s .= 'a'; $%s .= $%s[0];\n" % (v, v, v)) * 300 + "$%s = 'strlen'; $%s($%s);\n" % (v, v, v)).encode()
ok(mon.obfuscation_shape(layered) == ('eval_layered_decode', 'critical'), 'layered eval/base64/hex/rot13 on one line: critical')
ok(mon.obfuscation_shape(onevar) == ('one_variable_obfuscation', 'high'), 'one variable 900 times, runs what it built: high')
ok(mon.obfuscation_shape(('<?php\n' + "$lang['k'] = 'v';\n" * 400).encode()) is None, 'a language file is not')
for r in ('php_in_twin_dir', 'eval_layered_decode', 'one_variable_obfuscation'):
    ok(r in mon.PREVENT_RULES and mon.acts(r), r + ' acts')
ok(not mon.acts('php_in_twin_dir_review'), 'the review variant never acts')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
