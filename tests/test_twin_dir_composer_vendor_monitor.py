"""SERV-133 in the monitor: a twin-folder file an older official version
listed is left over (reported), never handed over as php_in_twin_dir; and
php_in_twin_dir goes to apply-policy, where TwoSigns decides. Prod, 18 Dec
2026: 4.41.2 quarantined vendor/phpstan/phpstan/bootstrap.php (creative-mail
1.6.9; 1.6.0 shipped it). Inert fixtures."""
import os, sys, json, tempfile, importlib.util
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.mkdtemp(prefix='sg-cvm-')
cache = os.path.join(tmp, 'sums')
os.environ['SG_ROOT'] = tmp
os.environ['SG_PLUGIN_SUMS_CACHE'] = cache
os.environ['SG_WPORG_DL'] = 'file:///nonexistent-sg'
spec = importlib.util.spec_from_file_location('m', os.path.join(root, 'backend', 'daemon', 'monitor.py'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
fails = 0
def check(ok, what):
    global fails
    print(('PASS ' if ok else 'FAIL ') + what)
    fails += 0 if ok else 1
pl = os.path.join(tmp, 'home', 'acct', 'public_html', 'wp-content', 'plugins', 'creative-mail-by-constant-contact').replace('\\', '/')
os.makedirs(pl + '/vendor/phpstan/phpstan')
os.makedirs(pl + '/vendor/acme/acme')
os.makedirs(os.path.join(cache, 'creative-mail-by-constant-contact'))
open(pl + '/creative-mail-plugin.php', 'w').write("<?php\n/*\nPlugin Name: Creative Mail\nVersion: 1.6.9\n*/\n")
z = lambda c: [c * 64]
json.dump({'creative-mail-plugin.php': z('0')}, open(os.path.join(cache, 'creative-mail-by-constant-contact', '1.6.9.json'), 'w'))
json.dump({'creative-mail-plugin.php': z('0'), 'vendor/phpstan/phpstan/bootstrap.php': z('a')},
          open(os.path.join(cache, 'creative-mail-by-constant-contact', '1.6.0.json'), 'w'))
body = b"<?php\nnamespace PHPStan;\nfinal class PharAutoloader { public static function loadClass($c) { require_once 'phar://' . __DIR__ . '/phpstan.phar/src/' . $c . '.php'; } }\nspl_autoload_register([PharAutoloader::class, 'loadClass']);\n"
hits = [h[0] for h in m.prevent_hits(pl + '/vendor/phpstan/phpstan/bootstrap.php', body)] if hasattr(m, 'prevent_hits') else []
check('php_in_twin_dir_leftover' in hits and 'php_in_twin_dir' not in hits, 'left over from 1.6.0: reported as left over, not as the rule that takes files (%s)' % hits)
check(m.in_earlier_cached(pl + '/vendor/phpstan/phpstan/bootstrap.php') == '1.6.0', 'the older version is named')
hits = [h[0] for h in m.prevent_hits(pl + '/vendor/acme/acme/x.php', body)]
check('php_in_twin_dir' in hits, 'in no version: still found (%s)' % hits)
check('php_in_twin_dir' in m.TWO_SIGN_RULES, 'and handed to apply-policy, where one place sign and one list sign do not act')
check('php_in_twin_dir_leftover' in m.PREVENT_REPORT, 'the left-over finding is report-only')
print('%d failed' % fails)
sys.exit(1 if fails else 0)
