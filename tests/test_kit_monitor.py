"""The real-time monitor sees the December 2026 web-shell kit, and a tree of
empty directories cannot take its whole watch ceiling.

The kit's php.ini (6,088 copies) and .htaccess files were never opened by the
monitor: interesting() admitted neither name, so creating one in a watched
account raised nothing. The same kit left one account with about 1,000,000
empty nested directories; the inotify set-up walk adds a watch per directory
and stops at max_watches (20,000 by default), so every account walked after
that tree went unwatched.

The rules must agree with Heuristics.php byte for byte: a real-time alert the
next scan contradicts teaches the operator to trust neither. Where PHP is
available this runs both on the same samples and compares.
"""
import os
import sys
import json
import shutil
import tempfile
import subprocess
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.path.join(REPO, 'backend', 'daemon', 'monitor.py')
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


tmp = tempfile.mkdtemp()
os.environ.setdefault('SG_ROOT', tmp)
os.environ['SG_LEARNED_FILE'] = os.path.join(tmp, 'learned.json')
os.environ['SG_LEARNED_SEED'] = os.path.join(REPO, 'backend', 'data', 'learned-seed.json')
spec = importlib.util.spec_from_file_location('sg_monitor_kit', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

KIT_INI = (b'safe_mode = Off\ndisable_functions = NONE\nsafe_mode_gid = OFF\n'
           b'open_basedir = OFF\nexec = ON\nshell_exec = ON')
KIT_HT = (b'<FilesMatch "\\.php$">\nRequire all granted\n</FilesMatch>\nOrder Deny,Allow\n'
          b'<FilesMatch "\\.(html|bash|sh|pl|perl|txt|htm|phtml|css|js|php|png)$">\nAllow From All\n</FilesMatch>\n')
LOCK_HT = (b'<FilesMatch ".(py|exe|phtml|php|PHP|php5|suspected)$">\nOrder Allow,Deny\nDeny from all\n</FilesMatch>\n'
           b'<FilesMatch "^(index.php)$">\nOrder Allow,Deny\nAllow from all\n</FilesMatch>\n')
# Built in memory, never written: a workstation antivirus reacts to uploaders.
STUB = (b"<?php error_reporting(0); if(trim($_GET['f']) == 'f'){ $saw1 = $_FILES['file']['tmp_name']; "
        b"$saw2 = '../'.$_FILES['file']['name']; move_uploaded" + b"_file($saw1, $saw2); } ?>")
MULTIPHP = (b'; cPanel-generated php ini directives, do not edit\nallow_url_fopen = On\ndisplay_errors = Off\n'
            b'max_execution_time = 30\nmemory_limit = 256M\nupload_max_filesize = 64M\n')

# -- What the monitor opens -------------------------------------------------
ok(mon.interesting('/home/a/public_html/php.ini'), 'a php.ini is opened now: the kit\'s was never read')
ok(mon.interesting('/home/a/public_html/wp-content/mu-plugins/.htaccess'), 'and an .htaccess')
ok(not mon.interesting('/home/a/public_html/php.ini-production'), 'php.ini-production is not php.ini')
ok(not mon.interesting('/home/virtfs/a/public_html/php.ini'), 'virtfs is still never opened')

# -- The rules, on files, through scan() as handle() calls it ---------------
d = os.path.join(tmp, 'acct', 'public_html')
os.makedirs(os.path.join(d, 'blog'))


def put(rel, data):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as fh:
        fh.write(data)
    return p.replace('\\', '/')


ok(mon.scan(put('php.ini', KIT_INI)) == ('SG.WP.kit_php_ini', 'high'),
   'the kit php.ini is SG.WP.kit_php_ini at high, as the scanner names it')
ok(mon.scan(put('blog/php.ini', KIT_INI + b'\nmemory_limit = 256M\n')) == ('SG.WP.kit_php_ini', 'high'),
   'the kit lines in a customer php.ini are found too (the policy decides it stays)')
ok(mon.scan(put('x/php.ini', MULTIPHP)) is None, 'a MultiPHP INI Editor php.ini is not')
ok(mon.scan(put('y/php.ini', b'disable_functions =\n;open_basedir = /home\n')) is None,
   'an empty disable_functions and a commented open_basedir are not')
ok(mon.scan(put('wp-content/mu-plugins/.htaccess', KIT_HT)) == ('SG.WP.kit_htaccess', 'high'),
   'the kit .htaccess is found')
ok(mon.scan(put('wp-includes/.htaccess', LOCK_HT)) == ('SG.WP.lock_htaccess', 'high'),
   'the lock .htaccess is found')
ok(mon.scan(put('.htaccess', b'# eval(base64_decode($x)) mentioned in a comment\nRewriteEngine On\n')) is None,
   'an .htaccess is judged by the kit rules only: the PHP patterns never see it')
big = put('z/php.ini', KIT_INI + b'\n;' + b'x' * (mon.KIT_CONFIG_MAX + 10))
ok(mon.scan(big) is None, 'a php.ini over 1 MiB is not read for the kit rules')
ok(mon.scan(put('well-known/acme-challenge/a/b/x.php', b'<?php $x = 1;')) == ('SG.WP.fake_well_known', 'high'),
   'PHP under a fake well-known is found')
r = mon.scan(put('.well-known/acme-challenge/x.php', b'<?php $x = 1;'))
ok(r is None or 'fake_well_known' not in r[0], 'PHP under the real .well-known is not')
ok(mon.heuristic('/home/a/public_html/a1b2c3d/k9m8n7p/index.php', STUB) == ('kit_upload_stub', 'high'),
   'the kit uploader stub is found')
wp = (b"<?php $new_file = $uploads['path'] . \"/$filename\"; if ('upload' === $_GET['action']) {}\n"
      b"@move_uploaded" + b"_file($file['tmp_name'], $new_file);")
ok(mon.heuristic('/home/a/public_html/wp-admin/includes/file.php', wp) is None,
   'WordPress core\'s upload handler is not')
ok(mon.learned_exact(KIT_INI) == ('SG.Learned.exact.web-shell-kit-2026-12', 'medium'),
   'the shipped fingerprint of the kit php.ini is read by the monitor too')
ok(mon.scan(put('assets/q/.htaccess', KIT_INI)) == ('SG.Learned.exact.web-shell-kit-2026-12', 'medium'),
   'a kit file under another config name is matched by its shipped fingerprint')
ok(mon.is_htaccess(put('k/.htaccess', KIT_HT)), '.htaccess findings still go through is_htaccess(): left in place')

# -- Same answers as Heuristics.php ----------------------------------------
php = os.environ.get('PHP_BIN') or shutil.which('php') or os.path.join(REPO, 'php', 'php.exe')
samples = [('php.ini', KIT_INI), ('php.ini', KIT_INI.replace(b'\n', b'\r\n')), ('php.ini', MULTIPHP),
           ('php.ini', b'shell_exec = "On" ; x\n'), ('php.ini', b'disable_functions=none\nopen_basedir=none\n'),
           ('php.ini', b'disable_functions = NONE\n'), ('php.ini', b';exec = ON\n'),
           ('.htaccess', KIT_HT), ('.htaccess', LOCK_HT), ('.htaccess', KIT_HT.lower()),
           ('.htaccess', b'<FilesMatch "\\.(?i:php)$">\nRequire all denied\n</FilesMatch>\n'),
           ('.htaccess', b'# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n')]
if os.path.isfile(php) or shutil.which(php):
    sf = os.path.join(tmp, 'samples.json')
    with open(sf, 'w') as fh:
        json.dump([[n, s.decode('latin-1')] for n, s in samples], fh)
    code = ("$c = require '%s'; $o = [];"
            "foreach (json_decode(file_get_contents($argv[1]), true) as [$n, $s]) {"
            " $s = mb_convert_encoding($s, 'ISO-8859-1', 'UTF-8');"
            " $h = Heuristics::evaluate('/home/a/public_html/' . $n, $s); $o[] = $h['name'] ?? null; }"
            "echo json_encode($o);" % os.path.join(REPO, 'tests', 'bootstrap.php').replace('\\', '/'))
    try:
        out = subprocess.run([php, '-d', 'display_errors=stderr', '-r', code, sf],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120).stdout.decode()
        theirs = json.loads(out.strip().splitlines()[-1])
    except Exception as e:
        theirs = None
        ok(False, 'PHP ran the same samples (%s)' % e)
    if theirs is not None:
        for (n, s), t in zip(samples, theirs):
            ours = mon.kit_config('/home/a/public_html/' + n, s)
            ok(ours == t, 'monitor and scanner agree on a %s sample: %r vs %r' % (n, ours, t))
else:
    print('  (no PHP binary: the PHP side of the comparison runs in docker)')

# -- A tree of empty directories does not take the watch ceiling ------------
mon.ANOMALY_MIN_DIRS = 60          # the real 10,000 runs in docker
home = os.path.join(tmp, 'h')
SEP = __import__('re').escape(os.sep)
mon._HOME_DIR = __import__('re').compile('^' + __import__('re').escape(home) + SEP + '[^' + SEP + ']+$')
norm = lambda p: p.replace(os.sep, '/')
for top in ('acme-challenge', 'pki-validation'):
    for i in range(8):
        for k in range(8):
            os.makedirs(os.path.join(home, 'junk', 'public_html', 'well-known', top, 'a%d' % i, 'b%d' % k))
for u in ('anna', 'zed'):
    os.makedirs(os.path.join(home, u, 'public_html', 'wp-content', 'plugins', 'p'))
    open(os.path.join(home, u, 'public_html', 'index.php'), 'w').write('<?php')


class FakeIno(object):
    def __init__(self):
        self.n = 0
        self.removed = []

    def add_watch(self, path, fl):
        self.n += 1
        return self.n

    def rm_watch(self, wd):
        self.removed.append(wd)


# The set-up walk of run_inotify(), as written there.
ino, wds = FakeIno(), {}
cutter = mon.AnomalyCut(home)
for root, dirs, files in os.walk(home):
    if not cutter.visit(root, dirs, files):
        if cutter.just_cut:
            mon.drop_watches_under(ino, wds, cutter.cut)
        continue
    dirs.sort()
    wds[ino.add_watch(root, 0)] = root
watched = set(norm(w) for w in wds.values())
wk = norm(home) + '/junk/public_html/well-known'
ok([norm(c[0]) for c in cutter.cuts] == [wk], 'one cut, at well-known itself: %r' % (cutter.cuts,))
ok(cutter.cuts and cutter.cuts[0][1] <= mon.ANOMALY_MIN_DIRS, 'no more than the threshold walked inside it')
ok(not any(p.startswith(wk + '/') for p in watched), 'and the watches it took are given back')
ok(wk in watched, 'the cut directory itself stays watched')
ok(norm(home) + '/zed/public_html/wp-content/plugins/p' in watched and norm(home) + '/anna/public_html' in watched,
   'accounts walked before and after the tree are still watched')
ok(len(ino.removed) > 0, 'rm_watch was called for the released watches')

# -- Round 2: fake_well_known needs the kit's context (Shakaal, 2026-12-05) ---
# Elementor 4.4.2 ships eleven PHP files in .../discovery/well-known/; the
# path-only rule deleted all of them at high severity.
EL = '/home/a/public_html/wp-content/plugins/elementor/modules/agents/components/discovery/well-known/'
ok(mon.heuristic(EL + 'agent-card.php', b'<?php namespace Elementor; class Agent_Card {}') is None,
   'Elementor\'s own well-known PHP is not fake_well_known')
ok(mon.heuristic('/home/a/public_html/vendor/x/well-known/acme-challenge/a/b/x.php', b'<?php $x = 1;') is None,
   'nor anything under vendor/')
ok(mon.heuristic('/home/a/public_html/well-known/x.php', b'<?php $x = 1;') is None,
   'a bare well-known with nothing of the kit about it is not enough')
ok(mon.heuristic('/home/a/public_html/well-known/d/k3m9x2p/a8b7c6d/x.php', b'<?php $x = 1;') == ('fake_well_known', 'high'),
   'two random seven-character directories below it are')
ok(mon.heuristic('/home/a/public_html/.well-known/acme-challenge/well-known/y.php', b'<?php $x = 1;') is None,
   'a well-known nested under the real .well-known, without kit context, is not')
ctxd = os.path.join(d, 'ctx', 'well-known', 'api')
os.makedirs(ctxd)
with open(os.path.join(d, 'ctx', 'php.ini'), 'wb') as fh:
    fh.write(KIT_INI)
mon._KIT_DIR_CACHE.clear()
ok(mon.heuristic(os.path.join(ctxd, 'x.php'), b'<?php $x = 1;') == ('fake_well_known', 'high'),
   'the kit php.ini in the directory holding well-known is context')

# -- Round 2: where the cut lands ---------------------------------------------
# The first version cut the highest sparse directory that was not a home or
# docroot. With the junk walked first that was wp-content, ~/tmp, ~/sites or
# an images/ folder -- and the plugins, themes and addon docroots under them
# that had not been walked yet were never watched.
home2 = os.path.join(tmp, 'h2')
mon._HOME_DIR = __import__('re').compile('^' + __import__('re').escape(home2) + SEP + '[^' + SEP + ']+$')


def junk(base, n=8):
    for i in range(n):
        for k in range(n):
            os.makedirs(os.path.join(base, 'acme-challenge', 'a%d' % i, 'b%d' % k))


def touch(p, data=b'x'):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as fh:
        fh.write(data)


J = lambda *a: os.path.join(home2, *a)
junk(J('wpc', 'public_html', 'wp-content', 'well-known'))
os.makedirs(J('wpc', 'public_html', 'wp-content', 'plugins', 'aplug'))
junk(J('tmpa', 'tmp', 'well-known'))
touch(J('tmpa', 'tmp', 'aaa-real', 'notes.txt'))   # real content: an empty folder has nothing to watch for
junk(J('img', 'public_html', 'images', 'well-known'))
touch(J('img', 'public_html', 'images', 'logo.png'))
os.makedirs(J('img', 'public_html', 'images', 'aaa-gallery'))
junk(J('addon', 'sites', 'shop.example', 'well-known'))
os.makedirs(J('addon', 'sites', 'shop.example', 'blog', 'wp-content', 'plugins', 'aplug'))
for i in range(10):
    for k in range(10):
        os.makedirs(J('cache', 'public_html', 'wp-content', 'cache', 'page', 'x%d' % i, 'y%d' % k))
mon._docroots = {J('addon', 'sites', 'shop.example')}
mon._docroots_above = None

ino, wds = FakeIno(), {}
cutter = mon.AnomalyCut(home2)
for root, dirs, files in os.walk(home2):
    if not cutter.visit(root, dirs, files):
        if cutter.just_cut:
            mon.drop_watches_under(ino, wds, cutter.cut)
        continue
    dirs.sort(reverse=True)         # the junk ("well-known") before what sits beside it
    wds[ino.add_watch(root, 0)] = root
watched = set(norm(w) for w in wds.values())
cuts = sorted(norm(c[0]) for c in cutter.cuts)
H = norm(home2)
ok(cuts == sorted([H + '/wpc/public_html/wp-content/well-known', H + '/tmpa/tmp/well-known',
                   H + '/img/public_html/images/well-known', H + '/addon/sites/shop.example/well-known']),
   'each cut is the junk root itself, never wp-content, ~/tmp, images/ or ~/sites: %r' % (cuts,))
ok(H + '/wpc/public_html/wp-content/plugins/aplug' in watched,
   'a plugin beside junk walked first in wp-content is still watched')
ok(H + '/tmpa/tmp/aaa-real' in watched, 'so is the rest of ~/tmp')
ok(H + '/img/public_html/images/aaa-gallery' in watched, 'and of an images/ folder with images in it')
ok(H + '/addon/sites/shop.example/blog/wp-content/plugins/aplug' in watched,
   'and an addon docroot under ~/sites')
ok(not any(c.startswith(H + '/cache/') for c in cuts),
   'a purged page cache of %d near-empty directories is not cut' % 111)
ok(H + '/cache/public_html/wp-content/cache/page/x9/y9' in watched, 'and is still watched')

# -- Round 3 (Shakaal round 2): a plain folder, and junk directly in a home ---
# R2-1: assets/{css,js,<junk>} with the junk walked first was cut whole at
# assets/, so css/ and js/ went unwatched. R2-2: 30,000 junk directories in
# ~/well-known were never cut (every directory directly in a home was
# protected), took the whole 20,000-watch cap, and a shell written in another
# account was found only by the sweep, 4.5 minutes later.
home3 = os.path.join(tmp, 'h3')
mon._HOME_DIR = __import__('re').compile('^' + __import__('re').escape(home3) + SEP + '[^' + SEP + ']+$')
K = lambda *a: os.path.join(home3, *a)
junk(K('plain', 'public_html', 'assets', 'well-known'))
touch(K('plain', 'public_html', 'assets', 'css', 'site.css'))
touch(K('plain', 'public_html', 'assets', 'js', 'lib', 'app.js'))
junk(K('plain', 'well-known'))                     # directly in the home
touch(K('plain', 'public_html', 'index.php'))
os.makedirs(K('zother', 'public_html', 'wp-content', 'plugins', 'p'))
ino, wds = FakeIno(), {}
cutter = mon.AnomalyCut(home3)
for root, dirs, files in os.walk(home3):
    if not cutter.visit(root, dirs, files):
        if cutter.just_cut:
            mon.drop_watches_under(ino, wds, cutter.cut)
        continue
    dirs.sort(reverse=True)         # well-known before css/js, and before public_html
    wds[ino.add_watch(root, 0)] = root
watched = set(norm(w) for w in wds.values())
cuts = sorted(norm(c[0]) for c in cutter.cuts)
H3 = norm(home3)
ok(cuts == [H3 + '/plain/public_html/assets/well-known', H3 + '/plain/well-known'],
   'the cut is the junk, not assets/, and junk directly in a home is cut: %r' % (cuts,))
ok(H3 + '/plain/public_html/assets/css' in watched and H3 + '/plain/public_html/assets/js/lib' in watched,
   'css/ and js/ beside the junk are watched, though the junk was walked first')
ok(H3 + '/zother/public_html/wp-content/plugins/p' in watched,
   'and the account walked after the home-level junk is watched')
ok(len(wds) < 3 * mon.ANOMALY_MIN_DIRS, 'the junk did not take the watches (%d held)' % len(wds))

src = open(DAEMON, encoding='utf-8').read()
ok(src.count('AnomalyCut(') == 5, 'every walk in the monitor (set-up, re-walk, new tree, polling) applies the cut')
ok("cutter = AnomalyCut(root, root_protected=False)" in src,
   'a new directory is not protected from the cut: if it is the junk tree, it is the one cut')

shutil.rmtree(tmp, ignore_errors=True)
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
