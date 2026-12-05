"""The real-time monitor does not quarantine Elementor as a self-healing loader.

v4.39.2's monitor matched self_healing_dropper on 13 files across Elementor
(4.4.2, 3.25.11, 3.5.6, 2.9.14), WooCommerce 11.3.1 and Wordfence 9.2.0 --
including Elementor's core/files/uploads-manager.php -- and quarantines a
critical match the moment the file is written. Every install or update of
those plugins would have moved those files out of the site and broken it.

This is the monitor's own suite for the fix: the committed plugin files go
through monitor.scan() at real wp-content paths and must not come back as
SG.WP.self_healing_dropper; the loader fixtures must, in every location the
locale-cache framework used. tests/test_self_healing_dropper.php checks the
same inputs against Heuristics::evaluate() and the two engines against each
other.

Python 3.6: this loads monitor.py, which runs on AlmaLinux 8's interpreter.
"""
import gzip
import hashlib
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.path.join(REPO, 'backend', 'daemon', 'monitor.py')
FP_DIR = os.path.join(HERE, 'fixtures', 'plugin-fp')
FX_DIR = os.path.join(HERE, 'fixtures', 'self-healing-dropper')
SHD = 'self_healing_dropper'
fails = 0


def check(cond, what):
    global fails
    print(('PASS ' if cond else 'FAIL ') + what)
    if not cond:
        fails += 1


tmp = tempfile.mkdtemp()
os.environ.setdefault('SG_ROOT', tmp)
spec = importlib.util.spec_from_file_location('sg_monitor_shd', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

FLOW = getattr(mon, 'stored_payload_to_file', None)
check(SHD in getattr(mon, 'HEUR_FLOW', {}) and FLOW is not None,
      'the monitor has a data-flow check for this rule -- the regexes alone are what matched Elementor')


def put(rel, data):
    """Write data at <tmp>/home/acct/public_html/<rel>, a path the rule's gate accepts."""
    p = os.path.join(tmp, 'home', 'acct', 'public_html', *rel.split('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as fh:
        fh.write(data)
    return p


# -- Real plugin files that matched on v4.39.2 --------------------------------

rows = []
try:
    with open(os.path.join(FP_DIR, 'MANIFEST.tsv'), 'r') as fh:
        rows = [l.rstrip('\n').split('\t') for l in fh if l.strip() and not l.startswith('#')]
except OSError:
    pass
check(len(rows) == 13, 'all 13 plugin files that matched on v4.39.2 are in the manifest (found %d)' % len(rows))

for slug, ver, rel, sha, _size in rows:
    label = '%s %s %s' % (slug, ver, rel)
    gz = os.path.join(FP_DIR, '%s-%s' % (slug, ver), *(rel + '.gz').split('/'))
    if not os.path.isfile(gz):
        check(False, '%s is on disk -- a missing corpus file means that false positive is no longer tested' % label)
        continue
    with gzip.open(gz, 'rb') as fh:
        data = fh.read()
    if hashlib.sha256(data).hexdigest() != sha:
        check(False, '%s decompresses to the wordpress.org file -- an edited fixture tests something else' % label)
        continue
    p = put('%s-%s/wp-content/plugins/%s/%s' % (slug, ver, slug, rel), data)
    r = mon.scan(p)
    check(r is None or r[0] != 'SG.WP.' + SHD,
          'monitor: %s is not quarantined as a self-healing loader (got %r)' % (label, r))
    check(FLOW is not None and not FLOW(data),
          'monitor: %s does not write a stored value to a file, even where another rule wins' % label)

# -- The loader, every shape and every location -------------------------------

FIXTURES = ['a-db-dropin.txt', 'c-transient-gzinflate-fwrite.txt', 'd-postmeta-base64-put.txt',
            'e-option-raw-php-put.txt', 'e2-option-php-prefix-put.txt',
            'f-a-padded.txt', 'f-c-padded.txt', 'f-d-padded.txt', 'f-e-padded.txt',
            'g-helper-functions.txt']
LOCATIONS = ['wp-content/db.php', 'wp-content/mu-plugins/locale-cache.php', 'wp-content/object-cache.php',
             'wp-content/advanced-cache.php', 'wp-content/plugins/locale-cache/locale-cache.php',
             'wp-content/themes/twentyx/functions.php']

for name in FIXTURES:
    src = os.path.join(FX_DIR, name)
    if not os.path.isfile(src):
        check(False, 'fixture %s is on disk -- without it this shape of loader is untested' % name)
        continue
    with open(src, 'rb') as fh:
        data = fh.read()
    for i, loc in enumerate(LOCATIONS):
        p = put('fx-%s-%d/%s' % (name, i, loc), data)
        r = mon.scan(p)
        check(r == ('SG.WP.' + SHD, 'critical'),
              'monitor: %s at %s is quarantined as SG.WP.%s, critical (got %r)' % (name, loc, SHD, r))

# -- Failure behaviour: never raise in the monitor loop -----------------------

weird = {
    'binary': hashlib.sha256(b'binary').digest() * 2048,
    'no semicolons': b'<?php get_option(1) file_put_contents(' + b'$a=$b' * 40000,
    'truncated': b'<?php $x = get_option("a"); file_put_contents(',
    'not utf-8': b'<?php $x = get_option("\xff\xfe"); fwrite($h, \xc3\x28 $x);',
}
for k in sorted(weird):
    try:
        r = FLOW(weird[k]) if FLOW is not None else None
        check(r is False, 'a %s file is not a loader and does not raise' % k)
    except Exception as e:  # noqa
        check(False, 'a %s file raised %r out of the monitor' % (k, e))

print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
