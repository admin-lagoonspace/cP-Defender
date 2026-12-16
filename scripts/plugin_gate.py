#!/usr/bin/env python3
"""The popular-plugin release gate (SERV-44 R7-R11, SERV-45 R6).

WHY THIS EXISTS
---------------
Most WordPress sites on the production server run Elementor. A rule that
removes an Elementor, WooCommerce or backup-plugin file takes a paying
customer's site down with nobody watching, which is worse than the attack the
rule was written for. It has happened: the first fake_well_known rule deleted
eleven Elementor 4.4.2 files at high severity.

So every file of every pinned plugin zip in tests/gate/plugin-gate.tsv is run
through BOTH engines' own per-file verdicts (tests/gate/gate_php.php and
tests/gate/gate_monitor.py), placed where WordPress puts it. Any finding from a
SERV-45 rule fails the gate. Findings from other rules are printed as SERV-44's
scope; SERV-44 turns them into failures when its fixes land (one manifest, one
runner -- there must never be two).

Fails CLOSED: no PHP, no Python, a download that fails, a zip whose sha256
differs from the manifest -- each is a failure, never a skip. There is no
environment variable that skips it.

Elementor Pro is not covered by this gate; its coverage comes from a read-only
dry run on production, done outside the repo (see tests/gate/README.md).

OFFICIAL FILES: the product does not report a heuristic on a file whose sha256
is the one wordpress.org publishes (OfficialChecksums). The gate used to fetch
those lists live, and both engines answer "unknown" when a fetch fails: the
repo's Windows PHP has no CA bundle, so every fetch failed there, and in docker
the count moved with the network (6 lines, then 7, on the same files). The
rules were then loosened to make five official files pass, which let real kits
through (458fda1, reverted). The hashes are now pinned in
tests/gate/official-sums.tsv and the engines make no request, so the result
is the same online and offline. Only those exact bytes at that path in that
release are suppressed; any other official file a rule starts to hit fails the
gate until somebody looks at it and pins it.

Usage: python scripts/plugin_gate.py [--php PATH] [--pin] [--pin-sums] [--only slug,slug]
  --pin       fill in sha256 values the manifest leaves as '-' (when adding a row)
  --pin-sums  append an official-sums.tsv row for a gated match on a file whose
              hash wordpress.org's own list carries (needs the network)
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(REPO, 'tests', 'gate', 'plugin-gate.tsv')
SUMS = os.path.join(REPO, 'tests', 'gate', 'official-sums.tsv')


def cache_dir():
    d = os.environ.get('SG_GATE_CACHE')
    if not d:
        base = os.environ.get('LOCALAPPDATA') or os.path.join(os.path.expanduser('~'), '.cache')
        d = os.path.join(base, 'serverscrub-gate')
    os.makedirs(d, exist_ok=True)
    return d


def rows():
    out = []
    with open(MANIFEST, encoding='utf-8') as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            f = line.split('\t')
            if len(f) != 5:
                raise SystemExit('plugin-gate.tsv line %d: expected 5 tab-separated fields' % n)
            out.append({'slug': f[0], 'version': f[1], 'place': f[2], 'url': f[3], 'sha256': f[4], 'line': n})
    return out


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as fh:
        for b in iter(lambda: fh.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def fetch(row):
    """The cached zip, downloaded once. (path, error)."""
    p = os.path.join(cache_dir(), os.path.basename(row['url']))
    if not os.path.isfile(p):
        if not row['url'].startswith('https://'):
            return None, 'only https downloads are allowed'
        try:
            req = urllib.request.Request(row['url'], headers={'User-Agent': 'ServerScrub plugin gate'})
            data = urllib.request.urlopen(req, timeout=120).read()
        except Exception as e:
            return None, 'download failed: %s' % e
        with open(p + '.part', 'wb') as fh:
            fh.write(data)
        os.replace(p + '.part', p)
    return p, ''


def official_sums():
    """(slug, version) -> {rel: [sha256]} from official-sums.tsv."""
    out = {}
    with open(SUMS, encoding='utf-8') as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            f = line.split('\t')
            if len(f) != 4 or not re.match(r'^[0-9a-f]{64}$', f[3]):
                raise SystemExit('official-sums.tsv line %d: expected slug, version, path, sha256' % n)
            out.setdefault((f[0], f[1]), {}).setdefault(f[2], []).append(f[3])
    return out


def seed_sums(d, row, pinned):
    """The product's own checksum cache, holding the pinned hashes only.

    A release with none gets the product's "wordpress.org has no list" marker,
    so neither engine asks the network.
    """
    os.makedirs(os.path.join(d, row['slug']), exist_ok=True)
    f = os.path.join(d, row['slug'], row['version'] + '.json')
    if pinned:
        with open(f, 'w', encoding='utf-8') as fh:
            json.dump(pinned, fh)
    else:
        open(f + '.miss', 'w').close()


_live = {}


def seed_hashes():
    """sha256 -> where the shipped fingerprint came from (learned-seed.json, exact rows)."""
    with open(os.path.join(REPO, 'backend', 'data', 'learned-seed.json'), encoding='utf-8') as fh:
        return {r['value']: r.get('from', '?') for r in json.load(fh) if r.get('kind') == 'exact'}


def wrong_fingerprints(work, seed, hashes=None):
    """Files of an official package that a shipped fingerprint calls malware (SERV-77).

    `hashes` (rel -> sha256, from extract) saves opening every file again: on
    Windows the first read of a file just written waits for the real-time virus
    scan, which made this step most of the gate's hour (8.8 s of 10.6 s for
    Contact Form 7's 218 files; WooCommerce and Jetpack have thousands)."""
    out = []
    if hashes is not None:
        return [(rel, h, seed[h]) for rel, h in sorted(hashes.items()) if h in seed]
    for d, _, files in os.walk(work):
        for n in files:
            h = sha256_file(os.path.join(d, n))
            if h in seed:
                out.append((os.path.relpath(os.path.join(d, n), work).replace(os.sep, '/'), h, seed[h]))
    return out


def live_list(row):
    """--pin-sums only: wordpress.org's published list, rel -> [sha256]."""
    k = (row['slug'], row['version'])
    if k not in _live:
        url = 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json' % k
        req = urllib.request.Request(url, headers={'User-Agent': 'ServerScrub plugin gate'})
        j = json.loads(urllib.request.urlopen(req, timeout=60).read().decode('utf-8'))
        if j.get('version') != row['version']:
            raise SystemExit('%s: the list is for version %s' % (url, j.get('version')))
        _live[k] = {}
        for rel, h in j['files'].items():
            v = h.get('sha256')
            _live[k][rel] = v if isinstance(v, list) else [v]
    return _live[k]


def extract(zp, row, dest, hashes=None):
    """Into dest/home/gateacct/public_html/..., where WordPress puts it.

    With `hashes`, also each file's sha256 by its path under dest."""
    site = os.path.join(dest, 'home', 'gateacct', 'public_html')
    if row['place'] == 'core':
        base, strip = site, 'wordpress/'
    elif row['place'] == 'theme':
        base, strip = os.path.join(site, 'wp-content', 'themes', row['slug']), row['slug'] + '/'
    else:
        base, strip = os.path.join(site, 'wp-content', 'plugins', row['slug']), row['slug'] + '/'
    n = 0
    with zipfile.ZipFile(zp) as z:
        for info in z.infolist():
            name = info.filename
            if name.endswith('/') or not name.startswith(strip) or '..' in name.split('/'):
                continue
            rel = name[len(strip):]
            out = os.path.join(base, *rel.split('/'))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            h = hashlib.sha256()
            with z.open(info) as src, open(out, 'wb') as dst:
                for b in iter(lambda: src.read(1 << 20), b''):
                    h.update(b)
                    dst.write(b)
            if hashes is not None:
                hashes[os.path.relpath(out, dest).replace(os.sep, '/')] = h.hexdigest()
            n += 1
    return n


# Older heuristic rules the gate also holds at zero. A production dry run
# of SERV-46 found 1,392 high/critical hits from these on files byte-identical
# to wordpress.org's official plugin releases (Elementor, WooCommerce,
# Jetpack, ACF, Contact Form 7 and more): every one would have been a
# customer's working plugin file reported, and with auto-quarantine moved.
GATED = {'charmap_obfuscation', 'login_token_plant', 'auth_cookie_from_request', 'admin_creator',
         'self_healing_dropper', 'self_deleting_script', 'session_cookie_harvest',
         'upload_backdoor_gifmask'}


def find_php(explicit):
    if explicit:
        return explicit
    for c in (os.path.join(REPO, 'php', 'php.exe'), os.path.join(REPO, 'php', 'php'), 'php'):
        try:
            subprocess.run([c, '-v'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            return c
        except Exception:
            continue
    return None


def run_engine(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    lines = [l for l in (r.stdout or '').splitlines() if l.startswith('{')]
    found, summary = [], None
    for l in lines:
        o = json.loads(l)
        if o.get('summary'):
            summary = o
        else:
            found.append(o)
    if r.returncode != 0 or summary is None:
        return None, (r.stderr or r.stdout or '').strip()[-400:]
    return (found, summary), ''


def main():
    args = sys.argv[1:]
    php = find_php(args[args.index('--php') + 1] if '--php' in args else None)
    pin = '--pin' in args
    pin_sums = '--pin-sums' in args
    sums_pinned = official_sums()
    new_sums = set()
    # No engine may reach wordpress.org: a verdict that depends on a fetch is a
    # different verdict on a different day.
    os.environ['SG_WPORG_DL'] = os.environ['SG_WPORG_API'] = 'file:///nonexistent-sg-gate'
    if php is None:
        print('GATE FAILED: no PHP interpreter to run the scanner verdict')
        return 1
    fails = []
    seed = seed_hashes()
    pinned = {}
    other = 0
    others = {}
    suppressed = 0
    # --only a,b: those slugs alone (a quick check while adding rows; the
    # gate that counts is the run with no --only).
    only = set(args[args.index('--only') + 1].split(',')) if '--only' in args else None
    for row in rows():
        if only is not None and row['slug'] not in only:
            continue
        label = '%s %s' % (row['slug'], row['version'])
        zp, err = fetch(row)
        if zp is None:
            fails.append('%s: %s' % (label, err))
            continue
        got = sha256_file(zp)
        if row['sha256'] == '-':
            if pin:
                pinned[row['line']] = got
            else:
                fails.append('%s: not pinned in the manifest (run with --pin when adding a row)' % label)
                continue
        elif got != row['sha256']:
            fails.append('%s: sha256 %s does not match the manifest %s' % (label, got, row['sha256']))
            continue
        work = tempfile.mkdtemp(prefix='sg-gate-')
        # One checksum cache for both engines, as on a server.
        sums = tempfile.mkdtemp(prefix='sg-gate-sums-')
        seed_sums(sums, row, sums_pinned.get((row['slug'], row['version'])))
        os.environ['SG_PLUGIN_SUMS_CACHE'] = sums
        try:
            hashes = {}
            n = extract(zp, row, work, hashes)
            for rel, h, src in wrong_fingerprints(work, seed, hashes):
                fails.append('%s: the shipped fingerprint %s (%s) is the genuine file %s' % (label, h[:16], src, rel))
            res = {}
            for eng, cmd in (('scanner', [php, os.path.join(REPO, 'tests', 'gate', 'gate_php.php'), work]),
                             ('monitor', [sys.executable, os.path.join(REPO, 'tests', 'gate', 'gate_monitor.py'), work])):
                out, err = run_engine(cmd)
                if out is None:
                    fails.append('%s: the %s verdict could not run: %s' % (label, eng, err))
                    continue
                res[eng] = out
                for f in out[0]:
                    if str(f.get('rule', '')).startswith('SG.Learned.'):
                        fails.append('%s, %s, %s: a shipped fingerprint matches a genuine file: %s' % (eng, label, f['path'], f['rule']))
                        continue
                    if (not f.get('serv45') and str(f.get('rule', '')).split('.')[-1] in GATED
                            and f.get('official')):
                        # wordpress.org's own file: the product records it as a
                        # fingerprint check only (OfficialChecksums). Counted,
                        # so a rule that regresses on official code stays visible.
                        suppressed += 1
                        continue
                    if (pin_sums and row['place'] == 'plugin' and not f.get('serv45')
                            and str(f.get('rule', '')).split('.')[-1] in GATED):
                        rel = f['path'].split('/wp-content/plugins/' + row['slug'] + '/', 1)[-1]
                        h = sha256_file(os.path.join(work, *f['path'].split('/')))
                        if h in live_list(row).get(rel, []):
                            new_sums.add((row['slug'], row['version'], rel, h))
                            continue
                    # 'acts': the product would move the file. No rule may do that
                    # to a release the gate knows, whatever its name (SERV-73).
                    if (f.get('serv45') or (f.get('acts') and not f.get('official'))
                            or str(f.get('rule', '')).split('.')[-1] in GATED):
                        fails.append('%s, %s, %s, %s, %s' % (eng, label, f['path'], f['rule'], f['severity']))
                    else:
                        other += 1
                        others[(eng, str(f.get('rule', ''))[:70])] = others.get((eng, str(f.get('rule', ''))[:70]), 0) + 1
            print('  %-34s %5d files  scanner read %s, monitor read %s, gated findings %d' % (
                label, n,
                res['scanner'][1]['read'] if 'scanner' in res else '-',
                res['monitor'][1]['read'] if 'monitor' in res else '-',
                sum(1 for e in res.values() for f in e[0]
                    if f.get('serv45') or str(f.get('rule', '')).split('.')[-1] in GATED)))
        finally:
            shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(sums, ignore_errors=True)
    if pinned:
        with open(MANIFEST, encoding='utf-8') as fh:
            lines = fh.read().split('\n')
        for ln, h in pinned.items():
            f = lines[ln - 1].split('\t')
            f[4] = h
            lines[ln - 1] = '\t'.join(f)
        with open(MANIFEST, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('\n'.join(lines))
        print('  pinned %d row(s) in plugin-gate.tsv' % len(pinned))
    if new_sums:
        with open(SUMS, 'a', encoding='utf-8', newline='\n') as fh:
            for t in sorted(new_sums):
                fh.write('\t'.join(t) + '\n')
        print('  pinned %d official file(s) in official-sums.tsv; read each one before committing, '
              'then run the gate again' % len(new_sums))
    print('  Elementor Pro is not covered by this gate; its coverage comes from a read-only dry run on '
          'production, done outside the repo.')
    if suppressed:
        print('  %d gated-rule match(es) on files byte-identical to wordpress.org\'s release: '
              'suppressed by checksum, as the product does' % suppressed)
    if other:
        print('  %d finding(s) from rules that only report and are not gated:' % other)
        for (eng, rule), n in sorted(others.items(), key=lambda kv: -kv[1])[:40]:
            print('    %-8s %-60s %d' % (eng, rule, n))
    if fails:
        print('GATE FAILED (%d):' % len(fails))
        for f in fails[:200]:
            print('    ' + f)
        return 1
    print('GATE PASSED: zero SERV-45 or gated-rule findings on every corpus file, both engines')
    return 0


if __name__ == '__main__':
    sys.exit(main())
