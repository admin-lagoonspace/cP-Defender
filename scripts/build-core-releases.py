#!/usr/bin/env python3
"""Build backend/data/wp-core-releases.json (SERV-84).

Every WordPress release from 5.0 on, as wordpress.org publishes it: for each
path, its bundled themes and plugins included, the md5 of every content it ever had and the releases that shipped
it. Both engines use it to say "this is the official file of another release"
without asking anyone. en_US only; see CoreReleases.php for the other locales.

    python scripts/build-core-releases.py [--cache DIR]

Run before a release, after a new WordPress is out. Answers already in --cache
are not asked for again. Gives the same bytes for the same answers.

Format: {"v": [versions, oldest first],
         "s": [[first, last, first, last...], ...]     runs of indexes into v
         "f": {path: "<md5 hex>:<index into s> ..."}}
"""
import json
import os
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API = 'https://api.wordpress.org/core/'
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'backend', 'data',
                   'wp-core-releases.json')
FLOOR = (5, 0)


def get(url):
    for wait in (2, 5, 15, 0):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'ServerScrub core-integrity'})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode('utf-8'))
        except Exception as e:
            err = e
            time.sleep(wait)
    raise SystemExit('cannot fetch %s: %s' % (url, err))


def key(v):
    return tuple(int(x) for x in v.split('.'))


def sums(version, cache):
    f = os.path.join(cache, version + '.json')
    if os.path.isfile(f):
        with open(f) as fh:
            return json.load(fh)
    j = get(API + 'checksums/1.0/?version=%s&locale=en_US' % version).get('checksums')
    if isinstance(j, dict) and isinstance(j.get(version), dict):
        j = j[version]
    if not j:
        raise SystemExit('wordpress.org has no checksums for %s' % version)
    with open(f, 'w') as fh:
        json.dump(j, fh)
    return j


def main():
    cache = sys.argv[sys.argv.index('--cache') + 1] if '--cache' in sys.argv else os.path.join(tempfile.gettempdir(), 'wp-core-sums')
    os.makedirs(cache, exist_ok=True)
    versions = sorted((v for v in get(API + 'stable-check/1.0/') if key(v) >= FLOOR), key=key)
    with ThreadPoolExecutor(4) as ex:
        lists = list(ex.map(lambda v: sums(v, cache), versions))
    seen = {}
    for i, lst in enumerate(lists):
        for rel, md5 in lst.items():
            seen.setdefault(rel, {}).setdefault(md5, []).append(i)
    sets, index = [], {}

    def set_id(ix):
        runs = []
        for i in ix:
            if runs and runs[-1] == i - 1:
                runs[-1] = i
            else:
                runs += [i, i]
        t = tuple(runs)
        if t not in index:
            index[t] = len(sets)
            sets.append(runs)
        return index[t]

    files = {rel: ' '.join('%s:%d' % (m, set_id(ix)) for m, ix in sorted(seen[rel].items())) for rel in sorted(seen)}
    raw = json.dumps({'v': versions, 's': sets, 'f': files}, separators=(',', ':')).encode('ascii')
    if len(raw) > 5 * 1024 * 1024:
        raise SystemExit('more than 5 MB: %d' % len(raw))
    with open(OUT, 'wb') as fh:
        fh.write(raw)
    print('%d releases, %s to %s, %d paths, %d contents, %d bytes' % (
        len(versions), versions[0], versions[-1], len(files), sum(len(x) for x in seen.values()), len(raw)))


if __name__ == '__main__':
    main()
