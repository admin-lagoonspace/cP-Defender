#!/usr/bin/env python3
""""Already up to date" may only be printed on evidence a cache cannot fake.

Reported symptom (2026-11-23): the operator upgraded production minutes after
v4.37.8 was published and was told

    Already up to date - v4.37.7

That sentence was produced honestly, from evidence that was five minutes old,
and nothing in the output hinted that it might be. On a security product a
confident wrong negative about patch level is the same class of defect as the
WAF reporting action='block' while blocking nothing.

The two mitigations that were supposed to prevent it were ALREADY SHIPPED in
the copy that ran (git diff v4.37.7 HEAD -- update.sh was empty), and both
missed, for reasons measured the same day:

  1. ?cb= does not defeat raw.githubusercontent.com's edge cache. Same object,
     two consecutive requests:

       .../main/latest.json                   -> X-Cache: MISS  ETag "f7a7cab..."
       .../main/latest.json?cb=17954488137754 -> X-Cache: HIT   ETag "f7a7cab..."

     Identical ETag, cache HIT on the "cache-busted" url: the query string is
     not part of Fastly's cache key. The branch path carries max-age=300.

  2. The cross-check built to catch exactly that cannot fire on that channel:
     https://raw.githubusercontent.com/<repo>/main/latest/VERSION is a 404,
     because there is no latest/ tree in the repo. A 404 was being treated as
     "nothing to cross-check", which reads downstream as "cross-check passed".

What cannot be stale is a path that NAMES the version: the manifest committed
under the release tag (.../<repo>/v4.37.8/latest.json, measured correct on the
first request) and the per-build copy on the CDN. These tests execute the real
blocks out of update.sh and upgrade.sh against a stubbed curl, so a revert
fails them rather than a reworded comment.

And the second half: upgrade.sh was the unfixed twin. It took the FIRST channel
that answered, and when that channel (the CDN, frozen at 4.37.0 since
September) was behind the install it printed "Refusing to downgrade" and exited
1 WITHOUT EVER REACHING update.sh. The frozen mirror did not merely fail to
help, it blocked the documented upgrade path outright.

SERV-250 (4.43.3): GitHub is no longer a channel. The tag-listing cases went
with it, since _immutable_channel_version has no ref listing to read on a file
channel; they are replaced by an assertion that nothing off the release hosts
is asked. The two-channel cases now use a second FILE channel (the legacy host
update.sh still tries), corroborated the way a file channel is: through
latest/VERSION and the per-build v<ver>/latest.json.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
UPDATE_SH = os.path.join(REPO, 'update.sh')
UPGRADE_SH = os.path.join(REPO, 'upgrade.sh')

_passed = 0
_failed = 0


def ok(cond, what):
    global _passed, _failed
    if cond:
        _passed += 1
        print('PASS ' + what)
    else:
        _failed += 1
        print('FAIL ' + what)


def eq(expected, actual, what):
    ok(expected == actual, what + ('' if expected == actual
                                   else '  (expected %r, got %r)' % (expected, actual)))


# ── Pull the real code out of the scripts, by marker ─────────────────────────
#
# By marker and not by line number or character window, so the tests follow the
# code when it moves instead of quietly testing the wrong lines. A fixed slice
# has already broken here once when the function above it grew.

def _block(src, first_line, last_line):
    lines = src.splitlines()
    try:
        i = next(n for n, l in enumerate(lines) if l.startswith(first_line))
    except StopIteration:
        raise AssertionError('no longer contains: ' + first_line)
    try:
        j = next(n for n, l in enumerate(lines[i + 1:], i + 1) if l == last_line)
    except StopIteration:
        raise AssertionError('no closing %r after %r' % (last_line, first_line))
    return '\n'.join(lines[i:j + 1])


def _between(src, first_line, stop_line):
    """Everything from the line starting with `first_line` up to, but not
    including, the line starting with `stop_line`."""
    lines = src.splitlines()
    try:
        i = next(n for n, l in enumerate(lines) if l.startswith(first_line))
    except StopIteration:
        raise AssertionError('no longer contains: ' + first_line)
    try:
        j = next(n for n, l in enumerate(lines[i + 1:], i + 1) if l.startswith(stop_line))
    except StopIteration:
        raise AssertionError('no %r after %r' % (stop_line, first_line))
    return '\n'.join(lines[i:j])


with open(UPDATE_SH, encoding='utf-8') as fh:
    UPD = fh.read()
with open(UPGRADE_SH, encoding='utf-8') as fh:
    UPG = fh.read()

PINNED_FN   = _block(UPD, '_pinned_manifest_url() {', '}')
IMMUTABLE_FN = _block(UPD, '_immutable_channel_version() {', '}')
VER_GT      = _block(UPD, '    _ver_gt() {', '    }')
CORROBORATE = _between(UPD, '    # --- CORROBORATE:', '    [[ -z "$DOWNLOAD_URL"')
GATE        = _block(UPD, '    if [[ "$CURRENT_VERSION" == "$LATEST_VERSION" ]]; then', '    fi')
UPG_DECIDE  = _between(UPG, 'CACHE_BUST="$(date', 'echo -e "  ${BOLD}v${CURRENT}')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _bash import find_bash  # not shutil.which: from PowerShell that is WSL's empty stub
BASH, _BASH_WHY = find_bash()
if BASH is None:
    print('SKIP cannot execute the updater blocks: ' + _BASH_WHY)
    sys.exit(0)

CDN  = 'https://cdn.example/releases'
# A second file channel: the legacy host update.sh still tries after the CDN.
LEG  = 'https://legacy.example/releases'
# The former GitHub channel, at the addresses the shipped code used. Served by
# the fixtures where noted, so a resolver that still asked would be caught.
GH   = 'https://raw.githubusercontent.com/admin-lagoonspace/cP-Defender/main'
API  = 'https://api.github.com/repos/admin-lagoonspace/cP-Defender/tags'
GHTAG = 'https://raw.githubusercontent.com/admin-lagoonspace/cP-Defender/v%s/latest.json'


def manifest(ver, sha='a' * 64, base=CDN):
    return ('{"version":"%s","url":"%s/dist/serverscrub-%s.zip",'
            '"sha256":"%s","notes":"https://notes/%s"}' % (ver, base, ver, sha, ver))


def tags(*vers):
    return '[' + ','.join('{"name":"v%s","commit":{"sha":"%s"}}' % (v, 'f' * 40)
                          for v in vers) + ']'


def fixkey(url):
    bare = url.split('?')[0]
    bare = re.sub(r'^https?://', '', bare)
    return 'fix_' + re.sub(r'[^A-Za-z0-9]', '_', bare)


# The stub curl serves fixtures keyed on the url with its query string
# stripped, and logs every url it is asked for. A missing fixture is exit 22,
# which is what a 404 does -- and .../main/latest/VERSION really is a 404.
HARNESS_HEAD = r'''
set -euo pipefail
BOLD=''; NC=''; GREEN=''; YELLOW=''; RED=''; CYAN=''; BLUE=''
info() { echo "INFO $*"; }
warn() { echo "WARN $*"; }
ok()   { echo "OK   $*"; }
err()  { echo "ERR  $*"; }
section() { echo "SEC  $*"; }
die()  { echo "DIE  $*"; exit 1; }
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CACHE_BUST="TESTBUST"
NOCACHE_HDRS=(-H 'Cache-Control: no-cache, no-store, max-age=0' -H 'Pragma: no-cache')
_nocache() {
    local u="$1" sep='?'
    case "$u" in *\?*) sep='&' ;; esac
    printf '%s%scb=%s' "$u" "$sep" "$CACHE_BUST"
}
URLLOG="${SG_FIXDIR}/urls.log"
: > "$URLLOG"
curl() {
    local url=""
    for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
    printf '%s\n' "$url" >> "$URLLOG"
    local bare="${url%%\?*}"
    local key
    key="$(printf '%s' "$bare" | sed -e 's#^https\?://##' -e 's#[^A-Za-z0-9]#_#g')"
    if [ -f "${SG_FIXDIR}/fix_${key}" ]; then
        cat "${SG_FIXDIR}/fix_${key}"
        return 0
    fi
    return 22
}
sleep() { :; }
# What update.sh defaulted this to before SERV-250. Set so that a helper which
# still built GitHub urls would build real ones here and be caught asking.
RELEASES_REPO="admin-lagoonspace/cP-Defender"
'''


def run(script, fixtures, env=None):
    d = tempfile.mkdtemp(prefix='sg-corrob-')
    for url, content in fixtures.items():
        with open(os.path.join(d, fixkey(url)), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(content)
    path = os.path.join(d, 'harness.sh')
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(script)
    e = dict(os.environ)
    e['SG_FIXDIR'] = d.replace('\\', '/')
    if env:
        e.update(env)
    r = subprocess.run([BASH, path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, env=e, cwd=d)
    out = {}
    for line in r.stdout.splitlines():
        if line.startswith('RESULT '):
            k, _, v = line[7:].partition('=')
            out[k] = v
    urls = []
    log = os.path.join(d, 'urls.log')
    if os.path.exists(log):
        with open(log, encoding='utf-8') as fh:
            urls = [l.strip() for l in fh if l.strip()]
    return out, urls, r


# ═════════════════════════════════════════════════════════════════════════════
# 1. update.sh: resolving the version against an immutable ref
# ═════════════════════════════════════════════════════════════════════════════

CORROB_TAIL = r'''
echo "RESULT latest_version=${LATEST_VERSION}"
echo "RESULT download_url=${DOWNLOAD_URL}"
echo "RESULT sha=${EXPECTED_SHA256}"
echo "RESULT immutable=${VER_IMMUTABLE}"
echo "RESULT source=${VER_SOURCE}"
echo "RESULT active_base=${ACTIVE_BASE}"
'''


def corroborate(fixtures, channels, latest, best_live='', best_live_base='',
                active=None, sha='a' * 64):
    script = (HARNESS_HEAD
              + PINNED_FN + '\n' + IMMUTABLE_FN + '\n'
              + VER_GT.replace('    _ver_gt', '_ver_gt') + '\n'
              + 'CHANNELS=(' + ' '.join('"%s"' % c for c in channels) + ')\n'
              + 'LATEST_VERSION="%s"\n' % latest
              + 'DOWNLOAD_URL=""\nMIRROR_URL=""\nRELEASE_URL=""\n'
              + 'EXPECTED_SHA256="%s"\n' % sha
              + 'BEST_LIVE="%s"\nBEST_LIVE_BASE="%s"\n' % (best_live, best_live_base)
              + 'ACTIVE_BASE="%s"\n' % (active if active else channels[0])
              + 'DIST_BASE="%s/dist"\n' % (active if active else channels[0])
              + 'VER_IMMUTABLE=false\nVER_SOURCE=""\n'
              + CORROBORATE + '\n'
              + CORROB_TAIL)
    return run(script, fixtures)


# ── SERV-250: NOTHING OFF THE RELEASE HOSTS IS ASKED ──────────────────────────
#
# This was THE REPORTED INCIDENT, resolved through the GitHub tag list: a
# branch manifest cached at 4.37.7 beside a v4.37.8 tag. With GitHub removed
# as a channel the same fixtures must now be IGNORED -- a v4.37.8 taken from
# them would be a download from a host the product no longer uses. On a file
# channel the incident is caught by latest/VERSION (below, and in
# test_update_stale_channel.py).
res, urls, r = corroborate({
    CDN + '/latest.json': manifest('4.37.7'),
    GH + '/latest.json':  manifest('4.37.8', base=GH),
    API:                  tags('4.37.8', '4.37.7'),
    GHTAG % '4.37.8':     manifest('4.37.8', sha='d' * 64, base=GH),
}, [CDN, GH], latest='4.37.7')
# GH is handed in as a channel ON PURPOSE: update.sh's CHANNELS no longer
# contains it (test_packaging.php), and this proves the corroboration helpers
# would not consult GitHub's tag list even if a GitHub base reached them.
eq('4.37.7', res.get('latest_version'),
   'SERV-250: a newer version visible only through GitHub tags is not taken')
eq([], [u for u in urls if 'github' in u],
   'and neither raw.githubusercontent.com nor the tags api is asked at all')
eq(0, r.returncode, 'and the check completes normally')

# ── NO IMMUTABLE SOURCE: the answer still stands, and is labelled ────────────
#
# Rate-limited, firewalled, or an api returning nonsense. The updater has to
# keep working; what it must not do is present the branch answer as confirmed.
res, urls, r = corroborate({
    LEG + '/latest.json': manifest('4.37.7', base=LEG),
}, [CDN, LEG], latest='4.37.7')
eq('4.37.7', res.get('latest_version'),
   'NO IMMUTABLE SOURCE: the manifest answer still stands - a firewalled server '
   'that can only reach a cacheable url still has to be able to update')
eq('false', res.get('immutable'),
   'but it is NOT corroborated, so nothing downstream may claim the install '
   'is current on the strength of it')
eq(0, r.returncode, 'and a missing latest/ tree is not an error')

# ── THE TAUTOLOGY: a pinned manifest may not corroborate ITSELF ──────────────
#
# Shakaal's blocker, 2026-11-23. The first version of this fix substituted the
# branch answer when no immutable ref could be read, and then "confirmed" it by
# fetching v<that same version>/latest.json:
#
#     [[ -z "$IMM_VER" ]] && IMM_VER="$LATEST_VERSION"
#
# v<X>/latest.json proves that version X exists. It never proves X is the
# newest. Every released version has a tag, and cdn-sync.sh retains
# KEEP_VERSIONS old v<ver>/ folders, so the check could not fail -- and the
# output got STRONGER than the one it replaced:
#
#     ok   Already up to date - v4.37.7
#     ->     Confirmed against .../v4.37.7/latest.json (no cache can stale it)
#
# printed with the tags api rate-limited, a branch manifest cached at 4.37.7
# and a real v4.37.8 tag sitting there. An explicit assurance of freshness on a
# stale read, in the exact case requirement 4 exists to hedge.
#
# These fixtures are the real shape of a file channel: the installed
# version's own per-build manifest IS present, because it always is.
res, urls, r = corroborate({
    LEG + '/latest.json':         manifest('4.37.7', base=LEG),
    LEG + '/v4.37.7/latest.json': manifest('4.37.7', base=LEG),
    LEG + '/v4.37.8/latest.json': manifest('4.37.8', sha='d' * 64, base=LEG),
}, [CDN, LEG], latest='4.37.7')
eq('false', res.get('immutable'),
   'THE TAUTOLOGY: with no latest/VERSION to name a version, the manifest '
   'answer is NOT corroborated even though v4.37.7/latest.json answers. That '
   'url proves 4.37.7 exists; it cannot prove 4.37.7 is current, and there is '
   'a v4.37.8 folder right beside it')
eq('', res.get('source'), 'and no source is claimed for it')
ok(not any(('/v4.37.7/' in u) for u in urls),
   'the pinned manifest for the version in hand is not even fetched: a '
   'version no immutable source named is not a candidate, so asking about it '
   'is a request that can only produce a false confirmation')

# Same shape on a channel that has no ref listing at all. cdn-sync.sh keeps old
# v<ver>/ folders, so the CDN frozen at 4.37.0 still serves v4.37.0/latest.json
# -- which is why "the pinned manifest answered" can never be the whole test.
res, urls, r = corroborate({
    CDN + '/latest.json':         manifest('4.37.0'),
    CDN + '/v4.37.0/latest.json': manifest('4.37.0'),
}, [CDN], latest='4.37.0')
eq('false', res.get('immutable'),
   'A FILE CHANNEL WITH NO latest/VERSION: its retained per-build manifest '
   'does not corroborate the answer either. The frozen CDN serves exactly '
   'this, and it has been nine releases behind for a month')


# (A TAG WITH NO MANIFEST UNDER IT and GENUINELY CURRENT through the tag were
# GitHub-only and went with the channel, SERV-250. The file-channel form of
# "genuinely current" is THE TREE COUNTS below.)

# ── latest/VERSION 404 IS NOT A PASSED CROSS-CHECK ───────────────────────────
res, urls, r = corroborate({
    CDN + '/latest.json': manifest('4.37.5'),
}, [CDN], latest='4.37.5')
eq(0, r.returncode,
   'latest/VERSION 404: a channel serving only dist/ completes the check with '
   'no error and no abort')
eq('false', res.get('immutable'),
   'and the MISSING cross-check is not counted as a passed one - treating a '
   '404 as "nothing to disagree with" is how the safety net became a no-op')

# ── The deployed tree corroborates when it agrees ────────────────────────────
res, urls, r = corroborate({
    CDN + '/latest.json': manifest('4.37.9'),
}, [CDN], latest='4.37.9', best_live='4.37.9', best_live_base=CDN)
eq('true', res.get('immutable'),
   'THE TREE COUNTS: latest/VERSION is read out of the extracted build and a '
   '?cb= request was measured to miss cPanel\'s nginx cache, so when it '
   'agrees with the manifest the answer is confirmed')
eq(CDN + '/latest/VERSION', res.get('source'), 'and that is the source named')

# ── A lagging channel is never corroborated backwards ────────────────────────
res, urls, r = corroborate({
    CDN + '/latest.json':         manifest('4.37.0'),
    CDN + '/latest/VERSION':      '4.37.0\n',
    CDN + '/v4.37.0/latest.json': manifest('4.37.0'),
    LEG + '/latest.json':         manifest('4.37.9', base=LEG),
    LEG + '/latest/VERSION':      '4.37.9\n',
    LEG + '/v4.37.9/latest.json': manifest('4.37.9', sha='e' * 64, base=LEG),
}, [CDN, LEG], latest='4.37.9', active=LEG, best_live='4.37.9', best_live_base=LEG)
eq('4.37.9', res.get('latest_version'),
   'LAGGING MIRROR: the frozen CDN at 4.37.0 cannot pull the answer back down')
ok(not any('/v4.37.0/' in u for u in urls),
   'and its per-build manifest is not even fetched - a ref older than the '
   'answer in hand is nothing to download from')
eq('true', res.get('immutable'),
   'while the channel that has the build corroborates it through its tree')

# (TAG ORDER IS NOT TRUSTED and the tag-path CACHE KEY case were GitHub-only
# and went with the channel, SERV-250. The cache-buster on every fetch is
# exercised against update.sh's channel loop in test_update_stale_channel.py.)


# ═════════════════════════════════════════════════════════════════════════════
# 2. update.sh: the "Already up to date" gate
# ═════════════════════════════════════════════════════════════════════════════

def gate(immutable, current='4.37.7', latest='4.37.7', source='https://pinned/x',
         why='addressed by version, so no cache can hold a wrong answer for it',
         verbose=False):
    script = (HARNESS_HEAD
              + 'CURRENT_VERSION="%s"\nLATEST_VERSION="%s"\n' % (current, latest)
              + 'VER_IMMUTABLE=%s\nVER_SOURCE="%s"\nACTIVE_BASE="%s"\n'
                % (immutable, source, LEG)
              + 'VER_SOURCE_WHY="%s"\nVERBOSE=%s\n' % (why, 'true' if verbose else 'false')
              + GATE + '\n'
              + 'echo "RESULT reached_end=1"\n')
    return run(script, {})


# The reason comes from the source. latest/VERSION is NOT addressed by
# version -- it is a mutable path on the mirror whose purge is best-effort --
# and this line claimed it was, for every source.
res, _, r = gate('true', source='https://cdn.example/releases/latest/VERSION',
                 why='read out of the deployed build, so it cannot name a '
                     'version the tree does not hold')
ok('read out of the deployed build' in r.stdout,
   'THE STATED REASON MATCHES THE SOURCE: confirming against latest/VERSION '
   'is justified by it being read out of the build, not by being "addressed '
   'by version" -- which that path is not')
ok('addressed by version' not in r.stdout,
   'so the wrong justification is not printed for it. Claiming the right '
   'version for a reason that does not hold is the same class of defect as '
   'the rest of this work')

res, _, r = gate('true')
ok('Already up to date' in r.stdout,
   'CORROBORATED: "Already up to date" is printed when the version was '
   'confirmed against a url that names it')
ok('https://pinned/x' in r.stdout,
   'and the output names the url that confirmed it')
eq(0, r.returncode, 'exit 0')

res, _, r = gate('false')
ok('Already up to date' not in r.stdout,
   'UNCORROBORATED: "Already up to date" is NOT printed. This is the sentence '
   'the operator was given minutes after v4.37.8 was published, from a '
   'manifest a cache had held for five minutes')
ok('not a confirmation that this install is current' in r.stdout,
   'the output says in plain words that this is not a confirmation that the '
   'install is current, and says it BEFORE the explanation: this prints on '
   'every daily cron run, and the operative sentence used to be the sixth '
   'line of six')
ok('5 minutes' in r.stdout,
   'and how stale the evidence can be, in minutes, rather than leaving the '
   'operator to guess')
ok(LEG in r.stdout, 'naming the channel the answer came from')
ok(len([l for l in r.stdout.splitlines() if l.startswith('WARN')]) <= 4,
   'in at most four lines. It was six warn lines plus two curl commands on '
   'every cron run of a server where nothing was wrong, which is how an '
   'operator learns to skip the block that will one day matter')
ok('X-Cache' not in r.stdout,
   'and the cache measurement is NOT in the default output')
eq(0, r.returncode,
   'and it still exits 0: cron and the one-click updater both call this, and '
   'a nonzero exit would read as a failed update rather than an unconfirmed '
   'check. There is nothing to install either way')


# THE REPRODUCTION FROM THE FINDING, end to end: resolve then gate, with the
# no latest/ tree and the installed version's own per-build manifest present.
script = (HARNESS_HEAD
          + PINNED_FN + '\n' + IMMUTABLE_FN + '\n'
          + VER_GT.replace('    _ver_gt', '_ver_gt') + '\n'
          + 'CHANNELS=("%s" "%s")\n' % (CDN, LEG)
          + 'LATEST_VERSION="4.37.7"\nCURRENT_VERSION="4.37.7"\n'
          + 'DOWNLOAD_URL=""\nMIRROR_URL=""\nRELEASE_URL=""\nEXPECTED_SHA256=""\n'
          + 'BEST_LIVE=""\nBEST_LIVE_BASE=""\n'
          + 'ACTIVE_BASE="%s"\nDIST_BASE="%s/dist"\n' % (LEG, LEG)
          + 'VER_IMMUTABLE=false\nVER_SOURCE=""\n'
          + CORROBORATE + '\n' + GATE + '\n'
          + 'echo "RESULT reached_end=1"\n')
_, _, r = run(script, {
    LEG + '/latest.json':         manifest('4.37.7', base=LEG),
    LEG + '/v4.37.7/latest.json': manifest('4.37.7', base=LEG),
    LEG + '/v4.37.8/latest.json': manifest('4.37.8', sha='d' * 64, base=LEG),
})
ok('Already up to date' not in r.stdout,
   'THE FINDING, END TO END: with no latest/ tree, a manifest cached at '
   '4.37.7 and a v4.37.8 folder present, the updater does NOT print "Already '
   'up to date". On the first version of this fix it printed it WITH a '
   '"no cache can stale it" assurance attached')
ok('no cache can stale it' not in r.stdout,
   'and claims no freshness it cannot demonstrate')
ok('not a confirmation that this install is current' in r.stdout,
   'it prints the hedge instead')
eq(0, r.returncode, 'still exit 0')


# ═════════════════════════════════════════════════════════════════════════════
# 3. upgrade.sh: a lagging mirror must not block the documented upgrade path
# ═════════════════════════════════════════════════════════════════════════════

UPG_TAIL = r'''
echo "RESULT latest=${LATEST}"
echo "RESULT channel=${CHANNEL_USED}"
echo "RESULT corroborated=${CORROBORATED}"
echo "RESULT pinned_prefix=${PINNED_PREFIX}"
echo "RESULT reached_end=1"
'''


def upgrade(fixtures, channels, current):
    script = (HARNESS_HEAD
              + 'INSTALL_DIR="/usr/local/serverscrub"\n'
              + 'CURRENT="%s"\n' % current
              + 'CHANNELS=(' + ' '.join('"%s"' % c for c in channels) + ')\n'
              + UPG_DECIDE + '\n' + UPG_TAIL)
    return run(script, fixtures)


FROZEN_CDN_AND_LIVE_LEGACY = {
    CDN + '/latest.json':         manifest('4.37.0'),
    CDN + '/latest/VERSION':      '4.37.0\n',
    CDN + '/v4.37.0/latest.json': manifest('4.37.0'),
    LEG + '/latest.json':         manifest('4.37.9', base=LEG),
    LEG + '/latest/VERSION':      '4.37.9\n',
    LEG + '/v4.37.9/latest.json': manifest('4.37.9', sha='e' * 64, base=LEG),
}

for order, label in (([CDN, LEG], 'stale channel first'),
                     ([LEG, CDN], 'stale channel last')):
    res, urls, r = upgrade(FROZEN_CDN_AND_LIVE_LEGACY, order, '4.37.7')
    eq('4.37.9', res.get('latest'),
       'THE BLOCKED UPGRADE (%s): with the CDN frozen at 4.37.0, a second channel at '
       '4.37.9 and 4.37.7 installed, upgrade.sh offers 4.37.9. On 4.37.9\'s '
       'own code this combination printed "Refusing to downgrade" and exited '
       '1 without ever reaching update.sh' % label)
    ok('Refusing' not in r.stdout,
       'and it does not refuse (%s) - a mirror behind the install is a '
       'stalled sync, not an instruction to roll back' % label)
    eq('1', res.get('reached_end'),
       'it reaches the hand-over to the updater (%s) rather than exiting '
       'first' % label)
    eq(0, r.returncode, 'with no failure status (%s)' % label)
    ok('cdn.example' in r.stdout and '4.37.0' in r.stdout,
       'the output names the lagging channel and the version it gave (%s), '
       'which is the only place nine unmirrored releases would have shown up'
       % label)
    ok('4.37.9' in r.stdout and 'legacy.example' in r.stdout,
       'and names the channel that was used (%s)' % label)
    eq('true', res.get('corroborated'),
       'and the answer is corroborated against that channel\'s tree (%s)' % label)
    # SERV-250: this asserted the GitHub TAG prefix. A file channel's v<ver>/
    # folder holds the zip and manifest, not update.sh, so no pinned prefix is
    # recorded there; the updater comes from <channel>/latest/, the tree
    # that was just corroborated to read 4.37.9.
    eq(LEG, res.get('channel'),
       'and the channel recorded (%s) is the one whose tree holds 4.37.9, so '
       'the updater itself is fetched from it rather than from a mirror frozen '
       'at 4.37.0' % label)

# ── Already current, corroborated ────────────────────────────────────────────
res, _, r = upgrade(FROZEN_CDN_AND_LIVE_LEGACY, [LEG, CDN], '4.37.9')
ok('Already on v4.37.9' in r.stdout,
   'GENUINELY CURRENT: corroborated against the tree, so upgrade.sh says so '
   'once and stops')
ok(res.get('reached_end') is None, 'and exits before fetching anything')
eq(0, r.returncode, 'exit 0')

# ── Already current, NOT corroborated ────────────────────────────────────────
res, _, r = upgrade({CDN + '/latest.json': manifest('4.37.9')}, [CDN], '4.37.9')
ok('nothing to do' not in r.stdout,
   'UNCORROBORATED AND APPARENTLY CURRENT: it does not claim there is nothing '
   'to do on the strength of a cacheable url')
eq('1', res.get('reached_end'),
   'it hands over to the updater instead, which resolves the version again '
   'and installs nothing if there is nothing newer')
eq(0, r.returncode, 'exit 0')

# ── Only a behind-and-corroborated channel: a real rollback request ──────────
res, _, r = upgrade({
    CDN + '/latest.json':         manifest('4.37.0'),
    CDN + '/latest/VERSION':      '4.37.0\n',
    CDN + '/v4.37.0/latest.json': manifest('4.37.0'),
}, [CDN], '4.37.7')
ok('Refusing' in r.stdout,
   'A GENUINE DOWNGRADE: when the only corroborated answer anywhere is older '
   'than the install, that IS a rollback and it is refused')
eq(1, r.returncode, 'with a non-zero status')
ok('--allow-downgrade' in r.stdout,
   'and the output gives the command that does it deliberately')

# ── Behind, and not corroborated: the updater decides, not this script ───────
res, _, r = upgrade({CDN + '/latest.json': manifest('4.37.0')}, [CDN], '4.37.7')
ok('Refusing' not in r.stdout,
   'UNCORROBORATED AND BEHIND: this script does not refuse on an answer it '
   'could not confirm')
eq('1', res.get('reached_end'),
   'it hands over to update.sh, which has the downgrade guard and the '
   'rollback')
eq(0, r.returncode, 'and does not fail the run')

# ── upgrade.sh carries the same tautology, and must not either ──────────────
res, urls, r = upgrade({
    LEG + '/latest.json':         manifest('4.37.7', base=LEG),
    LEG + '/v4.37.7/latest.json': manifest('4.37.7', base=LEG),
    LEG + '/v4.37.8/latest.json': manifest('4.37.8', sha='d' * 64, base=LEG),
}, [LEG], '4.37.7')
eq('false', res.get('corroborated'),
   'THE TAUTOLOGY IN upgrade.sh: a pinned manifest for the version the manifest '
   'already named does not corroborate it')
ok('Already on v4.37.7' not in r.stdout,
   'so it does not report "nothing to do" with a v4.37.8 tag sitting beside '
   'the answer it was given')
eq('1', res.get('reached_end'), 'it hands over to the updater instead')
eq(0, r.returncode, 'exit 0')

# ── An unreadable installed VERSION is not the mirrors' fault ───────────────
#
# Shakaal, 2026-11-23: `sort -V` puts the literal string `unknown` above every
# real version, so a missing ${SG_ROOT}/VERSION -- the broken install this
# script exists to repair -- took the "every channel is behind this install"
# branch and told the operator the release mirrors had stalled, four lines
# after reporting the newest version as corroborated.
res, _, r = upgrade(FROZEN_CDN_AND_LIVE_LEGACY, [CDN, LEG], 'unknown')
ok('No channel offers anything newer' not in r.stdout,
   'UNREADABLE VERSION: it does not claim every channel is behind the install')
ok('stalled sync, not a release' not in r.stdout,
   'and does not blame the release mirrors for a fault on the server in front '
   'of the operator')
ok('Cannot read' in r.stdout,
   'it says what it actually could not do: read the installed version')
eq('1', res.get('reached_end'), 'and hands over to the updater')
eq(0, r.returncode, 'exit 0')
ok('4.37.0' in r.stdout,
   'the per-channel report still names the lagging mirror, which is a '
   'different statement from blaming it')


# ── SERV-250: upgrade.sh asks GitHub for nothing ─────────────────────────────
res, urls, r = upgrade({
    CDN + '/latest.json': manifest('4.37.7'),
    GH + '/latest.json':  manifest('4.37.9', base=GH),
    API:                  tags('4.37.9'),
    GHTAG % '4.37.9':     manifest('4.37.9', sha='e' * 64, base=GH),
}, [CDN], '4.37.7')
ok(res.get('latest') != '4.37.9',
   'SERV-250: upgrade.sh does not take a version only GitHub offers')
eq([], [u for u in urls if 'github' in u],
   'and asks neither raw.githubusercontent.com nor the tags api')
UPG_CH = re.search(r'^CHANNELS=\((.*)\)$', UPG, re.M)
eq('"$CDN_BASE"', UPG_CH.group(1) if UPG_CH else None,
   'and its channel list is serverscrub.com alone')


# ── No channel answers at all ────────────────────────────────────────────────
res, _, r = upgrade({}, [CDN, LEG], '4.37.7')
eq(1, r.returncode,
   'NO CHANNEL AT ALL: unchanged behaviour - this is a real failure and it is '
   'reported as one')
ok('No release channel answered' in r.stdout, 'saying so')


print('')
print('%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
