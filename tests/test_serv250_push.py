#!/usr/bin/env python3
"""SERV-250: a release is PUSHED to serverscrub.com, not pulled from GitHub.

Until 4.43.3 serverscrub.com/releases was filled by cdn-sync.sh pulling from
GitHub on a */10 cron as the serversc account. That cron froze for three weeks
(Permission denied, 2026-11) and nine releases went out unmirrored, and every
server also carried GitHub as a download fallback -- so the product depended on
two hosts, and only one of them was ours.

Now publish.sh uploads the zip, the manifest, this version's notes and get.sh
over SSH into the account's own work dir and runs THIS checkout's cdn-sync.sh
there with SG_SRC=file://<the upload>. The placing, checksum-before-publish and
public read-back are the code that was already proven; only the source moved.

What is executed here, not read:

  1. publish.sh's push block (7a), with ssh/scp stubbed: what is sent, in what
     order, that the uploaded cdn-sync.sh is the one run, and that every
     failure stops the release with nothing claimed.
  2. cdn-sync.sh end to end against a temporary docroot with SG_SRC=file://,
     including a manifest whose sha256 does not match the zip.
  3. The flag that turns the old cron pull off once the switch is made.
  4. (#18) the host key is pinned in the repo and a mismatch stops the push
     loudly; (www) the canonical url is www and the bare apex is still
     verified to answer 200 with no redirect.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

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


def _between(src, first_line, stop_line):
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


with open(os.path.join(REPO, 'scripts', 'publish.sh'), encoding='utf-8') as fh:
    PUB = fh.read()
SYNC_PATH = os.path.join(REPO, 'scripts', 'cdn-sync.sh')

PUSH = _between(PUB, '# ── 7a. Push the release straight to serverscrub.com',
                '# ── 7. The GitHub channel')

sys.path.insert(0, HERE)
from _bash import find_bash  # not shutil.which: from PowerShell that is WSL's empty stub
BASH, _BASH_WHY = find_bash()
if BASH is None:
    print('SKIP cannot execute the release blocks: ' + _BASH_WHY)
    sys.exit(0)

VER = '4.43.3'
_tmpdirs = []


def tmpdir(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _tmpdirs.append(d)
    return d


def fwd(p):
    return p.replace('\\', '/')


def sha_file(p):
    with open(p, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def make_zip(path, ver):
    """A harmless stand-in build: VERSION and install.sh under serverscrub/."""
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('serverscrub/VERSION', ver + '\n')
        z.writestr('serverscrub/install.sh', '#!/bin/bash\necho install\n')
        z.writestr('serverscrub/update.sh', '#!/bin/bash\necho update\n')


def manifest(ver, sha, base='https://serverscrub.com/releases'):
    return ('{\n  "version": "%s",\n  "url": "%s/dist/serverscrub-%s.zip",\n'
            '  "mirror": "%s/v%s/serverscrub-%s.zip",\n  "sha256": "%s",\n'
            '  "notes": "%s/v%s/CHANGELOG.md"\n}\n'
            % (ver, base, ver, base, ver, ver, sha, base, ver))


def checkout(sha_override=None, notes=True):
    """A directory shaped like the repo root after the build step."""
    d = tmpdir('sg-push-co-')
    os.makedirs(os.path.join(d, 'dist'))
    os.makedirs(os.path.join(d, 'scripts'))
    z = os.path.join(d, 'dist', 'serverscrub-%s.zip' % VER)
    make_zip(z, VER)
    sha = sha_file(z)
    with open(os.path.join(d, 'latest.json'), 'w', newline='\n') as fh:
        fh.write(manifest(VER, sha_override or sha))
    with open(os.path.join(d, 'get.sh'), 'w', newline='\n') as fh:
        fh.write('#!/bin/bash\necho get\n')
    if notes:
        with open(os.path.join(d, 'dist', 'notes-%s.md' % VER), 'w', newline='\n') as fh:
            fh.write('## [%s]\n- notes\n' % VER)
    shutil.copy(SYNC_PATH, os.path.join(d, 'scripts', 'cdn-sync.sh'))
    return d, sha


# ═════════════════════════════════════════════════════════════════════════════
# 1. publish.sh's push block
# ═════════════════════════════════════════════════════════════════════════════

PUSH_HARNESS = r'''
set -euo pipefail
BOLD=''; NC=''
info() { echo "INFO $*"; }
ok()   { echo "OK   $*"; }
warn() { echo "WARN $*"; }
err()  { echo "ERR  $*"; }
die()  { echo "DIE  $*"; exit 1; }
CALLS="${SG_T_DIR}/calls.log"
: > "$CALLS"
# timeout runs a FUNCTION here, so the stubs below are what it calls.
timeout() { shift; "$@"; }
ssh() {
    local a last=""
    for a in "$@"; do last="$a"; done
    printf 'ssh %s\n' "$last" >> "$CALLS"
    printf '%s\n' "$*" >> "${SG_T_DIR}/sshargs.log"
    if [ "${SG_T_FAIL:-}" = hostkey ]; then
        echo '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@' >&2
        echo '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' >&2
        echo 'Host key verification failed.' >&2
        return 255
    fi
    case "$last" in
        *cdn-sync.sh*) [ "${SG_T_FAIL:-}" = run ] && return 1 ;;
        mkdir*|rm\ -rf*mkdir*) [ "${SG_T_FAIL:-}" = connect ] && return 255 ;;
    esac
    return 0
}
scp() {
    printf 'scp %s\n' "$*" >> "$CALLS"
    [ "${SG_T_FAIL:-}" = scp ] && return 1
    return 0
}
'''


def push(co, sha, mode=None, fail=None, extra=None):
    d = tmpdir('sg-push-t-')
    script = (PUSH_HARNESS
              + 'cd "%s"\nREPO_ROOT="%s"\n' % (fwd(co), fwd(REPO))
              + 'VER="%s"\nTAG="v%s"\nSHA="%s"\n' % (VER, VER, sha)
              + PUSH + '\n'
              + 'echo "RESULT reached_end=1"\n')
    path = os.path.join(d, 'h.sh')
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(script)
    e = dict(os.environ)
    e['SG_T_DIR'] = fwd(d)
    for k in ('SG_CDN_MODE', 'SG_CDN_SSH', 'SG_CDN_BASE', 'SG_CDN_DOCROOT', 'SG_T_FAIL',
              'SG_CDN_KNOWN_HOSTS', 'SG_APEX_BASE'):
        e.pop(k, None)
    if mode:
        e['SG_CDN_MODE'] = mode
    if fail:
        e['SG_T_FAIL'] = fail
    if extra:
        e.update(extra)
    r = subprocess.run([BASH, path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, env=e, cwd=d)
    global LAST_SSH_ARGS
    LAST_SSH_ARGS = ''
    if os.path.exists(os.path.join(d, 'sshargs.log')):
        with open(os.path.join(d, 'sshargs.log'), encoding='utf-8') as fh:
            LAST_SSH_ARGS = fh.read()
    calls = []
    p = os.path.join(d, 'calls.log')
    if os.path.exists(p):
        with open(p, encoding='utf-8') as fh:
            calls = [l.rstrip('\n') for l in fh if l.strip()]
    return r, calls


co, sha = checkout()

r, calls = push(co, sha)
eq(0, r.returncode, 'THE PUSH: with SSH working, the push block completes')
ok('RESULT reached_end=1' in r.stdout, 'and hands on to the live verification')
ok(len(calls) == 5, 'five remote steps: prepare, zip+notes, manifest, run, tidy (got %d)' % len(calls))
ok(calls and calls[0].startswith('ssh rm -rf ~/.serverscrub-cdn/incoming/v%s' % VER),
   'it starts from an empty upload folder under the account\'s own work dir, '
   'not /tmp, which other accounts on the box can pre-create')
scps = [c for c in calls if c.startswith('scp ')]
ok(len(scps) == 2
   and 'dist/serverscrub-%s.zip' % VER in scps[0]
   and 'dist/notes-%s.md' % VER in scps[0]
   and scps[0].rstrip().endswith('.serverscrub-cdn/incoming/v%s/dist/' % VER),
   'the zip and THIS version\'s notes go up into incoming/v<ver>/dist/, the '
   'layout cdn-sync.sh reads')
ok(len(scps) == 2 and all(f in scps[1] for f in ('latest.json', 'get.sh', 'scripts/cdn-sync.sh')),
   'then the manifest, get.sh, and this checkout\'s cdn-sync.sh')
ok(calls.index(scps[1]) > calls.index(scps[0]) if len(scps) == 2 else False,
   'the manifest is uploaded AFTER the zip it describes')
run_calls = [c for c in calls if 'cdn-sync.sh' in c and c.startswith('ssh ')]
ok(len(run_calls) == 1, 'cdn-sync.sh is run exactly once on the server')
rc = run_calls[0] if run_calls else ''
ok('SG_SRC="file://$HOME/.serverscrub-cdn/incoming/v%s"' % VER in rc,
   'with SG_SRC pointing at the upload: nothing is fetched from GitHub')
ok('bash "$HOME/.serverscrub-cdn/incoming/v%s/cdn-sync.sh"' % VER in rc,
   'and it is the UPLOADED copy that runs, not ~/bin/cdn-sync.sh -- the copy '
   'on the server does not self-update and was three weeks stale once')
ok("SG_DOCROOT='/home/serversc/public_html/releases'" in rc
   and "SG_PUBLIC_BASE='https://www.serverscrub.com/releases'" in rc,
   'into the docroot that serves /releases, read back from the canonical www url')
ok("SG_APEX_BASE='https://serverscrub.com/releases'" in rc,
   'WWW: and the bare apex is read back too, because every server installed '
   'before the switch still reads it')

ok(calls[-1].startswith('ssh rm -rf ~/.serverscrub-cdn/incoming/v%s' % VER) if calls else False,
   'and the upload folder is removed after the publish')
ok('serversc@serverscrub.com' in r.stdout, 'naming the account and host it pushed to')

# ── #18: the host key is pinned ──────────────────────────────────────────────
PIN = os.path.join(REPO, 'scripts', 'release-known-hosts')
ok('StrictHostKeyChecking=yes' in LAST_SSH_ARGS,
   '#18: ssh is told to refuse any host key it was not given')
ok('UserKnownHostsFile=%s' % fwd(PIN) in LAST_SSH_ARGS,
   'and is given only the pinned file in the repo')
ok('GlobalKnownHostsFile=/dev/null' in LAST_SSH_ARGS,
   'not the machine\'s own known_hosts, which can hold anything')
ok('accept-new' not in PUB and 'StrictHostKeyChecking=no' not in PUB,
   'and nothing anywhere in publish.sh accepts a new key on first sight')
with open(PIN, encoding='utf-8') as fh:
    pins = [l.split() for l in fh if l.strip() and not l.startswith('#')]
ok(any(p[0].split(',') == ['serverscrub.com', 'www.serverscrub.com'] and p[1] == 'ssh-ed25519'
       for p in pins),
   'the pinned file holds an ed25519 key for serverscrub.com and www')
ok(pins and all(len(p) == 3 and re.match(r'^[A-Za-z0-9+/=]{60,}$', p[2]) for p in pins),
   'every line is a complete host-key entry, not a placeholder')
r, calls = push(co, sha, fail='hostkey')
eq(1, r.returncode, '#18: A CHANGED HOST KEY STOPS THE RELEASE')
ok('HOST KEY MISMATCH' in r.stdout, 'loudly, naming it as a host key mismatch')
ok('NOTHING WAS PUSHED' in r.stdout and not [c for c in calls if c.startswith('scp ')],
   'and nothing is uploaded to a host that could not be verified')
ok('Do NOT turn StrictHostKeyChecking off' in r.stdout,
   'telling the operator not to take the shortcut that would defeat it')
ok('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' in r.stdout,
   'and how to check the real fingerprint on the server itself')
r, calls = push(co, sha, extra={'SG_CDN_KNOWN_HOSTS': fwd(os.path.join(co, 'no-such-file'))})
eq(1, r.returncode, 'with no pinned keys at all the push refuses')
eq([], calls, 'before any connection is made')

# ── the manifest must describe the zip ───────────────────────────────────────
co2, sha2 = checkout(sha_override='0' * 64)
r, calls = push(co2, sha2)
eq(1, r.returncode,
   'A MANIFEST FOR ANOTHER BUILD is not pushed: cdn-sync.sh would refuse it on '
   'the server, after the zip had been uploaded for nothing')
eq([], calls, 'and nothing at all is sent')

# ── every failure stops the release, nothing is claimed ─────────────────────
for fail, what in (('connect', 'SSH to the host fails'),
                   ('scp', 'an upload fails'),
                   ('run', 'cdn-sync.sh on the server fails its publish or read-back')):
    r, calls = push(co, sha, fail=fail)
    eq(1, r.returncode, 'FAILURE STOPS THE RELEASE when %s' % what)
    ok('RESULT reached_end=1' not in r.stdout and 'Pushed' not in r.stdout,
       'and nothing says it was pushed (%s)' % fail)
r, calls = push(co, sha, fail='run')
ok('bash scripts/publish.sh %s' % VER in r.stdout,
   'a failed publish on the server says how to finish: re-run publish.sh, '
   'which resumes on its own tag')

# ── missing artefacts ───────────────────────────────────────────────────────
co3, sha3 = checkout()
os.remove(os.path.join(co3, 'get.sh'))
r, calls = push(co3, sha3)
eq(1, r.returncode, 'a missing get.sh stops the push before anything is sent')
eq([], calls, 'and nothing is sent')
co4, sha4 = checkout(notes=False)
r, calls = push(co4, sha4)
eq(0, r.returncode, 'missing notes do not stop a release')
ok('without notes' in r.stdout, 'but it says the release goes out without them')

# ── the flag ─────────────────────────────────────────────────────────────────
r, calls = push(co, sha, mode='pull')
eq(0, r.returncode, 'SG_CDN_MODE=pull keeps the old behaviour working')
eq([], calls, 'and pushes nothing: the cron pull publishes, as before')
r, calls = push(co, sha, mode='both')
eq(1, r.returncode, 'an unknown mode is refused rather than guessed at')
ok(re.search(r'^CDN_MODE="\$\{SG_CDN_MODE:-push\}"$', PUB, re.M) is not None,
   'push is the default')


# ═════════════════════════════════════════════════════════════════════════════
# 2. cdn-sync.sh, end to end, from an upload (SG_SRC=file://)
# ═════════════════════════════════════════════════════════════════════════════

def _have(tool):
    r = subprocess.run([BASH, '-c', 'command -v %s' % tool], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, universal_newlines=True)
    return r.returncode == 0


def file_url(p):
    p = fwd(p)
    if re.match(r'^[A-Za-z]:/', p):
        return 'file:///' + p
    return 'file://' + p


def upload(co):
    """Lay the checkout out the way 7a uploads it."""
    inc = tmpdir('sg-push-inc-')
    os.makedirs(os.path.join(inc, 'dist'))
    for f in ('dist/serverscrub-%s.zip' % VER, 'dist/notes-%s.md' % VER):
        if os.path.exists(os.path.join(co, f)):
            shutil.copy(os.path.join(co, f), os.path.join(inc, 'dist'))
    for f in ('latest.json', 'get.sh'):
        shutil.copy(os.path.join(co, f), inc)
    return inc


def sync(src, docroot, work, extra=None, with_src=True):
    e = dict(os.environ)
    for k in ('SG_SRC', 'SG_KEEP_VERSIONS', 'SG_PURGE_URL', 'SG_LATEST_FULL'):
        e.pop(k, None)
    if with_src:
        e['SG_SRC'] = file_url(src)
    e['SG_DOCROOT'] = fwd(docroot)
    e['SG_WORK'] = fwd(work)
    e['SG_PUBLIC_BASE'] = file_url(docroot)
    # file:// has no HTTP status, so the apex read-back is off here; it is
    # exercised against a stubbed apex in section 4.
    e['SG_APEX_BASE'] = ''

    if extra:
        e.update(extra)
    return subprocess.run([BASH, fwd(SYNC_PATH)], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True,
                          env=e, cwd=work, timeout=120)


missing = [t for t in ('curl', 'unzip', 'sha256sum') if not _have(t)]
if missing:
    print('SKIP cdn-sync.sh end to end: no %s here' % ', '.join(missing))
else:
    co, sha = checkout()
    inc = upload(co)
    doc = tmpdir('sg-push-doc-')
    work = tmpdir('sg-push-work-')
    r = sync(inc, doc, work)
    eq(0, r.returncode, 'END TO END: cdn-sync.sh publishes an upload with SG_SRC=file://'
       + ('' if r.returncode == 0 else ' -- ' + r.stdout[-400:].replace('\n', ' | ')))
    for rel in ('latest.json', 'v%s/latest.json' % VER, 'dist/serverscrub-%s.zip' % VER,
                'v%s/serverscrub-%s.zip' % (VER, VER), 'builds/serverscrub-%s.zip' % VER,
                'v%s/CHANGELOG.md' % VER, 'get.sh', 'latest/VERSION'):
        ok(os.path.isfile(os.path.join(doc, rel)), 'and places %s' % rel)
    for rel in ('dist/serverscrub-%s.zip' % VER, 'v%s/serverscrub-%s.zip' % (VER, VER)):
        p = os.path.join(doc, rel)
        eq(sha, sha_file(p) if os.path.isfile(p) else None,
           'byte for byte the build that was pushed: %s' % rel)
    ok('published v%s' % VER in r.stdout, 'and logs published only after the read-back')
    ok('githubusercontent' not in r.stdout, 'nothing in the run touched GitHub')

    # A manifest that does not describe the zip.
    co, sha = checkout(sha_override='f' * 64)
    inc = upload(co)
    doc = tmpdir('sg-push-doc-')
    work = tmpdir('sg-push-work-')
    r = sync(inc, doc, work)
    ok(r.returncode != 0, 'A CHECKSUM MISMATCH is not published')
    ok('checksum mismatch' in r.stdout, 'and says so')
    ok(not os.path.exists(os.path.join(doc, 'latest.json')),
       'and no manifest reaches the docroot')


# ═════════════════════════════════════════════════════════════════════════════
# 3. turning the cron pull off
# ═════════════════════════════════════════════════════════════════════════════

doc = tmpdir('sg-push-doc-')
work = tmpdir('sg-push-work-')
open(os.path.join(work, 'push-only'), 'w').close()
r = sync('', doc, work, with_src=False)
eq(0, r.returncode, 'PUSH-ONLY: with the marker, the cron run exits cleanly')
ok('pull disabled' in r.stdout, 'saying the pull is off and why')
eq([], os.listdir(doc), 'and touches nothing in the docroot')
with open(SYNC_PATH, encoding='utf-8') as fh:
    SYNC = fh.read()
ok('SRC="${SG_SRC:-https://raw.githubusercontent.com/${REPO}/${BRANCH}}"' in SYNC,
   'without SG_SRC and without the marker the old GitHub pull still works, '
   'until the switch is made on the server')

for d in _tmpdirs:
    shutil.rmtree(d, ignore_errors=True)

print('')
print('%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
