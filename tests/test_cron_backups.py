#!/usr/bin/env python3
"""No copy of the cron file is left where cron runs it.

update.sh backed up /etc/cron.d/serverscrub before editing it, as
/etc/cron.d/serverscrub.pre-<version> and serverscrub.pre-cronfix -- beside
the file. cronie (AlmaLinux, CloudLinux) runs every file in /etc/cron.d whose
name does not end in ~, .rpmsave and the like, so each backup was a second
crontab. On the production server, 15 Dec, three files ran the scheduler:
255 runs that day instead of about 84, every task three times. On testlinux
the copy outlived uninstall and kept writing cron.log into a directory the
uninstaller had removed.

Backups now go under the install, in backups/cron. install.sh (which every
update runs, --register-only) and update.sh move any serverscrub.* they find
in /etc/cron.d there; uninstall.sh removes them.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from _bash import find_bash  # noqa: E402

_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


def read(rel):
    with open(os.path.join(REPO, rel), encoding='utf-8') as fh:
        return fh.read()


def code_only(src):
    return '\n'.join(l for l in src.splitlines() if not l.lstrip().startswith('#'))


inst, upd, uninst = (code_only(read(f)) for f in ('install.sh', 'update.sh', 'uninstall.sh'))

# ── Nothing writes a copy of the cron file next to it ───────────────────────
for name, src in (('update.sh', upd), ('install.sh', inst)):
    bad = re.findall(r'(?:cp|mv)\b[^\n]*"\$\{?CRON_FILE\}?"\s+"\$\{?CRON_FILE\}?[^"]*\.', src)
    bad += re.findall(r'(?:cp|mv)\b[^\n]*/etc/cron\.d/serverscrub\.', src)
    ok(not bad, '%s leaves no backup of the cron file in /etc/cron.d, where cron would run it: %s' % (name, bad[:2]))

ok('ss_cron_backup' in upd, 'update.sh backs the cron file up through ss_cron_backup, under the install')
ok('ss_cron_sweep' in inst, 'install.sh, which every update runs, moves the leftovers away')
ok('ss_cron_sweep' in upd, 'and so does update.sh itself')
# Docker, 4.40.3 -> this, 15 Dec: the sweep sat in the "Cron jobs" section,
# which is inside the install-only block, so --register-only (the update)
# skipped it and all three copies were still there afterwards.
_raw = read('install.sh')
_end = _raw.find('end INSTALL-ONLY SECTIONS')
_at = _raw.find('ss_cron_sweep', _end if _end >= 0 else len(_raw))
ok(_end >= 0 and _at > _end,
   'install.sh sweeps after the install-only sections close, so an update (--register-only) runs it too')
ok(re.search(r'for _CRON in [^\n]*/etc/cron\.d/serverscrub\.\*', uninst) is not None
   and re.search(r'rm -f "\$\{_CRON\}"', uninst) is not None,
   'uninstall.sh removes every serverscrub.* in /etc/cron.d, not only the one it wrote')

# ── The functions, run ──────────────────────────────────────────────────────
DEPS = os.path.join(REPO, 'backend', 'install', 'deps.sh')
BASH, WHY = find_bash()
if BASH is None:
    print('FAIL cannot run bash: ' + (WHY or ''))
    sys.exit(1)

T = tempfile.mkdtemp(prefix='ss-cron-')
crond = os.path.join(T, 'cron.d')
bak = os.path.join(T, 'install', 'backups', 'cron')
os.makedirs(crond)
files = {'serverscrub': 'live', 'serverscrub.pre-4.4.2': 'old', 'serverscrub.pre-cronfix': 'older',
         'serverscrub-other': 'not ours by this name', 'other-vendor.keep': 'x', '0hourly': 'system'}
for n, body in files.items():
    with open(os.path.join(crond, n), 'w') as fh:
        fh.write(body)


def sh(body):
    p = os.path.join(T, 't.sh')
    with open(p, 'w', newline='\n') as fh:
        fh.write('source "%s"\n%s\n' % (DEPS.replace('\\', '/'), body))
    r = subprocess.run([BASH, p], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


c, d, b = crond.replace('\\', '/'), bak.replace('\\', '/'), None
rc, out, err = sh('ss_cron_sweep "%s" "%s"' % (c, d))
left = sorted(os.listdir(crond))
ok(rc == 0, 'the sweep runs: rc %s %s' % (rc, err[:200]))
ok(left == sorted(['serverscrub', 'serverscrub-other', 'other-vendor.keep', '0hourly']),
   'only the live cron file of ours is left for cron to run; others are untouched (left %s)' % left)
kept = sorted(os.listdir(bak)) if os.path.isdir(bak) else []
ok(len(kept) == 2 and all(k.startswith('serverscrub.pre-') for k in kept),
   'the two leftovers are kept under the install, not deleted: %s' % kept)
ok(open(os.path.join(crond, 'serverscrub')).read() == 'live', 'and the live file is not touched')
ok('2' in out, 'it says how many it moved: %r' % out)

rc, out, err = sh('ss_cron_sweep "%s" "%s"' % (c, d))
ok(rc == 0 and len(os.listdir(bak)) == 2, 'a second sweep finds nothing and changes nothing')

rc, out, err = sh('ss_cron_backup "%s/serverscrub" "%s" cronfix' % (c, d))
kept = sorted(os.listdir(bak))
ok(rc == 0 and len(kept) == 3 and sorted(os.listdir(crond)) == left,
   'a backup goes under the install and adds nothing to /etc/cron.d: %s' % kept)
ok(any(open(os.path.join(bak, k)).read() == 'live' for k in kept), 'and it is a copy of the live file')

rc, out, err = sh('ss_cron_sweep "%s/missing" "%s"' % (c, d))
ok(rc == 0, 'no /etc/cron.d at all is not an error')

print('\n%d failed' % _failed)
sys.exit(1 if _failed else 0)
