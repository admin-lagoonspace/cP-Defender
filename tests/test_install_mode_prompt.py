#!/usr/bin/env python3
"""SERV-119: the installer's mode prompt told people two things that were no
longer true.

Option 2 said "Works on any Linux distro" while the same installer, a few
hundred lines earlier, warns and stops on anything but AlmaLinux 8/9, Rocky
8/9, Debian 12/13 and Ubuntu 22.04/24.04 (SERV-110). It also said "Accessed
via: http://YOUR_SERVER_IP:31150" -- the address before 4.41.1. Since then a
new panel answers on 127.0.0.1 only and is reached through an SSH tunnel, so
anyone following the prompt opened a port that answers nothing, or went looking
for a firewall rule to add.

This test runs the prompt's own lines from install.sh and reads what it prints,
and checks the supported list against what deps.sh actually treats as tested.
"""
import os
import re
import subprocess
import sys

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


INSTALL = read('install.sh')
lines = INSTALL.splitlines()

# ── The supported list is defined once ──────────────────────────────────────
defs = [l for l in lines if l.startswith('SS_OS_SUPPORTED=')]
ok(len(defs) == 1, 'install.sh defines SS_OS_SUPPORTED exactly once, at top level')

# ── Run the prompt as the installer prints it ───────────────────────────────
start = next((i for i, l in enumerate(lines)
              if 'Select where you are installing ServerScrub' in l), None)
end = next((i for i in range(start or 0, len(lines))
            if 'read -rp "  Enter choice' in lines[i]), None) if start is not None else None
ok(start is not None and end is not None and end > start,
   'the mode prompt is found in install.sh (else nothing below means anything)')

BASH, WHY = find_bash()
if BASH is None or start is None or end is None or not defs:
    print('FAIL cannot run the prompt: ' + (WHY or 'prompt or SS_OS_SUPPORTED missing'))
    sys.exit(1)

script = ('BOLD= CYAN= NC=\nSG_PORT=31150\n' + defs[0] + '\n'
          + '\n'.join(lines[start:end]) + '\n')
pr = subprocess.run([BASH, '-c', script], stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, timeout=30)
out = pr.stdout.decode('utf-8', 'replace')
ok(pr.returncode == 0, 'the prompt block runs on its own (exit %d)' % pr.returncode)

ok('any Linux' not in out,
   'the prompt no longer says "any Linux distro" -- the installer refuses most of them')
for name in ('AlmaLinux 8, 9', 'Rocky Linux 8, 9', 'Debian 12, 13', 'Ubuntu 22.04, 24.04'):
    ok(name in out, 'the standalone option names %s as tested' % name)

ok('YOUR_SERVER_IP' not in out and not re.search(r'http://[^ ]*:31150', out),
   'and no longer sends people to a public http://<ip>:31150, which a new '
   'install since 4.41.1 does not answer on')
ok('127.0.0.1:31150' in out and 'SSH' in out,
   'it says the panel is reached through an SSH tunnel to 127.0.0.1:31150')

# ── The end-of-install summary gives the tunnel the prompt points to ────────
ok('ssh -N -L ${SG_PORT}:127.0.0.1:${SG_PORT}' in INSTALL,
   'the summary still prints the ssh -L command the prompt refers to')

# ── The list agrees with what deps.sh treats as tested ──────────────────────
deps = read('backend/install/deps.sh')
ok(re.search(r'almalinux\|rocky\)', deps) and '(8|9)' in deps,
   'deps.sh tests AlmaLinux/Rocky 8 and 9, as the list says')
ok('"12"' in deps and '"13"' in deps, 'and Debian 12 and 13')
ok('"22.04"' in deps and '"24.04"' in deps, 'and Ubuntu 22.04 and 24.04')

# ── The not-tested warning uses the same string ─────────────────────────────
ok('warn "  ${SS_OS_SUPPORTED}"' in INSTALL,
   'the "not tested" warning prints the same list, so the two cannot drift apart')

# ── The install docs say the same ───────────────────────────────────────────
for doc in ('INSTALL.md', 'docs/KB-install-uninstall.md', 'docs/WIKI-Installation.md'):
    d = read(doc)
    ok('Any Linux' not in d, '%s no longer says "Any Linux"' % doc)
    ok('your-server-ip:31150' not in d,
       '%s no longer sends people to the public :31150 address' % doc)
    ok('ssh -N -L 31150:127.0.0.1:31150' in d, '%s gives the SSH tunnel' % doc)

sys.exit(1 if _failed else 0)
