#!/usr/bin/env python3
"""Finding 35 (Shakaal 2, 4.41.3 early test): the trial became 14 days
(SERV-99, License::TRIAL_DAYS) and the panel banner says 14, but the installer
still printed "3-DAY TRIAL ACTIVE ... for the next 3 days", and the install KB
and wiki page said 3-day. An operator told 3 days by the installer and 14 by
the panel cannot tell which is true.

The installer now reads the number from License.php as installed; this runs
those lines and compares with the constant. The docs are held to it too.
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


m = re.search(r'const TRIAL_DAYS\s*=\s*(\d+);', read('backend/lib/License.php'))
ok(m is not None, 'License::TRIAL_DAYS is a number in License.php')
days = m.group(1) if m else '?'

INSTALL = read('install.sh')
ok(not re.search(r'\b\d+-DAY TRIAL|next \d+ days', INSTALL),
   'install.sh writes no trial length of its own')

lines = INSTALL.splitlines()
start = next((i for i, l in enumerate(lines) if l.lstrip().startswith('_SG_TRIAL_DAYS=$(')), None)
end = next((i for i in range(start or 0, len(lines)) if lines[i].strip() == 'fi'), None) if start is not None else None
ok(start is not None and end is not None, 'the trial box reads the length from License.php')

BASH, WHY = find_bash()
if BASH and start is not None and end is not None:
    block = '\n'.join(lines[start:end + 1])
    for repo, want in ((REPO, 'for the next %s days' % days), ('/nonexistent', 'for the trial period')):
        script = 'YELLOW= BOLD= NC=\nINSTALL_DIR=%s\n%s\n' % (repo.replace('\\', '/'), block)
        pr = subprocess.run([BASH, '-c', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        out = pr.stdout.decode('utf-8', 'replace')
        ok(want in out, 'installer prints "%s" (got %s)' % (want, ascii(out.strip()[-90:])))
else:
    print('FAIL cannot run the installer lines: ' + (WHY or 'block not found'))
    _failed += 1

for doc in ('docs/KB-install-uninstall.md', 'docs/WIKI-Installation.md'):
    d = read(doc)
    ok('3-day' not in d and 'three days' not in d, '%s no longer promises 3 days' % doc)
    ok(('%s-day trial' % days) in d, '%s says %s-day trial, as the product gives' % (doc, days))

sys.exit(1 if _failed else 0)
