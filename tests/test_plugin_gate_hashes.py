#!/usr/bin/env python3
"""The plugin gate hashes each file as it unpacks it, and never opens it again for that.

The preflight's plugin gate took about an hour on Windows and looked stalled
(15 Dec: 40+ minutes on one step, almost no CPU, no child process). It
unpacked each release and then opened every file again to hash it against
the shipped fingerprints; the first read of a file just written waits for
the real-time virus scan. Contact Form 7: 8.8 s of 10.6 s in that step.
"""
import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_gate', os.path.join(REPO, 'scripts', 'plugin_gate.py'))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

tmp = tempfile.mkdtemp(prefix='sg-gate-test-')
zp = os.path.join(tmp, 'p.zip')
bad = b'<?php /* the file a fingerprint wrongly names */'
with zipfile.ZipFile(zp, 'w') as z:
    z.writestr('demo/demo.php', b'<?php echo 1;')
    z.writestr('demo/inc/x.php', bad)
    z.writestr('evil/outside.php', b'not this plugin')
seed = {hashlib.sha256(bad).hexdigest(): 'learned-seed test row'}
row = {'slug': 'demo', 'place': 'plugin'}
work = os.path.join(tmp, 'w')

hashes = {}
try:
    n = g.extract(zp, row, work, hashes)
except TypeError:
    n, hashes = g.extract(zp, row, work), None
ok(n == 2, 'the plugin\'s two files are unpacked, nothing outside it')
ok(isinstance(hashes, dict) and len(hashes) == 2, 'and hashed while unpacking')

opened = []
real = g.sha256_file
g.sha256_file = lambda p: (opened.append(p), real(p))[1]
try:
    found = g.wrong_fingerprints(work, seed, hashes)
except TypeError:
    found = g.wrong_fingerprints(work, seed)
g.sha256_file = real
ok([f[0].endswith('wp-content/plugins/demo/inc/x.php') for f in found] == [True],
   'the genuine file a fingerprint names is still found: %r' % found)
ok(not opened, 'without opening any file again: %d opened' % len(opened))
ok(g.wrong_fingerprints(work, seed) == found, 'and the same as reading the files from disk')

shutil.rmtree(tmp, ignore_errors=True)
print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
