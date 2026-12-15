#!/usr/bin/env python3
"""A test that could not run is not a test that passed.

The path guard (daemon/pathguard.py) imports pwd, which Windows does not have.
htaccess_daemon.py and quarantine_other_writers.py crashed on the Windows host
with "No module named 'pwd'" and failed the host preflight, while both passed
on Linux (20 and 24 assertions) in the Docker step. They now print NEEDS-LINUX
on such a host. That must never turn into a green run on its own: preflight
fails unless the Docker step ran each deferred file with a pass. This pins the
part of preflight that reads the Docker step's output.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.join(os.path.dirname(HERE), 'scripts', 'preflight.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_preflight_gate', PF)
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)
res = pf.docker_file_result

G, R, N = '\x1b[0;32m', '\x1b[0;31m', '\x1b[0m'
passed = ('\nabc.php\n  %sok%s   a\n\nhtaccess_daemon.py\n  %sok%s   one\n'
          '  %sok%s   two\n\nzz.php\n  %sFAIL%s other file\n' % (G, N, G, N, G, N, R, N))
ok(res(passed, 'htaccess_daemon.py') == 'passed',
   'a deferred file with ok lines in the Docker output counts as passed there')
ok(res(passed, 'quarantine_other_writers.py') == 'did not run',
   'a deferred file missing from the Docker output fails the gate')
failed = '\nhtaccess_daemon.py\n  %sok%s   one\n  %sFAIL%s two\n' % (G, N, R, N)
ok(res(failed, 'htaccess_daemon.py').startswith('did not pass'),
   'one FAIL in the Docker step means the deferred file did not pass')
crash = '\nhtaccess_daemon.py\n  %sCRASH%s exit 1\n' % (R, N)
ok(res(crash, 'htaccess_daemon.py').startswith('did not pass'),
   'a crash in the Docker step is not a pass')
again = '\nhtaccess_daemon.py\n  %sDEFER%s needs Linux: run in the Docker step\n' % (R, N)
ok(res(again, 'htaccess_daemon.py').startswith('did not pass'),
   'deferred again inside Docker (no pwd there either) is not a pass')
empty = '\nhtaccess_daemon.py\n\nnext.php\n  %sok%s   x\n' % (G, N)
ok(res(empty, 'htaccess_daemon.py') == 'ran no assertions',
   'a file with no assertions in Docker is not a pass, and the next file is not borrowed')

sys.exit(1 if _failed else 0)
