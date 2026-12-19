#!/usr/bin/env python3
"""Uninstall waits for the processes it killed, and says when it failed.

Shakaal 1, finding 25 (18 Dec 2026): 1 run in 11 on debian-12 under parallel
load, uninstall left /usr/local/serverscrub behind and returned rc 0. It sent
SIGTERM to the PID-file processes without waiting and went straight on to
rm -rf; a process still exiting could write into the folder after it. And the
"Still present" line did not change the exit code.

Now it waits up to 10 s for each killed process (then SIGKILL, 3 s more),
removes the folder a second time after a pause if something reappeared, and
exits 1 with "NOT fully removed" when the folder is still there.

This runs the PID block and the remove block from uninstall.sh against a real
process that keeps writing into the folder for a while after SIGTERM.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


with open(os.path.join(REPO, 'uninstall.sh'), encoding='utf-8') as fh:
    UN = fh.read().replace('\r\n', '\n')

kill = re.search(r'^# Kill any PID-file processes.*?^fi\n', UN, re.S | re.M)
ok(kill is not None and '_sg_wait_gone 100' in kill.group(0), 'the PID block waits for the killed processes')
rm = re.search(r'^elif \[\[ -d "\$\{INSTALL_DIR\}" \]\]; then\n    rm -rf.*?^    fi\n', UN, re.S | re.M)
ok(rm is not None and 'SG_INCOMPLETE=true' in rm.group(0), 'a folder still present after the second try is recorded')
end = UN[UN.rfind('if $SG_INCOMPLETE; then'):]
ok('exit 1' in end[:400] and 'NOT fully removed' in end[:400], 'and uninstall then exits 1 saying so, never "fully removed" with rc 0')
ok(UN.find('SG_INCOMPLETE=false') < UN.find('# Kill any PID-file processes'), 'the flag starts false before it can be set')

linux = os.path.isdir('/proc/self') and shutil.which('bash') and os.name != 'nt'
if not linux or kill is None or rm is None:
    print('NEEDS-LINUX the process half needs /proc')
    sys.exit(1 if _failed else 0)

t = tempfile.mkdtemp(prefix='w3-un25-')
inst = os.path.join(t, 'serverscrub')
os.makedirs(inst)
# A process that, on SIGTERM, goes on writing into the folder for 1.5 s.
child = subprocess.Popen(['bash', '-c',
    'trap \'for i in $(seq 1 15); do mkdir -p "%s/late" && date > "%s/late/f$i"; sleep 0.1; done; exit 0\' TERM; '
    'while :; do sleep 0.05; done' % (inst, inst)])
time.sleep(0.3)
with open(os.path.join(inst, 'web.pid'), 'w') as fh:
    fh.write(str(child.pid))

script = ('ok(){ echo "ok $*"; }; warn(){ echo "warn $*"; }; fail(){ echo "fail $*"; }\n'
          'INSTALL_DIR=%s; WEB_PID_FILE=""; SG_INCOMPLETE=false; QUAR_KEPT=false\n' % inst
          + kill.group(0)
          + 'if false; then :\n' + rm.group(0) + 'fi\n'
          + 'echo "incomplete=$SG_INCOMPLETE"\n')
t0 = time.time()
out = subprocess.run(['bash', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                     universal_newlines=True, timeout=60).stdout
took = time.time() - t0
child.wait(timeout=5)
ok(not os.path.exists(inst), 'THE FOLDER IS GONE although the process wrote into it after SIGTERM: ' + out.strip().replace('\n', ' | '))
ok('incomplete=false' in out, 'and the run is not marked incomplete')
ok(took >= 1.0, 'uninstall waited for the process to finish exiting (%.1f s)' % took)

# A folder that cannot be removed is reported, and marked.
os.makedirs(inst)
script2 = ('ok(){ echo "ok $*"; }; fail(){ echo "fail $*"; }\nINSTALL_DIR=%s; SG_INCOMPLETE=false\n' % inst
           + 'rm(){ :; }; sleep(){ :; }\n'           # rm that removes nothing: the folder stays
           + 'if false; then :\n' + rm.group(0) + 'fi\necho "incomplete=$SG_INCOMPLETE"\n')
out2 = subprocess.run(['bash', '-c', script2], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      universal_newlines=True, timeout=30).stdout
ok('fail Still present' in out2 and 'incomplete=true' in out2, 'a folder that stays is named and marked: ' + out2.strip().replace('\n', ' | '))
shutil.rmtree(t, ignore_errors=True)
sys.exit(1 if _failed else 0)
