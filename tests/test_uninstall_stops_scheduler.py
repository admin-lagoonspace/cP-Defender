#!/usr/bin/env python3
"""Uninstall stops a scheduler.php that cron had already started.

Shakaal, finding 52 (19 Dec 2026, gate run 2 on a2626e0): uninstall-network
failed with "left: /usr/local/serverscrub" and a /bin/sh -c ... scheduler.php
still running. Cron's */15 tick had started scheduler.php just before the
uninstall. uninstall.sh stopped the services and the PID-file processes, and
removed /etc/cron.d/serverscrub only after that. Nothing killed the scheduler
that was already running. It kept going against the deleted tree, and its
Logger made logs/<date>.log again, so the install folder came back. uninstall
said rc 0. The repro (docker/tiers/uninstall-race.sh) showed it still running
53 s later.

Now uninstall writes a marker and removes cron first. It kills root's
processes that RUN a program from the install folder (the executable, or the
script php/python/bash was given), waits, then uses SIGKILL. It does this
again just before the folder goes, and exits 1 if anything is left.

Findings 53/54 (the first version of this fix matched any argument naming
the folder): "uninstall.sh | tee <install>/logs/x" killed its own tee and
died of SIGPIPE half way (rc 141, no message). An operator's rsync of the
folder, a tail -f of its log and a customer's process were killed too. Never
uninstall's own session, process group or ancestors; never other users.

This runs those blocks of uninstall.sh, from a copy placed inside the folder
(as the real one is), against a process that looks like cron's scheduler
line and keeps recreating logs/.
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

stop0 = re.search(r'^# ── 0\. Nothing new may start.*?^fi\n', UN, re.S | re.M)
first_service = UN.find('\nstop_service "')
ok(stop0 is not None and 'serverscrub' in stop0.group(0) and '.uninstalling' in stop0.group(0),
   'uninstall has a first step that marks the install as going and removes cron')
ok(stop0 is not None and 0 < UN.find(stop0.group(0)) < first_service,
   'and it runs before any service is stopped, so no new tick starts while uninstall works')
pidblk = re.search(r'^# Kill any PID-file processes.*?^fi\n', UN, re.S | re.M)
sweep = re.search(r'^_sg_undel\(\) \{.*?^_sg_stop_install_procs\n', UN, re.S | re.M)
ok(sweep is not None, 'there is a sweep of every process running from the install folder')
rm = re.search(r'^elif \[\[ -d "\$\{INSTALL_DIR\}" \]\]; then\n.*?^    fi\n', UN, re.S | re.M)
last = UN.find('section "Removing install directory"\n')
ok(rm is not None and last > 0 and UN.startswith('_sg_stop_install_procs', last + len('section "Removing install directory"\n')),
   'the sweep runs again right before the folder is removed')
ok(sweep is not None and 'SG_INCOMPLETE=true' in sweep.group(0),
   'a process that survives SIGKILL makes uninstall fail, not say "removed"')

linux = os.path.isdir('/proc/self') and shutil.which('bash') and shutil.which('setsid') and os.name != 'nt'
if not linux or None in (stop0, pidblk, sweep, rm):
    print('NEEDS-LINUX the process half needs /proc')
    sys.exit(1 if _failed else 0)

t = tempfile.mkdtemp(prefix='sg-un52-')
inst = os.path.join(t, 'serverscrub')
cron = os.path.join(t, 'cron.d')
os.makedirs(os.path.join(inst, 'backend', 'cron'))
os.makedirs(cron)
os.makedirs(os.path.join(inst, 'logs'))
sched = os.path.join(inst, 'backend', 'cron', 'scheduler.php')
# Stands in for php running scheduler.php: its command line names the file,
# and it makes logs/ again every 0.1 s, as Logger did.
with open(sched, 'w') as fh:
    fh.write('while :; do mkdir -p "%s/logs" && date >> "%s/logs/today.log"; sleep 0.1; done\n' % (inst, inst))
with open(os.path.join(cron, 'serverscrub'), 'w') as fh:
    fh.write('*/15 * * * * root /usr/bin/php %s\n' % sched)
# Exactly the shape cron starts: /bin/sh -c "<interpreter> <path> >> log".
child = subprocess.Popen(['setsid', '/bin/sh', '-c', 'bash %s >> %s/logs/cron.log 2>&1' % (sched, inst)],
                         stdin=subprocess.DEVNULL)
time.sleep(0.5)
ok(child.poll() is None and os.path.exists(os.path.join(inst, 'logs', 'today.log')), 'the stand-in scheduler is running and writing')

# Findings 53/54: what merely mentions the folder is not ours to kill.
os.chmod(t, 0o755); os.chmod(inst, 0o755)
os.makedirs(os.path.join(inst, 'backend', 'cust'))
cust = os.path.join(inst, 'backend', 'cust', 'x.sh')
older = inst + '-old'
os.makedirs(older)
for f in (cust, os.path.join(older, 'agent')):
    with open(f, 'w') as fh:
        fh.write('sleep 30\n')
    os.chmod(f, 0o755)
decoys = {
    'tail -f of its log': ['setsid', 'tail', '-f', os.path.join(inst, 'logs', 'today.log')],
    'a command string naming it': ['setsid', 'bash', '-c', 'sleep 30; :', 'x', inst + '/backend/y'],
    'an rsync-like copy of it': ['setsid', 'bash', '-c', 'sleep 30; :', 'rsync', '-a', inst + '/', '/backup/'],
    "another user's script in it": ['setsid', 'runuser', '-u', 'nobody', '--', 'bash', cust],
    'a program in a folder with the same prefix': ['setsid', 'bash', os.path.join(older, 'agent')],
    # #57 the other way: a command, not a file, even with flags clustered before -c.
    'python3 -Bc <code> naming it': ['setsid', sys.executable, '-Bc', 'import time; time.sleep(30)', inst + '/backend/y'],
}
procs = {k: subprocess.Popen(v, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
         for k, v in decoys.items()}
# Finding 55/56: ours, however started, must go.
loop = 'while :; do sleep 0.1; done\n'
d_mon = os.path.join(inst, 'backend', 'daemon'); os.makedirs(d_mon)
d_rel = os.path.join(inst, 'backend', 'gone'); os.makedirs(d_rel)
files = {'mon.py': (d_mon, 'import time\nwhile True:\n    time.sleep(0.1)\n'),
         'w.php': (os.path.join(inst, 'backend', 'cron'), '<?php while (true) { usleep(100000); }\n'),
         'rel.sh': (d_rel, loop), 'bg.sh': (os.path.join(inst, 'backend', 'cron'), loop)}
for n, (dd, body_) in files.items():
    with open(os.path.join(dd, n), 'w') as fh:
        fh.write(body_)
php = shutil.which('php')
python = shutil.which('python3') or sys.executable
ours = {
    'python3 -S <daemon>': [python, '-S', os.path.join(d_mon, 'mon.py')],
    'a relative script whose folder is already gone': ['bash', 'rel.sh'],
}
if php:
    ours['php -c <ini> <script>'] = [php, '-c', '/dev/null', '-d', 'x=1', os.path.join(inst, 'backend', 'cron', 'w.php')]
    # Shakaal 4.41.3 #57: long options taking a value hid the script (the value was read as it).
    ours['php --php-ini <ini> --define k=v <script>'] = [php, '--php-ini', '/dev/null', '--define', 'x=1', os.path.join(inst, 'backend', 'cron', 'w.php')]
# #57: an attached option containing a c or an m read as "-c" / "-m".
ours['python3 -Wignore::DeprecationWarning <daemon>'] = [python, '-Wignore::DeprecationWarning', os.path.join(d_mon, 'mon.py')]
ours['python3 -Xfaulthandler -Xdev <daemon>'] = [python, '-Xfaulthandler', '-Xdev', os.path.join(d_mon, 'mon.py')]
ours['bash --rcfile <file> <script>'] = ['bash', '--rcfile', '/dev/null', os.path.join(inst, 'backend', 'cron', 'bg.sh')]
mine = {k: subprocess.Popen(['setsid'] + v, cwd=d_rel if 'relative' in k else None, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for k, v in ours.items()}
time.sleep(0.5)
shutil.rmtree(d_rel)                           # /proc now shows its cwd as "... (deleted)"
# Finding 56: with the folder itself gone, cwd reads "<folder> (deleted)".
rel_pid = mine['a relative script whose folder is already gone'].pid
probe = subprocess.run(['bash', '-c', 'INSTALL_DIR=%s\n%s\n_sg_ours %d && echo OURS || echo NOT' % (d_rel, sweep.group(0).rsplit('_sg_stop_install_procs\n', 1)[0], rel_pid)],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=30).stdout
ok(probe.strip().endswith('OURS'), 'A RELATIVE SCRIPT IS STILL KNOWN AS OURS WHEN ITS FOLDER IS GONE: ' + probe.strip()[-80:])

script = os.path.join(inst, 'uninstall.sh')   # the real one runs from inside the folder too
body = ('ok(){ echo "ok $*"; }; warn(){ echo "warn $*"; }; fail(){ echo "fail $*"; }; section(){ :; }\n'
             'INSTALL_DIR=%s; CRON_FILE=%s/serverscrub; WEB_PID_FILE=""; SG_INCOMPLETE=false; QUAR_KEPT=false\n'
             % (inst, cron)
             + stop0.group(0).replace('/etc/cron.d/serverscrub', cron + '/serverscrub')
             + pidblk.group(0) + sweep.group(0)
             + '_sg_stop_install_procs\nif false; then :\n' + rm.group(0) + 'fi\n'
             + 'echo "incomplete=$SG_INCOMPLETE"\n')
with open(script, 'w') as fh:
    fh.write(body)
# As an operator logs it (finding 53): through tee, into the folder itself.
tee_log = os.path.join(inst, 'logs', 'uninstall-tee.log')
# And from the same shell: a "&" child shares uninstall's session (finding 55).
bg = os.path.join(inst, 'backend', 'cron', 'bg.sh')
res = subprocess.run(['setsid', 'bash', '-c', 'bash %s </dev/null >/dev/null 2>&1 & sleep 0.3; bash %s 2>&1 | tee %s; exit ${PIPESTATUS[0]}' % (bg, script, tee_log)],
                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
out = res.stdout
ok(res.returncode == 0 and 'incomplete=' in out,
   'UNINSTALL PIPED THROUGH TEE INTO THE FOLDER RUNS TO THE END: rc %d (141 was its own tee killed)' % res.returncode)
flat = out.strip().replace('\n', ' | ')
time.sleep(1.5)                                # long enough for a survivor to write again
try:
    child.wait(timeout=5)
except subprocess.TimeoutExpired:
    pass
alive = subprocess.run(['pgrep', '-f', sched], stdout=subprocess.PIPE, universal_newlines=True).stdout.split()
ok(not os.path.exists(os.path.join(cron, 'serverscrub')), 'the cron line is gone')
ok(alive == [], 'THE SCHEDULER CRON HAD STARTED IS STOPPED, not left running: ' + ' '.join(alive))
ok(not os.path.exists(inst), 'and the install folder stays gone 1.5 s later: ' + flat)
ok('incomplete=false' in out and 'Stopped ' in out, 'reported as stopped, the run not marked incomplete')
for k, pr in mine.items():
    try:
        pr.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    ok(pr.poll() is not None, 'OURS STOPPED: ' + k)
ok(subprocess.run(['pgrep', '-f', bg], stdout=subprocess.PIPE).stdout.strip() == b'',
   'OURS STOPPED: a "&" child of the shell that ran uninstall')
ok(php is not None, 'php is here, so the php -c case ran')
for k, pr in procs.items():
    ok(pr.poll() is None, 'not killed: ' + k)
    pr.kill()
    pr.wait(timeout=5)

# A survivor is named and fails the run: kill that does nothing.
os.makedirs(os.path.join(inst, 'backend', 'cron'))
fake = os.path.join(inst, 'backend', 'cron', 'stuck')
with open(fake, 'w') as fh:
    fh.write('sleep 30\n')
stuck = subprocess.Popen(['setsid', 'bash', fake], stdin=subprocess.DEVNULL)
time.sleep(0.3)
with open(script, 'w') as fh:
    fh.write('kill(){ :; }; sleep(){ :; }\n' + body)
out2 = subprocess.run(['bash', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      universal_newlines=True, timeout=60).stdout
ok('fail Still running from' in out2 and 'incomplete=true' in out2,
   'a process that will not die is named and the run is marked incomplete: ' + out2.strip().replace('\n', ' | ')[:300])
stuck.kill()
stuck.wait(timeout=5)
subprocess.run(['pkill', '-KILL', '-f', inst + '/'])   # a survivor must not outlive the test
shutil.rmtree(t, ignore_errors=True)
sys.exit(1 if _failed else 0)
