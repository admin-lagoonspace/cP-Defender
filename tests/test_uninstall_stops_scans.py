#!/usr/bin/env python3
"""SERV-80: uninstall left a running scan behind.

Found by Shakaal testing SERV-62 at 42c85ef. A scan worker is started from cron
(the scheduler) or from the panel's helper, and calls setsid, so it belongs to
none of the services uninstall.sh stops. Uninstall stopped every service,
deleted the database, the quarantine and the program, and the worker went on --
with its clamscan under timeout(1) -- against files that no longer existed.

uninstall.sh now has stop_scans(): the product's own scan-stop-all first, then
anything still running whose command line is this install's scan.php, with
every process in the session it leads. This runs that function against real
processes: a worker in the same shape (session leader, timeout, a client named
clamscan), and a clamscan that is someone else's (cPanel's mail side), which
must be left alone.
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
    UN = fh.read()
code = '\n'.join(l for l in UN.splitlines() if not l.lstrip().startswith('#'))

# ── Wired where it matters ───────────────────────────────────────────────────
m = re.search(r'^stop_scans\(\) \{\n.*?^\}\n', UN, re.S | re.M)
ok(m is not None, 'uninstall.sh defines stop_scans()')
calls = [i.start() for i in re.finditer(r'^stop_scans$', code, re.M)]
svc = code.find('stop_service "serverscrub-scans"')
cron = code.find('Removing cron jobs')
ok(len(calls) == 2, 'stop_scans runs twice: before the services stop, and after cron is removed')
ok(calls and 0 < calls[0] < svc,
   'the first run is before anything is stopped, while the CLI and the database still work')
ok(len(calls) > 1 and calls[1] > cron,
   'the second is after the cron file is gone, so a scan cron started in between is caught')

# ── Against real processes ───────────────────────────────────────────────────
linux = (os.path.isdir('/proc/self') and shutil.which('setsid') and shutil.which('timeout')
         and shutil.which('pkill') and shutil.which('bash'))
if not linux or m is None:
    print('  NOTE  the process half needs Linux /proc, setsid, timeout and pkill; it runs in docker')
    sys.exit(1 if _failed else 0)

tmp = tempfile.mkdtemp(prefix='sg-uninst-scan-')
inst = os.path.join(tmp, 'install')
os.makedirs(os.path.join(inst, 'backend', 'cron'))
open(os.path.join(inst, 'backend', 'cron', 'scan.php'), 'w').close()


def client(path):
    with open(path, 'w', newline='\n') as fh:
        fh.write('#!/bin/sh\nwhile :; do sleep 1; done\n')
    os.chmod(path, 0o755)


ours = os.path.join(tmp, 'clamscan')
os.makedirs(os.path.join(tmp, 'other'))
theirs = os.path.join(tmp, 'other', 'clamscan')
client(ours)
client(theirs)

# The worker: a session leader whose command line names this install's scan.php,
# running a client under timeout -- which moves the client out of its group.
subprocess.Popen(['setsid', 'sh', '-c', 'timeout 600 %s; sleep 600' % ours,
                  os.path.join(inst, 'backend', 'cron', 'scan.php')],
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
# Not ours: another clamscan in its own session.
subprocess.Popen(['setsid', theirs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def procs(path, comm=None):
    """pid -> session of every live process whose command line contains path
    (and, if given, whose /proc comm is comm: timeout's command line names
    the client too)."""
    out = {}
    for d in os.listdir('/proc'):
        if not d.isdigit():
            continue
        try:
            with open('/proc/%s/cmdline' % d, 'rb') as fh:
                cmd = fh.read().replace(b'\0', b' ').decode('utf-8', 'replace')
            with open('/proc/%s/stat' % d) as fh:
                st = fh.read()
            with open('/proc/%s/comm' % d) as fh:
                cm = fh.read().strip()
        except OSError:
            continue
        if comm is not None and cm != comm:
            continue
        if path in cmd and ') Z ' not in st:
            out[int(d)] = int(st[st.rfind(')') + 2:].split()[3])
    return out


for _ in range(50):
    if procs(ours, 'clamscan') and procs(theirs, 'clamscan'):
        break
    time.sleep(0.1)
w = procs(inst + '/backend/cron/scan.php')
ok(len(w) == 1 and len(procs(ours, 'clamscan')) == 1 and len(procs(theirs, 'clamscan')) == 1,
   'the stand-in worker, its clamscan and the other clamscan are running')

script = ('ok() { echo "OK $*"; }\nwarn() { echo "WARN $*"; }\n'
          'INSTALL_DIR=%s\nSG_CLI=/nonexistent/serverscrub\n%s\nstop_scans\n') % (inst, m.group(0))
pr = subprocess.run(['bash', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
out = pr.stdout.decode('utf-8', 'replace')
time.sleep(0.5)

ok(not procs(inst + '/backend/cron/scan.php'), 'THE WORKER IS GONE after uninstall\'s stop_scans')
ok(not procs(ours, 'clamscan'), 'and so is its clamscan, which timeout had put in a group of its own')
ok(len(procs(theirs, 'clamscan')) == 1,
   'A CLAMSCAN THAT IS NOT OURS IS LEFT RUNNING: on cPanel that is mail scanning')
ok('Stopped 1 scan worker' in out, 'and uninstall says what it stopped: ' + out.strip().replace('\n', ' | ')[:160])

pr = subprocess.run(['bash', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
ok(pr.stdout.decode('utf-8', 'replace').strip() == '', 'run again with nothing left, it is silent')

for pid in procs(theirs, 'clamscan'):
    try:
        os.killpg(os.getpgid(pid), 9)
    except OSError:
        pass
for sid in set(w.values()):
    subprocess.run(['pkill', '-9', '-s', str(sid)])
shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if _failed else 0)
