"""
The Postfix milter's service can open clamd's socket (SERV-144).

Mail Shield's ClamAV scan runs inside the sending-limit milter. clamd's socket
sits in a directory only its group may enter: virusgroup on AlmaLinux (EPEL
clamd, /run/clamd.scan is 0710 clamscan:virusgroup), clamav on Debian. On
testlinux the Exim user could not reach it until it was given virusgroup:
every message logged scan=down and went out UNSCANNED, which the panel counts
but nobody reads. The installer now gives the group to the service
(SupplementaryGroups), so no system account is changed and removing the unit
takes the membership away again.

Runs the real backend/install/postfix-sendlimit.sh with stand-ins for
postconf, systemctl, postfix and getent; needs bash.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, '..', 'backend', 'install', 'postfix-sendlimit.sh')
FAILS = []


def ok(cond, what):
    if not cond:
        FAILS.append(what)
    print(('PASS ' if cond else 'FAIL ') + what)


sys.path.insert(0, HERE)
from _bash import find_bash  # not shutil.which: from PowerShell that is WSL's empty stub
BASH, _BASH_WHY = find_bash()
if not BASH:
    print('SKIP bash not found; this test is not run')
    print('0 failed')
    sys.exit(0)

STUBS = {
    # postconf: values live in one file per parameter; -h config_directory -> the sandbox.
    'postconf': r'''#!/usr/bin/env bash
d="$SG_T/pc"; mkdir -p "$d"
case "$1" in
  -h) [[ "$2" == config_directory ]] && { echo "$SG_T"; exit 0; }; cat "$d/$2" 2>/dev/null; exit 0 ;;
  -e) shift; for kv in "$@"; do k="${kv%% =*}"; printf '%s' "${kv#* = }" > "$d/$k"; echo "$kv" >> "$SG_T/main.cf"; done ;;
  -X) rm -f "$d/$2" ;;
esac
''',
    'systemctl': '#!/usr/bin/env bash\necho "$*" >> "$SG_T/systemctl.log"\n',
    'postfix': '#!/usr/bin/env bash\nexit 0\n',
    'getent': '#!/usr/bin/env bash\n[[ "$1" == group ]] && [[ " $SG_GROUPS " == *" $2 "* ]] && { echo "$2:x:1:"; exit 0; }\nexit 2\n',
}


def run(action, groups, cpanel=False):
    t = tempfile.mkdtemp()
    if cpanel:
        os.makedirs(os.path.join(t, 'no-cpanel'))   # the folder now exists: a cPanel server
    os.makedirs(os.path.join(t, 'bin'))
    os.makedirs(os.path.join(t, 'systemd'))
    for name, body in STUBS.items():
        p = os.path.join(t, 'bin', name)
        with open(p, 'w', newline='\n') as f:
            f.write(body)
        os.chmod(p, 0o755)
    with open(os.path.join(t, 'main.cf'), 'w', newline='\n') as f:
        f.write('myhostname = host.test\n')
    env = dict(os.environ)
    tb = t.replace('\\', '/')
    if len(tb) > 1 and tb[1] == ':':          # Git Bash on Windows
        tb = '/' + tb[0].lower() + tb[2:]
    # SG_CPANEL_DIR: the Docker step's cPanel stand-in has /usr/local/cpanel,
    # where the installer rightly does nothing; these runs are plain Linux.
    env.update({'SG_T': tb, 'SG_GROUPS': groups, 'SG_CPANEL_DIR': tb + '/no-cpanel', 'SG_SENDLIMIT_UNIT': tb + '/systemd/serverscrub-sendlimit.service',
                'PATH': tb + '/bin' + os.pathsep + env.get('PATH', '')})
    unit = os.path.join(t, 'systemd', 'serverscrub-sendlimit.service')
    outs = []
    for a in action:
        r = subprocess.run([BASH, '-c', 'export PATH="$SG_T/bin:$PATH"; exec bash "$0" "$@"',
                            SCRIPT.replace('\\', '/'), a, tb + '/inst'], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        outs.append((r.returncode, r.stdout.decode('utf-8', 'replace')))
    text = open(unit).read() if os.path.exists(unit) else None
    shutil.rmtree(t, ignore_errors=True)
    return outs, text


(o, unit) = run(['install'], 'wheel virusgroup clamscan')
ok(o[0][0] == 0, 'install succeeds on AlmaLinux-style groups -- ' + o[0][1][-200:])
ok(unit is not None and 'SupplementaryGroups=virusgroup\n' in unit,
   'AlmaLinux: the milter service joins virusgroup, which may enter /run/clamd.scan')
ok(unit is not None and unit.count('SupplementaryGroups=') == 1, 'one group line, not one per candidate')
ok('joins group virusgroup' in o[0][1], 'the installer says which group it gave')

(o, unit) = run(['install'], 'clamav')
ok(unit is not None and 'SupplementaryGroups=clamav\n' in unit, 'Debian: the group is clamav')

(o, unit) = run(['install'], 'wheel')
ok(o[0][0] == 0, 'no ClamAV installed: install still succeeds (fail open, the sending limit still works)')
ok(unit is not None and 'SupplementaryGroups' not in unit, 'and no group line naming a group that does not exist (systemd would refuse to start)')
ok('virus scan reports the engine as down' in o[0][1], 'and it says the virus scan will show as down, rather than nothing')

(o, unit) = run(['install', 'remove'], 'virusgroup')
ok(o[1][0] == 0, 'remove succeeds')
ok(unit is None, 'remove deletes the unit, and with it the group membership: no account was ever changed')

(o, unit) = run(['install'], 'wheel virusgroup', cpanel=True)
ok(o[0][0] == 0 and unit is None and 'nothing to do' in o[0][1],
   'on a cPanel server the installer writes no unit: Exim, not Postfix, sends there -- ' + o[0][1][-120:])

src = open(SCRIPT).read()
ok('usermod' not in src and 'gpasswd' not in src, 'the installer never edits a system account\'s groups')

print('%d failed' % len(FAILS))
sys.exit(1 if FAILS else 0)
