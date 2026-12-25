"""SERV-205, the monitor's side: TrustedSoftware.php and CronDaemon::vendorService().

A broken rpm database (prod, 20-24 Dec: DB_RUNRECOVERY) makes `rpm -qf` say
"file ... is not owned by any package" for every file, exit 1; only its
"error:" lines differ. Read as "unowned", JetBackup's daemon became a hidden
cron daemon. Unknown is now unknown. And the MainPID of a packaged unit running
from a hosting vendor's tree is never flagged.
"""
import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon'))
import monitor as m

fails = 0


def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1


J = '/usr/local/jetapps/var/lib/php83/bin/php'
U = '/usr/lib/systemd/system/jetbackup5d.service'
st = {'db': 'ok', 'pid': 8001, 'unit': U, 'owned': True}
BROKEN = ('error: rpmdb: BDB0113 Thread/process 1234/0 failed\n'
          'error: db5 error(-30973) from dbenv->failchk: BDB0087 DB_RUNRECOVERY: Fatal error, run database recovery\n'
          'error: cannot open Packages index using db5\n')


def fake(argv):
    if argv[0] == 'systemctl':
        return 0, 'MainPID=%d\nFragmentPath=%s\n' % (st['pid'], st['unit'])
    if argv[:2] == ['rpm', '-qf']:
        p = argv[-1]
        if st['db'] == 'broken':
            return 1, BROKEN + 'file %s is not owned by any package\n' % p
        if p == J:
            return 0, 'jetphp83\n'
        if p == U and st['owned']:
            return 0, 'jetbackup5-base\n'
        return 1, 'file %s is not owned by any package\n' % p
    if argv[:2] == ['rpm', '-V']:
        return 0, ''
    return 127, ''


m._trusted_run = fake


def fresh():
    m._trusted.update({'owner': {}, 'pkg': {}, 'pkg_at': 0, 'at': 0.0, 'dirs': []})
    m._trusted_unknown.clear()
    m._trusted_units.clear()
    m._cron_targets.clear()


fresh()
ok(m.trusted_process(0, J), 'a healthy database: JetBackup\'s packaged php83 is trusted')
st['db'] = 'broken'
fresh()
ok(m.trusted_process(0, J), 'a broken package database: JetBackup\'s own binary is not flagged (unknown, not unowned)')
ok(m.trusted_packaged(U) is None, 'and a unit file\'s owner is unknown, not "not owned"')
ok(not m.trusted_process(0, '/usr/local/bin/php'), 'unknown trusts nothing outside JetBackup\'s tree')
ok(not m.trusted_process(1001, J), 'nor an account\'s process')
st['db'] = 'ok'
fresh()
ok(not m.trusted_process(0, '/usr/local/jetapps/usr/bin/php'), 'a healthy "not owned" is not trusted (Shakaal 62)')

root = tempfile.mkdtemp()
d = os.path.join(root, 'proc', '8001')
os.makedirs(d)
with open(d + '/cmdline', 'wb') as f:
    f.write(b'kworker/2:1\0')
with open(d + '/stat', 'wb') as f:
    f.write(b'8001 (x) S 1 8001 8001 0 -1')
with open(d + '/status', 'wb') as f:
    f.write(b'Name:\tx\nUid:\t0\t0\t0\t0\n')
with open(d + '/cgroup', 'wb') as f:
    f.write(b'0::/system.slice/jetbackup5d.service\n')
try:
    os.symlink(J, d + '/exe')
    os.symlink('/tmp', d + '/cwd')
    links = True
except (OSError, NotImplementedError):
    links = False


def flagged():
    fresh()
    return any(n == 'cron_php_daemon_process' and 'PID 8001 ' in w for n, w in m.cron_daemon_sweep(root))


if not links:
    print('NEEDS-LINUX symlinks for /proc fixtures')
else:
    ok(not flagged(), 'JetBackup\'s MainPID, packaged unit file, exe in its own tree: silent')
    st['pid'] = 9999
    ok(flagged(), 'not the unit\'s main process (started by hand): flagged')
    st['pid'], st['owned'] = 8001, False
    ok(flagged(), 'a unit file no package owns: flagged')
    st['owned'], st['unit'] = True, '/etc/systemd/system/jetbackup5d.service'
    ok(flagged(), 'a unit file outside /usr/lib/systemd/system: flagged')
    st['unit'], st['db'] = U, 'broken'
    ok(flagged(), 'a package database that fails cannot vouch for a unit: flagged as before')
    st['db'] = 'ok'
    os.unlink(d + '/exe')
    os.symlink('/tmp/.x/php', d + '/exe')
    ok(flagged(), 'the daemon renamed in /tmp: flagged')

print('%d failed' % fails)
sys.exit(1 if fails else 0)
