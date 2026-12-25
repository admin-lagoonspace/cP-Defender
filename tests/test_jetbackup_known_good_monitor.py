"""SERV-211, the monitor's side of TrustedSoftware::knownMatch().

While rpm cannot answer (prod's rpmdb has failed since 20 Dec 2026), the
monitor trusted any root binary under /usr/local/jetapps/. It now trusts one
only if it matches JetBackup's files as the scheduler last recorded them;
with no record it keeps not flagging JetBackup, with a warning.
"""
import hashlib, os, shutil, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon'))
import monitor as m

fails = 0


def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1


if os.name != 'posix' or os.geteuid() != 0:
    print('NEEDS-LINUX root: the record must be root\'s')
    sys.exit(0)

# A package check never asks about /home or /tmp, so the tree lives in /run (tmpfs).
t = tempfile.mkdtemp(prefix='sg-jk-', dir='/run')
try:
    jet = t + '/usr/local/jetapps/'
    os.makedirs(jet + 'usr/bin')
    BIN, CLI = jet + 'usr/bin/jetbackup5d', jet + 'usr/bin/jetcli'
    for p, b in ((BIN, b'\x7fELF daemon\n'), (CLI, b'\x7fELF cli\n'), (jet + 'usr/bin/dropped', b'\x7fELF other\n')):
        with open(p, 'wb') as fh:
            fh.write(b)
    lst = t + '/jetbackup-known.sha256'
    m.TRUSTED_JETAPPS, m.TRUSTED_KNOWN_FILE = jet, lst
    m._trusted_run = lambda argv: (1, 'error: cannot open Packages index using db5\nfile %s is not owned by any package\n' % argv[-1]) \
        if argv[:2] == ['rpm', '-qf'] else (127, '')

    def fresh():
        m._trusted.update({'owner': {}, 'pkg': {}, 'pkg_at': 0, 'at': 0.0, 'dirs': []})
        m._trusted_unknown.clear()
        m._trusted_known.update({'stamp': None, 'list': None, 'sha': {}})

    def write(complete):
        sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
        with open(lst, 'w') as fh:
            fh.write('%s complete=%d at=1\n%s  %s\n%s  %s\n' % (m.TRUSTED_KNOWN_HEADER, complete, sha(BIN), BIN, sha(CLI), CLI))
        os.chmod(lst, 0o600)

    fresh()
    ok(m.trusted_process(0, BIN), 'no record and a broken database: JetBackup is still not flagged')
    write(1)
    fresh()
    ok(m.trusted_process(0, BIN), 'as recorded: trusted while rpm cannot answer')
    fresh()
    ok(not m.trusted_process(0, jet + 'usr/bin/dropped'), 'a root binary in the tree that was never JetBackup\'s: not trusted (it was in 4.42.4)')
    with open(CLI, 'wb') as fh:
        fh.write(b'\x7fELF replaced\n')
    fresh()
    ok(not m.trusted_process(0, CLI), 'a recorded file whose content was replaced: not trusted')
    write(0)
    fresh()
    ok(m.trusted_known_match(jet + 'usr/bin/dropped') is None, 'an incomplete record cannot say a file is not JetBackup\'s')
    os.chmod(lst, 0o666)
    fresh()
    ok(m.trusted_known_match(BIN) is None, 'a record others can write proves nothing: ignored')
finally:
    shutil.rmtree(t, ignore_errors=True)

print('%d failed' % fails)
sys.exit(1 if fails else 0)
