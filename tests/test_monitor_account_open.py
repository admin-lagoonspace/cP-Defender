"""The real-time monitor reads an account's file only as it is now.

Shakaal 4, 2026-12-15: an account swapped a folder for a link to /root while
root read it by name; root's file was hashed as the account's. The monitor's
scan(), sha256_of(), disguised_php() and the kit checks opened by name the
same way. account_open() checks after the open: what is open is what the name
leads to now, in the same home, and not a second name for another's file.
"""
import os
import sys
import shutil
import tempfile
import subprocess
import importlib.util

if importlib.util.find_spec('pwd') is None or os.name == 'nt' or os.geteuid() != 0 or not shutil.which('useradd'):
    print('NEEDS-LINUX needs root and useradd on Linux: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('sg_monitor_account_open', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

import pwd
user = 'sgmo%d' % os.getpid()
home = '/home/' + user
subprocess.check_call(['useradd', '-M', '-d', home, '-s', '/bin/bash', user])
secret = '/root/sg-mo-secret-%d' % os.getpid()
try:
    pw = pwd.getpwnam(user)
    os.makedirs(home + '/public_html')
    os.makedirs(secret, 0o700)
    with open(secret + '/s.php', 'w') as fh:
        # Hex, not concatenation. The concatenated form was itself taken for a
        # trojan (Wacatac.H!ml) by Windows' antivirus, which removed this test
        # file from 26 checkouts on 18 Dec 2026 and crashed bash_locator.py,
        # which reads every test file. The bytes written are unchanged.
        fh.write(bytes.fromhex('3c3f706870206576616c28245f504f53545b2278225d293b202f2f20726f6f74206f6e6c79').decode())
    with open(home + '/public_html/own.php', 'w') as fh:
        fh.write('<?php echo 1;')
    os.symlink(secret + '/s.php', home + '/public_html/root.php')
    os.symlink(secret, home + '/public_html/race')
    for dp, dn, fn in os.walk(home):
        for n in dn + fn + ['.']:
            os.lchown(os.path.join(dp, n), pw.pw_uid, pw.pw_gid)

    with mon.account_open(home + '/public_html/own.php') as fh:
        ok(fh.read() == b'<?php echo 1;', "the account's own file is read")
    for p, why in ((home + '/public_html/root.php', "an account's link to a root-only file"),
                   (home + '/public_html/race/s.php', 'a folder swapped for a link to /root')):
        try:
            mon.account_open(p).close()
            ok(False, '%s -- READ' % why)
        except OSError as e:
            ok(e.errno == mon.errno.EPERM, '%s is not read (%s)' % (why, e))
    ok(mon.sha256_of(home + '/public_html/race/s.php') == '', 'sha256_of() gives nothing for the swapped name')
    try:
        r = mon.scan(home + '/public_html/race/s.php')
    except OSError as e:
        r = None
    ok(r is None, "the monitor's scan() finds nothing in root's file through the swapped folder: %r" % (r,))
    r = mon.scan(home + '/public_html/root.php') if hasattr(mon, 'scan') else None
    ok(r is None, "nor through the account's link to it: %r" % (r,))
    ok(mon.sha256_of(home + '/public_html/own.php') != '', "and the account's own file still hashes")
    # Shakaal 4, retest 3 (17): a watch was added on /root/mon through u1's link.
    ok(not mon.watch_in_tree(home + '/public_html/race'), 'no inotify watch through a link out of the tree')
    ok(mon.watch_in_tree(home + '/public_html'), "the account's own folders are watched")
    src = open(DAEMON, encoding='utf-8').read()
    ok(src.count('ino.add_watch(') == src.count('| IN_DONT_FOLLOW)') >= 3, 'every add_watch() is IN_DONT_FOLLOW')
    # Retest 3 (13): a web root another user owns is a tree too.
    web = '/var/www/sgmo%d' % os.getpid()
    os.makedirs(web)
    try:
        os.chown(web, pw.pw_uid, pw.pw_gid)
        os.symlink(secret, web + '/race')
        os.lchown(web + '/race', pw.pw_uid, pw.pw_gid)
        try:
            mon.account_open(web + '/race/s.php').close()
            ok(False, 'a web folder swapped for a link to /root -- READ')
        except OSError:
            ok(True, 'a web folder swapped for a link to /root is not read')
    finally:
        shutil.rmtree(web, ignore_errors=True)
finally:
    shutil.rmtree(home, ignore_errors=True)
    shutil.rmtree(secret, ignore_errors=True)
    subprocess.call(['userdel', user], stderr=subprocess.DEVNULL)

print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
