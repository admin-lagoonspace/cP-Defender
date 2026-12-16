"""ClamAV is given descriptors the scanner opened and checked, never names.

Shakaal 4, 2026-12-15 (retest 3, finding 14): clamscan opened the names in
its --file-list itself, and read root's EICAR through a folder an account had
swapped for a link after the scanner looked. clamdscan --fdpass also opens by
name -- and, tried on ClamAV 1.4.7, answers "OK" for /dev/fd/N without reading
it, so handing it descriptors by path would have reported unread files clean.

engine_fds.py opens each name, checks it after the open (treeread.py) and
gives the engine the descriptor: clamscan as /dev/fd/N, clamd over its socket
with FILDES. A refused or missing name goes to the skip file, not the engine.
"""
import array
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

if os.name == 'nt' or os.geteuid() != 0 or not shutil.which('useradd'):
    print('NEEDS-LINUX needs root and useradd on Linux: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
FDS = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'engine_fds.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


import pwd
user = 'sgef%d' % os.getpid()
home = '/home/' + user
secret = '/root/sg-ef-%d' % os.getpid()
work = tempfile.mkdtemp(dir='/var/tmp')
subprocess.check_call(['useradd', '-M', '-d', home, '-s', '/bin/bash', user])
try:
    pw = pwd.getpwnam(user)
    os.makedirs(home + '/www')
    os.makedirs(secret, 0o700)
    with open(secret + '/eicar.com', 'w') as fh:
        fh.write('ROOT-ONLY-MARK')
    with open(home + '/www/own.php', 'w') as fh:
        fh.write('OWN-MARK')
    os.symlink(secret, home + '/www/race')
    os.symlink(secret + '/eicar.com', home + '/www/link.php')
    for dp, dn, fn in os.walk(home):
        for n in dn + fn + ['.']:
            os.lchown(os.path.join(dp, n), pw.pw_uid, pw.pw_gid)
    names = [home + '/www/own.php', home + '/www/race/eicar.com', home + '/www/link.php', home + '/www/gone.php',
             home + '/www/new\nline.php']
    with open(home + '/www/new\nline.php', 'w') as fh:
        fh.write('NL-MARK')
    os.lchown(home + '/www/new\nline.php', pw.pw_uid, pw.pw_gid)

    # clamscan mode, with a stand-in engine that prints what it read.
    fake = os.path.join(work, 'fake-clamscan')
    with open(fake, 'w') as fh:
        fh.write('#!/usr/bin/python3\nimport sys\nfor a in sys.argv[1:]:\n'
                 '    if a.startswith("--file-list="):\n'
                 '        for n in open(a.split("=",1)[1]).read().split():\n'
                 '            print(n + ": " + open(n).read(40))\n')
    os.chmod(fake, 0o755)
    lst, skip = os.path.join(work, 'list'), os.path.join(work, 'skip')
    with open(lst, 'wb') as fh:
        fh.write(b'\0'.join(os.fsencode(n) for n in names) + b'\0')
    open(skip, 'w').close()
    out = subprocess.run([sys.executable, '-I', '-S', '-B', FDS, 'scan', '--skipped', skip, '--base', '64', '--',
                          fake, '--no-summary', '--file-list=' + lst],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
    ok('/dev/fd/64: OWN-MARK' in out, "the account's own file is read through its descriptor: %r" % out[:120])
    ok('/dev/fd/68: NL-MARK' in out, 'a name with a line break in it is one file, answered by its number')
    ok('ROOT-ONLY-MARK' not in out, "root's file is never read, through the swapped folder or the link")
    ok('race' not in out and home not in out, 'the engine is never given a name')
    sk = [os.fsdecode(x) for x in open(skip, 'rb').read().split(b'\0') if x]
    ok(sorted(sk) == sorted(names[1:4]), 'the refused and the missing names are in the skip file: %r' % sk)

    # Many files: each descriptor must still be its own file after the moves.
    # (The first cut put file i on 64+i while files above 64 were still open,
    # so with 200 files the answers named the wrong ones: 2 of 5 found, 1 innocent.)
    many = []
    for i in range(300):
        n = '%s/www/m%03d.php' % (home, i)
        with open(n, 'w') as fh:
            fh.write('M%03d' % i)
        os.lchown(n, pw.pw_uid, pw.pw_gid)
        many.append(n)
    with open(lst, 'wb') as fh:
        fh.write(b'\0'.join(os.fsencode(n) for n in many) + b'\0')
    open(skip, 'w').close()
    out = subprocess.run([sys.executable, '-I', '-S', '-B', FDS, 'scan', '--skipped', skip, '--base', '64', '--',
                          fake, '--file-list=' + lst],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
    wrong = [ln for ln in out.splitlines() if ln != '/dev/fd/%d: M%03d' % (64 + int(ln[-3:]), int(ln[-3:]))]
    ok(len(out.splitlines()) == 300 and not wrong, '300 files: every descriptor is its own file (%d wrong, e.g. %r)' % (len(wrong), wrong[:2]))

    # clamd mode: a stand-in clamd that answers FILDES with what the descriptor holds.
    sock = os.path.join(work, 'clamd.sock')
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(8)

    def serve():
        # clamd's protocol as clamdc uses it: zIDSESSION, then zFILDES + a
        # descriptor per file, each answered "<id>: fd[N]: ...", then zEND.
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            n = 0
            while True:
                cmd = b''
                while not cmd.endswith(b'\0'):
                    x = c.recv(1)
                    if not x:
                        break
                    cmd += x
                if cmd in (b'', b'zEND\0'):
                    break
                if cmd == b'zIDSESSION\0':
                    continue
                msg, anc, _, _ = c.recvmsg(1, socket.CMSG_LEN(array.array('i', [0]).itemsize))
                fds = array.array('i')
                for lvl, typ, data in anc:
                    fds.frombytes(data[:fds.itemsize])
                body = os.read(fds[0], 40).decode() if fds else 'NOFD'
                for f in fds:
                    os.close(f)
                n += 1
                c.sendall(('%d: fd[%d]: %s %s\0' % (n, fds[0] if fds else -1, cmd.decode().strip('\0'), body)).encode())
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    conf = os.path.join(work, 'clamd.conf')
    with open(conf, 'w') as fh:
        fh.write('LocalSocket %s\n' % sock)
    open(skip, 'w').close()
    with open(lst, 'wb') as fh:          # scan mode rewrote it to descriptors
        fh.write(b'\0'.join(os.fsencode(n) for n in names) + b'\0')
    out = subprocess.run([sys.executable, '-I', '-S', '-B', FDS, 'scan', '--skipped', skip, '--base', '100', '--',
                          'clamdc', '--config-file=' + conf, '--fdpass', '--no-summary',
                          '--file-list=' + lst],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
    ok('/dev/fd/100: zFILDES OWN-MARK' in out, 'clamd gets the descriptor over FILDES, answered by number: %r' % out[:120])
    ok('ROOT-ONLY-MARK' not in out and home not in out, "clamd never gets root's file, nor a name")
    # clamdc sends descriptors only: a name in its list is refused, not sent.
    with open(lst, 'w') as fh:
        fh.write(home + '/www/own.php\n')
    out = subprocess.run([sys.executable, '-I', '-S', '-B', FDS, 'clamdc', '--config-file=' + conf, '--file-list=' + lst],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    ok(out.returncode == 2 and 'OWN-MARK' not in out.stdout, 'clamdc refuses a name: %r' % out.stdout[:100])
    srv.close()
finally:
    shutil.rmtree(home, ignore_errors=True)
    shutil.rmtree(secret, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)
    subprocess.call(['userdel', user], stderr=subprocess.DEVNULL)

print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
