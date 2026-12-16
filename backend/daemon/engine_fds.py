"""Give ClamAV only files the scanner opened and checked itself.

Shakaal 4, 2026-12-15: clamscan and clamdscan open the names in a file list
themselves. An account swapped a folder for a link to /root after the
scanner's look, and ClamAV read root's EICAR through it. Here each name is
opened and checked after the open (treeread.py: what is open is what the name
leads to now, inside its tree, not a second name for another's file), and the
engine is given that descriptor, never the name:

  clamscan  engine_fds.py scan --skipped S --base B -- clamscan ... --file-list=L
            L holds the names, NUL-separated. Name i is opened and becomes
            descriptor B+i; L is rewritten to /dev/fd/B+i and clamscan is
            started with those descriptors. clamscan opens /dev/fd/N, which
            is that open file whatever the name now leads to.

  clamd     engine_fds.py scan --skipped S --base B -- clamdc --config-file=C --file-list=L
            The same, with "clamdc" in clamdscan's place. clamdscan cannot take
            these: with --fdpass or --stream it answers "OK" for /dev/fd/N
            without reading it (tried on 1.4.7). clamdc sends each descriptor
            to clamd's local socket with FILDES and prints the answer as
            clamdscan would, for /dev/fd/N.

Either way the engine's answers name /dev/fd/B+i, never a file name, so any
name -- one with a line break in it too -- maps back exactly (Scanner::ask).
A name that is refused, or gone, is written to S (NUL-separated) and not
given to the engine: the caller reports it and does not ask again.
A file is opened without blocking, so a FIFO swapped in cannot stop the scan.

Python 3.6 (AlmaLinux 8). No shell.
"""
import array
import base64
import fcntl
import re
import importlib.util
import os
import resource
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FD_TOKEN = re.compile(r'^/dev/fd/\d+$')
CLAMD_WAIT = 600              # seconds for one answer from clamd


def treeread():
    spec = importlib.util.spec_from_file_location('sg_treeread_engine', os.path.join(HERE, 'treeread.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def say(line):
    sys.stdout.write(line + '\n')
    sys.stdout.flush()


def read_list(path):
    with open(path, 'rb') as fh:
        return [os.fsdecode(n) for n in fh.read().split(b'\0') if n]


def open_all(names, skipped, tr):
    """[(name, fd or None)]; refused names go to `skipped`."""
    out = []
    for n in names:
        try:
            out.append((n, tr.open_checked(n)))
        except OSError:
            skipped.write(os.fsencode(n) + b'\0')
            out.append((n, None))
    skipped.flush()
    return out


# The EICAR test string, kept reversed and encoded so that this file is not
# itself a detection.
_CANARY = 'KkgrSCQhRUxJRi1UU0VULVNVUklWSVROQS1EUkFETkFUUy1SQUNJRSR9NylDQzcpXlAoNDVYWlBcNFtQQUAlUCFPNVg='


def canary_fd():
    """An unlinked file holding the EICAR test string, open for reading."""
    fd, path = tempfile.mkstemp(prefix='sg-canary-')
    try:
        os.unlink(path)
        os.write(fd, base64.b64decode(_CANARY)[::-1])
        os.lseek(fd, 0, os.SEEK_SET)
    except OSError:
        os.close(fd)
        raise
    return fd


def run_scan(argv, skipped, tr, base, canary):
    """clamscan with every --file-list rewritten to descriptors, then exec.

    With canary C, descriptor C is the EICAR test file, first in the list: an
    engine that does not answer FOUND for it did not read what it was given
    (a client that cannot take /dev/fd/N answers OK unread), and Scanner::ask
    believes none of its OKs. First, so that a run cut off later has already
    shown that it reads.
    """
    lists = [a.split('=', 1)[1] for a in argv if a.startswith('--file-list=')]
    per = [read_list(l) for l in lists]
    names = [n for ns in per for n in ns]
    high = max(base + len(names), canary) + 16   # opened files wait above every target number
    need = high + len(names) + 64
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < need:
        if hard != resource.RLIM_INFINITY and hard < need:
            say('ERROR: engine_fds: %d files need %d descriptors, the limit is %d' % (len(names), need, hard))
            return 2
        resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
    opened = []
    for n, fd in open_all(names, skipped, tr):
        if fd is not None:
            t = fcntl.fcntl(fd, fcntl.F_DUPFD, high)   # else dup2 below could close one still to be placed
            os.close(fd)
            fd = t
        opened.append((n, fd))
    n0 = os.open('/dev/null', os.O_RDONLY)
    null = fcntl.fcntl(n0, fcntl.F_DUPFD, high)
    os.close(n0)
    i = 0
    given = 0
    total = sum(1 for _n, fd in opened if fd is not None)
    for l, ns in zip(lists, per):
        rows = []
        if canary and total and l == lists[0]:
            c = canary_fd()
            os.dup2(c, canary)
            os.close(c)
            rows.append('/dev/fd/%d' % canary)
        for _ in ns:
            fd = opened[i][1]
            num = base + i
            i += 1
            if fd is None:
                os.dup2(null, num)           # a hole would be filled by clamscan's own files
                continue
            os.dup2(fd, num)                 # dup2 leaves the copy inheritable
            os.close(fd)
            given += 1
            rows.append('/dev/fd/%d' % num)
        with open(l, 'w') as fh:
            fh.write('\n'.join(rows) + ('\n' if rows else ''))
    os.close(null)
    if not given:
        return 0
    if argv[0] == 'clamdc':                  # our own client: no second interpreter per batch
        return run_clamdc(argv[1:])
    sys.stdout.flush()
    os.execvp(argv[0], argv)


def clamd_socket(conf):
    with open(conf) as fh:
        for ln in fh:
            f = ln.split(None, 1)
            if len(f) == 2 and f[0] == 'LocalSocket':
                return f[1].strip()
    return ''


class Session(object):
    """One clamd connection for the whole list (IDSESSION), as clamdscan has,
    with the next file sent while clamd works on one (WINDOW). Kept at 2: a
    connection stays about one clamd thread, which is what the speed share
    (OwnClamd) counts; one at a time was 11 % slower than clamdscan."""

    WINDOW = 2

    def __init__(self, sock_path, secs):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(secs)
        self.s.connect(sock_path)
        self.s.sendall(b'zIDSESSION\0')
        self.buf = b''
        self.sent = 0

    def send(self, fd):
        self.s.sendall(b'zFILDES\0')
        self.s.sendmsg([b'\0'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
        self.sent += 1
        return self.sent                      # clamd numbers the requests of a session from 1

    def answer(self):
        """(request number, "fd[N]: verdict"), or (0, '') when clamd closed."""
        while b'\0' not in self.buf:
            c = self.s.recv(4096)
            if not c:
                return 0, ''
            self.buf += c
        a, self.buf = self.buf.split(b'\0', 1)
        a = os.fsdecode(a)
        n, _, rest = a.partition(': ')
        return (int(n), rest) if n.isdigit() else (0, a)

    def close(self):
        try:
            self.s.sendall(b'zEND\0')
        except OSError:
            pass
        self.s.close()


def run_clamdc(argv):
    """clamdscan's command line, for descriptors this process inherited.

    Run by "scan" in place of clamdscan: the list holds /dev/fd/N, and each N
    goes to clamd as the descriptor itself. Answers as clamdscan prints them.
    """
    conf = sock_path = ''
    toks = []
    for a in argv:
        if a.startswith('--socket='):
            sock_path = a.split('=', 1)[1]
        elif a.startswith('--config-file='):
            conf = a.split('=', 1)[1]
        elif a.startswith('--file-list='):
            with open(a.split('=', 1)[1]) as fh:
                toks.extend(t for t in fh.read().split('\n') if t)
        elif a.startswith('/dev/fd/'):
            toks.append(a)
    if not sock_path and conf:
        try:
            sock_path = clamd_socket(conf)
        except OSError:
            sock_path = ''
    if not sock_path:
        say('ERROR: Could not connect to clamd: no LocalSocket in %s' % (conf or 'the clamd config'))
        return 2
    rc = 0
    if any(not FD_TOKEN.match(t) for t in toks):
        say('ERROR: engine_fds: the list holds a name, not a descriptor; names are not sent')
        return 2
    sess = None
    waiting = {}                              # request number -> token
    todo = list(toks)
    while todo or waiting:
        try:
            if sess is None:
                sess = Session(sock_path, CLAMD_WAIT)
            while todo and len(waiting) < Session.WINDOW:
                t = todo.pop(0)
                waiting[sess.send(int(t[8:]))] = t
            n, a = sess.answer()
        except socket.timeout:
            return 124
        except OSError as e:
            say('ERROR: Could not connect to clamd on LocalSocket %s: %s' % (sock_path, e.strerror or e))
            return 2
        t = waiting.pop(n, None)
        if t is None:
            say('ERROR: Could not connect to clamd on LocalSocket %s: %s' % (sock_path, a or 'no answer'))
            return 2
        verdict = a.split(': ', 1)[1] if ': ' in a else a     # "fd[12]: OK"
        say('%s: %s' % (t, verdict))
        if verdict.endswith(' FOUND'):
            rc = max(rc, 1)
        elif verdict.endswith('ERROR'):
            rc = 2
    if sess is not None:
        sess.close()
    return rc


def main(argv):
    if argv[1:2] == ['clamdc']:
        return run_clamdc(argv[2:])
    if len(argv) < 6 or argv[2] != '--skipped' or argv[4] != '--base':
        say('usage: engine_fds.py scan --skipped FILE --base N -- ENGINE ... | clamdc ...')
        return 2
    mode, skip_path, base, rest = argv[1], argv[3], int(argv[5]), argv[6:]
    canary = 0
    if rest[:1] == ['--canary']:
        canary, rest = int(rest[1]), rest[2:]
    tr = treeread()
    with open(skip_path, 'ab') as skipped:
        if mode == 'scan':
            if rest[:1] == ['--']:
                rest = rest[1:]
            return run_scan(rest, skipped, tr, base, canary)
    say('usage: engine_fds.py scan --skipped FILE --base N -- ENGINE ... | clamdc ...')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
