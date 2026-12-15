#!/usr/bin/env python3
"""File operations inside one account's home, performed AS that account.

Run by backend/lib/AccountFiles.php as root:

    python3 -I -S -B account_files.py OP USER HOME TIMEOUT NAME MODE

Two processes. The parent stays root, touches nothing in the home, enforces
the time limit and reports; it never waits for a child that will not die. The
child becomes the account -- real, effective and saved ids, no supplementary
groups, no capabilities -- proves that it did, and only then opens anything. If
any of that fails it stops. There is no path in which the parent does the work
instead.

The child keeps nothing that belonged to root: every descriptor but its result
pipe is closed, stdin/stdout/stderr are /dev/null, the environment is empty and
the working directory is /. It starts no program and no shell, so whether the
account has a usable shell, or is suspended, makes no difference.

Operations: put (stdin -> HOME/.serverscrub/NAME), remove (HOME/.serverscrub/
NAME), read and replace (HOME/public_html/NAME), tidy (NUL-separated paths
relative to HOME on stdin, regular files only), place (one file of a site).

place is also used for a site outside every account's home: USER is then empty
and HOME the site. There is no account to become, so only files in folders
of the owner of that folder are written, and they keep the owner files have there.

Prints one JSON object. Python 3.6.
"""
import base64
import errno
import hashlib
import json
import os
import pwd
import resource
import select
import signal
import stat
import sys
import time

MAX_IN = 64 * 1024 * 1024
MAX_READ = 1024 * 1024
MIN_UID = 500           # cPanel accounts; everything below is the system's
MIN_GID = 100
NOBODY = 65534
# A login account's home is never under one of these.
SYSTEM_DIRS = ('/var/', '/usr/', '/etc/', '/run/', '/proc/', '/sys/', '/dev/',
               '/bin/', '/sbin/', '/lib/', '/lib64/', '/boot/', '/root/')
BIG_DIR = 1024 * 1024   # a directory this large is not listed
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


def close_all_but(keep):
    for name in os.listdir('/proc/self/fd'):
        fd = int(name)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass


def become(uid, gid):
    """Become the account, and prove it. Raises unless every check holds."""
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3 or os.getgroups() != []:
        raise Refused('the switch to the account was not complete')
    for back in (lambda: os.setuid(0), lambda: os.setresuid(-1, 0, -1),
                 lambda: os.setgid(0), lambda: os.setgroups([0])):
        try:
            back()
        except OSError:
            continue
        raise Refused('the switch to the account could be undone')
    caps = {}
    with open('/proc/self/status') as fh:
        for line in fh:
            if line.startswith(('CapPrm:', 'CapEff:', 'CapAmb:')):
                k, v = line.split()
                caps[k] = int(v, 16)
    if set(caps) < {'CapPrm:', 'CapEff:'} or any(caps.values()):
        raise Refused('the account process kept a privilege')


def open_home(home, uid):
    fd = os.open(home, DIR_FLAGS)
    if os.fstat(fd).st_uid != uid:
        raise Refused('the home directory belongs to another user')
    return fd


def open_sub(parent, name, uid):
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    if os.fstat(fd).st_uid != uid:
        raise Refused('%s belongs to another user' % name)
    return fd


def own_dir(home, uid):
    h = open_home(home, uid)
    try:
        os.mkdir('.serverscrub', 0o700, dir_fd=h)
    except FileExistsError:
        pass
    d = open_sub(h, '.serverscrub', uid)
    if stat.S_IMODE(os.fstat(d).st_mode) != 0o700:
        os.fchmod(d, 0o700)
    return d


def write_new(d, name, data, mode, owner=None):
    """A new file under a name nobody has, then renamed over the old one."""
    tmp = '.%s.%s' % (name, base64.b16encode(os.urandom(8)).decode().lower())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=d)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if owner:
            os.fchown(fd, *owner)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.rename(tmp, name, src_dir_fd=d, dst_dir_fd=d)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp, dir_fd=d)
        except OSError:
            pass
        raise


def clear_leftovers(d, name):
    """Temporary files left by an earlier run that was stopped. Bounded, and
    never a reason for the write itself to fail."""
    prefix = '.%s.' % name
    old = time.time() - 3600
    try:
        entries = [] if os.fstat(d).st_size > BIG_DIR else os.listdir(d)
    except OSError:
        return
    for entry in entries:
        tail = entry[len(prefix):]
        if not entry.startswith(prefix) or not tail or any(c not in '0123456789abcdef' for c in tail):
            continue
        try:
            st = os.stat(entry, dir_fd=d, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_mtime < old:
                os.unlink(entry, dir_fd=d)
        except OSError:
            pass


def read_plain(d, name):
    """(bytes, mode) of a regular file, or (None, None) if there is none."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=d)
    except FileNotFoundError:
        return None, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused('%s is not a regular file' % name)
        if st.st_size > MAX_READ:
            raise Refused('%s is too large' % name)
        out = b''
        while len(out) <= MAX_READ:
            b = os.read(fd, 65536)
            if not b:
                return out, stat.S_IMODE(st.st_mode)
            out += b
        raise Refused('%s is too large' % name)
    finally:
        os.close(fd)


def op_put(home, uid, name, mode, data):
    d = own_dir(home, uid)
    clear_leftovers(d, name)            # first: they may be what fills a quota
    write_new(d, name, data, mode)
    return {}


def op_remove(home, uid, name, mode, data):
    try:
        d = open_sub(open_home(home, uid), '.serverscrub', uid)
        os.unlink(name, dir_fd=d)
    except FileNotFoundError:
        pass
    return {}


def op_read(home, uid, name, mode, data):
    d = open_sub(open_home(home, uid), 'public_html', uid)
    got, _ = read_plain(d, name)
    return {'exists': got is not None, 'data': base64.b64encode(got or b'').decode()}


def op_replace(home, uid, name, mode, data):
    d = open_sub(open_home(home, uid), 'public_html', uid)
    got, was = read_plain(d, name)
    write_new(d, name, data, (was & 0o777) if was is not None else 0o644)
    return {}


def op_tidy(home, uid, name, mode, data):
    n = 0
    h = open_home(home, uid)
    for rel in data.split(b'\0'):
        parts = rel.split(b'/')
        if not rel or any(p in (b'', b'.', b'..') for p in parts):
            continue
        d = os.dup(h)
        try:
            for p in parts[:-1]:
                nd = os.open(p, DIR_FLAGS, dir_fd=d)
                os.close(d)
                d = nd
            if stat.S_ISREG(os.stat(parts[-1], dir_fd=d, follow_symlinks=False).st_mode):
                os.unlink(parts[-1], dir_fd=d)
                n += 1
        except OSError:
            pass
        finally:
            os.close(d)
    return {'removed': n}


def open_walk(path):
    """A folder by its full path, opened part by part, never through a link."""
    d = os.open('/', DIR_FLAGS | os.O_PATH)
    for part in path.strip('/').split('/'):
        nd = os.open(part, DIR_FLAGS | os.O_PATH, dir_fd=d)
        os.close(d)
        d = nd
    return d


def sha256_at(d, name):
    """(sha256, (uid, gid)) of a regular file, or ('', None) if there is none."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=d)
    except FileNotFoundError:
        return '', None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_IN:
            raise Refused('not a regular file')
        h = hashlib.sha256()
        left = MAX_IN
        while left > 0:
            b = os.read(fd, 1 << 18)
            if not b:
                break
            h.update(b)
            left -= len(b)
        return h.hexdigest(), (st.st_uid, st.st_gid)
    finally:
        os.close(fd)


def op_place(home, uid, name, mode, data, opened_home=None):
    """stdin: DEPTH NUL PATH NUL SHA256 NUL bytes.

    PATH is relative to HOME and its first DEPTH folders lead to the site. Every
    folder on the way must be a real one of this owner. SHA256 is what stands
    there now, empty for nothing. Read-only (0555) folders of the site are made
    writable first, and named in the answer."""
    depth, rel, want, data = data.split(b'\0', 3)
    depth = int(depth)
    parts = os.fsdecode(rel).split('/')
    if any(p in ('', '.', '..') for p in parts):
        raise Refused('unsafe name')
    h = open_home(home, uid) if opened_home is None else opened_home
    way = [h]
    for p in parts[:-1]:
        way.append(open_sub(way[-1], p, uid))
    d = way[-1]
    was, owner = sha256_at(d, parts[-1])
    if was != want.decode():
        raise Refused('the file changed in the meantime')
    opened = []
    for i in range(depth, len(way)):
        if stat.S_IMODE(os.fstat(way[i]).st_mode) == 0o555:
            os.fchmod(way[i], 0o755)
            opened.append('/'.join(parts[:i]))
    if os.geteuid() != 0:
        owner = None                # the account's own file, whatever it was
    elif owner is None:             # nothing there: whose the rest of WordPress is
        owner = sha256_at(open_sub(h, 'wp-includes', uid), 'version.php')[1] or (uid, os.fstat(h).st_gid)
    write_new(d, parts[-1], data, mode, owner)
    return {'unlocked': opened}


def op_place_site(home, uid, name, mode, data):
    d = os.open('.', DIR_FLAGS, dir_fd=open_walk(home))
    return op_place(home, os.fstat(d).st_uid, name, mode, data, d)


OPS = {'put': op_put, 'remove': op_remove, 'read': op_read, 'replace': op_replace, 'tidy': op_tidy,
       'place': op_place, 'place_site': op_place_site}


def child(w, op, uid, gid, home, name, mode, data):
    try:
        null = os.open('/dev/null', os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        close_all_but({0, 1, 2, w})
        os.environ.clear()
        os.chdir('/')
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if uid is not None:
            become(uid, gid)
        out = OPS[op](home, uid, name, mode, data)
        out['ok'] = True
    except Refused as e:
        out = {'ok': False, 'error': str(e)}
    except OSError as e:
        why = {errno.ELOOP: 'a path is a link', errno.ENOTDIR: 'a path is not a directory'}.get(
            e.errno, os.strerror(e.errno) if e.errno else str(e))
        out = {'ok': False, 'error': why}
    except BaseException as e:
        out = {'ok': False, 'error': type(e).__name__}
    try:
        os.set_blocking(w, True)
        b = json.dumps(out).encode()
        while b:
            b = b[os.write(w, b):]
    finally:
        os._exit(0)


def read_stdin(deadline):
    os.set_blocking(0, False)
    out = []
    size = 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([0], [], [], left)[0]:
            raise Refused('timed out')
        b = os.read(0, 1 << 20)
        if not b:
            return b''.join(out)
        size += len(b)
        if size > MAX_IN:
            raise Refused('too much data')
        out.append(b)


def supervise(argv):
    op, user, home, limit, name, mode = argv
    deadline = time.monotonic() + max(1.0, min(30.0, float(limit)))
    if op not in OPS or op == 'place_site':
        raise Refused('unknown operation')
    if name and ('/' in name or '\0' in name or name in ('.', '..')):
        raise Refused('unsafe name')
    if op == 'place' and not user:
        if not home.startswith('/') or home != os.path.realpath(home) or home == '/':
            raise Refused('a path is a link')
        return run('place_site', None, None, home, '', mode, read_stdin(deadline), deadline)
    if os.geteuid() != 0:
        raise Refused('not running as root, so the account cannot be assumed')
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise Refused('no such account')
    if pw.pw_uid < MIN_UID or pw.pw_gid < MIN_GID or NOBODY in (pw.pw_uid, pw.pw_gid) \
            or (pw.pw_dir.rstrip('/') + '/').startswith(SYSTEM_DIRS):
        raise Refused('a system user, not an account')
    if home != pw.pw_dir.rstrip('/') or not home.startswith('/'):
        raise Refused('the home directory does not match the account record')
    return run(op, pw.pw_uid, pw.pw_gid, home, name, mode, read_stdin(deadline), deadline)



def run(op, uid, gid, home, name, mode, data, deadline):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        child(w, op, uid, gid, home, name, int(mode, 8), data)
        os._exit(1)
    os.close(w)
    os.set_blocking(r, False)
    out = b''
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([r], [], [], left)[0]:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            # Not waited for: a child stuck in the kernel cannot be, and it is
            # the account's process now, not ours.
            return {'ok': False, 'error': 'timed out', 'timeout': True}
        b = os.read(r, 1 << 20)
        if not b:
            break
        out += b
        if len(out) > 4 * MAX_READ:
            return {'ok': False, 'error': 'too much output'}
    try:
        got = json.loads(out.decode())
    except ValueError:
        return {'ok': False, 'error': 'the account process ended without an answer'}
    return got if isinstance(got, dict) else {'ok': False, 'error': 'bad answer'}


if __name__ == '__main__':
    try:
        # Whatever the caller had open -- databases, locks -- is not ours.
        close_all_but({0, 1, 2})
        os.chdir('/')
        answer = supervise(sys.argv[1:])
    except Refused as e:
        answer = {'ok': False, 'error': str(e)}
    except Exception as e:
        answer = {'ok': False, 'error': '%s: %s' % (type(e).__name__, e)}
    try:
        sys.stdout.write(json.dumps(answer))
        sys.stdout.flush()
    finally:
        os._exit(0)
