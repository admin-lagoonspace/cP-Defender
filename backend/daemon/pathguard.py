#!/usr/bin/env python3
"""The one way ServerScrub changes a file on behalf of a finding.

Found in testing 4.40.3, and true of 4.40.2: quarantine, delete, "make
writable again" and the repairs named the file by its path, as root. A folder
on that path that an account had turned into a link was followed. A finding in
one account then moved, deleted or chmodded a file of another account, or of
root.

So every such action comes here. The path is opened one part at a time,
starting at /, and no part is opened through a link: each link is read and
judged here. Above the homes, only a link that only root can have made, in a
folder only root can write -- a /home on another disk. In a home, the
account's own link only when it leads back into the same home, and a link
root made there only to what the account itself owns. What is reached must be
in the home of the account the path belongs to, and must not be another
account's file. Then the action is done on what was opened: the
open file, or the open folder and the name in it, checked again just before.
Changing the path in between changes nothing.

Run by backend/lib/PathGuard.php as

    python3 -I -S -B pathguard.py      (one JSON request per line on stdin)

and imported by the monitor. Prints one JSON object. Python 3.6.
"""
import base64
import errno
import hashlib
import json
import os
import pwd
import stat
import sys

MIN_UID = 500           # cPanel accounts; everything below is the system's
NOBODY = 65534
SYSTEM_DIRS = ('/var/', '/usr/', '/etc/', '/run/', '/proc/', '/sys/', '/dev/',
               '/bin/', '/sbin/', '/lib/', '/lib64/', '/boot/', '/root/')
MAX_LINKS = 40
MAX_HOMES = 20000      # folders read under /home*, per call
MAX_COPY = 1 << 31
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Refused(Exception):
    """Not done, on purpose. The finding is kept."""


def homes():
    """(dev, ino) of each account's home -> (name, uid). Read each time: one call is one action."""
    out = {}
    for pw in pwd.getpwall():
        d = (pw.pw_dir or '').rstrip('/')
        if pw.pw_uid < MIN_UID or NOBODY in (pw.pw_uid, pw.pw_gid) or not d \
                or (d + '/').startswith(SYSTEM_DIRS):
            continue
        try:
            st = os.stat(d)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            out[(st.st_dev, st.st_ino)] = (pw.pw_name, pw.pw_uid)
    # And every folder in /home, /home2 ... that a user owns: a home whose
    # account is not in the password file is a home all the same.
    # Bounded: two directory reads deep, at most MAX_HOMES entries.
    seen = 0
    for top in sorted(os.listdir('/')):
        if not (top == 'home' or (top.startswith('home') and top[4:].isdigit())):
            continue
        try:
            entries = os.scandir('/' + top)
        except OSError:
            continue
        with entries:
            for e in entries:
                seen += 1
                if seen > MAX_HOMES:
                    break
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode) and st.st_uid >= MIN_UID and st.st_uid != NOBODY:
                    out.setdefault((st.st_dev, st.st_ino), (e.name, st.st_uid))
    return out


class Place(object):
    """A path, opened. Close it when done."""

    def __init__(self):
        self.dirs = []          # [(fd, real path)] from / to the folder of the file
        self.name = ''
        self.st = None          # lstat of the name, None if nothing is there
        self.fd = -1            # the file itself, opened, when it is one
        self.user = ''
        self.uid = None
        self.real = ''
        self.home = None        # (dev, ino) of that home
        self.back = None        # (user, uid, home) while the account's own link is followed
        self.outside = False    # beyond the home through a link of root's

    @property
    def parent(self):
        return self.dirs[-1][0]

    def close(self):
        for fd, _ in self.dirs:
            try:
                os.close(fd)
            except OSError:
                pass
        if self.fd >= 0:
            os.close(self.fd)
        self.dirs, self.fd = [], -1

    def same(self):
        """Is the name still what was opened? Asked just before acting on the name."""
        try:
            now = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
        except FileNotFoundError:
            return self.st is None
        return self.st is not None and (now.st_dev, now.st_ino) == (self.st.st_dev, self.st.st_ino)


def admin_link(st, parent_fd):
    """Only root can have made it, in a folder nobody else can write."""
    p = os.fstat(parent_fd)
    return st.st_uid == 0 and p.st_uid == 0 and not (p.st_mode & 0o022)


def open_path(path, user='', link_ok=False, want=None):
    """Open every folder of the path and the file. Raises Refused.

    user: the account the finding belongs to, '' if it does not say.
    link_ok: the last part may be a link; it is the link that is acted on.
    want: None for anything but a link, 'file' for a regular file, 'dir'."""
    if not path.startswith('/') or '\0' in path:
        raise Refused('not an absolute path')
    known = homes()
    pl = Place()
    parts = [p for p in path.split('/') if p not in ('', '.')]
    if not parts or '..' in parts:
        raise Refused('not a plain path')
    try:
        pl.dirs.append((os.open('/', DIR), ''))
        links = 0
        while parts:
            name = parts.pop(0)
            d, at = pl.dirs[-1]
            try:
                st = os.stat(name, dir_fd=d, follow_symlinks=False)
            except FileNotFoundError:
                if parts:
                    raise Refused('%s/%s does not exist' % (at, name))
                st = None
            if st is not None and stat.S_ISLNK(st.st_mode) and not parts and not link_ok:
                raise Refused('%s/%s is a link; what it leads to is not acted on' % (at, name))
            if st is not None and stat.S_ISLNK(st.st_mode) and parts:
                links += 1
                if links > MAX_LINKS:
                    raise Refused('too many links')
                to = os.readlink(name, dir_fd=d)
                again = os.stat(name, dir_fd=d, follow_symlinks=False)
                if (again.st_dev, again.st_ino) != (st.st_dev, st.st_ino):
                    raise Refused('%s/%s changed while it was read' % (at, name))
                new = [p for p in to.split('/') if p not in ('', '.')]
                if '..' in new:
                    raise Refused('%s/%s leads through ..' % (at, name))
                if not pl.user:
                    # Above every home: only what root made, in a folder only root writes.
                    if not admin_link(st, d):
                        raise Refused('%s/%s is a link that root did not make' % (at, name))
                elif st.st_uid == 0:
                    # In the home, but made by root -- an account cannot make
                    # a link owned by root. What it leads to is held to the
                    # account's owner, below.
                    pl.outside = pl.outside or to.startswith('/')
                elif st.st_uid != pl.uid:
                    raise Refused('%s/%s is a link of another user' % (at, name))
                elif to.startswith('/'):
                    # The account's own link, by its full name: it has to come
                    # back into the same home, or it is not followed.
                    pl.back = (pl.user, pl.uid, pl.home)
                    pl.user, pl.uid, pl.home = '', None, None
                # else: the account's own, relative and without '..': it can
                # only lead further down the folder it is in.
                if to.startswith('/'):
                    for fd, _ in pl.dirs[1:]:
                        os.close(fd)
                    del pl.dirs[1:]
                parts = new + parts
                continue
            if parts:
                fd = os.open(name, DIR, dir_fd=d)
                fs = os.fstat(fd)
                if (fs.st_dev, fs.st_ino) != (st.st_dev, st.st_ino):
                    os.close(fd)
                    raise Refused('%s/%s changed while it was opened' % (at, name))
                pl.dirs.append((fd, at + '/' + name))
                key = (fs.st_dev, fs.st_ino)
                who = known.get(key)
                if pl.back is not None and who:
                    if key != pl.back[2]:
                        raise Refused('%s/%s: a link of %s leads into another home' % (at, name, pl.back[0]))
                    pl.user, pl.uid, pl.home = pl.back
                    pl.back = None
                elif who and not pl.user:
                    pl.user, pl.uid = who
                    pl.home = key
                elif who and who[0] != pl.user:
                    raise Refused('%s/%s is the home of another account' % (at, name))
                elif pl.user and fs.st_uid != pl.uid and fs.st_uid in {u for _, u in known.values()}:
                    raise Refused('%s/%s belongs to another account' % (at, name))
                continue
            pl.name, pl.st = name, st
        pl.real = pl.dirs[-1][1] + '/' + pl.name
        if pl.back is not None:
            raise Refused('%s: a link of %s leads out of its home' % (path, pl.back[0]))
        if pl.outside:
            # Through root's link out of the home, as to another disk: the
            # folder and the file have to be the account's own.
            ps = os.fstat(pl.parent)
            if ps.st_uid != pl.uid or (pl.st is not None and pl.st.st_uid != pl.uid):
                raise Refused('%s is outside the home of %s and not its own' % (pl.real, pl.user))
        if user and pl.user != user:
            raise Refused('%s is not in the home of %s' % (path, user))
        st = pl.st
        if st is not None and not stat.S_ISLNK(st.st_mode):
            if want == 'file' and not stat.S_ISREG(st.st_mode):
                raise Refused('not a regular file')
            if want == 'dir' and not stat.S_ISDIR(st.st_mode):
                raise Refused('not a directory')
            if stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode):
                pl.fd = os.open(pl.name, FILE | (os.O_DIRECTORY if stat.S_ISDIR(st.st_mode) else 0), dir_fd=pl.parent)
                fs = os.fstat(pl.fd)
                if (fs.st_dev, fs.st_ino) != (st.st_dev, st.st_ino):
                    raise Refused('%s changed while it was opened' % pl.real)
            if pl.user:
                accounts = {u for _, u in known.values()}
                # Another account's file has no business here, and one with a
                # second name may be somebody else's under that name.
                if st.st_uid != pl.uid and (st.st_uid in accounts or (st.st_nlink > 1 and not stat.S_ISDIR(st.st_mode))):
                    raise Refused('%s belongs to another user (uid %d)' % (pl.real, st.st_uid))
        return pl
    except Refused:
        pl.close()
        raise
    except OSError as e:
        pl.close()
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused('%s: a part of the path changed into a link' % path)
        raise


def info(pl):
    st = pl.st
    if st is None:
        return {'exists': False, 'real': pl.real, 'user': pl.user}
    return {'exists': True, 'uid': st.st_uid, 'gid': st.st_gid, 'mode': stat.S_IMODE(st.st_mode),
            'size': st.st_size, 'dev': st.st_dev, 'ino': st.st_ino, 'nlink': st.st_nlink,
            'link': stat.S_ISLNK(st.st_mode), 'dir': stat.S_ISDIR(st.st_mode), 'real': pl.real, 'user': pl.user}


# -- Actions ------------------------------------------------------------------

def do_stat(pl, req):
    return info(pl)


def do_hash(pl, req):
    """sha256 of the file this walk opened: a read that no link swapped in
    after a check can redirect (file integrity)."""
    if pl.fd < 0 or not stat.S_ISREG(pl.st.st_mode):
        raise Refused('not a regular file')
    h = hashlib.sha256()
    os.lseek(pl.fd, 0, os.SEEK_SET)
    while True:
        b = os.read(pl.fd, 1 << 20)
        if not b:
            break
        h.update(b)
    return dict(info(pl), sha256=h.hexdigest())


def do_chmod(pl, req):
    if pl.fd < 0:
        raise Refused('nothing to change the mode of')
    old = stat.S_IMODE(os.fstat(pl.fd).st_mode)
    if req.get('from') is not None and old != int(req['from']):
        return dict(info(pl), changed=False, old=old)
    os.fchmod(pl.fd, int(req['mode']))
    return dict(info(pl), changed=True, old=old, now=stat.S_IMODE(os.fstat(pl.fd).st_mode))


def do_unlink(pl, req):
    if pl.st is None:
        return {'gone': True}
    if stat.S_ISDIR(pl.st.st_mode):
        raise Refused('a directory is not removed')
    if not pl.same():
        raise Refused('%s changed while it was being removed' % pl.real)
    out = info(pl)
    os.unlink(pl.name, dir_fd=pl.parent)
    return dict(out, gone=False)


def copy_out(src_fd, dest):
    """The open file into a new file at dest, verified. Returns its sha256."""
    h = hashlib.sha256()
    out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.lseek(src_fd, 0, 0)
        n = 0
        while True:
            b = os.read(src_fd, 1 << 20)
            if not b:
                break
            n += len(b)
            if n > MAX_COPY:
                raise Refused('too large to copy')
            h.update(b)
            view = memoryview(b)
            while view:
                view = view[os.write(out, view):]
        os.fsync(out)
    except BaseException:
        os.close(out)
        os.unlink(dest)
        raise
    os.close(out)
    return h.hexdigest(), n


def do_copy(pl, req):
    if pl.fd < 0 or not stat.S_ISREG(pl.st.st_mode):
        raise Refused('not a regular file')
    sha, n = copy_out(pl.fd, req['dest'])
    return dict(info(pl), sha256=sha, copied=n)


def do_move(pl, req):
    """Into quarantine: inert first, then moved, and the mode back if it fails."""
    if pl.fd < 0 or not stat.S_ISREG(pl.st.st_mode):
        raise Refused('not a regular file')
    out = info(pl)
    dest = req['dest']
    qd = os.open(os.path.dirname(dest), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    old = stat.S_IMODE(pl.st.st_mode)
    try:
        if req.get('disable'):
            os.fchmod(pl.fd, 0)
        try:
            if not pl.same():
                raise Refused('%s changed while it was being moved' % pl.real)
            try:
                os.rename(pl.name, os.path.basename(dest), src_dir_fd=pl.parent, dst_dir_fd=qd)
                moved = os.stat(os.path.basename(dest), dir_fd=qd, follow_symlinks=False)
                if (moved.st_dev, moved.st_ino) != (pl.st.st_dev, pl.st.st_ino):
                    # Swapped in the instant between the look and the move: it goes back.
                    os.rename(os.path.basename(dest), pl.name, src_dir_fd=qd, dst_dir_fd=pl.parent)
                    raise Refused('%s changed while it was being moved' % pl.real)
                return dict(out, how='rename', prev_mode=old)
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
            sha, n = copy_out(pl.fd, dest)
            if n != pl.st.st_size or not pl.same():
                os.unlink(dest)
                raise Refused('%s changed while it was being copied' % pl.real)
            os.unlink(pl.name, dir_fd=pl.parent)
            return dict(out, how='copy', prev_mode=old, sha256=sha)
        except BaseException:
            if req.get('disable'):
                try:
                    os.fchmod(pl.fd, old)
                except OSError:
                    pass
            raise
    finally:
        os.close(qd)


def do_write(pl, req):
    """New bytes under a new name in the same folder, then renamed over it."""
    if pl.st is not None and not stat.S_ISREG(pl.st.st_mode):
        raise Refused('not a regular file')
    data = base64.b64decode(req['data'])
    if pl.st is not None:
        uid, gid, mode = pl.st.st_uid, pl.st.st_gid, stat.S_IMODE(pl.st.st_mode)
    else:
        uid, gid, mode = req.get('uid'), req.get('gid'), 0o644
    if req.get('mode') is not None:
        mode = int(req['mode'])
    if req.get('sha256') is not None:
        was = ''
        if pl.st is not None:
            h = hashlib.sha256()
            os.lseek(pl.fd, 0, 0)
            for b in iter(lambda: os.read(pl.fd, 1 << 20), b''):
                h.update(b)
            was = h.hexdigest()
        if was != req['sha256']:
            raise Refused('%s changed since it was judged' % pl.real)
    tmp = '.sg-prevent-%s.tmp' % base64.b16encode(os.urandom(6)).decode().lower()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=pl.parent)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if os.geteuid() == 0 and uid is not None:
            os.fchown(fd, int(uid), int(gid))
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        if not pl.same():
            raise Refused('%s changed while it was being written' % pl.real)
        os.rename(tmp, pl.name, src_dir_fd=pl.parent, dst_dir_fd=pl.parent)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp, dir_fd=pl.parent)
        except OSError:
            pass
        raise
    return dict(info(pl), written=len(data))


def do_unlock(pl, req):
    """Read-only (0555) folders between the file and the site, back to 0755."""
    stop = req['stop'].rstrip('/')
    done = []
    names = [at for _, at in pl.dirs]
    # stop is named as the caller knows it; the folder is found by what it is.
    try:
        top = os.stat(stop)
    except OSError:
        raise Refused('%s does not exist' % stop)
    fds = [fd for fd, _ in pl.dirs]
    first = None
    for i, fd in enumerate(fds):
        fs = os.fstat(fd)
        if (fs.st_dev, fs.st_ino) == (top.st_dev, top.st_ino):
            first = i
    if first is None:
        raise Refused('%s is not on the way to %s' % (stop, pl.real))
    for i in range(len(fds) - 1, first - 1, -1):
        fs = os.fstat(fds[i])
        if pl.user and fs.st_uid != pl.uid:
            continue            # not the account's folder: not ours to open up
        if stat.S_IMODE(fs.st_mode) == 0o555:
            os.fchmod(fds[i], 0o755)
            done.append(names[i])
    return dict(info(pl), unlocked=done)


def do_symlink(pl, req):
    if pl.st is not None:
        raise Refused('there is something at %s now' % pl.real)
    os.symlink(req['target'], pl.name, dir_fd=pl.parent)
    if os.geteuid() == 0 and req.get('uid') is not None:
        os.chown(pl.name, int(req['uid']), int(req['gid']), dir_fd=pl.parent, follow_symlinks=False)
    return {'made': True}


OPS = {'stat': do_stat, 'hash': do_hash, 'chmod': do_chmod, 'unlink': do_unlink, 'copy': do_copy, 'move': do_move,
       'write': do_write, 'unlock': do_unlock, 'symlink': do_symlink}
WANT = {'chmod': None, 'unlink': None, 'copy': 'file', 'move': 'file', 'write': None, 'unlock': None,
        'symlink': None, 'stat': None, 'hash': 'file'}


def run(op, path, user='', **kw):
    """The same for a caller in Python, with plain paths: run('move', p, dest=d, disable=False)."""
    if op not in OPS:
        return {'ok': False, 'error': 'unknown operation'}
    try:
        pl = open_path(path, user, link_ok=op in ('unlink', 'stat', 'symlink') and bool(kw.get('link_ok')), want=WANT[op])
        try:
            out = OPS[op](pl, kw)
        finally:
            pl.close()
        out['ok'] = True
        return out
    except Refused as e:
        return {'ok': False, 'refused': True, 'error': str(e)}
    except OSError as e:
        return {'ok': False, 'error': os.strerror(e.errno) if e.errno else str(e)}


def act(req):
    """One request from PHP: {op, path, user, ...}, with path, dest, stop and target in base64."""
    try:
        for k in ('path', 'dest', 'stop', 'target'):
            if k in req:
                req[k] = os.fsdecode(base64.b64decode(req[k]))
    except (ValueError, TypeError):
        return {'ok': False, 'error': 'bad request'}
    kw = {k: v for k, v in req.items() if k not in ('op', 'path', 'user')}
    out = run(req.get('op'), req.get('path', ''), req.get('user') or '', **kw)
    if 'real' in out:
        out['real'] = base64.b64encode(os.fsencode(out['real'])).decode()
    if 'unlocked' in out:
        out['unlocked'] = [base64.b64encode(os.fsencode(u)).decode() for u in out['unlocked']]
    if 'error' in out:
        out['error'] = out['error'].encode('utf-8', 'replace').decode('utf-8')
    return out


if __name__ == '__main__':
    # One request per line, one answer per line, until stdin closes.
    for line in sys.stdin:
        try:
            answer = act(json.loads(line))
        except Exception as e:
            answer = {'ok': False, 'error': '%s: %s' % (type(e).__name__, e)}
        sys.stdout.write(json.dumps(answer) + '\n')
        sys.stdout.flush()
