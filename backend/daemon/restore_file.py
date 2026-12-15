#!/usr/bin/env python3
"""Put quarantined files back where they came from.

Run by backend/lib/QuarantineRestore.php:

    python3 -I -S -B restore_file.py

One JSON request per line on stdin, one JSON answer per line on stdout:

    {"src": b64, "dest": b64, "uid": n|null, "gid": n|null, "mode": n, "hash": hex|""}

The folder a file goes back into belongs to the account, and root writes into
it. PHP can only name a path, so whoever owns the folder could turn it into a
link between the check and the write. PHP works out the links that were there
before and sends the real path. Here every folder is opened from / down
without following links, and the file is made relative to the folder that was
opened.

The file never appears at its path before it has its final owner and mode:

  - on the same filesystem it gets both while it is still in quarantine, and
    is then linked into place. link() refuses to replace anything.
  - otherwise it is created new (O_EXCL) with no permissions at all, written,
    and given its owner and then its mode last.

The quarantined copy is removed only when the restored file is complete.

Python 3.6.
"""
import base64
import errno
import hashlib
import json
import os
import stat
import sys

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
MODE_MAX = 0o775        # never setuid, setgid, sticky or world-writable


class Refused(Exception):
    """args: code, text. Codes: exists, gone, link, failed."""


def open_parent(path):
    parts = [p for p in path.split(b'/') if p]
    if not path.startswith(b'/') or not parts or path.endswith(b'/') or b'.' in parts or b'..' in parts:
        raise Refused('failed', 'the original path is not usable')
    fd = os.open(b'/', DIR_FLAGS)
    try:
        for p in parts[:-1]:
            try:
                nd = os.open(p, DIR_FLAGS | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                raise Refused('gone', 'the original directory no longer exists')
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused('link', 'a folder in the original path is a link or not a folder')
                raise
            os.close(fd)
            fd = nd
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def is_ours(parent, name, fd):
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return False
    me = os.fstat(fd)
    return (st.st_dev, st.st_ino) == (me.st_dev, me.st_ino)


def dress(fd, uid, gid, mode):
    """Owner first, mode last: until then nobody but root can read it."""
    os.fchmod(fd, 0)
    owner = True
    try:
        os.fchown(fd, uid, gid)
    except OSError:
        owner = False
    os.fchmod(fd, mode)
    return owner, stat.S_IMODE(os.fstat(fd).st_mode) == mode


def by_link(src, fd, st, parent, name, uid, gid, mode):
    """(owner, mode) or None when this filesystem cannot do it."""
    sdir = os.open(os.path.dirname(src) or b'/', DIR_FLAGS)
    try:
        done = None
        try:
            done = dress(fd, uid, gid, mode)
            os.link(os.path.basename(src), name, src_dir_fd=sdir, dst_dir_fd=parent, follow_symlinks=False)
        except BaseException as e:
            # Still in quarantine: as it was.
            os.fchmod(fd, 0)
            try:
                os.fchown(fd, st.st_uid, st.st_gid)
            except OSError:
                pass
            os.fchmod(fd, stat.S_IMODE(st.st_mode) & 0o700)
            if isinstance(e, OSError) and not isinstance(e, FileExistsError):
                return None
            raise
        if not is_ours(parent, name, fd):
            raise Refused('failed', 'the path changed while the file was being restored')
        os.unlink(os.path.basename(src), dir_fd=sdir)
        return done
    finally:
        os.close(sdir)


def by_copy(src, fd, st, parent, name, uid, gid, mode, want):
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0, dir_fd=parent)
    try:
        h = hashlib.sha256()
        size = 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
            size += len(b)
            view = memoryview(b)
            while view:
                view = view[os.write(out, view):]
        if size != st.st_size or (want and h.hexdigest() != want):
            raise Refused('failed', 'the copy did not match the quarantined file')
        os.utime(out, ns=(st.st_atime_ns, st.st_mtime_ns))
        done = dress(out, uid, gid, mode)
        if not is_ours(parent, name, out):
            raise Refused('failed', 'the path changed while the file was being restored')
    except BaseException:
        if is_ours(parent, name, out):
            os.unlink(name, dir_fd=parent)
        raise
    finally:
        os.close(out)
    os.unlink(src)
    return done


def restore(req):
    src = base64.b64decode(req['src'])
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    parent = -1
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused('failed', 'the quarantined copy is not a regular file')
        parent, name = open_parent(base64.b64decode(req['dest']))
        folder = os.fstat(parent)
        uid = folder.st_uid if req.get('uid') is None else int(req['uid'])
        gid = folder.st_gid if req.get('gid') is None else int(req['gid'])
        mode = int(req['mode']) & MODE_MAX
        done = None
        # A second name for the same file would change with it.
        if st.st_nlink == 1:
            done = by_link(src, fd, st, parent, name, uid, gid, mode)
        if done is None:
            done = by_copy(src, fd, st, parent, name, uid, gid, mode, req.get('hash') or '')
        return {'ok': True, 'owner': done[0], 'mode': done[1]}
    finally:
        os.close(fd)
        if parent >= 0:
            os.close(parent)


def answer(line):
    try:
        return restore(json.loads(line.decode()))
    except Refused as e:
        return {'ok': False, 'code': e.args[0], 'error': e.args[1]}
    except FileExistsError:
        return {'ok': False, 'code': 'exists', 'error': 'a file already exists at the original path'}
    except OSError as e:
        return {'ok': False, 'code': 'failed', 'error': os.strerror(e.errno) if e.errno else str(e)}
    except Exception as e:
        return {'ok': False, 'code': 'failed', 'error': type(e).__name__}


if __name__ == '__main__':
    # Whatever the caller had open -- databases, locks -- is not ours.
    for n in os.listdir('/proc/self/fd') if os.path.isdir('/proc/self/fd') else []:
        if int(n) > 2:
            try:
                os.close(int(n))
            except OSError:
                pass
    try:
        for req_line in iter(sys.stdin.buffer.readline, b''):
            sys.stdout.write(json.dumps(answer(req_line)) + '\n')
            sys.stdout.flush()
    except (KeyboardInterrupt, BrokenPipeError):
        os._exit(1)
