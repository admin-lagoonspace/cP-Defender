"""Reading a file in a tree another user can change, as root, without being
led out of it by a link swapped in after a look. As backend/lib/AccountRead.php.

The tree of a path is the first folder on its way that a user other than root
can change: one not root's own, or that others may write. Its owner can swap
anything below it for a link, so a name there must lead back inside it --
/home/<user>, a web root owned by apache, /tmp. Where every folder on the way
is root's own and nobody else's to write, there is no tree and nothing to
check. A root-made link on the way is followed and its target judged the same
way; one made by anybody else is refused.

Shakaal 4, 2026-12-15: an account swapped /home/u1/public_html/race, and the
apache user /var/www/html/race, for a link to /root/secret while root read it
by name; root's files were scanned and hashed as theirs.

Python 3.6 (AlmaLinux 8).
"""
import errno
import os
import stat

NO = ('/nonexistent-tree', -1)
_trusted = set()
_trees = {}


def tree(path, depth=0):
    """(real path, owner uid) of the tree `path` is in, or None."""
    if depth > 8:
        return NO
    parts = [p for p in os.path.dirname(path).split('/') if p]
    prefix = ''
    for i, part in enumerate(parts):
        prefix += '/' + part
        if prefix in _trusted:
            continue
        t = _trees.get(prefix)
        if t is not None:
            return t
        try:
            st = os.lstat(prefix)
        except OSError:
            return NO
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0:
                return NO
            rest = parts[i + 1:] + [os.path.basename(path)]
            return tree(os.path.realpath(prefix) + '/' + '/'.join(rest), depth + 1)
        if not stat.S_ISDIR(st.st_mode):
            return NO
        if st.st_uid == 0 and not st.st_mode & 0o022:
            if len(_trusted) > 8192:
                _trusted.clear()
            _trusted.add(prefix)
            continue
        if len(_trees) > 4096:
            _trees.clear()
        t = _trees[prefix] = (os.path.realpath(prefix), st.st_uid)
        return t
    return None


def in_tree(path):
    """Does the name, looked at afresh now, lead inside its tree?"""
    t = tree(path)
    if t is None:
        return True
    real = os.path.realpath(path)
    return (real + '/').startswith(t[0] + '/')


def checked(fd, path):
    """Is what `fd` has open what the name leads to now, inside its tree, and
    not a second name for somebody else's file?"""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        return False
    real = os.path.realpath(path)
    try:
        now = os.stat(real)
    except OSError:
        return False
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        return False
    t = tree(path)
    if t is None:
        return True
    if not (real + '/').startswith(t[0] + '/'):
        return False
    return not (st.st_nlink > 1 and st.st_uid != t[1])


def open_checked(path):
    """A file descriptor open on `path`, checked after the open. Raises
    OSError(EPERM) when the name does not lead to a file of its tree."""
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
    try:
        if not checked(fd, path):
            raise OSError(errno.EPERM, 'not read: the name does not lead to a file of its tree', path)
        return fd
    except BaseException:
        os.close(fd)
        raise
