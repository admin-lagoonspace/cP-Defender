"""A clamd for the failure tests: the real protocol, the real descriptors.

The failure tests (a daemon that dies mid-batch, hangs, is slow on one file,
is down) cannot get those faults out of a real clamd on demand. This one
speaks clamd's protocol as engine_fds.py's client uses it (zIDSESSION, then
zFILDES with a descriptor per file, "<n>: fd[N]: <verdict>", zEND) and judges
each file by the bytes it reads through the descriptor it was sent -- never by
a name, which it is not given. Detection itself is tested against the real
clamd (test_engine_real_clamav.php).

    python3 fake_clamd.py SOCKET RULES.json

RULES (read again for every connection, so a test can change them):
  found    {"content substring": "Signature"}   EICAR is always found
  slow     substring: such a file is "too slow" -- timeout(1) around the
           client is told its time is up (SIGALRM), as if the limit had passed
  fast     a path: while it exists, nothing is slow
  dead     a path: while it exists, a connection is closed unanswered
  after    answer this many files of a connection, then `then`
  then     "die" (close unanswered, and create `dead`: the daemon is gone)
           or "hang" (as slow, and create `stuck`: from then on every file hangs)
  log      a path: one line per connection, written when its first file
           comes: "<prefix><files in its list> <first file>", as a
           clamdscan stand-in would have logged its --file-list
  prefix   for the log line
  list     a path: the files of the last connection, one per line
"""
import array
import json
import os
import signal
import socket
import struct
import sys
import threading

EICAR = b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE'


def ancestors(pid):
    while pid > 1:
        try:
            with open('/proc/%d/stat' % pid) as fh:
                st = fh.read()
        except OSError:
            return
        comm = st[st.index('(') + 1:st.rindex(')')]
        yield pid, comm
        pid = int(st[st.rindex(')') + 2:].split()[1])


def cut_off(conn):
    """What timeout(1) does when the limit passes: it is sent its own alarm."""
    pid = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[0]
    for p, comm in ancestors(pid):
        if comm == 'timeout':
            os.kill(p, signal.SIGALRM)
            return


def list_size(conn):
    """Files in the client's --file-list, the EICAR test file not counted."""
    pid = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[0]
    try:
        with open('/proc/%d/cmdline' % pid, 'rb') as fh:
            args = fh.read().split(b'\0')
        lst = [a[12:] for a in args if a.startswith(b'--file-list=')][-1]
        with open(lst, 'rb') as fh:
            toks = [t for t in fh.read().split(b'\n') if t]
    except (OSError, IndexError):
        return -1
    n = 0
    for t in toks:
        try:
            with open(t.replace(b'/dev/fd/', b'/proc/%d/fd/' % pid), 'rb') as fh:   # the client's descriptor
                n += EICAR not in fh.read(4096)
        except OSError:
            n += 1
    return n


def recv_cmd(conn):
    cmd = b''
    while not (cmd.endswith(b'\0') or (cmd[:1] == b'n' and cmd.endswith(b'\n'))):
        x = conn.recv(1)
        if not x:
            return b''
        cmd += x
    return cmd


def serve(conn, rules_path):
    with open(rules_path) as fh:
        r = json.load(fh)
    if r.get('dead') and os.path.exists(r['dead']):
        conn.close()
        return
    names, n, answered = [], 0, 0

    def note():
        if r.get('list'):
            with open(r['list'], 'w') as fh:
                fh.write(''.join(p + '\n' for p in names))

    try:
        while True:
            cmd = recv_cmd(conn)
            if cmd in (b'', b'zEND\0'):
                break
            if cmd == b'zIDSESSION\0':
                continue
            if cmd[1:5] in (b'PING', b'VERS'):
                conn.sendall((b'PONG' if cmd[1:5] == b'PING' else b'ClamAV 1.4.7/fake') + cmd[-1:])
                break
            _, anc, _, _ = conn.recvmsg(1, socket.CMSG_LEN(array.array('i', [0]).itemsize))
            fds = array.array('i')
            for _lvl, _typ, data in anc:
                fds.frombytes(data[:fds.itemsize])
            n += 1
            fd = fds[0]
            body = os.read(fd, 1 << 16)
            path = os.readlink('/proc/self/fd/%d' % fd)
            os.close(fd)
            canary = EICAR in body
            if not canary:
                names.append(path)
                if len(names) == 1 and r.get('log'):
                    with open(r['log'], 'a') as fh:
                        fh.write('%s%d %s\n' % (r.get('prefix', ''), list_size(conn), path))
            slow = r.get('slow') and r['slow'].encode() in body and not (r.get('fast') and os.path.exists(r['fast']))
            slow = slow or bool(r.get('stuck') and os.path.exists(r['stuck']))
            if not canary and r.get('after') is not None and answered >= r['after']:
                if r.get('then') == 'hang':
                    if r.get('stuck'):
                        open(r['stuck'], 'w').close()
                    note()
                    cut_off(conn)
                    conn.recv(1)              # held until the client is gone
                elif r.get('dead'):
                    open(r['dead'], 'w').close()
                return
            if slow:
                note()
                cut_off(conn)
                conn.recv(1)
                return
            verdict = 'OK'
            if canary:
                verdict = 'Eicar-Test-Signature FOUND'
            else:
                for k, v in r.get('found', {}).items():
                    if k.encode() in body:
                        verdict = v + ' FOUND'
                        break
                answered += 1
            conn.sendall(('%d: fd[%d]: %s\0' % (n, fd, verdict)).encode())
    except OSError:
        pass
    finally:
        conn.close()
        note()


def main():
    sock_path, rules = sys.argv[1], sys.argv[2]
    try:
        os.unlink(sock_path)
    except OSError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c, rules), daemon=True).start()


if __name__ == '__main__':
    main()
