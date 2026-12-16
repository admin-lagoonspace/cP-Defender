#!/usr/bin/env python3
"""The old address of the standalone panel, for 30 days: one fixed page.

Runs as nobody. Reads a request and answers the same page to every one of them:
nothing from the request is used, and nothing about this server is shown. It
listens on each address of the server except 127.0.0.1, where the panel is, and
looks for new addresses every minute. After the date it was given it stops.
"""
import os
import select
import socket
import subprocess
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 31150
UNTIL = int(sys.argv[2] or 0) if len(sys.argv) > 2 else 0

BODY = (
    '<!doctype html><meta charset="utf-8"><title>The panel has moved</title>'
    '<body style="font:16px/1.6 sans-serif;max-width:40em;margin:3em auto;padding:0 1em">'
    '<h1>The panel has moved</h1>'
    '<p>For your safety it now answers only on the server itself. Reach it through SSH:</p>'
    '<pre style="background:#eee;padding:1em">ssh -N -L 31150:127.0.0.1:31150 root@this-server</pre>'
    '<p>then open <b>http://localhost:31150/</b> on your own computer.</p>'
    '<p>You will be asked to choose a new password once.</p></body>'
).encode()
ANSWER = (b'HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n'
          b'Connection: close\r\nContent-Length: ' + str(len(BODY)).encode() + b'\r\n\r\n' + BODY)


def addresses():
    try:
        out = subprocess.check_output(['ip', '-o', 'addr', 'show'], universal_newlines=True)
    except (OSError, subprocess.CalledProcessError):
        return set()
    found = set()
    for line in out.splitlines():
        f = line.split()
        if len(f) > 3 and f[2] in ('inet', 'inet6'):
            a = f[3].split('/')[0]
            if a.startswith('127.') or a == '::1' or a.startswith('fe80'):
                continue
            found.add(a)
    return found


def listen(addr):
    fam = socket.AF_INET6 if ':' in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, PORT))
    s.listen(16)
    s.setblocking(False)
    return s


def main():
    socks = {}
    looked = 0
    while UNTIL == 0 or time.time() < UNTIL:
        if time.time() - looked > 60:
            looked = time.time()
            for a in addresses() - set(socks):
                try:
                    socks[a] = listen(a)
                except OSError:
                    pass
        if not socks:
            time.sleep(10)
            continue
        ready, _, _ = select.select(list(socks.values()), [], [], 10)
        for s in ready:
            try:
                c, _ = s.accept()
            except OSError:
                continue
            try:
                c.settimeout(3)
                c.recv(4096)
                c.sendall(ANSWER)
            except OSError:
                pass
            finally:
                c.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
