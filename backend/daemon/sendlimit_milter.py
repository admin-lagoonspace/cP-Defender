#!/usr/bin/env python3
"""
ServerScrub sending limit for Postfix (SERV-139, requirement 3).

WHY. On cPanel, Exim enforces a per-account "max emails per hour". On a plain
Linux server with Postfix nothing did: one compromised site could send until
the server's address was blacklisted. A policy service alone cannot fix it,
because PHP mail() and sendmail go through pickup and never meet smtpd's
restrictions. So this is a milter, on BOTH smtpd_milters and
non_smtpd_milters: one place that sees every message, however it arrived.

WHO SENT IT (decided 18 Dec 2026):
  * SMTP-authenticated mail: the SASL login ({auth_authen}).
  * Local mail (PHP mail(), sendmail): the uid in the Received header Postfix
    itself adds, "(Postfix, from userid N)". Milters are NOT shown that
    header (only the sender's own, which could be forged), so it is read
    from the message's queue file at end of message, where it is the first
    header. X-PHP-Originating-Script is never the identity.
  * A uid below 1000 or a web-server user (www-data, apache, nginx, nobody)
    is a shared PHP pool: limited as one sender, and said to be shared.
  * Anything else (inbound mail from other servers) is not limited.

OVER THE LIMIT: the message is QUARANTINED, which Postfix puts on its hold
queue. A thread here releases held mail (postsuper -H) as the sender's hourly
window allows, oldest first. Nothing is bounced or deleted.

FAIL OPEN: Postfix is configured with milter_default_action = accept, so if
this process is down mail flows, and the panel says the limit is NOT enforced
(it reads the heartbeat in the state file).

Python 3.6 (AlmaLinux 8). Standard library only.
"""
import json
import re
import os
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import threading
import time

SG_ROOT = os.environ.get('SG_ROOT', os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SG_DB = os.path.join(SG_ROOT, 'database', 'serverscrub.db')
STATE_FILE = os.environ.get('SG_SENDLIMIT_STATE', os.path.join(SG_ROOT, 'database', 'postfix-sendlimit.json'))
HOST = '127.0.0.1'
PORT = int(os.environ.get('SG_SENDLIMIT_PORT', '10039'))
DEBUG = os.environ.get('SG_SENDLIMIT_DEBUG') == '1'

SHARED_USERS = {'www-data', 'apache', 'nginx', 'nobody', 'http', 'httpd', 'www'}
NEVER_LIMIT = {'root', 'postfix', 'mail', 'daemon', 'mailnull', 'clamav', 'amavis', 'dovecot', 'dovenull'}
MAX_HELD_TRACKED = 50000
WINDOW = 3600

# Milter protocol, version 6.
SMFIF_ADDHDRS, SMFIF_CHGHDRS, SMFIF_QUARANTINE = 0x01, 0x10, 0x20
SMFIP_NOCONNECT, SMFIP_NOHELO, SMFIP_NOBODY = 0x1, 0x2, 0x10
SMFIP_NOUNKNOWN, SMFIP_NODATA = 0x100, 0x200
PROTO_OFF = SMFIP_NOCONNECT | SMFIP_NOHELO | SMFIP_NOBODY | SMFIP_NOUNKNOWN | SMFIP_NODATA


def log(msg):
    sys.stdout.write(time.strftime('%Y-%m-%d %H:%M:%S ') + msg + '\n')
    sys.stdout.flush()


class Limits(object):
    """Settings from the product database, re-read every minute. Read-only."""

    def __init__(self, db=SG_DB):
        self.db = db
        self.default = 500
        self.per = {}
        self.exempt = set()
        self.enabled = True
        self.read_at = 0

    def refresh(self, force=False):
        if not force and time.time() - self.read_at < 60:
            return
        self.read_at = time.time()
        try:
            c = sqlite3.connect('file:' + self.db + '?mode=ro', uri=True, timeout=5)
            try:
                rows = dict(c.execute("SELECT key, value FROM settings WHERE key LIKE 'mg_send_limit%' "
                                      "OR key IN ('mg_exempt', 'mg_hourly')").fetchall())
            finally:
                c.close()
        except Exception as e:
            log('settings not read, keeping the last ones: %s' % e)
            return
        try:
            # The spam monitor's hourly threshold (mg_hourly, the panel's "Limit"),
            # bounded as MailGuard::hourlyThreshold() bounds it.
            self.default = max(50, min(100000, int(rows.get('mg_hourly', '500') or 500)))
        except ValueError:
            pass
        self.enabled = rows.get('mg_send_limit_enabled', '1') != '0'
        self.per = {}
        for k, v in rows.items():
            if k.startswith('mg_send_limit_') and k not in ('mg_send_limit_enabled',):
                try:
                    self.per[k[len('mg_send_limit_'):]] = max(1, int(v))
                except ValueError:
                    pass
        self.exempt = set(a for a in (rows.get('mg_exempt', '') or '').replace(',', ' ').split() if a)

    def limit_for(self, sender):
        return self.per.get(sender['account'], self.default)


class State(object):
    """Counts per sender per minute, and the messages this held. Persisted for restarts."""

    def __init__(self, path=STATE_FILE):
        self.path = path
        self.lock = threading.Lock()
        self.counts = {}
        self.held = {}
        self.shared = {}
        try:
            with open(path) as f:
                d = json.load(f)
            self.counts = {k: {int(m): n for m, n in v.items()} for k, v in d.get('counts', {}).items()}
            self.held = d.get('held', {})
            self.shared = d.get('shared', {})
        except (IOError, OSError, ValueError):
            pass

    def sent_last_hour(self, key, now=None):
        now = now or time.time()
        floor = int(now - WINDOW) // 60 * 60
        return sum(n for m, n in self.counts.get(key, {}).items() if m > floor)

    def add(self, key, n=1, now=None):
        m = int(now or time.time()) // 60 * 60
        b = self.counts.setdefault(key, {})
        b[m] = b.get(m, 0) + n

    def prune(self, now=None):
        floor = int((now or time.time()) - WINDOW) // 60 * 60
        for k in list(self.counts):
            self.counts[k] = {m: n for m, n in self.counts[k].items() if m > floor}
            if not self.counts[k]:
                del self.counts[k]

    def save(self, now=None):
        tmp = self.path + '.tmp'
        d = {'heartbeat': int(now or time.time()), 'port': PORT, 'counts': self.counts,
             'held': self.held, 'shared': self.shared}
        with open(tmp, 'w') as f:
            json.dump(d, f)
        os.chmod(tmp, 0o600)
        os.rename(tmp, self.path)


def user_of(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return 'uid %d' % uid


QUEUE_DIR = os.environ.get('SG_POSTFIX_QUEUE', '/var/spool/postfix')


def first_header(raw, name='received'):
    """The first header called `name` in a Postfix queue file, unfolded.

    Records: one type byte, a length (7 bits a byte, low first, high bit =
    more), the data. Header lines are 'N' records, continued long lines 'L'.
    Reads only what it is given (the caller caps it).
    """
    i, n, lines, cur = 0, len(raw), [], b''
    while i < n:
        t = raw[i:i + 1]
        i += 1
        ln, shift = 0, 0
        while i < n:
            c = raw[i]
            i += 1
            ln |= (c & 0x7f) << shift
            shift += 7
            if not c & 0x80:
                break
        data = raw[i:i + ln]
        i += ln
        if t == b'L':
            cur += data
            continue
        if t == b'N':
            lines.append((cur + data).decode('latin-1', 'replace'))
            cur = b''
        elif lines and t in (b'X', b'E'):
            break
    # The TOP header only (decided 18 Dec): Postfix writes its own first; a
    # Received further down is the sender's and is never read.
    if not lines or not lines[0].lower().startswith(name + ':'):
        return None
    out = lines[0]
    for ln in lines[1:]:
        if ln[:1] not in (' ', '\t'):
            break
        out += ' ' + ln.strip()
    return out


def postfix_received(qid, qdir=None):
    """The Received header Postfix itself wrote for this message, or None.

    Milters are not shown Postfix's own Received header (seen on testlinux,
    18 Dec 2026: only the sender's own headers arrive -- so a header from the
    milter stream is the SENDER's and could be forged). At end of message the
    queue file is already in incoming/, Postfix's header first. That is the
    one read. First 64 KB only.
    """
    if not qid or not all(c.isalnum() for c in qid):
        return None
    try:
        with open(os.path.join(qdir or QUEUE_DIR, 'incoming', qid), 'rb') as f:
            return first_header(f.read(65536))
    except (IOError, OSError):
        return None


LOG_FILES = [os.environ['SG_POSTFIX_LOG']] if os.environ.get('SG_POSTFIX_LOG') else ['/var/log/maillog', '/var/log/mail.log']
PICKUP_WAIT = 2.0          # seconds to wait for pickup's line (decided 18 Dec)
LOG_TAIL = 262144          # bytes of the log end read per look


def pickup_uid(qid, files=None, wait=None, sleep=time.sleep):
    """The uid pickup logged for this queue id ("pickup[N]: QID: uid=1001"),
    or None after `wait` seconds. Pickup writes it before the milter runs, so
    it is usually there at once; syslog may lag, hence the short wait."""
    if not qid or not all(c.isalnum() for c in qid):
        return None
    import re
    pat = re.compile(r'postfix(?:/[\w.-]+)*/pickup\[\d+\]: ' + qid + r': uid=(\d+)\b')
    files = files if files is not None else LOG_FILES
    deadline = time.time() + (PICKUP_WAIT if wait is None else wait)
    while True:
        for path in files:
            try:
                with open(path, 'rb') as f:
                    f.seek(0, 2)
                    f.seek(max(0, f.tell() - LOG_TAIL))
                    m = pat.search(f.read().decode('latin-1', 'replace'))
                if m:
                    return int(m.group(1))
            except (IOError, OSError):
                continue
        if time.time() >= deadline:
            return None
        sleep(0.1)


def is_inbound(top_received):
    """Postfix's own header for mail that came in over SMTP unauthenticated:
    not a local send, not limited."""
    import re
    return bool(top_received) and re.search(r'\(Postfix\) with E?SMTPS?A?\b', top_received) is not None \
        and 'from userid' not in top_received


def local_sender(uid, how, uid_to_name=None):
    name = (uid_to_name or user_of)(uid)
    shared = uid < 1000 or name in SHARED_USERS
    return {'key': 'user:' + name, 'account': name, 'shared': shared, 'how': how}


UNKNOWN = {'key': 'unknown', 'account': 'unknown sender', 'shared': True, 'how': 'no pickup line, no Postfix header'}


def identify(auth_authen, top_received, uid_to_name=None, pickup=None):
    """The sender of one message, or None for inbound mail (not limited).

    Order decided 18 Dec 2026: the SASL login; else pickup's log line for the
    queue id (`pickup`: a callable returning the uid or None); else the TOP
    Received header of the queue file, only in Postfix's "from userid N"
    form; never a lower header. None of them: "unknown sender", limited as
    one sender. Returns {'key', 'account', 'shared', 'how'}.
    """
    if auth_authen:
        login = auth_authen.strip()
        return {'key': 'auth:' + login, 'account': login, 'shared': False, 'how': 'SMTP login'}
    if is_inbound(top_received):
        return None
    uid = pickup() if pickup else None
    if uid is not None:
        return local_sender(uid, 'pickup uid %d' % uid, uid_to_name)
    if top_received:
        import re
        m = re.match(r'Received:\s+by\s+\S+\s+\(Postfix, from userid (\d+)\)', top_received, re.I)
        if m:
            uid = int(m.group(1))
            return local_sender(uid, 'local uid %d (Received)' % uid, uid_to_name)
    return dict(UNKNOWN)


class Decider(object):
    def __init__(self, limits, state):
        self.limits = limits
        self.state = state

    def decide(self, sender, qid, now=None):
        """'continue' or 'hold'. Counts what it lets through."""
        if sender is None or not self.limits.enabled:
            return 'continue'
        acct = sender['account']
        if acct in NEVER_LIMIT or acct in self.limits.exempt:
            return 'continue'
        lim = self.limits.limit_for(sender)
        with self.state.lock:
            if sender['shared']:
                self.state.shared[sender['key']] = int(now or time.time())
            if self.state.sent_last_hour(sender['key'], now) >= lim:
                if qid and len(self.state.held) < MAX_HELD_TRACKED:
                    self.state.held[qid] = {'sender': sender['key'], 'at': int(now or time.time())}
                return 'hold'
            self.state.add(sender['key'], 1, now)
            return 'continue'


# -- Milter protocol --------------------------------------------------------

def read_packet(sock):
    hdr = b''
    while len(hdr) < 4:
        c = sock.recv(4 - len(hdr))
        if not c:
            return None, None
        hdr += c
    (n,) = struct.unpack('!I', hdr)
    if n < 1 or n > 16 * 1024 * 1024:
        return None, None
    data = b''
    while len(data) < n:
        c = sock.recv(min(65536, n - len(data)))
        if not c:
            return None, None
        data += c
    return data[:1], data[1:]


def packet(cmd, data=b''):
    return struct.pack('!I', len(data) + 1) + cmd + data


def macros(data):
    parts = data[1:].split(b'\0')
    out = {}
    for i in range(0, len(parts) - 1, 2):
        out[parts[i].decode('latin-1').strip('{}')] = parts[i + 1].decode('latin-1')
    return out


# -- Mail Shield on Postfix (SERV-144) -------------------------------------------
#
# The same inspector Exim runs per message (mailshield_inspect.decide), with
# the same policy file, verdicts, quarantine notes and log line. Here it is
# imported once into this resident process instead of started per message.
# Fail open: any fault in here, a busy inspector, or a policy that cannot be
# read lets the message through, and the log line says it was not scanned.

MS_POLICY = os.environ.get('SG_MAILSHIELD_POLICY', '/etc/serverscrub-mailshield/policy.json')
MS_WORK = os.environ.get('SG_MAILSHIELD_WORK', '/var/spool/serverscrub-mailshield/work')
MS_CONCURRENT = 8              # inspections at once; more wait up to MS_WAIT
MS_WAIT = 30
MS_REFUSE = '550 5.7.1 Message refused by content policy'   # Exim's words, revealing nothing


class MailShieldGate(object):
    def __init__(self, policy_path=MS_POLICY, work=MS_WORK, logger=None):
        self.policy_path = policy_path
        self.work = work
        self.sem = threading.BoundedSemaphore(MS_CONCURRENT)
        self._pol = ({}, None)
        self._mod = None
        self.logger = logger or syslog_line

    def policy(self):
        try:
            st = os.stat(self.policy_path)
            key = (st.st_mtime, st.st_size)
        except OSError:
            return {}
        if self._pol[1] != key:
            try:
                with open(self.policy_path) as f:
                    p = json.load(f)
                self._pol = (p if isinstance(p, dict) else {}, key)
            except (IOError, OSError, ValueError):
                return self._pol[0]
        return self._pol[0]

    def enabled(self):
        return self.policy().get('enabled') is True

    def inspector(self):
        if self._mod is None:
            import mailshield_inspect
            self._mod = mailshield_inspect
        return self._mod

    def spool_file(self):
        if not os.path.isdir(self.work):
            os.makedirs(self.work, 0o700)
        import tempfile
        fd, path = tempfile.mkstemp(dir=self.work, suffix='.eml')
        return os.fdopen(fd, 'wb'), path

    def inspect(self, eml, qid, sender, auth, rcpts, local, uid=None):
        """The inspector's verdict dict, or a fail-open one."""
        args = {'eml': eml, 'id': qid, 'sender': sender, 'auth': auth, 'rcpts': ','.join(rcpts)}
        if local:
            # Script mail (SERV-146): held only for confirmed malware, else
            # delivered with the header and alerted with the user and script.
            args['script'] = '1'
            if uid is not None:
                args['uid'] = str(uid)
        fail = {'a': 'deliver', 'dir': 'out' if (auth or local) else 'in', 'scan': 'error', 'rule': '-',
                'reason': '', 'hdr': '', 'pfx': '', 'sig': '', 'tx': 0, 'size': -1, 'atts': [], 'rules': [],
                'ms': 0, 'cms': 0}
        if not self.sem.acquire(timeout=MS_WAIT):
            fail['scan'] = 'timeout'
            return args, fail
        try:
            mod = self.inspector()
            pol = self.policy()
            r = mod.decide(args, pol)
            if r['a'] == 'quarantine':
                mod.write_pending(args, r, pol.get('pending_dir') or '')
            return args, r
        except Exception as e:
            log('Mail Shield inspection failed, delivered unscanned: %s' % e)
            return args, fail
        finally:
            self.sem.release()

    def log(self, qid, args, r):
        try:
            line = self.inspector().log_line(args, r)
        except Exception:
            line = 'v=1 id=%s a=%s scan=%s' % (qid or '-', r.get('a'), r.get('scan'))
        self.logger('%s: ServerScrub-MailShield: %s' % (qid or 'NOQUEUE', line))


def syslog_line(msg):
    """Into the mail log, where Spam Monitor reads Postfix's own lines."""
    try:
        import syslog
        syslog.openlog('serverscrub-mailshield', 0, syslog.LOG_MAIL)
        syslog.syslog(syslog.LOG_INFO, msg)
    except Exception:
        log(msg)


def hdr_packet(cmd, name, value, index=None):
    body = (struct.pack('!I', index) if index is not None else b'') + name.encode('utf-8') + b'\0' \
        + value.encode('utf-8', 'replace') + b'\0'
    return packet(cmd, body)


class Session(socketserver.BaseRequestHandler):
    decider = None
    shield = None

    def handle(self):
        s = self.request
        s.settimeout(300)
        mac = {}
        st = self.fresh()
        try:
            while True:
                cmd, data = read_packet(s)
                if cmd is None:
                    return
                if cmd == b'O':
                    ver, act, proto = struct.unpack('!III', data[:12])
                    want = PROTO_OFF
                    if self.shield is not None and self.shield.enabled():
                        want &= ~SMFIP_NOBODY          # Mail Shield reads the message
                    s.sendall(packet(b'O', struct.pack('!III', 6, (SMFIF_QUARANTINE | SMFIF_ADDHDRS | SMFIF_CHGHDRS) & act,
                                                       want & proto)))
                elif cmd == b'D':
                    mac.update(macros(data))
                elif cmd == b'M':
                    st['sender'] = data.split(b'\0')[0].decode('latin-1').strip('<>')
                    s.sendall(packet(b'c'))
                elif cmd == b'R':
                    if len(st['rcpts']) < 1000:
                        st['rcpts'].append(data.split(b'\0')[0].decode('latin-1').strip('<>'))
                    s.sendall(packet(b'c'))
                elif cmd == b'L':
                    name, _, rest = data.partition(b'\0')
                    value = rest.rstrip(b'\0')
                    if name.lower() == b'subject' and st['subject'] is None:
                        st['subject'] = value.decode('utf-8', 'replace')
                    self.write(st, name + b': ' + value.lstrip(b' ') + b'\r\n')
                    s.sendall(packet(b'c'))
                elif cmd == b'N':
                    self.write(st, b'\r\n')
                    s.sendall(packet(b'c'))
                elif cmd == b'B':
                    self.write(st, data)
                    s.sendall(packet(b'c'))
                elif cmd == b'E':
                    self.end_of_message(s, mac, st)
                    self.close(st)
                    st = self.fresh()
                    mac = {k: v for k, v in mac.items() if k not in ('auth_authen', 'i')}
                elif cmd in (b'A', b'Q', b'K'):
                    self.close(st)
                    st = self.fresh()
                    if cmd == b'Q':
                        return
                    if cmd == b'A':
                        mac = {}
                else:
                    s.sendall(packet(b'c'))
        except (socket.timeout, OSError):
            return
        finally:
            self.close(st)

    def fresh(self):
        return {'sender': '', 'rcpts': [], 'subject': None, 'fh': None, 'path': None, 'bytes': 0, 'opened': False}

    def write(self, st, b):
        """Keep the message on disk while Mail Shield is on; bounded."""
        if self.shield is None:
            return
        if not st['opened']:
            st['opened'] = True
            if not self.shield.enabled():
                return
            try:
                st['fh'], st['path'] = self.shield.spool_file()
            except Exception as e:
                log('Mail Shield could not spool a message, it is delivered unscanned: %s' % e)
                return
        if st['fh'] is None:
            return
        cap = int(self.shield.policy().get('max_bytes') or 52428800) + 1
        if st['bytes'] < cap:
            b = b[:cap - st['bytes']]
            try:
                st['fh'].write(b)
                st['bytes'] += len(b)
            except Exception:
                self.close(st)

    def close(self, st):
        fh, path = st.get('fh'), st.get('path')
        st['fh'] = None
        st['path'] = None
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass

    def end_of_message(self, s, mac, st):
        qid = mac.get('i', '')
        auth = mac.get('auth_authen', '')
        received = None if auth else postfix_received(qid)
        local = not auth and not is_inbound(received)
        # -- Mail Shield first: a refused message is not a send to count. ----
        if st.get('fh') is not None:
            try:
                st['fh'].close()
            except Exception:
                pass
            st['fh'] = None
            uid = pickup_uid(qid) if local else None
            if uid is None and local:
                m = re.search(r'\(Postfix, from userid (\d+)\)', received or '')
                uid = int(m.group(1)) if m else None
            args, r = self.shield.inspect(st['path'], qid, st['sender'], auth, st['rcpts'], local, uid)
            self.close(st)              # the copy goes before Postfix is answered
            self.shield.log(qid, args, r)
            a = r.get('a')
            if a == 'refuse':
                s.sendall(packet(b'y', MS_REFUSE.encode() + b'\0'))
                return
            if r.get('hdr'):
                s.sendall(hdr_packet(b'h', 'X-ServerScrub-MailShield', r['hdr']))
            if a == 'flag' and r.get('pfx'):
                subj = st['subject']
                if subj is None:
                    s.sendall(hdr_packet(b'h', 'Subject', r['pfx']))
                else:
                    s.sendall(hdr_packet(b'm', 'Subject', r['pfx'] + ' ' + subj.lstrip(), 1))
            if a == 'quarantine':
                s.sendall(packet(b'q', ('ServerScrub-MailShield quarantine: %s' % r.get('rule', '-')).encode('utf-8') + b'\0'))
                s.sendall(packet(b'c'))
                return
        elif st['opened'] and self.shield is not None and self.shield.enabled():
            # On, but the message could not be kept: said, never "scanned".
            self.shield.log(qid, {'id': qid, 'auth': auth}, {'a': 'deliver', 'dir': 'out' if (auth or local) else 'in',
                                                              'scan': 'error', 'rule': '-', 'rules': [], 'sig': '', 'tx': 0,
                                                              'size': -1, 'atts': [], 'ms': 0, 'cms': 0})
        # -- the sending limit --------------------------------------------------
        sender = identify(auth, received, pickup=lambda: pickup_uid(qid))
        if DEBUG:
            log('debug: %s macros=%r received=%r sender=%r' % (qid, sorted(mac), (received or '')[:120], sender))
        try:
            verdict = self.decider.decide(sender, qid)
        except Exception as e:          # never stop mail on our own fault
            log('decision failed, letting it through: %s' % e)
            verdict = 'continue'
        if verdict == 'hold':
            lim = self.decider.limits.limit_for(sender)
            s.sendall(packet(b'q', ('ServerScrub: %s over %d messages per hour'
                                    % (sender['account'], lim)).encode('utf-8') + b'\0'))
            log('held %s from %s (%s): over %d/h' % (qid or '?', sender['account'], sender['how'], lim))
        s.sendall(packet(b'c'))


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


# -- Releasing held mail ------------------------------------------------------

def postfix(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return p.returncode, p.stdout.decode('utf-8', 'replace')
    except Exception as e:
        return 1, str(e)


def held_ids(run=postfix):
    rc, out = run(['postqueue', '-j'])
    if rc != 0:
        return None
    ids = set()
    for line in out.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get('queue_name') == 'hold':
            ids.add(j.get('queue_id'))
    return ids


def release_due(limits, state, run=postfix, now=None):
    """Release what each sender's window now allows. Returns the count released."""
    now = now or time.time()
    on_hold = held_ids(run)
    if on_hold is None:
        return 0
    released = 0
    with state.lock:
        # Removed or released by the operator: forget it.
        for q in [q for q in state.held if q not in on_hold]:
            del state.held[q]
        by = {}
        for q, h in sorted(state.held.items(), key=lambda kv: kv[1].get('at', 0)):
            by.setdefault(h['sender'], []).append(q)
        go = []
        for key, qs in by.items():
            acct = key.split(':', 1)[1]
            lim = limits.per.get(acct, limits.default) if limits.enabled else len(qs)
            room = max(0, lim - state.sent_last_hour(key, now))
            for q in qs[:room]:
                go.append(q)
                state.add(key, 1, now)
    for i in range(0, len(go), 50):
        chunk = go[i:i + 50]
        args = ['postsuper']
        for q in chunk:
            args += ['-H', q]
        rc, out = run(args)
        if rc == 0:
            with state.lock:
                for q in chunk:
                    state.held.pop(q, None)
            released += len(chunk)
        else:
            log('release failed: %s' % out.strip()[:200])
    if released:
        log('released %d held message(s) as the hourly limits allow' % released)
    return released


def housekeeping(limits, state, stop):
    while not stop.is_set():
        try:
            limits.refresh()
            release_due(limits, state)
            with state.lock:
                state.prune()
                state.save()
        except Exception as e:
            log('housekeeping: %s' % e)
        stop.wait(30)


def main():
    limits = Limits()
    limits.refresh(force=True)
    state = State()
    Session.decider = Decider(limits, state)
    Session.shield = MailShieldGate()
    srv = Server((HOST, PORT), Session)
    stop = threading.Event()
    t = threading.Thread(target=housekeeping, args=(limits, state, stop))
    t.daemon = True
    t.start()
    log('sending limit milter on %s:%d, default %d/h' % (HOST, PORT, limits.default))
    try:
        srv.serve_forever()
    finally:
        stop.set()
        with state.lock:
            state.save()


if __name__ == '__main__':
    main()
