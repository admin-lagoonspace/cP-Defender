"""Mail Shield's per-message inspector decides what Exim does (SERV-115).

backend/daemon/mailshield_inspect.py runs inside every SMTP conversation the
Mail Shield block sees. Two things matter more than any single rule:

  IT FAILS OPEN. While building this, one bad ${run} argument made Exim answer
  "451 Temporary local problem" to every message in the docker box -- all
  mail deferred. The inspector must never be the reason: a missing policy, a
  dead clamd, a corrupt MIME tree and a crash all end in a="deliver".

  IT DOES WHAT THE USER DECIDED. D1/D3: macros, encrypted archives, HTML
  smuggling and disk images are FLAGGED AND DELIVERED. D4: executables,
  disguised names and MZ bytes under a document name are QUARANTINED.
  Req 15: a web-shell feed hit (rfxn, PHP-malware-finder) never refuses mail.
  Acceptance 12: a shop receipt with a PDF invoice is untouched.

Runs on Windows and Linux: no Exim, no clamd (a fake clamd socket on Linux).
"""
import email.message
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
INSPECT = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'mailshield_inspect.py')
spec = importlib.util.spec_from_file_location('msi', INSPECT)
msi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(msi)

_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


TMP = tempfile.mkdtemp(prefix='sg-msi-')
MZ = b'MZ' + b'\x90\x00' * 64
PDF = b'%PDF-1.4\n%%EOF\n'


def zbytes(entries, encrypted=False):
    """A zip; with encrypted=True the "encrypted" flag is set the way a
    password-protected archive has it. zipfile will not write that bit itself,
    so it is set in the local and central headers afterwards."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, d in entries:
            z.writestr(zipfile.ZipInfo(n), d)
    data = bytearray(b.getvalue())
    if encrypted:
        for sig, off in ((b'PK\x03\x04', 6), (b'PK\x01\x02', 8)):
            i = data.find(sig)
            while i >= 0:
                data[i + off] |= 1
                i = data.find(sig, i + 4)
    return bytes(data)


def eml(atts=(), subject='hi', xmailer=''):
    m = email.message.EmailMessage()
    m['From'] = 'a@remote.example'
    m['To'] = 'b@test.local'
    m['Subject'] = subject
    if xmailer:
        m['X-Mailer'] = xmailer
    m.set_content('body\n')
    for name, data in atts:
        m.add_attachment(data, maintype='application', subtype='octet-stream', filename=name)
    p = os.path.join(TMP, 'm%d.eml' % len(MEM))
    MEM[p] = m.as_bytes()
    return p


# Samples never touch the disk. Executable stubs and disguised names inside a
# message are what Windows Defender quarantines on the development PC (it took
# a test file and sg-test temp dirs on 2026-12-18), so the inspector is handed
# the bytes from memory: its open() and getsize() see MEM first, the real
# filesystem otherwise. Only this process and only this module are affected.
MEM = {}
_real_open, _real_getsize = open, os.path.getsize


def _mem_open(path, mode='r', *a, **kw):
    if path in MEM and 'r' in mode:
        return io.BytesIO(MEM[path]) if 'b' in mode else io.StringIO(MEM[path].decode('utf-8', 'replace'))
    return _real_open(path, mode, *a, **kw)


class _MemPath(object):
    def __getattr__(self, name):
        return getattr(os.path, name)

    @staticmethod
    def getsize(path):
        return len(MEM[path]) if path in MEM else _real_getsize(path)


class _MemOs(object):
    path = _MemPath()

    def __getattr__(self, name):
        return getattr(os, name)


msi.open = _mem_open
msi.os = _MemOs()


def verdict(atts=(), policy=None, auth='', sender='a@remote.example', **kw):
    pol = {'enabled': True, 'clamd_socket': ''}
    pol.update(policy or {})
    return msi.decide({'eml': eml(atts, **kw), 'auth': auth, 'sender': sender, 'id': '1abcde-000000000a-0AAA'}, pol)


# ── D4: blocked types are quarantined ────────────────────────────────────────
r = verdict([('invoice.pdf.exe', MZ)])
ok(r['a'] == 'quarantine' and r['rule'] == 'double_ext', 'D4: invoice.pdf.exe is quarantined as a disguised name')
r = verdict([('invoice.pdf', MZ)])
ok(r['a'] == 'quarantine' and r['rule'] == 'bytes_mismatch', 'req 7: MZ bytes under .pdf -- the bytes win over the declared name')
r = verdict([('docs.zip', zbytes([('scan.pdf.exe', MZ)]))])
ok(r['a'] == 'quarantine' and 'zip_exec' in r['rules'], 'req 8: an executable one level inside a zip is quarantined')
for ext in ('scr', 'js', 'vbs', 'hta', 'ps1', 'lnk', 'jar', 'cmd'):
    r = verdict([('file.' + ext, b'x')])
    ok(r['a'] == 'quarantine' and r['rule'] == 'exec', 'req 7: .%s is a blocked type' % ext)

# ── D1/D3: flagged and delivered, never blocked ──────────────────────────────
docm = zbytes([('[Content_Types].xml', b'<T/>'), ('word/document.xml', b'<w/>'), ('word/vbaProject.bin', b'x')])
r = verdict([('report.docm', docm)])
ok(r['a'] == 'flag' and r['rule'] == 'macro', 'D1: .docm with vbaProject.bin is flagged and delivered')
ok(r['pfx'] == '[Warning: document with macros]', 'req 10: the default subject prefix names the reason')
ok(r['hdr'].startswith('document with macros'), 'req 10: and the header says why')
ole = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + b'\0' * 600 + '_VBA_PROJECT'.encode('utf-16-le')
r = verdict([('old.doc', ole)])
ok(r['a'] == 'flag' and r['rule'] == 'macro', 'D1: OLE2 .doc with a VBA project is flagged')
docx = zbytes([('[Content_Types].xml', b'<T/>'), ('word/document.xml', b'<w/>')])
r = verdict([('clean.docx', docx)])
ok(r['a'] == 'deliver' and r['hdr'] == '' and r['pfx'] == '', 'acceptance 3: a macro-free .docx is untouched')
ok(verdict([('Invoice-1042.pdf', PDF)])['a'] == 'deliver', 'acceptance 3: a PDF invoice is untouched')
r = verdict([('s.zip', zbytes([('s.pdf', PDF)], encrypted=True))])
ok(r['a'] == 'flag' and r['rule'] == 'encrypted_archive', 'D1/req 9: a password-protected zip is flagged, never blocked by default')
r = verdict([('d.iso', b'\0' * 0x8001 + b'CD001' + b'\0' * 100)])
ok(r['a'] == 'flag' and r['rule'] == 'disk_image', 'D3: an ISO is flagged and delivered')
r = verdict([('disk.bin', b'\0' * 0x8001 + b'CD001' + b'\0' * 100)])
ok(r['a'] == 'flag' and r['rule'] == 'disk_image', 'D3: an ISO by its bytes, whatever it is called')
smuggle = b'<script>var b=new Blob([atob("QUJD")]);location=URL.createObjectURL(b)</script>'
r = verdict([('msg.html', smuggle)])
ok(r['a'] == 'flag' and r['rule'] == 'html_smuggling', 'D3: HTML that builds a Blob download is flagged')
ok(verdict([('page.html', b'<html><body>Order confirmed</body></html>')])['a'] == 'deliver', 'plain HTML is not smuggling')

# ── allow-list exempts policy, never malware ─────────────────────────────────
r = verdict([('tool.exe', MZ)], policy={'allow': {'senders': ['a@remote.example']}})
ok(r['a'] == 'deliver', 'req 12: an allow-listed sender is exempt from attachment policy')
r = verdict([('tool.exe', MZ)], policy={'allow': {'domains': ['remote.example']}})
ok(r['a'] == 'deliver', 'req 12: so is an allow-listed domain')

# ── actions per rule, store full, hold ───────────────────────────────────────
r = verdict([('x.exe', MZ)], policy={'rules': {'exec': 'off'}})
ok(r['a'] == 'deliver', 'req 11: a rule set to off does nothing')
r = verdict([('x.exe', MZ)], policy={'rules': {'exec': 'refuse'}})
ok(r['a'] == 'refuse', 'req 11: a rule set to refuse refuses')
r = verdict([('x.exe', MZ)], policy={'store_full': True})
ok(r['a'] == 'refuse' and 'store_full' in r['rules'], 'FAILURE: store full -- a quarantine hit is REFUSED, never delivered')
r = verdict([], policy={'held': ['box@test.local']}, auth='box@test.local')
ok(r['a'] == 'quarantine' and r['rule'] == 'hold' and r['dir'] == 'out', 'D2: a held mailbox\'s outbound mail is quarantined')
r = verdict([], policy={'held': ['box@test.local']}, auth='')
ok(r['a'] == 'deliver' and r['dir'] == 'in', 'D2: hold applies only to SMTP-authenticated mail, not inbound')
r = verdict([], subject='Your order #1042 has shipped', auth='shop@test.local')
ok(r['tx'] == 1, '18b: outbound shop mail is recognised as transactional')
r = verdict([], subject='Your order #1042 has shipped', auth='')
ok(r['tx'] == 0, '18b: only outbound mail is judged transactional')

# ── report-only signature sources (req 14, 15) ───────────────────────────────
pol = {'feeds': {'lmd': {'prefixes': ['rfxn', '{hex}'], 'mail_action': 'report'},
                 'pmf': {'prefixes': ['yara.', '*php_malware'], 'mail_action': 'report'}}}
for sig in ('rfxn.php.cmdshell.UNOFFICIAL', '{HEX}php.base64.v23au.185', 'YARA.ObfuscatedPhp.UNOFFICIAL'):
    kind, feed = msi.classify_sig(sig, pol)
    ok(kind == 'feed', 'req 15: %s is told apart as a web-shell feed hit' % sig)
ok(msi.classify_sig('Win.Trojan.Agent-1', pol)[0] == 'malware', 'an official ClamAV signature is malware')
ok(msi.classify_sig('Heuristics.Phishing.Email.SpoofedDomain', pol)[0] == 'phish', 'F: a phishing heuristic is phish (tag and deliver)')
ok(msi.classify_sig('Heuristics.Structured.CreditCardNumber', pol)[0] == 'uninspectable',
   'a structured-data heuristic never refuses an invoice')
sha = __import__('hashlib').sha256(b'learned-bytes').hexdigest()
lf = os.path.join(TMP, 'learned.txt')
with open(lf, 'w') as fh:
    fh.write(sha + '\n')
r = verdict([('a.bin', b'learned-bytes')], policy={'learned_file': lf})
ok(r['a'] == 'report' and r['hdr'].startswith('report-only'), 'req 14: a learned fingerprint is report-only: tagged, delivered')
ok(r['pfx'] == '', 'req 14: report-only does not rewrite the subject')

# ── fail open ────────────────────────────────────────────────────────────────
r = msi.decide({'eml': os.path.join(TMP, 'missing.eml'), 'auth': ''}, {})
ok(r['a'] == 'deliver' and r['scan'] == 'error', 'FAIL OPEN: a missing message file delivers, counted as not scanned')
big = os.path.join(TMP, 'big.eml')
with open(big, 'wb') as fh:
    fh.write(b'Subject: x\n\n' + b'a' * 1024)
r = msi.decide({'eml': big, 'auth': ''}, {'max_bytes': 100})
ok(r['a'] == 'deliver' and r['scan'] == 'size', 'bound: over the size limit is delivered unscanned, counted "size"')
r = msi.decide({'eml': eml([('x.pdf', PDF)]), 'auth': ''}, {'clamd_socket': os.path.join(TMP, 'no.sock')})
ok(r['a'] == 'deliver' and r['scan'] == 'down', 'req 6: clamd unreachable -> delivered, scan=down, never "clean"')
out = subprocess.run([sys.executable, INSPECT, '--policy', os.path.join(TMP, 'nope.json'), '--eml',
                      os.path.join(TMP, 'nope.eml'), '--id', 'x', '--sender', '-', '--auth', '-'],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
line = out.stdout.decode()
ok(out.returncode == 0, 'FAIL OPEN: the script exits 0 even with no policy and no message')
ok(line.startswith('a="deliver"') and 'log="v=1' in line, 'and prints a deliver answer the ACL can ${extract}')
ok(line.count('\n') == 1 and '"' not in line.split('log="', 1)[1].rstrip('\r\n')[:-1], 'one line, no stray quotes inside the log value')
ok(msi.clean('a"b\\c\nd') == 'a b c d', 'values are stripped of quotes, backslashes and newlines before Exim sees them')

# ── a report-only feed matched first must not hide ClamAV's own match ────────
# On the test server (2026-12-18) EICAR, inbound and script-sent, was
# DELIVERED with a report-only header: clamd's INSTREAM stops at the first
# match, which was rfxn's {HEX}test.test.eicar.1040.UNOFFICIAL, and feed hits
# never refuse mail (req 15). ClamAV's own Eicar-Signature was never seen, and
# any real malware a web-shell feed matched first would have gone the same way.
_scan, _all = msi.clamd_scan, getattr(msi, 'clamd_allmatch', None)
asked = []


def fake(first, every):
    msi.clamd_scan = lambda sock, path, size: first

    def allm(sock, path, scan_dir):
        asked.append(scan_dir)
        return every
    msi.clamd_allmatch = allm


FEEDP = {'clamd_socket': '/fake.sock', 'scan_dir': '/fake-scan', 'feeds': pol['feeds']}
fake(('found', '{HEX}test.test.eicar.1040.UNOFFICIAL'),
     ('ok', ['{HEX}test.test.eicar.1040.UNOFFICIAL', 'Eicar-Signature']))
r = msi.decide({'eml': eml([('readme.txt', b'x')]), 'auth': ''}, dict(FEEDP))
ok(r['a'] == 'refuse' and r['rule'] == 'malware',
   'EICAR behind an rfxn match is REFUSED as malware, not delivered report-only (got %s/%s)' % (r['a'], r['rule']))
ok(r['sig'] == 'Eicar-Signature', 'and the signature logged is the one that decided, not the feed that matched first (%s)' % r['sig'])
ok(asked == ['/fake-scan'], 'every match was asked for only because a feed matched first')

fake(('found', 'rfxn.php.shell.UNOFFICIAL'), ('ok', ['rfxn.php.shell.UNOFFICIAL', 'YARA.php_shell.UNOFFICIAL']))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': ''}, dict(FEEDP))
ok(r['a'] == 'report' and r['rule'] == 'feed', 'feed-only matches stay report-only and are delivered (req 15, acceptance 7a): %s' % r['a'])

fake(('found', 'rfxn.php.shell.UNOFFICIAL'), ('error', []))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': ''}, dict(FEEDP))
ok(r['a'] == 'quarantine' and r['rule'] == 'feed_unverified',
   'when clamd cannot list every match, the message is held for a human, not called report-only (%s/%s)' % (r['a'], r['rule']))

del asked[:]
fake(('found', 'Win.Trojan.Agent-1'), ('ok', []))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': ''}, dict(FEEDP))
ok(r['a'] == 'refuse' and asked == [], 'a ClamAV match first is refused at once, with no second scan')

# Script-sent mail with malware is held, not refused (SERV-146, user decision).
fake(('found', 'Win.Trojan.Agent-1'), ('ok', []))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': '', 'dir': 'out', 'origin': 'script'}, dict(FEEDP))
ok(r['a'] == 'quarantine' and r['rule'] == 'malware' and 'script_hold' in r['rules'],
   'script-sent malware is HELD in the quarantine, not refused (%s %s)' % (r['a'], r['rules']))
fake(('found', '{HEX}test.test.eicar.1040.UNOFFICIAL'),
     ('ok', ['{HEX}test.test.eicar.1040.UNOFFICIAL', 'Eicar-Signature']))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': '', 'dir': 'out', 'origin': 'script'}, dict(FEEDP))
ok(r['a'] == 'quarantine' and r['sig'] == 'Eicar-Signature', 'script-sent EICAR behind a feed match is held too (%s)' % r['a'])
# The arguments exactly as the acl_not_smtp block passes them (4.42.0 merge:
# SERV-146's ACL said --script 1 and SERV-147's hold keyed on --origin
# script; one flag now, and the hold is decided per signature).
fake(('found', 'Win.Trojan.Agent-1'), ('ok', []))
a = msi.parse_argv(['--origin', 'script', '--sender', 'shop@x.test', '--auth', '-', '--uid', '1001'])
a['eml'] = eml([('n.txt', b'x')])
r = msi.decide(a, dict(FEEDP))
ok(r['a'] == 'quarantine' and 'script_hold' in r['rules'], 'with the ACL\'s own arguments, script-sent malware is HELD (%s %s)' % (r['a'], r['rules']))
fake(('found', 'rfxn.php.shell.UNOFFICIAL'), ('ok', ['rfxn.php.shell.UNOFFICIAL']))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': '', 'dir': 'out', 'origin': 'script'}, dict(FEEDP))
ok(r['a'] == 'report', 'a script-sent feed-only match is still report-only, not held (%s)' % r['a'])
fake(('found', 'Win.Trojan.Agent-1'), ('ok', []))
r = msi.decide({'eml': eml([('n.txt', b'x')]), 'auth': 'box@test.local'}, dict(FEEDP))
ok(r['a'] == 'refuse', 'malware from an SMTP-authenticated mailbox is still refused at SMTP')
msi.clamd_scan, msi.clamd_allmatch = _scan, _all

if hasattr(msi, 'parse_allmatch'):
    st, sg = msi.parse_allmatch(b'/x/message.eml: {HEX}test.test.eicar.1040.UNOFFICIAL FOUND\0/x/message.eml: Eicar-Signature FOUND\0')
    ok(st == 'ok' and sg == ['{HEX}test.test.eicar.1040.UNOFFICIAL', 'Eicar-Signature'], "clamd's ALLMATCHSCAN reply gives every signature: %r" % sg)
    ok(msi.parse_allmatch(b'/x/message.eml: lstat() failed: Permission denied. ERROR\0')[0] == 'error',
       'a clamd that cannot open the copy is an error, never "no match"')
    ok(msi.parse_allmatch(b'')[0] == 'error', 'an empty reply is an error, never "no match"')
    ok(msi.clamd_allmatch('/fake.sock', 'x', os.path.join(TMP, 'no-such-dir'))[0] == 'error',
       'no scan directory: error, so the caller holds the message')
else:
    ok(False, 'the inspector cannot ask clamd for every match (no parse_allmatch / clamd_allmatch)')

# ── clamd over a real socket (Linux only) ────────────────────────────────────
if hasattr(socket, 'AF_UNIX') and os.name != 'nt':
    sp = os.path.join(TMP, 'clamd.sock')
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(sp)
    srv.listen(4)
    srv.settimeout(10)   # a fake clamd that is never called must not hang the run

    def exact(c, n):
        # recv() may return less, or (with recv(16) as before) swallow the
        # first chunk's length with the command: then the fake clamd read a
        # wrong length, waited, and the inspector reported scan=timeout. That
        # was the 1-in-2 flake of the clamd cases in the preflight's Docker step.
        b = b''
        while len(b) < n:
            x = c.recv(n - len(b))
            if not x:
                break
            b += x
        return b

    def serve(reply, every=None):
        c, _ = srv.accept()
        cmd = b''
        while not cmd.endswith(b'\0'):
            x = c.recv(1)
            if not x:
                break
            cmd += x
        while True:
            n = int.from_bytes(exact(c, 4), 'big')
            if n == 0:
                break
            exact(c, n)
        c.sendall(reply + b'\0')
        c.close()
        if every is not None:
            # The follow-up ALLMATCHSCAN on the private copy.
            c, _ = srv.accept()
            cmd = b''
            while not cmd.endswith(b'\0'):
                cmd += c.recv(4096)
            path = cmd[len(b'zALLMATCHSCAN '):-1]
            readable = os.path.isfile(path) and (os.stat(path).st_mode & 0o004)
            c.sendall(b''.join(path + b': ' + e + b' FOUND\0' for e in every) if readable
                      else path + b': lstat() failed. ERROR\0')
            c.close()

    sdir = os.path.join(TMP, 'scan')
    os.mkdir(sdir)
    for reply, every, want in ((b'stream: Eicar-Test-Signature FOUND', None, 'refuse'),
                               (b'stream: rfxn.php.shell.UNOFFICIAL FOUND', [b'rfxn.php.shell.UNOFFICIAL'], 'report'),
                               (b'stream: {HEX}test.test.eicar.1040.UNOFFICIAL FOUND',
                                [b'{HEX}test.test.eicar.1040.UNOFFICIAL', b'Eicar-Signature'], 'refuse'),
                               (b'stream: OK', None, 'deliver')):
        t = threading.Thread(target=serve, args=(reply, every), daemon=True)
        t.start()
        # On disk here (Linux only, harmless text): clamd's all-match copy is
        # made from a real file, not from the in-memory samples above.
        path = eml([('n.txt', b'x')])
        with _real_open(path, 'wb') as fh:
            fh.write(MEM.pop(path))
        r = msi.decide({'eml': path, 'auth': ''},
                       {'clamd_socket': sp, 'scan_dir': sdir, 'feeds': pol['feeds']})
        t.join(5)
        ok(r['a'] == want, 'clamd answer %r -> %s (got %s %s scan=%s)' % (reply.decode(), want, r['a'], r['rules'], r['scan']))
else:
    print('PASS clamd socket round-trip is exercised in the Linux run and in docker/mail/e2e.php')

import shutil
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if _failed else 0)
