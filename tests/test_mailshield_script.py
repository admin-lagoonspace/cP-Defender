"""
Mail Shield scans script mail (SERV-146).

Script mail -- PHP mail() and sendmail, which is how WooCommerce, Elementor
and WHMCS send order mail -- went out unscanned on Exim: the Mail Shield
block sat in the SMTP DATA ACL only, and the panel said "not scanned, only
counted". A hacked site mailing malware through PHP was invisible to it.

Decided by the user on 18 Dec: scan it on both MTAs; HOLD it only for
CONFIRMED malware (a ClamAV official signature or a ServerScrub mail
fingerprint); every other hit -- attachment-type rules, heuristics, phishing
guesses, third-party "UNOFFICIAL" or report-only feed signatures -- is
delivered with the X-ServerScrub-MailShield header and alerted, never held,
because a false hold stops a shop's order mail.

ClamAV is a stand-in here (clamd_scan replaced); no malware sample exists.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'backend', 'daemon'))
import mailshield_inspect as I  # noqa: E402

FAILS = []


def ok(cond, what):
    if not cond:
        FAILS.append(what)
    print(('PASS ' if cond else 'FAIL ') + what)


def eq(want, got, what):
    ok(want == got, what + ('' if want == got else ' -- expected %r, got %r' % (want, got)))


tmp = tempfile.mkdtemp()
learned = os.path.join(tmp, 'learned.txt')
POL = {'enabled': True, 'rules': {}, 'feeds': {'lmd': {'prefixes': ['{hex}', 'rfxn'], 'mail_action': 'report'}},
       'clamd_socket': '/stand-in', 'learned_file': learned, 'pending_dir': os.path.join(tmp, 'pending'),
       'held': ['shop@example.test']}
os.makedirs(POL['pending_dir'])


def eml(name='', data=b'', subject='Your order #1042', script='1001:wp-content/plugins/shop/mailer.php'):
    b = ('From: shop@example.test\r\nTo: buyer@example.test\r\nSubject: %s\r\n' % subject)
    if script:
        b += 'X-PHP-Originating-Script: %s\r\n' % script
    b += 'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nThanks\r\n'
    if name:
        import base64
        b += ('--b\r\nContent-Type: application/octet-stream; name="%s"\r\nContent-Disposition: attachment; filename="%s"\r\n'
              'Content-Transfer-Encoding: base64\r\n\r\n%s\r\n') % (name, name, base64.b64encode(data).decode())
    b += '--b--\r\n'
    p = os.path.join(tmp, 'm%d.eml' % len(os.listdir(tmp)))
    with open(p, 'w', newline='') as f:
        f.write(b)
    return p


def run(path, clam=('ok', ''), script=True, uid='1001', auth=''):
    I.clamd_scan = lambda *a: clam
    args = {'eml': path, 'id': '1xJFfR-0000AB-12', 'sender': 'shop@example.test', 'auth': auth, 'rcpts': 'buyer@example.test'}
    if script:
        args['script'] = '1'
        args['uid'] = uid
    return args, I.decide(args, POL)


# -- held: confirmed malware only --------------------------------------------
a, r = run(eml('invoice.zip', b'harmless'), clam=('found', 'Win.Trojan.Agent-123456'))
eq('quarantine', r['a'], 'script mail with a ClamAV official signature is HELD')
eq('out', r['dir'], 'counted as outbound')
ok(r['hdr'].startswith('script mail: malware'), 'and carries the header, so a released copy is labelled')
line = I.log_line(a, r)
ok('src=script uid=1001 script=wp-content/plugins/shop/mailer.php' in line, 'the log line names the user id and the script for the alert')
I.write_pending(a, r, POL['pending_dir'])
note = json.load(open(os.path.join(POL['pending_dir'], '1xJFfR-0000AB-12.json')))
eq(('script', '1001', 'wp-content/plugins/shop/mailer.php'), (note.get('src'), note.get('uid'), note.get('script')),
   'the quarantine note carries them too, for the panel')

sha = __import__('hashlib').sha256(b'known bad bytes').hexdigest()
with open(learned, 'w') as f:
    f.write(sha + '\n')
eq('quarantine', run(eml('a.bin', b'known bad bytes'))[1]['a'], 'a ServerScrub mail fingerprint is confirmed malware too: held')

# -- never held: everything else ---------------------------------------------
r = run(eml('invoice.pdf.exe', b'MZ' + b'\0' * 64))[1]
eq('report', r['a'], 'invoice.pdf.exe from a script is DELIVERED (an attachment rule is not confirmed malware)')
ok(r['hdr'].startswith('script mail: '), 'with the header')
eq('', r['pfx'], 'and no subject change: it is a shop\'s mail')
eq('report', run(eml('x.zip', b'x'), clam=('found', 'Heuristics.Encrypted.Zip'))[1]['a'], 'a heuristic: delivered')
eq('report', run(eml('x.zip', b'x'), clam=('found', 'Heuristics.Phishing.Email.SpoofedDomain'))[1]['a'], 'a phishing guess: delivered')
eq('report', run(eml('x.php', b'x'), clam=('found', '{HEX}test.test.eicar.1040.UNOFFICIAL'))[1]['a'],
   'a report-only feed signature (rfxn): delivered')
eq('report', run(eml('x.bin', b'x'), clam=('found', 'SaneSecurity.Foo.UNOFFICIAL'))[1]['a'], 'a third-party UNOFFICIAL signature: delivered')
r = run(eml(), clam=('ok', ''))[1]
eq(('deliver', ''), (r['a'], r['hdr']), 'clean order mail: delivered untouched, no header')
eq('deliver', run(eml(), clam=('down', ''))[1]['a'], 'ClamAV down: delivered')
eq('down', run(eml(), clam=('down', ''))[1]['scan'], 'and logged as not scanned, never as clean')
eq('quarantine', run(eml('a.zip', b'x'), clam=('found', 'Win.Trojan.Agent-1'), uid='0')[1]['a'],
   'the mailbox hold list never applies to script mail; confirmed malware still holds')
r = run(eml('report.docm', b'PK'), script=True)[1]
eq('report', r['a'], 'a macro document from a script: delivered with the header')

# -- SMTP mail is unchanged ---------------------------------------------------
eq('refuse', run(eml('a.zip', b'x'), clam=('found', 'Win.Trojan.Agent-1'), script=False)[1]['a'],
   'inbound SMTP malware is still refused, as before')
eq('quarantine', run(eml('invoice.pdf.exe', b'MZ' + b'\0' * 64), script=False)[1]['a'],
   'and an inbound executable is still quarantined')
ok('src=script' not in I.log_line(*run(eml(), script=False)), 'SMTP mail is not marked as script mail')

# -- the inspector fails: still logged as script mail ------------------------
# Wasooli 5 on testlinux, 18 Dec: with the ACL's --origin script, a crash
# logged no src=script, so the alert could not say which site sent it.
import io as _io
_out, _dec = sys.stdout, I.decide
def _boom(*a, **k):
    raise RuntimeError('inspector failure stand-in')
I.decide = _boom
sys.stdout = _io.StringIO()
try:
    rc = I.main(['--origin', 'script', '--uid', '1001', '--id', '1xJFfR-0000AB-13', '--auth', '-',
                 '--policy', os.path.join(tmp, 'no-policy.json')])
    said = sys.stdout.getvalue()
finally:
    sys.stdout, I.decide = _out, _dec
ok(rc == 0 and said.startswith('a="deliver"') and 'scan=error' in said, 'a failing inspector still delivers (fail open)')
ok('src=script uid=1001' in said and 'dir=out' in said, 'and logs it as outbound script mail with the uid: %s' % said.strip()[:160])

print('%d failed' % len(FAILS))
sys.exit(1 if FAILS else 0)
