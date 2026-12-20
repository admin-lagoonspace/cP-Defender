#!/usr/bin/env python3
"""Send one test message over SMTP and print the outcome as JSON. Docker only.

    smtp_send.py <kind> [--auth user] [--from a] [--to b] [--port 25] [--subject s]
                 [--xmailer x] [--count n] [--attach-file path]

Kinds build the samples the Mail Shield acceptance list names (SERV-115).
Nothing here is malware: EICAR is the standard test string, the "executables"
are two bytes of MZ header and padding, the macro files carry the marker a
scanner looks for and no code.
"""
import email.message
import io
import json
import smtplib
import sys
import time
import zipfile

# Assembled at run time (this script runs only inside the mail container), so
# the source file on the development PC never holds the literal test string.
EICAR = b''.join([b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$', b'EICAR-STANDARD-', b'ANTIVIRUS-TEST-FILE!$H+H*'])
MZ = b'MZ' + b'\x90\x00' * 64
# A different stub inside the zip: ClamAV's own Win.Trojan.Suspect-34 matched
# a zipped *.pdf.exe by name (container metadata), so the test measured
# ClamAV, not the zip rule. A plain .exe in a zip is what the rule must catch.
MZ_ZIPPED = b'MZ' + b'SERVERSCRUB-ZIP-STUB ' * 8
PDF = (b'%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n'
       b'trailer<</Root 1 0 R>>\n%%EOF\n')
FEED_MARK = b'SERVERSCRUB-FEED-TEST-MARKER-0f1e2d'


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


def ole_macro():
    return (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + b'\x00' * 504 + 'Root Entry'.encode('utf-16-le')
            + b'\x00' * 64 + '_VBA_PROJECT'.encode('utf-16-le') + b'\x00' * 400)


def iso():
    return b'\x00' * 0x8001 + b'CD001' + b'\x01' + b'\x00' * 2048


SMUGGLE = (b'<html><body><script>var d=atob("UEsDBAoAAAAAAA==");var b=new Blob([d],{type:"application/zip"});'
           b'var a=document.createElement("a");a.href=URL.createObjectURL(b);a.download="invoice.zip";a.click();'
           b'</script></body></html>')

KINDS = {
    'plain': [],
    'eicar': [('readme.com', EICAR, 'application/octet-stream')],
    'exe_double': [('invoice.pdf.exe', MZ, 'application/octet-stream')],
    'mz_pdf': [('invoice.pdf', MZ, 'application/pdf')],
    'zip_exe': [('docs.zip', zbytes([('setup.exe', MZ_ZIPPED), ('readme.txt', b'hi')]), 'application/zip')],
    'docm': [('report.docm', zbytes([('[Content_Types].xml', b'<Types/>'), ('word/document.xml', b'<w/>'),
                                     ('word/vbaProject.bin', b'\xd0\xcf\x11\xe0')]),
              'application/vnd.ms-word.document.macroEnabled.12')],
    'ole_macro': [('report.doc', ole_macro(), 'application/msword')],
    'docx': [('report.docx', zbytes([('[Content_Types].xml', b'<Types/>'), ('word/document.xml', b'<w/>')]),
              'application/vnd.openxmlformats-officedocument.wordprocessingml.document')],
    'pdf_invoice': [('Invoice-1042.pdf', PDF, 'application/pdf')],
    'zip_password': [('statement.zip', zbytes([('statement.pdf', PDF)], encrypted=True), 'application/zip')],
    'iso': [('delivery.iso', iso(), 'application/octet-stream')],
    'html_smuggle': [('message.html', SMUGGLE, 'text/html')],
    'feed_marker': [('notes.txt', b'header ' + FEED_MARK + b' footer', 'application/octet-stream')],
}


def build(kind, frm, to, subject, xmailer, attach_file):
    m = email.message.EmailMessage()
    m['From'] = frm
    m['To'] = to
    m['Subject'] = subject
    if xmailer:
        m['X-Mailer'] = xmailer
    m.set_content('Test message for Mail Shield acceptance.\n')
    for name, data, mt in KINDS[kind]:
        a, b = mt.split('/', 1)
        m.add_attachment(data, maintype=a, subtype=b, filename=name)
    if attach_file:
        with open(attach_file, 'rb') as fh:
            m.add_attachment(fh.read(), maintype='application', subtype='octet-stream',
                             filename=attach_file.rsplit('/', 1)[-1])
    return m


def main(argv):
    kind = argv[0]
    o = {'auth': '', 'from': 'sender@remote.example', 'to': 'alice@test.local', 'port': '25',
         'subject': kind, 'xmailer': '', 'count': '1', 'attach-file': ''}
    i = 1
    while i < len(argv) - 1:
        o[argv[i][2:]] = argv[i + 1]
        i += 2
    res = []
    s = smtplib.SMTP('127.0.0.1', int(o['port']), timeout=120)
    if o['auth']:
        s.login(o['auth'], 'secret')
    for _ in range(int(o['count'])):
        msg = build(kind, o['from'], o['to'], o['subject'], o['xmailer'], o['attach-file'])
        t0 = time.time()
        try:
            s.send_message(msg, from_addr=o['from'], to_addrs=[o['to']])
            res.append({'code': 250, 'ms': int((time.time() - t0) * 1000)})
        except smtplib.SMTPDataError as e:
            res.append({'code': e.smtp_code, 'ms': int((time.time() - t0) * 1000),
                        'text': e.smtp_error.decode('utf-8', 'replace')[:120]})
        except smtplib.SMTPResponseException as e:
            res.append({'code': e.smtp_code, 'ms': 0, 'text': str(e.smtp_error)[:120]})
            s = smtplib.SMTP('127.0.0.1', int(o['port']), timeout=120)
            if o['auth']:
                s.login(o['auth'], 'secret')
    try:
        s.quit()
    except Exception:
        pass
    print(json.dumps(res if len(res) > 1 else res[0]))


if __name__ == '__main__':
    main(sys.argv[1:])
