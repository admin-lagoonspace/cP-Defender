#!/usr/libexec/platform-python -IS
# -*- coding: utf-8 -*-
"""ServerScrub Mail Shield -- per-message inspector, run by Exim (SERV-115).

Called once per message from the Mail Shield block in Exim's DATA ACL:

    ${run{<python> -IS <this> --eml <spool .eml> --id $message_exim_id
           --sender $sender_address --auth $authenticated_id ...}}

It prints ONE line of key="value" pairs that the ACL reads with ${extract}.
The ACL acts on `a` (deliver / flag / quarantine / refuse) and writes `log`
to exim_mainlog, which is the single source the panel counts from.

FAIL OPEN, ALWAYS. This runs inside a live SMTP conversation. Every path that
is not a definite verdict -- clamd down, clamd slow, a parse error, a bug in
this file -- ends in `a="deliver"` with the reason in the log line, never in a
non-zero exit (which Exim would turn into "deliver unscanned" too, but
silently). The one exception is the quarantine store being full: a message
policy said to stop is refused rather than delivered (spec, Failure behaviour).

Runs as the Exim user (mailnull on cPanel), on Python 3.6 (AlmaLinux 8's
platform-python), with the standard library only. It writes nothing except a
small JSON note for a message it asks Exim to quarantine, into a spool
directory the Exim user owns; the root cron moves the message itself.

BOUNDS (spec, Resource bounds): 50 MB per message, 100 MIME parts, 1,000 zip
entries listed per archive, archives inspected up to 25 MB, nesting depth 1,
no extraction to disk, 30 s clamd timeout, 45 s overall.
"""
import email
import io
import json
import os
import re
import signal
import socket
import struct
import sys
import time

MAX_MESSAGE = 50 * 1024 * 1024
MAX_PARTS = 100
MAX_ZIP_ENTRIES = 1000
MAX_ZIP_BYTES = 25 * 1024 * 1024
MAX_HTML_SCAN = 5 * 1024 * 1024
CLAMD_TIMEOUT = 30
OVERALL_TIMEOUT = 45

EXEC_EXT = set('exe scr pif com bat cmd js jse vbs vbe wsf wsh hta jar ps1 msi '
               'dll lnk cpl reg'.split())
# What a "document" looks like to someone being tricked: invoice.pdf.exe.
DOC_EXT = set('pdf doc docx xls xlsx ppt pptx rtf txt csv odt ods jpg jpeg png '
              'gif bmp tif tiff htm html zip rar 7z eml msg xml'.split())
MACRO_EXT = set('docm dotm xlsm xltm xlsb xlam pptm potm ppsm ppam sldm'.split())
DISK_EXT = set('iso img vhd vhdx'.split())
HTML_EXT = set('htm html shtml xhtml svg'.split())
# Executable formats whose own extension is honest. Anything else starting
# with these bytes is a disguised executable.
MZ_OK_EXT = set('exe dll scr com cpl msi sys ocx drv efi mui'.split())

# Strength of each action, so several reasons on one message resolve to the
# strongest. "report" is a hit that is logged and headered but never acted on.
RANK = {'off': 0, 'report': 1, 'flag': 2, 'quarantine': 3, 'refuse': 4}

DEFAULT_RULES = {
    'exec': 'quarantine', 'double_ext': 'quarantine', 'bytes_mismatch': 'quarantine',
    'zip_exec': 'quarantine', 'macro': 'flag', 'encrypted_archive': 'flag',
    'html_smuggling': 'flag', 'disk_image': 'flag', 'uninspectable': 'flag',
    'malware': 'refuse', 'phish': 'flag', 'learned': 'report',
}

REASON = {
    'exec': 'executable attachment', 'double_ext': 'disguised file name',
    'bytes_mismatch': 'executable disguised as a document',
    'zip_exec': 'executable inside an archive', 'macro': 'document with macros',
    'encrypted_archive': 'password-protected archive',
    'html_smuggling': 'HTML file that builds a download',
    'disk_image': 'disk image attachment', 'uninspectable': 'could not inspect',
    'malware': 'malware', 'phish': 'possible phishing', 'learned': 'known malware file',
    'feed': 'report-only signature', 'hold': 'mailbox on hold',
    'store_full': 'quarantine full',
    'feed_unverified': 'report-only signature, other matches not checked',
    'script_hold': 'script-sent mail held',
}

TX_SUBJECT = re.compile(
    r'(invoice|receipt|order\s*#?\s*\d|your .{0,40}order|password reset|reset your password|'
    r'new form submission|\[woocommerce\]|payment confirmation)', re.I)
TX_HEADER = re.compile(r'(whmcs|woocommerce|elementor|wordpress)', re.I)

SMUGGLE_API = re.compile(br'(new\s+Blob\s*\(|createObjectURL\s*\(|msSaveOrOpenBlob|'
                         br'navigator\.msSaveBlob)', re.I)
SMUGGLE_DECODE = re.compile(br'(atob\s*\(|base64ToArrayBuffer|Uint8Array)', re.I)
DATA_URI_DL = re.compile(br'download\s*=\s*["\'][^"\']*["\'][^>]{0,400}href\s*=\s*["\']data:|'
                         br'href\s*=\s*["\']data:[^"\']{0,80};base64,[^>]{0,200}download', re.I)
LONG_B64 = re.compile(br'[A-Za-z0-9+/]{65536,}')


class Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise Timeout()


def clean(v, n=200):
    """A value safe inside ${extract}'s double quotes and an Exim log line."""
    v = '' if v is None else str(v)
    v = re.sub(r'[\x00-\x1f"\\]+', ' ', v)
    return v.strip()[:n]


def ext_of(name):
    name = (name or '').strip().rstrip('. ').lower()
    parts = [p.strip() for p in name.split('.')]
    if len(parts) < 2:
        return '', ''
    last = parts[-1]
    prev = parts[-2] if len(parts) >= 3 else ''
    return last, prev


def name_rules(name):
    """Rules a declared file name triggers on its own."""
    last, prev = ext_of(name)
    out = []
    if last in EXEC_EXT:
        out.append('double_ext' if prev in DOC_EXT else 'exec')
    elif last in MACRO_EXT:
        out.append('macro')
    elif last in DISK_EXT:
        out.append('disk_image')
    return out


def is_ole_macro(data):
    if not data.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        return False
    return ('_VBA_PROJECT'.encode('utf-16-le') in data
            or 'VBA'.encode('utf-16-le') + b'\x00\x00' in data and b'Attribut' in data)


def is_disk_image(data):
    for off in (0x8001, 0x8801, 0x9001):
        if data[off:off + 5] == b'CD001':
            return True
    if data.startswith(b'vhdxfile') or data.startswith(b'conectix'):
        return True
    return len(data) >= 512 and data[-512:-504] == b'conectix'


def html_smuggles(data):
    d = data[:MAX_HTML_SCAN]
    if DATA_URI_DL.search(d):
        return True
    if SMUGGLE_API.search(d) and (SMUGGLE_DECODE.search(d) or LONG_B64.search(d)):
        return True
    return False


def zip_rules(data, depth_name):
    """List a zip's directory (never extract). Returns (rules, note)."""
    if len(data) > MAX_ZIP_BYTES:
        return [], 'archive over 25 MB not listed'
    # Imported here, not at the top: zipfile pulls in bz2, lzma and shutil,
    # and interpreter start-up is most of the latency this adds to SMTP.
    import zipfile
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except Exception:
        return ['uninspectable'], 'archive could not be listed'
    rules = []
    names = set()
    for i, info in enumerate(infos):
        if i >= MAX_ZIP_ENTRIES:
            break
        names.add(info.filename.lower())
        if info.flag_bits & 0x1:
            rules.append('encrypted_archive')
        for r in name_rules(os.path.basename(info.filename)):
            if r in ('exec', 'double_ext'):
                rules.append('zip_exec')
            elif r == 'disk_image':
                rules.append('disk_image')
    if '[content_types].xml' in names:
        # OOXML. Its parts are not attachments; only the macro project counts.
        rules = [r for r in rules if r == 'encrypted_archive']
        if any(n.endswith('vbaproject.bin') for n in names):
            rules.append('macro')
    return rules, ''


def part_rules(name, ctype, data):
    """Every rule one attachment triggers, by declared name and by its bytes."""
    rules = list(name_rules(name))
    last, _ = ext_of(name)
    if data[:2] == b'MZ' and last not in MZ_OK_EXT:
        rules.append('bytes_mismatch')
    elif data[:4] == b'\x7fELF' and last not in ('so', 'bin', ''):
        rules.append('bytes_mismatch')
    elif data[:8] == b'L\x00\x00\x00\x01\x14\x02\x00' and last != 'lnk':
        rules.append('bytes_mismatch')
    if data[:4] == b'PK\x03\x04' or last == 'zip':
        zr, _note = zip_rules(data, name)
        rules.extend(zr)
    if is_ole_macro(data):
        rules.append('macro')
    if last in HTML_EXT or (ctype or '').lower() == 'text/html' and name:
        if html_smuggles(data):
            rules.append('html_smuggling')
    if last not in DISK_EXT and len(data) > 0x8006 and is_disk_image(data):
        rules.append('disk_image')
    # One rule per kind per attachment.
    seen = []
    for r in rules:
        if r not in seen:
            seen.append(r)
    return seen


def clamd_scan(sock_path, path, size_limit):
    """INSTREAM the message to clamd. Returns (state, signature).

    state: ok | found | down | timeout | size | error
    """
    if not sock_path:
        return 'none', ''
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(CLAMD_TIMEOUT)
        s.connect(sock_path)
    except socket.timeout:
        return 'timeout', ''
    except Exception:
        return 'down', ''
    try:
        s.sendall(b'zINSTREAM\0')
        with open(path, 'rb') as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                s.sendall(struct.pack('!L', len(chunk)) + chunk)
        s.sendall(struct.pack('!L', 0))
        buf = b''
        while not buf.endswith(b'\0'):
            got = s.recv(4096)
            if not got:
                break
            buf += got
    except socket.timeout:
        return 'timeout', ''
    except (BrokenPipeError, ConnectionResetError):
        # clamd closes the stream when StreamMaxLength is passed.
        return 'size', ''
    except Exception:
        return 'error', ''
    finally:
        try:
            s.close()
        except Exception:
            pass
    reply = buf.rstrip(b'\0').decode('utf-8', 'replace').strip()
    if reply.endswith('FOUND'):
        sig = reply.split(':', 1)[-1].strip()
        sig = sig[:-len('FOUND')].strip()
        return 'found', sig
    if reply.endswith('OK'):
        return 'ok', ''
    if 'size limit' in reply.lower():
        return 'size', ''
    return 'error', ''


def clamd_allmatch(sock_path, path, scan_dir):
    """Every signature clamd matches in the message. Returns (state, [sigs]).

    INSTREAM stops at the first match. On the test server that was rfxn's
    {HEX}test.test.eicar.1040.UNOFFICIAL, report-only in mail (req 15), so
    EICAR was delivered and ClamAV's own Eicar-Signature was never seen; any
    malware a web-shell feed happens to match first went the same way.
    ALLMATCHSCAN reports every match, but takes a path clamd must open as
    its own user, so a private copy is made in a directory nobody can list.
    state: ok | down | timeout | error
    """
    if not sock_path or not scan_dir or not os.path.isdir(scan_dir):
        return 'error', []
    import shutil
    import tempfile
    d = None
    try:
        d = tempfile.mkdtemp(prefix='m', dir=scan_dir)
        os.chmod(d, 0o711)
        copy = os.path.join(d, 'message.eml')
        shutil.copyfile(path, copy)
        os.chmod(copy, 0o644)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(CLAMD_TIMEOUT)
            s.connect(sock_path)
        except socket.timeout:
            return 'timeout', []
        except Exception:
            return 'down', []
        try:
            s.sendall(b'zALLMATCHSCAN ' + copy.encode('utf-8') + b'\0')
            buf = b''
            while True:
                got = s.recv(4096)
                if not got:
                    break
                buf += got
        except socket.timeout:
            return 'timeout', []
        finally:
            try:
                s.close()
            except Exception:
                pass
        return parse_allmatch(buf)
    except Exception:
        return 'error', []
    finally:
        if d:
            shutil.rmtree(d, ignore_errors=True)


def parse_allmatch(buf):
    """clamd's ALLMATCHSCAN reply: one "path: SIG FOUND" per match."""
    sigs = []
    ok = False
    for line in buf.replace(b'\n', b'\0').split(b'\0'):
        line = line.decode('utf-8', 'replace').strip()
        if not line:
            continue
        if line.endswith('FOUND'):
            sig = line.rsplit(': ', 1)[-1][:-len('FOUND')].strip()
            if sig and sig not in sigs:
                sigs.append(sig)
        elif line.endswith(' OK'):
            ok = True
        else:
            return 'error', []
    if not sigs and not ok:
        return 'error', []
    return 'ok', sigs


def classify_sig(sig, policy):
    """Which rule a clamd signature belongs to: phish, a feed, or malware."""
    low = sig.lower()
    for feed, spec in (policy.get('feeds') or {}).items():
        for p in spec.get('prefixes', []):
            if p and (low.startswith(p) or (p.startswith('*') and p[1:] in low)):
                return 'feed', feed
    if 'phishing' in low:
        return 'phish', ''
    if low.startswith('heuristics.encrypted'):
        return 'encrypted_archive', ''
    if low.startswith('heuristics.ole2.containsmacros'):
        return 'macro', ''
    if (low.startswith('heuristics.limits') or low.startswith('heuristics.structured')
            or low.startswith('heuristics.broken')):
        # About the file's shape, not its intent: a truncated executable in a
        # zip came back Heuristics.Broken.Executable in docker and was refused
        # outright instead of being quarantined by the attachment rule.
        return 'uninspectable', ''
    return 'malware', ''


def load_policy(path):
    try:
        with open(path, 'r') as fh:
            p = json.load(fh)
        return p if isinstance(p, dict) else {}
    except Exception:
        return {}


def load_learned(path):
    try:
        with open(path, 'r') as fh:
            return set(l.strip().lower() for l in fh if len(l.strip()) == 64)
    except Exception:
        return set()


def addr_domain(a):
    a = (a or '').strip().lower()
    return a.rsplit('@', 1)[1] if '@' in a else ''


def decide(args, policy):
    """The whole verdict. Returns a dict the caller prints."""
    t0 = time.time()
    rules_cfg = dict(DEFAULT_RULES)
    rules_cfg.update({k: v for k, v in (policy.get('rules') or {}).items() if v in RANK})
    auth = (args.get('auth') or '').strip().lower()
    # Script mail (SERV-146): PHP mail() and sendmail, from Exim's non-SMTP
    # ACL or Postfix's pickup. Outbound, no mailbox, never held by the
    # mailbox hold, and held only for confirmed malware (see below).
    # One flag for script mail: --origin script (the ACL's) or the older
    # --script 1. SERV-146 and SERV-147 were built with one each; merged,
    # SERV-147's hold never ran and EICAR behind a feed's first match in
    # script mail was delivered (confirmed() read clamd's first signature).
    script = is_script(args)
    direction = 'out' if (auth or script) else 'in'
    php_script = ''
    sender = (args.get('sender') or '').strip().lower()
    allow = policy.get('allow') or {}
    allowed = (sender and sender in [x.lower() for x in allow.get('senders', [])]) or \
              (addr_domain(sender) and addr_domain(sender) in [x.lower() for x in allow.get('domains', [])])
    allow_sha = set(x.lower() for x in allow.get('sha256', []))

    hits = []          # (rule, action, detail)
    cms = 0            # time spent waiting for clamd, logged apart from ours
    atts = []
    scan = 'none'
    sig = ''
    tx = 0
    eml = args.get('eml') or ''
    try:
        size = os.path.getsize(eml)
    except Exception:
        size = -1

    if size < 0:
        scan = 'error'
    elif size > int(policy.get('max_bytes') or MAX_MESSAGE):
        scan = 'size'
    else:
        # -- policy: parse the MIME tree, bounded ----------------------------
        try:
            with open(eml, 'rb') as fh:
                msg = email.message_from_binary_file(fh)
            if script:
                # "1001:mailer.php" from PHP's mail.add_x_header. Names the
                # script only; never the identity (the uid comes from the MTA).
                php_script = clean(str(msg.get('X-PHP-Originating-Script', '')).split(':', 1)[-1], 120)
            if direction == 'out':
                subj = str(msg.get('Subject', ''))
                hdrs = ' '.join(str(msg.get(h, '')) for h in ('X-Mailer', 'X-Generator', 'User-Agent'))
                if TX_SUBJECT.search(subj) or TX_HEADER.search(hdrs):
                    tx = 1
            learned = None
            n = 0
            for part in msg.walk():
                if part.is_multipart():
                    continue
                n += 1
                if n > MAX_PARTS:
                    hits.append(('uninspectable', rules_cfg['uninspectable'], 'over 100 parts'))
                    break
                name = part.get_filename() or ''
                ctype = part.get_content_type() or ''
                if not name and ctype.startswith('text/'):
                    continue
                try:
                    data = part.get_payload(decode=True) or b''
                except Exception:
                    hits.append(('uninspectable', rules_cfg['uninspectable'], clean(name, 60)))
                    continue
                # Imported on first use: loading OpenSSL for hashlib was 14 ms
                # of every message's start-up, and most mail has no attachment.
                import hashlib
                sha = hashlib.sha256(data).hexdigest()
                if name or not ctype.startswith('text/'):
                    atts.append({'name': clean(name, 120), 'type': clean(ctype, 60),
                                 'size': len(data), 'sha256': sha})
                if learned is None:
                    learned = load_learned(policy.get('learned_file') or '')
                if sha in learned:
                    hits.append(('learned', rules_cfg['learned'], sha[:16]))
                if allowed or sha in allow_sha:
                    continue
                for r in part_rules(name, ctype, data):
                    hits.append((r, rules_cfg.get(r, 'flag'), clean(name, 60)))
        except Timeout:
            raise
        except Exception:
            hits.append(('uninspectable', rules_cfg['uninspectable'], 'MIME could not be parsed'))

        # -- engine: ClamAV, fail open ---------------------------------------
        tc = time.time()
        st, sig = clamd_scan(policy.get('clamd_socket') or '', eml, size)
        cms = int((time.time() - tc) * 1000)
        scan = st if st != 'found' else 'ok'
        if st == 'found':
            sigs = [sig]
            if classify_sig(sig, policy)[0] == 'feed':
                # A report-only feed matched first: ask for every match, so a
                # ClamAV signature behind it still decides (see clamd_allmatch).
                ta = time.time()
                ast, more = clamd_allmatch(policy.get('clamd_socket') or '', eml,
                                           policy.get('scan_dir') or '')
                cms += int((time.time() - ta) * 1000)
                if ast == 'ok':
                    sigs += [x for x in more if x not in sigs]
                else:
                    # Not verified, so not called clean or report-only: held
                    # for a human, who can release it from the quarantine.
                    hits.append(('feed_unverified', 'quarantine', clean(sig, 80)))
            for one in sigs:
                kind, feed = classify_sig(one, policy)
                if kind == 'feed':
                    fa = ((policy.get('feeds') or {}).get(feed) or {}).get('mail_action', 'report')
                    hits.append(('feed', fa if fa in RANK else 'report', clean(one, 80)))
                else:
                    hits.append((kind, rules_cfg.get(kind, 'refuse'), clean(one, 80)))

    # -- script mail: held only for CONFIRMED malware (user decision 18 Dec) --
    # PHP mail() is every shop's order mail. A ClamAV official signature or a
    # ServerScrub mail fingerprint holds it; anything else (attachment rules,
    # heuristics, phishing guesses, third-party "UNOFFICIAL" and report-only
    # feed signatures) is delivered with the header and alerted.
    if script:
        def confirmed(h):
            if h[0] == 'learned':
                return True
            # The hit's own signature: with every match listed (SERV-147),
            # clamd's first one can be a feed's while this hit is ClamAV's.
            low = (h[2] or '').lower()
            return h[0] == 'malware' and not low.startswith('heuristics.') and not low.endswith('.unofficial')
        held_any = any(confirmed(h) for h in hits if h[1] != 'off')
        hits = [(h[0], 'quarantine' if confirmed(h) else 'report', h[2]) for h in hits if h[1] != 'off']
        if held_any:
            # Held, not refused: there is no SMTP client to refuse to, and the
            # hold shows the operator which site is sending it.
            hits.append(('script_hold', 'quarantine', ''))

    # -- outbound hold --------------------------------------------------------
    held = set(x.lower() for x in (policy.get('held') or []))
    if direction == 'out' and auth in held:
        hits.append(('hold', 'quarantine', auth))

    # -- resolve --------------------------------------------------------------
    act = 'deliver'
    top = 0
    for rule, action, _d in hits:
        if action == 'off':
            continue
        r = RANK.get(action, 0)
        if r > top:
            top = r
    if top >= RANK['refuse']:
        act = 'refuse'
    elif top == RANK['quarantine']:
        act = 'quarantine'
    elif top == RANK['flag']:
        act = 'flag'
    elif top == RANK['report']:
        act = 'report'

    live = [h for h in hits if h[1] != 'off']
    # Script-sent mail (PHP mail(), Postfix pickup) with malware is held, not
    # refused (SERV-146, user decision 2026-12-18): there is no SMTP client to
    # refuse to, and the hold shows the operator which site is sending it.
    if act == 'quarantine' and policy.get('store_full'):
        act = 'refuse'
        live.append(('store_full', 'refuse', ''))
    # The rule that decided, first.
    live.sort(key=lambda h: -RANK.get(h[1], 0))
    rule = live[0][0] if live else '-'
    detail = live[0][2] if live else ''
    # The signature logged is the one that decided, not merely clamd's first.
    for h in live:
        if h[0] in ('malware', 'phish', 'feed', 'feed_unverified') and h[2] \
                and RANK.get(h[1], 0) == RANK.get(live[0][1], 0):
            sig = h[2]
            break
    reason = REASON.get(rule, rule) if live else ''

    hdr = ''
    pfx = ''
    if script and live:
        hdr = 'script mail: ' + reason + (' (' + detail + ')' if detail else '')
    elif act in ('flag', 'report', 'quarantine') and live:
        if rule == 'feed' or (act == 'report'):
            hdr = 'report-only ' + (detail or reason)
        else:
            hdr = reason + (' (' + detail + ')' if detail else '')
        if act == 'flag':
            if rule == 'phish':
                pfx = policy.get('phish_prefix', '[Possible phishing]')
            else:
                pfx = (policy.get('flag_prefix') or '[Warning: {reason}]').replace('{reason}', reason)

    result = {
        'a': act, 'dir': direction, 'scan': scan, 'rule': rule, 'reason': reason,
        'hdr': clean(hdr, 200), 'pfx': clean(pfx, 80), 'sig': clean(sig, 80), 'tx': tx,
        'size': size, 'atts': atts, 'rules': sorted(set(h[0] for h in live)),
        'ms': int((time.time() - t0) * 1000), 'cms': cms,
        'src': 'script' if script else '', 'script': php_script,
    }
    return result


def is_script(args):
    """Script mail (SERV-146): --origin script, or the older --script 1."""
    return args.get('script') == '1' or args.get('origin') == 'script'


def log_line(args, r):
    line = ('v=1 id={id} a={a} dir={dir} scan={scan} rule={rule} rules={rules} sig={sig} '
            'mbox={mbox} tx={tx} size={size} att={att} ms={ms} cms={cms}').format(
        id=clean(args.get('id'), 40) or '-', a=r['a'], dir=r['dir'], scan=r['scan'],
        rule=r['rule'], rules=','.join(r['rules']) or '-',
        sig=(clean(r['sig'], 80).replace(' ', '_') or '-'),
        mbox=(clean(args.get('auth'), 120).replace(' ', '_') or '-'),
        tx=r['tx'], size=r['size'], att=len(r['atts']), ms=r['ms'], cms=r.get('cms', 0))
    # From args too: when the inspector fails, r is main()'s default and the
    # alert must still say it was script mail and which uid sent it.
    if r.get('src') == 'script' or is_script(args):
        # Who and what sent it, for the alert (SERV-146).
        line += ' src=script uid={uid} script={sc}'.format(
            uid=re.sub(r'[^0-9]', '', str(args.get('uid') or '')) or '-',
            sc=(clean(r.get('script'), 120).replace(' ', '_') or '-'))
    return line


def write_pending(args, r, pending_dir):
    """A note for the root cron, which moves the frozen message to the store."""
    mid = args.get('id') or ''
    # Exim ids, or Postfix queue ids (SERV-144).
    if not (re.match(r'^[A-Za-z0-9]{6}-[A-Za-z0-9]{6,20}-[A-Za-z0-9]{2,6}$', mid)
            or re.match(r'^[A-Za-z0-9]{6,20}$', mid)) or not pending_dir:
        return
    note = {'id': mid, 'ts': int(time.time()), 'dir': r['dir'], 'rule': r['rule'],
            'reason': r['reason'], 'rules': r['rules'], 'sender': clean(args.get('sender'), 200),
            'rcpts': clean(args.get('rcpts'), 2000), 'auth': clean(args.get('auth'), 200),
            'subject': '', 'size': r['size'], 'atts': r['atts'][:MAX_PARTS], 'sig': r['sig'],
            'src': r.get('src', ''), 'uid': re.sub(r'[^0-9]', '', str(args.get('uid') or '')), 'script': r.get('script', '')}
    tmp = os.path.join(pending_dir, '.' + mid + '.tmp')
    try:
        with open(tmp, 'w') as fh:
            json.dump(note, fh)
        os.rename(tmp, os.path.join(pending_dir, mid + '.json'))
    except Exception:
        pass


def parse_argv(argv):
    """--key value pairs. The ACL passes "-" for an empty value (a bounce has
    no sender, inbound mail has no authenticated id), because an empty word
    would shift every argument after it."""
    out = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith('--') and i + 1 < len(argv):
            v = argv[i + 1]
            out[a[2:]] = '' if v == '-' else v
            i += 2
        else:
            i += 1
    return out


def emit(args, r):
    sys.stdout.write('a="{a}" hdr="{hdr}" pfx="{pfx}" log="{log}"\n'.format(
        a=r['a'], hdr=r['hdr'], pfx=r['pfx'], log=clean(log_line(args, r), 900)))


def main(argv):
    args = parse_argv(argv)
    r = {'a': 'deliver', 'dir': 'out' if (args.get('auth') or is_script(args)) else 'in', 'scan': 'error',
         'rule': '-', 'reason': '', 'hdr': '', 'pfx': '', 'sig': '', 'tx': 0,
         'size': -1, 'atts': [], 'rules': [], 'ms': 0}
    try:
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(OVERALL_TIMEOUT)
        policy = load_policy(args.get('policy') or '')
        if policy.get('enabled') is False:
            r['scan'] = 'off'
        else:
            r = decide(args, policy)
            if r['a'] == 'quarantine':
                write_pending(args, r, policy.get('pending_dir') or '')
        signal.alarm(0)
    except Timeout:
        r['scan'] = 'timeout'
        r['a'] = 'deliver'
    except Exception:
        r['a'] = 'deliver'
        r['scan'] = 'error'
    emit(args, r)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        sys.stdout.write('a="deliver" hdr="" pfx="" log="v=1 a=deliver scan=error"\n')
        sys.exit(0)
