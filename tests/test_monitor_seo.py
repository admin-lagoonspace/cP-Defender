"""The real-time monitor catches what the scanner does for the December 2026
spam campaign: one-line command shells, gambling doorway pages and cloaking,
and it reports new Google verification files. Samples are assembled at runtime
so this file is not itself flagged by antivirus.
"""
import os
import sys
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('sg_monitor_seo', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)

OPN = b'<' + b'?php '
REQ = b'$' + b'_RE' + b'QUEST'
P = '/home/acct/public_html/'

ok(mon.heuristic(P + 'a.php', OPN + b'@' + b'sys' + b'tem(' + REQ + b'[c]);') == ('request_to_exec_oneliner', 'critical'),
   'one-line command shell is caught in real time')
spam = (b'<html><head><title>DEWI11 - Rekomendasi Hiburan Slot Online Gacor Pilihan Terbaik 2026</title>'
        b'</head><body>DAFTAR AKUN LOGIN</body></html>')
ok(mon.heuristic(P + 'events.php', spam) == ('seo_gambling_doorway', 'medium'), 'gambling doorway page is caught')
ok(mon.heuristic(P + 'p.html', b'<html><head><title>Freight Forwarding | AJN Logistics</title></head></html>') is None,
   'legitimate SEO title is left alone')
ok(mon.heuristic(P + 'p.html', b'<html><head><title>Visiting Bandar Seri Begawan</title></head></html>') is None,
   'a page about Brunei is left alone')
cloak = (OPN + b"if (preg_match('/google" + b"bot/i', $" + b"_SERVER['HTTP_USER_AGENT'])) { echo "
         + b'file_get' + b"_contents('https://spam.example/x'); }")
ok(mon.heuristic(P + 'index.php', cloak) == ('seo_cloaking', 'medium'), 'cloaking is caught')
ok(mon.interesting(P + 'service/x/index.html'), 'HTML pages are opened')
ok(not mon.interesting(P + 'wp-content/cache/page_enhanced/x/_index.html'), 'page caches are not')
ok(bool(mon.sentinel(P + 'google9f36808e9fb31ed2.html')), 'a new Google verification file is reported')
ok(not mon.sentinel(P + 'google-analytics.html'), 'an ordinary page with google in its name is not')
ok(mon.REPORT_ONLY == {'seo_gambling_doorway', 'seo_gambling_stuffed', 'seo_gambling_hidden_links', 'eval_decoded_payload'}, 'monitor: the SEO content rules are report-only')
src = open(DAEMON).read()
ok("if t.split('.')[-1] in REPORT_ONLY:" in src and src.index("if t.split('.')[-1] in REPORT_ONLY:") < src.index('    apply_policy(conn, path, tid, sev)'),
   'monitor: report-only findings return before the policy is applied')
# A back-door stand-in written to disk: on Windows the antivirus takes the
# file away before the monitor reads it, and scan() answers None. That is the
# host, not the monitor (it passes on Linux), and the policy is never to touch
# the antivirus and never to write such samples to a Windows disk -- so here it
# is deferred, as t_hostile_skip() does in PHP. Inert: the encoded text is
# "echo 1;"; the heuristic sees only the doorway, the eval_base64 pattern
# must still win.
bd = OPN + b'ev' + b'al(base' + b'64_decode("ZWNobyAxOw=="));'
ok(mon.heuristic(P + 'shielded.php', spam + b'\n' + bd) == ('seo_gambling_doorway', 'medium'),
   'the heuristic alone sees only the doorway, so the pattern pass must find the backdoor')
if os.name == 'nt':
    print('NEEDS-LINUX monitor: a backdoor appended to a gambling page: a back-door stand-in is written only on Linux')
else:
    import tempfile as _t
    fpath = os.path.join(_t.mkdtemp(), 'shielded.php')
    open(fpath, 'wb').write(spam + b'\n' + bd)
    r = mon.scan(fpath)
    ok(r is not None and r[0] != 'SG.WP.seo_gambling_doorway', 'monitor: a backdoor appended to a gambling page is not hidden by it (%r)' % (r,))
ok(mon.heuristic(P + 'x.php', spam + b'\n' + cloak) == ('seo_cloaking', 'medium'), 'monitor: at equal severity the acting rule wins')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
