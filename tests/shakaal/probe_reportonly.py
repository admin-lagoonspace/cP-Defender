# Shakaal probe: what the monitor's scan() names for doorway pages bundled with code, and whether that name is report-only.
import importlib.util, os, tempfile
s = importlib.util.spec_from_file_location('m', '/opt/serverscrub-src/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
door = b"<html><head><title>Situs Slot Gacor Maxwin Hari Ini</title></head><body><a>Daftar</a> <a>Login</a> slot88 rtp</body></html>\n"
cases = {"explainer.html": b"<html><head><title>Mengenal Modus Judi Online</title></head><body><nav><a>Masuk</a></nav><p>Pelaku memakai istilah gacor, maxwin, scatter hitam dan bocoran RTP untuk menjebak korban.</p></body></html>",
         'news-nav.html': b"<html><head><title>Kominfo Blokir 800 Situs Slot Gacor - Berita Nasional</title></head><body><nav><a>Masuk</a> <a>Daftar</a></nav><p>Situs slot gacor maxwin RTP slot.</p></body></html>",
         'door-flat.php': door + b'<?php ' + b'ev' + b'al(base' + b'64_decode($_POST["p"])); ?>',
         'door-oneliner.php': door + b'<?php @' + b'sys' + b'tem($_REQUEST["c"]); ?>'}
d = tempfile.mkdtemp(prefix='/home/u/public_html/'.replace('/', '_'))
for n, c in cases.items():
    p = os.path.join(d, n); open(p, 'wb').write(c)
    r = m.scan(p)
    print('%-18s %s  report_only=%s' % (n, r, bool(r) and r[0].split('.')[-1] in m.REPORT_ONLY))
# Learned copy in the monitor: learn door-learned bytes via a local learned file.
import json, hashlib
lf = os.path.join(d, 'learned.json'); body = door + b"<?php /* " + b'k' * 300 + b" */ $a='abcdef'; ?>"
json.dump([{'kind': 'exact', 'value': hashlib.sha256(body).hexdigest(), 'from': 'SG.Heur.operator_confirmed', 'source_sha256': 'x'}], open(lf, 'w'))
m.LEARNED_FILE = lf; m.LEARNED_SEED = os.path.join(d, 'none.json'); m._learned['mtime'] = None
p = os.path.join(d, 'door-learned.php'); open(p, 'wb').write(body)
r = m.scan(p); print('%-18s %s  report_only=%s' % ('door-learned.php', r, bool(r) and r[0].split('.')[-1] in m.REPORT_ONLY))
