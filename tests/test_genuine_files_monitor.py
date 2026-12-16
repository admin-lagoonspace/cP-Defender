#!/usr/bin/env python3
"""The monitor knows a product's own file by its bytes, as the scan does.

4.40.3 quarantined cPanel WP Toolkit's own mu-plugin
(wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php) on six sites as
auth_cookie_in_dropin, and WPForms' uploads/wpforms/cache/index.php on four
as php_in_uploads. The first fix (0ce964b) excused them by folder and by
shape; Shakaal showed a login back door in the WP Toolkit folder only
reported, and upload shells written as header(...) passing as the stub. Now
the list (GenuineFiles) pins each by sha256 and place, and 4.40.3's learned
fingerprints of them no longer match. The real WP Toolkit file is not public:
a stand-in is pinned in a test list.
"""
import hashlib
import importlib.util
import json
import os
import sys
import tempfile

if importlib.util.find_spec('pwd') is None:
    print('NEEDS-LINUX needs Linux: run in the Docker step')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TMP = tempfile.mkdtemp()
os.environ.setdefault('SG_ROOT', TMP)
WPTK = (b"<?php\nnamespace WpToolkit\\Login;\n\nclass LoginProcessor\n{\n    public function process($token)\n    {\n"
        b"        $userId = $this->validateToken($token);\n        if (!$userId) { return false; }\n"
        b"        wp_set_current_user($userId);\n        wp_set_auth_cookie($userId);\n        wp_safe_redirect(admin_url());\n        return true;\n    }\n}\n")
STUB = b"<?php\nheader( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n"
with open(os.path.join(REPO, 'backend', 'data', 'withdrawn-false-positives.json'), encoding='utf-8') as f:
    LIST = json.load(f)
LIST['auth_cookie_in_dropin'] = {'files': [{'sha256': hashlib.sha256(WPTK).hexdigest(), 'exempt': 'report',
                                            'place': '#/wp-content/mu-plugins/wp-toolkit/#', 'why': 'stand-in'}]}
os.environ['SG_WITHDRAWN_FP_FILE'] = os.path.join(TMP, 'withdrawn.json')
with open(os.environ['SG_WITHDRAWN_FP_FILE'], 'w', encoding='utf-8') as f:
    json.dump(LIST, f)

spec = importlib.util.spec_from_file_location('sg_monitor_genuine', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    return path


W = TMP + '/home/a/public_html/wp-content/'
ok(mon.heuristic(W + 'uploads/wpforms/cache/index.php', STUB) is None,
   "WPForms' stub, byte for byte, is not a finding in the monitor")
ok((mon.heuristic(W + 'uploads/other/index.php', STUB) or (None,))[0] == 'php_in_uploads',
   'the same bytes outside the WPForms folder are judged as any upload')
for what, c in [('header() of a backtick command', b"<?php header(`{$_GET['c']}`); exit;\n"),
                ('http_response_code() of an include', b"<?php http_response_code(include($_FILES['f']['tmp_name']));\n"),
                ('header() of assert()', b"<?php header(assert($_REQUEST['c']));\n")]:
    ok(mon.heuristic(W + 'uploads/wpforms/cache/index.php', c) is not None,
       '%s at the stub\'s place is found, as 4.40.3 found it' % what)

# judge() as the monitor calls it, with the database and the policy stood in.
import sqlite3
called = []
mon.db_threat = lambda conn, path, t, sev: 7
mon.db_event = lambda *a, **k: None
mon._seen_before = lambda path: False
mon.apply_policy = lambda conn, path, tid, sev: called.append(path)
mon.prevent_flush = lambda conn: None
conn = sqlite3.connect(':memory:')
conn.execute('CREATE TABLE threats (id INTEGER PRIMARY KEY, action_taken TEXT)')
conn.execute('INSERT INTO threats (id) VALUES (7)')
tk = put(W + 'mu-plugins/wp-toolkit/Login/LoginProcessor.php', WPTK)
for name in ('SG.WP.auth_cookie_in_dropin', 'SG.Learned.exact.SG.WP.auth_cookie_in_dropin'):
    mon.judge(conn, tk, (name, 'critical'))
    ok(called == [], "the monitor does not hand WP Toolkit's sign-in to the policy as %s" % name)
ok((conn.execute('SELECT action_taken FROM threats WHERE id=7').fetchone()[0] or '').startswith(mon.FLAGGED_ONLY),
   'and records it as report only, so contain-active leaves it too')
door = put(W + 'mu-plugins/wp-toolkit/Login/Auth.php',
           b"<?php if (isset($_GET['wptk']) && $_GET['wptk']==='s3cr3t') { wp_set_current_user(1); wp_set_auth_cookie(1); exit; }\n")
mon.judge(conn, door, ('SG.WP.auth_cookie_in_dropin', 'critical'))
ok(called == [door], 'a login back door in the WP Toolkit folder still goes to the policy (the folder excuses nothing)')
elsewhere = put(W + 'mu-plugins/evil-login.php', WPTK)
mon.judge(conn, elsewhere, ('SG.WP.auth_cookie_in_dropin', 'critical'))
ok(called == [door, elsewhere], 'the same bytes as a mu-plugin elsewhere still go to the policy')

# What 4.40.3 learned from the file no longer matches it.
learned = os.path.join(TMP, 'learned.json')
with open(learned, 'w', encoding='utf-8') as f:
    json.dump([{'kind': 'exact', 'value': hashlib.sha256(WPTK).hexdigest(), 'from': 'SG.WP.auth_cookie_in_dropin',
                'source_sha256': hashlib.sha256(WPTK).hexdigest()}], f)
os.utime(learned, (1000, 1000))
mon.LEARNED_FILE = learned
ok(mon.learned_match(WPTK) is None, "a fingerprint learned from WP Toolkit's sign-in does not match it")
ok(mon.learned_exact(WPTK) is None, 'nor as an exact match')
other = WPTK.replace(b'admin_url()', b'home_url()')
with open(learned, 'w', encoding='utf-8') as f:
    json.dump([{'kind': 'exact', 'value': hashlib.sha256(other).hexdigest(), 'from': 'SG.WP.x',
                'source_sha256': hashlib.sha256(other).hexdigest()}], f)
os.utime(learned, (2000, 2000))
ok(mon.learned_match(other) is not None, 'a learned fingerprint of anything else still matches')
sys.exit(1 if _failed else 0)
