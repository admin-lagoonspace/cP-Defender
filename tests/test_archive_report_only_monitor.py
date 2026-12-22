"""The live monitor never moves an archive, whichever rule hit (SERV-56).

It normally asks the PHP policy (tests/test_archive_report_only.php). When that
cannot be reached it acts by itself, and until 4.42.3 that fallback moved any
file, a customer's backup included.
"""
import importlib.util
import os
import re
import sqlite3
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


tmp = tempfile.mkdtemp(prefix='sgarch-')
os.environ['SG_ROOT'] = tmp
spec = importlib.util.spec_from_file_location('sg_mon_arch', os.path.join(REPO, 'backend', 'daemon', 'monitor.py'))
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
mon._php_binary = lambda: None      # the policy cannot be reached: the fallback

c = sqlite3.connect(':memory:')
c.row_factory = sqlite3.Row
c.execute('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)')
c.executemany('INSERT INTO settings VALUES (?,?)',
              [('quarantine_dir', os.path.join(tmp, 'q')), ('auto_quarantine', '1'), ('auto_prevent', '1')])
c.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, file_path TEXT, threat_name TEXT, status TEXT, action_taken TEXT, "
          "detail TEXT, resolved_at INTEGER, quarantined_at INTEGER, quarantine_path TEXT, quarantine_expires_at INTEGER, "
          "quarantine_state TEXT, quarantine_note TEXT)")
tid = [0]


def put(rel, rule, data=b'PK\x03\x04 inert'):
    p = os.path.join(tmp, 'site', *rel.split('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as fh:
        fh.write(data)
    tid[0] += 1
    c.execute("INSERT INTO threats (id, file_path, threat_name, status) VALUES (?,?,?,'active')", (tid[0], p, rule))
    c.commit()
    return p, tid[0]


for rel in ('backup-12.20.2026_03-00-00_acct.tar.gz', 'jetbackup/download_acct_1.tar.gz', 'jetbackup/db.sql.gz',
            'public_html/kit.zip', 'backups/site.tar.gz.1', 'backups/site.zip.bak', 'ai1wm-backups/site.wpress'):
    for rule in ('SG.WP.vault_kit_snapshot', 'SG.WP.webshell_kit', '{HEX}php.cmdshell.UNOFFICIAL'):
        p, i = put(rel, rule)
        act = mon.apply_policy(c, p, i, 'critical')
        r = c.execute('SELECT * FROM threats WHERE id=?', (i,)).fetchone()
        ok(act == 'flagged' and os.path.isfile(p) and r['status'] == 'active'
           and r['action_taken'] == 'flagged: report only' and str(r['detail']).startswith('Reported, not moved'),
           '%s by %s: reported, not moved, and the finding says so (%s)' % (rel, rule, act))
        ok(mon.quarantine(c, p, i) is False and os.path.isfile(p), rel + ': nor by the move itself')

p, i = put('public_html/shell.php', 'SG.WP.webshell_kit', b"<?php echo 'inert';")
ok(mon.archive_left(c, p, i) is False, 'a script is not an archive: acted on as before')
p, i = put('public_html/logo.zip', 'SG.WP.webshell_kit', b"\n<?php echo 'inert';")
ok(mon.archive_left(c, p, i) is False, 'nor is a PHP script with an archive\'s name')

php = open(os.path.join(REPO, 'backend', 'lib', 'Scanner.php'), encoding='utf-8').read()
want = re.search(r"ARCHIVE_RX = '/(.+)\$/iD';", php).group(1)
ok(mon._ARCHIVE.pattern == want + r'\Z', 'the monitor and the scanner agree on what an archive is')

print('%d failed' % fails)
sys.exit(1 if fails else 0)
