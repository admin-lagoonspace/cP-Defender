"""The monitor never flags JetBackup or other hosting daemons (TrustedSoftware).

Prod, 18 Dec 2026: JetBackup 5's daemon (root, title "jetbackup5d-main",
exe /usr/local/jetapps/var/lib/php83/bin/php) was reported as the hidden PHP
cron daemon; its backup jobs run as "jetbackup5d-backup Account <user>" in
that account's home. The user: JetBackup's files are never flagged. The
monitor mirrors TrustedSoftware.php: never recorded, never moved, never a
process finding -- except a package file changed from its package, which is
reported and left. Trust is never borrowed by a JetBackup-looking name or
folder (Shakaal 62): only files a JetBackup package owns and that verify,
root processes on such a binary, and folders JetBackup's API lists.
Shakaal's renamed-daemon variants still fire.
"""
import os, sys, sqlite3, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon'))
import monitor as m

fails = 0
def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1

J = '/usr/local/jetapps/var/lib/php83/bin/php'
changed = []
def fake_run(argv):
    if argv[:2] == ['rpm', '-qf']:
        own = {J: 'jetphp83', '/usr/local/jetapps/usr/bin/rsync': 'jetbackup5-cpanel',
               '/usr/local/jetapps/usr/bin/jetbackup5d': 'jetbackup5-cpanel',
               '/usr/lib/systemd/system/jetbackup5d.service': 'jetbackup5-cpanel',
               '/usr/local/cpanel/cpsrvd': 'cpanel'}
        return (0, own[argv[4]] + '\n') if argv[4] in own else (1, '')
    if argv[:2] == ['rpm', '-V']:
        return (1 if changed else 0), '\n'.join('S.5....T.    ' + p for p in changed)
    return 127, ''
m._trusted_run = fake_run
def fresh():
    m._trusted.update({'owner': {}, 'pkg': {}, 'pkg_at': 0, 'at': 0.0, 'dirs': []})

conn = sqlite3.connect(':memory:')
conn.row_factory = sqlite3.Row
conn.execute('CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT)')
conn.execute('CREATE TABLE threats(id INTEGER PRIMARY KEY, file_path TEXT, threat_name TEXT, threat_type TEXT,'
             ' severity TEXT, status TEXT, hash TEXT, size INTEGER, detected_at INTEGER)')
conn.execute('INSERT INTO settings VALUES(?,?)', (m.TRUSTED_CACHE_KEY, '{"ts": 1, "dirs": ["/backup/jb"]}'))
conn.commit()

# ---- files ---------------------------------------------------------------------
fresh()
for p in (J, '/usr/lib/systemd/system/jetbackup5d.service',
          '/backup/jb/acct/files/wp-login.php', '/usr/local/jetapps/../jetapps/usr/bin/rsync'):
    ok(m.trusted_silent(conn, p), 'JetBackup file is trusted: ' + p)
    ok(m.db_threat(conn, p, 'SG.WP.cron_php_daemon', 'critical') == 0, 'and never recorded: ' + p)
    ok(m.quarantine(conn, p, 1) is False, 'and never moved: ' + p)
ok(conn.execute('SELECT COUNT(*) FROM threats').fetchone()[0] == 0, 'NO JETBACKUP FILE BECAME A FINDING IN THE MONITOR')
for p in ('/home/acct/public_html/wp-login.php', '/home/acct/usr/local/jetapps/x.php', '/usr/local/jetapps-evil/x.php',
          '/tmp/backup/jb/x.php', '/backup/jbx/x.php',
          '/usr/local/jetapps/var/shell.php', '/usr/local/jetapps/etc/jetbackup5/config.inc', '/etc/cron.d/jetbackup-miner',
          '/usr/local/bin/jetbackupx', '/usr/local/cpanel/whostmgr/docroot/cgi/addons/jetbackup5/x.php',
          '/usr/local/cpanel/cpsrvd'):
    ok(m.trusted_covers(conn, p) is None, "NOT JETBACKUP'S OWN, NOT TRUSTED: " + p)
changed[:] = ['/usr/local/jetapps/usr/bin/jetbackup5d']
fresh()
ok(not m.trusted_silent(conn, '/usr/local/jetapps/usr/bin/jetbackup5d'),
   'A JETBACKUP PACKAGE FILE CHANGED FROM ITS PACKAGE IS REPORTED')
ok(m.quarantine(conn, '/usr/local/jetapps/usr/bin/jetbackup5d', 2) is False, 'and still never moved')
changed[:] = []
fresh()

# ---- processes -------------------------------------------------------------------
def rep(uid, cwd, exe, title='jetbackup5d-main'):
    """As the sweep decides a renamed PHP process: JetBackup's own first, then the family's signs."""
    return not m.cron_jetbackup_process(uid, cwd, exe, title) and m.cron_renamed_suspect(uid, cwd, exe)


ok(not rep(0, '/', J), 'jetbackup5d-main (root, packaged php83, cwd /) is not the daemon')
ok(not rep(0, '/home/acct', J, 'jetbackup5d-backup Account acct'), 'a JetBackup backup job working in an account home is not the daemon')
for why, args in (('Shakaal: an account, chdir /', (1000, '/', '/usr/local/bin/php')),
                  ('Shakaal: folder deleted', (1000, '/home/acct/.cache (deleted)', '/usr/local/bin/php')),
                  ('an account running JetBackup\'s php83', (1000, '/home/acct', J)),
                  ('root, JetBackup\'s php83 deleted, in a home', (0, '/home/acct', J + ' (deleted)')),
                  ('root, JetBackup\'s php83, folder deleted', (0, '/home/acct/.cache (deleted)', J)),
                  ('root, unpackaged php under jetapps', (0, '/home/acct', '/usr/local/jetapps/usr/bin/php')),
                  ('root, JetBackup\'s php83 under a kworker title', (0, '/home/acct', J, 'kworker/u8:2'))):
    ok(rep(*args), 'THE HIDDEN PHP DAEMON IS STILL REPORTED: ' + why)
changed[:] = [J]
fresh()
ok(rep(0, '/home/acct', J), 'THE HIDDEN PHP DAEMON IS STILL REPORTED: root, php83 changed from its package')
changed[:] = []
fresh()

root = tempfile.mkdtemp()
os.makedirs(root + '/var/spool/cron')
with open(root + '/var/spool/cron/root', 'w') as f:
    f.write('0 1 * * * /usr/local/cpanel/scripts/upcp --cron\n'
            '*/5 * * * * /usr/local/jetapps/usr/bin/jetbackup5 --cron >/dev/null 2>&1\n'
            '0 6 * * * /usr/local/sbin/csf --update\n'
            '*/30 * * * * /usr/local/cpanel/3rdparty/bin/php /usr/local/cpanel/whostmgr/docroot/cgi/softaculous/cron.php\n')
with open(root + '/var/spool/cron/acct', 'w') as f:
    f.write('*/5 * * * * /usr/local/bin/php /home/acct/public_html/wp-cron.php\n')
HOSTING = [
    ('jetbackup5d-main', [b'jetbackup5d-main'], 1, 0, J, '/'),
    ('jetbackup5d-backup', [b'jetbackup5d-backup Account acct'], 1, 0, J, '/home/acct'),
    ('cpsrvd', [b'cpsrvd (SSL) - waiting for connections'], 1, 0, '/usr/local/cpanel/cpsrvd', '/'),
    ('queueprocd', [b'queueprocd - wait to process a task'], 1, 0, '/usr/local/cpanel/3rdparty/perl/536/bin/perl', '/'),
    ('lfd', [b'lfd - sleeping'], 1, 0, '/usr/bin/perl', '/'),
    ('ai-bolit', [b'/opt/alt/php-internal/usr/bin/php', b'/opt/ai-bolit/ai-bolit-hoster.php'], 1, 0, '/opt/alt/php-internal/usr/bin/php', '/'),
    ('lsphp', [b'lsphp:/home/acct/public_html/index.php'], 1, 1000, '/opt/alt/php81/usr/bin/lsphp', '/home/acct/public_html'),
    ('php-fpm pool', [b'php-fpm: pool acct_com'], 900, 1000, '/opt/cpanel/ea-php82/root/usr/sbin/php-fpm', '/'),
    ('mariadbd', [b'/usr/sbin/mariadbd'], 1, 27, '/usr/sbin/mariadbd', '/var/lib/mysql'),
    ('exim', [b'/usr/sbin/exim', b'-bd', b'-q1h'], 1, 47, '/usr/sbin/exim', '/var/spool/exim'),
]
linux = True
for i, (_, argv, ppid, uid, exe, cwd) in enumerate(HOSTING):
    d = root + '/proc/%d' % (7100 + i)
    os.makedirs(d)
    with open(d + '/cmdline', 'wb') as f:
        f.write(b'\0'.join(argv) + b'\0')
    with open(d + '/stat', 'wb') as f:
        f.write(('%d (x) S %d %d' % (7100 + i, ppid, 7100 + i)).encode())
    with open(d + '/status', 'wb') as f:
        f.write(('Uid:\t%d\t%d\t%d\t%d\n' % (uid, uid, uid, uid)).encode())
    try:
        os.symlink(exe, d + '/exe')
        os.symlink(cwd, d + '/cwd')
    except (OSError, NotImplementedError):
        linux = False
got = m.cron_daemon_sweep(root)
if linux:
    ok(got == [], 'NO HOSTING DAEMON OR CRON LINE IS REPORTED BY THE MONITOR: %r' % got)
else:
    print('NEEDS-LINUX symlinks for /proc fixtures; the process sweep did not run')
    ok([k for k, _ in got if k == 'cron_php_daemon_cron'] == [], 'no hosting cron line is reported: %r' % got)

ok(not hasattr(m, 'trusted_cron_line'), 'no cron line is trusted for naming JetBackup (Shakaal 62)')
# Beside the hidden hex file: a home folder holding it (Shakaal 62).
hx = tempfile.mkdtemp()
home = hx + '/home/acct/.cache'
os.makedirs(home)
open(home + '/' + '.' + ('3fa94c0d1e7b' * 4)[:41], 'w').close()
m.CRON_PLACE_DIR_SAVE = m.CRON_PLACE_DIR
m.CRON_PLACE_DIR = __import__('re').compile(r'^' + __import__('re').escape(hx) + r'/home/[^/]+(?:/.*)?$')
ok(rep(0, home, J), 'THE HIDDEN PHP DAEMON IS STILL REPORTED: root, JetBackup\'s php83, beside the hex file')
m.CRON_PLACE_DIR = m.CRON_PLACE_DIR_SAVE

print('%d failed' % fails)
sys.exit(1 if fails else 0)
