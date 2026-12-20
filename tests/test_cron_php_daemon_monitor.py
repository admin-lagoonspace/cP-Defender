"""The monitor mirrors CronDaemon.php (SERV-126, prod 18 Dec 2026).

A hidden hex-named PHP daemon, restarted every minute by a user crontab, ran
in one account and sat dormant in another with no record in ServerScrub. The
monitor must open the extension-less hex file, judge the shape, report the
crontab line and the detached process, and say "not checked" when it cannot
read the spool or /proc. Inert stand-ins only.
"""
import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon'))
import monitor as m

fails = 0
def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1

hexn = '.' + ('3fa94c0d1e7b' * 4)[:41]
daemon = (b"<?php $k='pcntl_fork posix_setsid proc_open shell_exec'; $p='" + b'QUJD' * 32000 + b"';")
ok(m.CRON_HEXDOT.match(hexn), 'the hidden hex name is recognised')
ok(m.interesting('/home/acct/' + hexn), 'an extension-less hex dotfile is opened, as the scanner does')
ok(m.cron_daemon_shape(daemon), 'the family shape')
ok(not m.cron_daemon_shape(daemon.replace(b'posix_setsid', b'posix_getpid')), 'no setsid: not the shape')
ok('cron_php_daemon' in m.PREVENT_RULES and 'cron_php_daemon_cron' in m.PREVENT_REPORT, 'the daemon file is acted on; the crontab line only reported')

root = tempfile.mkdtemp()
os.makedirs(root + '/var/spool/cron'); os.makedirs(root + '/proc/77')
with open(root + '/var/spool/cron/acct', 'w') as f:
    f.write("* * * * * /usr/local/bin/php '/home/acct/%s'\n*/5 * * * * php /home/acct/public_html/wp-cron.php\n" % hexn)
with open(root + '/proc/77/cmdline', 'wb') as f:
    f.write(b'/usr/local/bin/php\0/tmp/' + hexn.encode() + b'\0')
with open(root + '/proc/77/stat', 'wb') as f:
    f.write(b'77 (php) S 1 77 77')
got = m.cron_daemon_sweep(root)
kinds = [k for k, _ in got]
ok(kinds.count('cron_php_daemon_cron') == 1, 'the family crontab line, and not wp-cron: %r' % got)
ok(kinds.count('cron_php_daemon_process') == 1, 'the detached php process: %r' % got)
ok('not_checked' not in kinds, 'everything was readable')
# Shakaal 26 (18 Dec 2026): a daemon in /dev/shm was invisible.
os.makedirs(root + '/proc/78')
with open(root + '/proc/78/cmdline', 'wb') as f:
    f.write(b'php\0/dev/shm/' + hexn.encode() + b'\0')
with open(root + '/proc/78/stat', 'wb') as f:
    f.write(b'78 (php) S 1 78 78')
ok([k for k, _ in m.cron_daemon_sweep(root)].count('cron_php_daemon_process') == 2, 'a daemon running from /dev/shm is reported too')
# Shakaal 27: a relative crontab path.
with open(root + '/var/spool/cron/acct', 'w') as f:
    f.write('* * * * * cd ~/.cache && php %s >/dev/null 2>&1\n' % hexn)
ok(any('cd ~/.cache' in w for k, w in m.cron_daemon_sweep(root) if k == 'cron_php_daemon_cron'), 'a relative crontab path is reported')
ok(m.cron_daemon_sweep(root + '/missing') == [], 'no spool and no /proc at all: nothing to find')
bad = tempfile.mkdtemp()
for d in ('/var/spool', '/'):
    os.makedirs(bad + d, exist_ok=True)
open(bad + '/var/spool/cron', 'w').close()
open(bad + '/proc', 'w').close()
got = m.cron_daemon_sweep(bad)
ok(sorted(k for k, _ in got) == ['not_checked', 'not_checked'], 'a spool and /proc that cannot be listed are "not checked", never clean: %r' % got)

p = os.path.join(root, hexn)
with open(p, 'wb') as f:
    f.write(daemon)
r = m.scan(p)
ok(r is not None and r[0] == 'SG.WP.cron_php_daemon', 'the monitor names the daemon file: %r' % (r,))
# Shakaal 59 / SERV-165: renamed PHP processes, decided as CronDaemon::renamedSuspect() does.
rs = m.cron_renamed_suspect
ok(rs(1000, '/', '/usr/local/bin/php'), 'an account\'s renamed PHP daemon that chdir\'d to / is the family')
ok(rs(0, '/home/acct/.cache (deleted)', '/usr/local/bin/php'), 'root, working folder gone: the family')
ok(rs(0, '/tmp/x', '/usr/local/bin/php'), 'root, working in /tmp: the family')
ok(rs(0, '/', '/dev/shm/php'), 'a PHP binary copied to a tmpfs: the family')
ok(not rs(0, '/usr/local/jetapps/var/run/jetbackup5', '/usr/local/jetapps/usr/bin/php83'), 'JetBackup-like (root, its own folder, packaged php83) is not')
ok(not rs(0, '/', '/usr/local/jetapps/usr/bin/php83'), 'nor the same daemon working in /')
sys.exit(1 if fails else 0)
