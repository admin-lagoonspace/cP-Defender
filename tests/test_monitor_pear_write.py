"""The monitor ties a new PHP file to the PEAR request that wrote it.

3 Dec 2026: "/?+config-create+/<?=...?>+/home/<acct>/public_html/x.php" made
PHP's PEAR installer write a web shell at the path named in the request. The
monitor judged the new file by its bytes alone. It now also reads the tail of
the account's Apache domain logs: a request naming PEAR's config-create and
this file's path, not refused (not 403), logged within 5 seconds before the
file appeared, makes the file critical (pear_installer_write, quarantined
with a copy kept). A refused request, another file's path, or a request long
before do not. Bounded: the last 256 KB of at most 4 logs per domain, 20
domains, and only for a file written in the last minute.
"""
import os
import sys
import time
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


logs = tempfile.mkdtemp()
os.environ['SG_ROOT'] = tempfile.mkdtemp()
os.environ['SG_DOMLOG_DIRS'] = logs
spec = importlib.util.spec_from_file_location('sg_monitor_pear', DAEMON)
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
mon.account_domains = lambda p: ['example.test']

F = '/home/acct/public_html/wp-content/uploads/x.php'
now = int(time.time())


def stamp(t):
    return time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(t))


def log(lines, name='example.test'):
    with open(os.path.join(logs, name), 'w') as fh:
        fh.write(''.join(lines))


def line(t, url, status=200):
    return '192.0.2.9 - - [%s] "GET %s HTTP/1.1" %d 512 "-" "curl/8"\n' % (stamp(t), url, status)


ATT = '/?+config-create+/%3C?=1;?%3E+/home/acct/public_html/wp-content/uploads/x.php'
noise = [line(now - 30 + i % 20, '/wp-content/themes/a/style.css?ver=%d' % i) for i in range(2000)]
log(noise + [line(now - 2, ATT)])
ok(mon.pear_written(F, now) == ('pear_installer_write', 'critical'),
   'a file that appears 2 s after a PEAR config-create naming its path is the attack')
log(noise + [line(now - 2, ATT, 403)])
ok(mon.pear_written(F, now) is None, 'a request the WAF refused (403) wrote nothing')
log(noise + [line(now - 40, ATT)])
ok(mon.pear_written(F, now) is None, 'a request 40 s before is not the writer')
log(noise + [line(now - 2, ATT.replace('x.php', 'y.php'))])
ok(mon.pear_written(F, now) is None, "a request naming another file is not this file's writer")
log(noise + [line(now - 2, '/?s=config-create+help')])
ok(mon.pear_written(F, now) is None, 'a search for the word is not PEAR')
os.remove(os.path.join(logs, 'example.test'))
log([line(now - 1, ATT.replace('%3C', '%253C'))], 'example.test-ssl_log')
ok(mon.pear_written(F, now) == ('pear_installer_write', 'critical'), 'the SSL log is read too, and a doubly encoded request is decoded')
os.makedirs(os.path.join(logs, 'acct'))
os.rename(os.path.join(logs, 'example.test-ssl_log'), os.path.join(logs, 'acct', 'example.test'))
ok(mon.pear_written(F, now) == ('pear_installer_write', 'critical'), "and cPanel's per-user log folder")
ok(mon.pear_written(F, now + 600) is None, 'a file older than a minute is not tied to a request by time')
ok(mon.pear_written('/home/acct/public_html/x.css', now) is None, 'only PHP files are checked')

src = open(DAEMON).read()
body = src[src.index('def scan(path, max_size=None):'):src.index('def handle(conn, path')]
ok('pear_written(path' in body and body.index('pear_written(path') < body.index('# Conjunction rules first'),
   'scan() asks before the content rules, so a PEAR config file that looks harmless is still caught')
php = open(os.path.join(os.path.dirname(HERE), 'backend', 'lib', 'Heuristics.php')).read()
q = php[php.index('public const QUARANTINE_ONLY'):]
ok("'pear_installer_write'" in q[:q.index('];')], 'it is quarantined with a copy kept, never deleted')
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
