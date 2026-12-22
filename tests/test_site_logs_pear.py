"""The PEAR-installer write check reads nginx's domain logs too (SERV-185).

3 Dec 2026: "/?+config-create+/<?=...?>+/home/<acct>/public_html/x.php" made
PEAR write a web shell. The monitor ties such a file to the request in the
site's access log. It read Apache's domlogs only, and since 18 Dec 279 of the
386 production sites log only to /var/log/nginx/domains (cPanel ea-nginx):
on those the check never found the request, and the file was judged by its
bytes alone. nginx's line carries an extra trailing field; it must not matter.
"""
import importlib.util
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(HERE), 'backend', 'daemon', 'monitor.py')
fails = 0


def ok(cond, what):
    global fails
    print(('  ok   ' if cond else '  FAIL ') + what)
    if not cond:
        fails += 1


def load(env_dirs):
    if env_dirs is None:
        os.environ.pop('SG_DOMLOG_DIRS', None)
    else:
        os.environ['SG_DOMLOG_DIRS'] = env_dirs
    spec = importlib.util.spec_from_file_location('sg_monitor_pear_nginx_%d' % len(env_dirs or ''), DAEMON)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.account_domains = lambda p: ['shop.test']
    return m


os.environ['SG_ROOT'] = tempfile.mkdtemp()
mon = load(None)
ok('/var/log/nginx/domains' in mon.DOMLOG_DIRS, 'by default the check reads ea-nginx\'s /var/log/nginx/domains')
ok('/usr/local/apache/domlogs' in mon.DOMLOG_DIRS, 'and still Apache\'s domlogs')

apache = tempfile.mkdtemp()
nginx = tempfile.mkdtemp()
mon = load(apache + ':' + nginx)
now = int(time.time())
F = '/home/acct/public_html/wp-content/uploads/x.php'
ATT = '/?+config-create+/%3C?=1;?%3E+/home/acct/public_html/wp-content/uploads/x.php'


def stamp(t):
    return time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(t))


def nginx_line(t, url, status=200):
    # ea-nginx: combined plus a trailing field.
    return '192.0.2.9 - - [%s] "GET %s HTTP/1.1" %d 512 "-" "curl/8" "-"\n' % (stamp(t), url, status)


with open(os.path.join(nginx, 'shop.test-ssl_log'), 'w') as fh:
    fh.write(''.join(nginx_line(now - 20 + i % 10, '/style.css?v=%d' % i) for i in range(500)) + nginx_line(now - 2, ATT))
with open(os.path.join(nginx, 'shop.test-bytes_log'), 'w') as fh:
    fh.write('%d 512 .\n' % now)
ok(mon.pear_written(F, now) == ('pear_installer_write', 'critical'),
   'a PEAR write on a site that logs only to nginx is caught (it was blind there)')
with open(os.path.join(nginx, 'shop.test-ssl_log'), 'w') as fh:
    fh.write(nginx_line(now - 2, ATT, 403))
ok(mon.pear_written(F, now) is None, 'a request nginx refused (403) still wrote nothing')

# One domlogs path linking to the other (cPanel Ubuntu) is read once.
link = apache + '-link'
try:
    os.symlink(apache, link)
    m2 = load(apache + ':' + link + ':' + nginx)
    opened = []
    real_open = open

    def spy(p, *a, **k):
        if str(p).startswith((apache, link)):
            opened.append(p)
        return real_open(p, *a, **k)
    with real_open(os.path.join(apache, 'shop.test'), 'w') as fh:
        fh.write(nginx_line(now - 50, '/'))
    m2.open = spy
    m2.pear_written(F, now)
    ok(len(opened) == 1, 'a linked domlogs folder is read once, not twice')
except (OSError, NotImplementedError):
    print('  NEEDS-LINUX symlinked domlogs de-duplication')

print('%d failed' % fails)
sys.exit(1 if fails else 0)
