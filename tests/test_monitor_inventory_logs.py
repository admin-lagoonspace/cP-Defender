"""The monitor finds an account's site logs without cPanel (SERV-138).

The PEAR installer check ties a new PHP file to the request that wrote it by
reading the account's domain logs, and looked only in cPanel's domlogs. On a
server without cPanel it read nothing. It now also reads each site's own log
from the site inventory's cache (database/site-inventory.json, SERV-137).
"""
import os, sys, json, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon'))
import monitor as m

fails = 0
def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1

d = tempfile.mkdtemp()
inv = os.path.join(d, 'site-inventory.json')
m.SITE_INVENTORY = inv
ok(m.inventory_logs('acct') == [], 'no inventory yet: no logs, and no error')

with open(inv, 'w') as f:
    json.dump({'sites': [
        {'owner': 'acct', 'domain': 'shop.example', 'log': '/srv/logs/shop-access.log'},
        {'owner': 'acct', 'domain': 'www.shop.example', 'log': '/srv/logs/shop-access.log'},
        {'owner': 'other', 'domain': 'b.example', 'log': '/srv/logs/b.log'},
        {'owner': 'acct', 'domain': 'rel.example', 'log': 'logs/rel.log'},
        {'owner': 'server', 'domain': '(default)', 'log': None},
    ]}, f)
ok(m.inventory_logs('acct') == ['/srv/logs/shop-access.log'],
   "the account's own site log, once, and never another account's or a relative path: %r" % m.inventory_logs('acct'))
ok(m.inventory_logs('nobody') == [], 'an account with no sites has no logs')

time.sleep(1.1)
with open(inv, 'w') as f:
    f.write('{not json')
ok(m.inventory_logs('acct') == [], 'a broken cache is read as no logs, not a crash')

src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'daemon', 'monitor.py')).read()
body = src[src.index('def pear_written'):src.index('\ndef ', src.index('def pear_written') + 10)]
ok('inventory_logs(user)' in body, "pear_written reads the account's site logs from the inventory")

sys.exit(1 if fails else 0)
