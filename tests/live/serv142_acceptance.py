#!/usr/bin/env python3
"""SERV-142 acceptance driver (testlinux). Runs its own panel helper on its own
socket and SG_ROOT; talks to it exactly as panel_web does. Python 3.6."""
import hashlib, json, os, pwd, shutil, subprocess, sys, time

A = sys.argv[1]
SOCK = A + '/helper.sock'
sys.path.insert(0, A + '/backend/daemon')
import panel_web as w  # noqa: E402

fails = 0


def ok(c, what):
    global fails
    fails += 0 if c else 1
    print(('PASS ' if c else 'FAIL ') + what)


def php(code):
    c = "define('SG_API', true); require '%s/backend/config/config.php'; foreach (['Database','Auth','OwnerLogins'] as $l) require_once '%s/backend/lib/' . $l . '.php'; %s" % (A, A, code)
    return subprocess.run(['php', '-r', c], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout.strip()


def ask(method, route, token='', body=None):
    hdr = {'authorization': 'Bearer ' + token} if token else {}
    raw = b'' if body is None else json.dumps(body).encode()
    req = w.helper_request(method, '/backend/api/index.php?r=' + route, hdr, raw, '198.51.100.9')
    code, text = w.call_helper(req, SOCK, timeout=60)
    try:
        return code, json.loads(text)
    except ValueError:
        return code, {'raw': text[:200]}


env = dict(os.environ, SG_ROOT=A)
hp = subprocess.Popen(['python3', '-I', '-S', '-B', A + '/backend/daemon/panel_helper.py', '--php', '/usr/bin/php',
                       '--socket', SOCK, '--user', 'nobody'], env=env, stdout=open(A + '/helper.log', 'w'), stderr=subprocess.STDOUT)
try:
    for _ in range(100):
        if os.path.exists(SOCK):
            break
        time.sleep(0.1)
    php("Database::get(); echo 'db';")
    admin = php("echo Auth::generateToken('admin', 'root');")
    subprocess.run(['chpasswd'], input='sgo142a:Linux-Pw-142-xyz\n', universal_newlines=True, check=True)

    # quarantined files, one each
    ids = {}
    for u in ('sgo142a', 'sgo142b'):
        data = b'<?php /* inert test fixture for ' + u.encode() + b' */'
        q = '%s/quarantine/%s.php_q' % (A, u)
        with open(q, 'wb') as fh:
            fh.write(data)
        pw = pwd.getpwnam(u)
        path = '/home/%s/public_html/evil142.php' % u
        if os.path.exists(path):
            os.unlink(path)
        ids[u] = int(php("echo Database::insert('threats', ['file_path' => '%s', 'threat_name' => 'Test.Fixture', 'status' => 'quarantined',"
                         " 'detected_at' => time(), 'quarantine_path' => '%s', 'quarantine_hash' => '%s', 'hash' => '%s', 'orig_uid' => %d, 'orig_gid' => %d, 'cpanel_user' => '%s']);"
                         % (path, q, hashlib.sha256(data).hexdigest(), hashlib.sha256(data).hexdigest(), pw.pw_uid, pw.pw_gid, u)))

    c, r = ask('POST', 'owners/create', admin, {'username': 'alice142', 'system_user': 'sgo142a', 'password': 'Alice-panel-pw-1'})
    ok(c == 200 and r.get('success'), 'admin creates a login for sgo142a (%s %s)' % (c, r.get('error', '')))
    c, r = ask('POST', 'owners/create', admin, {'username': 'bob142', 'system_user': 'sgo142b', 'password': ''})
    link = r.get('link', '')
    ok(c == 200 and len(link) == 64, 'admin creates a login for sgo142b with a one-time link')
    c, r = ask('POST', 'owners/create', admin, {'username': 'rooty', 'system_user': 'root', 'password': 'whatever-long-1'})
    ok(c == 400, 'a login mapped to root is refused (%s)' % c)

    c, r = ask('POST', 'owner/login', '', {'username': 'alice142', 'password': 'Linux-Pw-142-xyz'})
    ok(c == 401, "SGO142A'S LINUX PASSWORD IS REFUSED at the owner login (%s)" % c)
    c, r = ask('POST', 'owner/login', '', {'username': 'sgo142a', 'password': 'Linux-Pw-142-xyz'})
    ok(c == 401, 'also under the system user name itself (%s)' % c)
    c, r = ask('POST', 'owner/login', '', {'username': 'alice142', 'password': 'Alice-panel-pw-1'})
    ta = r.get('token', '')
    ok(c == 200 and ta, 'alice142 signs in with the password the admin set (%s)' % c)
    c, r = ask('POST', 'owner/set-password', '', {'token': link, 'password': 'Bob-chosen-pw-22'})
    tb = r.get('token', '')
    ok(c == 200 and tb, 'bob142 sets his password with the link and is signed in (%s)' % c)
    c, r = ask('POST', 'owner/set-password', '', {'token': link, 'password': 'Bob-chosen-pw-33'})
    ok(c == 401, 'the link does not work twice (%s)' % c)

    c, r = ask('GET', 'owner/page', ta)
    d = r.get('data') or {}
    doms = sorted(s['domain'] for s in (d.get('sites') or []))
    ok(c == 200 and doms == ['a142.test', 'shop142.test'], 'alice sees her two nginx sites, not bob\'s or the server\'s: %s (%s)' % (doms, c))
    fa = [f['id'] for f in d.get('findings', [])]
    ok(ids['sgo142a'] in fa and ids['sgo142b'] not in fa, 'alice sees her finding and not bob\'s')
    ok('mail' in d and (d['mail'].get('counted') or d['mail'].get('why')), 'mail: counted, or the reason it is not: %s' % (d.get('mail', {}).get('why') or 'counted'))
    c, r = ask('GET', 'owner/page', tb)
    db = r.get('data') or {}
    ok(sorted(s['domain'] for s in (db.get('sites') or [])) == ['b142.test'], 'bob sees only b142.test')
    ok([f['id'] for f in db.get('findings', [])] == [ids['sgo142b']], 'and only his finding')

    c, r = ask('POST', 'owner/restore', ta, {'id': ids['sgo142b']})
    ok(c == 403, "A CRAFTED RESTORE OF BOB'S FILE BY ALICE: 403 from the helper's PHP (%s)" % c)
    ok(not os.path.exists('/home/sgo142b/public_html/evil142.php'), "and bob's file is not put back")
    c, r = ask('POST', 'owner/restore', ta, {'id': ids['sgo142a']})
    p = '/home/sgo142a/public_html/evil142.php'
    ok(c == 200 and os.path.exists(p), 'alice restores her own file (%s %s)' % (c, r.get('error', '')))
    if os.path.exists(p):
        ok(os.stat(p).st_uid == pwd.getpwnam('sgo142a').pw_uid, 'owned by sgo142a again')

    for route in ('scanner/threats', 'settings/index', 'owners/list', 'auth/me'):
        c, r = ask('GET', route, ta)
        ok(c in (401, 403), 'an owner session never reaches %s (%s)' % (route, c))
    c, r = ask('GET', 'owner/page', admin)
    ok(c in (401, 404), 'an admin session is not an owner session (%s)' % c)
    c, r = ask('GET', 'owners/list', admin)
    names = sorted(l['username'] for l in (r.get('data') or {}).get('logins', []))
    ok(c == 200 and names == ['alice142', 'bob142'], 'admin sees both logins: %s' % names)
    ok(all('hash' not in k for l in (r.get('data') or {}).get('logins', []) for k in l if k != 'has_password'), 'no hash leaves the server')

    # inventory unavailable
    os.rename(A + '/fake/etc/nginx/nginx.conf', A + '/fake/etc/nginx/nginx.conf.off')
    try:
        os.unlink(A + '/database/site-inventory.json')
    except OSError:
        pass
    c, r = ask('GET', 'owner/page', ta)
    d = r.get('data') or {}
    ok(d.get('sites') is None and 'could not be listed' in d.get('sites_error', ''), 'no web server config: "your sites could not be listed": %s' % d.get('sites_error', '')[:90])
    os.rename(A + '/fake/etc/nginx/nginx.conf.off', A + '/fake/etc/nginx/nginx.conf')

    # disable one login, then switch everything off
    lid = [l['id'] for l in (ask('GET', 'owners/list', admin)[1].get('data') or {}).get('logins', []) if l['username'] == 'bob142'][0]
    ask('POST', 'owners/disable', admin, {'id': lid})
    ok(ask('GET', 'owner/page', tb)[0] == 401, 'a disabled login\'s session ends at once')
    ask('POST', 'owners/settings', admin, {'enabled': False})
    ok(ask('POST', 'owner/login', '', {'username': 'alice142', 'password': 'Alice-panel-pw-1'})[0] == 403, 'SIGN-IN OFF: the owner login is refused')
    ok(ask('GET', 'owner/page', ta)[0] == 403, 'and alice\'s open session too')
    c, r = ask('POST', 'owners/delete', admin, {'id': lid})
    ok(c == 200 and php("echo Database::fetchOne('SELECT COUNT(*) n FROM threats WHERE id=%d')['n'];" % ids['sgo142b']) == '1', 'deleting bob142 keeps his finding')
finally:
    hp.terminate()
    hp.wait(5)
print('%d failure(s)' % fails)
sys.exit(1 if fails else 0)
