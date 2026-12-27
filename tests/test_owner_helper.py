#!/usr/bin/env python3
"""The root helper keeps site owners to owner/ (SERV-142).

Site owners on a plain Linux server sign in to the standalone panel with a
login the administrator made. The spec puts the line between them and the
rest of the server in the root helper, on every request, not in the page.
Before this, the helper knew one kind of session -- the administrator's --
and any session it could verify opened every module.

What would be a breach, and is tried here:
  - an owner session reaching any administrator module (scanner, settings,
    owners, auth) -- it must be refused before PHP runs;
  - an owner session with an id segment or the sign-in routes;
  - an administrator session reaching owner/, which is not one of its modules;
  - a session signed with neither key, or an owner-key session that does not
    say it is an owner's;
  - extra fields in the owner sign-in or set-password body.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, 'backend', 'daemon', 'panel_helper.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_panel_helper_owner', SRC)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
h.guard_path = lambda p, create=False: None

ADMIN = b'0123456789abcdef' * 4
OWNER = b'fedcba9876543210' * 4


def token(payload, key):
    """Made as Auth::generateToken / OwnerLogins::issue make them."""
    hd = base64.b64encode(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode()).decode()
    payload = dict(payload, iat=int(time.time()), exp=int(time.time()) + 3600)
    pl = base64.b64encode(json.dumps(payload).encode()).decode()
    sig = base64.b64encode(hmac.new(key, (hd + '.' + pl).encode(), hashlib.sha256).digest()).decode()
    return hd + '.' + pl + '.' + sig


OWN = token({'kind': 'owner', 'sub': 'carol', 'sys': 'carol', 'lid': 1, 'ver': 1}, OWNER)
ADM = token({'sub': 'admin', 'role': 'root'}, ADMIN)


def api(tok, route, method='GET', body=''):
    return {'v': 1, 'op': 'api', 'client_ip': '203.0.113.7', 'token': tok,
            'method': method, 'route': route, 'query': {}, 'body': body}


def check(req):
    return h.validate(req, key=ADMIN, owner_key=OWNER)


def refused(req, why, code=None):
    try:
        check(req)
    except h.Refused as e:
        ok(code is None or e.code == code, 'refused: %s [%d: %s]' % (why, e.code, e))
        return
    ok(False, 'refused: %s -- it was ACCEPTED, and would have run as root' % why)


# ── An owner session: owner/ and nothing else ────────────────────────────────
for route in ('owner/page', 'owner/me'):
    ok(check(api(OWN, route))['route'] == route, 'an owner session reaches %s' % route)
ok(check(api(OWN, 'owner/restore', 'POST', '{"id": 5}'))['body'] == '{"id": 5}', 'and may ask to restore by id')
for route in ('scanner/threats', 'settings/index', 'owners/list', 'owners/create', 'auth/me', 'quarantine/index',
              'license/activate', 'update/start'):
    refused(api(OWN, route), 'AN OWNER SESSION NEVER REACHES %s' % route, 403)
refused(api(OWN, 'owner/page/7'), 'an owner route takes no id segment')
refused(api(OWN, 'owner/login', 'POST'), 'the sign-in comes as its own operation, not with a session')
refused(api(OWN, 'owner/set-password', 'POST'), 'nor does the set-password link')

# ── An administrator's session does not open owner/ ──────────────────────────
refused(api(ADM, 'owner/page'), 'an administrator session is not an owner session', 404)
ok(check(api(ADM, 'owners/list'))['route'] == 'owners/list', 'the administrator manages logins under owners/')

# ── Sessions signed with neither key, or not saying they are an owner's ──────
refused(api(token({'kind': 'owner', 'sub': 'x', 'sys': 'x'}, b'1' * 64), 'owner/page'), 'a session signed with another key', 401)
refused(api(token({'sub': 'admin', 'role': 'root'}, OWNER), 'scanner/threats'),
        'AN OWNER-KEY SESSION WITHOUT kind=owner opens nothing (an admin payload signed with the owner key)', 401)
refused(api(token({'sub': 'admin', 'role': 'root', 'kind': 'owner'}, OWNER), 'settings/index'),
        'an owner-key session claiming root is still an owner', 403)
try:
    h.validate(api(OWN, 'owner/page'), key=ADMIN, owner_key=None)
    no_key = False
except h.Refused as e:
    no_key = e.code == 401
ok(no_key or h.owner_session_key('/nonexistent-root') is None, 'with no owner key on the server no owner session is valid')
ok(h.owner_session_key('/nonexistent-root') is None, 'a missing owner key file is None, never an empty key')

# ── The two operations without a session ─────────────────────────────────────
lg = {'v': 1, 'op': 'owner_login', 'client_ip': '198.51.100.4', 'body': '{"username":"carol","password":"pw-for-carol-123"}'}
got = check(lg)
ok(got['route'] == 'owner/login' and got['token'] == '' and got['method'] == 'POST', 'the owner sign-in becomes owner/login, with no session')
refused(dict(lg, body='{"username":"carol","password":"x","role":"root"}'), 'an owner sign-in with an extra field')
refused(dict(lg, body='{"username":"carol"}'), 'an owner sign-in without a password')
refused(dict(lg, token=OWN), 'an owner sign-in carrying a token field')
sp = {'v': 1, 'op': 'owner_setpw', 'client_ip': '198.51.100.4', 'body': json.dumps({'token': 'a' * 64, 'password': 'p' * 12})}
ok(check(sp)['route'] == 'owner/set-password', 'a set-password link becomes owner/set-password')
refused(dict(sp, body=json.dumps({'token': 'a' * 64, 'password': 'p' * 12, 'id': 1})), 'a set-password with an extra field')

# ── The web side sends them as those operations ──────────────────────────────
wspec = importlib.util.spec_from_file_location('sg_panel_web_owner', os.path.join(REPO, 'backend', 'daemon', 'panel_web.py'))
w = importlib.util.module_from_spec(wspec)
wspec.loader.exec_module(w)
r = w.helper_request('POST', '/backend/api/index.php?r=owner/login', {}, b'{"username":"a","password":"b"}', '198.51.100.4')
ok(r['op'] == 'owner_login' and 'token' not in r, 'panel_web sends owner/login as the owner_login operation')
r = w.helper_request('POST', '/backend/api/index.php?r=owner/set-password', {}, b'{}', '198.51.100.4')
ok(r['op'] == 'owner_setpw', 'and owner/set-password as owner_setpw')
r = w.helper_request('GET', '/backend/api/index.php?r=owner/page', {'authorization': 'Bearer ' + OWN}, b'', '198.51.100.4')
ok(r['op'] == 'api' and r['token'] == OWN, 'other owner routes go as api, with the owner session')

print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
