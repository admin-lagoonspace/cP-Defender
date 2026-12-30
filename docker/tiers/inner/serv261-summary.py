#!/usr/bin/env python3
"""SERV-261 smoke, inside a standalone install: ask the REAL root helper for
protection/summary, signed with the install's own session key, and run the
real PHP router behind it. Prints one RESULT line per check."""
import base64, hashlib, hmac, importlib.util, json, shutil, sys, time

ROOT = sys.argv[1] if len(sys.argv) > 1 else '/usr/local/serverscrub'
USER = sys.argv[2] if len(sys.argv) > 2 else 'owner'
spec = importlib.util.spec_from_file_location('h', ROOT + '/backend/daemon/panel_helper.py')
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
h.SG_ROOT = ROOT
key = h.session_key()


def token(sub, role='admin'):
    hd = base64.b64encode(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode()).decode()
    pl = base64.b64encode(json.dumps({'sub': sub, 'role': role, 'iat': int(time.time()),
                                      'exp': int(time.time()) + 3600}).encode()).decode()
    sig = base64.b64encode(hmac.new(key, (hd + '.' + pl).encode(), hashlib.sha256).digest()).decode()
    return hd + '.' + pl + '.' + sig


def ask(route):
    req = {'v': 1, 'op': 'api', 'client_ip': '203.0.113.7', 'token': token(USER),
           'method': 'GET', 'route': route, 'query': {}, 'body': ''}
    try:
        checked = h.validate(req)
    except h.Refused as e:
        return getattr(e, 'code', 0), 'refused by the helper: %s' % e
    return h.run_php(shutil.which('php'), checked, timeout=120)


code, body = ask('protection/summary')
print('RESULT summary_status=%s' % code)
try:
    j = json.loads(body)
except Exception:
    j = {}
layers = (j.get('data') or {}).get('layers') if isinstance(j, dict) else None
print('RESULT summary_success=%s' % (j.get('success') is True if isinstance(j, dict) else False))
print('RESULT summary_layers=%d' % (len(layers) if isinstance(layers, list) else -1))
print('RESULT summary_body=%s' % body[:160].replace('\n', ' '))
code2, _ = ask('dashboard/stats')
print('RESULT dashboard_status=%s' % code2)
