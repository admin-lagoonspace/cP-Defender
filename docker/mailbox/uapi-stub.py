#!/usr/bin/env python3
"""A stand-in for cPanel's uapi binary, for the SERV-194 lock test ONLY.

Answers the three Email functions ServerScrub calls with the response shape
cPanel documents (api.docs.cpanel.net, Email::list_pops_with_disk,
suspend_login, suspend_outgoing): top-level apiversion/func/module/result,
result.data rows with integer suspended_* fields and a "Main Account" row.
suspend_login really refuses sign-in, by putting the mailbox on the Dovecot
deny list this container's Dovecot reads, so the test can observe the effect.

It is NOT cPanel. What it proves is ServerScrub's side: the real exec, the
JSON it parses, the read-back and the kick. Whether cPanel itself behaves as
documented is for a real cPanel host.
"""
import json, os, sys

STATE = '/var/lib/uapi-stub/state.json'
DENY = '/etc/serverscrub/mailbox-locked'

args = sys.argv[1:]
user = next((a.split('=', 1)[1] for a in args if a.startswith('--user=')), '')
pos = [a for a in args if not a.startswith('--')]
module, func = (pos + ['', ''])[:2]
kv = dict(a.split('=', 1) for a in pos[2:] if '=' in a)

os.makedirs(os.path.dirname(STATE), exist_ok=True)
try:
    st = json.load(open(STATE))
except Exception:
    st = {}

def out(data, status=1, errors=None):
    print(json.dumps({'apiversion': 3, 'func': func, 'module': module,
                      'result': {'status': status, 'data': data, 'errors': errors,
                                 'messages': None, 'warnings': None, 'metadata': {}}}))

def boxes():
    home = '/home/' + user
    for dom in sorted(os.listdir(home + '/etc')) if os.path.isdir(home + '/etc') else []:
        pw = '%s/etc/%s/passwd' % (home, dom)
        if os.path.isfile(pw):
            for line in open(pw):
                local = line.split(':', 1)[0].strip()
                if local:
                    yield local + '@' + dom, local, dom

def deny(mb, on):
    have = [l.strip() for l in open(DENY)] if os.path.exists(DENY) else []
    have = [l for l in have if l and l != mb]
    if on:
        have.append(mb)
    open(DENY, 'w').write('\n'.join(have) + '\n')

if module != 'Email':
    out(None, 0, ['unknown module']); sys.exit(0)
if func == 'list_pops_with_disk':
    rows = [{'email': 'Main Account', 'login': user, 'user': user, 'domain': '',
             'suspended_login': 0, 'suspended_incoming': 0, 'suspended_outgoing': 0, 'mtime': 0}]
    for mb, local, dom in boxes():
        if kv.get('domain') and kv['domain'] != dom: continue
        if kv.get('email') and kv['email'] not in (local, mb): continue
        s = st.get(mb, {})
        rows.append({'email': mb, 'login': mb, 'user': local, 'domain': dom,
                     'suspended_login': int(s.get('login', 0)), 'suspended_incoming': 0,
                     'suspended_outgoing': int(s.get('outgoing', 0)), 'mtime': 0})
    out(rows); sys.exit(0)
fn = {'suspend_login': ('login', 1), 'unsuspend_login': ('login', 0),
      'suspend_outgoing': ('outgoing', 1), 'unsuspend_outgoing': ('outgoing', 0)}
if func in fn:
    mb = kv.get('email', '')
    if mb not in [b[0] for b in boxes()]:
        out(None, 0, ['The account %s does not exist.' % mb]); sys.exit(0)
    k, v = fn[func]
    st.setdefault(mb, {})[k] = v
    if k == 'login':
        deny(mb, v == 1)
    json.dump(st, open(STATE, 'w'))
    out(None); sys.exit(0)
out(None, 0, ['unknown function']); sys.exit(0)
