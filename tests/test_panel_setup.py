#!/usr/bin/env python3
"""Moving an existing standalone panel off root must not lock its owner out.

4.40.3 and earlier ran the standalone panel as root, as
`php -S 0.0.0.0:31150 standalone-router.php`. 4.41.0 replaces it with
panel_web.py as serverscrub-web plus a root helper behind a local socket,
installed by backend/daemon/panel_setup.py from install.sh --register-only
(every update). What can go wrong there, and what these pin:

  * the owner reaches the panel at http://IP:31150 today. If the move also
    narrowed it to 127.0.0.1 he would be locked out by an update he did not
    watch -- automatic updates are on by default. The move keeps the reach;
  * an update started from the panel runs inside serverscrub-web.service
    (Updater.php starts it with setsid, which leaves the cgroup), so
    restarting that service killed the update half-way. The move then waits
    in its own systemd unit for the update to finish, and does nothing at all
    if the update failed or rolled back;
  * if the new panel does not answer within 10 s, or answers as root, the old
    service file is put back and started, and the reason recorded;
  * the web user cannot read the database, the session key or the quarantine.
"""
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, 'backend', 'daemon', 'panel_setup.py')
_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


spec = importlib.util.spec_from_file_location('sg_panel_setup', SRC)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

OLD_UNIT = open(os.path.join(REPO, 'tests', 'fixtures', 'serverscrub-web-4.40.3.service'), encoding='utf-8').read()

# ── 1. The reach is kept ──────────────────────────────────────────────────────
ok(s.is_legacy_unit(OLD_UNIT), 'the 4.40.3 service file is recognised as the old root panel')
c = s.initial_config(OLD_UNIT)
ok(c['bind'] == '0.0.0.0' and c['port'] == 31150 and '0.0.0.0/0' in c['allow_from'] and c['hosts'] == [],
   'a panel that answered on every address keeps answering there after the move: the owner is not locked out')
c = s.initial_config(OLD_UNIT.replace('0.0.0.0:31150', '127.0.0.1:31150'))
ok(c['bind'] == '127.0.0.1' and c['allow_from'] == [], 'a panel already on 127.0.0.1 stays there')
c = s.initial_config(OLD_UNIT.replace('0.0.0.0:31150', '0.0.0.0:31999'))
ok(c['port'] == 31999, 'a changed port is kept')
c = s.initial_config('')
ok(c['bind'] == '127.0.0.1' and c['allow_from'] == [] and c['tls'] is None,
   'a new install answers on this server only (spec R1.1), reached by SSH tunnel')
ok(not s.is_legacy_unit(s.web_unit('/usr/bin/python3')), 'a 4.41 service file is not mistaken for the old one')

# ── 2. The new services ───────────────────────────────────────────────────────
wu = s.web_unit('/usr/bin/python3')
hu = s.helper_unit('/usr/bin/python3', '/usr/bin/php', '/usr/local/serverscrub')
ok('User=serverscrub-web' in wu and 'User=root' not in wu, 'the web service runs as serverscrub-web, never root')
ok('NoNewPrivileges=yes' in wu and 'CapabilityBoundingSet=\n' in wu,
   'the web process can never regain privileges (NoNewPrivileges, no capabilities)')
ok('ProtectHome=yes' in wu and 'ProtectSystem=strict' in wu, 'the web process sees no home folder and writes nowhere')
ok('php -S' not in wu and '/usr/local/lib/serverscrub-panel/panel_web.py' in wu
   and 'SG_ROOT=/usr/local/lib/serverscrub-panel' in wu,
   'the web service runs its copy outside the install directory, which update.sh makes root:nobody 0750 '
   'after install.sh has run')
ok('KillMode=process' in hu, 'restarting the helper (every update does) does not kill the scans and updates it started')
ok('sh -c' not in wu + hu and 'bash' not in wu + hu, 'no shell in either service')
ok('--php /usr/bin/php' in hu and '-I -S -B' in hu, 'the helper is told which PHP; Python runs isolated')

if s.pwd is None or not hasattr(os, 'geteuid') or os.geteuid() != 0:
    print('NEEDS-LINUX the move itself writes root-owned files: run in the Docker step')
    print('%d failure(s)' % _failed)
    sys.exit(1 if _failed else 0)

# ── 3. The move, with systemd simulated ───────────────────────────────────────
tmp = tempfile.mkdtemp(prefix='sg-setup-')
units = os.path.join(tmp, 'units')
conf = os.path.join(tmp, 'conf')
root = os.path.join(tmp, 'root')
for d in (units, conf, os.path.join(root, 'logs'), os.path.join(root, 'database')):
    os.makedirs(d)
s.SG_ROOT = root
s.WEB_UNIT = os.path.join(units, 'serverscrub-web.service')
s.HELPER_UNIT = os.path.join(units, 'serverscrub-helper.service')
s.CONF_DIR = conf
s.CONFIG = conf + '/web.json'
s.SETUP = conf + '/setup.json'
s.PREV_UNIT = conf + '/serverscrub-web.service.prev'
ran = []
s.run = lambda argv, timeout=60: (ran.append(argv) or (0, ''))
s.has_systemd = lambda: True


def fresh(old=OLD_UNIT):
    del ran[:]
    for f in (s.WEB_UNIT, s.HELPER_UNIT, s.PREV_UNIT, os.path.join(root, 'logs', 'panel-switch.json')):
        if os.path.exists(f):
            os.unlink(f)
    if old:
        with open(s.WEB_UNIT, 'w') as fh:
            fh.write(old)


def last_record():
    with open(os.path.join(root, 'logs', 'panel-switch.json')) as fh:
        return json.load(fh)


pw = s.pwd.getpwuid(0)
cfg = s.initial_config(OLD_UNIT)

fresh()
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': 'the panel did not answer within 10 seconds'
ok(s.switch_systemd(cfg, '/usr/bin/python3', '/usr/bin/php', pw) is False, 'a new panel that does not answer is a failed move')
ok(open(s.WEB_UNIT).read() == OLD_UNIT, 'the old service file is back, so the owner still has a panel')
ok(['systemctl', 'restart', 'serverscrub-web'] == ran[-1], 'and the old panel was started again, last')
ok(['systemctl', 'disable', 'serverscrub-helper'] in ran, 'the helper it had added is switched off again')
ok(last_record()['result'] == 'rolled_back' and 'did not answer' in last_record()['detail'],
   'the reason is recorded in logs/panel-switch.json')

fresh()
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': 'the web panel answered, but as root'
s.switch_systemd(cfg, '/usr/bin/python3', '/usr/bin/php', pw)
ok(open(s.WEB_UNIT).read() == OLD_UNIT and last_record()['result'] == 'rolled_back',
   'a panel that answers as root counts as failed too')

fresh()
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': None
ok(s.switch_systemd(cfg, '/usr/bin/python3', '/usr/bin/php', pw) is True, 'a panel that answers, not as root, is a move')
ok('User=serverscrub-web' in open(s.WEB_UNIT).read() and os.path.exists(s.HELPER_UNIT),
   'the new web and helper services are in place')
# Superseded 2026-12-15 (Shakaal 4, blocker): the old root unit used to be
# kept here "for a way back", and a later failed move put it back on 0.0.0.0.
ok(not os.path.exists(s.PREV_UNIT), 'once the move has worked, the old root unit is no longer kept')
ok(ran.index(['systemctl', 'restart', 'serverscrub-helper']) < ran.index(['systemctl', 'restart', 'serverscrub-web']),
   'the helper is started before the web process that needs it')
ok(last_record()['result'] == 'ok', 'the move is recorded as done')

fresh(old='')
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': 'the panel did not answer within 10 seconds'
s.switch_systemd(s.initial_config(''), '/usr/bin/python3', '/usr/bin/php', pw)
ok(last_record()['result'] == 'failed' and 'no previous panel service' in last_record()['detail'],
   'a new install that fails says so, rather than claiming a way back it does not have')

# ── 3b. Shakaal 4, 2026-12-15: a failed move must never open the panel wider ──
# After `panel close` (127.0.0.1) a later update whose new panel failed its
# 10 s check put the saved 4.40 unit back: root PHP on 0.0.0.0, while
# `panel status` said "this server only". The old unit is a way back from
# the FIRST move only; once the panel has moved it is never brought back.
fresh()
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': None
s.switch_systemd(cfg, '/usr/bin/python3', '/usr/bin/php', pw)
ok(not os.path.exists(s.PREV_UNIT), 'after a move that worked, the old root unit is not kept as a way back')
moved = open(s.WEB_UNIT).read()
with open(s.PREV_UNIT, 'w') as fh:          # as a 73391bb install left it
    fh.write(OLD_UNIT)
del ran[:]
s.answers = lambda cfg, seconds=10, unit='serverscrub-web': 'the panel did not answer within 10 seconds'
s.switch_systemd(dict(s.LOOPBACK_ONLY), '/usr/bin/python3', '/usr/bin/php', pw)
ok('php -S' not in open(s.WEB_UNIT).read() and 'User=serverscrub-web' in open(s.WEB_UNIT).read(),
   'a failed later move leaves the non-root unit in place: root PHP on 0.0.0.0 never comes back')
ok(last_record()['result'] == 'failed' and 'not put back' in last_record()['detail'],
   'and the record says the old panel was deliberately not put back')

said = []
s_say = s.say
s.say = lambda m: said.append(m)
legacy_l = [('0.0.0.0:31150', 'root', 'php')]
s.describe(dict(s.LOOPBACK_ONLY), OLD_UNIT, legacy_l)
txt = '\n'.join(said)
ok('this server only' not in txt and 'every address' in txt and 'root' in txt,
   'status tells the truth when the old root panel is what listens: %r' % txt[:160])
del said[:]
s.describe(dict(s.LOOPBACK_ONLY), moved, [('127.0.0.1:31150', 'serverscrub-web', 'python3')])
txt = '\n'.join(said)
ok('this server only' in txt and 'serverscrub-web' in txt, 'and when the moved panel listens on 127.0.0.1')
del said[:]
s.describe(dict(s.LOOPBACK_ONLY), moved, [])
ok('nothing' in '\n'.join(said).lower(), 'and says so when nothing listens on the port')
del said[:]
s.describe(dict(s.LOOPBACK_ONLY), moved, None)
ok('could not be checked' in '\n'.join(said), 'and when it cannot tell what listens, it says that instead of a reach')
s.say = s_say

# ── 4. An update started from the old panel ───────────────────────────────────
deferred = []
switched = []
s.defer_switch = lambda py: deferred.append(py) or True
real_switch = s.switch
s.switch = lambda after_update=False: switched.append(after_update) or 0
s.ensure_user = lambda: pw
s.python_bin = lambda: '/usr/bin/python3'
s.lock_private = lambda root=None: []
s.readable_by = lambda path, pw: False
s.sync_web_files = lambda gid, src_root=None, dest=None: None   # section 6 tests the copy itself
fresh()
s.in_web_service = lambda: True
s.install(sys.executable)
ok(deferred and not switched, 'inside the old panel\'s service the move is handed to its own unit, not done in place')
ok(not any(a[:2] == ['systemctl', 'restart'] for a in ran), 'nothing is restarted under the running update')
ok(json.load(open(s.CONFIG))['bind'] == '0.0.0.0', 'the kept reach is written before the move is scheduled')
del deferred[:]
os.unlink(s.CONFIG)
fresh()
s.in_web_service = lambda: False
s.install(sys.executable)
ok(switched and not deferred, 'from a terminal or cron the move happens at once')
said = []
s.say = lambda m: said.append(m)
os.unlink(s.CONFIG)
fresh(old='')
s.switch = lambda after_update=False: 1
s.install(sys.executable)
ok(not any('this server only' in m for m in said), 'a failed install does not claim where the panel answers')
fresh()
del said[:]
ok(s.cmd_open(['--from', '198.51.100.7']) != 0 and any('switch' in m for m in said),
   'panel open refuses while the old root panel still runs, instead of changing settings it does not read')
s.say = s_say
s.switch = real_switch

state_dir = os.path.join(tmp, 'state')
os.makedirs(state_dir)
os.environ['SG_STATE_DIR'] = state_dir
s.switch_systemd = lambda *a: switched.append('moved') or True
for st, moves in (('success', True), ('failed', False), ('rolled_back', False)):
    with open(os.path.join(state_dir, 'update-state.json'), 'w') as fh:
        json.dump({'status': st}, fh)
    del switched[:]
    s.switch(after_update=True)
    ok(('moved' in switched) == moves,
       'after an update that ended "%s" the panel %s' % (st, 'moves' if moves else 'is left as it was'))

# ── 5. What the web user may read ─────────────────────────────────────────────
real = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real)
lr = os.path.join(tmp, 'lr')
for d in ('database', 'quarantine', 'logs'):
    os.makedirs(os.path.join(lr, d))
    os.chmod(os.path.join(lr, d), 0o755)
with open(os.path.join(lr, 'database', 'session.key'), 'w') as fh:
    fh.write('k')
os.chmod(os.path.join(lr, 'database', 'session.key'), 0o644)
os.chmod(lr, 0o755)
os.chmod(tmp, 0o755)
nobody = real.pwd.getpwnam('nobody')
ok(real.readable_by(os.path.join(lr, 'database', 'session.key'), nobody),
   'the check sees a world-readable key in an open folder as readable (it can fail)')
changed = real.lock_private(lr)
ok(len(changed) == 3 and all(not os.stat(os.path.join(lr, d)).st_mode & 0o007 for d in ('database', 'quarantine', 'logs')),
   'database, quarantine and logs are closed to other users')
ok(not real.readable_by(os.path.join(lr, 'database', 'session.key'), nobody),
   'after which the session key cannot be read by the web user')

# ── 6. The web process's own copy ─────────────────────────────────────────────
src_root = os.path.join(tmp, 'src')
os.makedirs(os.path.join(src_root, 'frontend', 'js'))
os.makedirs(os.path.join(src_root, 'backend', 'daemon'))
for f, body in (('frontend/index.html', 'v1'), ('frontend/js/app.js', 'a'), ('backend/daemon/panel_web.py', '#')):
    with open(os.path.join(src_root, f), 'w') as fh:
        fh.write(body)
dest = os.path.join(tmp, 'webroot')
real.sync_web_files(nobody.pw_gid, src_root, dest)
modes = {}
for base, dirs, files in os.walk(dest):
    for n in dirs + files:
        st = os.stat(os.path.join(base, n))
        modes[os.path.relpath(os.path.join(base, n), dest)] = (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
ok(set(modes) == {'frontend', 'frontend/index.html', 'frontend/js', 'frontend/js/app.js', 'panel_web.py'},
   'the copy holds the pages and panel_web.py, nothing else of the install')
ok(all(u == 0 and g == nobody.pw_gid and not m & 0o007 for u, g, m in modes.values()),
   'owned by root, readable by the panel\'s group, closed to everybody else')
with open(os.path.join(src_root, 'frontend/index.html'), 'w') as fh:
    fh.write('v2')
real.sync_web_files(nobody.pw_gid, src_root, dest)
ok(open(os.path.join(dest, 'frontend/index.html')).read() == 'v2' and not os.path.exists(dest + '.old'),
   'an update replaces the copy whole, and leaves no old copy behind')

# ── HTTPS to one address: the owner's, for a while ──────────────────────────
with open(s.WEB_UNIT, 'w') as fh:     # the panel has moved off root: settings take effect
    fh.write(s.web_unit('/usr/bin/python3'))
for args, why in ((['--from', 'any'], '"any"'), (['--from', 'any', '--yes-any'], '"any", even when insisted on'),
                  (['--from', '0.0.0.0/0'], 'every address'), (['--from', '198.51.0.0/16'], 'a /16'),
                  (['--from', '2001:db8::/32'], 'an IPv6 /32'), (['--from', '127.0.0.1'], 'the loopback'),
                  (['--from', '198.51.100.7', '--hours', '169'], 'more than a week'),
                  (['--from', '198.51.100.7', '--hours', '0'], 'zero hours')):
    del ran[:]
    ok(s.cmd_open(args) == 2 and not ran, 'refused: %s' % why)
saved = []
s.apply_config = lambda cfg, gid: (saved.append(cfg) or True)
s.ensure_user = lambda: pw
s.make_self_signed = lambda c, k: [open(f, 'w').close() for f in (c, k)]
s.fingerprint = lambda p: 'AB:CD'
t0 = int(time.time())
ok(s.cmd_open(['--from', '198.51.100.7']) == 0, 'one address is opened')
c = saved[-1]
ok(c['allow_from'] == ['198.51.100.7/32'] and c['tls'] and t0 + 24 * 3600 <= c['open_until'] <= t0 + 24 * 3600 + 5,
   'over HTTPS, to that address, for 24 hours')
ok(s.cmd_open(['--from', '198.51.100.0/24', '--hours', '168']) == 0 and saved[-1]['open_until'] <= t0 + 168 * 3600 + 5,
   'a /24 for a phone, for at most a week')
with open(s.CONFIG, 'w') as fh:
    json.dump(saved[-1], fh)
ok(s.cmd_close() == 0 and 'open_until' not in saved[-1] and saved[-1]['bind'] == '127.0.0.1', 'close ends it')

shutil.rmtree(tmp, ignore_errors=True)
print('%d failure(s)' % _failed)
sys.exit(1 if _failed else 0)
