#!/usr/bin/env python3
"""What a server without cPanel is asked to install, per distribution.

On a fresh AlmaLinux 8 container the 4.40.3 standalone installer printed

    [INFO]  Installing: sqlite3 python3 ipset python3-pip clamav clamav-update php-cli php-pdo
    [WARN]  Some packages failed to install (...) -- continuing; features may degrade
    [ERROR] PHP not found. Install php-cli first.

There is no package called sqlite3 on RHEL family (it is `sqlite`), ClamAV is
only in EPEL, and dnf refuses the whole transaction for one unknown name, so
nothing at all was installed. On Debian 12 the same run "passed 23 of 23" with
no mbstring, curl or zip for PHP, and apt's recommended packages had added
exim4-daemon-light (a mail server), apache2-bin and libapache2-mod-security2
to a server whose owner was told we install neither. AlmaLinux 8's default
PHP is 7.2, which passed a check that compared only the major version.

The names now live in backend/install/deps.sh, one function each. This test
sources it with a real os-release per supported system and pins what comes
out, so a wrong name fails here and not on a customer's first install.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from _bash import find_bash  # noqa: E402  (WSL's stub otherwise)

_failed = 0


def ok(cond, what):
    global _failed
    if not cond:
        _failed += 1
    print(('PASS ' if cond else 'FAIL ') + what)


def read(rel):
    with open(os.path.join(REPO, rel), encoding='utf-8') as fh:
        return fh.read()


def code_only(src):
    """Shell source without whole-line comments: the comments quote the bugs."""
    return '\n'.join(l for l in src.splitlines() if not l.lstrip().startswith('#'))


DEPS = os.path.join(REPO, 'backend', 'install', 'deps.sh')
ok(os.path.isfile(DEPS), 'backend/install/deps.sh exists: the package names have one home')

# Real os-release lines, as the official images ship them (trimmed).
OS = {
    'alma8':   ('NAME="AlmaLinux"\nVERSION="8.10 (Cerulean Leopard)"\nID="almalinux"\n'
                'ID_LIKE="rhel centos fedora"\nVERSION_ID="8.10"\nPRETTY_NAME="AlmaLinux 8.10 (Cerulean Leopard)"\n'),
    'alma9':   ('NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n'
                'VERSION_ID="9.5"\nPRETTY_NAME="AlmaLinux 9.5 (Teal Serval)"\n'),
    'rocky8':  ('NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n'
                'VERSION_ID="8.10"\nPRETTY_NAME="Rocky Linux 8.10 (Green Obsidian)"\n'),
    'rocky9':  ('NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n'
                'VERSION_ID="9.5"\nPRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"\n'),
    'deb12':   ('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\n'
                'VERSION_ID="12"\nID=debian\n'),
    'deb13':   ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\n'
                'VERSION_ID="13"\nID=debian\n'),
    'ubu2204': ('PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
                'ID=ubuntu\nID_LIKE=debian\n'),
    'ubu2404': ('PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\n'
                'ID=ubuntu\nID_LIKE=debian\n'),
}
# Each system's default PHP, the one whose extension packages must be named.
DEFAULT_PHP = {'alma8': '8.2', 'alma9': '8.0', 'rocky8': '8.2', 'rocky9': '8.0',
               'deb12': '8.2', 'deb13': '8.4', 'ubu2204': '8.1', 'ubu2404': '8.3'}
NOT_TESTED = {
    'centos7': 'ID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="7"\n',
    'alma10':  'ID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10.0"\n',
    'deb11':   'ID=debian\nVERSION_ID="11"\n',
    'ubu2004': 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="20.04"\n',
    'fedora':  'ID=fedora\nVERSION_ID=41\n',
    'arch':    'ID=arch\n',
}

BASH, WHY = find_bash()
if BASH is None or not os.path.isfile(DEPS):
    print('FAIL cannot run deps.sh: ' + (WHY or 'file missing'))
    sys.exit(1)

TMP = tempfile.mkdtemp(prefix='ss-deps-')


def sh(osrel, body, php_id=None, php_exts=None):
    """Run body after sourcing deps.sh and detecting osrel. Nothing is present
    on this pretend server unless php_id is given (a stub PHP)."""
    rel = os.path.join(TMP, 'os-release')
    with open(rel, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(osrel)
    stub = os.path.join(TMP, 'php')  # chmod below: Linux will not run it otherwise
    with open(stub, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('#!/usr/bin/env bash\n'
                 'case "$*" in\n'
                 '  *PHP_VERSION_ID*) echo "%s" ;;\n'
                 '  *PHP_MAJOR_VERSION*) v=%s; echo "${v:0:1}.${v:2:1}" ;;\n'
                 '  *extension_loaded*) echo "%s" ;;\n'
                 'esac\n' % (php_id or '', php_id or '00000', php_exts or ''))
    os.chmod(stub, 0o755)
    script = ('source "%s"\n' % DEPS.replace('\\', '/')
              + 'ss_have() { return 1; }\n'
              + 'ss_os_detect "%s" || echo DETECT-FAILED\n' % rel.replace('\\', '/')
              + 'PHP="%s"\n' % stub.replace('\\', '/')
              + body + '\n')
    path = os.path.join(TMP, 't.sh')
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(script)
    r = subprocess.run([BASH, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True)
    return r.stdout.strip(), r.stderr.strip()


def words(s):
    return s.split()


# ── 1. Each supported system: family, "tested", and every package name ───────
for key, rel in OS.items():
    rhel = key.startswith(('alma', 'rocky'))
    fam = 'rhel' if rhel else 'debian'
    major = DEFAULT_PHP[key]
    out, err = sh(rel, 'echo "$SS_OS_FAMILY|$SS_OS_TESTED|$SS_OS_MAJOR"\n'
                       'ss_missing_cmd_pkgs "$SS_OS_FAMILY"\n'
                       'ss_php_fresh_pkgs "$SS_OS_FAMILY"\n'
                       'echo "[$(ss_php_module_stream "$SS_OS_FAMILY" "$SS_OS_MAJOR")]"\n'
                       'ss_php_ext_pkgs "$SS_OS_FAMILY" %s $SS_PHP_REQUIRED_EXTS\n'
                       'ss_clamav_pkgs "$SS_OS_FAMILY"\n'
                       'ss_needs_epel "$SS_OS_FAMILY" && echo EPEL || echo NOEPEL\n' % major)
    lines = out.splitlines()
    if len(lines) < 7:
        ok(False, '%s: deps.sh answered every question (got %r, stderr %r)' % (key, out, err[:200]))
        continue
    head, cmds, fresh, stream, exts, clam, epel = lines[:7]
    f, tested, _ = head.split('|')
    ok(f == fam, '%s is %s family, so it is given %s package names' % (key, fam, fam))
    ok(tested == '1', '%s is one of the 8 tested systems: installs without asking' % key)

    # rsync: update.sh copies every directory with it (15 Dec: without it an update did nothing and said success).
    # No sqlite: nothing runs the command since SERV-124 (finding 38).
    want_cmds = ['python3', 'cronie', 'unzip', 'rsync'] if rhel else ['python3', 'cron', 'unzip', 'rsync']
    ok(words(cmds) == want_cmds,
       '%s: the tools come from %s -- on RHEL family "sqlite3" is not a package, and one '
       'unknown name made dnf install nothing at all (got %s)' % (key, ' '.join(want_cmds), cmds))

    want_fresh = (['php-cli', 'php-pdo', 'php-mbstring', 'php-process', 'php-pecl-zip'] if rhel
                  else ['php-cli', 'php-sqlite3', 'php-mbstring', 'php-curl', 'php-zip'])
    ok(words(fresh) == want_fresh,
       '%s: a server with no PHP gets PHP with mbstring, zip and SQLite -- 4.40.3 '
       'installed none of mbstring/zip, so the product failed later (got %s)' % (key, fresh))

    want_stream = '[8.2]' if key in ('alma8', 'rocky8') else '[]'
    ok(stream == want_stream,
       '%s: %s -- EL 8 defaults to PHP 7.2, below the 7.4 floor' % (
           key, 'the php:8.2 module stream is enabled first' if want_stream != '[]'
           else 'no module stream is touched'))

    if rhel:
        want_ext = ['php-pdo', 'php-mbstring', 'php-common', 'php-process', 'php-pecl-zip']
    else:
        want_ext = ['php%s-%s' % (major, e) for e in ('sqlite3', 'mbstring', 'common', 'curl', 'zip')]
    ok(sorted(words(exts)) == sorted(want_ext),
       '%s with PHP %s: every required extension maps to a package%s (got %s)' % (
           key, major, '' if rhel else ', named for THAT PHP version so apt cannot install '
           'it for a different one', exts))
    ok(words(clam) == ['clamav', 'clamav-freshclam'],
       '%s: ClamAV with clamav-freshclam -- EPEL renamed clamav-update, which no longer '
       'installs anything' % key)
    ok(epel == ('EPEL' if rhel else 'NOEPEL'),
       '%s: %s' % (key, 'ClamAV and the rootkit tools need EPEL' if rhel
                   else 'everything comes from the distribution'))

# PHP 7.x on RHEL still had json as its own package; 8.x builds it in.
out, _ = sh(OS['alma8'], 'ss_php_ext_pkgs rhel 7.4 json mbstring')
ok(words(out) == ['php-json', 'php-mbstring'], 'PHP 7.4 on EL gets php-json; 8.x does not need it (got %s)' % out)
out, _ = sh(OS['deb12'], 'ss_php_ext_pkgs debian 8.2 json; echo "|"')
ok(out == '|', 'PHP 8 on Debian has json built in: no php8.2-json, which does not exist (got %r)' % out)

# Skipping Recommends also skipped the CA bundle on a Debian 12 image, and
# freshclam failed with "Problem with the SSL CA cert". Never asked on RHEL.
out, _ = sh(OS['alma8'], 'echo "[$(ss_ca_pkg rhel)]"')
ok(out == '[]', 'RHEL family is never asked for ca-certificates (got %r)' % out)
ok('ss_ca_pkg' in code_only(read('install.sh')),
   'the installer asks for the CA bundle where it is missing, with the required packages')

# ── 2. Anything else is "not tested" ─────────────────────────────────────────
for key, rel in NOT_TESTED.items():
    out, _ = sh(rel, 'echo "$SS_OS_TESTED"')
    ok(out == '0', '%s is not one of the 8: the installer says so and asks, '
                   'and without a terminal it stops' % key)
out, _ = sh('ID="almalinux"\nVERSION_ID="8.10"\nPRETTY_NAME="$(touch /tmp/ss-pwned)"\n', 'echo "$SS_OS_NAME"')
ok(out == '$(touch /tmp/ss-pwned)', 'os-release is read as data, never sourced (got %r)' % out)

# ── 3. The PHP floor is 7.4 exactly, not "major version 7" ───────────────────
for vid, old in (('70200', True), ('70333', True), ('70400', False), ('80000', False), ('80400', False), ('', True)):
    out, _ = sh(OS['alma8'], 'ss_php_too_old "$PHP" && echo OLD || echo OK', php_id=vid)
    ok(out == ('OLD' if old else 'OK'),
       'PHP_VERSION_ID %s is %s -- 4.40.3 let 7.2 through because it compared %s' % (
           vid or '(unreadable)', 'refused' if old else 'accepted', 'PHP_MAJOR_VERSION'))

# The extensions are what PHP reports, not what a package manager says.
out, _ = sh(OS['deb12'], 'ss_php_missing_exts "$PHP"', php_id='80200', php_exts='mbstring zip ')
ok(out == 'mbstring zip', 'missing extensions come from PHP itself (got %r)' % out)

# ── 4. The installer uses this, and in the right order ───────────────────────
INSTALL = code_only(read('install.sh'))
ok('backend/install/deps.sh' in INSTALL, 'install.sh sources backend/install/deps.sh')
ok('clamav-update' not in INSTALL and 'python3-pip' not in INSTALL,
   'install.sh no longer names clamav-update or python3-pip')
ok('pip3 install' not in INSTALL,
   'no pip as root: the file-watching module ships with the product')
cleanup = INSTALL.find('section "Pre-install cleanup"')
check = INSTALL.find('ss_php_missing_exts')
ok(0 <= check < cleanup,
   'required pieces are checked BEFORE the pre-install cleanup, so a missing one '
   'stops the install with nothing of ours changed')
too_old = INSTALL.find('ss_php_too_old')
fresh = INSTALL.find('ss_php_fresh_pkgs')
ok(0 <= too_old < cleanup and fresh >= 0,
   'an installed PHP older than 7.4 stops the install; no PHP at all gets one')
for line in INSTALL.splitlines():
    if 'apt-get install' in line and '--no-install-recommends' not in line:
        ok(False, 'every apt-get install skips Recommends (exim4 arrived that way): ' + line.strip())
        break
else:
    ok(True, 'every apt-get install skips Recommends, which is how exim4 arrived')
waf = INSTALL[INSTALL.find('section "Web application firewall engine"'):]
waf = waf[:waf.find('section "CSF firewall"')]
ok('ss_apache_present' in waf,
   'ModSecurity is only installed where Apache already is: installing it pulled in '
   'Apache, a web server the owner never asked for')
ok('DetectionOnly' in waf,
   'and it is left in detection only, never blocking on install')

# On the AlmaLinux 8 test server (SELinux enforcing) every service failed with
# 209/STDOUT "Failed to set up standard output: Permission denied": systemd may
# not create its append: log files under /usr/local (usr_t), and no AVC was
# logged. The web panel also failed, with 226/NAMESPACE, because the unit
# listed /var/www in ReadWritePaths and that server had none.
label = INSTALL.find('_sg_selinux_logs\n')
monitor_unit = INSTALL.find('serverscrub-monitor.service << SVCEOF')
ok(0 <= label < monitor_unit,
   'the log directory is labelled for systemd before the first service starts')
ok('var_log_t' in read('backend/install/deps.sh') and 'semanage fcontext -a' in read('backend/install/deps.sh'),
   'persistently (semanage), so a relabel does not take it away again')
ok('setenforce' not in INSTALL and 'SELINUX=disabled' not in INSTALL,
   'SELinux stays enforcing: nothing turns it off')
tail = INSTALL[INSTALL.find('end INSTALL-ONLY SECTIONS'):]
ok('_sg_selinux_logs' in tail,
   'an update (--register-only) labels servers installed before this existed')
ok('semanage fcontext -d' in code_only(read('uninstall.sh')),
   'uninstall removes the label rule it added')
# Since 4.41.0 the panel's unit is written by daemon/panel_setup.py (web_unit);
# the php -S unit this read is gone. It must name no path that may be missing.
WEB = read('backend/daemon/panel_setup.py')
WEB = WEB[WEB.index('def web_unit('):WEB.index('def sync_web_files(')]
rw = [l for l in WEB.splitlines() if l.startswith('ReadWritePaths=')]
ok(all(' /var/www' not in l and ' /home' not in l for l in rw) and 'ExecStart=' in WEB,
   'the panel unit tolerates a missing /var/www or /home (226/NAMESPACE otherwise)')
MONU = read('whm/serverscrub-monitor.service')
rw = [l for l in MONU.splitlines() if l.startswith('ReadWritePaths=')]
ok(len(rw) == 1 and ' -/var/www' in rw[0] and ' -/home' in rw[0],
   'so does the shipped monitor unit')
pub = INSTALL.find('License::publishFlag()')
ok(0 <= pub < monitor_unit,
   'the licence state is published before the monitor starts: it read "Unknown" '
   'and stopped itself on the first start of a fresh install')

MON = read('backend/daemon/monitor.py')
ok(os.path.isfile(os.path.join(REPO, 'backend', 'daemon', 'vendor', 'inotify_simple.py')),
   'inotify_simple ships with the product (backend/daemon/vendor)')
ok("'vendor'" in MON, 'monitor.py falls back to the bundled inotify_simple')

# ── 5. Uninstall ─────────────────────────────────────────────────────────────
UN = code_only(read('uninstall.sh'))
ok('quarantine-originals' in UN,
   'uninstall writes the list of original paths before anything goes: without it a '
   'false positive cannot be put back')
ok('--delete-quarantine' in UN,
   'deleting the quarantine is an explicit choice, never a side effect')
ok('ufw' in UN, 'the panel port rule is also removed where ufw manages the firewall')

# Finding 38: install refused ("Commands not found: sqlite3") on a server
# with no package for a command nothing runs.
REQ = re.search(r'^SS_REQUIRED_CMDS="([^"]*)"', read('backend/install/deps.sh'), re.M)
ok(REQ is not None and 'sqlite3' not in REQ.group(1).split(),
   'sqlite3 is not a required command: install and uninstall read the database through PHP')

sys.exit(1 if _failed else 0)
