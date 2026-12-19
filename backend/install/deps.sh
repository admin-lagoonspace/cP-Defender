#!/usr/bin/env bash
# ServerScrub -- what a server without cPanel needs, and where it comes from.
#
# Sourced by install.sh (and by update.sh through install.sh --register-only).
# Defines functions and constants only: sourcing it changes nothing and sets no
# shell options, because the caller's options (pipefail, no errexit) must hold.
#
# WHY THIS FILE EXISTS
# --------------------
# The standalone installer asked for one package list on every RHEL-family
# system: `sqlite3 python3 ipset python3-pip clamav clamav-update php-cli
# php-pdo`. On AlmaLinux 8 there is no package called sqlite3 (it is `sqlite`),
# ClamAV is only in EPEL, and dnf refuses the whole transaction when one name
# is unknown -- so nothing was installed, PHP included, and the run ended with
# "PHP not found". On Debian 12 the same list went through, but without
# mbstring, curl or zip for PHP, and with apt's recommended packages, which
# brought in exim4 (a mail server) and apache2-bin for a product that promises
# to install neither. PHP 7.2, AlmaLinux 8's default, passed a check that only
# looked at the major version and failed later.
#
# So the names, the PHP floor and the extensions are decided here, once, per
# distribution, and tests/test_linux_install_deps.py pins every one of them.
#
# Supported and tested: AlmaLinux 8, 9 | Rocky 8, 9 | Debian 12, 13 |
# Ubuntu 22.04, 24.04. Anything else is "not tested" and the installer asks.

# PHP 7.4 is the floor the code is written to (see the PHP floor note in the
# developer guide). PHP_VERSION_ID, not the major version: 7.2 is "7" too.
SS_PHP_MIN_ID=70400
SS_PHP_MIN_TEXT="7.4"

# What the product cannot run without, as PHP names them. Checked by asking
# PHP what it has loaded, never by package name: a package can be installed
# for a different PHP than the one on PATH.
#   pdo_sqlite: the database.  mbstring, ctype, json: everywhere.
#   posix: who owns a file.  curl: licence and signature feeds.
#   zip: WordPress core integrity and updates.
SS_PHP_REQUIRED_EXTS="pdo_sqlite mbstring json posix ctype curl zip"

# Commands the scripts call, by name.
# rsync: update.sh copies every directory with it.
# Not sqlite3 (finding 38): install and uninstall read the database through
# PHP's SQLite since SERV-124 and nothing else runs the command, so a server
# without a package for it was refused an install for nothing.
SS_REQUIRED_CMDS="python3 crontab unzip rsync"

# EL 8 ships PHP 7.2 as its default module stream. 8.2 is the newest stream
# both AlmaLinux 8 and Rocky 8 carry, and is supported upstream to 2026-12.
SS_EL8_PHP_STREAM="8.2"

# ── Distribution ────────────────────────────────────────────────────────────

# ss_os_detect [os-release]: sets SS_OS_ID, SS_OS_VER, SS_OS_MAJOR,
# SS_OS_FAMILY (rhel|debian|""), SS_OS_NAME and SS_OS_TESTED (1|0).
# The file is read, not sourced: it is data, and sourcing runs whatever is in it.
ss_os_detect() {
  local f="${1:-/etc/os-release}" k v id="" ver="" like="" pretty=""
  SS_OS_ID=""; SS_OS_VER=""; SS_OS_MAJOR=""; SS_OS_FAMILY=""; SS_OS_NAME=""; SS_OS_TESTED=0
  [[ -r "$f" ]] || return 1
  while IFS='=' read -r k v || [[ -n "$k" ]]; do
    v="${v%$'\r'}"; v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
    case "$k" in
      ID)          id="$v" ;;
      VERSION_ID)  ver="$v" ;;
      ID_LIKE)     like="$v" ;;
      PRETTY_NAME) pretty="$v" ;;
    esac
  done < "$f"
  SS_OS_ID="$id"; SS_OS_VER="$ver"; SS_OS_MAJOR="${ver%%.*}"
  SS_OS_NAME="${pretty:-$id $ver}"
  case " $id $like " in
    *" debian "*|*" ubuntu "*) SS_OS_FAMILY="debian" ;;
    *" rhel "*|*" centos "*|*" fedora "*) SS_OS_FAMILY="rhel" ;;
  esac
  case "$id" in
    almalinux|rocky)
      [[ "$ver" =~ ^(8|9)(\.[0-9]+)*$ ]] && SS_OS_TESTED=1 ;;
    debian)
      [[ "$ver" == "12" || "$ver" == "13" ]] && SS_OS_TESTED=1 ;;
    ubuntu)
      [[ "$ver" == "22.04" || "$ver" == "24.04" ]] && SS_OS_TESTED=1 ;;
  esac
  return 0
}

# ── Package names ───────────────────────────────────────────────────────────

# ss_pkg_for_cmd FAMILY CMD: the package that provides CMD.
ss_pkg_for_cmd() {
  case "$1:$2" in
    rhel:sqlite3)    echo sqlite ;;
    debian:sqlite3)  echo sqlite3 ;;
    rhel:crontab)    echo cronie ;;
    debian:crontab)  echo cron ;;
    *:python3)       echo python3 ;;
    *:unzip)         echo unzip ;;
    *:rsync)         echo rsync ;;
    *:ipset)         echo ipset ;;
    *)               return 1 ;;
  esac
}

# ss_php_ext_pkg FAMILY PHP_MAJOR.MINOR EXT: the package that gives that PHP
# the extension. Empty output means it is built into the PHP package itself.
# Debian and Ubuntu name the PHP version: `php-mbstring` would install for the
# distribution's default PHP, which need not be the one on PATH.
ss_php_ext_pkg() {
  local fam="$1" v="$2" ext="$3"
  if [[ "$fam" == "rhel" ]]; then
    case "$ext" in
      pdo_sqlite) echo php-pdo ;;
      mbstring)   echo php-mbstring ;;
      posix)      echo php-process ;;
      zip)        echo php-pecl-zip ;;
      json)       [[ "${v%%.*}" -lt 8 ]] && echo php-json ;;
      curl|ctype) echo php-common ;;
      *)          return 1 ;;
    esac
  else
    case "$ext" in
      pdo_sqlite) echo "php${v}-sqlite3" ;;
      mbstring)   echo "php${v}-mbstring" ;;
      curl)       echo "php${v}-curl" ;;
      zip)        echo "php${v}-zip" ;;
      json)       [[ "${v%%.*}" -lt 8 ]] && echo "php${v}-json" ;;
      posix|ctype) echo "php${v}-common" ;;
      *)          return 1 ;;
    esac
  fi
  return 0
}

# ss_php_fresh_pkgs FAMILY: PHP for a server that has none. The distribution's
# own default PHP and the extensions above, unversioned because nothing is
# installed yet for apt to disagree with.
ss_php_fresh_pkgs() {
  if [[ "$1" == "rhel" ]]; then
    echo "php-cli php-pdo php-mbstring php-process php-pecl-zip"
  else
    echo "php-cli php-sqlite3 php-mbstring php-curl php-zip"
  fi
}

# ss_php_module_stream FAMILY MAJOR: the dnf module stream to enable before a
# fresh PHP install, or nothing. Only EL 8, whose default stream is 7.2.
ss_php_module_stream() {
  [[ "$1" == "rhel" && "$2" == "8" ]] && echo "$SS_EL8_PHP_STREAM"
  return 0
}

# ss_ca_pkg FAMILY: the CA bundle, which HTTPS (licence, updates, freshclam)
# cannot do without. Recommended, not required, by Debian's packages, so it
# goes missing once Recommends are skipped: freshclam then failed with
# "Problem with the SSL CA cert" on a Debian 12 image. RHEL family always has it.
ss_ca_pkg() {
  [[ "$1" == "debian" && ! -s /etc/ssl/certs/ca-certificates.crt ]] && echo ca-certificates
  return 0
}

# ss_clamav_pkgs FAMILY: ClamAV and its signature updater. EPEL on RHEL family,
# where `clamav-update` was renamed `clamav-freshclam`.
ss_clamav_pkgs() { echo "clamav clamav-freshclam"; }

# ss_rootkit_pkgs: both families; EPEL on RHEL family.
ss_rootkit_pkgs() { echo "rkhunter chkrootkit"; }

# ss_needs_epel FAMILY: 0 when ClamAV and the rootkit tools come from EPEL.
ss_needs_epel() { [[ "$1" == "rhel" ]]; }

# ── What this server has ────────────────────────────────────────────────────

# ss_have CMD. A function so the tests can say what a server has.
ss_have() { command -v "$1" >/dev/null 2>&1; }

# ss_missing_cmd_pkgs FAMILY: packages for the required commands not present.
ss_missing_cmd_pkgs() {
  local c out=()
  for c in $SS_REQUIRED_CMDS; do
    ss_have "$c" || out+=( "$(ss_pkg_for_cmd "$1" "$c")" )
  done
  echo "${out[*]}"
}

# ss_missing_cmds: the required commands not present.
ss_missing_cmds() {
  local c out=()
  for c in $SS_REQUIRED_CMDS; do ss_have "$c" || out+=( "$c" ); done
  echo "${out[*]}"
}

# ss_php_version_id PHP: PHP_VERSION_ID, or nothing when it cannot be run.
ss_php_version_id() { "$1" -r 'echo PHP_VERSION_ID;' 2>/dev/null; }

# ss_php_short PHP: "8.2".
ss_php_short() { "$1" -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;' 2>/dev/null; }

# ss_php_too_old PHP: 0 when the PHP is older than the floor (or unreadable).
ss_php_too_old() {
  local id
  id="$(ss_php_version_id "$1")"
  [[ ! "$id" =~ ^[0-9]+$ ]] && return 0
  [[ "$id" -lt "$SS_PHP_MIN_ID" ]]
}

# ss_php_missing_exts PHP: the required extensions that PHP does not load.
# Its ini files are read (no -n): that is where the extensions are loaded.
ss_php_missing_exts() {
  "$1" -r 'foreach (array_slice($argv, 1) as $e) { if (!extension_loaded($e)) { echo $e, " "; } }' \
    -- $SS_PHP_REQUIRED_EXTS 2>/dev/null | sed 's/ *$//'
}

# ss_php_ext_pkgs FAMILY PHP_MAJOR.MINOR EXT...: packages for those extensions,
# each once, in order.
ss_php_ext_pkgs() {
  local fam="$1" v="$2" e p out=() seen=" "
  shift 2
  for e in "$@"; do
    p="$(ss_php_ext_pkg "$fam" "$v" "$e")" || continue
    [[ -z "$p" || "$seen" == *" $p "* ]] && continue
    seen+="$p "; out+=( "$p" )
  done
  echo "${out[*]}"
}

# ss_php_from_os FAMILY PHP: 0 when that PHP binary belongs to the
# distribution's PHP package, so the distribution's extension packages fit it.
# A PHP built from source, or from a vendor repository with other names, gets
# its extensions named for the operator instead of guessed at.
ss_php_from_os() {
  local fam="$1" bin owner
  bin="$(readlink -f "$2" 2>/dev/null || echo "$2")"
  if [[ "$fam" == "rhel" ]]; then
    owner="$(rpm -qf --qf '%{NAME}\n' "$bin" 2>/dev/null | head -1)" || owner=""
    [[ "$owner" == "php-cli" ]]
  else
    owner="$(dpkg -S "$bin" 2>/dev/null | head -1)" || owner=""
    [[ "${owner%%:*}" =~ ^php[0-9]+\.[0-9]+-cli$ ]]
  fi
}

# ss_apache_present: 0 when Apache is installed. ModSecurity is only offered
# then: its package depends on Apache and would install it.
ss_apache_present() {
  [[ -x /usr/sbin/httpd || -x /usr/sbin/apache2 || -x /usr/local/apache/bin/httpd ]]
}

# ss_selinux_label_logs DIR: let systemd write the service logs under SELinux.
# The units say StandardOutput=append:DIR/x.log, which systemd (init_t) opens
# itself, and init_t may not create files in usr_t, the label of everything
# under /usr/local. On AlmaLinux 8 with SELinux enforcing every service failed
# with status 209/STDOUT, "Failed to set up standard output: Permission
# denied", and no AVC was logged because the policy does not audit it. The
# directory is labelled var_log_t, persistently, so a relabel keeps it.
# SELinux stays enforcing; nothing else is relabelled.
# Returns 0 labelled, 1 failed, 2 SELinux off, 3 labelled but not persistent.
ss_selinux_label_logs() {
  local d="${1%/}"
  { command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; } || return 2
  if command -v semanage >/dev/null 2>&1; then
    semanage fcontext -l -C 2>/dev/null | grep -qF "${d}(/.*)?" \
      || semanage fcontext -a -t var_log_t "${d}(/.*)?" >/dev/null 2>&1 || return 1
    restorecon -RF "$d" >/dev/null 2>&1 || return 1
    return 0
  fi
  chcon -R -t var_log_t "$d" >/dev/null 2>&1 || return 1
  return 3
}

# ss_net_check: after we change the firewall, is the server still reachable
# and can it still send? Prints one line per check ("OK ..." / "FAIL ...");
# returns 1 when any check failed. Read-only: it changes nothing.
#
# Why each check: on the AlmaLinux 8 test server a firewalld left "failed" by
# our uninstall first dropped all filtering and then all traffic, outgoing too
# ("failure sending router solicitation: Operation not permitted"), and only a
# reboot from the hypervisor console brought SSH back.
ss_net_check() {
  local rc=0 port state
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-enabled --quiet firewalld 2>/dev/null; then
    state="$(firewall-cmd --state 2>&1 || true)"
    if [[ "$state" == "running" ]]; then echo "OK   firewalld is running"
    else echo "FAIL firewalld is not running (${state})"; rc=1; fi
  fi
  # Outgoing: a TCP connection, not a ping (ICMP is often filtered anyway).
  if timeout 6 bash -c 'exec 3<>/dev/tcp/serverscrub.com/443' 2>/dev/null \
     || timeout 6 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then
    echo "OK   outgoing connections work"
  else
    echo "FAIL no outgoing connection (serverscrub.com:443 and 1.1.1.1:443)"; rc=1
  fi
  # SSH: its port, from sshd, open in the firewall.
  port="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}' || true)"
  port="${port:-22}"
  if command -v firewall-cmd >/dev/null 2>&1 && [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]]; then
    if firewall-cmd --query-port="${port}/tcp" >/dev/null 2>&1 \
       || { [[ "$port" == "22" ]] && firewall-cmd --query-service=ssh >/dev/null 2>&1; }; then
      echo "OK   SSH port ${port} is open in firewalld"
    else
      echo "FAIL SSH port ${port} is not open in firewalld's default zone"; rc=1
    fi
  fi
  if timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/${port}" 2>/dev/null; then
    echo "OK   sshd answers on port ${port}"
  else
    echo "FAIL sshd does not answer on port ${port}"; rc=1
  fi
  return $rc
}

# ── Installing ──────────────────────────────────────────────────────────────

# ss_pkg_install FAMILY PKG...: install without recommended/weak packages.
# Recommends is how a rootkit checker brings in a mail server on Debian.
ss_pkg_install() {
  local fam="$1"
  shift
  [[ $# -eq 0 ]] && return 0
  if [[ "$fam" == "debian" ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q --setopt=install_weak_deps=False "$@"
  else
    yum install -y -q "$@"
  fi
}

# ss_pkg_install_epel FAMILY PKG...: the same, from EPEL, which is installed
# if missing but left DISABLED, so nothing else on the server ever comes from
# it. Sets SS_EPEL_ADDED=1 when it added the repository, so the caller can
# record it for uninstall.sh. Run it in the current shell, not in $( ).
ss_pkg_install_epel() {
  local fam="$1"
  shift
  [[ $# -eq 0 ]] && return 0
  if ! ss_needs_epel "$fam"; then
    ss_pkg_install "$fam" "$@"
    return
  fi
  local pm=dnf
  command -v dnf >/dev/null 2>&1 || pm=yum
  if [[ ! -f /etc/yum.repos.d/epel.repo ]]; then
    $pm install -y -q epel-release >/dev/null 2>&1 || return 1
    [[ -f /etc/yum.repos.d/epel.repo ]] || return 1
    sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/epel*.repo 2>/dev/null || true
    SS_EPEL_ADDED=1
  fi
  if [[ "$pm" == "dnf" ]]; then
    dnf install -y -q --setopt=install_weak_deps=False --enablerepo=epel "$@"
  else
    yum install -y -q --enablerepo=epel "$@"
  fi
}

# ss_pkg_refresh FAMILY: apt needs its lists before the first install.
ss_pkg_refresh() {
  [[ "$1" == "debian" ]] || return 0
  DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null 2>&1
}

# ── Cron file backups ───────────────────────────────────────────────────────
#
# Never beside the cron file. cronie runs every file in /etc/cron.d whose name
# does not end in ~, .rpmsave and the like, so /etc/cron.d/serverscrub.pre-4.4.2
# was a second crontab: on a live server three of them ran every task three
# times (255 scheduler runs in a day instead of about 84), and one outlived
# uninstall.

# ss_cron_backup FILE BACKUP_DIR TAG: copy FILE into BACKUP_DIR.
ss_cron_backup() {
  [[ -f "$1" ]] || return 0
  mkdir -p "$2" && chmod 700 "$2" 2>/dev/null
  cp -p "$1" "$2/$(basename "$1").$3.$(date +%Y%m%d%H%M%S)"
}

# ss_cron_sweep CRON_DIR BACKUP_DIR: move every serverscrub.* in CRON_DIR into
# BACKUP_DIR (kept, not deleted) and print how many. The live file is the one
# named exactly "serverscrub"; nothing else in CRON_DIR is touched.
ss_cron_sweep() {
  local f n=0
  [[ -d "$1" ]] || { echo 0; return 0; }
  for f in "$1"/serverscrub.*; do
    [[ -e "$f" ]] || continue
    mkdir -p "$2" && chmod 700 "$2" 2>/dev/null
    mv -f "$f" "$2/$(basename "$f").moved.$(date +%Y%m%d%H%M%S)" && n=$((n + 1))
  done
  echo "$n"
}
