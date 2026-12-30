#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# ServerScrub — Installer
# Version is read dynamically from the VERSION file in this directory.
# Supports: cPanel/WHM  |  Standalone Linux (any distro)
# Usage:    bash install.sh
# ═══════════════════════════════════════════════════════════════════════════════

set -o pipefail
PLUGIN_NAME="serverscrub"
INSTALL_DIR="/usr/local/serverscrub"
CRON_FILE="/etc/cron.d/serverscrub"
# Defined here, not down beside the block that populates it: that block sits
# inside the INSTALL-ONLY span, which --register-only skips entirely, while the
# cPanel registration section below it appends to MANIFEST in either mode.
MANIFEST="${INSTALL_DIR}/install-manifest.env"
LOG_DIR="${INSTALL_DIR}/logs"
SG_PORT=31150

# ── Arguments ───────────────────────────────────────────────────────────────────
# --register-only : re-run ONLY the WHM/cPanel (or standalone service) registration
#                   against an already-installed copy. Used by update.sh after it
#                   overlays new code, so plugin-registration fixes reach upgrades.
# --mode MODE     : force install mode (cpanel|standalone), skips the prompt.
# --no-epel       : RHEL family: do not add EPEL (so no ClamAV, rkhunter, chkrootkit)
# --any-os        : install on a system outside the tested eight without asking
# --admin-user U  : standalone admin username (default: admin)
# --admin-pass P  : standalone admin password. Supply this for unattended
#                   standalone installs, otherwise one is generated and printed.
#                   Prefer the SG_ADMIN_PASS env var — flags are visible in `ps`.
REGISTER_ONLY=false
INSTALL_MODE=""
SKIP_DEPS=false
# rkhunter and chkrootkit come from EPEL on RHEL-family hosts, and some
# operators will not have EPEL on a cPanel box at any price. The built-in
# engine covers the same ground without them, so declining is supported.
SKIP_ROOTKIT_TOOLS=false
# ModSecurity and CSF. Both are installed from the OS package manager when
# missing, never downloaded -- see backend/lib/Dependencies.php for why that is
# a security decision and not a convenience one. Declining is supported.
SKIP_WAF_PKG=false
SKIP_CSF=false
# EPEL: RHEL family only, for ClamAV and the rootkit tools. Refusable.
SKIP_EPEL=false
# Install on a system outside the tested eight without asking.
ANY_OS=false
ADMIN_USER=""
ADMIN_PASS=""
GENERATED_PASS=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --register-only) REGISTER_ONLY=true ;;
    --no-deps)       SKIP_DEPS=true ;;
    --no-rootkit-tools) SKIP_ROOTKIT_TOOLS=true ;;
    --no-waf-pkg)       SKIP_WAF_PKG=true ;;
    --no-csf)           SKIP_CSF=true ;;
    --no-epel)          SKIP_EPEL=true ;;
    --any-os)           ANY_OS=true ;;
    --mode)          shift; INSTALL_MODE="${1:-}" ;;
    --mode=*)        INSTALL_MODE="${1#--mode=}" ;;
    --admin-user)    shift; ADMIN_USER="${1:-}" ;;
    --admin-user=*)  ADMIN_USER="${1#--admin-user=}" ;;
    --admin-pass)    shift; ADMIN_PASS="${1:-}" ;;
    --admin-pass=*)  ADMIN_PASS="${1#--admin-pass=}" ;;
    *) ;;
  esac
  shift
done

# Auto-detect mode from a prior install so re-runs/upgrades never need the prompt
_MODE_PHP="${INSTALL_DIR}/backend/config/mode.php"
if [[ -z "$INSTALL_MODE" && -f "$_MODE_PHP" ]]; then
  if grep -q "INSTALL_MODE', 'standalone'" "$_MODE_PHP" 2>/dev/null; then
    INSTALL_MODE="standalone"
  elif grep -q "INSTALL_MODE', 'cpanel'" "$_MODE_PHP" 2>/dev/null; then
    INSTALL_MODE="cpanel"
  fi
fi

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}[INFO]${NC}  $*"; }
ok()      { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
section() { echo -e "\n${CYAN}${BOLD}── $* ──${NC}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Read version from VERSION file ─────────────────────────────────────────────
VERSION_FILE="${SCRIPT_DIR}/VERSION"
if [[ -f "$VERSION_FILE" ]]; then
  SG_VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
else
  SG_VERSION="unknown"
fi

# ── Hold the scheduler until this install finishes (SERV-246) ─────────────────
# A scheduled scan started mid-install on a live server and died: this script
# stops every scan before replacing the code, and the cron started a new one
# after the stop. The scheduler and the minute cron stand aside while this
# file names a live pid and is under 30 minutes old (backend/lib/UpdateHold.php).
# Removed on every exit, success or failure -- but only if it is ours: when
# update.sh runs us, its own progress file keeps holding until it finishes.
SG_HOLD_FILE="/var/lib/serverscrub/scheduler-hold"
_sg_hold_pid="$(awk '{print $2}' "$SG_HOLD_FILE" 2>/dev/null || true)"
# A hold left by a killed install (pid gone) is replaced, not respected.
if [[ $EUID -eq 0 ]] && { [[ -z "$_sg_hold_pid" ]] || [[ ! -d "/proc/$_sg_hold_pid" ]]; } && mkdir -p /var/lib/serverscrub 2>/dev/null \
   && echo "$(date +%s) $$" > "$SG_HOLD_FILE" 2>/dev/null; then
  sg_hold_release() {
    [[ "$(awk '{print $2}' "$SG_HOLD_FILE" 2>/dev/null)" == "$$" ]] && rm -f "$SG_HOLD_FILE"
    return 0
  }
  trap sg_hold_release EXIT
fi

# ── Banner ─────────────────────────────────────────────────────────────────────
clear
echo ""
echo -e "${BOLD}${CYAN}"
echo "  ███████╗███████╗██████╗ ██╗   ██╗███████╗██████╗ "
echo "  ██╔════╝██╔════╝██╔══██╗██║   ██║██╔════╝██╔══██╗"
echo "  ███████╗█████╗  ██████╔╝██║   ██║█████╗  ██████╔╝"
echo "  ╚════██║██╔══╝  ██╔══██╗╚██╗ ██╔╝██╔══╝  ██╔══██╗"
echo "  ███████║███████╗██║  ██║ ╚████╔╝ ███████╗██║  ██║"
echo "  ╚══════╝╚══════╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═╝"
echo -e "${NC}${BOLD}${GREEN}"
echo "      ███████╗ ██████╗ ██████╗ ██╗   ██╗██████╗ "
echo "      ██╔════╝██╔════╝ ██╔══██╗██║   ██║██╔══██╗"
echo "      ███████╗██║      ██████╔╝██║   ██║██████╔╝"
echo "      ╚════██║██║      ██╔══██╗██║   ██║██╔══██╗"
echo "      ███████║╚██████╗ ██║  ██║╚██████╔╝██████╔╝"
echo "      ╚══════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ "
echo -e "${NC}"
echo -e "  ${BOLD}SERVERSCRUB v${SG_VERSION}${NC} — Security Suite"
echo ""

# ── Is the package whole? ─────────────────────────────────────────────────────
# A running ServerScrub once quarantined a file out of the unpacked package.
# This script then copied what was left over the old installation, said it had
# succeeded, and no command worked any more. Every package lists its files with
# their sha256; nothing is touched before they have all been checked.

# _sg_check_files DIR: print the files listed there that are missing or not as
# they were packed. Returns 0 when there are none.
_sg_check_files() {
  local out
  out="$(cd "$1" && LC_ALL=C sha256sum -c backend/data/package-files.sha256 2>/dev/null | grep -v ': OK$' | head -20)"
  [[ -z "$out" ]] && return 0
  echo "$out" | sed 's/: FAILED open or read$/  (missing)/; s/: FAILED$/  (not as packed)/; s/^/  /'
  return 1
}

# What --register-only may ask of an installation: install.sh does not copy
# whm/, cpanel/, upgrade.sh and test.sh, and custom.sig is the operator's.
_sg_check_installed() {
  local tmp rc=0
  tmp="$(mktemp -d)" || return 1
  mkdir -p "$tmp/backend/data"
  grep -E '  (backend/|frontend/|VERSION$|install\.sh$|update\.sh$)' "$1/backend/data/package-files.sha256" \
    | grep -v '  backend/signatures/custom\.sig$' | sed "s#  #  $1/#" > "$tmp/backend/data/package-files.sha256"
  _sg_check_files "$tmp" || rc=1
  rm -rf "$tmp"
  return $rc
}

_sg_check_package() {
  command -v sha256sum >/dev/null 2>&1 || error "sha256sum not found (coreutils), so the package cannot be checked. $1"
  if [[ ! -s "${SCRIPT_DIR}/backend/data/package-files.sha256" ]]; then
    # Only a source checkout has none. It carries the tests, a package does not.
    [[ -d "${SCRIPT_DIR}/tests" ]] && { warn "Source checkout: no package-files.sha256, files not checked"; return 0; }
    error "This package is not whole: backend/data/package-files.sha256 is missing. $1 Unpack it again and run install.sh from there."
  fi
  if $REGISTER_ONLY; then _sg_check_installed "$SCRIPT_DIR"; else _sg_check_files "$SCRIPT_DIR"; fi && return 0
  echo ""
  error "The files above are missing or not as they were packed. $1 Unpack the package again, for example below /root, and run install.sh from there."
}

if $REGISTER_ONLY; then
  _sg_check_package "This installation is damaged: install the package again (bash install.sh from the unpacked package)."
else
  _sg_check_package "Nothing was changed."
fi

# ── Pre-flight checks ──────────────────────────────────────────────────────────
# ── Migrating a Sentinel Gate install ─────────────────────────────────────────
# The product was called Sentinel Gate and lived in /usr/local/sentinel-gate.
# An existing server has its database, its quarantine and its settings there,
# so this is a MOVE, not a fresh install beside the old one. Getting it wrong
# would either lose a customer's quarantined files or leave two copies of the
# product fighting over the same cron entries and systemd units.
#
# Everything here uses the old names literally. They are deliberately not
# swept by the rebrand: this is the one place that still has to know them.
MIGRATED_FROM=""
OLD_DIR="/usr/local/sentinel-gate"
if [[ -d "${OLD_DIR}" && "${OLD_DIR}" != "${INSTALL_DIR}" ]]; then
  section "Migrating from Sentinel Gate"

  # 1. Stop the old services FIRST. Moving a directory out from under a running
  #    daemon leaves it writing into a path that no longer exists.
  for _svc in sentinel-gate-monitor sentinel-gate-web sentinel-gate-firewall; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^${_svc}.service"; then
      systemctl stop "${_svc}" 2>/dev/null || true
      systemctl disable "${_svc}" 2>/dev/null || true
      systemctl reset-failed "${_svc}" 2>/dev/null || true
      rm -f "/etc/systemd/system/${_svc}.service"
      info "  Removed old service: ${_svc}"
    fi
  done
  systemctl daemon-reload 2>/dev/null || true

  # 2. Scan workers are detached and outlive their service. One left running
  #    would keep writing to the old path and spawning clamscan.
  pkill -f "${OLD_DIR}/backend/cron/scan.php" 2>/dev/null || true
  pkill -f "${OLD_DIR}/backend/daemon/monitor.py" 2>/dev/null || true

  # 3. Old cron entries, before new ones are written, so the two never overlap.
  rm -f /etc/cron.d/sentinel-gate /etc/cron.d/sentinel_gate 2>/dev/null || true

  # 4. Deregister the old WHM plugin. Left in place it stays in the WHM menu
  #    pointing at a directory that is about to stop existing.
  if [[ -x /usr/local/cpanel/bin/unregister_appconfig ]]; then
    /usr/local/cpanel/bin/unregister_appconfig sentinel_gate >/dev/null 2>&1 || true
    /usr/local/cpanel/bin/unregister_appconfig sentinelgate  >/dev/null 2>&1 || true
  fi
  rm -f /var/cpanel/apps/sentinel_gate.conf /var/cpanel/apps/sentinelgate.conf 2>/dev/null || true
  rm -rf /usr/local/cpanel/whostmgr/docroot/cgi/sentinel_gate \
         /usr/local/cpanel/whostmgr/docroot/cgi/sentinelgate 2>/dev/null || true

  # 5. The old cPanel user plugin, in both themes.
  for _th in paper_lantern jupiter; do
    rm -rf "/usr/local/cpanel/base/frontend/${_th}/sentinel_gate" 2>/dev/null || true
    rm -f  "/usr/local/cpanel/base/frontend/${_th}/dynamicui/dynamicui_sentinel_gate.conf" 2>/dev/null || true
  done

  # 6. The old WHM Driver module. Left behind, cPanel keeps loading a Perl
  #    package for a plugin that no longer exists.
  rm -f  /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver/SentinelGate.pm 2>/dev/null || true
  rm -rf /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver/SentinelGate 2>/dev/null || true

  # 7. The old CLI.
  rm -f /usr/bin/sentinel 2>/dev/null || true

  # 8. Move the data across. A move keeps the database, the quarantined files
  #    and the logs exactly as they are; copying and deleting would risk
  #    half-copying several hundred quarantined files.
  if [[ -e "${INSTALL_DIR}" ]]; then
    # Both present: an interrupted migration, or someone installed fresh after
    # the rename. Keep whatever is already under the new name and put the old
    # one aside rather than overwriting either.
    _BAK="${OLD_DIR}.pre-serverscrub.$(date +%s)"
    mv "${OLD_DIR}" "${_BAK}"
    warn "  ${INSTALL_DIR} already existed; old install kept at ${_BAK}"
  else
    mv "${OLD_DIR}" "${INSTALL_DIR}"
    ok "  Moved ${OLD_DIR} -> ${INSTALL_DIR} (database and quarantine preserved)"

    # The database file is named after the product too.
    if [[ -f "${INSTALL_DIR}/database/sentinel.db" && ! -f "${INSTALL_DIR}/database/serverscrub.db" ]]; then
      mv "${INSTALL_DIR}/database/sentinel.db" "${INSTALL_DIR}/database/serverscrub.db"
      # SQLite keeps its write-ahead log and shared-memory file beside the
      # database; leaving them behind under the old name can strand a
      # transaction that has not been checkpointed.
      for _x in wal shm journal; do
        [[ -f "${INSTALL_DIR}/database/sentinel.db-${_x}" ]] && \
          mv "${INSTALL_DIR}/database/sentinel.db-${_x}" \
             "${INSTALL_DIR}/database/serverscrub.db-${_x}"
      done
      ok "  Database renamed, contents untouched"
    fi
  fi

  # 9. The WAF include is named after the product and is referenced by Apache.
  #    Renaming it without putting the new name in place would drop every rule.
  for _d in /etc/apache2/conf.d /usr/local/apache/conf /etc/httpd/conf.d; do
    if [[ -f "${_d}/sentinel-waf.conf" ]]; then
      if [[ ! -f "${_d}/serverscrub-waf.conf" ]]; then
        mv "${_d}/sentinel-waf.conf" "${_d}/serverscrub-waf.conf"
        ok "  WAF config renamed in ${_d}"
      else
        rm -f "${_d}/sentinel-waf.conf"
      fi
    fi
  done

  rm -rf /tmp/sentinel-gate 2>/dev/null || true
  MIGRATED_FROM="${OLD_DIR}"
  ok "  Migration complete — continuing as ServerScrub"
fi

# ── A Sentinel Gate WAF config left behind ──────────────────────────
# Deliberately OUTSIDE the migration block above. That block only runs when
# /usr/local/sentinel-gate still exists, so on a server that migrated once it
# never runs again -- and anything it missed the first time stays for good.
#
# What it missed: /etc/sentinel-gate/waf/ holds a complete second copy of the
# OWASP CRS, and the Apache include loading it was never removed. Step 9 above
# renames a file called sentinel-waf.conf; the include has had other names, so
# the directory and its loader both survived.
#
# Both copies define id:913100. Apache refuses the whole config with
#   AH00526: Found another rule with the same id
# which means `waf mode on` had never once succeeded on a migrated server. The
# WAF appeared installed, reported a mode, and could not be armed.
LEGACY_WAF_DIR="/etc/sentinel-gate"
if [[ -d "${LEGACY_WAF_DIR}" ]]; then
  section "Removing a leftover Sentinel Gate WAF config"

  # Find the include by what it POINTS AT, not by its name. Guessing the name
  # is what left this behind once already.
  for _d in /etc/apache2/conf.d /usr/local/apache/conf /etc/httpd/conf.d \
            /etc/apache2/conf-enabled; do
    [[ -d "${_d}" ]] || continue
    while IFS= read -r _f; do
      [[ -n "${_f}" ]] || continue

      # Only remove a file that is NOTHING BUT references to the old path --
      # our own one-line include. cPanel's modsec2.user.conf also mentions the
      # old name, and deleting that would take Apache's ModSecurity config
      # with it.
      _total=$(grep -cvE '^[[:space:]]*(#|$)' "${_f}" 2>/dev/null || echo 0)
      _legacy=$(grep -cF "${LEGACY_WAF_DIR}" "${_f}" 2>/dev/null || echo 0)
      if [[ "${_total}" -gt 0 && "${_total}" -eq "${_legacy}" ]]; then
        rm -f "${_f}"
        ok "  Removed stale Apache include ${_f}"
      else
        warn "  ${_f} references ${LEGACY_WAF_DIR} but is not ours - left alone"
        warn "  Remove that line by hand or the duplicate rules remain"
      fi
    done < <(grep -rlsF "${LEGACY_WAF_DIR}" "${_d}" --include='*.conf' 2>/dev/null || true)
  done

  rm -rf "${LEGACY_WAF_DIR}"
  ok "  Removed ${LEGACY_WAF_DIR} (a second, duplicate copy of the CRS)"

  # NOT removed: /etc/apache2/conf.d/modsec_vendor_configs/sentinel-gate/.
  # cPanel's modsec2.user.conf loads it with `Include`, not `IncludeOptional`,
  # so deleting the directory makes Apache fail to start. It is empty and
  # harmless; the line is cPanel's to remove, through WHM.

  # Validate before reloading. A graceful reload on a config that does not
  # parse takes Apache down, and this runs on a server with live accounts.
  if command -v apachectl >/dev/null 2>&1; then
    if apachectl -t >/dev/null 2>&1; then
      apachectl graceful >/dev/null 2>&1 || true
      ok "  Apache config valid, reloaded"
    else
      warn "  Apache config still does not validate - NOT reloading."
      warn "  Run 'apachectl -t' to see what else is wrong."
    fi
  fi
fi

section "Pre-flight checks"
[[ $EUID -ne 0 ]] && error "Must be run as root"

# ── Resolve a real CLI PHP, once ──────────────────────────────────────────────
# `php` and `/usr/bin/php` are not interchangeable on a cPanel box, and neither
# is guaranteed to be the CLI binary:
#
#   * /usr/bin/php is frequently a symlink to php-cgi, which REFUSES -r --
#     "Error in argument 1, char 2: option not found r" -- and, when it does run
#     a script, prints CGI headers into whatever captured its output. The
#     firewall engine was initialised this way and reported its backend as a
#     php-cgi usage dump.
#   * `php` on PATH is often cPanel's Perl wrapper (/var/cpanel/ea4/ea_php_cli.pm),
#     which dies on any argument containing a newline.
#
# So candidates are not trusted by name: each is asked what SAPI it is, and the
# first that answers "cli" is used for everything from here on.
_sg_find_php() {
  local _c
  SG_PHP=""
  for _c in "$(command -v php 2>/dev/null)" \
            /usr/local/cpanel/3rdparty/bin/php \
            /opt/cpanel/ea-php83/root/usr/bin/php \
            /opt/cpanel/ea-php82/root/usr/bin/php \
            /opt/cpanel/ea-php81/root/usr/bin/php \
            /usr/local/bin/php /usr/bin/php; do
    [[ -z "$_c" || ! -x "$_c" ]] && continue
    if [[ "$("$_c" -r 'echo PHP_SAPI;' 2>/dev/null)" == "cli" ]]; then
      SG_PHP="$_c"; return 0
    fi
  done
  return 1
}

# ── Dependencies ──────────────────────────────────────────────────────────────
# Which packages, under which names, on which system: backend/install/deps.sh,
# pinned per distribution by tests/test_linux_install_deps.py.
#
# REQUIRED pieces come first and are checked by asking PHP what it can load.
# If one is still missing after the attempt to install it, the installer stops
# HERE, naming it, before the cleanup below touches an existing installation.
# OPTIONAL pieces (ipset, ClamAV, the rootkit tools) never stop anything: the
# built-in engines cover the same ground and the panel says what is missing.
#
# PHP is never replaced. A server without PHP gets the distribution's own; one
# with a PHP older than 7.4 is left alone and the install stops, because a
# website may be running on that PHP. On cPanel no PHP is installed at all:
# cPanel manages its own.
# shellcheck source=backend/install/deps.sh
source "${SCRIPT_DIR}/backend/install/deps.sh" \
  || error "backend/install/deps.sh is missing from this package. Nothing was changed."
ss_os_detect || true
SS_EPEL_ADDED=0

# _sg_selinux_logs: label the log directory for systemd; say what happened.
_sg_selinux_logs() {
  ss_selinux_label_logs "$LOG_DIR"
  case $? in
    0) ok "SELinux: ${LOG_DIR} labelled var_log_t, so systemd can write the service logs" ;;
    1) warn "SELinux: could not label ${LOG_DIR}; the services cannot open their logs and will not start."
       warn "  Run: semanage fcontext -a -t var_log_t '${LOG_DIR}(/.*)?' && restorecon -RF ${LOG_DIR}" ;;
    3) warn "SELinux: ${LOG_DIR} labelled with chcon (semanage is not installed); a full relabel undoes it."
       warn "  Make it last: dnf install policycoreutils-python-utils, then run this installer again" ;;
  esac
  return 0
}
# The systems ServerScrub is tested on (SERV-110). One string, used by the
# warning below and the mode prompt, so the two cannot disagree (SERV-119).
SS_OS_SUPPORTED="AlmaLinux 8, 9 | Rocky Linux 8, 9 | Debian 12, 13 | Ubuntu 22.04, 24.04"
_SG_CPANEL_HOST=false
[[ -d /usr/local/cpanel || "$INSTALL_MODE" == "cpanel" ]] && _SG_CPANEL_HOST=true

if ! $REGISTER_ONLY && ! $_SG_CPANEL_HOST && [[ "$SS_OS_TESTED" != "1" ]]; then
  warn "${SS_OS_NAME:-This system} is not one of the systems ServerScrub is tested on:"
  warn "  ${SS_OS_SUPPORTED}"
  if $ANY_OS; then
    warn "--any-os given: installing anyway"
  elif [[ -t 0 ]]; then
    read -rp "  Install anyway? [y/N] " _SG_ANS
    [[ "$_SG_ANS" =~ ^[Yy] ]] || error "Not installed. Nothing was changed."
  else
    error "Not tested here and there is no terminal to ask. Nothing was changed. Run it again with --any-os to install anyway."
  fi
fi

_sg_find_php || true

# An update (update.sh runs this with --register-only) on a server installed
# before these checks existed: 4.40.3 never installed mbstring or zip. Missing
# extensions of the system's own PHP are installed; nothing else is touched.
if $REGISTER_ONLY && ! $SKIP_DEPS && [[ "$INSTALL_MODE" == "standalone" ]] && ! $_SG_CPANEL_HOST \
   && [[ -n "$SG_PHP" && -n "$SS_OS_FAMILY" ]]; then
  _SG_MISS="$(ss_php_missing_exts "$SG_PHP")"
  if [[ -n "$_SG_MISS" ]] && ss_php_from_os "$SS_OS_FAMILY" "$SG_PHP"; then
    read -r -a _SG_EXT <<< "$(ss_php_ext_pkgs "$SS_OS_FAMILY" "$(ss_php_short "$SG_PHP")" $_SG_MISS)"
    info "PHP lacks ${_SG_MISS}: installing ${_SG_EXT[*]}"
    ss_pkg_refresh "$SS_OS_FAMILY" || true
    ss_pkg_install "$SS_OS_FAMILY" "${_SG_EXT[@]}" 2>&1 | tail -3 | sed 's/^/    /' || true
    _SG_MISS="$(ss_php_missing_exts "$SG_PHP")"
  fi
  [[ -n "$_SG_MISS" ]] && warn "PHP ${SG_PHP} lacks ${_SG_MISS}: parts of ServerScrub fail until it is added"
fi

if ! $REGISTER_ONLY && ! $SKIP_DEPS; then
  section "Required packages"
  if [[ -z "$SS_OS_FAMILY" ]]; then
    warn "No package names known for ${SS_OS_NAME:-this system}: nothing is installed, only checked"
  else
    info "System: ${SS_OS_NAME} (${SS_OS_FAMILY} family)"
    ss_pkg_refresh "$SS_OS_FAMILY" || warn "apt-get update failed: installing from the package lists already here"
    declare -a _SG_REQ=()
    read -r -a _SG_REQ <<< "$(ss_missing_cmd_pkgs "$SS_OS_FAMILY") $(ss_ca_pkg "$SS_OS_FAMILY")"
    if ! $_SG_CPANEL_HOST; then
      if [[ -z "$SG_PHP" ]]; then
        _SG_STREAM="$(ss_php_module_stream "$SS_OS_FAMILY" "$SS_OS_MAJOR")"
        if [[ -n "$_SG_STREAM" ]]; then
          # An enabled stream someone chose, 7.4 or newer, is kept.
          _SG_ON="$(dnf -q module list --enabled php 2>/dev/null | awk '$1=="php"{print $2; exit}' || true)"
          if [[ "$_SG_ON" =~ ^([0-9]+)\.([0-9]+) ]] && (( BASH_REMATCH[1] * 100 + BASH_REMATCH[2] >= 704 )); then
            info "PHP module stream ${_SG_ON} is enabled: using it"
          else
            info "Enabling the PHP ${_SG_STREAM} module stream (this system's default, 7.2, is too old)"
            { dnf -y -q module reset php && dnf -y -q module enable "php:${_SG_STREAM}"; } >/dev/null 2>&1 \
              || error "Could not enable the php:${_SG_STREAM} module stream. Nothing else was changed."
          fi
        fi
        read -r -a _SG_FRESH <<< "$(ss_php_fresh_pkgs "$SS_OS_FAMILY")"
        _SG_REQ+=( "${_SG_FRESH[@]}" )
      else
        if ss_php_too_old "$SG_PHP"; then
          error "PHP $(ss_php_short "$SG_PHP") (${SG_PHP}) is older than ${SS_PHP_MIN_TEXT}. ServerScrub needs ${SS_PHP_MIN_TEXT} or newer and does not replace a PHP that websites may be using. Install PHP ${SS_PHP_MIN_TEXT}+ as the php command, then run this again. Nothing was changed."
        fi
        _SG_MISS="$(ss_php_missing_exts "$SG_PHP")"
        if [[ -n "$_SG_MISS" ]]; then
          if ss_php_from_os "$SS_OS_FAMILY" "$SG_PHP"; then
            read -r -a _SG_EXT <<< "$(ss_php_ext_pkgs "$SS_OS_FAMILY" "$(ss_php_short "$SG_PHP")" $_SG_MISS)"
            _SG_REQ+=( "${_SG_EXT[@]}" )
          else
            error "PHP at ${SG_PHP} lacks: ${_SG_MISS}. It is not this system's PHP package, so its extension packages are not guessed. Add these extensions to it, then run this again. Nothing was changed."
          fi
        fi
      fi
    fi
    if [[ ${#_SG_REQ[@]} -gt 0 ]]; then
      info "Installing: ${_SG_REQ[*]}"
      ss_pkg_install "$SS_OS_FAMILY" "${_SG_REQ[@]}" 2>&1 | tail -5 | sed 's/^/    /' || true
    fi
  fi

  # The check that counts: what is there now, whatever the package manager said.
  _sg_find_php || true
  [[ -z "$SG_PHP" ]] && error "No CLI PHP after the install attempt above. Install php-cli (php-cgi alone cannot run ServerScrub), then run this again. Nothing else was changed."
  ss_php_too_old "$SG_PHP" && error "PHP $(ss_php_short "$SG_PHP") is older than ${SS_PHP_MIN_TEXT}. Nothing else was changed."
  _SG_MISS="$(ss_php_missing_exts "$SG_PHP")"
  _SG_MISSC="$(ss_missing_cmds)"
  if [[ -n "$_SG_MISS" || -n "$_SG_MISSC" ]]; then
    [[ -n "$_SG_MISS" ]] && warn "PHP ${SG_PHP} lacks: ${_SG_MISS}"
    [[ -n "$_SG_MISSC" ]] && warn "Commands not found: ${_SG_MISSC}"
    error "Required pieces are missing (above). Install them, then run this again. Nothing else was changed."
  fi
  ok "Required: PHP $(ss_php_short "$SG_PHP") with ${SS_PHP_REQUIRED_EXTS// /, }; ${SS_REQUIRED_CMDS// /, }"

  # A cron package installed now is not running yet.
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    for _SG_CRON in crond cron; do
      if systemctl list-unit-files "${_SG_CRON}.service" 2>/dev/null | grep -q "^${_SG_CRON}.service"; then
        systemctl enable --now "${_SG_CRON}" >/dev/null 2>&1 || warn "Could not start ${_SG_CRON}: scheduled scans will not run"
        break
      fi
    done
  fi

  # ── Optional ──
  section "Optional packages"
  if [[ -n "$SS_OS_FAMILY" ]]; then
    ss_have ipset || { ss_pkg_install "$SS_OS_FAMILY" ipset >/dev/null 2>&1 && ok "ipset installed" || warn "ipset unavailable: large block lists use plain rules"; }

    _SG_WANT_CLAM=false
    ss_have clamscan || [[ -x /usr/local/cpanel/3rdparty/bin/clamscan ]] || _SG_WANT_CLAM=true
    _SG_WANT_RK=false
    if ! $SKIP_ROOTKIT_TOOLS; then ss_have rkhunter && ss_have chkrootkit || _SG_WANT_RK=true; fi

    # EPEL: announced, refusable, never on cPanel (cPanel cautions against it).
    if ss_needs_epel "$SS_OS_FAMILY" && ! $SKIP_EPEL && { $_SG_WANT_CLAM || $_SG_WANT_RK; }; then
      if $_SG_CPANEL_HOST; then
        SKIP_EPEL=true
      elif [[ ! -f /etc/yum.repos.d/epel.repo ]]; then
        info "ClamAV, rkhunter and chkrootkit come from EPEL on ${SS_OS_NAME}."
        info "EPEL is added but kept DISABLED: only these packages are taken from it."
        info "Refuse with --no-epel; the built-in engines then do the work."
        if [[ -t 0 ]]; then
          read -rp "  Add EPEL for these packages? [Y/n] " _SG_ANS
          [[ "$_SG_ANS" =~ ^[Nn] ]] && SKIP_EPEL=true
        fi
      fi
    fi

    if $_SG_WANT_CLAM; then
      read -r -a _SG_CLAM <<< "$(ss_clamav_pkgs "$SS_OS_FAMILY")"
      if ss_needs_epel "$SS_OS_FAMILY" && $SKIP_EPEL; then
        if $_SG_CPANEL_HOST; then
          ss_pkg_install "$SS_OS_FAMILY" "${_SG_CLAM[@]}" >/dev/null 2>&1 || true
        else
          info "ClamAV not installed (EPEL refused): the built-in pattern engine scans instead"
        fi
      else
        info "Installing ClamAV: ${_SG_CLAM[*]}"
        # Not in a pipeline: ss_pkg_install_epel sets SS_EPEL_ADDED in this shell.
        _SG_OUT="$(mktemp)"
        ss_pkg_install_epel "$SS_OS_FAMILY" "${_SG_CLAM[@]}" > "$_SG_OUT" 2>&1 || true
        tail -3 "$_SG_OUT" | sed 's/^/    /'; rm -f "$_SG_OUT"
      fi
      ss_have clamscan && ok "ClamAV installed" || warn "ClamAV unavailable: the built-in pattern engine scans instead"
    fi
  fi
fi

[[ -z "$SG_PHP" ]] && error "No CLI PHP found. Install php-cli (php-cgi alone cannot run this installer)."
ss_php_too_old "$SG_PHP" && error "PHP ${SS_PHP_MIN_TEXT}+ required (found PHP $(ss_php_short "$SG_PHP") at ${SG_PHP})"
PHP_VER="$(ss_php_short "$SG_PHP")"
ok "PHP $PHP_VER found: ${SG_PHP}"

# ── Pre-install cleanup ─────────────────────────────────────────────────────────
# Makes reinstalls clean: stops running services, refreshes code dirs so files
# deleted in newer versions don't linger, and sweeps legacy artifacts from old
# layouts. Data (database, logs, quarantine) is preserved on reinstall —
# uninstall.sh is the only thing that deletes data.
section "Pre-install cleanup"
if $REGISTER_ONLY; then
  info "Register-only mode — skipping cleanup, dirs, files, DB, services"
fi
if ! $REGISTER_ONLY && command -v systemctl >/dev/null 2>&1; then
  for _SVC in serverscrub-web serverscrub-monitor; do
    if systemctl is-active --quiet "${_SVC}" 2>/dev/null; then
      systemctl stop "${_SVC}" 2>/dev/null || true
      info "Stopped running service: ${_SVC}"
    fi
  done
fi
# Again: until the monitor was stopped it could still take a file away.
$REGISTER_ONLY || _sg_check_package "The installed version was not changed, its monitor was stopped."
if ! $REGISTER_ONLY && [[ -d "${INSTALL_DIR}" ]]; then
  info "Existing installation detected — refreshing code, keeping data"
  for _OLD in "${INSTALL_DIR}/backend" "${INSTALL_DIR}/frontend"; do
    [[ -d "${_OLD}" ]] && rm -rf "${_OLD}" && info "Removed stale code dir: ${_OLD}"
  done
fi
# Legacy artifacts from pre-3.2 layouts — harmless to sweep when absent
for _LEGACY in \
  /usr/local/cpanel/whostmgr/docroot/cgi/addon_serverscrub.cgi \
  /usr/local/cpanel/whostmgr/docroot/cgi/addon_serverscrub.cgi \
  /usr/local/cpanel/whostmgr/docroot/cgi/serverscrub \
  /usr/local/cpanel/whostmgr/docroot/cgi/addon_plugins/serverscrub.conf \
  /usr/local/cpanel/whostmgr/docroot/cgi/addon_plugins/serverscrub.conf \
  /var/cpanel/apps/serverscrub.conf; do
  [[ -e "${_LEGACY}" ]] && rm -rf "${_LEGACY}" && info "Removed legacy artifact: ${_LEGACY}"
done
ok "Pre-install cleanup complete"

# ── Mode selection ─────────────────────────────────────────────────────────────
section "Installation Mode"
if [[ -n "$INSTALL_MODE" ]]; then
  # Mode already known (--mode flag, --register-only, or detected from mode.php)
  info "Mode: ${BOLD}${INSTALL_MODE}${NC} (auto-detected)"
elif [[ ! -t 0 ]]; then
  # Non-interactive (piped) install with no prior mode. PROBE for cPanel rather
  # than assuming it — blindly defaulting to cpanel on a plain Linux box runs the
  # whole WHM registration path against nothing and leaves no working dashboard.
  if [[ -d /usr/local/cpanel ]]; then
    INSTALL_MODE="cpanel"
    info "Non-interactive — detected /usr/local/cpanel, mode: ${BOLD}cpanel${NC}"
  else
    INSTALL_MODE="standalone"
    info "Non-interactive — no cPanel found, mode: ${BOLD}standalone${NC}"
  fi
else
  echo ""
  echo -e "  ${BOLD}Select where you are installing ServerScrub:${NC}"
  echo ""
  echo -e "  ${CYAN}1)${NC} ${BOLD}cPanel / WHM Server${NC}"
  echo "     Integrates into WHM as a plugin. Uses cPanel authentication."
  echo "     Accessed via: WHM → Plugins → ServerScrub"
  echo ""
  echo -e "  ${CYAN}2)${NC} ${BOLD}Standalone Linux Server${NC} (no cPanel)"
  echo "     Self-contained browser dashboard. No cPanel required."
  echo "     Tested on: ${SS_OS_SUPPORTED}"
  # Since 4.41.1 a new panel answers on 127.0.0.1 only; it is reached
  # through an SSH tunnel, printed in full at the end of the install.
  echo "     Accessed via: SSH tunnel to 127.0.0.1:${SG_PORT} (shown at the end)"
  echo ""
  read -rp "  Enter choice [1/2]: " MODE_CHOICE
  case "$MODE_CHOICE" in
    2) INSTALL_MODE="standalone" ;;
    *) INSTALL_MODE="cpanel" ;;
  esac
  echo ""
  info "Mode: ${BOLD}${INSTALL_MODE}${NC}"
fi

# ── Migrate an older mode.php ─────────────────────────────────────────────────
# Installs made before 3.21.2 recorded SG_VERSION here. Because config.php loads
# this file and updates never rewrite it, that frozen value was reported as the
# running version -- an install first set up on 3.18.2 still called itself
# 3.18.2 after every update, and the update checker compared against it.
#
# Only the SG_VERSION line is removed. Everything else, above all
# SG_LICENSE_SECRET, is left exactly as the operator set it.
_MODE_PHP_EXISTING="${INSTALL_DIR}/backend/config/mode.php"
if [[ -f "$_MODE_PHP_EXISTING" ]] && grep -q "SG_VERSION" "$_MODE_PHP_EXISTING"; then
  cp -a "$_MODE_PHP_EXISTING" "${_MODE_PHP_EXISTING}.bak" 2>/dev/null || true
  sed -i "/define('SG_VERSION'/d" "$_MODE_PHP_EXISTING"
  ok "Removed the frozen SG_VERSION from mode.php (backup: mode.php.bak)"
fi

# ── Move quarantine off the root partition ────────────────────────────────────
# Quarantine MOVES infected files into its directory. That directory used to
# default to ${INSTALL_DIR}/quarantine, which is on / -- so on a hosting server,
# where customer data lives on a separate and far larger volume, a busy scan
# filled the root filesystem and took the machine down. It did, on a live server.
#
# Runs on --register-only too, because the installs that need moving are the
# ones being updated. Files are MOVED, never deleted: they are evidence, and
# some of them may be a customer's only copy of something.
#
# A DELIBERATE RELOCATION IS RESPECTED. This block used to compute the first
# writable big volume and write that into quarantine_dir unconditionally, on
# every --register-only run -- which is every update. So an admin who moved
# quarantine to a larger volume through the panel, because the one it was on
# filled up, had the setting silently moved back on the next update, and new
# quarantined files started landing on the full volume again. Filling a volume
# with quarantined files is the exact production incident this block exists to
# prevent, and it was reintroducing it once a release.
#
# Already-quarantined files were not lost: every threats row stores its own
# absolute quarantine_path, so restores still resolve. But the recovery path
# that reconstructs a location from the setting looks in the wrong directory
# after a clobber, and every NEW detection goes to the wrong volume.
#
# So the setting is now only written when there is nothing deliberate to
# respect: when it is unset, when it still points inside the install directory
# (on the root partition, which is the case this whole block exists to fix),
# or when it holds a value that is not a quarantine directory at all.

# Is this path plausibly a quarantine directory? Mirrors the check in
# update.sh and Scanner::moveQuarantine(). A quarantine directory is a NAMED
# SUBDIRECTORY -- never the top of a volume, never the per-account bind-mount
# tree, never a virtual filesystem.
_sg_quarantine_path_ok() {
    local d="${1%/}"
    [[ -n "$d" && "$d" == /* ]] || return 1
    [[ "$d" == */*/* ]] || return 1          # depth 1 (/home, /usr, /var) is not one
    case "$d" in
        /home/virtfs|/home/virtfs/*) return 1 ;;   # bind mounts of every account
        /proc/*|/sys/*|/dev/*)       return 1 ;;   # not real storage
    esac
    return 0
}

_SG_QUAR_OLD="${INSTALL_DIR}/quarantine"

# Where quarantine goes when nobody has chosen: the first writable big volume.
_SG_QUAR_AUTO=""
for _v in /home /var; do
  if [[ -d "$_v" && -w "$_v" ]]; then _SG_QUAR_AUTO="${_v}/.serverscrub/quarantine"; break; fi
done

# What is configured right now, if anything.
_SG_QUAR_SET=""
# Reads the database through PHP's SQLite, which ServerScrub already needs:
# the sqlite3 command is not installed by install.sh and is missing on many
# servers (SERV-124). Rows tab-separated; status 3 when it cannot be read.
_sg_sql() {  # _sg_sql DB SQL
    [[ -f "$1" ]] || return 3
    # The script goes in on STDIN, never as an argument (finding 32): on cPanel
    # `php` on PATH is often the ea_php_cli Perl wrapper, which dies on any
    # argument containing a newline -- and a multi-line `php -r` made every
    # read look like an unreadable database. And the PHP is one that answered
    # "cli", not whatever `php` is.
    local _SG_SQL_PHP="${SG_PHP:-}"
    if [[ -z "${_SG_SQL_PHP}" ]]; then _sg_find_php && _SG_SQL_PHP="${SG_PHP}" || return 3; fi
    "${_SG_SQL_PHP}" -d display_errors=stderr -- "$1" "$2" <<'SGSQL'
<?php
        try {
            $d = new PDO("sqlite:" . $argv[1], null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $d->exec("PRAGMA busy_timeout=5000");
            $s = $d->query($argv[2]);
            foreach ($s->fetchAll(PDO::FETCH_NUM) as $r) {
                echo implode("\t", array_map(function ($v) { return str_replace(["\t", "\n", "\r"], " ", (string) $v); }, $r)), "\n";
            }
        // No STDERR constant for a script read from stdin: it is opened.
        } catch (Throwable $e) { fwrite(fopen("php://stderr", "w"), $e->getMessage() . "\n"); exit(3); }
SGSQL
}
_SG_QUAR_DB="${INSTALL_DIR}/database/serverscrub.db"
_SG_QUAR_SET="$(_sg_sql "$_SG_QUAR_DB" "SELECT value FROM settings WHERE key='quarantine_dir';" 2>/dev/null || true)"

_SG_QUAR_NEW="$_SG_QUAR_AUTO"
_SG_QUAR_RECORD=true
if [[ -z "$_SG_QUAR_SET" ]]; then
  : # Nothing configured -- take the automatic location and record it.
elif ! _sg_quarantine_path_ok "$_SG_QUAR_SET"; then
  # A volume, a bind-mount tree, or something that is not storage. Versions
  # before 4.37.5 accepted these, and update.sh then tried to chmod -R them.
  warn "Configured quarantine_dir='${_SG_QUAR_SET}' is not a quarantine directory"
  warn "  — it is a whole volume, a bind-mount tree, or not real storage."
  warn "  Replacing it with ${_SG_QUAR_AUTO:-the default location}."
elif [[ "$_SG_QUAR_SET" == "${INSTALL_DIR}" || "$_SG_QUAR_SET" == "${INSTALL_DIR}/"* ]]; then
  info "Quarantine is still on the root partition — moving it off"
else
  # Somewhere specific, off the root partition: somebody chose this. Use it as
  # the destination, and do not touch the setting.
  _SG_QUAR_NEW="$_SG_QUAR_SET"
  _SG_QUAR_RECORD=false
  info "Quarantine stays where it was configured: ${_SG_QUAR_SET}"
fi

if [[ -n "$_SG_QUAR_NEW" ]]; then
  mkdir -p "$_SG_QUAR_NEW" 2>/dev/null || true
  chmod 700 "$(dirname "$_SG_QUAR_NEW")" 2>/dev/null || true
  chmod 700 "$_SG_QUAR_NEW" 2>/dev/null || true

  # Same filesystem? Then there is nothing to gain by moving.
  _SG_OLD_DEV=$(stat -c %d "$_SG_QUAR_OLD" 2>/dev/null || echo "x")
  _SG_NEW_DEV=$(stat -c %d "$_SG_QUAR_NEW" 2>/dev/null || echo "y")

  if [[ -d "$_SG_QUAR_OLD" && "$_SG_OLD_DEV" != "$_SG_NEW_DEV" ]]; then
    _SG_QUAR_SIZE=$(du -sh "$_SG_QUAR_OLD" 2>/dev/null | cut -f1)
    if [[ -n "$(ls -A "$_SG_QUAR_OLD" 2>/dev/null)" ]]; then
      info "Moving quarantine (${_SG_QUAR_SIZE:-unknown}) off the root partition…"
      if command -v rsync >/dev/null 2>&1; then
        # --ignore-existing: never over a file already there.
        rsync -a --ignore-existing --exclude=.serverscrub-quarantine --remove-source-files "$_SG_QUAR_OLD/" "$_SG_QUAR_NEW/" 2>/dev/null || true
      else
        # File by file, and never over an existing one. This copied the tree
        # and then removed the source wholesale, so anything quarantined in
        # between was deleted without ever having been copied.
        (cd "$_SG_QUAR_OLD" && find . -type f ! -name .serverscrub-quarantine -print0 | while IFS= read -r -d '' _qf; do
            mkdir -p "$_SG_QUAR_NEW/$(dirname "$_qf")" && mv -n "$_qf" "$_SG_QUAR_NEW/$_qf" || true
         done) 2>/dev/null || true
      fi
      find "$_SG_QUAR_OLD" -mindepth 1 -type d -empty -delete 2>/dev/null || true
      # By what is left, not by an exit status: rsync succeeds after skipping a
      # file whose name is already taken at the destination.
      if _sg_left="$(find "$_SG_QUAR_OLD" ! -type d ! -name .serverscrub-quarantine -print 2>/dev/null)" \
         && [[ -z "$_sg_left" ]]; then
        ok "  Quarantine moved to ${_SG_QUAR_NEW}"
      else
        warn "  Quarantine not completely moved: some files are still in ${_SG_QUAR_OLD}. Nothing was deleted"
      fi
    fi
  fi

  # Record the location so the app writes there from now on -- but only when
  # the value is not one somebody chose on purpose. See the note above.
  if $_SG_QUAR_RECORD \
     && [[ -f "$_SG_QUAR_DB" ]]; then
    _sg_sql "$_SG_QUAR_DB" \
      "INSERT INTO settings(key,value,updated_at) VALUES('quarantine_dir','${_SG_QUAR_NEW}',strftime('%s','now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at;" \
      2>/dev/null && ok "  Quarantine directory set to ${_SG_QUAR_NEW}"
  fi
fi

# ── Forget what a corrected rule taught (before containment, below) ───────────
#
# v4.39.2's self_healing_dropper flagged 13 ordinary Elementor, WooCommerce and
# Wordfence files. Every critical finding is fingerprinted before the policy
# runs, so a server that scanned those plugins on v4.39.2 kept flagging them
# from its learned store after the rule was fixed, and the findings stayed
# Active for the containment sweep below to quarantine. This acts ONLY on the
# files listed by sha256 in backend/data/withdrawn-false-positives.json: it
# forgets the fingerprints learned from them and closes their findings, unless
# something still flags the file. A file an operator taught by hand is kept.
# It is called at every install and upgrade (here, not update.sh, which is the
# OLD copy), but does the work only the first time a given list ships; every
# later call prints "Already done".
#
# POSITION MATTERS, twice. On install.sh --register-only (what update.sh runs)
# it must run BEFORE contain-active, or the upgrade quarantines Elementor from
# the learned store a moment before forgetting it -- so it is called here. On a
# full install the old code directory has been removed by this point and the
# new one is copied inside the INSTALL-ONLY span, so the CLI is not here yet;
# the first build of this fix was skipped in silence on that path. So it is
# called again just past the end of the span, if it has not run.
_SG_WD_RAN=false
_sg_withdraw_learned() {
  $_SG_WD_RAN && return 0
  [[ -x "$(command -v php 2>/dev/null)" && -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]] || return 0
  _SG_WD_RAN=true
  info "Forgetting what the corrected self_healing_dropper rule learned from false positives…"
  if _SG_WD_OUT="$(timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        learned withdraw self_healing_dropper 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed -n '1,2s/^/    /p'
    ok "  Known false positives on the shipped list withdrawn (once per list)"
  else
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
    warn "  Could not withdraw the known false positives — run by hand:"
    warn "    serverscrub learned withdraw self_healing_dropper"
  fi
  # 4.40.3 also learned WP Toolkit's sign-in (auth_cookie_in_dropin) and
  # WPForms' 404 stub (php_in_uploads), and went on taking them from the
  # learned store after the rules were corrected: same list, same step.
  local _r
  for _r in php_in_uploads auth_cookie_in_dropin; do
    if _SG_WD_OUT="$(timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
          learned withdraw "${_r}" 2>&1)"; then
      printf '%s\n' "$_SG_WD_OUT" | sed -n '1,2s/^/    /p'
    else
      printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
      warn "  Could not withdraw what ${_r} learned from known false positives; run by hand: serverscrub learned withdraw ${_r}"
    fi
  done
  # SERV-85: fingerprints learned from genuine files that are merely encoded.
  # Before contain-active as well, and once; a damaged file is left as it is.
  if _SG_WD_OUT="$(timeout 120 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        learned withdraw-weak 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
  else
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
    warn "  Could not forget the fingerprints of encoded files; the next update tries again"
  fi
  # Web addresses anybody may use, learned from links in malware: "site.com"
  # took a genuine plugin file. Before contain-active, and at every update.
  if _SG_WD_OUT="$(timeout 120 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        learned withdraw-hosts 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
  else
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
    warn "  Could not forget common web addresses; they no longer act, and the next update tries again"
  fi
  # What was learned from WordPress's and plugins' own files: 4.39.2 learned
  # WordPress 7.2's user.php, and the monitor went on removing it. Before
  # contain-active, and at every update.
  if _SG_WD_OUT="$(timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        learned withdraw-official 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
  else
    printf '%s\n' "$_SG_WD_OUT" | sed 's/^/    /'
    warn "  Could not forget the fingerprints of official files; run by hand: serverscrub learned withdraw-official"
  fi
  # SERV-77: genuine wordpress.org files an earlier version took. Listed and
  # marked in the panel; nothing is restored here.
  if _SG_WD_OUT="$(timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        quarantine genuine 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed -n '1,12s/^/    /p'
  else
    warn "  Could not look for genuine files in quarantine; run by hand: serverscrub quarantine genuine"
  fi
  # Official files that are gone from the sites, with or without a copy. A
  # list only: putting them back is the administrator's decision.
  if _SG_WD_OUT="$(timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" \
        quarantine missing 2>&1)"; then
    printf '%s\n' "$_SG_WD_OUT" | sed -n '1,12s/^/    /p'
  else
    warn "  Could not list official files missing from the sites; run by hand: serverscrub quarantine missing"
  fi
}
_sg_withdraw_learned

# ── Contain findings left sitting at status='active' ──────────────────────────
#
# Real-time detection used to record a threat and then, behind a bare
# auto_quarantine flag, either move the file with no notion of severity or do
# nothing whatsoever. Every finding it declined is still on the server, still
# executable, still listed as "Active" in the panel. Fixing the code path only
# changed what happens to the NEXT detection; the ones already there are the
# ones an operator is looking at.
#
# So the policy is applied to them, once, on upgrade. Not a second
# implementation of anything: `contain-active` walks the rows and calls
# Scanner::applyThreatPolicy on each, so the mass-detection bound, report-only
# feeds, the auto_quarantine switch and the severity mapping all apply exactly
# as they would to a fresh finding. With auto-quarantine off it is a no-op that
# prints why.
#
# This lives in install.sh, not update.sh, deliberately: an update runs the
# INSTALLED (old) update.sh, so a step added there would first run one release
# after it was written. install.sh --register-only is the new copy.
if [[ -x "$(command -v php 2>/dev/null)" && -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]]; then
  _SG_ACTIVE=$(_sg_sql "${INSTALL_DIR}/database/serverscrub.db" \
      "SELECT COUNT(*) FROM threats WHERE status='active';" 2>/dev/null || echo 0)
  if [[ "${_SG_ACTIVE:-0}" -gt 0 ]]; then
    info "Applying containment policy to ${_SG_ACTIVE} finding(s) left Active…"
    # Bounded, and never fatal: a server mid-incident can hold a lot of these,
    # and an update must not fail because containment had more to do than one
    # run allows. What is left is picked up by the next run or the button.
    if timeout 900 php "${INSTALL_DIR}/backend/cli/serverscrub.php" \
         contain-active --limit 500 2>&1 | tail -n 3 | sed 's/^/    /'; then
      ok "  Containment policy applied to findings that were left Active"
    else
      warn "  Containment sweep did not finish — run by hand:"
      warn "    serverscrub contain-active"
    fi
  fi
fi

# Per-scan logs accumulate one file per scan and were never pruned. On a server
# scanning nightly that is unbounded growth on the root partition too.
find "${LOG_DIR:-${INSTALL_DIR}/logs}" -name 'scan_*.log' -mtime +7 -delete 2>/dev/null || true

# ── Re-render the WAF config from the code just installed ─────────────────────
# The WAF config is generated, not shipped, so a release that changes what
# WAFInstaller writes reached no server until someone changed the WAF mode by
# hand. It cannot live in update.sh: an update runs the INSTALLED (old)
# update.sh -- it re-execs a private copy of itself, never the new one -- so a
# step added there only runs one release later. This file is the new one:
# update.sh calls the freshly installed install.sh --register-only.
# reapplyConfig() keeps the current mode, validates with apachectl and restores
# the previous file if Apache rejects the new one; with no WAF set up it does
# nothing. Non-fatal either way.
if $REGISTER_ONLY && [[ -f /etc/serverscrub/waf/serverscrub-waf.conf ]]; then
  _SG_WAF_SCRIPT="$(mktemp /tmp/sg-waf-reapply.XXXXXX)"
  cat > "$_SG_WAF_SCRIPT" <<'WAFEOF'
<?php
define('SG_API', true);
$root = getenv('SG_WAF_ROOT');
require_once $root . '/backend/config/config.php';
require_once $root . '/backend/lib/WAFInstaller.php';
$r = WAFInstaller::reapplyConfig();
if (!$r['configured']) { exit(0); }
echo $r['applied'] ? 'WAF config regenerated (mode: ' . $r['mode'] . ')' : 'WAF config left as it was: ' . $r['message'];
echo PHP_EOL;
exit($r['applied'] ? 0 : 1);
WAFEOF
  if _SG_WAF_OUT="$(SG_WAF_ROOT="$INSTALL_DIR" "$SG_PHP" "$_SG_WAF_SCRIPT" 2>&1)"; then
    if [[ -n "$_SG_WAF_OUT" ]]; then ok "$_SG_WAF_OUT"; fi
  else
    warn "${_SG_WAF_OUT:-WAF config regeneration failed}"
  fi
  rm -f "$_SG_WAF_SCRIPT"
fi

# Hand-written scanner rules (ModSecurity ids 39000-39011) from before 4.41.1.
# ServerScrub's scanner blocking (30120-30131) replaces them, with the limits
# and allow-list in the panel; a hand file left in place keeps refusing at its
# own limits whatever the panel says. The ids do not collide, so Apache keeps
# loading. Flagged, not removed: it is the operator's file. Only the two
# conf.d folders, top level, are read.
_sg_scanblock_hand_files() {
  local _d _f
  for _d in "$@"; do
    [[ -d "$_d" ]] || continue
    for _f in "$_d"/*.conf; do
      [[ -f "$_f" ]] || continue
      grep -Eq 'id:390(0[0-9]|1[01])[,"]' "$_f" 2>/dev/null && echo "$_f"
    done
  done
  return 0
}
_SG_HAND="$(_sg_scanblock_hand_files /etc/apache2/conf.d /etc/httpd/conf.d)"
if [[ -n "$_SG_HAND" ]]; then
  while IFS= read -r _f; do
    warn "Hand-written scanner rules found: ${_f} (ids 39000-39011)."
    warn "  ServerScrub's scanner blocking (WAF page) replaces them. To use the panel's limits and allow-list:"
    warn "  mv '${_f}' /root/ && apachectl -t && apachectl graceful"
  done <<< "$_SG_HAND"
fi

# Hand-written copies of the WAF exceptions ServerScrub now ships (SERV-223/
# 249/252/263; WAFAppExceptions, ids 30180-30186): rules 9913010-9913012 in
# cPanel's modsec2.user.conf. Reported, never edited: it is the operator's file,
# and the copies do no harm beside ours. The panel's WAF card says the same.
_SG_USERCONF=/etc/apache2/conf.d/modsec/modsec2.user.conf
if [[ -f "$_SG_USERCONF" ]]; then
  if [[ ! -r "$_SG_USERCONF" ]]; then
    warn "Could not read ${_SG_USERCONF}: cannot tell whether hand copies of ServerScrub's WAF exceptions are in it."
  else
    for _id in 9913010 9913011 9913012; do
      if grep -Eq "^[^#]*\bid[[:space:]]*:[[:space:]]*${_id}\b" "$_SG_USERCONF" 2>/dev/null; then
        warn "Rule ${_id} in ${_SG_USERCONF} is superseded by ServerScrub's shipped WAF exceptions; it is no longer needed. Remove it when convenient, then: apachectl -t && apachectl graceful"
      fi
    done
    if grep -Eqi '^[^#]*livewire/' "$_SG_USERCONF" 2>/dev/null; then
      warn "A Livewire rule in ${_SG_USERCONF} is superseded by ServerScrub's shipped WAF exception (30187); it is no longer needed. Remove it when convenient, then: apachectl -t && apachectl graceful"
    fi
  fi
fi

# ═══ INSTALL-ONLY SECTIONS (skipped in --register-only mode) ═══════════════════
if ! $REGISTER_ONLY; then

# ── Standalone: collect admin credentials ──────────────────────────────────────
if [[ "$INSTALL_MODE" == "standalone" ]]; then
  section "Admin Account Setup"

  # Credentials may arrive as flags/env (piped installs) — otherwise prompt.
  ADMIN_USER="${ADMIN_USER:-${SG_ADMIN_USER:-}}"
  ADMIN_PASS="${ADMIN_PASS:-${SG_ADMIN_PASS:-}}"

  if [[ -n "$ADMIN_PASS" ]]; then
    ADMIN_USER="${ADMIN_USER:-admin}"
    [[ ${#ADMIN_PASS} -ge 8 ]] || error "Admin password must be at least 8 characters."
    ok "Admin account: ${ADMIN_USER} (supplied via flag/env)"

  elif [[ ! -t 0 ]]; then
    # Non-interactive with no password supplied. NEVER prompt here — `read` would
    # hit EOF on the pipe, leave ADMIN_PASS empty, and spin the length-check loop
    # forever. Generate a strong one and surface it at the end of the install.
    ADMIN_USER="${ADMIN_USER:-admin}"
    if command -v openssl >/dev/null 2>&1; then
      ADMIN_PASS="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
    else
      ADMIN_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)"
    fi
    GENERATED_PASS=true
    warn "Non-interactive install — generated a random admin password."
    warn "It is printed at the end of this install. Save it, then change it."

  else
    echo "  Create the local admin account for the web dashboard."
    echo ""
    read -rp "  Admin username [admin]: " _IN_USER
    ADMIN_USER="${_IN_USER:-admin}"

    while true; do
      read -srp "  Admin password (min 8 chars): " ADMIN_PASS; echo
      [[ ${#ADMIN_PASS} -ge 8 ]] && break
      echo -e "  ${RED}Password too short — minimum 8 characters.${NC}"
    done

    read -srp "  Confirm password: " ADMIN_PASS2; echo
    [[ "$ADMIN_PASS" != "$ADMIN_PASS2" ]] && error "Passwords do not match"
    ok "Admin account: ${ADMIN_USER}"
  fi
fi

# ── Create directories ─────────────────────────────────────────────────────────
section "Creating directories"
mkdir -p "$INSTALL_DIR"/{database,logs,quarantine,tmp}
chmod 750 "$INSTALL_DIR"/{database,quarantine,logs}
ok "Directories created under $INSTALL_DIR"
_sg_selinux_logs

# ── Copy plugin files ──────────────────────────────────────────────────────────
section "Installing files"
# Copying only makes sense when the source is somewhere else.
#
# --register-only runs this file FROM ${INSTALL_DIR}, so SCRIPT_DIR and
# INSTALL_DIR are the same directory and every line below became
#   cp: '/usr/local/serverscrub/install.sh' and '...' are the same file
# on stderr. Harmless -- this script sets pipefail but not errexit, so it
# carried on -- but it printed three copy errors during every single update,
# which is exactly the kind of noise that trains an operator to ignore the
# output of an updater.
# Left by an uninstall that failed half way (finding 52): it would keep the
# scheduler and the log from ever running again.
rm -f "$INSTALL_DIR/.uninstalling" 2>/dev/null || true
if [[ "$(readlink -f "${SCRIPT_DIR}" 2>/dev/null)" != "$(readlink -f "${INSTALL_DIR}" 2>/dev/null)" ]]; then
  cp -r "${SCRIPT_DIR}/backend"  "$INSTALL_DIR/"
  cp -r "${SCRIPT_DIR}/frontend" "$INSTALL_DIR/"
  # The ops scripts a release carries (the CDN trio).
  #
  # Copied BY NAME, never as a directory. install.sh also runs from a git
  # checkout, where scripts/ holds publish.sh, make-release.sh, preflight.py
  # and the rest of the release machinery -- `cp -r scripts` would install all
  # of it onto the server. The list matches OPS_SCRIPTS in
  # scripts/make-release.sh, and tests/test_release_payload.php pins the two
  # together.
  mkdir -p "$INSTALL_DIR/scripts"
  for _ops in cdn-sync.sh cdn-setup.sh cdn-trigger-watch.sh; do
    [[ -f "${SCRIPT_DIR}/scripts/${_ops}" ]] &&       cp "${SCRIPT_DIR}/scripts/${_ops}" "$INSTALL_DIR/scripts/"
  done
  cp    "${SCRIPT_DIR}/VERSION"  "$INSTALL_DIR/"
  [[ -f "${SCRIPT_DIR}/install.sh"   ]] && cp "${SCRIPT_DIR}/install.sh"   "$INSTALL_DIR/"
  [[ -f "${SCRIPT_DIR}/update.sh"    ]] && cp "${SCRIPT_DIR}/update.sh"    "$INSTALL_DIR/"
  [[ -f "${SCRIPT_DIR}/uninstall.sh" ]] && cp "${SCRIPT_DIR}/uninstall.sh" "$INSTALL_DIR/"
  if [[ -s "${INSTALL_DIR}/backend/data/package-files.sha256" ]] && ! _sg_check_installed "$INSTALL_DIR"; then
    error "The files above did not arrive in ${INSTALL_DIR}. The installation is NOT complete. Run install.sh again."
  fi
else
  info "Running from ${INSTALL_DIR} — files are already in place, not copying"
fi
# The WHM appconfig is generated below, not copied from the tree.
# Keep SG_VERSION constant in config.php in sync with the VERSION file.
#
# THIS NEVER WORKED. The pattern had TWO spaces after the comma while the file
# has one, so the sed matched nothing -- and `|| true` swallowed it. The one
# mechanism meant to rescue a config.php that is out of step with VERSION has
# been a no-op since it was written, which is why a stale version could survive
# an update and still report success.
#
# Now whitespace-tolerant, and it VERIFIES rather than assuming: a sed that
# silently matches nothing is what caused this.
if [[ -f "${INSTALL_DIR}/backend/config/config.php" && "$SG_VERSION" != "unknown" ]]; then
  sed -i -E "s/define\('SG_VERSION',[[:space:]]*'[0-9][0-9.]*'\)/define('SG_VERSION', '${SG_VERSION}')/"       "${INSTALL_DIR}/backend/config/config.php" 2>/dev/null || true

  _CFG_VER="$(grep -oE "define\('SG_VERSION',[[:space:]]*'[0-9][0-9.]*'\)"               "${INSTALL_DIR}/backend/config/config.php" 2>/dev/null               | grep -oE "[0-9][0-9.]*" | head -1 || true)"
  if [[ "$_CFG_VER" == "$SG_VERSION" ]]; then
    ok "config.php reports v${SG_VERSION}"
  else
    warn "config.php still reports v${_CFG_VER:-unknown}, expected v${SG_VERSION}"
    warn "  The panel reads this value, so it would show the wrong version."
  fi
fi
ok "Files installed to $INSTALL_DIR"

# ── Set permissions ────────────────────────────────────────────────────────────
# `find -xdev` rather than `chmod -R`, and a line per tree.
#
# ${INSTALL_DIR}/quarantine is routinely a MOUNT POINT to the big volume -- the
# block above exists because quarantine on / filled the root partition -- and a
# recursive chmod walks straight through a mount into whatever is on the other
# side. -xdev stops at the boundary, which is also the correct scope: the files
# on the far side belong to the volume's own permissions, not to ours. The
# timeout is so a slow or wedged filesystem cannot leave an installer sitting on
# this line with nothing on screen, which is exactly how this was reported.
_sg_chmod_tree() {
    local mode="$1" dir="$2" rc=0
    [[ -d "$dir" ]] || return 0
    info "  chmod ${mode} ${dir}"
    if command -v timeout >/dev/null 2>&1; then
        timeout 300 find "$dir" -xdev -exec chmod "$mode" {} + 2>/dev/null
        rc=$?
    else
        find "$dir" -xdev -exec chmod "$mode" {} + 2>/dev/null
        rc=$?
    fi
    if [[ $rc -eq 124 ]]; then
        warn "  Timed out tightening ${dir} — finish by hand:"
        warn "    find ${dir} -xdev -exec chmod ${mode} {} +"
    fi
    return 0
}

chown -R root:nobody "$INSTALL_DIR" 2>/dev/null || chown -R root:root "$INSTALL_DIR"
_sg_chmod_tree 750 "$INSTALL_DIR"
_sg_chmod_tree 700 "$INSTALL_DIR/database"
_sg_chmod_tree 700 "$INSTALL_DIR/quarantine"
_sg_chmod_tree 700 "$INSTALL_DIR/logs"
chmod +x "$INSTALL_DIR/backend/cron/scan.php"
chmod +x "$INSTALL_DIR/backend/cron/scheduler.php" 2>/dev/null || true
chmod +x "$INSTALL_DIR/backend/cron/user-scans.php" 2>/dev/null || true
chmod +x "$INSTALL_DIR/backend/cron/admin-watch.php" 2>/dev/null || true
chmod +x "$INSTALL_DIR/backend/cron/wp-login-guard.php" 2>/dev/null || true
chmod +x "$INSTALL_DIR/backend/daemon/monitor.py"
[[ -f "$INSTALL_DIR/backend/cli/serverscrub.php" ]] && chmod +x "$INSTALL_DIR/backend/cli/serverscrub.php"
ok "Permissions set"

# ── Write mode.php ─────────────────────────────────────────────────────────────
cat > "${INSTALL_DIR}/backend/config/mode.php" << MODEPHP
<?php
// Written by install.sh — do not edit manually
//
// config.php defines SG_ROOT and SG_VERSION and THEN includes this file, so
// redefining them unconditionally emitted a "Constant already defined" warning
// on every single request. Guarded, so this file can be included either before
// config.php (as the CLI entry points do) or after it.
if (!defined('INSTALL_MODE')) { define('INSTALL_MODE', '${INSTALL_MODE}'); }
if (!defined('SG_ROOT'))      { define('SG_ROOT',      '${INSTALL_DIR}'); }
// SG_VERSION is deliberately NOT written here. It describes the code, not this
// installation, and this file is not rewritten by updates -- so a version
// recorded here would freeze at whatever was installed first and be reported
// for ever afterwards. config.php owns it.
// Licensing. SG_LICENSE_SECRET must match the salt configured in the WHMCS
// licensing addon — it is what makes a cached local key unforgeable. Supply it
// at install time with SG_LICENSE_SECRET=... ; the placeholder is deliberately
// obvious so a misconfiguration is visible rather than silently insecure.
define('SG_WHMCS_URL',     '${SG_WHMCS_URL:-https://clientarea.lagoonspace.net}');
define('SG_LICENSE_SECRET','${SG_LICENSE_SECRET:-CHANGEME_SET_IN_mode_php}');
MODEPHP
ok "Install mode recorded"

# Stamp the install time so the trial starts at install rather than at first
# login — otherwise a server set up and left alone would still show 3 full days
# whenever someone eventually opened the dashboard.
mkdir -p /var/lib/serverscrub 2>/dev/null || true
[[ -f /var/lib/serverscrub/installed-at ]] || date +%s > /var/lib/serverscrub/installed-at

# ── Initialize database ────────────────────────────────────────────────────────
section "Initialising database"
_SG_FRESH_DB=false
[[ -s "${INSTALL_DIR}/database/serverscrub.db" ]] || _SG_FRESH_DB=true
"$SG_PHP" -r "define('SG_ROOT', '$INSTALL_DIR'); define('SG_DB', '$INSTALL_DIR/database/serverscrub.db'); define('SG_LOGS', '$INSTALL_DIR/logs'); define('SG_TMP', '/tmp/serverscrub'); define('CPANEL_BASE', '/usr/local/cpanel'); define('CPANEL_USER', 'root'); define('SCAN_MAX_SIZE', 52428800); define('SIG_DIR', '$INSTALL_DIR/backend/signatures'); define('QUARANTINE_DIR', '$INSTALL_DIR/quarantine'); define('RBL_FEEDS', serialize([])); define('JWT_EXPIRY', 28800); define('INSTALL_MODE', '${INSTALL_MODE}'); define('SG_PORT', ${SG_PORT}); require_once '$INSTALL_DIR/backend/lib/Database.php'; \$db = Database::get(); Database::setSetting('install_mode', '${INSTALL_MODE}'); echo 'Database initialised' . PHP_EOL;"
ok "SQLite database ready"

# ── Set standalone admin credentials ──────────────────────────────────────────
if [[ "$INSTALL_MODE" == "standalone" ]]; then
  # Name and password on standard input, not in the command line, where ps
  # shows them and a quote in them would end the PHP string.
  printf '%s\0%s' "$ADMIN_USER" "$ADMIN_PASS" | "$SG_PHP" -r "define('SG_ROOT', '$INSTALL_DIR'); define('SG_DB', '$INSTALL_DIR/database/serverscrub.db'); define('SG_LOGS', '$INSTALL_DIR/logs'); define('SG_TMP', '/tmp/serverscrub'); define('CPANEL_BASE', '/usr/local/cpanel'); define('CPANEL_USER', 'root'); define('SCAN_MAX_SIZE', 52428800); define('SIG_DIR', '$INSTALL_DIR/backend/signatures'); define('QUARANTINE_DIR', '$INSTALL_DIR/quarantine'); define('RBL_FEEDS', serialize([])); define('JWT_EXPIRY', 28800); define('INSTALL_MODE', 'standalone'); define('SG_PORT', ${SG_PORT}); require_once '$INSTALL_DIR/backend/lib/Database.php'; require_once '$INSTALL_DIR/backend/lib/Auth.php'; [\$u, \$p] = explode(chr(0), stream_get_contents(STDIN), 2) + ['', '']; Auth::setLocalCredentials(\$u, \$p); echo 'Admin credentials stored' . PHP_EOL;"
  ok "Admin credentials stored (bcrypt)"

  # What to scan and watch. The default, /home, is where a cPanel server keeps
  # every site; a plain server usually keeps them in /var/www, which the
  # default left unscanned and unwatched. A new install takes whichever of the
  # two exist. An existing one keeps what its owner set and is only told.
  _SG_PATHS=""
  for _d in /home /var/www; do [[ -d "$_d" ]] && _SG_PATHS="${_SG_PATHS:+${_SG_PATHS},}${_d}"; done
  if $_SG_FRESH_DB && [[ -n "$_SG_PATHS" ]]; then
    if SG_SET_PATHS="$_SG_PATHS" "$SG_PHP" -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; Database::setSetting('scan_paths', (string) getenv('SG_SET_PATHS'));" >/dev/null 2>&1; then
      ok "Scanning and watching: ${_SG_PATHS}"
    else
      warn "Could not set the scan paths to ${_SG_PATHS}: set them in Settings"
    fi
  elif ! $_SG_FRESH_DB && [[ -d /var/www ]]; then
    _SG_NOW="$("$SG_PHP" -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; echo Database::setting('scan_paths', '/home');" 2>/dev/null || true)"
    if [[ -n "$_SG_NOW" && ",${_SG_NOW}," != *",/var/www,"* ]]; then
      info "Websites in /var/www are not scanned or watched (scan paths: ${_SG_NOW})."
      info "  To include them, add /var/www to the scan paths in Settings."
    fi
  fi
fi

# ── ClamAV detection and setup ────────────────────────────────────────────────
section "ClamAV setup"
# cPanel servers often install ClamAV outside the default PATH.
# Check all common locations before giving up.
CLAMSCAN_BIN=""
FRESHCLAM_BIN=""
for _BIN in \
  clamscan \
  /usr/bin/clamscan \
  /usr/local/bin/clamscan \
  /usr/local/cpanel/3rdparty/bin/clamscan \
  /opt/cpanel/ea-php*/root/usr/bin/clamscan \
  /opt/clamav/bin/clamscan; do
  # Expand globs, skip if not executable
  for _EXPANDED in $_BIN; do
    if [[ -x "${_EXPANDED}" ]] || command -v "${_EXPANDED}" >/dev/null 2>&1; then
      CLAMSCAN_BIN="${_EXPANDED}"; break 2
    fi
  done
done

for _BIN in \
  freshclam \
  /usr/bin/freshclam \
  /usr/local/bin/freshclam \
  /usr/local/cpanel/3rdparty/bin/freshclam \
  /opt/cpanel/ea-php*/root/usr/bin/freshclam \
  /opt/clamav/bin/freshclam; do
  for _EXPANDED in $_BIN; do
    if [[ -x "${_EXPANDED}" ]] || command -v "${_EXPANDED}" >/dev/null 2>&1; then
      FRESHCLAM_BIN="${_EXPANDED}"; break 2
    fi
  done
done

if [[ -n "${CLAMSCAN_BIN}" ]]; then
  ok "ClamAV found: ${CLAMSCAN_BIN}"
  # Record path so the scanner backend can use it directly
  "$SG_PHP" -r "define('SG_ROOT','${INSTALL_DIR}'); define('SG_DB','${INSTALL_DIR}/database/serverscrub.db'); define('SG_LOGS','${INSTALL_DIR}/logs'); define('SG_TMP','/tmp/serverscrub'); define('CPANEL_BASE','/usr/local/cpanel'); define('CPANEL_USER','root'); define('SCAN_MAX_SIZE',52428800); define('SIG_DIR','${INSTALL_DIR}/backend/signatures'); define('QUARANTINE_DIR','${INSTALL_DIR}/quarantine'); define('RBL_FEEDS',serialize([])); define('JWT_EXPIRY',28800); define('INSTALL_MODE','${INSTALL_MODE}'); define('SG_PORT',${SG_PORT}); require_once '${INSTALL_DIR}/backend/lib/Database.php'; Database::setSetting('clamscan_path','${CLAMSCAN_BIN}'); echo 'ClamAV path stored' . PHP_EOL;" 2>/dev/null || true
  if [[ -n "${FRESHCLAM_BIN}" ]]; then
    # On Debian/Ubuntu the clamav-freshclam DAEMON starts automatically on
    # install and holds a lock on the database directory. A manual freshclam run
    # then fails with "can't lock" — which previously surfaced as a vague
    # "signature update failed" and left a scanner with no signatures at all.
    # Stop it for the initial fetch, then hand the job back to it.
    _FC_WAS_RUNNING=false
    if systemctl is-active --quiet clamav-freshclam 2>/dev/null; then
      _FC_WAS_RUNNING=true
      systemctl stop clamav-freshclam 2>/dev/null || true
    fi

    # A first-time download is several hundred MB. Bounded so a slow or blocked
    # mirror cannot hang the installer indefinitely.
    info "Downloading ClamAV signatures (first run can take a few minutes)…"
    if timeout 900 "${FRESHCLAM_BIN}" --quiet 2>&1 | tail -3 | sed 's/^/    /'; then
      ok "ClamAV signatures downloaded"
    else
      warn "Signature download did not complete — the scheduler retries weekly"
    fi

    # Verify rather than assume. clamscan is unusable without a database, and
    # reporting the scanner as ready when it cannot match anything is worse than
    # saying so plainly.
    # The search list must include wherever THIS clamscan actually looks. On
    # cPanel, clamscan is /usr/local/cpanel/3rdparty/bin/clamscan and its
    # database lives under .../3rdparty/share/clamav -- not in any of the
    # distro locations. The installer therefore downloaded signatures
    # successfully and then reported, in the next breath, that there were none.
    # Ask the binary where it looks before falling back to a fixed list.
    _SIGDIR=""
    _SIGDIRS=()
    if command -v clamconf >/dev/null 2>&1; then
      _CONF_DIR="$(clamconf 2>/dev/null | sed -n 's/^DatabaseDirectory = "\(.*\)"$//p' | head -1)"
      [[ -n "$_CONF_DIR" ]] && _SIGDIRS+=( "$_CONF_DIR" )
    fi
    # .../bin/clamscan -> .../share/clamav, which covers the cPanel layout
    if [[ -n "${CLAMSCAN_BIN:-}" ]]; then
      _SIGDIRS+=( "$(dirname "$(dirname "$CLAMSCAN_BIN")")/share/clamav" )
    fi
    _SIGDIRS+=( /usr/local/cpanel/3rdparty/share/clamav                 /var/lib/clamav /usr/local/share/clamav /usr/share/clamav )

    for _d in "${_SIGDIRS[@]}"; do
      [[ -z "$_d" || ! -d "$_d" ]] && continue
      if [[ -f "$_d/main.cvd" || -f "$_d/main.cld" || -f "$_d/daily.cvd" || -f "$_d/daily.cld" ]]; then
        _SIGDIR="$_d"; break
      fi
    done
    if [[ -n "$_SIGDIR" ]]; then
      ok "Signature database present: ${_SIGDIR}"
    else
      warn "No ClamAV signature database found — malware scanning will fall back"
      warn "to the built-in pattern engine until signatures download successfully."
    fi

    # Hand ongoing updates to the daemon where one exists, so signatures stay
    # current between our weekly scheduler run.
    for _svc in clamav-freshclam freshclam clamav-freshclam.service; do
      if systemctl list-unit-files 2>/dev/null | grep -q "^${_svc}"; then
        systemctl enable --now "$_svc" 2>/dev/null && ok "Automatic signature updates enabled (${_svc})"
        break
      fi
    done
    $_FC_WAS_RUNNING && systemctl start clamav-freshclam 2>/dev/null || true
  else
    warn "freshclam not found — signatures will not be auto-updated"
  fi
else
  warn "ClamAV not detected in any standard location."
  info "  Checked: /usr/bin, /usr/local/bin, /usr/local/cpanel/3rdparty/bin, /opt/clamav/bin"
  info "  Scanning continues using the built-in pattern engine, which needs no"
  info "  signature database — ClamAV adds broader coverage rather than being required."
  info "  Install on AlmaLinux/Rocky: dnf install -y epel-release && dnf install -y --enablerepo=epel clamav clamav-freshclam"
  info "  Install on Debian/Ubuntu: apt install -y --no-install-recommends clamav clamav-freshclam"
  info "  Pattern-based scanning will be used until ClamAV is installed."
fi

# ── Kernel tuning for the inotify monitor ─────────────────────────────────────
# monitor.py watches the filesystem via inotify. The default per-user watch
# limit (often 8192) is far too low for a busy hosting server — the monitor
# silently stops receiving events once it's exhausted. Raise it persistently.
#
# SERV-87: never LOWER it. This wrote 1,048,576 on every run, so a server
# whose administrator had set 8,000,000 was cut back by an install. Now:
# what the monitor's memory guard allows (10% of RAM at ~1,324 bytes a
# folder: kernel ~1 KB + the monitor's own ~300 B), up to its 5,000,000
# bound plus the 8,192 headroom, never below 1,048,576, never below what the
# kernel already has. The numbers match monitor.py's WATCH_* constants.
section "Kernel tuning (inotify watch limit)"
SYSCTL_CONF="/etc/sysctl.d/60-serverscrub.conf"
_sg_watch_target() {
  local P="${SG_PROC_ROOT:-}" cur mem_kb want floor=1048576 top=$((5000000 + 8192))
  cur=$(cat "$P/proc/sys/fs/inotify/max_user_watches" 2>/dev/null || echo 0)
  [[ "$cur" =~ ^[0-9]+$ ]] || cur=0
  mem_kb=$(awk '/^MemTotal:/ {print $2; exit}' "$P/proc/meminfo" 2>/dev/null || echo 0)
  [[ "$mem_kb" =~ ^[0-9]+$ ]] || mem_kb=0
  want=$(( mem_kb * 1024 / 10 / 1324 + 8192 ))
  (( want > top )) && want=$top
  (( want < floor )) && want=$floor
  (( want < cur )) && want=$cur
  echo "$want"
}
SG_WATCHES=$(_sg_watch_target)
SG_INSTANCES=$(cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null || echo 0)
[[ "$SG_INSTANCES" =~ ^[0-9]+$ ]] || SG_INSTANCES=0
(( SG_INSTANCES < 1024 )) && SG_INSTANCES=1024
cat > "${SYSCTL_CONF}" << SYSCTLEOF
# ServerScrub — raise inotify limits for the real-time file monitor.
# Written by install.sh: never lower than the value the kernel already had.
fs.inotify.max_user_watches = ${SG_WATCHES}
fs.inotify.max_user_instances = ${SG_INSTANCES}
SYSCTLEOF
chmod 644 "${SYSCTL_CONF}"
if command -v sysctl >/dev/null 2>&1; then
  sysctl -p "${SYSCTL_CONF}" >/dev/null 2>&1 && \
    ok "inotify limits set (max_user_watches=${SG_WATCHES}, never lowered)" || \
    warn "sysctl reload failed — limits apply after next reboot; the monitor's panel shows the kernel as the limit until then"
else
  warn "sysctl not found — ${SYSCTL_CONF} written, applies after reboot"
fi

# ── Real-time monitor: Python dependency + systemd service ────────────────────
section "Real-time file monitor"
if ! command -v python3 >/dev/null 2>&1; then
  warn "Python 3 not found — real-time monitor unavailable"
else
  # inotify_simple ships in backend/daemon/vendor: no pip as root, and no
  # fallback to polling on a server that has no pip (every fresh one).
  if PYTHONPATH="${INSTALL_DIR}/backend/daemon/vendor" python3 -c 'import inotify_simple' 2>/dev/null; then
    ok "inotify engine available (bundled inotify_simple)"
  else
    warn "inotify_simple cannot be loaded: the monitor will poll instead"
  fi

  # The monitor reads the licence decision PHP publishes (hourly, from cron).
  # Started before the first one, it read "Unknown", stopped, and stayed
  # stopped until the scheduler started it again some minutes later.
  "$SG_PHP" -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/License.php'; License::publishFlag();" >/dev/null 2>&1 \
    || warn "Could not publish the licence state yet: the monitor starts at the next scheduler run"

  if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
    # Generate the service unit dynamically so paths match this installation
    cat > /etc/systemd/system/serverscrub-monitor.service << SVCEOF
[Unit]
Description=ServerScrub Real-Time File Monitor
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
Environment="SG_ROOT=${INSTALL_DIR}"
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/backend/daemon/monitor.py
Restart=on-failure
RestartSec=10
StandardOutput=append:${LOG_DIR}/monitor.log
StandardError=append:${LOG_DIR}/monitor.log
KillSignal=SIGTERM
TimeoutStopSec=10

[Install]
WantedBy=multi-user.target
SVCEOF
    chmod 644 /etc/systemd/system/serverscrub-monitor.service
    systemctl daemon-reload
    systemctl enable serverscrub-monitor 2>/dev/null
    systemctl start  serverscrub-monitor 2>/dev/null && \
      ok "Real-time monitor started" || warn "Monitor start failed — check: journalctl -u serverscrub-monitor"
  else
    nohup python3 "${INSTALL_DIR}/backend/daemon/monitor.py" \
      >> "${LOG_DIR}/monitor.log" 2>&1 &
    echo $! > "${INSTALL_DIR}/monitor.pid"
    ok "Real-time monitor started (background PID: $(cat ${INSTALL_DIR}/monitor.pid))"
  fi
fi

# ── Customer scan pickup service ──────────────────────────────────────────────
#
# A cPanel user presses "Scan my account" and expects it to start, not to be
# scheduled. A cron cannot do that: a minute is its floor, and whether it runs
# at all depends on a file in /etc/cron.d that an administrator can tidy away
# -- which is exactly what was found on a live server, where requests went
# unpicked-up for eight hours and every customer saw "Queued" and nothing else.
#
# So this is a service, looking every five seconds. The cron entry stays as a
# fallback for hosts without systemd, and the scheduler stays as a floor under
# both. All three take the same lock inside UserScanRequest::process(), so
# running all three at once is harmless.
section "Customer scan pickup"
if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
  cat > /etc/systemd/system/serverscrub-scans.service << SCANEOF
[Unit]
Description=ServerScrub Customer Scan Pickup
After=network.target

[Service]
Type=simple
User=root
ExecStart=${SG_PHP} ${INSTALL_DIR}/backend/cron/user-scans.php --watch --interval=5
# Always, not on-failure: the script recycles itself hourly on purpose rather
# than trusting a long-lived PHP process, and exits 0 when it does.
Restart=always
RestartSec=5
StandardOutput=append:${LOG_DIR}/cron.log
StandardError=append:${LOG_DIR}/cron.log
KillSignal=SIGTERM
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
SCANEOF
  chmod 644 /etc/systemd/system/serverscrub-scans.service
  systemctl daemon-reload
  systemctl enable serverscrub-scans 2>/dev/null
  if systemctl restart serverscrub-scans 2>/dev/null; then
    ok "Scan pickup running (requests start within ~5 seconds)"
  else
    warn "Scan pickup service failed to start — the cron entry will still"
    warn "  pick requests up within a minute. Check:"
    warn "    journalctl -u serverscrub-scans -n 50"
  fi
else
  info "No systemd — customer scans are picked up by cron, within a minute"
fi

# ── Write install manifest (uninstaller reads this) ───────────────────────────
# This has to come BEFORE anything that appends to it. It used to sit after the
# cron section, so the firewall section's two `>> "${MANIFEST}"` lines ran with
# MANIFEST unset and the installer printed
#   install.sh: line 622: : No such file or directory
# twice -- a redirect to an empty filename. Worse, the block below opens the
# file with `>`, so even had they worked those keys would have been truncated
# away, and the uninstaller would never have known about the firewall service
# it was supposed to remove.
if ! $REGISTER_ONLY; then
  {
    echo "INSTALL_MODE=${INSTALL_MODE}"
    echo "INSTALL_VERSION=${SG_VERSION}"
    echo "INSTALL_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "INSTALL_DIR=${INSTALL_DIR}"
    echo "CRON_FILE=${CRON_FILE}"
    echo "SOURCE_DIR=${SCRIPT_DIR}"
  } > "${MANIFEST}"
# Recorded after the manifest exists: the migration runs long before this
# point, and a line appended then would be thrown away by the truncation
# above.
[[ -n "${MIGRATED_FROM:-}" ]] && echo "MIGRATED_FROM=${MIGRATED_FROM}" >> "${MANIFEST}"
# Same for EPEL, added (disabled) for ClamAV before the install directory existed.
[[ "${SS_EPEL_ADDED:-0}" == "1" ]] && echo "EPEL_ADDED=1" >> "${MANIFEST}"
  info "Manifest started: ${MANIFEST}"
else
  info "Register-only — re-registering plugin against existing install"
fi

# ── Built-in firewall ─────────────────────────────────────────────────────────
# The product ships its own packet-filter manager so an operator does not have
# to install and learn a separate firewall first. It defers to CSF or firewalld
# when either is already in charge — overwriting a firewall the server is
# already managing would be worse than adding nothing.
section "Firewall engine"
FW_INIT="$("$SG_PHP" -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/FirewallEngine.php'; \$i = FirewallEngine::backendInfo(); echo \$i['backend'];" 2>/dev/null || echo unknown)"
info "Detected firewall backend: ${FW_INIT}"

if [[ "$FW_INIT" == "none" ]]; then
  # Nothing usable present — install a packet filter rather than leaving the
  # firewall UI inert. nftables is the modern default on every supported distro.
  warn "No packet filter found — installing nftables…"
  if   command -v dnf >/dev/null 2>&1; then dnf install -y -q nftables >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q nftables >/dev/null 2>&1
  elif command -v apt-get >/dev/null 2>&1; then apt-get install -y -q --no-install-recommends nftables >/dev/null 2>&1
  fi
  command -v nft >/dev/null 2>&1     && ok "nftables installed"     || warn "Could not install nftables — the firewall UI will be read-only"
fi

"$SG_PHP" -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/FirewallEngine.php'; \$r = FirewallEngine::initialise(); echo (\$r['success'] ? 'OK ' : 'FAIL ') . (\$r['message'] ?? \$r['error'] ?? '');" 2>&1 | sed 's/^/  /' || warn "Firewall init reported an error"

# Restore rules at boot. nftables and iptables keep rules in kernel memory only,
# so without this every block silently disappears on reboot while the database
# still reports them as active — the product claiming protection it is not
# providing.
if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
  cat > /etc/systemd/system/serverscrub-firewall.service << FWEOF
[Unit]
Description=ServerScrub firewall rule restore
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${SG_PHP} -r "define('SG_API',true); require_once '${INSTALL_DIR}/backend/config/config.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/FirewallEngine.php'; FirewallEngine::restore();"

[Install]
WantedBy=multi-user.target
FWEOF
  chmod 644 /etc/systemd/system/serverscrub-firewall.service
  systemctl daemon-reload
  systemctl enable serverscrub-firewall 2>/dev/null && ok "Boot-time rule restore enabled"
  echo "FIREWALL_SERVICE=/etc/systemd/system/serverscrub-firewall.service" >> "${MANIFEST}"
fi
echo "FIREWALL_BACKEND=${FW_INIT}" >> "${MANIFEST}"
# The firewall was just changed: check it still works and the server can
# still be reached and still send (backend/install/deps.sh, ss_net_check).
info "Checking the network after the firewall change…"
if ss_net_check | sed 's/^/    /'; then
  ok "Firewall and network checked"
else
  warn "A network check failed (above). If firewalld is not running: journalctl -u firewalld -n 20"
fi
# Recorded here, not in the section that creates it: the manifest is written
# below that section, with `>`, so a key appended earlier is truncated away and
# the uninstaller never learns about the service it is supposed to remove.
if [[ -f /etc/systemd/system/serverscrub-scans.service ]]; then
  echo "SCANS_SERVICE=/etc/systemd/system/serverscrub-scans.service" >> "${MANIFEST}"
fi

# ── Cron jobs ──────────────────────────────────────────────────────────────────
section "Cron jobs"
cat > "${CRON_FILE}" << CRONEOF
# ServerScrub — scheduled tasks
MAILTO=""
# Task scheduler — decides what is due from the user's Settings. Runs every
# 15 min; exits silently when nothing is due. Schedules are changed in the UI,
# NOT by editing this file.
*/15 * * * * root ${SG_PHP} ${INSTALL_DIR}/backend/cron/scheduler.php >> ${LOG_DIR}/cron.log 2>&1
#
# Customer scan requests, every minute.
#
# A cPanel user presses "Scan my account" and the page leaves a request file in
# their own home; it cannot start a scan itself. This notices. It used to be
# the scheduler's job, which meant pressing the button and watching nothing
# happen for up to fifteen minutes -- long enough to press it again and then
# open a ticket.
#
# Cheap by design: a glob and one stat per account, and on the common tick
# there is nothing to do. It does not scan -- it asks Scanner::startScan(),
# which still enforces scan_max_concurrent and refuses while a backup is
# running, so a minute interval cannot pile work onto a busy server.
* * * * * root ${SG_PHP} ${INSTALL_DIR}/backend/cron/user-scans.php >> ${LOG_DIR}/cron.log 2>&1
#
# WordPress administrator watch: every site every 10 minutes, lock-outs checked
# again after 1 and 10. Each minute it usually only reads two settings.
* * * * * root ${SG_PHP} ${INSTALL_DIR}/backend/cron/admin-watch.php >> ${LOG_DIR}/cron.log 2>&1
# WordPress sign-in brute force, per address over every site: new log bytes only.
* * * * * root ${SG_PHP} ${INSTALL_DIR}/backend/cron/wp-login-guard.php >> ${LOG_DIR}/cron.log 2>&1
# Planted mailboxes (SERV-194): mailbox lists, folder dates, new sign-in lines. 30 s cap.
*/5 * * * * root ${SG_PHP} ${INSTALL_DIR}/backend/cron/mailbox-watch.php >> ${LOG_DIR}/cron.log 2>&1
#
# There is deliberately NO separate update-check entry here any more. There used
# to be one at 08:00 that only cached a notice, while the scheduler's
# 'autoupdate' task both checks and installs -- so the two disagreed about who
# owned updating, and the one that actually ran first did nothing. Updating is
# configured in the UI like every other schedule.
# backend/cron/update-check.php is kept for manual use and for anyone with the
# old line still in place.
CRONEOF
chmod 644 "${CRON_FILE}"

# Verify what was actually written, rather than announcing success.
#
# A live server was found with no user-scans line in this file at all. Every
# customer who pressed "Scan my account" got a card saying "Queued" and
# nothing else, for eight hours, because the one thing that picks requests up
# was not scheduled -- and the installer had cheerfully printed "Cron jobs
# installed" on its way past. The write is the easy part; whether the line is
# there afterwards is the part worth checking.
_cron_missing=""
for _need in scheduler.php user-scans.php admin-watch.php wp-login-guard.php mailbox-watch.php; do
  grep -q "cron/${_need}" "${CRON_FILE}" 2>/dev/null || _cron_missing="${_cron_missing} ${_need}"
done
if [[ -n "$_cron_missing" ]]; then
  warn "Cron file written but these entries are MISSING:${_cron_missing}"
  warn "  ${CRON_FILE} is not scheduling them. Customer scan requests and"
  warn "  scheduled scans will not run. Check that file by hand."
else
  ok "Cron jobs installed to ${CRON_FILE} (scheduler + customer scan pickup)"
fi

# The PHP the cron lines will use, verified now rather than at 03:00.
if [[ ! -x "$SG_PHP" ]]; then
  warn "Cron entries reference ${SG_PHP}, which is not executable."
  warn "  Every scheduled task will fail silently. Fix SG_PHP and re-run."
fi

# On SELinux-enforcing hosts (CloudLinux/RHEL) a freshly written /etc/cron.d
# file lacks the system_cron_spool_t context and crond will refuse to run it.
if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]; then
  if command -v semanage >/dev/null 2>&1; then
    semanage fcontext -a -t system_cron_spool_t "${CRON_FILE}" 2>/dev/null || true
  fi
  command -v restorecon >/dev/null 2>&1 && restorecon -Fv "${CRON_FILE}" 2>/dev/null || true
  ok "SELinux context applied to ${CRON_FILE}"
fi

fi  # ═══ end INSTALL-ONLY SECTIONS ═══════════════════════════════════════════════

# Old copies of it beside it are crontabs too: cron runs every file in
# /etc/cron.d, and earlier updaters left serverscrub.pre-<version> and
# serverscrub.pre-cronfix there, so every task ran two or three times. Outside the
# install-only sections: every update runs this (--register-only); they are kept under the install.
_sg_moved="$(ss_cron_sweep "$(dirname "${CRON_FILE}")" "${INSTALL_DIR}/backups/cron" 2>/dev/null || echo 0)"
[[ "${_sg_moved:-0}" != "0" ]] && ok "Moved ${_sg_moved} old copies of the cron file out of $(dirname "${CRON_FILE}") to ${INSTALL_DIR}/backups/cron (cron ran them too)"

# The administrator watch line (4.42.0). Here, outside the install-only span,
# because update.sh runs the OLD copy of itself: a line it is meant to add
# arrives one release late. install.sh --register-only is the new copy.
if [[ -f "${CRON_FILE}" ]] && ! grep -q 'cron/admin-watch\.php' "${CRON_FILE}" 2>/dev/null; then
  _sg_php_aw="$(grep -m1 -o '^[^#]*root [^ ]*php[^ ]*' "${CRON_FILE}" 2>/dev/null | awk '{print $NF}' || true)"
  _sg_php_aw="${_sg_php_aw:-${SG_PHP:-/usr/bin/php}}"
  {
    echo "#"
    echo "# WordPress administrator watch: every site every 10 minutes, lock-outs checked again after 1 and 10."
    echo "* * * * * root ${_sg_php_aw} ${INSTALL_DIR}/backend/cron/admin-watch.php >> ${INSTALL_DIR}/logs/cron.log 2>&1"
  } >> "${CRON_FILE}"
  chmod +x "${INSTALL_DIR}/backend/cron/admin-watch.php" 2>/dev/null || true
  ok "Administrator watch scheduled in ${CRON_FILE}"
fi

# The WordPress sign-in guard line (SERV-135). Here, outside the install-only
# span, because update.sh runs the OLD copy of itself: a line it is meant to
# add arrives one release late. install.sh --register-only is the new copy.
if [[ -f "${CRON_FILE}" ]] && ! grep -q 'cron/wp-login-guard\.php' "${CRON_FILE}" 2>/dev/null; then
  _sg_php_wpl="$(grep -m1 -o '^[^#]*root [^ ]*php[^ ]*' "${CRON_FILE}" 2>/dev/null | awk '{print $NF}' || true)"
  _sg_php_wpl="${_sg_php_wpl:-${SG_PHP:-/usr/bin/php}}"
  {
    echo "#"
    echo "# WordPress sign-in brute force, per address over every site: new log bytes only."
    echo "* * * * * root ${_sg_php_wpl} ${INSTALL_DIR}/backend/cron/wp-login-guard.php >> ${INSTALL_DIR}/logs/cron.log 2>&1"
  } >> "${CRON_FILE}"
  chmod +x "${INSTALL_DIR}/backend/cron/wp-login-guard.php" 2>/dev/null || true
  ok "WordPress sign-in guard scheduled in ${CRON_FILE}"
fi
# Sending limit on Postfix (SERV-139): plain Linux with Postfix only. Here,
# outside the install-only span, so an update adds it too.
if ! $_SG_CPANEL_HOST && command -v postconf >/dev/null 2>&1 \
   && [[ -f "${INSTALL_DIR}/backend/install/postfix-sendlimit.sh" ]]; then
  bash "${INSTALL_DIR}/backend/install/postfix-sendlimit.sh" install "${INSTALL_DIR}" "${LOG_DIR}" \
    || warn "Postfix sending limit not installed: mail flows, but per-user limits are NOT enforced"
fi

# The planted-mailbox watch (SERV-194). Outside the install-only span for the
# same reason as the two above: update.sh runs the old copy of itself.
if [[ -f "${CRON_FILE}" ]] && ! grep -q 'cron/mailbox-watch\.php' "${CRON_FILE}" 2>/dev/null; then
  _sg_php_mbw="$(grep -m1 -o '^[^#]*root [^ ]*php[^ ]*' "${CRON_FILE}" 2>/dev/null | awk '{print $NF}' || true)"
  _sg_php_mbw="${_sg_php_mbw:-${SG_PHP:-/usr/bin/php}}"
  {
    echo "# Planted mailboxes (SERV-194): mailbox lists, folder dates, new sign-in lines. 30 s cap."
    echo "*/5 * * * * root ${_sg_php_mbw} ${INSTALL_DIR}/backend/cron/mailbox-watch.php >> ${INSTALL_DIR}/logs/cron.log 2>&1"
  } >> "${CRON_FILE}"
  chmod +x "${INSTALL_DIR}/backend/cron/mailbox-watch.php" 2>/dev/null || true
  ok "Planted-mailbox watch scheduled in ${CRON_FILE}"
fi

# Mailbox Lock on plain Linux (SERV-194): Dovecot must consult ServerScrub's
# deny list before its real passdb. Does nothing on cPanel (cPanel has its own
# suspend). The script keeps the change only if Dovecot accepts it.
if [[ -f "${INSTALL_DIR}/backend/install/mailbox-lock-setup.sh" ]]; then
  bash "${INSTALL_DIR}/backend/install/mailbox-lock-setup.sh" "${INSTALL_DIR}" \
    || warn "Mailbox Lock setup did not finish; Lock will say \"not available\""
fi
# An update reaches servers installed before the label existed (see above).
$REGISTER_ONLY && [[ -d "$LOG_DIR" ]] && _sg_selinux_logs
# And the firewall restore unit written before 4.41: After= and Before= the
# same target, a cycle systemd breaks at boot by deleting the job.
_SG_FWU=/etc/systemd/system/serverscrub-firewall.service
if $REGISTER_ONLY && [[ -f "$_SG_FWU" ]] && grep -q '^After=network-pre.target$' "$_SG_FWU"; then
  sed -i 's/^After=network-pre.target$/After=local-fs.target/' "$_SG_FWU" \
    && systemctl daemon-reload 2>/dev/null && ok "Firewall restore unit: boot ordering fixed"
fi

# Full install: the CLI exists only from here (see "Forget what a corrected
# rule taught" above). No-op if it already ran before contain-active.
_sg_withdraw_learned
$_SG_WD_RAN || info "  Skipping the learned-fingerprint re-check (no PHP or no CLI)"

# ── Close out scan rows whose worker is gone ──────────────────
#
# A scheduled full /home scan sat at status 'running' for 57 hours on a live
# server, and because one scan at a time is the rule, the daily schedule
# refused to start for two days -- every fifteen minutes, in silence. The row
# looked alive because liveness was "does /proc/<pid> exist", and on a host
# with 132 accounts that pid had been reused by something else entirely.
#
# The fix is in the code, but the row that is already stuck is still stuck
# after installing it: nothing reconciles until the scheduler's next tick, and
# an operator should not have to run a command to make the panel stop lying.
#
# POSITION MATTERS. This sat above the INSTALL-ONLY span, where the CLI it
# calls does not exist yet on a full install -- the old code directory has
# been removed by then and the new one is copied further down -- so the guard
# was false and the whole block was skipped in silence, on the one path whose
# comment claimed it ran. Here, just past the end of that span, the files are
# in place on BOTH paths: a full install and install.sh --register-only, which
# is what update.sh runs.
#
# In install.sh rather than update.sh because an update runs the INSTALLED
# (old) update.sh, so a step added there would first run one release after it
# was written.
#
# Bounded and read-only on the filesystem: at most 50 in-progress rows, one
# look at the process table, nothing under /home walked. Never fatal.
if [[ -n "${SG_PHP:-}" && -f "${INSTALL_DIR}/backend/cli/serverscrub.php" \
      && -f "${INSTALL_DIR}/database/serverscrub.db" ]]; then
  if _SG_REAP_OUT="$("$SG_PHP" "${INSTALL_DIR}/backend/cli/serverscrub.php" scan-reap 2>&1)"; then
    printf '%s\n' "$_SG_REAP_OUT" | sed 's/^/    /'
    ok "  In-progress scan rows reconciled against what is really running"
  else
    warn "  Could not reconcile in-progress scan rows — run by hand:"
    warn "    serverscrub scan-reap"
  fi
else
  # Said out loud rather than skipped quietly: a reconcile that did not happen
  # is the difference between a panel that tells the truth after an upgrade and
  # one that does not.
  info "  Skipping the in-progress scan reconcile (no database or no CLI yet)"
fi

# SERV-218: off cPanel, nginx's access logs are written where the web server
# user (and so every site) can write them, and the flood guard and WP login
# guard refuse to believe them. Here, not in update.sh, so an upgrade does it
# in the same release. Originals kept; uninstall.sh puts them back. Bounded:
# one folder, one level deep, at most 200 logs. Never fatal.
if [[ -n "${SG_PHP:-}" && -f "${INSTALL_DIR}/backend/cli/serverscrub.php" && -d /var/log/nginx ]]; then
  if _SG_NGL_OUT="$("$SG_PHP" "${INSTALL_DIR}/backend/cli/serverscrub.php" nginx-logs apply 2>&1)"; then
    printf '%s\n' "$_SG_NGL_OUT" | sed 's/^/    /'
    ok "  nginx access logs are root's and read by the flood guard"
  else
    printf '%s\n' "$_SG_NGL_OUT" | sed 's/^/    /'
    warn "  Some nginx access logs are still writable by websites and are NOT read (shown in the panel)"
  fi
fi


# ── Firewall & WAF integration (CSF/LFD + ModSecurity) ─────────────────────────
# These wire ServerScrub into the server's existing security stack. They are
# idempotent (guarded by grep) so they run safely on both fresh installs and
# --register-only upgrades. All entries are removed by uninstall.sh.
SG_ETC="/etc/serverscrub"
mkdir -p "${SG_ETC}"

# ── CSF / LFD (ConfigServer Firewall) ──
# Firewall.php already speaks `csf -a/-d` at runtime; here we register the
# persistent include files CSF reads on every restart, and exempt
# ServerScrub's own long-running root daemons from LFD process tracking so they are
# never flagged or killed.
section "CSF / LFD firewall integration"

# ── Sentinel Gate's CSF includes, left behind ──
# Before the rename, csf.allow and csf.ignore each carried
#   Include /etc/sentinel-gate/csf_allow.txt   (and csf_ignore.txt)
# The legacy WAF cleanup above deletes /etc/sentinel-gate but never looked in
# /etc/csf, so on every migrated server every `csf -r` printed
#   *Error* File does not exist: [/etc/sentinel-gate/csf_allow.txt]
# for a file this installer deleted. An operator taught to ignore CSF errors
# will ignore a real one.
#
# WHERE this runs is the fix as much as WHAT it does. Not inside the
# LEGACY_WAF_DIR block: that has already run once on every affected server and
# removed the directory, so it never runs again. Not inside any REGISTER_ONLY
# guard: update.sh reaches this file only through --register-only. Not gated on
# /usr/sbin/csf: a server with CSF removed but /etc/csf left behind still gets
# clean files, and simply gets no reload. When CSF is present, the reload just
# below applies the change; this step adds no reload of its own.
#
# Strict match only -- `Include`, whitespace, then a path under
# /etc/sentinel-gate/. A comment that merely mentions sentinel-gate is the
# operator's and stays. Every other byte of the file is kept; a file with no
# match is not rewritten at all. The rewrite goes to a temp file beside the
# original and is mv'd over it, so a failure leaves the original intact. A
# symlinked file is rewritten at its target, so the link stays a link. A
# hard-linked file is never rewritten: it is reported, line by line, for the
# operator to fix, because no safe rewrite keeps every name pointing at it.
#
# The same function is in uninstall.sh, byte for byte, and
# tests/test_legacy_csf_include_cleanup.php fails if the two drift. It is
# duplicated rather than shared from a sourced file because update.sh copies a
# fixed file list, and a new helper file would not reach the server until the
# release after.
_ss_strip_legacy_csf_includes() {
  local _f="$1" _re _hits _rc=0 _real _tmp _trail=0 _l
  _re=$'^[ \t]*Include[ \t]+/etc/sentinel-gate/'
  [[ -f "${_f}" ]] || return 0

  # -a: a stray NUL or non-UTF-8 byte must not turn the matched lines into
  # grep's "Binary file ... matches", which is what would then be reported.
  _hits=$(grep -a -E -- "${_re}" "${_f}" 2>/dev/null) || _rc=$?
  [[ ${_rc} -eq 1 ]] && return 0
  if [[ ${_rc} -ne 0 ]]; then
    warn "  Could not read ${_f} to check for stale Sentinel Gate includes."
    warn "  Remove any 'Include /etc/sentinel-gate/...' line from it by hand."
    return 0
  fi

  # Rewrite the file a symlink points at, not the link: mv over the link
  # would turn it into a plain copy and leave the stale line in the target.
  _real=$(readlink -f -- "${_f}" 2>/dev/null) || _real=""
  [[ -n "${_real}" && -f "${_real}" ]] || _real="${_f}"

  # Hard-linked: left alone. mv would split this name from the others, which
  # keep the stale line, and writing in place truncates before it writes, so
  # a failed or interrupted write empties csf.allow. Neither is acceptable for
  # a cosmetic fix; the operator gets the exact lines instead.
  if [[ "$(stat -c %h -- "${_real}" 2>/dev/null || echo 1)" -gt 1 ]]; then
    warn "  ${_f} is hard-linked, so it was not rewritten. Remove by hand:"
    while IFS= read -r _l; do
      warn "    ${_l%$'\r'}"
    done <<< "${_hits}"
    return 0
  fi

  # Keep a missing final newline missing: only the matched lines may change.
  [[ -z "$(tail -c 1 "${_real}" 2>/dev/null)" ]] && _trail=1

  # BINMODE=3 keeps a CRLF line's \r: Windows gawk strips it otherwise, and
  # every other awk ignores the variable.
  _tmp=$(mktemp "${_real}.ss-XXXXXX" 2>/dev/null) || _tmp=""
  if [[ -n "${_tmp}" ]] \
     && cp -p "${_real}" "${_tmp}" 2>/dev/null \
     && awk -v BINMODE=3 -v re="${_re}" -v trail="${_trail}" '
          $0 ~ re { next }
          { if (n++) printf "\n"; printf "%s", $0 }
          END { if (n && trail) printf "\n" }' "${_real}" > "${_tmp}" 2>/dev/null \
     && mv -f "${_tmp}" "${_real}" 2>/dev/null; then
    while IFS= read -r _l; do
      ok "  Removed stale Sentinel Gate include from ${_f}: ${_l%$'\r'}"
    done <<< "${_hits}"
    return 0
  fi

  [[ -n "${_tmp}" ]] && rm -f "${_tmp}" 2>/dev/null
  warn "  Could not rewrite ${_f} (immutable or read-only?). Remove by hand:"
  while IFS= read -r _l; do
    warn "    ${_l%$'\r'}"
  done <<< "${_hits}"
  return 0
}
_ss_strip_legacy_csf_includes /etc/csf/csf.allow
_ss_strip_legacy_csf_includes /etc/csf/csf.ignore

if [[ -f /usr/sbin/csf ]]; then
  touch "${SG_ETC}/csf_allow.txt" "${SG_ETC}/csf_ignore.txt"
  chmod 600 "${SG_ETC}/csf_allow.txt" "${SG_ETC}/csf_ignore.txt"

  if [[ -f /etc/csf/csf.allow ]] && ! grep -q "serverscrub/csf_allow.txt" /etc/csf/csf.allow 2>/dev/null; then
    echo "Include ${SG_ETC}/csf_allow.txt" >> /etc/csf/csf.allow
    ok "Registered allow include in csf.allow"
  fi
  if [[ -f /etc/csf/csf.ignore ]] && ! grep -q "serverscrub/csf_ignore.txt" /etc/csf/csf.ignore 2>/dev/null; then
    echo "Include ${SG_ETC}/csf_ignore.txt" >> /etc/csf/csf.ignore
    ok "Registered ignore include in csf.ignore"
  fi
  if [[ -f /etc/csf/csf.pignore ]]; then
    grep -q "serverscrub/backend/daemon/monitor.py" /etc/csf/csf.pignore 2>/dev/null || \
      echo "cmd:.*serverscrub/backend/daemon/monitor.py" >> /etc/csf/csf.pignore
    grep -q "serverscrub/backend/standalone-router.php" /etc/csf/csf.pignore 2>/dev/null || \
      echo "cmd:.*serverscrub/backend/standalone-router.php" >> /etc/csf/csf.pignore
    for _PG in panel_web.py panel_helper.py; do
      grep -q "serverscrub/backend/daemon/${_PG}" /etc/csf/csf.pignore 2>/dev/null || \
        echo "cmd:.*serverscrub/backend/daemon/${_PG}" >> /etc/csf/csf.pignore
    done
    ok "Exempted ServerScrub daemons in csf.pignore"
  fi

  # `csf -r` reloads csf AND lfd; fall back to a direct lfd restart if absent.
  if csf -r >/dev/null 2>&1; then
    ok "CSF reloaded (csf.allow/ignore/pignore active)"
  else
    systemctl restart lfd 2>/dev/null || service lfd restart 2>/dev/null || true
    ok "lfd restarted"
  fi
  {
    echo "CSF_ALLOW_INCLUDE=${SG_ETC}/csf_allow.txt"
    echo "CSF_IGNORE_INCLUDE=${SG_ETC}/csf_ignore.txt"
    echo "SG_ETC=${SG_ETC}"
  } >> "${MANIFEST}"
else
  info "CSF not installed — skipping CSF integration (firewalld/iptables fallback stays active)"
fi

# ── ModSecurity Apache hook ──
# WAF.php writes custom SecRules under the modsec vendor configs dir. Apache
# does not load that path automatically, so we add an explicit Include to the
# ModSecurity user config. The Apache restart at the end of install activates it.
section "ModSecurity WAF integration"
MODSEC_USER_CONF=""
for _MSC in \
  /etc/apache2/conf.d/modsec/modsec2.user.conf \
  /etc/apache2/conf.d/modsec2.user.conf \
  /usr/local/apache/conf/modsec2.user.conf \
  /etc/httpd/conf.d/mod_security.conf; do
  [[ -f "${_MSC}" ]] && { MODSEC_USER_CONF="${_MSC}"; break; }
done
if [[ -n "${MODSEC_USER_CONF}" ]]; then
  SG_MODSEC_DIR="/etc/apache2/conf.d/modsec_vendor_configs/serverscrub"
  SG_MODSEC_RULES="${SG_MODSEC_DIR}/custom_rules.conf"
  mkdir -p "${SG_MODSEC_DIR}"
  if [[ ! -f "${SG_MODSEC_RULES}" ]]; then
    cat > "${SG_MODSEC_RULES}" << 'MODRULEEOF'
# ServerScrub — custom ModSecurity rules (managed by the WAF module).
# Rules added from the dashboard are written here; Apache reload applies them.
MODRULEEOF
    chmod 644 "${SG_MODSEC_RULES}"
  fi
  if ! grep -q "serverscrub/custom_rules.conf" "${MODSEC_USER_CONF}" 2>/dev/null; then
    {
      echo ""
      echo "# ServerScrub WAF rules"
      # IncludeOptional, not Include: with a plain Include, Apache REFUSES TO
      # START if this file is ever missing -- a partial uninstall, or an
      # operator tidying up. Every other include this product writes is
      # optional for exactly that reason, and this one was not.
      echo "IncludeOptional ${SG_MODSEC_RULES}"
    } >> "${MODSEC_USER_CONF}"
    ok "Registered WAF Include in ${MODSEC_USER_CONF}"
  else
    info "WAF Include already present in ${MODSEC_USER_CONF}"
  fi
  {
    echo "MODSEC_USER_CONF=${MODSEC_USER_CONF}"
    echo "SG_MODSEC_DIR=${SG_MODSEC_DIR}"
  } >> "${MANIFEST}"
else
  info "ModSecurity user config not found — skipping WAF Apache hook (WAF stays app-level)"
fi

# ── CLI entrypoint (`serverscrub` command) ───────────────────────────────────────
# Thin bash wrapper in /usr/bin so admins get a `serverscrub` command (parity with
# CPGuard's cpgcli). Placed here (not the install-only block) so upgrades run via
# --register-only pick it up too. Points at the installed CLI, not the source.
section "CLI entrypoint"
if [[ -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]]; then
  _PHP_BIN="${SG_PHP}"
  cat > /usr/bin/serverscrub << CLIEOF
#!/usr/bin/env bash
# ServerScrub CLI — installed by install.sh (do not edit)
exec ${_PHP_BIN} ${INSTALL_DIR}/backend/cli/serverscrub.php "\$@"
CLIEOF
  chmod 755 /usr/bin/serverscrub
  ok "CLI installed: /usr/bin/serverscrub (run: serverscrub help)"
  grep -q "^SG_CLI=" "${MANIFEST}" 2>/dev/null || echo "SG_CLI=/usr/bin/serverscrub" >> "${MANIFEST}"
else
  info "CLI script not present in install dir — skipping /usr/bin/serverscrub"
fi

# ── Mode-specific setup ────────────────────────────────────────────────────────
if [[ "$INSTALL_MODE" == "standalone" ]]; then

  section "Standalone web panel (port ${SG_PORT})"

  # ── Who can reach it ──
  # On 127.0.0.1, reached through an SSH tunnel; no port is opened. An
  # installation from before answered on every address: it moves after this
  # update, from a job of its own, and only when SSH can take its place.
  mkdir -p "${INSTALL_DIR}/config" /usr/local/lib/serverscrub
  install -m 0644 "${INSTALL_DIR}/backend/daemon/moved_page.py" /usr/local/lib/serverscrub/moved_page.py
  echo "SG_MOVED_PAGE=/usr/local/lib/serverscrub" >> "${MANIFEST}"
  if $REGISTER_ONLY; then
    _PANEL_NEXT=$(serverscrub panel at-update 2>&1 | tail -1)
  else
    serverscrub panel init >/dev/null 2>&1 || warn "The panel address could not be recorded"
    _PANEL_NEXT=fresh
  fi
  case "$_PANEL_NEXT" in
    blocked) warn "The panel still answers on every address: $(serverscrub panel 2>/dev/null | sed -n 2p)"
             warn "Nothing was changed. It is checked again at the next update." ;;
    move)    info "The panel moves to 127.0.0.1 when this update has finished." ;;
  esac

  # Since 4.41.0 the panel is two processes: daemon/panel_web.py on the network
  # as the user serverscrub-web, and daemon/panel_helper.py as root behind a
  # local socket. Before, it was PHP's built-in web server running as root on
  # every address. panel_setup.py creates the user, closes the database,
  # quarantine and logs to it, writes both services, starts them and checks
  # the panel answers -- not as root -- within 10 s. An existing panel keeps
  # the address it had, and if the new one does not answer the old service
  # comes back. An update started from the old panel runs inside its service,
  # so there the move waits, in its own unit, until the update has finished.
  # New installs answer on 127.0.0.1 only, so no firewall port is opened.
  if command -v python3 >/dev/null 2>&1; then
    if python3 -I -S -B "${INSTALL_DIR}/backend/daemon/panel_setup.py" install --php "${SG_PHP}" 2>&1 | sed 's/^/  /'; then
      ok "Web panel set up (serverscrub panel status shows who can reach it)"
    else
      warn "The web panel was not set up: see above, and ${LOG_DIR}/panel-switch.json"
    fi
    if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
      grep -q "^WEB_SERVICE=" "${MANIFEST}" 2>/dev/null || echo "WEB_SERVICE=/etc/systemd/system/serverscrub-web.service" >> "${MANIFEST}"
      grep -q "^HELPER_SERVICE=" "${MANIFEST}" 2>/dev/null || echo "HELPER_SERVICE=/etc/systemd/system/serverscrub-helper.service" >> "${MANIFEST}"
      # The notice at the old address, for 30 days after a move (moved_page.py).
      cp "${SCRIPT_DIR}/whm/serverscrub-moved.service" /etc/systemd/system/serverscrub-moved.service
      chmod 644 /etc/systemd/system/serverscrub-moved.service
      grep -q "^MOVED_SERVICE=" "${MANIFEST}" 2>/dev/null || echo "MOVED_SERVICE=/etc/systemd/system/serverscrub-moved.service" >> "${MANIFEST}"
      systemctl daemon-reload
      # The move to 127.0.0.1 waits for this update and for the switch above,
      # in a unit of its own, and is undone if the panel does not answer.
      if [[ "$_PANEL_NEXT" == "move" ]]; then
        if command -v systemd-run >/dev/null 2>&1; then
          systemd-run --quiet --collect --on-active=15 --unit="serverscrub-panel-$(date +%s)" \
            /usr/bin/serverscrub panel move >/dev/null 2>&1 \
            && ok "The panel moves to 127.0.0.1 in a moment, after this update" \
            || warn "Could not schedule the panel move: run serverscrub panel move"
        else
          warn "Run: serverscrub panel move   (systemd-run is missing)"
        fi
      fi
    else
      grep -q "^WEB_PID_FILE=" "${MANIFEST}" 2>/dev/null || echo "WEB_PID_FILE=${INSTALL_DIR}/web.pid" >> "${MANIFEST}"
    fi
  else
    warn "python3 is missing, so the web panel cannot start. Install python3 and run: bash ${INSTALL_DIR}/install.sh --register-only"
  fi

elif [[ "$INSTALL_MODE" == "cpanel" ]]; then

  section "cPanel / WHM Plugin Registration"

  # ── Detect Apache config directory ──
  info "Detecting Apache config directory…"
  info "  Checking /etc/apache2/conf.d …"
  if [[ -d /etc/apache2/conf.d ]]; then
    APACHE_CONF_D="/etc/apache2/conf.d"
    info "  Found: /etc/apache2/conf.d"
  else
    info "  Checking /usr/local/apache/conf/includes …"
    if [[ -d /usr/local/apache/conf/includes ]]; then
      APACHE_CONF_D="/usr/local/apache/conf/includes"
      info "  Found: /usr/local/apache/conf/includes"
    else
      info "  Checking /etc/httpd/conf.d …"
      if [[ -d /etc/httpd/conf.d ]]; then
        APACHE_CONF_D="/etc/httpd/conf.d"
        info "  Found: /etc/httpd/conf.d"
      else
        APACHE_CONF_D="/etc/apache2/conf.d"
        info "  None found — creating ${APACHE_CONF_D}"
        mkdir -p "$APACHE_CONF_D"
      fi
    fi
  fi
  ok "Apache config dir: ${APACHE_CONF_D}"

  # ── Detect PHP handler for this server ────────────────────────────────────
  # EasyApache 4 (cPanel): handler is per-EA4 PHP version, e.g. ea-php81
  # Standard mod_php / other: application/x-httpd-php
  PHP_HANDLER="application/x-httpd-php"
  if [[ -d /opt/cpanel ]]; then
    _PHP_VER=$("$SG_PHP" -r 'echo PHP_MAJOR_VERSION . PHP_MINOR_VERSION;' 2>/dev/null)
    if [[ -n "$_PHP_VER" ]]; then
      PHP_HANDLER="application/x-httpd-ea-php${_PHP_VER}"
      info "Detected EasyApache 4 PHP handler: ${PHP_HANDLER}"
    fi
  else
    # Non-cPanel: try to find the handler from existing Apache config
    _H=$(grep -r "SetHandler.*php\|AddHandler.*php" /etc/apache2/ /etc/httpd/ 2>/dev/null \
         | grep -oP 'application/x-httpd-php\S*' | head -1)
    [[ -n "$_H" ]] && PHP_HANDLER="$_H"
    info "PHP handler: ${PHP_HANDLER}"
  fi

  # ── What should https://<host>/serverscrub/ serve? ──────────────────────
  # On cPanel: NOT the app. That copy cannot work — Apache has no PHP handler
  # for this directory and would run it as the web user anyway — yet it looks
  # identical to the real dashboard and silently fails every API call. Anyone
  # with an old bookmark lands there and sees a login form that can never
  # succeed. It now redirects to the WHM plugin, which is the working UI.
  #
  # The redirect is computed client-side from location.hostname so no hostname
  # is baked into the config at install time.
  if [[ "${INSTALL_MODE}" == "cpanel" ]]; then
    SG_WEB_DIR="${INSTALL_DIR}/whm/webredirect"
    mkdir -p "${SG_WEB_DIR}"
    cat > "${SG_WEB_DIR}/index.html" << 'ENDREDIR'
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>ServerScrub</title>
<style>body{background:#0b1020;color:#e2e8f0;font-family:system-ui,-apple-system,
Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;
height:100vh;margin:0;text-align:center}a{color:#a78bfa}</style></head>
<body><div>
  <div style="font-size:2.2rem;margin-bottom:12px">&#x1F6E1;&#xFE0F;</div>
  <h2 style="margin:0 0 8px;font-size:1.2rem">ServerScrub</h2>
  <p style="color:#94a3b8;font-size:.9rem" id="m">Taking you to the dashboard&hellip;</p>
  <p style="margin-top:16px;font-size:.85rem"><a id="l" href="#">Open the dashboard</a></p>
</div>
<script>
// The dashboard runs under WHM (cpsrvd), which is what gives it the privileges
// the firewall and scanner need. This address is only a signpost.
var u = 'https://' + location.hostname + ':2087/cgi/serverscrub/serverscrub.cgi';
document.getElementById('l').href = u;
location.replace(u);
</script>
</body></html>
ENDREDIR
    ok "  /serverscrub/ redirects to the WHM plugin"
  else
    SG_WEB_DIR="${INSTALL_DIR}/frontend"
  fi

  # ── How much of /serverscrub should we claim? ───────────────────────────
  #
  # This file goes in conf.d, so it applies to EVERY vhost on the machine --
  # every customer's site, not only ours. `Alias /serverscrub <dir>` therefore
  # captures that URL path on all of them, and any account with a directory of
  # that name in its docroot has those URLs silently served from our directory
  # instead of theirs.
  #
  # It is not hypothetical. It is how serverscrub.com/serverscrub/code/
  # returned 404 for six releases while the files sat on disk with correct
  # ownership under a vhost with the correct DocumentRoot: the product was
  # shadowing its own download URL and nothing about the files was wrong.
  # (The CDN moved to /releases/ in 4.28.8; this is the other half.)
  #
  # On cPanel we need almost none of that reach. /serverscrub/ serves one
  # static signpost that redirects to the WHM plugin -- it makes no API calls,
  # and the dashboard's API candidates are all page-relative, so from
  # /cgi/serverscrub/ they resolve under cpsrvd and never touch this alias.
  # So match the exact path and nothing beneath it.
  #
  # Standalone is the opposite case: there is no cpsrvd, Apache IS the app
  # server, and the whole subtree genuinely belongs to us.
  if [[ "${INSTALL_MODE}" == "cpanel" ]]; then
    read -r -d '' SG_ALIAS_SECTION <<ALIASEOF || true
# cPanel: the ONLY thing at /serverscrub is a signpost page, so claim exactly
# that path. A subtree alias here would shadow /serverscrub/* on every site
# this server hosts.
<IfModule mod_alias.c>
  AliasMatch "^/serverscrub/?\$" "${SG_WEB_DIR}/index.html"
</IfModule>
ALIASEOF
    SG_API_SECTION=""
  else
    read -r -d '' SG_ALIAS_SECTION <<ALIASEOF || true
# Standalone: Apache is the application server, so the subtree is ours.
# The API alias MUST come first — more-specific path wins.
<IfModule mod_alias.c>
  Alias /serverscrub/backend/api ${INSTALL_DIR}/backend/api
  Alias /serverscrub             ${SG_WEB_DIR}
</IfModule>
ALIASEOF
    read -r -d '' SG_API_SECTION <<APIEOF || true

<Directory "${INSTALL_DIR}/backend/api">
  Options -Indexes -MultiViews
  AllowOverride FileInfo
  Require all granted
  DirectoryIndex index.php
  <FilesMatch "\.php\$">
    SetHandler ${PHP_HANDLER}
  </FilesMatch>
  <IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [QSA,L]
  </IfModule>
</Directory>
APIEOF
  fi

  # ── Write Apache alias config ──
  APACHE_CONF="${APACHE_CONF_D}/serverscrub.conf"
  info "Writing Apache alias config: ${APACHE_CONF}"
  cat > "${APACHE_CONF}" << APACHEEOF
# ServerScrub v${SG_VERSION} — Apache aliases (install mode: ${INSTALL_MODE})
#
# This file is in conf.d and so applies to every vhost on this machine. What
# it claims of the URL space is deliberately as small as the install mode
# allows — see install.sh for why.
${SG_ALIAS_SECTION}
${SG_API_SECTION}
<Directory "${INSTALL_DIR}/backend">
  Options -Indexes
  AllowOverride None
  Require all denied
</Directory>

<Directory "${SG_WEB_DIR}">
  Options -Indexes
  AllowOverride None
  Require all granted
  DirectoryIndex index.html
</Directory>
APACHEEOF

  if [[ -f "${APACHE_CONF}" ]]; then
    ok "Apache config written: ${APACHE_CONF} ($(wc -c < "${APACHE_CONF}") bytes)"
    echo "APACHE_CONF=${APACHE_CONF}" >> "${MANIFEST}"
  else
    warn "Apache config write FAILED: ${APACHE_CONF}"
  fi

  # ── Register plugin via AppConfig ────────────────────────────────────────────
  # Follows the exact same pattern as ConfigServer Security & Firewall (CSF),
  # the most widely deployed WHM plugin. Key facts from CSF's installer:
  #   1. CGI + conf live in a named subdirectory of cgi docroot
  #   2. register_appconfig copies the conf to /var/cpanel/apps/ AND restarts cpsrvd
  #   3. No manual cpsrvd restart is needed — register_appconfig handles it
  #   4. Invalid AppConfig fields (like icon=plugin) cause silent rejection
  info "Registering ServerScrub with cPanel AppConfig system…"
  if [[ ! -d /usr/local/cpanel ]]; then
    warn "/usr/local/cpanel not found — skipping cPanel registration"
  else
    ok "cPanel found"
    SERVER_HOST=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "localhost")
    info "  Server hostname: ${SERVER_HOST}"

    # ── Step 1: Create named CGI subdirectory in WHM docroot ─────────────────
    # CSF uses:  /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/
    # We follow: /usr/local/cpanel/whostmgr/docroot/cgi/serverscrub/
    WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/serverscrub"
    WHM_CGI="${WHM_CGI_DIR}/serverscrub.cgi"
    WHM_PLUGIN_CONF="${WHM_CGI_DIR}/serverscrub.conf"
    mkdir -p "${WHM_CGI_DIR}"
    info "  WHM CGI dir: ${WHM_CGI_DIR}"

    # ── Step 2: Serve the app from cpsrvd, not Apache ─────────────────────────
    # The CGI used to redirect to https://<host>/serverscrub/, handing the app
    # to Apache. That was wrong for a WHM plugin in two ways that only show up on
    # a real server:
    #
    #   1. Apache only executes PHP in an aliased directory if a loaded module
    #      claims the handler. On EA4 that may be mod_php, mod_lsapi, PHP-FPM or
    #      suPHP — four different correct answers, and guessing wrong returns
    #      "501 Not supported" for every API call, which is exactly what happened.
    #   2. Even when it works, Apache runs the code as the web user. This product
    #      needs root: nft/iptables, quarantine, clamscan, reading /proc.
    #
    # cpsrvd has neither problem. It executes CGI in the WHM docroot as root, it
    # is always present on a cPanel box, and the UI and API then share one origin
    # so no CORS or cross-port session juggling is involved.

    # PHP interpreter for the API CGI. php-cgi is strongly preferred: the CLI SAPI
    # ignores header() and http_response_code(), so the 401/402 statuses the UI
    # depends on would be flattened to 200.
    SG_PHP_CGI=""
    for _c in /usr/local/cpanel/3rdparty/bin/php-cgi \
              /opt/cpanel/ea-php83/root/usr/bin/php-cgi \
              /opt/cpanel/ea-php82/root/usr/bin/php-cgi \
              /opt/cpanel/ea-php81/root/usr/bin/php-cgi \
              /opt/cpanel/ea-php80/root/usr/bin/php-cgi \
              /usr/bin/php-cgi; do
      [[ -x "$_c" ]] && { SG_PHP_CGI="$_c"; break; }
    done
    if [[ -z "$SG_PHP_CGI" ]]; then
      warn "  No php-cgi found — API status codes will be degraded"
      SG_PHP_CGI="/usr/local/cpanel/3rdparty/bin/php"
    fi
    info "  API CGI interpreter: ${SG_PHP_CGI}"

    # Copy the UI into the CGI directory so cpsrvd serves it same-origin.
    # cpsrvd serves static files from this directory (this is how CSF ships its
    # css and images), and executes the .cgi entry points.
    info "  Publishing UI into ${WHM_CGI_DIR}"
    cp -rf "${INSTALL_DIR}/frontend/." "${WHM_CGI_DIR}/" 2>/dev/null || true

    # The API endpoint: a sibling of the UI, so './api.cgi' resolves from it.
    # ── ONE entry point, because AppConfig authorises exactly one ─────────────
    # cpsrvd refuses to execute any CGI in the WHM docroot that is not
    # registered with AppConfig, returning a 403 HTML page:
    #
    #   "WHM is configured to disallow execution of unregistered applications
    #    when logged in as root or a reseller with the all ACL"
    #
    # A separate api.cgi was therefore 403 on every request from the browser,
    # while the same file ran fine from the shell — which is why this survived
    # several releases of shell-side testing. Registering a second application
    # would work but adds a second WHM menu entry, and relaxing the setting
    # (permit_unregistered_apps_as_root) weakens the server to suit us.
    #
    # So the single registered CGI serves both: a request carrying ?r= is the
    # API, anything else is the dashboard. Static assets are untouched by this —
    # cpsrvd serves css/js/images as files, not applications.
    rm -f "${WHM_CGI_DIR}/api.cgi"

    info "  Writing CGI: ${WHM_CGI}"
    cat > "${WHM_CGI}" << ENDCGI
#!/bin/sh
# ServerScrub — the one AppConfig-registered entry point (runs as root).
#   ?r=module/action  -> REST API, handed to php-cgi
#   anything else     -> the dashboard
#
# php-cgi is given its target through SCRIPT_FILENAME so the file it parses is
# ordinary PHP with no shebang, and it emits CGI status lines itself, keeping
# 401/402 intact. REDIRECT_STATUS is required or php-cgi refuses to run.
case "\${QUERY_STRING}" in
  *r=*)
    SCRIPT_FILENAME="${INSTALL_DIR}/backend/api/index.php"
    PATH_TRANSLATED="\${SCRIPT_FILENAME}"
    REDIRECT_STATUS=200
    export SCRIPT_FILENAME PATH_TRANSLATED REDIRECT_STATUS
    exec "${SG_PHP_CGI}"
    ;;
esac

printf 'Content-Type: text/html; charset=utf-8\r\n'
printf 'Cache-Control: no-store, must-revalidate\r\n'
printf '\r\n'
cat "${WHM_CGI_DIR}/index.html"
ENDCGI
    chmod 755 "${WHM_CGI}"
    if [[ -f "${WHM_CGI}" ]]; then
      ok "  CGI written and executable: ${WHM_CGI}"
      echo "WHM_CGI=${WHM_CGI}" >> "${MANIFEST}"
    else
      warn "  CGI write FAILED: ${WHM_CGI}"
    fi

    # Pin the UI to this endpoint so it does not have to discover it.
    cat > "${WHM_CGI_DIR}/config.js" << ENDCFG
// Written by the installer. The API is served by the same registered CGI as
// the dashboard: AppConfig authorises exactly one application per directory, so
// a separate endpoint is refused by cpsrvd with 403.
window.SG_API_BASE = './serverscrub.cgi';
ENDCFG
    ok "  API base pinned: ./serverscrub.cgi"

    # ── Prove the API actually answers, here, now ─────────────────────────────
    # The installer previously reported success without ever invoking the API,
    # which is how a build whose every endpoint returned 501 was handed over as
    # working. Execute it directly and require JSON back.
    info "  Testing API CGI…"
    # Invoke the wrapper exactly as cpsrvd does, and require a body whose FIRST
    # non-header character is '{'. Merely containing a brace is not enough: the
    # failure being guarded against is stray bytes preceding valid JSON, which a
    # substring match would happily pass.
    _API_OUT=$(cd "${WHM_CGI_DIR}" && REQUEST_METHOD=GET QUERY_STRING="r=auth/status" \
               REMOTE_USER=root SERVER_PROTOCOL=HTTP/1.1 \
               "${WHM_CGI}" 2>&1)
    _API_BODY=$(printf '%s' "$_API_OUT" | sed -n '/^[[:space:]]*$/,$p' | sed '1d')
    [[ -z "$_API_BODY" ]] && _API_BODY="$_API_OUT"
    if printf '%s' "$_API_BODY" | grep -q '^[[:space:]]*{'; then
      ok "  API responds with JSON"
    else
      warn "  API did NOT return clean JSON. Raw output was:"
      printf '%s\n' "$_API_OUT" | head -20 | sed 's/^/      /'
      warn "  The dashboard will not load until this is resolved."
      warn "  Interpreter used: ${SG_PHP_CGI}"
    fi

    # ── Step 3: Write AppConfig conf file ALONGSIDE the CGI ──────────────────
    # Fields follow CSF's exact format (the reference implementation):
    #   url      = path registered with AppConfig (cgi/ prefix required)
    #   entryurl = clickable link shown in WHM nav (relative to cgi/, no prefix)
    #   acls     = all — only who has root-level rights in WHM: root, and a
    #              reseller given the 'all' ACL. The panel itself then asks for
    #              root, so such a reseller gets a message and nothing else.
    # No target= field: WHM opens the plugin in the main content area (embedded),
    # matching how CSF, CPGuard, and MagicSpam appear in WHM.
    # target=_blank — opens the plugin in a new browser tab (not embedded in WHM).
    # Do NOT include 'icon=...' unless you have an actual installed icon file.
    # ── Install the plugin icon into WHM's addon_plugins directory ───────────
    # WHM renders the icon referenced by the AppConfig `icon=` field from
    # whostmgr/docroot/addon_plugins/. Without it the plugin shows a blank tile.
    ADDON_PLUGINS_DIR="/usr/local/cpanel/whostmgr/docroot/addon_plugins"
    SG_ICON_SRC="${SCRIPT_DIR}/whm/serverscrub.png"
    SG_ICON_DEST="${ADDON_PLUGINS_DIR}/serverscrub.png"
    if [[ -f "${SG_ICON_SRC}" && -d "${ADDON_PLUGINS_DIR}" ]]; then
      cp -f "${SG_ICON_SRC}" "${SG_ICON_DEST}"
      chmod 644 "${SG_ICON_DEST}"
      ok "  Plugin icon installed: ${SG_ICON_DEST}"
      echo "WHM_ICON=${SG_ICON_DEST}" >> "${MANIFEST}"
    else
      warn "  Icon source or addon_plugins dir missing — plugin will show no icon"
    fi

    info "  Writing AppConfig conf: ${WHM_PLUGIN_CONF}"
    # Remove any stale /var/cpanel/apps/ copy first so register_appconfig writes fresh
    rm -f /var/cpanel/apps/serverscrub.conf 2>/dev/null || true
    cat > "${WHM_PLUGIN_CONF}" << APPEOF
name=serverscrub
service=whostmgr
url=/cgi/serverscrub/serverscrub.cgi
entryurl=serverscrub/serverscrub.cgi
acls=all
displayname=ServerScrub Security
icon=serverscrub.png
target=_blank
APPEOF
    chmod 644 "${WHM_PLUGIN_CONF}"
    if [[ -f "${WHM_PLUGIN_CONF}" ]]; then
      ok "  AppConfig conf written: ${WHM_PLUGIN_CONF}"
      info "  Contents: $(tr '\n' ' ' < "${WHM_PLUGIN_CONF}")"
      echo "WHM_PLUGIN_CONF=${WHM_PLUGIN_CONF}" >> "${MANIFEST}"
    else
      warn "  AppConfig conf write FAILED: ${WHM_PLUGIN_CONF}"
    fi

    # ── Step 4: Install Driver files and touch directory ─────────────────────
    # CSF installs Driver files and touches the directory BEFORE calling
    # register_appconfig. The touch updates the directory mtime which signals
    # cpsrvd to rescan and fully load new AppConfig entries into the WHM nav.
    # Without this step the plugin conf may be registered but not shown in nav.
    DRIVER_DEST="/usr/local/cpanel/Cpanel/Config/ConfigObj/Driver"
    DRIVER_SRC="${SCRIPT_DIR}/whm/Driver"
    if [[ -d "${DRIVER_DEST}" && -d "${DRIVER_SRC}" ]]; then
      info "  Installing Driver files to ${DRIVER_DEST}…"
      cp -af "${DRIVER_SRC}/ServerScrub.pm" "${DRIVER_DEST}/"
      mkdir -p "${DRIVER_DEST}/ServerScrub"
      cp -af "${DRIVER_SRC}/ServerScrub/META.pm" "${DRIVER_DEST}/ServerScrub/"
      touch "${DRIVER_DEST}"
      ok "  Driver files installed; directory mtime updated"
      echo "DRIVER_DEST=${DRIVER_DEST}" >> "${MANIFEST}"
    else
      warn "  Driver destination not found (${DRIVER_DEST}) — skipping Driver install"
    fi

    # ── Step 5: Register with AppConfig (exactly as CSF does it) ─────────────
    # register_appconfig:
    #   • Reads conf from the path given
    #   • Copies it to /var/cpanel/apps/<name>.conf
    #   • Restarts cpsrvd automatically
    # We pass the path in the CGI docroot (not /var/cpanel/apps/) —
    # this is the documented, CSF-proven approach.
    info "  Running register_appconfig ${WHM_PLUGIN_CONF}…"
    _REG_OK=false
    if [[ -x /usr/local/cpanel/bin/register_appconfig ]]; then
      _REG_OUT=$(/usr/local/cpanel/bin/register_appconfig "${WHM_PLUGIN_CONF}" 2>&1)
      _REG_EXIT=$?
      echo "${_REG_OUT}" | sed 's/^/    /'
      if [[ $_REG_EXIT -eq 0 ]]; then
        ok "  register_appconfig succeeded"
        _REG_OK=true
        # Verify it landed in /var/cpanel/apps/
        if [[ -f /var/cpanel/apps/serverscrub.conf ]]; then
          ok "  Confirmed deployed to /var/cpanel/apps/serverscrub.conf"
          echo "APPCONFIG_CONF=/var/cpanel/apps/serverscrub.conf" >> "${MANIFEST}"
        fi
      else
        warn "  register_appconfig exited ${_REG_EXIT} — trying --all rescan…"
        /usr/local/cpanel/bin/register_appconfig --all 2>&1 | sed 's/^/    /'
        [[ $? -eq 0 ]] && _REG_OK=true
      fi
    else
      warn "  register_appconfig not found — manually restarting cpsrvd to pick up conf…"
      # Fallback: copy conf directly and restart
      cp -f "${WHM_PLUGIN_CONF}" /var/cpanel/apps/serverscrub.conf 2>/dev/null || true
      echo "APPCONFIG_CONF=/var/cpanel/apps/serverscrub.conf" >> "${MANIFEST}"
    fi

    # ── Step 6: cPanel user-level plugin (per-account cPanel dashboard) ─────
    # Each cPanel account holder sees a "ServerScrub" icon in their dashboard.
    # Clicking it opens the ServerScrub dashboard in a new tab.
    # Registered via:
    #   a) install_plugin (modern, 11.44+) — processes install.json
    #   b) dynamicui .conf (legacy fallback) — direct conf file
    #   c) service=cpanel AppConfig entry — security integration
    info "  Installing cPanel user-level plugin…"
    for CPANEL_THEME in paper_lantern jupiter; do
      CPANEL_THEME_BASE="/usr/local/cpanel/base/frontend/${CPANEL_THEME}"
      [[ ! -d "${CPANEL_THEME_BASE}" ]] && { info "  Theme not found: ${CPANEL_THEME} — skip"; continue; }

      # Create plugin directory and PHP redirect page
      CPANEL_PLUGIN_DIR="${CPANEL_THEME_BASE}/serverscrub"
      mkdir -p "${CPANEL_PLUGIN_DIR}"
      # The user-facing page, shipped as a file rather than written inline.
      #
      # It used to be a redirect to https://<host>/serverscrub/ -- the WHM
      # dashboard, which authenticates against WHM. A cPanel user following the
      # menu entry therefore arrived at a login screen they could never pass,
      # so the plugin was present and useless. The page now reads the report
      # the privileged side writes into the user's own home and renders it in
      # place, with no login of its own and no access to the server-wide
      # database (which is 0700 root, and must stay that way).
      #
      # Keeping it in the repo as cpanel/serverscrub/index.live.php means php -l,
      # the preflight gates and the test suite all see it; a heredoc inside an
      # installer is invisible to every one of them.
      if [[ -f "${SCRIPT_DIR}/cpanel/serverscrub/index.live.php" ]]; then
        cp -f "${SCRIPT_DIR}/cpanel/serverscrub/index.live.php" "${CPANEL_PLUGIN_DIR}/index.live.php"
        # The page was index.php until 4.22.3. An upgraded server still
        # has that file, and it renders the old standalone version to
        # anyone who reaches the path directly.
        rm -f "${CPANEL_PLUGIN_DIR}/index.php" 2>/dev/null || true
      else
        warn "  cPanel user page missing from the package — menu entry would be empty"
      fi
      chmod 644 "${CPANEL_PLUGIN_DIR}/index.live.php"

      # The icon has to be BESIDE install.json, and named in it. Without it
      # install_plugin dies with
      #   Cpanel::Exception::MissingParameter ... lacks the required parameter "icon"
      # for both themes, and the plugin only ever appeared through the legacy
      # dynamicui fallback.
      #
      # 48x48, and that is not a detail.
      #
      # This copied the WHM artwork, which is 256x256 and 87KB. install_plugin
      # accepted it, placed it correctly in
      # assets/application_icons/serverscrub.png, reported success -- and
      # Jupiter drew nothing. Every icon it renders in that directory is 48x48
      # (cPGuard's is 48x48 and 967 bytes), and an oversized one is silently
      # ignored rather than scaled.
      #
      # So cpanel/serverscrub/serverscrub.png is a 48x48 copy kept beside the
      # page, and WHM keeps using the large one -- WHM serves the file
      # directly from addon_plugins and is not size-constrained. Same artwork,
      # two sizes, because the two panels resolve icons by completely
      # different mechanisms.
      _ICON_SRC="${SCRIPT_DIR}/cpanel/serverscrub/serverscrub.png"
      [[ -f "${_ICON_SRC}" ]] || _ICON_SRC="${SCRIPT_DIR}/whm/serverscrub.png"
      if [[ -f "${_ICON_SRC}" ]]; then
        cp -f "${_ICON_SRC}" "${CPANEL_PLUGIN_DIR}/serverscrub.png"
        chmod 644 "${CPANEL_PLUGIN_DIR}/serverscrub.png"
      fi

      # install.json for the modern install_plugin mechanism (cPanel 11.44+)
      cat > "${CPANEL_PLUGIN_DIR}/install.json" << JSONEOF
[
  {
    "id":       "serverscrub",
    "type":     "link",
    "name":     "ServerScrub",
    "order":    100,
    "group_id": "security",
    "uri":      "/frontend/${CPANEL_THEME}/serverscrub/index.live.php",
    "icon":     "serverscrub.png"
  }
]
JSONEOF
      chmod 644 "${CPANEL_PLUGIN_DIR}/install.json"

      # Run install_plugin if the binary exists (modern method)
      if [[ -x /usr/local/cpanel/scripts/install_plugin ]]; then
        _INS_OUT=$(/usr/local/cpanel/scripts/install_plugin \
          "${CPANEL_PLUGIN_DIR}" --theme "${CPANEL_THEME}" 2>&1)
        _INS_EXIT=$?
        echo "${_INS_OUT}" | sed 's/^/    /'
        if [[ ${_INS_EXIT} -eq 0 ]]; then
          ok "  install_plugin: ${CPANEL_THEME}"
        else
          warn "  install_plugin failed for ${CPANEL_THEME} — dynamicui fallback active"
        fi
      else
        info "  install_plugin not found — using dynamicui conf only"
      fi

      # Legacy dynamicui conf (works on all cPanel versions, parallel to install_plugin)
      DYNUI_DIR="${CPANEL_THEME_BASE}/dynamicui"
      if [[ -d "${DYNUI_DIR}" ]]; then
        DYNUI_CONF="${DYNUI_DIR}/dynamicui_serverscrub.conf"
        # THE FORMAT, which is not the obvious one.
        #
        # This file was written as `key=value` lines for a long time and the
        # icon never appeared -- no error anywhere, because cPanel's dynamicui
        # parser simply does not read that shape. It wants ONE line of
        # comma-separated `key=>value` pairs, Perl-hash style.
        #
        # Taken from cPGuard's conf on a live server, which renders correctly
        # in the same Security group on the same cPanel:
        #
        #   description=>$LANG{'cPGuard'},feature=>cPGuard,file=>cpguard,
        #   group=>security,height=>48,imgtype=>icon,itemdesc=>$LANG{'cPGuard'},
        #   itemorder=>999,subtype=>img,type=>image,url=>cpguard/index.live.php,
        #   width=>48
        #
        # url is RELATIVE to the theme directory. An absolute /frontend/... path
        # is the other half of why nothing rendered.
        #
        # No feature=> key: cPGuard gates on one, and gating is exactly what hid
        # this entry from every account on a reseller's own feature list before.
        # An item without a feature is shown to everybody, which is what was
        # asked for.
        cat > "${DYNUI_CONF}" << DYNEOF
description=>ServerScrub Security,file=>serverscrub,group=>security,height=>48,imgtype=>icon,itemdesc=>ServerScrub Security,itemorder=>1,subtype=>img,type=>image,url=>serverscrub/index.live.php,width=>48
DYNEOF
        chmod 644 "${DYNUI_CONF}"
        ok "  DynamicUI conf: ${DYNUI_CONF}"
        echo "DYNUI_${CPANEL_THEME}=${DYNUI_CONF}" >> "${MANIFEST}"
      fi
      echo "CPANEL_PLUGIN_${CPANEL_THEME}=${CPANEL_PLUGIN_DIR}" >> "${MANIFEST}"
    done

    # cPanel-level AppConfig entry (service=cpanel) — integrates with cPanel security framework
    # features=any means ALL cPanel users see it regardless of their feature list
    CPANEL_APPCONF="${WHM_CGI_DIR}/serverscrub_cpanel.conf"
    rm -f /var/cpanel/apps/serverscrub_cpanel.conf 2>/dev/null || true
    cat > "${CPANEL_APPCONF}" << CPANELEOF
name=serverscrub_cpanel
service=cpanel
url=/frontend/jupiter/serverscrub/index.live.php
features=any
displayname=ServerScrub Security
CPANELEOF
    chmod 644 "${CPANEL_APPCONF}"
    if [[ -x /usr/local/cpanel/bin/register_appconfig ]]; then
      _CREG_OUT=$(/usr/local/cpanel/bin/register_appconfig "${CPANEL_APPCONF}" 2>&1)
      echo "${_CREG_OUT}" | sed 's/^/    /'
      ok "  cPanel AppConfig registered (service=cpanel, features=any)"
      [[ -f /var/cpanel/apps/serverscrub_cpanel.conf ]] && \
        echo "CPANEL_APPCONFIG=/var/cpanel/apps/serverscrub_cpanel.conf" >> "${MANIFEST}"
    fi

    # ── Step 7: Feature flags — enable ServerScrub for all cPanel users ─────
    # Feature flags control which icons appear in a cPanel user's dashboard.
    # Adding serverscrub=1 to the 'default' feature list means it's ON for
    # every account unless an admin or reseller explicitly disables it.
    # NOTE ON THE FEATURE GATE
    #
    # install.json and the dynamicui conf no longer carry feature=serverscrub.
    # cPanel hides an item whose feature is not enabled in the user's feature
    # list, and only /var/cpanel/features/default was ever updated -- so every
    # account on a reseller's own feature list, which is most of them on a
    # reseller box, had the entry hidden. The request was that every cPanel user
    # and reseller can reach this, so the item is no longer gated.
    #
    # The flags below are still written: they cost nothing, they are recorded in
    # the manifest so the uninstaller removes them, and an operator who later
    # wants per-package control can add the feature key back and have the lists
    # already populated.
    info "  Writing feature flags…"
    # Modern location (cPanel 11.44+ / CENTOS 7+ — the authoritative path)
    mkdir -p /var/cpanel/features
    # Every list, not just 'default'. A reseller's accounts sit on that
    # reseller's own list, and writing only to default left them out.
    _SG_FEAT_N=0
    for _fl in /var/cpanel/features/*; do
      [[ -f "$_fl" ]] || continue
      grep -q "^serverscrub=" "$_fl" 2>/dev/null || echo "serverscrub=1" >> "$_fl"
      _SG_FEAT_N=$((_SG_FEAT_N + 1))
    done
    grep -q "^serverscrub=" /var/cpanel/features/default 2>/dev/null || \
      echo "serverscrub=1" >> /var/cpanel/features/default
    ok "  Feature flag written to ${_SG_FEAT_N} feature list(s)"
    echo "FEATURE_FLAG_MODERN=/var/cpanel/features/default" >> "${MANIFEST}"
    # Legacy location (older cPanel — kept for compatibility)
    _LEGACY_FEAT="/usr/local/cpanel/cpanel/features"
    if [[ -d "${_LEGACY_FEAT}" ]]; then
      grep -q "^serverscrub=" "${_LEGACY_FEAT}/default" 2>/dev/null || \
        echo "serverscrub=1" >> "${_LEGACY_FEAT}/default"
      ok "  Feature flag (legacy): ${_LEGACY_FEAT}/default"
      echo "FEATURE_FLAG_LEGACY=${_LEGACY_FEAT}/default" >> "${MANIFEST}"
    fi

    # ── Step 8: Restart cpsrvd ───────────────────────────────────────────────
    # ALWAYS, not only when register_appconfig failed.
    #
    # register_appconfig restarts cpsrvd for the AppConfig it just registered,
    # and knows nothing about the dynamicui conf -- that is theme data, cached
    # separately. So a SUCCESSFUL registration used to skip the restart, and
    # the restart is what makes the user-level icon appear. The icon was
    # therefore missing on every install where everything else went right,
    # which is the only kind of install anybody has.
    info "  Restarting cpsrvd so the theme picks up the menu entry…"
    if [[ -x /usr/local/cpanel/scripts/restartsrv_cpsrvd ]]; then
      /usr/local/cpanel/scripts/restartsrv_cpsrvd 2>&1 | tail -4 | sed 's/^/    /'
      ok "  cpsrvd restarted"
    else
      warn "  restartsrv_cpsrvd not found — the icon may not appear until cpsrvd restarts"
    fi

    # ── Step 9: Post-registration verification ────────────────────────────────
    info "  Verifying plugin registration (give cpsrvd 3s to settle)…"
    sleep 3
    _VERIFIED=false
    if command -v whmapi1 >/dev/null 2>&1; then
      _APP_LIST=$(whmapi1 get_appconfig_application_list 2>/dev/null)
      if echo "${_APP_LIST}" | grep -q "serverscrub"; then
        ok "  VERIFIED via whmapi1: ServerScrub is live in WHM Plugins menu"
        _VERIFIED=true
      else
        warn "  whmapi1 does not yet list serverscrub"
        warn "  If plugin is not visible in WHM → Plugins, try: Log out and log back in to WHM"
      fi
    fi
    if ! $_VERIFIED && [[ -f /var/cpanel/apps/serverscrub.conf ]]; then
      ok "  /var/cpanel/apps/serverscrub.conf exists — plugin should appear after WHM re-login"
      _VERIFIED=true
    fi
    $_VERIFIED || warn "  Registration could not be verified — check WHM manually"

    # Who gets in: what WHM holds now, and what the panel answers.
    if grep -qx 'acls=all' /var/cpanel/apps/serverscrub.conf 2>/dev/null; then
      ok "  WHM shows the panel to root-level users only"
    else
      warn "  WHM does not hold the entry for root-level users only: /var/cpanel/apps/serverscrub.conf"
      warn "  The panel refuses everybody but root all the same. Run install.sh --register-only again."
    fi
    _panel_as() {
      (cd "${WHM_CGI_DIR}" && REQUEST_METHOD=GET QUERY_STRING="r=$2" REMOTE_USER="$1" \
        SERVER_PROTOCOL=HTTP/1.1 "${WHM_CGI}" 2>/dev/null) || true
    }
    if _panel_as root auth/me | grep -q '"role":"admin"'; then
      ok "  root is let in"
    else
      warn "  The panel did not recognise root. Try: ${WHM_CGI} with REMOTE_USER=root QUERY_STRING=r=auth/me"
    fi
    if _panel_as not-an-administrator scanner/stats | grep -q '"admin_only":true'; then
      ok "  anybody else is refused"
    else
      warn "  The panel did not refuse a user who is not an administrator. Please report this."
    fi

  fi  # end: if [[ ! -d /usr/local/cpanel ]]

fi  # end: if standalone / elif cpanel

# ── Date the files already in quarantine ──────────────────────────────────────
#
# HERE, for two reasons:
#   - outside every REGISTER_ONLY guard, because an update runs this file as
#     `install.sh --register-only` (update.sh itself is the OLD copy). The
#     database section above looks like the place and is inside a guard, so a
#     step put there never runs on an update at all;
#   - after the code has been copied, so a reinstall does not call the old CLI.
#
# It deletes nothing and is bounded; what it does not finish, the daily clean-up
# continues. Nothing depends on it: a finding with no recorded quarantine time
# cannot have its file deleted.
if [[ -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]]; then
  section "Quarantine records"
  if timeout 300 "${SG_PHP:-php}" "${INSTALL_DIR}/backend/cli/serverscrub.php" quarantine reconcile 2>&1 | sed 's/^/    /'; then
    ok "Files already in quarantine were checked; none was deleted"
  else
    warn "Quarantine records were not all checked; the daily clean-up continues. None was deleted"
  fi
fi

# ── Firewall measurements ─────────────────────────────────────────────────────
# Taken once now so the firewall page has a reading immediately. The scheduler
# refreshes them from then on; nothing is measured on a page load, because a
# request that waits on the xtables lock stalls every other page with it.
section "Firewall measurements"
_SG_FWP="${TMP_DIR:-/tmp}/sg-fwprobe.php"
cat > "$_SG_FWP" <<FWEOF
<?php
define('SG_API', true);
require_once '${INSTALL_DIR}/backend/config/config.php';
require_once '${INSTALL_DIR}/backend/lib/Database.php';
require_once '${INSTALL_DIR}/backend/lib/Logger.php';
require_once '${INSTALL_DIR}/backend/lib/Firewall.php';
\$r = Firewall::refreshProbes();
echo 'iptables rules: ' . \$r['iptables_rules'] . PHP_EOL;
FWEOF
if _SG_FWP_OUT="$(timeout 30 "$SG_PHP" "$_SG_FWP" 2>&1)"; then
  ok "  ${_SG_FWP_OUT}"
else
  info "  Could not measure now; the scheduler will do it shortly"
fi
rm -f "$_SG_FWP"

# ── Web application firewall engine ───────────────────────────────────────────
#
# ModSecurity comes from the PACKAGE MANAGER, always. On EasyApache 4 it has to
# be cPanel's own build: the module is compiled against the Apache cPanel
# ships, and a generic binary or a source build against the wrong headers means
# httpd does not start -- on a shared host, every site down at once.
#
# The module is installed but the WAF is NOT switched to blocking. Rules are
# left for the operator to review on the WAF page, because a rule that matches
# ordinary traffic blocks paying customers. Installing the engine is what makes
# this a complete package; deciding what to block is not ours to assume.
if ! $REGISTER_ONLY && ! $SKIP_DEPS && ! $SKIP_WAF_PKG; then
  section "Web application firewall engine"

  _MS_SO=""
  for _c in /etc/apache2/modules/mod_security2.so \
            /usr/lib64/httpd/modules/mod_security2.so \
            /usr/lib/apache2/modules/mod_security2.so; do
    [[ -f "$_c" ]] && { _MS_SO="$_c"; break; }
  done

  if [[ -n "$_MS_SO" ]]; then
    ok "  ModSecurity already present: ${_MS_SO}"
  elif ! ss_apache_present && [[ -x /usr/sbin/nginx || -x /usr/local/sbin/nginx ]]; then
    # nginx without Apache (SERV-143): ModSecurity 3 and the nginx connector,
    # packaged where the distribution has them (Debian, Ubuntu), built for the
    # exact nginx installed where it does not (AlmaLinux, Rocky), and rebuilt
    # whenever nginx is updated. Bounded: 15 minutes, nice 19. A failure leaves
    # nginx exactly as it was and is reported in the panel with its reason.
    _NGX_WAF="${INSTALL_DIR}/backend/install/nginx-waf.sh"
    chmod 755 "$_NGX_WAF" 2>/dev/null || true
    info "  nginx without Apache: building the ModSecurity module for this nginx (up to 15 minutes)…"
    if bash "$_NGX_WAF" build; then
      ok "  ModSecurity module loaded into nginx $(bash "$_NGX_WAF" version 2>/dev/null || true)"
      info "  Rules are NOT active yet. Enable them from the WAF page; it starts"
      info "  in detection-only so you can review before anything is blocked."
      echo "MODSEC_NGINX=1" >> "${MANIFEST}"
    else
      warn "  The ModSecurity module for nginx could not be set up: $(sed -n 's/.*"reason":"\([^"]*\)".*/\1/p' /etc/serverscrub/waf/nginx/state.json 2>/dev/null | head -1 || true)"
      warn "  nginx was left as it was. The WAF page shows the reason; retry with: ${_NGX_WAF} build"
    fi
    # The start guard, the package hook and the hourly check, whether or not
    # this build worked: a later nginx update must not find them missing.
    bash "$_NGX_WAF" hooks || warn "  Could not install the nginx WAF rebuild hooks"
  elif ! ss_apache_present; then
    # The package depends on Apache: installing it put a web server on a
    # machine whose owner was told we never install one.
    info "  No Apache on this server: ModSecurity not installed (the WAF needs Apache)"
  else
    # EA4 first: if this is a cPanel box the EA4 package is the only correct one.
    if [[ -d /usr/local/cpanel ]] && [[ -d /etc/apache2/conf.d ]]; then
      _MS_PKG="ea-apache24-mod_security2"
    elif command -v apt-get >/dev/null 2>&1; then
      _MS_PKG="libapache2-mod-security2"
    else
      _MS_PKG="mod_security"
    fi

    info "  Installing ${_MS_PKG}…"
    if   command -v dnf     >/dev/null 2>&1; then dnf install -y -q "$_MS_PKG" >/dev/null 2>&1 || true
    elif command -v yum     >/dev/null 2>&1; then yum install -y -q "$_MS_PKG" >/dev/null 2>&1 || true
    elif command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$_MS_PKG" >/dev/null 2>&1 || true
      a2enmod security2 >/dev/null 2>&1 || true
    fi

    for _c in /etc/apache2/modules/mod_security2.so \
              /usr/lib64/httpd/modules/mod_security2.so \
              /usr/lib/apache2/modules/mod_security2.so; do
      [[ -f "$_c" ]] && { _MS_SO="$_c"; break; }
    done

    if [[ -n "$_MS_SO" ]]; then
      ok "  ModSecurity installed: ${_MS_SO}"
      # EL's mod_security.conf ships with SecRuleEngine On: it would block from
      # the next Apache reload. Ours starts in detection only, whatever ships.
      if [[ ! -d /usr/local/cpanel && -f /etc/httpd/conf.d/mod_security.conf ]]; then
        sed -i 's/^\([[:space:]]*\)SecRuleEngine[[:space:]]\+On\b/\1SecRuleEngine DetectionOnly/' \
          /etc/httpd/conf.d/mod_security.conf 2>/dev/null || true
        grep -qE '^[[:space:]]*SecRuleEngine[[:space:]]+On\b' /etc/httpd/conf.d/mod_security.conf 2>/dev/null \
          && warn "  Could not set SecRuleEngine DetectionOnly in /etc/httpd/conf.d/mod_security.conf: set it by hand"
      fi
      info "  Rules are NOT active yet. Enable them from the WAF page; it starts"
      info "  in detection-only so you can review before anything is blocked."
      echo "MODSEC_INSTALLED=1" >> "${MANIFEST}"
    else
      warn "  Could not install ${_MS_PKG} — the WAF page can retry later"
    fi
  fi
fi

# nginx WAF hooks on every run, updates included (an update runs this with
# --register-only): the drop-in copies nginx.service's own ExecStartPre lines,
# so it is rewritten whenever ServerScrub is, and the hooks name this copy of
# the script. A module build is never started from here on an update; the
# hourly check does that if nginx changed.
if [[ -f /etc/serverscrub/waf/nginx/state.json && -f "${INSTALL_DIR}/backend/install/nginx-waf.sh" ]]; then
  bash "${INSTALL_DIR}/backend/install/nginx-waf.sh" hooks >/dev/null 2>&1 \
    || warn "Could not refresh the nginx WAF rebuild hooks"
fi

# ── CSF ───────────────────────────────────────────────────────────────────────
#
# READ THIS BEFORE CHANGING IT.
#
# CSF is NOT downloaded from its original vendor, and must never be. Way to the
# Web Ltd closed on 2025-08-31 and download.configserver.com no longer resolves.
# CSF's updater runs AS ROOT. An expired domain that thousands of servers still
# contact is worth money to somebody; the day it is re-registered, every server
# pointed at it fetches code from it and runs it as root.
#
# cPanel maintains a fork, published as the `cpanel-csf` package and sourced at
# github.com/cpanel/cpanel-csf. Their README states the RPM is for cPanel & WHM
# only and fails installation when cPanel is not detected -- so off cPanel
# there is nothing to install, and ServerScrub's own nftables/iptables engine
# is used instead. That is a supported configuration, not a degraded one.
#
# CSF is also GPL. Installing it as a separate OS package is aggregation and
# carries no licence obligation onto this product. Bundling it would.
if ! $REGISTER_ONLY && ! $SKIP_DEPS && ! $SKIP_CSF; then
  section "CSF firewall"

  if [[ -x /usr/sbin/csf ]]; then
    ok "  CSF is already installed — ServerScrub will use it as its firewall backend"

    # Is it still the retired vendor's build, with its root-run updater armed?
    if ! rpm -q cpanel-csf >/dev/null 2>&1; then
      _CSF_AUTO="$(grep -oP '^\s*AUTO_UPDATES\s*=\s*"?\K[01]' /etc/csf/csf.conf 2>/dev/null | head -1 || true)"
      if [[ "$_CSF_AUTO" == "1" ]]; then
        warn "  This CSF is not cPanel's maintained fork and AUTO_UPDATES is ON."
        warn "  Its updater runs as root and its vendor's domain is unregistered."
        warn "  Migrate:  dnf install cpanel-csf     (keeps your rules and config)"
        warn "  Or set AUTO_UPDATES = \"0\" in /etc/csf/csf.conf and update it yourself."
      else
        info "  Not cPanel's fork, so it receives no security fixes."
        info "  Migrate when convenient:  dnf install cpanel-csf"
      fi
    fi

  elif [[ ! -d /usr/local/cpanel ]]; then
    info "  Not installed, and cpanel-csf only installs on cPanel servers."
    info "  ServerScrub will manage nftables/iptables directly — fully supported."

  else
    info "  Installing cpanel-csf (cPanel's maintained fork)…"
    _CSF_PM=""
    if   command -v dnf >/dev/null 2>&1; then _CSF_PM=dnf
    elif command -v yum >/dev/null 2>&1; then _CSF_PM=yum
    fi

    if [[ -z "$_CSF_PM" ]]; then
      warn "  No dnf/yum — skipping. ServerScrub's own firewall engine will be used."
    else
      # The SSH port goes in FIRST, before anything can start filtering.
      # Installing a firewall on a live server and locking the operator out of
      # SSH is the one failure here that cannot be undone remotely. sshd's
      # configured port is read rather than assumed to be 22.
      _SSH_PORT="$(grep -oP '^\s*Port\s+\K[0-9]+' /etc/ssh/sshd_config 2>/dev/null | head -1 || true)"
      [[ -z "$_SSH_PORT" ]] && _SSH_PORT=22
      info "  Detected SSH port: ${_SSH_PORT}"

      if $_CSF_PM install -y -q cpanel-csf >/dev/null 2>&1 && [[ -x /usr/sbin/csf ]]; then
        ok "  cpanel-csf installed"
        echo "CSF_INSTALLED_BY_US=1" >> "${MANIFEST}"

        if [[ -f /etc/csf/csf.conf ]]; then
          cp -a /etc/csf/csf.conf "/etc/csf/csf.conf.pre-serverscrub" 2>/dev/null || true

          # TESTING=1 is CSF's own safety catch: lfd stays down and the rules
          # are flushed by cron shortly after they are applied, so a mistake
          # cannot lock anyone out permanently. It is left ON deliberately --
          # turning a brand-new firewall live on a production server without
          # the operator looking at it is not a decision an installer should
          # make.
          sed -i 's/^TESTING *=.*/TESTING = "1"/' /etc/csf/csf.conf 2>/dev/null || true

          # Make sure the real SSH port survives, whatever the defaults say.
          if ! grep -oP '^\s*TCP_IN\s*=\s*"\K[^"]*' /etc/csf/csf.conf 2>/dev/null \
               | tr ',' '\n' | grep -qx "$_SSH_PORT"; then
            sed -i "s/^\(TCP_IN *= *\"\)/\1${_SSH_PORT},/" /etc/csf/csf.conf 2>/dev/null || true
            ok "  Added port ${_SSH_PORT} to TCP_IN so SSH cannot be locked out"
          fi
        fi

        warn "  CSF is in TESTING mode: rules are NOT enforced yet and lfd is down."
        warn "  Review WHM → ConfigServer Security & Firewall, confirm your ports,"
        warn "  then set TESTING = \"0\" to make it live."
      else
        warn "  cpanel-csf did not install — ServerScrub's own firewall engine"
        warn "  will be used instead. Nothing is degraded; see: serverscrub deps"
      fi
    fi
  fi
fi

# ── Rootkit scanning tools ────────────────────────────────────────────────────
# The Rootkit Scanner page offered rkhunter and chkrootkit and then reported
# both "Not installed", leaving the operator to work out what to do about it.
# A tool the product offers should be present when the product is.
#
# ON EPEL: on RHEL-family hosts these two live in EPEL, and cPanel cautions
# against enabling it because it can shadow packages cPanel manages. So EPEL is
# installed with the repository DISABLED and enabled for this one transaction
# only (--enablerepo=epel). Nothing else on the server is exposed to it, now or
# at the next update.
#
# None of this is fatal: RootkitEngine is built in and needs neither tool.
if ! $REGISTER_ONLY && ! $SKIP_DEPS && ! $SKIP_ROOTKIT_TOOLS; then
  section "Rootkit scanning tools"

  _RK_HAVE=true
  command -v rkhunter   >/dev/null 2>&1 || _RK_HAVE=false
  command -v chkrootkit >/dev/null 2>&1 || _RK_HAVE=false

  if $_RK_HAVE; then
    ok "  rkhunter and chkrootkit are already installed"
  else
    read -r -a _RK_PKGS <<< "$(ss_rootkit_pkgs)"
    if [[ -z "$SS_OS_FAMILY" ]]; then
      warn "  No package names known for this system -- skipping rootkit tools"
    elif ss_needs_epel "$SS_OS_FAMILY" && $SKIP_EPEL && ! $_SG_CPANEL_HOST; then
      info "  EPEL refused: rkhunter and chkrootkit are not installed"
    else
      # One at a time: EPEL 8 and 9 carry rkhunter but not chkrootkit, and one
      # unknown name makes dnf install neither.
      info "  Installing rkhunter and chkrootkit…"
      for _RK_P in "${_RK_PKGS[@]}"; do
        ss_have "$_RK_P" && continue
        ss_pkg_install "$SS_OS_FAMILY" "$_RK_P" >/dev/null 2>&1 && continue
        ss_needs_epel "$SS_OS_FAMILY" && { ss_pkg_install_epel "$SS_OS_FAMILY" "$_RK_P" >/dev/null 2>&1 || true; }
      done
    fi
    [[ "${SS_EPEL_ADDED:-0}" == "1" ]] && ! grep -q '^EPEL_ADDED=1' "${MANIFEST}" 2>/dev/null \
      && echo "EPEL_ADDED=1" >> "${MANIFEST}"

    _RK_OK=0
    if command -v rkhunter >/dev/null 2>&1; then
      ok "  rkhunter installed"; _RK_OK=$((_RK_OK+1))
      echo "ROOTKIT_TOOL_RKHUNTER=1" >> "${MANIFEST}"
    else
      warn "  rkhunter unavailable"
    fi
    if command -v chkrootkit >/dev/null 2>&1; then
      ok "  chkrootkit installed"; _RK_OK=$((_RK_OK+1))
      echo "ROOTKIT_TOOL_CHKROOTKIT=1" >> "${MANIFEST}"
    else
      warn "  chkrootkit unavailable"
    fi
    if [[ $_RK_OK -eq 0 ]]; then
      info "  The built-in rootkit engine needs neither tool and is used instead."
    fi
  fi

  # rkhunter compares system binaries against a database of their expected
  # properties. Until that database exists every binary looks modified, so the
  # first scan is a wall of warnings that means nothing. Build it now, in the
  # background: on a large server this takes a while and must not hold up the
  # install.
  if command -v rkhunter >/dev/null 2>&1; then
    if [[ ! -f /var/lib/rkhunter/db/rkhunter.dat ]]; then
      info "  Initialising rkhunter's file property database in the background…"
      nohup rkhunter --propupd --nocolors >/dev/null 2>&1 &
      disown 2>/dev/null || true
    fi
  fi
fi

# ── Apache restart (cpanel mode) ─────────────────────────────────────────────
if [[ "$INSTALL_MODE" == "cpanel" ]]; then
# ── Stop anything still scanning ──────────────────────────────────────────────
# An upgrade replaces the code underneath any worker that is mid-scan. Those
# workers are detached, so nothing else stops them: they keep running the old
# code against a database this installer may have just migrated, and they keep
# their clamscan processes -- which is how a server ends up with several at
# once in the first place. Stop them before the new scheduler can start more.
section "Stopping running scans"
_SG_STOPALL="${TMP_DIR:-/tmp}/sg-stopall.php"
cat > "$_SG_STOPALL" <<STOPEOF
<?php
define('SG_API', true);
require_once '${INSTALL_DIR}/backend/config/config.php';
require_once '${INSTALL_DIR}/backend/lib/Database.php';
require_once '${INSTALL_DIR}/backend/lib/Logger.php';
require_once '${INSTALL_DIR}/backend/lib/Scanner.php';
// Remember what was running, so the update can put it back.
//
// This used to stop every scan and walk away. update.sh runs this installer
// on every update, so each update silently killed the nightly /home scan --
// which is why a scan log can be almost entirely "cancelled" with nothing
// saying by what. On a server taking several updates in a day, the nightly
// scan never completed once.
//
// Stopping is still right: an upgrade replaces the code underneath a
// detached worker. Losing the scan is not.
\$live = [];
foreach (Scanner::liveScans() as \$j) {
    \$live[] = ['path' => (string) \$j['scan_path'],
                'type' => (string) \$j['scan_type'],
                'by'   => (string) (\$j['requested_by'] ?? '')];
}
\$r = Scanner::stopAllScans('stopped by the ${SG_VERSION} update');
echo \$r['message'] . PHP_EOL;
file_put_contents('${INSTALL_DIR}/logs/.resume-scans.json', json_encode(\$live));
echo count(\$live) . PHP_EOL;
STOPEOF
if _SG_STOP_OUT="$("$SG_PHP" "$_SG_STOPALL" 2>&1)"; then
  ok "  ${_SG_STOP_OUT}"
else
  # A fresh install has no database yet; nothing to stop is the normal case.
  info "  No running scans to stop"
fi
rm -f "$_SG_STOPALL"

# Stale slot locks from workers that were killed rather than exiting. The
# kernel releases a lock when its process dies, so these files are only ever
# empty husks -- but leaving them is untidy and confuses manual inspection.
rm -f /tmp/serverscrub/scan.lock.* 2>/dev/null || true

# ── Per-user reports ──────────────────────────────────────────────────────────
# Generated now so the cPanel menu entry has something to show immediately.
# Without this the first thing every user sees is "no report yet", until the
# next scheduled scan -- which on a weekly schedule is a week of the plugin
# looking broken.
section "Per-user security reports"
_SG_REPORTS="${TMP_DIR:-/tmp}/sg-reports.php"
cat > "$_SG_REPORTS" <<REPEOF
<?php
define('SG_API', true);
require_once '${INSTALL_DIR}/backend/config/config.php';
require_once '${INSTALL_DIR}/backend/lib/Database.php';
require_once '${INSTALL_DIR}/backend/lib/Logger.php';
require_once '${INSTALL_DIR}/backend/lib/UserReport.php';
\$r = UserReport::writeAll();
echo 'Reports written: ' . \$r['written'] . ', skipped: ' . \$r['skipped'] . PHP_EOL;
REPEOF
if _SG_REP_OUT="$("$SG_PHP" "$_SG_REPORTS" 2>&1)"; then
  ok "  ${_SG_REP_OUT}"
else
  # Not fatal: the scheduler writes these after every scan anyway.
  warn "  Could not generate per-user reports yet — they will appear after the next scan"
fi
rm -f "$_SG_REPORTS"

section "Restarting Apache"
  if command -v /scripts/restartsrv_httpd >/dev/null 2>&1; then
    /scripts/restartsrv_httpd 2>&1 | tail -4 | sed 's/^/  /'
    ok "Apache restarted"
  elif command -v httpd >/dev/null 2>&1; then
    httpd -t 2>&1 && systemctl restart httpd 2>&1 && ok "Apache restarted" || warn "Apache restart failed — restart manually"
  elif command -v apache2 >/dev/null 2>&1; then
    apache2ctl -t 2>&1 && systemctl restart apache2 2>&1 && ok "Apache restarted" || warn "Apache restart failed — restart manually"
  else
    warn "Could not detect Apache — restart it manually to activate the config"
  fi
fi

# ── Post-install test suite ───────────────────────────────────────────────────
section "Post-install verification"

TEST_SCRIPT="${SCRIPT_DIR}/test.sh"
TEST_EXIT=0

if [[ -f "$TEST_SCRIPT" ]]; then
  # Give Apache/cpsrvd a moment to fully apply the new config
  info "Waiting 10 seconds for services to settle…"
  sleep 10
  echo ""
  SG_PHP="${SG_PHP:-}" bash "$TEST_SCRIPT"
  TEST_EXIT=$?
else
  warn "test.sh not found in ${SCRIPT_DIR} — skipping verification"
fi

# ── Outcome ───────────────────────────────────────────────────────────────────
echo ""
if [[ $TEST_EXIT -eq 0 ]]; then
  echo -e "${CYAN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}  ServerScrub v${SG_VERSION} installed successfully!${NC}"
  echo -e "${CYAN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo ""

  if [[ "$INSTALL_MODE" == "cpanel" ]]; then
    echo -e "  ${BOLD}Access:${NC}  WHM → Plugins → ServerScrub Security"
    echo -e "  ${BOLD}Also:${NC}    https://$(hostname -f 2>/dev/null || hostname)/serverscrub/"
  elif [[ "$INSTALL_MODE" == "standalone" ]]; then
    if serverscrub panel | head -1 | grep -q 'every address'; then
      echo -e "  ${BOLD}Access:${NC}  http://$(hostname -f 2>/dev/null || hostname):${SG_PORT}   (not moved: serverscrub panel)"
    else
      echo -e "  ${BOLD}Access:${NC}  through SSH, from your computer:"
      echo -e "           ssh -N -L ${SG_PORT}:127.0.0.1:${SG_PORT} root@$(hostname -f 2>/dev/null || hostname)"
      echo -e "           then open http://localhost:${SG_PORT}/   (more: serverscrub panel)"
    fi
    if $GENERATED_PASS; then
      echo ""
      echo -e "  ${YELLOW}${BOLD}┌─ GENERATED ADMIN PASSWORD — SAVE THIS NOW ─────────────┐${NC}"
      echo -e "  ${YELLOW}${BOLD}│${NC}  Username:  ${BOLD}${ADMIN_USER}${NC}"
      echo -e "  ${YELLOW}${BOLD}│${NC}  Password:  ${BOLD}${ADMIN_PASS}${NC}"
      echo -e "  ${YELLOW}${BOLD}└────────────────────────────────────────────────────────┘${NC}"
      echo -e "  It is not stored anywhere in plaintext. Change it after first login."
    else
      echo -e "  ${BOLD}Login:${NC}   ${ADMIN_USER} / (password you set)"
    fi
  fi

  echo ""
  # Activation is the required next step, and without saying so the operator
  # opens the dashboard, finds every feature refused, and reasonably concludes
  # the install failed.
  #
  # The length is License::TRIAL_DAYS, read from the file just installed, so
  # this cannot say 3 days while the product gives 14 (finding 35). If it
  # cannot be read, no number is given rather than a wrong one.
  _SG_TRIAL_DAYS=$(sed -n 's/^[[:space:]]*const TRIAL_DAYS[[:space:]]*=[[:space:]]*\([0-9][0-9]*\);.*/\1/p' \
                     "${INSTALL_DIR}/backend/lib/License.php" 2>/dev/null | head -1)
  echo -e "  ${YELLOW}${BOLD}┌─ TRIAL ACTIVE ─────────────────────────────────────────┐${NC}"
  if [[ -n "${_SG_TRIAL_DAYS}" ]]; then
    echo -e "  ${YELLOW}${BOLD}│${NC}  Full protection is running for the next ${_SG_TRIAL_DAYS} days."
  else
    echo -e "  ${YELLOW}${BOLD}│${NC}  Full protection is running for the trial period."
  fi
  echo -e "  ${YELLOW}${BOLD}│${NC}  Activate a licence before then to keep it running."
  echo -e "  ${YELLOW}${BOLD}│${NC}"
  echo -e "  ${YELLOW}${BOLD}│${NC}  From the dashboard: an activation screen is shown on"
  echo -e "  ${YELLOW}${BOLD}│${NC}  first sign-in — paste your key there."
  echo -e "  ${YELLOW}${BOLD}│${NC}"
  echo -e "  ${YELLOW}${BOLD}│${NC}  Or from the shell:"
  echo -e "  ${YELLOW}${BOLD}│${NC}    ${BOLD}serverscrub license activate <your-key>${NC}"
  echo -e "  ${YELLOW}${BOLD}└────────────────────────────────────────────────────────┘${NC}"
  echo ""
  echo -e "  ${BOLD}Install dir:${NC}  ${INSTALL_DIR}"
  echo -e "  ${BOLD}Manifest:${NC}     ${MANIFEST}"
  echo -e "  ${BOLD}Logs:${NC}         ${LOG_DIR}/"
  echo ""
  echo -e "  To uninstall: ${CYAN}bash ${SCRIPT_DIR}/uninstall.sh${NC}"
  echo ""

else
  echo -e "${RED}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo -e "${RED}${BOLD}  Installation verification failed — ${TEST_EXIT} test(s) failed${NC}"
  echo -e "${RED}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo ""
  # During an upgrade (--register-only) NEVER offer uninstall — that would wipe
  # customer data. Just report and exit non-zero so update.sh can warn.
  if $REGISTER_ONLY; then
    warn "Re-registration self-tests reported failures — install left intact."
    info "Review the FAIL lines above and re-run: bash ${SCRIPT_DIR}/test.sh"
    exit 1
  fi
  echo -e "  The plugin was installed but one or more self-tests failed."
  echo -e "  ${BOLD}What would you like to do?${NC}"
  echo ""
  echo -e "  ${CYAN}1)${NC} Keep the installation — I'll fix the issues manually"
  echo -e "  ${CYAN}2)${NC} Automatically uninstall and clean up everything"
  echo ""
  if [[ -t 0 ]]; then
    read -rp "  Choice [1/2]: " ROLLBACK_CHOICE
  else
    info "Non-interactive shell detected — keeping installation (default)"
    ROLLBACK_CHOICE=1
  fi

  if [[ "${ROLLBACK_CHOICE}" == "2" ]]; then
    echo ""
    warn "Rolling back installation…"
    bash "${SCRIPT_DIR}/uninstall.sh" --auto
    echo ""
    echo -e "${YELLOW}${BOLD}  Uninstall complete. Fix the failed tests above, then re-run install.sh.${NC}"
    echo ""
    exit 1
  else
    echo ""
    info "Installation kept."
    info "Review the FAIL lines above, fix the issues, then run:"
    echo -e "  ${CYAN}bash ${SCRIPT_DIR}/test.sh${NC}"
    echo ""
    exit 1
  fi
fi
