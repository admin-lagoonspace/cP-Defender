#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# ServerScrub — Uninstaller
# Removes services, cron, Apache config, WHM plugin registration, firewall
# rules, the panel port rule, data (database, logs) and the install directory.
# With CSF as the firewall, its csf.deny entries marked "ServerScrub" stay.
#
# The QUARANTINE is kept unless you ask for it to go: those files are what a
# scan took off websites, and a false positive can only be put back from there.
# Either way a list of every quarantined file's original path is written to
# /root first.
#
# Usage:  sudo bash uninstall.sh [--delete-quarantine | --keep-quarantine]
# ═══════════════════════════════════════════════════════════════════════════════

set -o pipefail

INSTALL_DIR="/usr/local/serverscrub"
MANIFEST="${INSTALL_DIR}/install-manifest.env"
SG_PORT=31150

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ok()   { echo -e "  ${GREEN}✔${NC}  $*"; }
info() { echo -e "  ${CYAN}→${NC}  $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC}  $*"; }
fail() { echo -e "  ${RED}✖${NC}  $*"; }
section() { echo -e "\n${BOLD}${BLUE}▶ $*${NC}"; }

usage() {
  cat <<'USAGE'
Usage: sudo bash uninstall.sh [--keep-quarantine | --delete-quarantine]

Removes ServerScrub completely: services, cron, Apache and WHM/cPanel
registration, the database, logs and the install directory.
  --keep-quarantine    keep quarantined files (the default without a terminal)
  --delete-quarantine  delete them too
Without either, it asks. Either way the original path of every quarantined
file is written down first.
  -h, --help           show this and exit; nothing is removed.
USAGE
}

# Before anything else, and before the root check: in 4.40.3 `uninstall.sh
# --help` (any argument at all) ran the whole uninstall. An option this script
# does not know stops it here, with nothing touched.
for _sg_arg in "$@"; do
  case "$_sg_arg" in
    -h|--help) usage; exit 0 ;;
    # Documented (usage, INSTALL.md) and read further down; refused here
    # since 4.40.4 until finding 38.
    --keep-quarantine|--delete-quarantine) ;;
    *) echo "uninstall.sh: unknown option: ${_sg_arg} (nothing was removed)" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -ne 0 ]] && { echo "Must be run as root"; exit 1; }

# The network check (ss_net_check) lives with the installer's helpers. Loaded
# now: the install directory is deleted further down.
_SS_DEPS=""
for _D in "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/backend/install/deps.sh" \
          "${INSTALL_DIR}/backend/install/deps.sh"; do
    [[ -f "$_D" ]] && { _SS_DEPS="$_D"; break; }
done
# shellcheck source=backend/install/deps.sh
[[ -n "$_SS_DEPS" ]] && source "$_SS_DEPS"

# keep | delete | ask (ask only with a terminal; without one it is kept)
QUARANTINE_ACTION="ask"
for _ARG in "$@"; do
    case "$_ARG" in
        --delete-quarantine) QUARANTINE_ACTION="delete" ;;
        --keep-quarantine)   QUARANTINE_ACTION="keep" ;;
    esac
done

echo ""
echo -e "${BOLD}${RED}╔═══════════════════════════════════════╗"
echo -e "║    ServerScrub — Uninstaller        ║"
echo -e "╚═══════════════════════════════════════╝${NC}"
echo ""

# ── Load install manifest ──────────────────────────────────────────────────────
INSTALL_MODE="cpanel"
INSTALL_VERSION="unknown"
APACHE_CONF=""
APPCONFIG_CONF=""
WHM_PLUGIN_CONF=""
WHM_CGI=""
DYNUI_PAPER=""
DYNUI_JUPITER=""
CPANEL_APPCONFIG=""
CPANEL_PLUGIN_PAPER=""
CPANEL_PLUGIN_JUPITER=""
CRON_FILE="/etc/cron.d/serverscrub"
MONITOR_SERVICE="/etc/systemd/system/serverscrub-monitor.service"
WEB_SERVICE="/etc/systemd/system/serverscrub-web.service"
SCANS_SERVICE="/etc/systemd/system/serverscrub-scans.service"
WEB_PID_FILE=""
SG_INCOMPLETE=false   # set when the install directory could not be removed
FIREWALL_TOOL=""
SOURCE_DIR=""
SG_ETC="/etc/serverscrub"
SYSCTL_CONF="/etc/sysctl.d/60-serverscrub.conf"
CSF_ALLOW_INCLUDE=""
CSF_IGNORE_INCLUDE=""
MODSEC_USER_CONF=""
SG_MODSEC_DIR=""
WHM_ICON=""
SG_CLI="/usr/bin/serverscrub"

if [[ -f "${MANIFEST}" ]]; then
    info "Reading install manifest…"
    while IFS='=' read -r KEY VAL; do
        [[ -z "$KEY" || "$KEY" =~ ^# ]] && continue
        case "$KEY" in
            INSTALL_MODE)               INSTALL_MODE="$VAL" ;;
            INSTALL_VERSION)            INSTALL_VERSION="$VAL" ;;
            APACHE_CONF)                APACHE_CONF="$VAL" ;;
            APPCONFIG_CONF)             APPCONFIG_CONF="$VAL" ;;
            WHM_PLUGIN_CONF)            WHM_PLUGIN_CONF="$VAL" ;;
            WHM_CGI)                    WHM_CGI="$VAL" ;;
            DYNUI_paper_lantern)        DYNUI_PAPER="$VAL" ;;
            DYNUI_jupiter)              DYNUI_JUPITER="$VAL" ;;
            CPANEL_APPCONFIG)           CPANEL_APPCONFIG="$VAL" ;;
            CPANEL_PLUGIN_paper_lantern) CPANEL_PLUGIN_PAPER="$VAL" ;;
            CPANEL_PLUGIN_jupiter)      CPANEL_PLUGIN_JUPITER="$VAL" ;;
            CRON_FILE)                  CRON_FILE="$VAL" ;;
            MONITOR_SERVICE)            MONITOR_SERVICE="$VAL" ;;
            WEB_SERVICE)                WEB_SERVICE="$VAL" ;;
            SCANS_SERVICE)              SCANS_SERVICE="$VAL" ;;
            WEB_PID_FILE)               WEB_PID_FILE="$VAL" ;;
            FIREWALL_TOOL)              FIREWALL_TOOL="$VAL" ;;
            SOURCE_DIR)                 SOURCE_DIR="$VAL" ;;
            SG_ETC)                     SG_ETC="$VAL" ;;
            SYSCTL_CONF)                SYSCTL_CONF="$VAL" ;;
            CSF_ALLOW_INCLUDE)          CSF_ALLOW_INCLUDE="$VAL" ;;
            CSF_IGNORE_INCLUDE)         CSF_IGNORE_INCLUDE="$VAL" ;;
            MODSEC_USER_CONF)           MODSEC_USER_CONF="$VAL" ;;
            SG_MODSEC_DIR)              SG_MODSEC_DIR="$VAL" ;;
            WHM_ICON)                   WHM_ICON="$VAL" ;;
            SG_CLI)                     SG_CLI="$VAL" ;;
        esac
    done < "${MANIFEST}"
    ok "Manifest loaded — mode: ${INSTALL_MODE}, version: ${INSTALL_VERSION}"
else
    warn "No install manifest found — using fallback defaults"
    MODE_FILE="${INSTALL_DIR}/backend/config/mode.php"
    if [[ -f "$MODE_FILE" ]] && grep -q "standalone" "$MODE_FILE" 2>/dev/null; then
        INSTALL_MODE="standalone"
    fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -z "$SOURCE_DIR" ]] && SOURCE_DIR="$SCRIPT_DIR"

echo ""
info "Uninstalling ServerScrub v${INSTALL_VERSION} (${INSTALL_MODE} mode)"
info "Install dir: ${INSTALL_DIR}"
echo ""

# ── 0. Nothing new may start (finding 52) ────────────────────────────────────
# cron's */15 tick could start scheduler.php just before an uninstall. Cron
# was removed in step 2, after the services, and nothing stopped the copy
# already running: it went on against the deleted tree, its Logger made
# ${INSTALL_DIR}/logs again, and uninstall said rc 0. So: mark the install as
# going (scheduler.php and Logger read the marker and stop), remove every
# trigger first, and kill whatever still runs from ${INSTALL_DIR} below.
section "Stopping scheduled work"
[[ -d "${INSTALL_DIR}" ]] && { : > "${INSTALL_DIR}/.uninstalling"; } 2>/dev/null || true
for _CRON in "${CRON_FILE}" /etc/cron.d/serverscrub "${CRON_FILE}".* /etc/cron.d/serverscrub.*; do
    [[ -f "${_CRON}" ]] && rm -f "${_CRON}" && ok "Removed ${_CRON}" || true
done
if command -v systemctl >/dev/null 2>&1; then
    for _TMR in $(systemctl list-units --all --plain --no-legend 'serverscrub*.timer' 2>/dev/null | awk '{print $1}'); do
        systemctl stop "${_TMR}" 2>/dev/null; systemctl disable "${_TMR}" 2>/dev/null
        ok "Stopped timer ${_TMR}"
    done
fi

# ── 1. Stop and disable services ───────────────────────────────────────────────
section "Stopping services"

stop_service() {
    local svc="$1" svc_file="$2"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet "${svc}" 2>/dev/null && \
            systemctl stop "${svc}" 2>/dev/null && ok "Stopped ${svc}" || true
        systemctl is-enabled --quiet "${svc}" 2>/dev/null && \
            systemctl disable "${svc}" 2>/dev/null || true
    fi
    [[ -n "${svc_file}" && -f "${svc_file}" ]] && \
        rm -f "${svc_file}" && ok "Removed service file: ${svc_file}" || true
}

# Running scans (SERV-80). A scan worker is not part of any of our services:
# the scheduler starts it from cron, the panel from its helper, and it leaves
# both with setsid. Stopping the services left it running against a database
# and a quarantine that were about to be deleted, with its clamscan beside it.
# First through the product, which also marks the jobs stopped; then anything
# still running whose command line is this install's scan.php, with every
# process in its session (timeout, cpulimit, clamscan). Only sessions the
# worker leads: a worker that could not setsid shares a session with whatever
# started it, and that is not ours to signal, so only the worker goes.
stop_scans() {
    if [[ -x "${SG_CLI}" ]] && command -v timeout >/dev/null 2>&1; then
        timeout 60 "${SG_CLI}" scan-stop-all 2>&1 | sed 's/^/  /' || true
    fi
    [[ -d /proc/self ]] || { warn "No /proc: cannot check for scan workers left running"; return 0; }
    local p pid sid st me left=0 sessions=() lone=()
    # This uninstall's own session is never touched: the grep below names
    # the same path on its command line.
    me=$(cat /proc/$$/stat 2>/dev/null); me=${me##*) }; me=$(echo "${me}" | awk '{print $4}')
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        tr '\0' ' ' < "${p}/cmdline" 2>/dev/null | grep -qF "${INSTALL_DIR}/backend/cron/scan.php" || continue
        st=$(cat "${p}/stat" 2>/dev/null) || continue
        st=${st##*) }
        sid=$(echo "${st}" | awk '{print $4}')
        [[ -z "${sid}" || "${sid}" == "${me}" ]] && continue
        if [[ "${sid}" == "${pid}" ]]; then sessions+=("${sid}"); else lone+=("${pid}"); fi
    done
    (( ${#sessions[@]} + ${#lone[@]} == 0 )) && return 0
    local sig
    for sig in TERM KILL; do
        for sid in "${sessions[@]}"; do pkill "-${sig}" -s "${sid}" 2>/dev/null || true; done
        for pid in "${lone[@]}";     do kill "-${sig}" "${pid}" 2>/dev/null || true; done
        sleep 1
    done
    # A zombie is dead, only not yet collected by its parent: not counted.
    for sid in "${sessions[@]}"; do ps -s "${sid}" -o stat= 2>/dev/null | grep -qv '^Z' && left=$((left + 1)); done
    for pid in "${lone[@]}";     do [[ -e "/proc/${pid}" ]] && ! grep -q ') Z ' "/proc/${pid}/stat" 2>/dev/null && left=$((left + 1)); done
    if (( left > 0 )); then
        warn "${left} scan worker(s) are still running after KILL: check ps for ${INSTALL_DIR}/backend/cron/scan.php"
    else
        ok "Stopped $(( ${#sessions[@]} + ${#lone[@]} )) scan worker(s) left running, with their clamscan"
    fi
}
stop_scans

stop_service "serverscrub-firewall" "/etc/systemd/system/serverscrub-firewall.service"
stop_service "serverscrub-web"     "${WEB_SERVICE}"
stop_service "serverscrub-moved"   "/etc/systemd/system/serverscrub-moved.service"
rm -rf /usr/local/lib/serverscrub 2>/dev/null || true
# The panel's root half (4.41.0+), and the user its web half ran as.
stop_service "serverscrub-helper"  "/etc/systemd/system/serverscrub-helper.service"
stop_service "serverscrub-monitor" "${MONITOR_SERVICE}"
# Postfix's sending-limit milter (SERV-139): unit removed, main.cf put back.
if [[ -f "${INSTALL_DIR}/backend/install/postfix-sendlimit.sh" ]]; then
    bash "${INSTALL_DIR}/backend/install/postfix-sendlimit.sh" remove "${INSTALL_DIR}" || true
fi
# Left running, this keeps a PHP process alive against a database that is
# about to be deleted.
stop_service "serverscrub-scans"   "${SCANS_SERVICE}"
# The scanner's own ClamAV daemon, if a scan is running. Transient, so there is
# no unit file. The server's shared clamd is not ours and is left alone.
stop_service "serverscrub-scanav"  ""
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true

# Kill any PID-file processes, and wait for them to be gone (Shakaal 1,
# finding 25): a process still exiting wrote into ${INSTALL_DIR} after the
# rm -rf below, so the folder was left behind while uninstall said rc 0.
_SG_KILLED=()
for PID_FILE in "${WEB_PID_FILE}" "${INSTALL_DIR}/web.pid" "${INSTALL_DIR}/helper.pid" \
                "${INSTALL_DIR}/monitor.pid" "/var/run/serverscrub-monitor.pid"; do
    [[ -z "${PID_FILE}" || ! -f "${PID_FILE}" ]] && continue
    PID=$(cat "${PID_FILE}" 2>/dev/null); [[ "$PID" =~ ^[0-9]+$ ]] || continue
    kill "${PID}" 2>/dev/null && { ok "Killed process PID ${PID}"; _SG_KILLED+=("${PID}"); } || true
    rm -f "${PID_FILE}" 2>/dev/null || true
done
# Alive: /proc/PID exists and it is not a zombie.
_sg_alive() { [[ -e "/proc/$1" ]] && ! grep -q ') Z ' "/proc/$1/stat" 2>/dev/null; }
_sg_wait_gone() {   # at most $1 tenths of a second; prints what is left
    local n=0 p left
    while :; do
        left=""
        for p in "${_SG_KILLED[@]}"; do _sg_alive "$p" && left="${left} ${p}"; done
        [[ -z "$left" || $n -ge $1 ]] && { echo "${left# }"; return 0; }
        sleep 0.1; n=$((n + 1))
    done
}
if [[ ${#_SG_KILLED[@]} -gt 0 ]]; then
    _SG_LEFT=$(_sg_wait_gone 100)
    if [[ -n "${_SG_LEFT}" ]]; then
        for p in ${_SG_LEFT}; do kill -KILL "$p" 2>/dev/null || true; done
        _SG_LEFT=$(_sg_wait_gone 30)
        [[ -n "${_SG_LEFT}" ]] && warn "Still running after SIGKILL: PID ${_SG_LEFT}" || ok "Stopped after SIGKILL"
    fi
fi
# Every program of ours still running from ${INSTALL_DIR}: a scheduler.php
# cron started before its file was removed, and what it started (finding 52).
# Matched by what the process RUNS: its executable, or the script its
# interpreter was given, read with that interpreter's own options and
# resolved against its working folder. Never by an argument that only
# mentions the path (finding 54: an operator's rsync of the folder, a tail -f
# of its log and a customer's process were killed). Only root's processes.
# Never this uninstall or the processes it runs under (its PPid chain). Not
# its whole session: a "php ... &" from the same shell survived that
# (finding 55). Its own "| tee <install>/logs/x" is safe because tee is not a
# program of ours (finding 53).
_sg_undel() { local x=$1; echo "${x% (deleted)}"; }   # /proc shows a removed path with this suffix (finding 56)
_sg_ours() {   # 0 when PID $1 runs a program from ${INSTALL_DIR}
    local d="/proc/$1" exe a cwd kind script="" want="" first=true
    exe=$(_sg_undel "$(readlink "$d/exe" 2>/dev/null)")
    [[ -n "$exe" ]] || return 1
    [[ "$exe" == "${INSTALL_DIR}/"* ]] && return 0
    case "${exe##*/}" in
        *php*)             kind=php ;;
        *python*)          kind=python ;;     # platform-python on EL8
        bash|sh|dash|ksh)  kind=sh ;;
        *)                 return 1 ;;
    esac
    while IFS= read -r -d '' a; do
        $first && { first=false; continue; }                  # argv[0]
        if [[ -n "$want" ]]; then                              # the value of an option
            [[ "$want" == script ]] && { script=$a; break; }
            want=""; continue
        fi
        [[ "$a" == "--" ]] && { IFS= read -r -d '' script; break; }
        case "$kind:$a" in
            php:-f)                         want=script ;;
            php:-f?*)                       script=${a#-f}; break ;;
            php:-r*|php:-B*|php:-R*|php:-F*|php:-E*|php:-a)
                                            return 1 ;;          # code, not a script file
            php:-c|php:-d|php:-z|php:-t|php:-S)  want=value ;;   # -S host:port, then the router script
            php:--php-ini|php:--define|php:--zend-extension|php:--docroot)
                                            want=value ;;        # long options with a separate value (Shakaal 4.41.3 #57)
            python:-W|python:-X|python:-Q)  want=value ;;
            python:-[WXQ]?*)                ;;                   # value attached: -Wignore::..., -Xfrozen_modules=off
            python:-[bBdEhiIOPqRsSuvVx]*[cm]*|python:-)
                                            return 1 ;;          # -c / -m (alone or ending a flag cluster): not a file
            sh:--rcfile|sh:--init-file)     want=value ;;
            sh:-[A-Za-z]*c*)                return 1 ;;          # a command string
            sh:-o|sh:+o|sh:-O|sh:+O)        want=value ;;
            *:-*|*:+*)                      ;;                   # a flag without a value
            *)                              script=$a; break ;;
        esac
    done < "$d/cmdline"
    [[ -n "$script" ]] || return 1
    if [[ "$script" != /* ]]; then
        cwd=$(_sg_undel "$(readlink "$d/cwd" 2>/dev/null)")
        [[ -n "$cwd" ]] || return 1
        script="${cwd%/}/${script}"
    fi
    [[ "$script" == "${INSTALL_DIR}/"* ]]
}
_sg_from_install() {
    local self=" " p d s
    p=${BASHPID:-$$}
    while [[ "$p" =~ ^[0-9]+$ && "$p" -gt 1 ]]; do            # this uninstall and what runs it
        self="${self}${p} "
        s=$(cat "/proc/$p/stat" 2>/dev/null) || break
        s=${s##*) }; set -- $s; p=$2
    done
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        [[ "$self" == *" $p "* ]] && continue
        [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || continue
        _sg_ours "$p" && echo "$p"
    done
}
_sg_stop_install_procs() {   # TERM, wait 10 s, KILL, wait 3 s; marks the run incomplete if any stays
    local p left
    _SG_KILLED=()
    for p in $(_sg_from_install); do
        kill "$p" 2>/dev/null && _SG_KILLED+=("$p")
    done
    [[ ${#_SG_KILLED[@]} -eq 0 ]] && return 0
    ok "Stopped ${#_SG_KILLED[@]} process(es) running from ${INSTALL_DIR}"
    left=$(_sg_wait_gone 100)
    if [[ -n "$left" ]]; then
        for p in $left; do kill -KILL "$p" 2>/dev/null || true; done
        left=$(_sg_wait_gone 30)
    fi
    if [[ -n "$left" ]]; then
        fail "Still running from ${INSTALL_DIR}: PID ${left}"
        SG_INCOMPLETE=true
    fi
}
_sg_stop_install_procs
rm -rf /usr/local/lib/serverscrub-panel 2>/dev/null || true
rm -f /run/serverscrub/helper.sock 2>/dev/null || true
rmdir /run/serverscrub 2>/dev/null || true
if id serverscrub-web >/dev/null 2>&1; then
    userdel serverscrub-web 2>/dev/null && ok "Removed the panel user serverscrub-web" || warn "Could not remove the user serverscrub-web"
fi

# ── 1a. Mail Shield out of Exim (SERV-115) ───────────────────────────────────
# Its Exim block calls an inspector and freezes mail for a mover that runs from
# this install's cron. Left behind, it would keep freezing mail nobody moves.
# disable() validates the rebuilt config and restarts Exim only if it passes;
# a hand-written block it replaced is restored. Quarantined mail is customer
# mail and is KEPT under /home/serverscrub-mailquarantine for a person to decide.
section "Removing Mail Shield from Exim"
if [[ -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]] && command -v php >/dev/null 2>&1; then
    php "${INSTALL_DIR}/backend/cli/serverscrub.php" mail-shield move >/dev/null 2>&1 || true
    if php "${INSTALL_DIR}/backend/cli/serverscrub.php" mail-shield disable >/dev/null 2>&1; then
        ok "Mail Shield removed from Exim (or was not enabled)"
        rm -rf /etc/serverscrub-mailshield /usr/local/libexec/serverscrub-mailshield /var/spool/serverscrub-mailshield 2>/dev/null || true
    else
        warn "Mail Shield could not be removed from Exim -- remove the ServerScrub block from"
        warn "  /usr/local/cpanel/etc/exim/acls/ACL_EXISCAN_BLOCK/custom_begin_exiscan and run /scripts/buildeximconf"
    fi
    if [[ -d /home/serverscrub-mailquarantine ]]; then
        warn "Quarantined mail kept in /home/serverscrub-mailquarantine (delete it yourself when no longer needed)"
    fi
fi

# ── 1b. Remove our firewall table/chain ───────────────────────────────────────
# Only the namespaced table we created is removed; rules belonging to CSF,
# firewalld or the operator are never touched.
section "Removing firewall rules"
if [[ -f "${INSTALL_DIR}/backend/lib/FirewallEngine.php" ]] && command -v php >/dev/null 2>&1; then
    php -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/mode.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/FirewallEngine.php'; FirewallEngine::teardown();" 2>/dev/null && ok "ServerScrub firewall rules removed" || warn "Could not remove firewall rules"
fi
# Ours by name, whatever the backend is now: a boot restore that ran before
# firewalld (before 4.41) built this table on firewalld servers too.
if command -v nft >/dev/null 2>&1 && nft list table inet serverscrub >/dev/null 2>&1; then
    nft delete table inet serverscrub 2>/dev/null && ok "nftables table removed" || true
fi
if [[ ! -f "${INSTALL_DIR}/backend/lib/FirewallEngine.php" ]]; then
    # Fall back to removing the chain directly if the code is already gone
    iptables -D INPUT -j SERVERSCRUB 2>/dev/null || true
    iptables -F SERVERSCRUB 2>/dev/null || true
    iptables -X SERVERSCRUB 2>/dev/null && ok "iptables chain removed" || true
fi
# The port-scan probe log on iptables servers (Shakaal 60); after the chain
# that used it is gone, whichever way it went.
ipset destroy sg_probe 2>/dev/null || true
rm -rf /etc/serverscrub/nftables.rules /etc/serverscrub/iptables.rules 2>/dev/null || true

# Remove the WAF include we added to Apache. Left in place it would reference a
# deleted config and Apache would fail its next restart.
for _WAFINC in /etc/apache2/conf.d/zz-serverscrub-waf.conf                /etc/httpd/conf.d/zz-serverscrub-waf.conf                /etc/apache2/conf-enabled/zz-serverscrub-waf.conf; do
    [[ -f "$_WAFINC" ]] && rm -f "$_WAFINC" && ok "Removed WAF include: $_WAFINC" || true
done
# nginx (SERV-143): the switch in conf.d, the load_module line, the start guard
# and the rebuild hooks go BEFORE the module and its library do. Left behind,
# the load_module line names a deleted file and nginx refuses to start.
if [[ -f /etc/serverscrub/waf/nginx/state.json && -f "${INSTALL_DIR}/backend/install/nginx-waf.sh" ]]; then
    bash "${INSTALL_DIR}/backend/install/nginx-waf.sh" remove && ok "Removed the nginx WAF module configuration" || true
    rm -rf /usr/local/lib/serverscrub-modsecurity 2>/dev/null || true
fi
rm -rf /etc/serverscrub/waf 2>/dev/null || true

# ── 2. Remove cron jobs ────────────────────────────────────────────────────────
section "Removing cron jobs"
# With every copy an older updater left beside it (serverscrub.pre-*): cron
# runs those too, and one kept running after an uninstall.
for _CRON in "${CRON_FILE}" /etc/cron.d/serverscrub "${CRON_FILE}".* /etc/cron.d/serverscrub.*; do
    [[ -f "${_CRON}" ]] && rm -f "${_CRON}" && ok "Removed ${_CRON}" || true
done
# Cron could have started one between the first look and now.
stop_scans

# Mailbox Lock on plain Linux (SERV-194): without the product nobody can
# unlock, so the deny list stops being read. Locked mailboxes sign in again.
if [[ -f "${INSTALL_DIR}/backend/install/mailbox-lock-setup.sh" ]]; then
    bash "${INSTALL_DIR}/backend/install/mailbox-lock-setup.sh" --remove || true
elif [[ -f /etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf ]]; then
    rm -f /etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf
    command -v doveadm >/dev/null 2>&1 && { doveadm reload >/dev/null 2>&1 || true; }
    ok "Removed the Dovecot mailbox-lock passdb"
fi

# ── 3. Remove Apache config ────────────────────────────────────────────────────
section "Removing Apache config"
APACHE_REMOVED=false
for CANDIDATE in \
    "${APACHE_CONF}" \
    /etc/apache2/conf.d/serverscrub.conf \
    /usr/local/apache/conf/includes/serverscrub.conf \
    /etc/httpd/conf.d/serverscrub.conf; do
    [[ -z "${CANDIDATE}" || ! -f "${CANDIDATE}" ]] && continue
    rm -f "${CANDIDATE}" && ok "Removed: ${CANDIDATE}" && APACHE_REMOVED=true
done

if $APACHE_REMOVED; then
    for APACHECTL in \
        /scripts/restartsrv_httpd \
        /usr/local/apache/bin/apachectl \
        /usr/sbin/apachectl /usr/sbin/apache2ctl /usr/sbin/httpd; do
        [[ -x "${APACHECTL}" ]] || command -v "${APACHECTL}" >/dev/null 2>&1 || continue
        "${APACHECTL}" graceful 2>/dev/null || \
        "${APACHECTL}" -k graceful 2>/dev/null || true
        ok "Apache reloaded"; break
    done
else
    info "No Apache config found — skipping reload"
fi

# ── 4. Remove WHM plugin registration ─────────────────────────────────────────
section "Removing WHM plugin registration"

if [[ "$INSTALL_MODE" != "standalone" ]]; then

    # A — Deregister both AppConfig entries via whmapi1
    if command -v whmapi1 >/dev/null 2>&1; then
        for _APPNAME in serverscrub serverscrub_cpanel serverscrub; do
            whmapi1 unregister_appconfig_application appname="${_APPNAME}" 2>/dev/null && \
                ok "whmapi1: deregistered ${_APPNAME}" || true
        done
    fi

    # B — Remove AppConfig conf files from /var/cpanel/apps/ and CGI dir
    REGISTER_APPCONFIG="/usr/local/cpanel/bin/register_appconfig"
    for APPCONF in \
        /var/cpanel/apps/serverscrub.conf \
        /var/cpanel/apps/serverscrub_cpanel.conf \
        /var/cpanel/apps/serverscrub.conf \
        "${APPCONFIG_CONF}" \
        "${WHM_PLUGIN_CONF}" \
        "${CPANEL_APPCONFIG}"; do
        [[ -z "${APPCONF}" || ! -f "${APPCONF}" ]] && continue
        [[ -x "${REGISTER_APPCONFIG}" ]] && \
            "${REGISTER_APPCONFIG}" --remove "${APPCONF}" 2>/dev/null || true
        rm -f "${APPCONF}" && ok "Removed AppConfig: ${APPCONF}"
    done
    # Update mtime so cPanel's scanner sees the change
    [[ -d /var/cpanel/apps ]] && touch /var/cpanel/apps/

    # C — Remove WHM CGI directories
    for CGI_DIR in \
        /usr/local/cpanel/whostmgr/docroot/cgi/serverscrub \
        /usr/local/cpanel/whostmgr/docroot/cgi/serverscrub; do
        [[ -d "${CGI_DIR}" ]] && rm -rf "${CGI_DIR}" && ok "Removed CGI dir: ${CGI_DIR}" || true
    done

    # D — Remove legacy standalone CGI files
    for CGI_FILE in \
        "${WHM_CGI}" \
        /usr/local/cpanel/whostmgr/docroot/cgi/addon_serverscrub.cgi \
        /usr/local/cpanel/whostmgr/docroot/cgi/addon_serverscrub.cgi; do
        [[ -z "${CGI_FILE}" || ! -f "${CGI_FILE}" ]] && continue
        rm -f "${CGI_FILE}" && ok "Removed legacy CGI: ${CGI_FILE}"
    done

    # E — Remove legacy addon_plugins entries
    for LEGACY in \
        /usr/local/cpanel/whostmgr/docroot/cgi/addon_plugins/serverscrub.conf \
        /usr/local/cpanel/whostmgr/docroot/cgi/addon_plugins/serverscrub.conf \
        /usr/local/cpanel/whostmgr/docroot/cgi/serverscrub.conf \
        /usr/local/cpanel/base/3rdparty/serverscrub; do
        [[ -e "${LEGACY}" ]] && rm -rf "${LEGACY}" && ok "Removed legacy: ${LEGACY}" || true
    done

    # F — Remove ConfigObj Driver files (WHM nav registration)
    DRIVER_DEST="/usr/local/cpanel/Cpanel/Config/ConfigObj/Driver"
    for _DF in \
        "${DRIVER_DEST}/ServerScrub.pm" \
        "${DRIVER_DEST}/ServerScrub/META.pm"; do
        [[ -f "$_DF" ]] && rm -f "$_DF" && ok "Removed Driver file: $_DF" || true
    done
    [[ -d "${DRIVER_DEST}/ServerScrub" ]] && \
        rmdir "${DRIVER_DEST}/ServerScrub" 2>/dev/null || true

    # G — Remove cPanel user-level plugin from both themes
    for CPANEL_PLUGIN_DIR in \
        "${CPANEL_PLUGIN_PAPER}" \
        "${CPANEL_PLUGIN_JUPITER}" \
        /usr/local/cpanel/base/frontend/paper_lantern/serverscrub \
        /usr/local/cpanel/base/frontend/jupiter/serverscrub; do
        [[ -z "${CPANEL_PLUGIN_DIR}" || ! -d "${CPANEL_PLUGIN_DIR}" ]] && continue
        if [[ -x /usr/local/cpanel/scripts/uninstall_plugin ]]; then
            _THEME=$(basename "$(dirname "${CPANEL_PLUGIN_DIR}")")
            /usr/local/cpanel/scripts/uninstall_plugin \
                "${CPANEL_PLUGIN_DIR}" --theme "${_THEME}" 2>/dev/null || true
        fi
        rm -rf "${CPANEL_PLUGIN_DIR}" && ok "Removed cPanel plugin dir: ${CPANEL_PLUGIN_DIR}"
    done

    # H — Remove dynamicui confs from both themes
    for DYNUI_CONF in \
        "${DYNUI_PAPER}" \
        "${DYNUI_JUPITER}" \
        /usr/local/cpanel/base/frontend/paper_lantern/dynamicui/dynamicui_serverscrub.conf \
        /usr/local/cpanel/base/frontend/jupiter/dynamicui/dynamicui_serverscrub.conf; do
        [[ -z "${DYNUI_CONF}" || ! -f "${DYNUI_CONF}" ]] && continue
        rm -f "${DYNUI_CONF}" && ok "Removed dynamicui conf: ${DYNUI_CONF}"
    done

    # I — Remove feature flags from all feature list files
    for _FEAT_DIR in /var/cpanel/features /usr/local/cpanel/cpanel/features; do
        [[ -d "${_FEAT_DIR}" ]] || continue
        for FEAT_FILE in "${_FEAT_DIR}"/*; do
            [[ -f "${FEAT_FILE}" ]] && \
                sed -i '/^serverscrub=/d' "${FEAT_FILE}" 2>/dev/null || true
        done
        ok "Feature flags cleared: ${_FEAT_DIR}"
    done

    # J — Clear WHM plugin cache files so nav rebuilds immediately
    for _CACHE in \
        /var/cpanel/pluginscache.yaml \
        /var/cpanel/cache/pluginscache.yaml \
        /var/cpanel/cache/appconfig; do
        if [[ -f "${_CACHE}" ]]; then
            rm -f "${_CACHE}" && ok "Cleared plugin cache: ${_CACHE}"
        elif [[ -d "${_CACHE}" ]]; then
            rm -rf "${_CACHE}" && ok "Cleared plugin cache dir: ${_CACHE}"
        fi
    done

    # K — Restart cpsrvd to flush WHM nav (unconditional in cPanel mode)
    if [[ -x /usr/local/cpanel/scripts/restartsrv_cpsrvd ]]; then
        info "Restarting cpsrvd to flush WHM nav cache…"
        /usr/local/cpanel/scripts/restartsrv_cpsrvd 2>&1 | tail -3 | sed 's/^/    /'
        ok "cpsrvd restarted — ServerScrub removed from WHM Plugins menu"
    elif command -v whmapi1 >/dev/null 2>&1; then
        info "restartsrv_cpsrvd not found — rescanning AppConfig entries…"
        [[ -x "${REGISTER_APPCONFIG}" ]] && \
            "${REGISTER_APPCONFIG}" --all 2>&1 | sed 's/^/    /' || true
    else
        warn "Could not restart cpsrvd — you may need to log out and back in to WHM"
    fi

else
    info "Standalone mode — skipping WHM cleanup"
fi

# ── 4b. Remove CSF/LFD, ModSecurity, inotify integration ──────────────────────
section "Removing firewall & WAF integration"

# inotify sysctl tuning
for _SC in "${SYSCTL_CONF}" /etc/sysctl.d/60-serverscrub.conf; do
    [[ -n "${_SC}" && -f "${_SC}" ]] && rm -f "${_SC}" && ok "Removed sysctl conf: ${_SC}" || true
done

# CSF includes + LFD process-tracking exemptions
if [[ -f /etc/csf/csf.allow ]]; then
    sed -i '\#serverscrub/csf_allow.txt#d' /etc/csf/csf.allow 2>/dev/null && \
        ok "Cleaned csf.allow include" || true
fi
if [[ -f /etc/csf/csf.ignore ]]; then
    sed -i '\#serverscrub/csf_ignore.txt#d' /etc/csf/csf.ignore 2>/dev/null && \
        ok "Cleaned csf.ignore include" || true
fi
if [[ -f /etc/csf/csf.pignore ]]; then
    sed -i '\#serverscrub/backend/daemon/monitor.py#d' /etc/csf/csf.pignore 2>/dev/null || true
    sed -i '\#serverscrub/backend/standalone-router.php#d' /etc/csf/csf.pignore 2>/dev/null || true
    sed -i '\#serverscrub/backend/daemon/panel_web.py#d;\#serverscrub/backend/daemon/panel_helper.py#d' /etc/csf/csf.pignore 2>/dev/null || true
    ok "Cleaned csf.pignore exemptions"
fi

# Sentinel Gate's CSF includes, if an earlier install never removed them.
# /etc/sentinel-gate is gone on a migrated server, so these make every
# `csf -r` print "*Error* File does not exist". Uninstall is the last chance to
# leave CSF clean, and this copy of uninstall.sh may be newer than the
# install.sh that ran. Strict match, not a substring delete: a comment that
# mentions sentinel-gate is the operator's and stays. Same function as
# install.sh, byte for byte -- tests/test_legacy_csf_include_cleanup.php.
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
    csf -r >/dev/null 2>&1 || systemctl restart lfd 2>/dev/null || service lfd restart 2>/dev/null || true
    ok "CSF reloaded"
fi

# ModSecurity Include + rules dir
MODSEC_RELOAD=false
if [[ -n "${MODSEC_USER_CONF}" && -f "${MODSEC_USER_CONF}" ]]; then
    sed -i '\#serverscrub/custom_rules.conf#d;/# ServerScrub WAF rules/d' "${MODSEC_USER_CONF}" 2>/dev/null && \
        { ok "Removed WAF Include from ${MODSEC_USER_CONF}"; MODSEC_RELOAD=true; } || true
else
    for _MSC in \
        /etc/apache2/conf.d/modsec/modsec2.user.conf \
        /etc/apache2/conf.d/modsec2.user.conf \
        /usr/local/apache/conf/modsec2.user.conf \
        /etc/httpd/conf.d/mod_security.conf; do
        [[ -f "${_MSC}" ]] && grep -q "serverscrub/custom_rules.conf" "${_MSC}" 2>/dev/null && {
            sed -i '\#serverscrub/custom_rules.conf#d;/# ServerScrub WAF rules/d' "${_MSC}" 2>/dev/null && \
                { ok "Removed WAF Include from ${_MSC}"; MODSEC_RELOAD=true; }
        } || true
    done
fi
for _MD in "${SG_MODSEC_DIR}" /etc/apache2/conf.d/modsec_vendor_configs/serverscrub; do
    [[ -n "${_MD}" && -d "${_MD}" ]] && rm -rf "${_MD}" && ok "Removed WAF rules dir: ${_MD}" || true
done
# Reload Apache so the removed Include stops loading
if $MODSEC_RELOAD; then
    for APACHECTL in /scripts/restartsrv_httpd /usr/sbin/apachectl /usr/sbin/apache2ctl; do
        [[ -x "${APACHECTL}" ]] || command -v "${APACHECTL}" >/dev/null 2>&1 || continue
        "${APACHECTL}" graceful 2>/dev/null || "${APACHECTL}" -k graceful 2>/dev/null || true
        ok "Apache reloaded (WAF Include removed)"; break
    done
fi

# WHM plugin icon
for _IC in "${WHM_ICON}" /usr/local/cpanel/whostmgr/docroot/addon_plugins/serverscrub.png; do
    [[ -n "${_IC}" && -f "${_IC}" ]] && rm -f "${_IC}" && ok "Removed plugin icon: ${_IC}" || true
done

# CLI wrapper (only remove if it's ours)
for _CLI in "${SG_CLI}" /usr/bin/serverscrub; do
    [[ -n "${_CLI}" && -f "${_CLI}" ]] || continue
    if grep -q "serverscrub/backend/cli/serverscrub.php" "${_CLI}" 2>/dev/null; then
        rm -f "${_CLI}" && ok "Removed CLI: ${_CLI}"
    fi
done

# ServerScrub config dir
for _SE in "${SG_ETC}" /etc/serverscrub; do
    [[ -n "${_SE}" && -d "${_SE}" ]] && rm -rf "${_SE}" && ok "Removed config dir: ${_SE}" || true
done

# ── 5. Remove firewall rule (standalone mode) ──────────────────────────────────
section "Removing firewall rule"
if [[ "$INSTALL_MODE" == "standalone" ]]; then
    if [[ "$FIREWALL_TOOL" == "firewalld" ]] || command -v firewall-cmd >/dev/null 2>&1; then
        # Saved and running configuration changed each on its own: a reload
        # would also drop the operator's unsaved rules (Shakaal, 16 Dec 2026).
        firewall-cmd --permanent --remove-port=${SG_PORT}/tcp 2>/dev/null && \
            { firewall-cmd --remove-port=${SG_PORT}/tcp >/dev/null 2>&1 || true; } && \
            ok "Port ${SG_PORT} removed from firewalld" || \
            info "Port ${SG_PORT} not found in firewalld rules"
    elif [[ "$FIREWALL_TOOL" == "ufw" ]] || { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "^${SG_PORT}/tcp"; }; then
        ufw delete allow ${SG_PORT}/tcp >/dev/null 2>&1 && \
            ok "Port ${SG_PORT} removed from ufw" || \
            info "Port ${SG_PORT} not found in ufw rules"
    elif [[ "$FIREWALL_TOOL" == "iptables" ]] || command -v iptables >/dev/null 2>&1; then
        iptables -D INPUT -p tcp --dport ${SG_PORT} -j ACCEPT 2>/dev/null && \
            ok "iptables rule removed for port ${SG_PORT}" || \
            info "iptables rule not found"
        # Persist the removal — otherwise the saved rule resurrects the open
        # port on next reboot (install.sh wrote it to rules.v4)
        if [[ -d /etc/iptables ]]; then
            iptables-save > /etc/iptables/rules.v4 2>/dev/null && \
                ok "Persisted rule removal to /etc/iptables/rules.v4" || true
        fi
    fi
else
    info "cPanel mode — no port rule to remove"
fi

# ── 6. Remove install directory and all data ───────────────────────────────────
# ── firewalld must still be running ───────────────────────────────────────────
# Older versions removed their ipset but not the rich rule using it; firewalld
# then refused its whole configuration (INVALID_IPSET) and ran with no rules.
# The rule is removed whatever the teardown above managed, then the state is
# checked and reported, never assumed.
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-enabled --quiet firewalld 2>/dev/null; then
    section "Checking firewalld"
    if firewall-cmd --permanent --query-rich-rule='rule source ipset="sg_deny" drop' >/dev/null 2>&1; then
        firewall-cmd --permanent --remove-rich-rule='rule source ipset="sg_deny" drop' >/dev/null 2>&1 \
            && ok "Removed the ServerScrub rich rule from firewalld"
    fi
    firewall-cmd --remove-rich-rule='rule source ipset="sg_deny" drop' >/dev/null 2>&1 || true
    # Reloaded only when nothing unsaved would be lost; otherwise the saved
    # configuration is already consistent and loads cleanly at the next start.
    if [[ "$(firewall-cmd --list-all-zones 2>/dev/null | grep -vE '^\s+interfaces:')" == "$(firewall-cmd --permanent --list-all-zones 2>/dev/null | grep -vE '^\s+interfaces:')" ]]; then
        firewall-cmd --reload >/dev/null 2>&1 || true
    else
        info "firewalld has unsaved rules; not reloading it, so they stay. Save them with: firewall-cmd --runtime-to-permanent"
    fi
    _FWD_STATE="$(firewall-cmd --state 2>&1 || true)"
    if [[ "$_FWD_STATE" == "running" ]]; then
        ok "firewalld is running"
    else
        fail "firewalld is NOT running (${_FWD_STATE}): this server may have no firewall rules now."
        fail "  See: journalctl -u firewalld -n 20; then: firewall-cmd --reload"
    fi
fi

# Last firewall change done: is the server still reachable, and can it send?
section "Checking the network"
NET_OK=true
if declare -F ss_net_check >/dev/null; then
    while IFS= read -r _L; do
        case "$_L" in OK*) ok "${_L#OK   }" ;; *) fail "${_L#FAIL }"; NET_OK=false ;; esac
    done < <(ss_net_check || true)
else
    warn "Network check unavailable (backend/install/deps.sh not found)"
fi

[[ -f "${MANIFEST}" ]] && cp -p "${MANIFEST}" "/root/.serverscrub-manifest.$$" 2>/dev/null || true
MANIFEST_COPY="/root/.serverscrub-manifest.$$"

section "Quarantine"
# Where quarantined files can be: the configured directory, every directory it
# has been in (quarantine_known_dirs), and the defaults by volume.
QUAR_DB="${INSTALL_DIR}/database/serverscrub.db"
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
    # Found once and kept: every read asks, and the answer does not change.
    local _c
    [[ -n "${_SG_SQL_PHP:-}" ]] || for _c in "$(command -v php 2>/dev/null)" /usr/local/cpanel/3rdparty/bin/php \
              /opt/cpanel/ea-php83/root/usr/bin/php /opt/cpanel/ea-php82/root/usr/bin/php \
              /opt/cpanel/ea-php81/root/usr/bin/php /usr/local/bin/php /usr/bin/php; do
        [[ -n "$_c" && -x "$_c" ]] || continue
        if [[ "$("$_c" -r 'echo PHP_SAPI;' 2>/dev/null)" == "cli" ]]; then _SG_SQL_PHP="$_c"; break; fi
    done
    [[ -n "${_SG_SQL_PHP}" ]] || return 3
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
_sg_db() {  # _sg_db SQL -> rows, tab separated; status 3 when it cannot be read
    _sg_sql "${QUAR_DB}" "$1" 2>/dev/null
}
declare -a QUAR_DIRS=()
_sg_add_qdir() {
    local d="${1%/}" x
    [[ -z "$d" || "$d" == "/" || ! -d "$d" ]] && return 0
    for x in "${QUAR_DIRS[@]}"; do [[ "$x" == "$d" ]] && return 0; done
    QUAR_DIRS+=( "$d" )
}
_sg_add_qdir "$(_sg_db "SELECT value FROM settings WHERE key='quarantine_dir'")"
while IFS= read -r _QD; do _sg_add_qdir "$_QD"; done < <(
    _sg_db "SELECT value FROM settings WHERE key='quarantine_known_dirs'" \
      | tr -d '[]"' | tr ',' '\n' | sed 's#\\/#/#g' || true)
for _QD in /home/.serverscrub/quarantine /var/.serverscrub/quarantine "${INSTALL_DIR}/quarantine"; do
    _sg_add_qdir "$_QD"
done

# Empty ones go now, so only directories that hold something are named below.
QUAR_FILES=0
declare -a _QFULL=()
for _QD in "${QUAR_DIRS[@]}"; do
    _N=$(find "$_QD" -xdev -type f ! -name '.serverscrub-quarantine' ! -name 'quarantine-originals.tsv' 2>/dev/null | wc -l || echo 0)
    if [[ "$_N" -gt 0 ]]; then
        _QFULL+=( "$_QD" ); QUAR_FILES=$(( QUAR_FILES + _N ))
    else
        rm -rf "$_QD"; rmdir "$(dirname "$_QD")" 2>/dev/null || true
    fi
done
QUAR_DIRS=( "${_QFULL[@]}" )

# The list of original paths, written while the database still exists: once
# the install directory is gone, the quarantined files are only hashes.
QUAR_LIST="/root/serverscrub-quarantine-originals-$(date +%Y%m%d-%H%M%S).tsv"
_DBRC=0
_ROWS="$(_sg_db "SELECT file_path, IFNULL(quarantine_path,''), IFNULL(threat_name,''), IFNULL(datetime(quarantined_at,'unixepoch'),'') FROM threats WHERE status='quarantined' ORDER BY id")" || _DBRC=$?
if [[ -n "$_ROWS" ]]; then
    { printf 'original_path\tquarantined_copy\tthreat\tquarantined_at_utc\n'; printf '%s\n' "$_ROWS"; } > "${QUAR_LIST}"
    chmod 600 "${QUAR_LIST}"
    ok "List of original paths: ${QUAR_LIST} ($(printf '%s\n' "$_ROWS" | wc -l) files)"
    for _QD in "${QUAR_DIRS[@]}"; do cp -p "${QUAR_LIST}" "${_QD}/quarantine-originals.tsv" 2>/dev/null || true; done
elif [[ ${_DBRC} -ne 0 && ${QUAR_FILES} -gt 0 ]]; then
    # Never "lists none" about a database that was not read.
    warn "The database could not be read, so no list of original paths was written; ${QUAR_FILES} files are in quarantine"
    QUAR_LIST=""
elif [[ ${QUAR_FILES} -gt 0 ]]; then
    warn "The database lists no quarantined files, but ${QUAR_FILES} files are in quarantine"
    QUAR_LIST=""
else
    QUAR_LIST=""
fi

QUAR_KEPT=false
if [[ ${QUAR_FILES} -eq 0 ]]; then
    info "Quarantine is empty"
else
    warn "${QUAR_FILES} quarantined files in: ${QUAR_DIRS[*]}"
    warn "They are what scans took off websites. A false positive can only be restored from them."
    if [[ "$QUARANTINE_ACTION" == "ask" ]]; then
        if [[ -t 0 ]]; then
            read -rp "  Delete the quarantine too? Type 'delete' to delete, Enter keeps it: " _ANS
            [[ "$_ANS" == "delete" ]] && QUARANTINE_ACTION="delete" || QUARANTINE_ACTION="keep"
        else
            QUARANTINE_ACTION="keep"
        fi
    fi
    if [[ "$QUARANTINE_ACTION" == "delete" ]]; then
        for _QD in "${QUAR_DIRS[@]}"; do
            rm -rf "$_QD" && ok "Deleted quarantine: ${_QD}"
            rmdir "$(dirname "$_QD")" 2>/dev/null || true
        done
    else
        QUAR_KEPT=true
        ok "Quarantine KEPT: ${QUAR_DIRS[*]}"
        info "  Delete it later with: rm -rf ${QUAR_DIRS[*]}"
    fi
fi

# The SELinux label install.sh gave the log directory.
if command -v semanage >/dev/null 2>&1 && semanage fcontext -l -C 2>/dev/null | grep -qF "${INSTALL_DIR}/logs(/.*)?"; then
    semanage fcontext -d "${INSTALL_DIR}/logs(/.*)?" >/dev/null 2>&1 && ok "Removed SELinux label rule for ${INSTALL_DIR}/logs" || true
fi
if command -v semanage >/dev/null 2>&1 && semanage fcontext -l -C 2>/dev/null | grep -q '^/etc/cron\.d/serverscrub '; then
    semanage fcontext -d /etc/cron.d/serverscrub >/dev/null 2>&1 && ok "Removed SELinux label rule for /etc/cron.d/serverscrub" || true
fi

section "Restoring nginx log owners"
# SERV-218: install.sh made nginx's access logs root's; put back what it found.
if [[ -f "${INSTALL_DIR}/backend/cli/serverscrub.php" ]] && command -v php >/dev/null 2>&1; then
    php "${INSTALL_DIR}/backend/cli/serverscrub.php" nginx-logs restore 2>&1 | sed 's/^/    /' || true
fi

section "Removing install directory"
_sg_stop_install_procs   # once more: nothing may write into it while it goes (finding 52)
if [[ -d "${INSTALL_DIR}" ]] && $QUAR_KEPT && [[ -d "${INSTALL_DIR}/quarantine" ]]; then
    # An old install kept its quarantine inside the install directory.
    find "${INSTALL_DIR}" -mindepth 1 -maxdepth 1 ! -name quarantine -exec rm -rf {} +
    ok "Removed: ${INSTALL_DIR} (except the kept ${INSTALL_DIR}/quarantine)"
elif [[ -d "${INSTALL_DIR}" ]]; then
    rm -rf "${INSTALL_DIR}" 2>/dev/null || true
    # Once more after a pause: a file written by a process that was still
    # exiting makes the first rm leave the folder (finding 25).
    [[ -d "${INSTALL_DIR}" ]] && { sleep 2; rm -rf "${INSTALL_DIR}" 2>/dev/null || true; }
    if [[ -d "${INSTALL_DIR}" ]]; then
        fail "Still present: ${INSTALL_DIR} — remove manually: rm -rf ${INSTALL_DIR}"
        SG_INCOMPLETE=true
    else
        ok "Removed: ${INSTALL_DIR}"
    fi
else
    info "${INSTALL_DIR} not found — already removed"
fi

# ── 7. Remove runtime temp files and update backups ───────────────────────────
section "Removing temp files and update backups"
# Scanner scratch dir (created at runtime by backend, lives outside INSTALL_DIR)
if [[ -d /tmp/serverscrub ]]; then
    rm -rf /tmp/serverscrub && ok "Removed: /tmp/serverscrub" || true
else
    info "/tmp/serverscrub not found — nothing to remove"
fi
# Leftover update.sh temp dirs (from interrupted updates)
for _SGTMP in /tmp/sg-update.*; do
    [[ -d "${_SGTMP}" ]] && rm -rf "${_SGTMP}" && ok "Removed: ${_SGTMP}" || true
done
# update.sh version backups
if [[ -d /var/backups/serverscrub ]]; then
    rm -rf /var/backups/serverscrub && ok "Removed update backups: /var/backups/serverscrub" || true
else
    info "No update backups found"
fi

# ── 8. Remove source/unzip directory ──────────────────────────────────────────
section "Removing source directory"
# Safety: only delete if it actually looks like a ServerScrub source dir —
# never blindly rm -rf a path read from a manifest.
if [[ -n "${SOURCE_DIR}" && -d "${SOURCE_DIR}" && "${SOURCE_DIR}" != "${INSTALL_DIR}" \
      && -f "${SOURCE_DIR}/install.sh" && -f "${SOURCE_DIR}/VERSION" ]]; then
    info "Scheduling removal of ${SOURCE_DIR}…"
    # Deferred — this script lives inside SOURCE_DIR
    nohup bash -c "sleep 2 && rm -rf '${SOURCE_DIR}'" >/dev/null 2>&1 &
    ok "Source directory will be deleted in 2 seconds: ${SOURCE_DIR}"
else
    info "Source dir not found, same as install dir, or not a ServerScrub source — skipping"
fi

# ── Done ───────────────────────────────────────────────────────────────────────
# Packages are not removed: other software may use PHP, ClamAV or EPEL.
grep -q '^EPEL_ADDED=1' "${MANIFEST_COPY}" 2>/dev/null && \
    info "EPEL (added disabled, for ClamAV and rkhunter) was left installed: dnf remove epel-release"
rm -f "${MANIFEST_COPY}" 2>/dev/null || true
# A recommendation, never an action: the owner decides when the server restarts.
info "Last step: reboot this server when convenient (reboot). It confirms the server"
info "  starts cleanly without ServerScrub. The uninstaller does not reboot by itself."
if ! $NET_OK; then
    fail "A network check failed (see 'Checking the network'). Do not close this SSH session"
    fail "before it is fixed. If it cannot be fixed live, a reboot may be needed."
fi
echo ""
if $SG_INCOMPLETE; then
    # Not "fully removed", and not rc 0: the caller (a person or a script)
    # must see that the folder is still there (finding 25).
    echo -e "${BOLD}${RED}ServerScrub was NOT fully removed:${NC} ${INSTALL_DIR} is still present."
    exit 1
fi
if $QUAR_KEPT; then
    echo -e "${BOLD}${GREEN}ServerScrub removed.${NC} ${YELLOW}Quarantine kept:${NC} ${QUAR_DIRS[*]}"
    [[ -n "${QUAR_LIST}" ]] && echo -e "Original paths: ${QUAR_LIST}"
else
    echo -e "${BOLD}${GREEN}╔═══════════════════════════════════════╗"
    echo -e "║  ✔  ServerScrub fully removed.      ║"
    echo -e "╚═══════════════════════════════════════╝${NC}"
fi
echo ""
