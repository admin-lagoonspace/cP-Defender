#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# ServerScrub — Uninstaller
# Removes everything: services, cron, Apache config, WHM plugin registration,
# all data (database, logs, quarantine), and the install directory.
#
# Usage:  sudo bash uninstall.sh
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
Usage: sudo bash uninstall.sh

Removes ServerScrub completely: services, cron, Apache and WHM/cPanel
registration, the database, logs, quarantine and the install directory.
It takes no options. -h, --help: show this and exit; nothing is removed.
USAGE
}

# Before anything else, and before the root check: in 4.40.3 `uninstall.sh
# --help` (any argument at all) ran the whole uninstall. An option this script
# does not know stops it here, with nothing touched.
for _sg_arg in "$@"; do
  case "$_sg_arg" in
    -h|--help) usage; exit 0 ;;
    *) echo "uninstall.sh: unknown option: ${_sg_arg} (nothing was removed)" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -ne 0 ]] && { echo "Must be run as root"; exit 1; }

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

stop_service "serverscrub-firewall" "/etc/systemd/system/serverscrub-firewall.service"
stop_service "serverscrub-web"     "${WEB_SERVICE}"
stop_service "serverscrub-monitor" "${MONITOR_SERVICE}"
# Left running, this keeps a PHP process alive against a database that is
# about to be deleted.
stop_service "serverscrub-scans"   "${SCANS_SERVICE}"
# The scanner's own ClamAV daemon, if a scan is running. Transient, so there is
# no unit file. The server's shared clamd is not ours and is left alone.
stop_service "serverscrub-scanav"  ""
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true

# Kill any PID-file processes
for PID_FILE in "${WEB_PID_FILE}" "${INSTALL_DIR}/web.pid" \
                "${INSTALL_DIR}/monitor.pid" "/var/run/serverscrub-monitor.pid"; do
    [[ -z "${PID_FILE}" || ! -f "${PID_FILE}" ]] && continue
    PID=$(cat "${PID_FILE}" 2>/dev/null); [[ -z "$PID" ]] && continue
    kill "${PID}" 2>/dev/null && ok "Killed process PID ${PID}" || true
    rm -f "${PID_FILE}" 2>/dev/null || true
done

# ── 1b. Remove our firewall table/chain ───────────────────────────────────────
# Only the namespaced table we created is removed; rules belonging to CSF,
# firewalld or the operator are never touched.
section "Removing firewall rules"
if [[ -f "${INSTALL_DIR}/backend/lib/FirewallEngine.php" ]] && command -v php >/dev/null 2>&1; then
    php -r "define('SG_API', true); require_once '${INSTALL_DIR}/backend/config/mode.php'; require_once '${INSTALL_DIR}/backend/lib/Database.php'; require_once '${INSTALL_DIR}/backend/lib/FirewallEngine.php'; FirewallEngine::teardown();" 2>/dev/null && ok "ServerScrub firewall rules removed" || warn "Could not remove firewall rules"
else
    # Fall back to removing the namespace directly if the code is already gone
    nft delete table inet serverscrub 2>/dev/null && ok "nftables table removed" || true
    iptables -D INPUT -j SERVERSCRUB 2>/dev/null || true
    iptables -F SERVERSCRUB 2>/dev/null || true
    iptables -X SERVERSCRUB 2>/dev/null && ok "iptables chain removed" || true
fi
rm -rf /etc/serverscrub/nftables.rules /etc/serverscrub/iptables.rules 2>/dev/null || true

# Remove the WAF include we added to Apache. Left in place it would reference a
# deleted config and Apache would fail its next restart.
for _WAFINC in /etc/apache2/conf.d/zz-serverscrub-waf.conf                /etc/httpd/conf.d/zz-serverscrub-waf.conf                /etc/apache2/conf-enabled/zz-serverscrub-waf.conf; do
    [[ -f "$_WAFINC" ]] && rm -f "$_WAFINC" && ok "Removed WAF include: $_WAFINC" || true
done
rm -rf /etc/serverscrub/waf 2>/dev/null || true

# ── 2. Remove cron jobs ────────────────────────────────────────────────────────
section "Removing cron jobs"
for _CRON in "${CRON_FILE}" /etc/cron.d/serverscrub /etc/cron.d/serverscrub; do
    [[ -f "${_CRON}" ]] && rm -f "${_CRON}" && ok "Removed ${_CRON}" || true
done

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
        firewall-cmd --permanent --remove-port=${SG_PORT}/tcp 2>/dev/null && \
            firewall-cmd --reload 2>/dev/null && \
            ok "Port ${SG_PORT} removed from firewalld" || \
            info "Port ${SG_PORT} not found in firewalld rules"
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
section "Removing install directory"
if [[ -d "${INSTALL_DIR}" ]]; then
    rm -rf "${INSTALL_DIR}"
    [[ -d "${INSTALL_DIR}" ]] && \
        fail "Still present: ${INSTALL_DIR} — remove manually: rm -rf ${INSTALL_DIR}" || \
        ok "Removed: ${INSTALL_DIR}"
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
echo ""
echo -e "${BOLD}${GREEN}╔═══════════════════════════════════════╗"
echo -e "║  ✔  ServerScrub fully removed.      ║"
echo -e "╚═══════════════════════════════════════╝${NC}"
echo ""
