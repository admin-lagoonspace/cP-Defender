#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# ServerScrub — Installation Test Suite
# Run from the server AFTER install:  bash test.sh
# ═══════════════════════════════════════════════════════════════════════════════

INSTALL_DIR="${SG_TEST_INSTALL_DIR:-/usr/local/serverscrub}"   # override: tests only
PASS=0; FAIL=0; WARN=0

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

pass() { echo -e "  ${GREEN}[PASS]${NC} $*"; ((++PASS)); return 0; }
fail() { echo -e "  ${RED}[FAIL]${NC} $*"; ((++FAIL)); return 0; }
warn() { echo -e "  ${YELLOW}[WARN]${NC} $*"; ((++WARN)); return 0; }
section() { echo -e "\n${CYAN}${BOLD}── $* ──${NC}"; }

# ── A real CLI PHP ────────────────────────────────────────────────────────────
# Not `php` from PATH. In the update's environment on a cPanel server `php`
# was php-cgi: every `php -r` printed php-cgi's usage, and this check reported
# "Table missing" for all seven tables and the sign-in as FAILED on a server
# whose database and panel were fine (PASS 40 FAIL 8, 4.41.0 on prod). Each
# candidate is asked its SAPI and only "cli" is used, as install.sh and
# update.sh do. SG_PHP, when install.sh passes it, is tried first.
# 4.41.1 on prod printed the same 8 false FAILs after the update. A CLI PHP
# without pdo_sqlite would do it too, so the first CLI PHP that can open the
# database is taken; only if none can, the first CLI PHP (and the schema check
# says why it failed, once, instead of seven "Table missing").
PHP=""; _PHP_CLI=""
for _c in "${SG_PHP:-}" "$(command -v php 2>/dev/null)" \
          /usr/local/cpanel/3rdparty/bin/php \
          /opt/cpanel/ea-php83/root/usr/bin/php /opt/cpanel/ea-php82/root/usr/bin/php \
          /opt/cpanel/ea-php81/root/usr/bin/php /usr/local/bin/php /usr/bin/php; do
  [[ -n "$_c" && -x "$_c" ]] || continue
  _s="$("$_c" -r 'echo PHP_SAPI, extension_loaded("pdo_sqlite") ? "+sqlite" : "";' 2>/dev/null)"
  [[ $_s == cli* && -z "$_PHP_CLI" ]] && _PHP_CLI="$_c"
  if [[ $_s == "cli+sqlite" ]]; then PHP="$_c"; break; fi
done
[[ -z "$PHP" ]] && PHP="$_PHP_CLI"
unset _c _s _PHP_CLI

echo ""
echo -e "${CYAN}${BOLD}ServerScrub — Test Suite${NC}"
echo -e "Install dir: ${INSTALL_DIR}"
# Which self-check ran, so a report after an update says whether it was the new one.
echo -e "Self-check:  $(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)/$(basename "${BASH_SOURCE[0]}") (installed version $(cat "${INSTALL_DIR}/VERSION" 2>/dev/null || echo unknown), PHP ${PHP:-none})"
echo ""

# ── 1. File system ────────────────────────────────────────────────────────────
section "File System"

[[ -d "${INSTALL_DIR}" ]]                       && pass "Install directory exists"            || fail "Install directory missing: ${INSTALL_DIR}"
[[ -f "${INSTALL_DIR}/VERSION" ]]               && pass "VERSION file present"                || fail "VERSION file missing"
[[ -f "${INSTALL_DIR}/backend/api/index.php" ]] && pass "API index.php present"              || fail "API index.php missing"
[[ -f "${INSTALL_DIR}/backend/api/.htaccess" ]] && pass ".htaccess present (URL routing)"    || fail ".htaccess MISSING — API routes will 404. Re-upload the plugin zip."
[[ -f "${INSTALL_DIR}/backend/config/config.php" ]] && pass "config.php present"             || fail "config.php missing"
[[ -f "${INSTALL_DIR}/backend/config/mode.php" ]]    && pass "mode.php present (install mode set)" || fail "mode.php missing — run install.sh first"
[[ -f "${INSTALL_DIR}/database/serverscrub.db" ]]  && pass "SQLite database exists"             || fail "SQLite database missing — database not initialised"
[[ -f "${INSTALL_DIR}/frontend/index.html" ]]   && pass "Frontend index.html present"        || fail "Frontend missing"

# ── 2. Install mode ───────────────────────────────────────────────────────────
section "Install Mode"

if [[ -f "${INSTALL_DIR}/backend/config/mode.php" ]]; then
  INSTALL_MODE=$(grep -oP "define\('INSTALL_MODE',\s*'\K[^']+" "${INSTALL_DIR}/backend/config/mode.php" 2>/dev/null)
  if [[ -n "${INSTALL_MODE}" ]]; then
    pass "Install mode: ${INSTALL_MODE}"
  else
    fail "Could not read INSTALL_MODE from mode.php"
    INSTALL_MODE="cpanel"
  fi
else
  warn "mode.php not found — assuming cpanel mode"
  INSTALL_MODE="cpanel"
fi

# ── 3. PHP & extensions ───────────────────────────────────────────────────────
section "PHP & Extensions"

if [[ -z "$PHP" ]]; then
  # Every check below needs PHP; without it they are not run, and that is a
  # failure here, not a list of missing tables.
  fail "No CLI PHP found (php-cgi cannot run these checks). Install php-cli, or run: SG_PHP=/path/to/php bash test.sh"
  echo ""; echo -e "  ${GREEN}PASS: ${PASS}${NC}   ${RED}FAIL: ${FAIL}${NC}   ${YELLOW}WARN: ${WARN}${NC}"; exit 1
fi
pass "PHP found: ${PHP} ($("$PHP" -r 'echo PHP_VERSION;'))"
"$PHP" -r "new PDO('sqlite::memory:'); echo 'ok';" 2>/dev/null | grep -q ok && pass "PDO SQLite extension available" || fail "PDO SQLite not available"
"$PHP" -r "echo function_exists('json_encode') ? 'ok' : 'no';" | grep -q ok && pass "JSON extension available"       || fail "JSON extension missing"

# The command line and the scan workers load the same files. With one missing,
# an install once reported success and every command ended in a fatal error.
if _CLI_OUT="$("$PHP" "${INSTALL_DIR}/backend/cli/serverscrub.php" version 2>&1)"; then
  pass "Command line starts"
else
  fail "The command line does not start: $(echo "$_CLI_OUT" | head -1 | cut -c1-200)"
fi

# ── 4. Database schema ────────────────────────────────────────────────────────
section "Database Schema"

DB="${INSTALL_DIR}/database/serverscrub.db"
if [[ -f "$DB" ]]; then
  TABLES=$("$PHP" -r "\$pdo = new PDO('sqlite:$DB'); \$rows = \$pdo->query(\"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name\")->fetchAll(PDO::FETCH_COLUMN); echo implode(',', \$rows);" 2>&1)

  if [[ -z "$TABLES" || "$TABLES" == *"Exception"* || "$TABLES" == *"rror"* ]]; then
    # Could not read it: one FAIL with the reason, not seven "Table missing".
    fail "Could not read the database with ${PHP}: $(echo "$TABLES" | head -1 | cut -c1-200)"
  else
    for TBL in scan_jobs threats firewall_rules waf_events security_events settings cron_log; do
      echo "$TABLES" | grep -q "$TBL" && pass "Table: $TBL" || fail "Table missing: $TBL"
    done
  fi

  INST_MODE_DB=$("$PHP" -r "\$pdo = new PDO('sqlite:$DB'); \$r = \$pdo->query(\"SELECT value FROM settings WHERE key='install_mode'\")->fetch(PDO::FETCH_COLUMN); echo \$r ?: 'not set';" 2>/dev/null)
  [[ "${INST_MODE_DB}" == "${INSTALL_MODE}" ]] && pass "DB install_mode = ${INST_MODE_DB}" || warn "DB install_mode='${INST_MODE_DB}' (expected '${INSTALL_MODE}')"
fi

# ── 5. Panel sessions ────────────────────────────────────────────────────────
# No sign-in is tried: there is no built-in account, and this script does not know the real one.
section "Panel sessions (direct PHP)"

SESSION_RESULT=$("$PHP" -r "define('SG_ROOT', '$INSTALL_DIR'); define('SG_DB', '$INSTALL_DIR/database/serverscrub.db'); define('SG_LOGS', '$INSTALL_DIR/logs'); define('JWT_EXPIRY', 28800); require_once '$INSTALL_DIR/backend/lib/Auth.php'; \$d = Auth::verifyToken(Auth::generateToken('self-test', 'user')); echo (\$d['sub'] ?? '') === 'self-test' ? 'SESSION_OK' : 'SESSION_FAIL';" 2>&1)

echo "$SESSION_RESULT" | grep -q "SESSION_OK" && pass "Panel sessions are signed with this server's own key" || fail "Panel sessions FAILED: $SESSION_RESULT"

# ── 6. HTTP API test — skipped (Apache/mod_rewrite behaviour varies by host) ──
section "HTTP API (via Apache)"
warn "HTTP API checks skipped — use the direct PHP test (section 5) to verify login"

# ── 7. WHM plugin registration ────────────────────────────────────────────────
section "WHM Plugin Registration"

# GATED ON THE MODE, NOT ON THE FILESYSTEM.
#
# This block used to run whenever /usr/local/cpanel existed, so a deliberate
# `install.sh --mode standalone` on a cPanel server produced
#
#   [FAIL] AppConfig MISSING: /var/cpanel/apps/serverscrub.conf
#   [FAIL] WHM CGI dir MISSING: ...
#   [FAIL] Driver file MISSING: ... -- re-run install.sh
#     PASS: 23   FAIL: 8   WARN: 3
#     Installation verification failed -- 8 test(s) failed
#
# and exit 1, on an install that had worked perfectly. The advice was to
# re-upload the zip and re-run the installer, for a WHM plugin the operator
# had explicitly chosen not to install.
#
# The non-zero exit is load-bearing: the container's entrypoint called this
# from do_install under `set -e`, so a SUCCESSFUL standalone install killed
# the panel before `exec php -S` ever ran. Any provisioning script that
# trusts an installer's exit code reads a correct install as a failed one --
# and an installer that cries wolf trains the operator to ignore the one line
# that matters.
#
# INSTALL_MODE is read at line 39 and used correctly at lines 191 and 214;
# this was the one place it was not.
if [[ -d /usr/local/cpanel && "${INSTALL_MODE}" == "cpanel" ]]; then
  # AppConfig file
  APPCONF="/var/cpanel/apps/serverscrub.conf"
  [[ -f "$APPCONF" ]]  && pass "AppConfig file exists: $APPCONF"  || fail "AppConfig MISSING: $APPCONF — WHM plugin won't appear"

  # AppConfig must NOT contain 'icon=plugin' (invalid — causes silent rejection)
  if [[ -f "$APPCONF" ]]; then
    grep -q "^icon=plugin" "$APPCONF" \
      && fail "AppConfig contains 'icon=plugin' — invalid value causes silent rejection. Re-run install.sh" \
      || pass "AppConfig: no invalid icon= value"
  fi

  # CGI file — lives in named subdirectory following CSF's pattern
  WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/serverscrub"
  WHM_CGI="${WHM_CGI_DIR}/serverscrub.cgi"
  [[ -d "$WHM_CGI_DIR" ]] && pass "WHM CGI dir exists: $WHM_CGI_DIR"  || fail "WHM CGI dir MISSING: $WHM_CGI_DIR"
  [[ -f "$WHM_CGI" ]]     && pass "WHM CGI exists: $WHM_CGI"           || fail "WHM CGI MISSING: $WHM_CGI"
  [[ -x "$WHM_CGI" ]]     && pass "WHM CGI is executable"              || fail "WHM CGI not executable — run: chmod 755 $WHM_CGI"

  # The CGI is a /bin/sh dispatcher: ?r= goes to php-cgi as the API, anything
  # else returns the dashboard. These two checks used to demand a cPanel Perl
  # shebang and then run `perl -cw` on it -- left over from when the CGI really
  # was Perl. They failed every install of a CGI that worked: the installer's
  # own "API responds with JSON" check passed in the same run. A test that
  # reports a working install as broken costs more than no test.
  #
  # What actually matters is that the interpreter in the shebang exists and the
  # script parses under it, so that is what is checked.
  if [[ -f "$WHM_CGI" ]]; then
    _SHEBANG=$(head -1 "$WHM_CGI")
    _INTERP=$(echo "$_SHEBANG" | sed -e 's/^#!//' -e 's/[[:space:]].*$//')
    if [[ -x "$_INTERP" ]]; then
      pass "WHM CGI interpreter exists: ${_INTERP}"
    else
      fail "WHM CGI interpreter missing: '${_SHEBANG}' — cpsrvd returns 404. Re-run install.sh"
    fi

    case "$_INTERP" in
      *perl) _SYNTAX_CMD=("$_INTERP" -cw) ;;
      *)     _SYNTAX_CMD=("$_INTERP" -n)  ;;   # sh/bash
    esac
    if "${_SYNTAX_CMD[@]}" "$WHM_CGI" >/dev/null 2>&1; then
      pass "WHM CGI syntax OK (${_INTERP})"
    else
      fail "WHM CGI has syntax errors under ${_INTERP}"
    fi
  fi

  # AppConfig conf alongside CGI (source of truth before register_appconfig copies it)
  WHM_PLUGIN_CONF="${WHM_CGI_DIR}/serverscrub.conf"
  [[ -f "$WHM_PLUGIN_CONF" ]] && pass "WHM plugin conf exists: $WHM_PLUGIN_CONF" \
    || fail "WHM plugin conf MISSING: $WHM_PLUGIN_CONF"
  if [[ -f "$WHM_PLUGIN_CONF" ]]; then
    grep -q "service=whostmgr" "$WHM_PLUGIN_CONF" && pass "WHM conf: service=whostmgr" \
      || fail "WHM conf missing service=whostmgr"
    grep -q "url=/cgi/serverscrub/serverscrub.cgi" "$WHM_PLUGIN_CONF" && pass "WHM conf: url correct" \
      || fail "WHM conf url wrong — should be /cgi/serverscrub/serverscrub.cgi"
    grep -q "entryurl=" "$WHM_PLUGIN_CONF" && pass "WHM conf: entryurl present" \
      || fail "WHM conf missing entryurl — re-run install.sh"
    grep -q "^icon=plugin" "$WHM_PLUGIN_CONF" \
      && fail "WHM conf contains invalid icon=plugin — re-run install.sh" \
      || pass "WHM conf: no invalid icon= value"
  fi

  # Driver files (cpsrvd rescans when Driver dir mtime changes — required for nav entry)
  DRIVER_DEST="/usr/local/cpanel/Cpanel/Config/ConfigObj/Driver"
  [[ -f "${DRIVER_DEST}/ServerScrub.pm" ]] \
    && pass "Driver file: ServerScrub.pm" \
    || fail "Driver file MISSING: ${DRIVER_DEST}/ServerScrub.pm — re-run install.sh"
  [[ -f "${DRIVER_DEST}/ServerScrub/META.pm" ]] \
    && pass "Driver file: ServerScrub/META.pm" \
    || fail "Driver file MISSING: ${DRIVER_DEST}/ServerScrub/META.pm — re-run install.sh"
  # Syntax-check Driver files using cPanel's own Perl to catch missing methods early
  _CP_PERL="/usr/local/cpanel/3rdparty/bin/perl"
  [[ ! -x "${_CP_PERL}" ]] && _CP_PERL=$(command -v perl)
  if [[ -f "${DRIVER_DEST}/ServerScrub.pm" ]]; then
    "${_CP_PERL}" -cw "${DRIVER_DEST}/ServerScrub.pm" >/dev/null 2>&1 \
      && pass "Driver ServerScrub.pm syntax OK" \
      || fail "Driver ServerScrub.pm has Perl syntax errors"
  fi
  if [[ -f "${DRIVER_DEST}/ServerScrub/META.pm" ]]; then
    "${_CP_PERL}" -cw "${DRIVER_DEST}/ServerScrub/META.pm" >/dev/null 2>&1 \
      && pass "Driver ServerScrub/META.pm syntax OK" \
      || fail "Driver ServerScrub/META.pm has Perl syntax errors"
  fi

  # Apache alias config
  for CANDIDATE in \
    /etc/apache2/conf.d/serverscrub.conf \
    /usr/local/apache/conf/includes/serverscrub.conf \
    /etc/httpd/conf.d/serverscrub.conf; do
    if [[ -f "$CANDIDATE" ]]; then
      pass "Apache config: $CANDIDATE"

      # What this file SHOULD contain depends on the install mode, and this
      # check did not know that. It demanded RewriteRule and SetHandler in
      # both modes; both live in the <Directory> block for the aliased API,
      # which cPanel installs stopped emitting in 4.28.9 -- correctly, since
      # there the dashboard runs under cpsrvd and nothing routes to an
      # aliased PHP directory at all.
      #
      # So two tests failed on a perfectly healthy install and told the
      # operator to re-run install.sh, which would have written the same
      # file again. A check that cannot be satisfied is worse than no check.
      if [[ "${INSTALL_MODE}" == "cpanel" ]]; then
        # The alias must claim the signpost path and nothing beneath it:
        # this file is in conf.d and applies to every vhost on the machine,
        # so a subtree alias shadows /serverscrub/* on every hosted site.
        grep -q 'AliasMatch "\^/serverscrub/?\$"' "$CANDIDATE" \
          && pass "  alias matches the exact path only (no subtree)" \
          || fail "  exact-path AliasMatch MISSING — Re-run install.sh"
        grep -qE '^[[:space:]]*Alias[[:space:]]+/serverscrub[[:space:]]' "$CANDIDATE" \
          && fail "  SUBTREE alias present — it shadows /serverscrub/* on every hosted site" \
          || pass "  no subtree alias, so customer URLs are not shadowed"
      else
        grep -q "RewriteRule" "$CANDIDATE" \
          && pass "  mod_rewrite rules present in Apache config" \
          || fail "  mod_rewrite MISSING from Apache config — Re-run install.sh"
        grep -q "SetHandler" "$CANDIDATE" \
          && pass "  PHP SetHandler present in Apache config" \
          || fail "  PHP SetHandler MISSING — PHP won't execute in aliased dir. Re-run install.sh"
      fi
      break
    fi
  done

  # .htaccess in API dir — only meaningful where Apache serves the API.
  if [[ "${INSTALL_MODE}" == "cpanel" ]]; then
    pass ".htaccess in API dir not required (cpsrvd serves the dashboard)"
  else
    [[ -f "${INSTALL_DIR}/backend/api/.htaccess" ]] \
      && pass ".htaccess present in API dir (fallback URL routing)" \
      || warn ".htaccess not in API dir — ensure mod_rewrite is in Apache config"
  fi

  # AppConfig contents check (/var/cpanel/apps/ copy written by register_appconfig)
  if [[ -f "$APPCONF" ]]; then
    grep -q "service=whostmgr" "$APPCONF" && pass "AppConfig: service=whostmgr" || fail "AppConfig missing service=whostmgr"
    grep -q "url=/cgi/serverscrub/serverscrub.cgi" "$APPCONF" && pass "AppConfig: url correct" || fail "AppConfig url wrong — expected /cgi/serverscrub/serverscrub.cgi. Re-run install.sh"
    # "all" is root, and a reseller with every right. "any" was every reseller.
    if grep -qx 'acls=all' "$APPCONF"; then
      pass "AppConfig: the panel is for root-level users"
    else
      fail "AppConfig: $(grep -m1 '^acls=' "$APPCONF" || echo 'no acls line'), expected acls=all. Run install.sh --register-only"
    fi
  fi

  # ── Registration check: /var/cpanel/apps/ is the definitive source of truth ──
  # register_appconfig copies the conf here; cpsrvd reads from here on startup.
  # If this file is present and correct, the plugin IS registered.
  _APPCONF_DEPLOYED="/var/cpanel/apps/serverscrub.conf"
  if [[ -f "$_APPCONF_DEPLOYED" ]]; then
    if grep -q "name=serverscrub" "$_APPCONF_DEPLOYED" && \
       grep -q "service=whostmgr" "$_APPCONF_DEPLOYED"; then
      pass "REGISTERED: /var/cpanel/apps/serverscrub.conf is present and correct"
    else
      fail "REGISTERED: /var/cpanel/apps/serverscrub.conf has wrong content — re-run install.sh"
    fi
  else
    fail "REGISTERED: /var/cpanel/apps/serverscrub.conf missing — register_appconfig did not run. Re-run install.sh"
  fi

  # Check cpsrvd is running (it serves WHM on port 2087)
  # cpsrvd rewrites its process title to "cpsrvd - waiting for connections", so
  # `pgrep -x cpsrvd`, which matches the name exactly, never finds it -- the
  # check warned that cpsrvd was down on a server actively serving WHM.
  if pgrep -f '[c]psrvd' >/dev/null 2>&1; then
    pass "cpsrvd is running — plugin will appear in WHM on next login"
  else
    warn "cpsrvd is not running — start it: /usr/local/cpanel/scripts/restartsrv_cpsrvd"
  fi

  # dynamicui plugin (cPanel user-level)
  DYNUI_FOUND=false
  for THEME in paper_lantern jupiter; do
    DYNUI="/usr/local/cpanel/base/frontend/${THEME}/dynamicui/dynamicui_serverscrub.conf"
    if [[ -f "$DYNUI" ]]; then
      pass "cPanel user plugin (${THEME}): $DYNUI"
      DYNUI_FOUND=true
    fi
  done
  $DYNUI_FOUND || warn "cPanel user-level dynamicui plugin not found (WHM-only plugin is fine)"

elif [[ -d /usr/local/cpanel ]]; then
  # cPanel is here, but the operator asked for standalone. Not applicable is
  # not a failure, and it is not a warning either -- it is the install doing
  # what it was told.
  pass "WHM plugin checks not applicable — installed with --mode ${INSTALL_MODE}"
else
  warn "cPanel not found — skipping WHM tests"
fi

# ── 7b. Mail Shield scans, as Exim's own user (SERV-251) ─────────────────────
# Exim runs the inspector as exim_user:exim_group. On production it could not
# read its policy as mailnull:mail and every message logged scan=none while
# the panel showed Mail Shield on. Run it as that user; FAIL unless it scans.
if [[ -n "$PHP" && -f "${INSTALL_DIR}/backend/lib/MailShield.php" ]]; then
  MS_PROBE=$("$PHP" -r 'define("SG_API", 1); require $argv[1] . "/backend/config/config.php";
    require_once $argv[1] . "/backend/lib/MailShield.php";
    if (Database::setting("ms_enabled", "0") !== "1") { echo "off"; exit; }
    if (MailShield::postfix()) { echo "postfix"; exit; }
    $r = MailShield::inspectorProbe();
    echo ($r["ok"] ? "ok " : "bad ") . $r["as"] . " scan=" . ($r["scan"] ?: "?") . " " . $r["why"];' "$INSTALL_DIR" 2>&1 | tail -1)
  case "$MS_PROBE" in
    off)     pass "Mail Shield is off: nothing to probe" ;;
    postfix) pass "Mail Shield on Postfix: the milter runs the inspector as root" ;;
    ok\ *)   pass "Mail Shield inspector scans as ${MS_PROBE#ok }" ;;
    bad\ *)  fail "Mail Shield is NOT scanning: run as ${MS_PROBE#bad }" ;;
    *)       fail "Mail Shield probe could not run: $(echo "$MS_PROBE" | cut -c1-200)" ;;
  esac
fi

# ── 8. Cron jobs ─────────────────────────────────────────────────────────────
section "Cron Jobs"

CRON_FILE="/etc/cron.d/serverscrub"
[[ -f "$CRON_FILE" ]] && pass "Cron file exists: $CRON_FILE" || warn "Cron file not found: $CRON_FILE"

# ── 9. Summary ────────────────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}PASS: ${PASS}${NC}   ${RED}FAIL: ${FAIL}${NC}   ${YELLOW}WARN: ${WARN}${NC}"
echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════${NC}"
echo ""

if [[ $FAIL -eq 0 ]]; then
  echo -e "  ${GREEN}${BOLD}All tests passed.${NC} ServerScrub is correctly installed."
else
  echo -e "  ${RED}${BOLD}${FAIL} test(s) failed.${NC} See FAIL lines above for details."
  echo ""
  echo -e "  Common fixes:"
  echo -e "  • Re-upload the latest zip and re-run install.sh"
  echo -e "  • Restart Apache:  /scripts/restartsrv_httpd"
  echo -e "  • Restart cpsrvd:  /scripts/restartsrv_cpsrvd"
fi
echo ""

exit $FAIL
