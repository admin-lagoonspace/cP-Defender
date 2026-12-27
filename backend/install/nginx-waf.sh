#!/usr/bin/env bash
# ServerScrub -- the ModSecurity module for nginx, on servers that run nginx
# without Apache (SERV-143).
#
# WHY THIS EXISTS
# ---------------
# The WAF was ModSecurity 2 inside Apache. A server running nginx alone had no
# WAF at all, and the panel said "it needs Apache". ModSecurity 3
# (libmodsecurity) with the nginx connector runs the same rule set, but on
# AlmaLinux and Rocky nothing packages the connector, so it is built here for
# the EXACT nginx version installed.
#
# THE ONE FAILURE THAT MATTERS
# ----------------------------
# A dynamic module built for nginx 1.22.1 is refused by nginx 1.24.0:
#     module "...ngx_http_modsecurity_module.so" version 1022001 instead of 1024000
# and nginx -t fails, so the next restart after a package update takes every
# site on the server down. Three things stop that:
#   guard  runs before every nginx start (a systemd drop-in, ExecStartPre). If
#          the module was not built for the nginx binary on disk, the WAF's two
#          nginx files are parked first, so nginx starts WITHOUT the WAF, and a
#          rebuild is queued. It never fails the start.
#   check  runs from the package manager (dnf post-transaction action, apt
#          Post-Invoke) and hourly from cron. It rebuilds when the version on
#          disk differs from the one the module was built for.
#   build  builds, then proves the module loads into THIS nginx binary with a
#          throwaway config before the live config ever names it.
# If a rebuild fails, nginx keeps running without the WAF and state.json says
# why; the panel shows "WAF OFF: module rebuild failed" with that reason.
#
# BOUNDS
# ------
# One build at a time (flock). At most 15 minutes (timeout), nice 19, idle IO.
# At most once per nginx version: a failed build is not retried by the hourly
# check until nginx changes or someone runs `build --force`. The build tree
# lives in /var/tmp and is removed on every exit. Build-only packages this
# script installed are removed afterwards; the run-time libraries the module
# links are marked as wanted so an autoremove does not take them.
#
# Usage: nginx-waf.sh build [--force] | check [--background] | guard | hooks
#                     | park <reason> | remove | status
set -euo pipefail
umask 022

# ── Pinned sources ───────────────────────────────────────────────────────────
# libmodsecurity and the connector are pinned by SHA-256. nginx is fetched for
# whatever version is installed, so it cannot be pinned; its release signature
# is checked against the nginx signing keys shipped beside this script.
MODSEC_VER="3.0.18"
MODSEC_URL="https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC_VER}/modsecurity-v${MODSEC_VER}.tar.gz"
MODSEC_SHA="971e764a456c5b8da431026cfc7bd879d972e25d446e199920722433bdf3f920"
CONN_VER="1.0.5"
CONN_URL="https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v${CONN_VER}/ModSecurity-nginx-v${CONN_VER}.tar.gz"
CONN_SHA="eb603f1e30c54121ce8eeb26c2d398e4d94f020a0a19cfbe77434fa95e22dd23"
NGINX_URL="https://nginx.org/download"

BUILD_TIMEOUT="${SS_NGX_BUILD_TIMEOUT:-900}"   # 15 minutes, the spec's cap

# ── Paths (SS_NGX_ROOT prefixes them for tests) ──────────────────────────────
R="${SS_NGX_ROOT:-}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="${HERE}/$(basename "${BASH_SOURCE[0]}")"
KEYS="${HERE}/nginx-signing-keys.asc"
STATE_DIR="${R}/etc/serverscrub/waf/nginx"
STATE="${STATE_DIR}/state.json"
PARK_DIR="${STATE_DIR}/parked"
LIB_ROOT="${R}/usr/local/lib/serverscrub-modsecurity"
LIB_PREFIX="${LIB_ROOT}/${MODSEC_VER}"
MOD_DIR="${LIB_ROOT}/nginx"
MODULE_FILE=""   # set by do_build once a new module is live; write_state records it
NGINX_CONF="${SS_NGX_CONF:-${R}/etc/nginx/nginx.conf}"
HTTP_INC="${R}/etc/nginx/conf.d/zz-serverscrub-waf.conf"
OWN_LOAD="${STATE_DIR}/load-module.conf"
LOCK="${SS_NGX_LOCK:-/run/serverscrub-nginx-waf.lock}"
DROPIN_DIR="${R}/etc/systemd/system/nginx.service.d"
DROPIN="${DROPIN_DIR}/serverscrub-waf.conf"
DNF_ACTION="${R}/etc/dnf/plugins/post-transaction-actions.d/serverscrub-nginx-waf.action"
APT_HOOK="${R}/etc/apt/apt.conf.d/99serverscrub-nginx-waf"
CRON_FILE="${R}/etc/cron.d/serverscrub-nginx-waf"
NGINX_BIN="${SS_NGX_BIN:-}"
# Tests only: no package manager and no systemd, so a test host is never
# changed by the script it is testing.
NO_PM="${SS_NGX_NO_PM:-}"
NO_SYSTEMD="${SS_NGX_NO_SYSTEMD:-}"
UNIT_FILE="${SS_NGX_UNIT_FILE:-}"

have_systemd() { [[ -z "$NO_SYSTEMD" ]] && command -v systemctl >/dev/null 2>&1; }

log() { printf '%s\n' "$*" >&2; }

nginx_bin() {
  if [[ -n "$NGINX_BIN" ]]; then printf '%s' "$NGINX_BIN"; return 0; fi
  local b
  for b in /usr/sbin/nginx /usr/local/sbin/nginx /usr/local/nginx/sbin/nginx; do
    [[ -x "$b" ]] && { printf '%s' "$b"; return 0; }
  done
  command -v nginx 2>/dev/null || return 1
}

# "1.24.0" from "nginx version: nginx/1.24.0 (...)"; empty when none.
nginx_version() {
  local b out
  b="$(nginx_bin)" || return 0
  out="$("$b" -v 2>&1 || true)"
  printf '%s' "$out" | sed -n 's|.*nginx/\([0-9][0-9.]*\).*|\1|p' | head -1
}

# ── state.json ───────────────────────────────────────────────────────────────
json_str() {
  # Backslash and quote escaped, control characters flattened to spaces, and
  # capped: the reason is shown in the panel, not a log.
  printf '%s' "$1" | tr '\000-\037' ' ' | cut -c1-600 \
    | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# state <state> <reason> [built_for]
write_state() {
  local st="$1" reason="$2" built="${3-}" ver src mod
  ver="$(nginx_version)"
  [[ -z "$built" ]] && built="$(state_get built_for)"
  src="$(state_get source)"; [[ -z "$src" ]] && src="built"
  # The module file is named per build (see do_build), so it is carried in
  # the state rather than derived from the version.
  mod="${MODULE_FILE:-$(state_get module)}"
  [[ -z "$mod" && -n "$built" ]] && mod="${MOD_DIR}/ngx_http_modsecurity_module-${built}.so"
  mkdir -p "$STATE_DIR"
  # Whether our libmodsecurity can read JSON. yajl is optional in the build;
  # without it JSON fields reach no rule, silently, so the panel is told.
  local json="" lib="${LIB_PREFIX}/lib/libmodsecurity.so" libs
  if [[ "$src" == built && -f "$lib" ]] && libs="$(ldd "$lib" 2>/dev/null)"; then
    if [[ "$libs" == *libyajl* ]]; then json=yes; else json=no; fi
  fi
  local tmp="${STATE}.tmp.$$"
  printf '{"state":"%s","reason":"%s","nginx_version":"%s","built_for":"%s","failed_for":"%s","source":"%s","module":"%s","libmodsecurity":"%s","connector":"%s","json":"%s","at":%s}\n' \
    "$(json_str "$st")" "$(json_str "$reason")" "$(json_str "$ver")" "$(json_str "$built")" \
    "$(json_str "$( [[ "$st" == "failed" ]] && printf '%s' "$ver" || true)")" \
    "$(json_str "$src")" "$(json_str "$mod")" "$MODSEC_VER" "$CONN_VER" "$json" "$(date +%s)" > "$tmp"
  mv -f "$tmp" "$STATE"
}

# One flat field out of state.json. The file is ours and written on one line.
state_get() {
  [[ -f "$STATE" ]] || return 0
  sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$STATE" | head -1
}

managed() { [[ -f "$STATE" ]] && [[ "$(state_get state)" != "removed" ]]; }

# ── Where the load_module line goes ──────────────────────────────────────────
# load_module is only valid in nginx's main context. Distributions already
# include a directory there (EL: /usr/share/nginx/modules/*.conf, Debian:
# /etc/nginx/modules-enabled/*.conf); our file goes into it. nginx.org's own
# package includes no such directory, so one include line is added to the top
# of nginx.conf, pointing at a file we own -- validated with nginx -t, and put
# back if nginx refuses it.
load_file() {
  local d
  for d in /usr/share/nginx/modules /etc/nginx/modules-enabled; do
    if [[ -f "$NGINX_CONF" ]] && grep -qE "^[[:space:]]*include[[:space:]]+${d}/\*\.conf[[:space:]]*;" "$NGINX_CONF"; then
      printf '%s' "${R}${d}/zz-serverscrub-modsecurity.conf"; return 0
    fi
  done
  printf '%s' "$OWN_LOAD"
}

ensure_load_include() {
  local lf; lf="$(load_file)"
  [[ "$lf" != "$OWN_LOAD" ]] && return 0
  grep -qF "include ${OWN_LOAD};" "$NGINX_CONF" 2>/dev/null && return 0
  mkdir -p "$STATE_DIR"
  [[ -f "$OWN_LOAD" ]] || printf '# ServerScrub: the WAF module is not loaded.\n' > "$OWN_LOAD"
  cp -a "$NGINX_CONF" "${STATE_DIR}/nginx.conf.before-serverscrub"
  { printf '# ServerScrub WAF: loads the ModSecurity module (main context only).\ninclude %s;\n' "$OWN_LOAD"
    cat "${STATE_DIR}/nginx.conf.before-serverscrub"; } > "${NGINX_CONF}.ss-new"
  mv -f "${NGINX_CONF}.ss-new" "$NGINX_CONF"
  if ! nginx_t >/dev/null; then
    cp -a "${STATE_DIR}/nginx.conf.before-serverscrub" "$NGINX_CONF"
    return 1
  fi
}

nginx_t() {
  local b; b="$(nginx_bin)" || { echo "nginx is not installed"; return 1; }
  "$b" -t 2>&1
}

# ── park / unpark ────────────────────────────────────────────────────────────
# Parking takes nginx back to "no WAF" without deleting anything: the http
# include (modsecurity on; ...) is moved aside, and the load file is emptied to
# a comment so an include of it stays valid. Order matters: the http include
# first, because "modsecurity on" with no module loaded is the unknown
# directive that fails nginx -t.
park() {
  local reason="$1" lf
  mkdir -p "$PARK_DIR"
  if [[ -f "$HTTP_INC" ]]; then mv -f "$HTTP_INC" "${PARK_DIR}/zz-serverscrub-waf.conf"; fi
  lf="$(load_file)"
  if [[ -f "$lf" ]] && grep -q '^[[:space:]]*load_module' "$lf"; then
    printf '# ServerScrub: the WAF module is not loaded (%s).\n' "$(printf '%s' "$reason" | tr '\n' ' ' | cut -c1-200)" > "$lf"
  fi
}

write_load() {
  local so="$1" lf; lf="$(load_file)"
  mkdir -p "$(dirname "$lf")"
  printf '# ServerScrub WAF (managed): ModSecurity for nginx %s.\nload_module %s;\n' "$(nginx_version)" "$so" > "$lf"
}

unpark() {
  if [[ -f "${PARK_DIR}/zz-serverscrub-waf.conf" && ! -f "$HTTP_INC" ]]; then
    mv -f "${PARK_DIR}/zz-serverscrub-waf.conf" "$HTTP_INC"
  fi
}

reload_nginx() {
  local b pid exe
  b="$(nginx_bin)" || return 1
  # If the binary on disk replaced the one running (a package update), a
  # reload keeps the OLD binary, which refuses a module built for the new one.
  # A binary upgrade (EL's nginx-upgrade) swaps it with no dropped
  # connections. There is deliberately NO restart fallback: a restart that
  # fails leaves nginx stopped, every site with it, and the old binary keeps
  # serving safely until someone restarts it. reload_verify reports it.
  pid="$(cat "${R}/run/nginx.pid" 2>/dev/null || true)"
  exe=""
  [[ -n "$pid" ]] && exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
  if [[ "$exe" == *"(deleted)"* ]]; then
    [[ -x /usr/bin/nginx-upgrade ]] && /usr/bin/nginx-upgrade >/dev/null 2>&1 && return 0
    return 1
  fi
  have_systemd && systemctl reload nginx >/dev/null 2>&1 && return 0
  "$b" -s reload >/dev/null 2>&1
}

# reload_verify <module.so>: 0 a new worker maps it, 1 the reload produced no
# new worker (refused), 2 new workers without the module, 3 nginx not running.
nginx_master() {
  local pid; pid="$(cat "${R}/run/nginx.pid" 2>/dev/null || true)"
  [[ -n "$pid" && -d "/proc/${pid}" ]] && printf '%s' "$pid"
}
nginx_workers() { [[ -n "${1-}" ]] && pgrep -P "$1" 2>/dev/null | sort || true; }
# 0 = the worker maps this module and no other of ours; 1 = it does not map
# it; 4 = it maps it AND an older build. nginx dlopen()s modules RTLD_GLOBAL
# and loads the new cycle's before releasing the old, so a rebuild for the
# SAME nginx binds its calls to the old copy still loaded (seen on AlmaLinux 8:
# both files in a new worker's maps after a reload). Only a restart clears it.
worker_module() {
  local w="$1" so="$2" maps
  maps="$(grep -o '/[^ ]*ngx_http_modsecurity_module[^ ]*\.so' "/proc/${w}/maps" 2>/dev/null | sort -u || true)"
  printf '%s\n' "$maps" | grep -qxF "$so" || return 1
  [[ "$(printf '%s\n' "$maps" | grep -c .)" == 1 ]] || return 4
  return 0
}

# Older builds are not needed once this one is live. (Unlinking a file the old
# workers still map is safe on Linux.)
prune_modules() {
  find "$MOD_DIR" -maxdepth 1 -name 'ngx_http_modsecurity_module-*.so' ! -name "$(basename "$1")" -delete 2>/dev/null || true
}

reload_verify() {
  local so="$1" m before now w i wm
  m="$(nginx_master || true)"
  [[ -n "$m" ]] || return 3
  before="$(nginx_workers "$m")"
  reload_nginx || return 1
  for i in $(seq 1 20); do
    sleep 0.5
    m="$(nginx_master || true)"
    [[ -n "$m" ]] || continue
    now="$(nginx_workers "$m")"
    for w in $now; do
      printf '%s\n' "$before" | grep -qx "$w" && continue
      wm=0; worker_module "$w" "$so" || wm=$?
      [[ $wm -eq 0 ]] && return 0
      [[ $wm -eq 4 ]] && return 4
      return 2
    done
  done
  return 1
}

# ── package manager ──────────────────────────────────────────────────────────
pm() {
  if [[ -n "$NO_PM" ]]; then echo none
  elif command -v dnf >/dev/null 2>&1; then echo dnf
  elif command -v yum >/dev/null 2>&1; then echo yum
  elif command -v apt-get >/dev/null 2>&1; then echo apt
  else echo none; fi
}

pkg_installed() {
  case "$(pm)" in
    dnf|yum) rpm -q "$1" >/dev/null 2>&1 ;;
    apt) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed" ;;
    *) return 1 ;;
  esac
}

# Install what is missing; remember what WE added so it can be removed after.
ADDED=()
pkg_add() {
  local p want=()
  for p in "$@"; do pkg_installed "$p" || want+=("$p"); done
  [[ ${#want[@]} -eq 0 ]] && return 0
  case "$(pm)" in
    dnf|yum)
      # yajl-devel and lmdb-devel live in PowerTools (EL8) / CRB (EL9). The
      # repo is enabled for this one transaction only; its config is untouched.
      "$(pm)" install -y -q "${want[@]}" >/dev/null 2>&1 \
        || "$(pm)" install -y -q --enablerepo=powertools "${want[@]}" >/dev/null 2>&1 \
        || "$(pm)" install -y -q --enablerepo=crb "${want[@]}" >/dev/null 2>&1 \
        || return 1 ;;
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${want[@]}" >/dev/null 2>&1 || return 1 ;;
    *) return 1 ;;
  esac
  for p in "${want[@]}"; do pkg_installed "$p" && ADDED+=("$p"); done
  return 0
}

# Optional packages: one at a time, so an absent one costs only itself.
pkg_add_optional() { local p; for p in "$@"; do pkg_add "$p" || log "optional build package not available: $p"; done; }

# The libraries libmodsecurity and the module link at run time are kept: they
# arrived as dependencies of -devel packages, and an `autoremove` would take
# them from under a running nginx.
keep_runtime_libs() {
  local f lib owner
  for f in "${LIB_PREFIX}/lib/libmodsecurity.so" "$@"; do
    [[ -f "$f" ]] || continue
    while read -r lib; do
      [[ -f "$lib" ]] || continue
      case "$(pm)" in
        dnf|yum) owner="$(rpm -qf --qf '%{NAME}\n' "$lib" 2>/dev/null | head -1 || true)"
                 [[ -n "$owner" ]] && "$(pm)" mark install "$owner" >/dev/null 2>&1 || true ;;
        apt)     owner="$(dpkg -S "$lib" 2>/dev/null | head -1 | cut -d: -f1 || true)"
                 [[ -n "$owner" ]] && apt-mark manual "$owner" >/dev/null 2>&1 || true ;;
      esac
    done < <(ldd "$f" 2>/dev/null | awk '/=>/ {print $3}')
  done
}

remove_added() {
  [[ ${#ADDED[@]} -eq 0 ]] && return 0
  case "$(pm)" in
    dnf)  dnf remove -y -q --noautoremove "${ADDED[@]}" >/dev/null 2>&1 || log "could not remove build packages: ${ADDED[*]}" ;;
    yum)  yum remove -y -q "${ADDED[@]}" >/dev/null 2>&1 || log "could not remove build packages: ${ADDED[*]}" ;;
    apt)  DEBIAN_FRONTEND=noninteractive apt-get remove -y -q "${ADDED[@]}" >/dev/null 2>&1 || log "could not remove build packages: ${ADDED[*]}" ;;
  esac
}

# ── The connector the distribution packages, where it does ───────────────────
# Debian and Ubuntu ship libnginx-mod-http-modsecurity, built by the same
# maintainers as their nginx and upgraded with it, so nothing needs building
# and nothing needs rebuilding. Only used when nginx itself is Debian's: a
# Debian module does not load into nginx.org's binary.
try_packaged() {
  [[ "$(pm)" == "apt" ]] || return 1
  local nginx_pkg cand so
  nginx_pkg="$(dpkg -S "$(nginx_bin)" 2>/dev/null | head -1 | cut -d: -f1 || true)"
  [[ "$nginx_pkg" == nginx-core || "$nginx_pkg" == nginx-full || "$nginx_pkg" == nginx-light \
     || "$nginx_pkg" == nginx-extras || "$nginx_pkg" == nginx ]] || return 1
  # nginx.org's package is also called "nginx"; its maintainer field says so.
  dpkg-query -W -f='${Maintainer}' "$nginx_pkg" 2>/dev/null | grep -qi "nginx packaging" && return 1
  cand="$(apt-cache policy libnginx-mod-http-modsecurity 2>/dev/null | sed -n 's/^[[:space:]]*Candidate:[[:space:]]*//p' | head -1 || true)"
  [[ -n "$cand" && "$cand" != "(none)" ]] || return 1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends libnginx-mod-http-modsecurity >/dev/null 2>&1 || return 1
  so=""
  for f in /usr/lib/nginx/modules/ngx_http_modsecurity_module.so; do [[ -f "$f" ]] && so="$f"; done
  [[ -n "$so" ]] || return 1
  mkdir -p "$STATE_DIR"
  printf '{"state":"ok","reason":"the distribution module is used because the build failed; a refused request can still reach a site error_page","nginx_version":"%s","built_for":"","failed_for":"","source":"packaged","module":"%s","libmodsecurity":"packaged","connector":"packaged","at":%s}\n' \
    "$(json_str "$(nginx_version)")" "$so" "$(date +%s)" > "$STATE"
  return 0
}

# ── configure arguments ──────────────────────────────────────────────────────
# A dynamic module only loads into the binary whose "signature" it carries, and
# the signature follows the configure flags. Binaries built --with-compat take
# any module built --with-compat; the rest (EL8's nginx 1.14, for one) need the
# same flags. So the binary's own arguments are reused, minus what cannot or
# need not be rebuilt: its other dynamic modules, third-party modules, and the
# distribution's compiler spec files.
configure_args() {
  local b; b="$(nginx_bin)"
  "$b" -V 2>&1 | sed -n 's/^configure arguments: //p' | xargs -n1 printf '%s\n' \
    | grep -vE '^--(add-module|add-dynamic-module)=|=dynamic$|^--with-cc-opt=|^--with-ld-opt=' || true
}

# -devel packages the kept static modules need, by flag.
flag_pkgs() {
  local fam="$1" a
  while read -r a; do
    case "$a" in
      --with-http_xslt_module)          [[ $fam == rpm ]] && echo "libxslt-devel" || echo "libxslt1-dev" ;;
      --with-http_image_filter_module)  [[ $fam == rpm ]] && echo "gd-devel" || echo "libgd-dev" ;;
      --with-http_geoip_module|--with-stream_geoip_module) [[ $fam == rpm ]] && echo "GeoIP-devel" || echo "libgeoip-dev" ;;
      --with-google_perftools_module)   [[ $fam == rpm ]] && echo "gperftools-devel" || echo "libgoogle-perftools-dev" ;;
      --with-http_perl_module)          [[ $fam == rpm ]] && echo "perl-devel perl-ExtUtils-Embed" || echo "libperl-dev" ;;
    esac
  done
}

fail_build() {
  # Never leave nginx naming a module it may refuse. Park, validate, reload.
  local reason="$1"
  park "$reason"
  if nginx_t >/dev/null; then reload_nginx || true; fi
  write_state failed "$reason"
  log "nginx WAF module: FAILED: $reason"
  return 1
}

# ── The one change to the connector ──────────────────────────────────────────
# A request ModSecurity refuses must not reach PHP through the site's error
# page. On cPanel it did: "ErrorDocument 403 /index.php" ran index.php for a
# refused PEAR attack (4.40.6, 4.41.0), and Apache's config now refuses such an
# error page. nginx has no equivalent in configuration -- error_page is set per
# server and wins over anything at http level -- and the connector, after a
# denial, lets nginx serve the site's error_page uninspected ("nothing more to
# inspect"). On AlmaLinux 8 an `error_page 403 /err.php` ran err.php for every
# refused attack. The connector already does the right thing for its OWN 500s:
# r->error_page = 1, so nginx answers with its built-in page. The same line is
# added where a denial's status is returned. The visitor still gets the 403.
# The source is pinned by SHA-256, so the anchor is exact; if it is not found
# exactly once, the build stops rather than ship an unguarded module.
patch_connector() {
  local f="$1" anchor='dd("intervention -- returning code: %d", intervention.status);'
  [[ -f "$f" ]] || return 1
  grep -q 'ServerScrub: no site error_page after a denial' "$f" && return 0   # already applied
  [[ "$(grep -cF "$anchor" "$f")" == 1 ]] || return 1
  sed -i "s|^\([[:space:]]*\)dd(\"intervention -- returning code: %d\", intervention.status);|&\n\1r->error_page = 1;  /* ServerScrub: no site error_page after a denial */|" "$f"
  grep -q 'ServerScrub: no site error_page after a denial' "$f"
}

fetch() { curl -fsSL --max-time 300 --retry 3 --retry-connrefused --retry-delay 5 -o "$2" "$1"; }

sha_ok() { [[ "$(sha256sum "$1" | awk '{print $1}')" == "$2" ]]; }

do_build() {
  local ver work fam jobs so pcre_flag=() line
  ver="$(nginx_version)"
  [[ -n "$ver" ]] || { write_state failed "nginx is not installed"; return 1; }
  write_state building "building the ModSecurity module for nginx ${ver}"

  [[ "$(pm)" != none ]] || { fail_build "no supported package manager (dnf, yum or apt) to install the build tools"; return 1; }
  work="$(mktemp -d "${SS_NGX_TMP:-/var/tmp}/ss-nginx-waf.XXXXXX")"
  # The build tree goes on every exit, success or not.
  trap 'rm -rf "'"$work"'"; remove_added' EXIT

  case "$(pm)" in
    dnf|yum) fam=rpm
      pkg_add gcc gcc-c++ make autoconf automake libtool pcre-devel pcre2-devel zlib-devel openssl-devel \
              libxml2-devel libcurl-devel \
        || { fail_build "the build tools could not be installed (gcc, make, the -devel libraries)"; return 1; }
      pkg_add_optional yajl-devel lmdb-devel ;;
    apt) fam=deb
      pkg_add build-essential autoconf automake libtool libpcre2-dev libpcre3-dev zlib1g-dev libssl-dev \
              libxml2-dev libcurl4-openssl-dev \
        || { fail_build "the build tools could not be installed (build-essential, the -dev libraries)"; return 1; }
      pkg_add_optional libyajl-dev liblmdb-dev ;;
    *) fail_build "no supported package manager (dnf, yum or apt) to install the build tools"; return 1 ;;
  esac
  for line in $(configure_args | flag_pkgs "$fam"); do
    pkg_add "$line" || { fail_build "nginx was built with a module that needs ${line}, which could not be installed"; return 1; }
  done

  # Sources: pinned hashes, and nginx's own signature.
  fetch "$MODSEC_URL" "$work/modsec.tgz" || { fail_build "could not download libmodsecurity ${MODSEC_VER}"; return 1; }
  sha_ok "$work/modsec.tgz" "$MODSEC_SHA" || { fail_build "libmodsecurity ${MODSEC_VER} did not match its pinned SHA-256"; return 1; }
  fetch "$CONN_URL" "$work/conn.tgz" || { fail_build "could not download the nginx connector ${CONN_VER}"; return 1; }
  sha_ok "$work/conn.tgz" "$CONN_SHA" || { fail_build "the nginx connector ${CONN_VER} did not match its pinned SHA-256"; return 1; }
  fetch "${NGINX_URL}/nginx-${ver}.tar.gz" "$work/nginx.tgz" || { fail_build "could not download the nginx ${ver} source from nginx.org"; return 1; }
  fetch "${NGINX_URL}/nginx-${ver}.tar.gz.asc" "$work/nginx.tgz.asc" || { fail_build "could not download the nginx ${ver} source signature"; return 1; }
  mkdir -p "$work/gpg"; chmod 700 "$work/gpg"
  gpg -q --batch --homedir "$work/gpg" --import "$KEYS" >/dev/null 2>&1 || true
  gpg -q --batch --homedir "$work/gpg" --verify "$work/nginx.tgz.asc" "$work/nginx.tgz" >/dev/null 2>&1 && { gpgconf --homedir "$work/gpg" --kill all >/dev/null 2>&1 || true; } \
    || { fail_build "the nginx ${ver} source signature did not verify against the nginx signing keys"; return 1; }

  tar -xzf "$work/modsec.tgz" -C "$work" && tar -xzf "$work/conn.tgz" -C "$work" && tar -xzf "$work/nginx.tgz" -C "$work" \
    || { fail_build "could not unpack the sources"; return 1; }
  patch_connector "$work/ModSecurity-nginx-v${CONN_VER}/src/ngx_http_modsecurity_module.c" \
    || { fail_build "the error-page patch did not apply to connector ${CONN_VER}; nothing was built"; return 1; }

  jobs="$(nproc 2>/dev/null || echo 1)"

  # libmodsecurity: once per version, shared by every nginx it is built for.
  # LMDB when it is there: the scanner block's per-address counters are then
  # shared by every nginx worker. Without it each worker counts on its own.
  local lmdb=()
  [[ -f /usr/include/lmdb.h ]] && lmdb=(--with-lmdb)
  # Built again when yajl has arrived since: the first build could not read JSON.
  local have=no libs=""
  if [[ -f "${LIB_PREFIX}/lib/libmodsecurity.so" ]]; then
    have=yes; libs="$(ldd "${LIB_PREFIX}/lib/libmodsecurity.so" 2>/dev/null || true)"
    [[ -f /usr/include/yajl/yajl_parse.h && "$libs" != *libyajl* ]] && have=no
  fi
  if [[ $have == no ]]; then
    ( cd "$work/modsecurity-v${MODSEC_VER}" \
      && ./configure --prefix="$LIB_PREFIX" "${lmdb[@]}" --without-geoip --without-maxmind --without-lua \
           --without-ssdeep --disable-doxygen-doc --disable-examples >"$work/modsec-configure.log" 2>&1 \
      && make -j"$jobs" >"$work/modsec-make.log" 2>&1 \
      && make install >"$work/modsec-install.log" 2>&1 ) \
      || { fail_build "libmodsecurity ${MODSEC_VER} did not build: $(tail -3 "$work"/modsec-*.log 2>/dev/null | tr '\n' ' ' | cut -c1-300)"; return 1; }
  fi

  # The pcre the binary links decides which nginx uses.
  if ldd "$(nginx_bin)" 2>/dev/null | grep -q 'libpcre\.so'; then
    configure_args | grep -q '^--without-pcre2$' || pcre_flag=(--without-pcre2)
    # nginx before 1.21.5 does not know --without-pcre2.
    "$work/nginx-${ver}/configure" --help 2>/dev/null | grep -q -- '--without-pcre2' || pcre_flag=()
  fi

  local args=()
  while IFS= read -r line; do [[ -n "$line" ]] && args+=("$line"); done < <(configure_args)
  ( cd "$work/nginx-${ver}" \
    && MODSECURITY_INC="${LIB_PREFIX}/include" MODSECURITY_LIB="${LIB_PREFIX}/lib" \
       ./configure "${args[@]}" "${pcre_flag[@]}" --with-cc-opt="-O2 -fPIC" \
         --with-ld-opt="-Wl,-z,relro -Wl,-z,now" \
         --add-dynamic-module="$work/ModSecurity-nginx-v${CONN_VER}" >"$work/ngx-configure.log" 2>&1 \
    && make -j"$jobs" modules >"$work/ngx-make.log" 2>&1 ) \
    || { fail_build "the nginx ${ver} module did not build: $(tail -3 "$work"/ngx-*.log 2>/dev/null | tr '\n' ' ' | cut -c1-300)"; return 1; }

  so="$work/nginx-${ver}/objs/ngx_http_modsecurity_module.so"
  [[ -f "$so" ]] || { fail_build "the nginx ${ver} build produced no module"; return 1; }

  # Proof before use: load it into THIS binary with a throwaway config.
  # Tested from where it will live, not from the build tree: run from a
  # systemd unit (the package hook), nginx runs as httpd_t under SELinux and
  # may not map a library out of /var/tmp, so a module tested there failed
  # with "dlopen() ... failed" that a test from a root shell never showed
  # (AlmaLinux 8, enforcing, 18 Dec 2026). error_log goes to stderr so the
  # test writes nothing anywhere.
  # A new file NAME per build, not just per nginx version. nginx loads
  # modules with dlopen(), and glibc hands back the library it already has
  # when the path is the same: a rebuild for the same nginx (build --force,
  # a connector change) was "built and loaded" by a reload while every new
  # worker still ran the old code -- the error-page fix below only took
  # effect after a full restart (AlmaLinux 8, 18 Dec 2026).
  local so_new="${MOD_DIR}/ngx_http_modsecurity_module-${ver}-$(date +%s).so"
  local stage="${MOD_DIR}/.new-ngx_http_modsecurity_module-${ver}.so" tdir="${MOD_DIR}/.test"
  mkdir -p "$MOD_DIR" "$tdir"
  install -m 0755 "$so" "$stage"
  if command -v restorecon >/dev/null 2>&1; then restorecon -R "$LIB_ROOT" >/dev/null 2>&1 || true; fi
  printf 'load_module %s;\nerror_log stderr;\nevents {}\nhttp { modsecurity on; }\n' "$stage" > "${tdir}/nginx.conf"
  if ! out="$("$(nginx_bin)" -t -p "${tdir}/" -c "${tdir}/nginx.conf" 2>&1)"; then
    rm -rf "$stage" "$tdir"
    fail_build "nginx ${ver} refused the module it was built for: $(printf '%s' "$out" | grep -v 'test failed' | tail -2 | tr '\n' ' ')"; return 1
  fi
  rm -rf "$tdir"
  mv -f "$stage" "$so_new"
  keep_runtime_libs "$so_new"
  if ldd "$so_new" 2>/dev/null | grep -q 'not found'; then
    fail_build "the module for nginx ${ver} links a library that is not installed"; return 1
  fi

  # Live config, one layer at a time, so a refusal is blamed on the right
  # thing. Each step is nginx -t; nothing is reloaded until all three pass.
  #   1. With the WAF taken out entirely. The old load line has to go first:
  #      it names the module built for the PREVIOUS nginx, which is the very
  #      thing nginx refuses after an update ("version 1016001 instead of
  #      1018000" -- testing the config "as it stands" blamed that on nginx's
  #      own configuration, AlmaLinux 8, 18 Dec 2026). If nginx still refuses,
  #      the fault is elsewhere (a co-hosted server block on a port SELinux
  #      forbids did exactly this on the test box) and the WAF stays off.
  #   2. With the new module loaded and the WAF switch still out.
  #   3. With the switch back: modsecurity on + our rules.
  ensure_load_include || { fail_build "nginx refused an include line at the top of ${NGINX_CONF}; it was put back"; return 1; }
  park "rebuilding for nginx ${ver}"
  if ! out="$(nginx_t)"; then
    fail_build "nginx -t fails even with the WAF taken out, so the fault is elsewhere in nginx's configuration; the WAF stays off until it is fixed: $(printf '%s' "$out" | grep -v 'test failed' | tail -2 | tr '\n' ' ')"
    return 1
  fi
  write_load "$so_new"
  if ! out="$(nginx_t)"; then
    park "nginx -t refused the module"
    fail_build "nginx -t refused the module built for nginx ${ver}: $(printf '%s' "$out" | grep -v 'test failed' | tail -2 | tr '\n' ' ')"
    return 1
  fi
  unpark
  if ! out="$(nginx_t)"; then
    park "nginx -t refused the WAF rules"
    fail_build "nginx -t refused the WAF rules with the module for nginx ${ver}: $(printf '%s' "$out" | grep -v 'test failed' | tail -2 | tr '\n' ' ')"
    return 1
  fi
  # Built is not loaded. A reload is a signal: `systemctl reload` succeeds
  # when the HUP is delivered, and a master that then refuses the new
  # configuration logs it and carries on with the old one -- here, with the
  # WAF parked. On the test box a co-hosted server block on a port SELinux
  # forbids did exactly that, and "built and loaded" was printed over an nginx
  # that answered an SQL injection with 200. So the claim is read back from
  # the running workers: a new worker must exist and must map the module.
  local final="$so_new" lr=0
  reload_verify "$final" || lr=$?
  MODULE_FILE="$final"
  if [[ $lr -eq 3 ]]; then
    write_state ok "nginx is not running; the module loads when it starts" "$ver"
  elif [[ $lr -eq 4 ]]; then
    write_state not_loaded "the rebuilt module for nginx ${ver} is not cleanly loaded: a reload keeps part of the old build in memory, so which build is filtering cannot be said; restart nginx (systemctl restart nginx) to load it" "$ver"
    log "nginx WAF module: rebuilt for nginx ${ver}; restart nginx to load it cleanly (a reload is not enough)"
    return 1
  elif [[ $lr -ne 0 ]]; then
    write_state not_loaded "the module for nginx ${ver} is built and configured, but the running nginx did not load it: its reload $( [[ $lr -eq 2 ]] && echo 'started workers without the module' || echo 'was refused (see the nginx error log)' )" "$ver"
    log "nginx WAF module: built for nginx ${ver}, but the running nginx has NOT loaded it"
    return 1
  else
    write_state ok "" "$ver"
  fi
  # Older modules are not needed once this one is live.
  prune_modules "$final"
  log "nginx WAF module: built and loaded for nginx ${ver}"
  # PCRE's JIT needs executable memory; enforcing SELinux refuses it to
  # httpd_t unless httpd_execmem is on, silently, and large requests are then
  # 10-100x slower to check. The operator decides; the panel says it too.
  if [[ "$(cat /sys/fs/selinux/enforce 2>/dev/null || true)" == 1 \
        && "$(cut -c1 /sys/fs/selinux/booleans/httpd_execmem 2>/dev/null || true)" == 0 ]]; then
    log "nginx WAF: SELinux blocks regex JIT (httpd_execmem off); large requests are checked much more slowly. To allow: setsebool -P httpd_execmem 1"
  fi
  return 0
}

with_lock() {
  exec 9>"$LOCK"
  command -v flock >/dev/null 2>&1 || return 0   # util-linux; every supported distro has it
  flock -n 9 || { log "another nginx WAF build is running"; exit 0; }
}

cmd_build() {
  local force="${1-}"
  with_lock
  # Already built for this nginx and loaded: nothing to do. A second build for
  # the SAME nginx is a new file, and a reload maps it beside the old one, so
  # the WAF is reported not loaded until nginx restarts. install.sh tells the
  # operator to "retry with: build"; doing so after a success switched the WAF
  # off (docker/waf-nginx.sh). --force still rebuilds.
  if [[ "$force" != "--force" && "${SS_NGX_INNER:-}" != 1 ]]; then
    local have_ver have_so
    have_ver="$(nginx_version)"; have_so="$(state_get module)"
    if [[ -n "$have_ver" && "$(state_get state)" == ok && "$(state_get built_for)" == "$have_ver" \
          && -n "$have_so" && -f "$have_so" ]] && grep -q '^[[:space:]]*load_module' "$(load_file)" 2>/dev/null; then
      log "nginx WAF module: already built and loaded for nginx ${have_ver}; nothing to do (--force rebuilds it, then restart nginx)"
      return 0
    fi
  fi
  # Built everywhere, Debian included, because the build carries the
  # error-page patch (patch_connector) and the distribution's module does
  # not. The packaged module is the fallback when the build fails: a WAF
  # without that guard still refuses the attack itself.
  # The cap and the priority apply to the whole build, children included.
  if [[ "${SS_NGX_INNER:-}" != 1 ]]; then
    local rc=0
    local idle=(); command -v ionice >/dev/null 2>&1 && idle=(ionice -c3)
    SS_NGX_INNER=1 timeout --kill-after=30 "$BUILD_TIMEOUT" nice -n 19 "${idle[@]}" /bin/bash "$SELF" _build "$force" 9>&- || rc=$?
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
      park "the build ran past ${BUILD_TIMEOUT}s"
      if nginx_t >/dev/null; then reload_nginx || true; fi
      write_state failed "the module build ran past its ${BUILD_TIMEOUT}-second limit and was stopped"
      rm -rf "${SS_NGX_TMP:-/var/tmp}"/ss-nginx-waf.* 2>/dev/null || true
    elif [[ $rc -ne 0 && "$(state_get state)" == "building" ]]; then
      # Died without saying why (killed, a shell error): never leave "building".
      park "the build stopped"
      if nginx_t >/dev/null; then reload_nginx || true; fi
      write_state failed "the module build stopped unexpectedly (exit ${rc})"
    fi
    if [[ $rc -ne 0 && "$(state_get built_for)" == "" ]] && try_packaged; then
      log "nginx WAF module: the build failed; using the distribution's libnginx-mod-http-modsecurity (no error-page guard)"
      return 0
    fi
    return $rc
  fi
}

cmd_check() {
  managed || return 0
  [[ "$(state_get source)" == "packaged" ]] && return 0
  local ver built st
  ver="$(nginx_version)"
  [[ -n "$ver" ]] || return 0
  built="$(state_get built_for)"
  st="$(state_get state)"
  local cur; cur="$(state_get module)"
  if [[ "$built" == "$ver" && -n "$cur" && -f "$cur" && "$st" == "ok" ]]; then
    return 0
  fi
  # Built for this version but not yet taken by the running nginx: ask again,
  # never rebuild for it. Read back from the workers, as after a build.
  if [[ "$built" == "$ver" && -n "$cur" && -f "$cur" && "$st" == "not_loaded" ]]; then
    local m w
    m="$(nginx_master || true)"
    for w in $(nginx_workers "$m"); do
      if worker_module "$w" "$cur"; then
        write_state ok "" "$ver"; prune_modules "$cur"; return 0
      fi
    done
    nginx_t >/dev/null || return 0
    # A mixed old/new load is not cured by another reload: leave it for a restart.
    [[ "$(state_get reason)" == *"restart nginx"* ]] && return 0
    reload_verify "$cur" && { write_state ok "" "$ver"; prune_modules "$cur"; }
    return 0
  fi
  # Once per nginx version: a build that failed for this version is not
  # repeated every hour. `build --force` repeats it.
  [[ "$st" == "failed" && "$(state_get failed_for)" == "$ver" ]] && return 0
  # A build in progress holds the lock; cmd_build steps aside for it.
  if [[ "${1-}" == "--background" ]] && have_systemd && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --no-block --unit="serverscrub-nginx-waf-build-$(date +%s)" /bin/bash "$SELF" build >/dev/null 2>&1 && return 0
  fi
  cmd_build
}

# ExecStartPre. Must be quick and must never fail nginx's start.
cmd_guard() {
  managed || return 0
  [[ "$(state_get source)" == "packaged" ]] && return 0
  local ver built lf
  ver="$(nginx_version)"
  built="$(state_get built_for)"
  lf="$(load_file)"
  if ! grep -q '^[[:space:]]*load_module' "$lf" 2>/dev/null; then
    # No module named. The switch alone ("modsecurity on") is an unknown
    # directive without it, so it cannot stay either.
    [[ -f "$HTTP_INC" ]] && park "the WAF switch was present without the module"
    return 0
  fi
  local so; so="$(state_get module)"
  if [[ -n "$ver" && "$built" == "$ver" && -n "$so" && -f "$so" ]]; then
    # The library it links must still be there too: a module whose
    # libmodsecurity was removed fails to load exactly like a stale one.
    ldd "$so" 2>/dev/null | grep -q 'not found' || return 0
    park "a library the module needs is missing"
    write_state rebuild_pending "a library the nginx WAF module links is missing; the WAF is off until it is rebuilt"
  else
    park "nginx ${ver} is not the version the module was built for (${built:-none})"
    write_state rebuild_pending "nginx was updated from ${built:-an unknown version} to ${ver}; the WAF is off until the module is rebuilt for it"
  fi
  if have_systemd && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --no-block --unit="serverscrub-nginx-waf-build-$(date +%s)" /bin/bash "$SELF" build >/dev/null 2>&1 || true
  fi
  return 0
}

cmd_hooks() {
  # 1. Before every nginx start. The unit's own ExecStartPre lines run first
  #    when a drop-in only ADDS one -- and the first of them is `nginx -t`,
  #    which is what fails. So the list is reset and rebuilt: ours, then the
  #    unit's own, read from its file.
  local frag
  frag="$UNIT_FILE"
  if [[ -z "$frag" ]] && have_systemd; then
    frag="$(systemctl show -p FragmentPath nginx.service 2>/dev/null | sed 's/^FragmentPath=//' || true)"
  fi
  mkdir -p "$DROPIN_DIR"
  {
    printf '# ServerScrub WAF (managed): park the WAF if nginx was updated and the module\n'
    printf '# was not yet rebuilt, so nginx starts without it instead of not at all.\n'
    printf '[Service]\nExecStartPre=\nExecStartPre=-/bin/bash %s guard\n' "$SELF"
    if [[ -n "$frag" && -f "$frag" ]]; then grep -E '^ExecStartPre=' "$frag" || true; fi
  } > "${DROPIN}.tmp"
  mv -f "${DROPIN}.tmp" "$DROPIN"
  if have_systemd; then systemctl daemon-reload >/dev/null 2>&1 || true; fi

  # 2. After the package manager touches nginx.
  case "$(pm)" in
    dnf|yum)
      if ! rpm -q python3-dnf-plugin-post-transaction-actions >/dev/null 2>&1; then
        "$(pm)" install -y -q python3-dnf-plugin-post-transaction-actions >/dev/null 2>&1 || log "dnf post-transaction plugin not available: the hourly check covers updates"
      fi
      if [[ -d "$(dirname "$DNF_ACTION")" ]] || mkdir -p "$(dirname "$DNF_ACTION")" 2>/dev/null; then
        printf '# ServerScrub WAF: rebuild the nginx module after nginx is installed or updated.\nnginx:in:/bin/bash %s check --background\n' "$SELF" > "$DNF_ACTION"
      fi ;;
    apt)
      printf '// ServerScrub WAF: rebuild the nginx module after nginx is updated.\nDPkg::Post-Invoke { "if [ -f %s ]; then /bin/bash %s check --background || true; fi"; };\n' "$SELF" "$SELF" > "$APT_HOOK" ;;
  esac

  # 3. Hourly, for whatever the two above miss.
  if [[ -d "$(dirname "$CRON_FILE")" ]]; then
    printf '# ServerScrub WAF: rebuild the nginx module if nginx changed (cheap when it did not).\n17 * * * * root /bin/bash %s check >/dev/null 2>&1\n' "$SELF" > "$CRON_FILE"
    chmod 644 "$CRON_FILE"
  else
    log "no /etc/cron.d: the hourly nginx version check is not installed"
  fi
}

cmd_remove() {
  local lf
  lf="$(load_file)"
  [[ -f "$HTTP_INC" ]] && rm -f "$HTTP_INC"
  rm -f "${R}/etc/nginx/conf.d/zz-serverscrub-limits.conf"
  [[ -f "$lf" ]] && grep -q 'ServerScrub' "$lf" && rm -f "$lf"
  if grep -qF "include ${OWN_LOAD};" "$NGINX_CONF" 2>/dev/null; then
    sed -i "\\|^# ServerScrub WAF: loads the ModSecurity module|d; \\|^include ${OWN_LOAD};|d" "$NGINX_CONF"
  fi
  rm -f "$DROPIN" "$DNF_ACTION" "$APT_HOOK" "$CRON_FILE"
  if have_systemd; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  if nginx_t >/dev/null; then reload_nginx || true; fi
  [[ -f "$STATE" ]] && write_state removed "ServerScrub was removed"
  return 0
}

case "${1-}" in
  build)  shift; cmd_build "${1-}" ;;
  _build) shift; do_build ;;
  check)  shift; cmd_check "${1-}" ;;
  guard)  cmd_guard || true; exit 0 ;;
  hooks)  cmd_hooks ;;
  park)   shift; park "${1:-parked by hand}"; write_state disabled "${1:-parked by hand}" ;;
  remove) cmd_remove ;;
  status) cat "$STATE" 2>/dev/null || echo '{"state":"none"}' ;;
  _patch) shift; patch_connector "${1-}" ;;   # tests: the patch alone, on a given file
  version) nginx_version; echo ;;
  *) echo "usage: $0 build [--force] | check [--background] | guard | hooks | park <reason> | remove | status" >&2; exit 2 ;;
esac
