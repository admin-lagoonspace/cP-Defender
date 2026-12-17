#!/usr/bin/env bash
# MAJOR — the WAF is never offered, and never installs anything, where it
# cannot work; where it can, it works; Apache is never left broken.
#
# 4.41.0 candidate: on a server with no Apache the panel offered "install
# ModSecurity", apt pulled in apache2-bin (deps.sh promises no web server), and
# the install then failed on a missing curl. Also the Debian distro rule set
# (modsecurity-crs), which Apache refuses twice: known limitation, must be
# said plainly and leave Apache as it was.
# Distributions: AlmaLinux 8, Debian 12, Ubuntu 24.04 (network needed for apt/dnf).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
P=$(tier_pass)
inst="$TIER_SRC_COPY"' && bash install.sh --mode standalone --admin-user owner --admin-pass "$1" </dev/null >/t/install-$2.log 2>&1'
pkgs() { tier_exec "$1" "{ command -v dpkg >/dev/null && dpkg -l | awk '/^ii/{print \$2}'; command -v rpm >/dev/null && rpm -qa; } | sort"; }
js() { grep -oE "\"$1\":(\"[^\"]*\"|[a-z0-9]+)" | head -1 | cut -d: -f2-; }
noapache() {  # NAME IMAGE
  local n=$1 img=$2 c st inst_out p0 p1
  c=$(tier_run_plain "$n" "$img") || { bad "$n: start"; return; }
  tier_exec "$c" "bash -c '$inst' _ '$P' $n" || { bad "$n: install ($(tail -2 "$TIER_TMP/install-$n.log" | tr '\n' ' ' | cut -c1-150))"; docker rm -f "$c" >/dev/null; return; }
  st=$(tier_exec "$c" "bash /src/docker/tiers/inner/waf-php.sh status")
  [[ "$(echo "$st" | js can_install)" == false && "$(echo "$st" | js apache_present)" == false ]] \
    && ok "$n, no Apache: the WAF install is not offered" || bad "$n, no Apache: status offers it: $(echo "$st" | cut -c1-200)"
  echo "$st" | js claim | grep -qi "needs Apache" && ok "$n: the panel says why (needs Apache)" || bad "$n: claim does not say Apache is missing: $(echo "$st" | js claim | cut -c1-120)"
  p0=$(pkgs "$c"); inst_out=$(tier_exec "$c" "bash /src/docker/tiers/inner/waf-php.sh install"); p1=$(pkgs "$c")
  echo "$inst_out" | grep -q '"success":false' && ok "$n: engine install refused" || bad "$n: engine install did not refuse: $(echo "$inst_out" | cut -c1-160)"
  [[ "$p0" == "$p1" ]] && ok "$n: no package added (no web server, no ModSecurity)" || bad "$n: packages added: $(comm -13 <(echo "$p0") <(echo "$p1") | tr '\n' ' ' | cut -c1-150)"
  docker rm -f "$c" >/dev/null 2>&1
}
noapache alma8 "$TIER_IMG_TEST"
noapache debian12 debian:12
noapache ubuntu2404 ubuntu:24.04
# Debian with Apache: with the distro rule set (refused, said plainly, Apache untouched) and without it (works).
for v in crs nocrs; do
  c=$(tier_run_plain "deb-$v" debian:12) || { bad "deb-$v: start"; continue; }
  extra=$([[ $v == crs ]] && echo modsecurity-crs || echo --no-install-recommends)
  tier_exec "$c" "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq apache2 libapache2-mod-security2 curl $extra >/dev/null 2>&1; echo ok > /var/www/html/index.html; apache2ctl start" >/dev/null 2>&1
  tier_exec "$c" "bash -c '$inst' _ '$P' deb-$v" || { bad "deb-$v: install"; docker rm -f "$c" >/dev/null; continue; }
  r=$(tier_exec "$c" "bash /src/docker/tiers/inner/waf-php.sh install"); tier_exec "$c" "apache2ctl graceful" >/dev/null 2>&1; sleep 2
  t=$(tier_exec "$c" "apache2ctl -t 2>&1 | tail -1; curl -s -o /dev/null -w '%{http_code} ' http://127.0.0.1/; curl -s -o /dev/null -w '%{http_code}' -g 'http://127.0.0.1/?+config-create+/tmp/x+/tmp/y.php'")
  if [[ $v == crs ]]; then
    echo "$r" | grep -q '"success":false' && echo "$r" | grep -qi "modsecurity-crs" && ok "Debian + distro rule set: refused, and says why (modsecurity-crs)" || bad "Debian + distro rule set: $(echo "$r" | cut -c1-180)"
    [[ "$t" == "Syntax OK"*"200 "* ]] && ok "Debian + distro rule set: Apache left as it was ($t)" || bad "Debian + distro rule set: Apache now: $t"
  else
    echo "$r" | grep -q '"success":true' && ok "Debian + Apache, no distro rule set: the WAF installs" || bad "Debian + Apache: install failed: $(echo "$r" | cut -c1-180)"
    t=$(echo "$t" | tr "\n" " " | tr -s " " | sed "s/ *$//"); [[ "$t" == "Syntax OK 200 403" ]] && ok "Debian + Apache: config accepted, home 200, PEAR attack 403" || bad "Debian + Apache: got '$t' (want Syntax OK 200 403)"
  fi
  docker rm -f "$c" >/dev/null 2>&1
done
tier_result
