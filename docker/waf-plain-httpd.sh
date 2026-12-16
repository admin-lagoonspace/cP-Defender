#!/usr/bin/env bash
# ServerScrub — on plain Apache (no cPanel) the WAF the installer reports is
# the WAF Apache loads.
#
# testlinux, AlmaLinux 8 with httpd + mod_security and no cPanel, 16 Dec:
# install.sh's ModSecurity hook created /etc/apache2/conf.d (cPanel's layout),
# WAFInstaller took that for EasyApache 4 and wrote its include into a folder
# httpd never reads. install() said the WAF was active, `apachectl -t` passed,
# and a PEAR installer request got 200. An earlier check of the same thing
# "passed" because the distro rule set (mod_security_crs, SecRuleEngine On)
# was the one refusing: that package is removed here, so only ServerScrub's own
# rule can answer 403.
#
# Runs in serverscrub-test:systemd (privileged, systemd as PID 1) with the
# source at /opt/serverscrub-src. Prints "WAFPLAIN pass N fail M"; exit 1 on
# any failure.
set -euo pipefail
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; fi; }

dnf -y -q install httpd mod_security rsync >/dev/null 2>&1
dnf -y -q remove mod_security_crs >/dev/null 2>&1 || true
check "the distro rule set is not installed, so it cannot be what refuses" "! rpm -q mod_security_crs >/dev/null 2>&1"
install -d /var/www/html; echo ok > /var/www/html/index.html
systemctl start httpd
code() { curl -s -o /dev/null -w '%{http_code}' "$1"; }
check "before ServerScrub, Apache serves the PEAR request (200)" "[[ \$(code 'http://127.0.0.1/?+config-create+/x') == 200 ]]"

rm -rf /root/sg && cp -a /opt/serverscrub-src /root/sg && rm -rf /root/sg/python /root/sg/php /root/sg/database
cd /root/sg
bash install.sh --mode standalone --admin-user owner --admin-pass 'Probe-pass-123' \
     --no-rootkit-tools --no-csf </dev/null >/root/install.log 2>&1 || { tail -20 /root/install.log; }
check "install.sh completes" "[[ -f /usr/local/serverscrub/backend/lib/WAFInstaller.php ]]"
out=$(cd /usr/local/serverscrub && php -r 'define("SG_API", 1); require "backend/config/mode.php";
    foreach (glob("backend/lib/*.php") as $f) { require_once $f; }
    $r = WAFInstaller::install(); echo ($r["success"] ?? false) ? "ok" : ("error: " . ($r["error"] ?? "?"));' 2>&1 | tail -1)
echo "     WAFInstaller::install(): $out"
check "the WAF install reports success" "[[ \$out == ok ]]"
check "its include is where httpd reads it" "[[ -f /etc/httpd/conf.d/zz-serverscrub-waf.conf ]]"
check "and not in cPanel's folder" "[[ ! -f /etc/apache2/conf.d/zz-serverscrub-waf.conf ]]"
check "Apache accepts the configuration" "apachectl -t >/dev/null 2>&1"
check "ServerScrub's own rule refuses the PEAR request: 403" "[[ \$(code 'http://127.0.0.1/?+config-create+/x') == 403 ]]"
check "an ordinary page still answers 200" "[[ \$(code 'http://127.0.0.1/') == 200 ]]"

bash /usr/local/serverscrub/uninstall.sh </dev/null >/root/uninstall.log 2>&1 || true
check "uninstall leaves no ServerScrub include in Apache" "! grep -rqs serverscrub /etc/httpd/conf.d"
check "and Apache still accepts its configuration" "apachectl -t >/dev/null 2>&1"

echo "WAFPLAIN pass $pass fail $fail"
[[ $fail -eq 0 ]]
