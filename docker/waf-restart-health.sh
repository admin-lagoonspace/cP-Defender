#!/usr/bin/env bash
# SERV-262 — the WAF banner after a FULL httpd restart, on real Apache.
#
# cPanel reloads Apache with /scripts/restartsrv_httpd, a full restart. In 1 of
# 3 switches (4.43.1, Shakaal #11) the health re-check's self-test went out
# while Apache was still starting, got no answer, and the banner said "self-test
# could not be sent" until the hourly check. Here /scripts/restartsrv_httpd is
# a non-blocking restart of a unit that takes 4 s to come up, so the race
# happens every time (checked first), and each switch must still store the
# refusal within 15 s. Runs in serverscrub-test:systemd, source at
# /opt/serverscrub-src. Prints "WAFRESTART pass N fail M".
set -euo pipefail
pass=0; fail=0; failed=""
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; failed+="FAIL $1"$'\n'; fi; }
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' "$1" || true; }

dnf -y -q install httpd mod_security rsync >/dev/null 2>&1
dnf -y -q remove mod_security_crs >/dev/null 2>&1 || true
install -d /var/www/html; echo ok > /var/www/html/index.html
install -d /etc/systemd/system/httpd.service.d
printf '[Service]\nExecStartPre=/bin/sleep 4\n' > /etc/systemd/system/httpd.service.d/slow.conf
systemctl daemon-reload; systemctl start httpd
install -d /scripts
printf '#!/bin/sh\nexec systemctl restart --no-block httpd\n' > /scripts/restartsrv_httpd; chmod 755 /scripts/restartsrv_httpd

rm -rf /root/sg && cp -a /opt/serverscrub-src /root/sg && rm -rf /root/sg/python /root/sg/php /root/sg/database
cd /root/sg
bash install.sh --mode standalone --admin-user owner --admin-pass 'Probe-pass-123' \
     --no-rootkit-tools --no-csf </dev/null >/root/install.log 2>&1 || { tail -20 /root/install.log; }
check "install.sh completes" "[[ -f /usr/local/serverscrub/backend/lib/WAFInstaller.php ]]"
sgphp() { (cd /usr/local/serverscrub && php -r 'define("SG_API", 1); require "backend/config/mode.php";
    foreach (glob("backend/lib/*.php") as $f) { require_once $f; } '"$1" 2>/dev/null | tail -1); }
out=$(sgphp '$r = WAFInstaller::install(); echo ($r["success"] ?? false) ? "ok" : "error";')
check "the WAF installs" "[[ \$out == ok ]]"
for i in $(seq 1 30); do [[ $(code http://127.0.0.1/) == 200 ]] && break; sleep 1; done

/scripts/restartsrv_httpd; sleep 1
check "the fixture reproduces the race: 1 s after the restart Apache does not answer" "[[ \$(code http://127.0.0.1/) == 000 ]]"
for i in $(seq 1 30); do [[ $(code http://127.0.0.1/) == 200 ]] && break; sleep 1; done

for n in 1 2 3; do
  sgphp 'WAFInstaller::setMode("detectiononly");' >/dev/null
  for i in $(seq 1 30); do [[ $(code http://127.0.0.1/) == 200 ]] && break; sleep 1; done
  t0=$(date +%s)
  st=$(sgphp '$r = WAFInstaller::setMode("on"); $h = $r["health"] ?? []; echo ($r["success"] ? "applied" : "failed"), " ", $h["self_test"] ?? "-", " ", implode(",", array_column($h["problems"] ?? [], "code")) ?: "none";')
  d=$(( $(date +%s) - t0 ))
  echo "     switch $n: $st (${d} s)"
  check "switch $n to Blocking after a full restart: self-test refused, stored, in ${d} s (<= 15)" "[[ \$st == 'applied blocked '* && \$st != *self_test_unknown* && $d -le 15 ]]"
  b=$(sgphp '$h = (new WAF())->getStats()["health"]; echo $h["mode"], " ", implode(",", array_column($h["problems"], "code")) ?: "none";')
  check "switch $n: the page's banner reads mode on, no 'only watching' or 'could not be sent' ($b)" "[[ \$b == 'on '* && \$b != *detection_only* && \$b != *self_test_unknown* ]]"
done

# Apache down for good: the wait is bounded and the answer is "not known".
systemctl stop httpd
t0=$(date +%s)
st=$(sgphp 'echo WAFHealth::refresh()["self_test"];')
d=$(( $(date +%s) - t0 ))
check "Apache stopped: the re-check gives up within 15 s ($d s) and stores unknown ($st), not a pass" "[[ \$st == unknown && $d -le 15 ]]"
systemctl start httpd
for i in $(seq 1 30); do [[ $(code http://127.0.0.1/) == 200 ]] && break; sleep 1; done
b=$(sgphp '$h = json_decode(Database::setting("waf_health"), true); $h["checked_at"] = time() - 31; Database::setSetting("waf_health", json_encode($h));
    $h = (new WAF())->getStats()["health"]; echo $h["self_test"];')
check "Apache back, the stored 'could not be sent' 31 s old: the next page load shows the refusal ($b)" "[[ \$b == blocked ]]"

bash /usr/local/serverscrub/uninstall.sh </dev/null >/root/uninstall.log 2>&1 || true
rm -f /etc/systemd/system/httpd.service.d/slow.conf /scripts/restartsrv_httpd
[[ -n $failed ]] && printf '%s' "$failed"
echo "WAFRESTART pass $pass fail $fail"
[[ $fail -eq 0 ]]
