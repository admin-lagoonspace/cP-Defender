#!/usr/bin/env bash
# SERV-183: WordPress sign-in brute force from many addresses, a few tries
# each. Prod, 21 Dec 2026: 60 tries from ~30 addresses in one /24 on one site
# never tripped the per-address count. Real install, real firewall, real log
# files in cPanel's Apache domlogs (HTTP + -ssl_log) and nginx's domains
# folder: the /24 must be in the firewall's deny list afterwards; the same
# tries from 30 different /24s must give a per-site report and per-address
# blocks over 5; a /24 holding an allow-listed address must not be blocked
# whole; this server's own addresses are never counted.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
srv=$(tier_run_sysd srv --cap-add NET_ADMIN) || { bad "server"; tier_result; exit 1; }
sleep 5; P=$(tier_pass); I=/usr/local/serverscrub
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install" || bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"
cat > "$TIER_TMP/wpl.php" <<'PHP'
<?php
define('SG_ROOT', '/usr/local/serverscrub');
require SG_ROOT . '/backend/config/config.php';
require_once SG_ROOT . '/backend/lib/WPLoginGuard.php';
$step = $argv[1];
$A = '/usr/local/apache/domlogs'; $N = '/var/log/nginx/domains';
$line = function ($ip, $at) { return "$ip - - [" . gmdate('d/M/Y:H:i:s', $at) . ' +0000] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"' . "\n"; };
$put = function ($f, $tries) use ($line) { $s = ''; $k = 0; foreach ($tries as $ip => $n) for ($i = 0; $i < $n; $i++) $s .= $line($ip, time() - 200 + ($k++ % 190)); file_put_contents($f, $s, FILE_APPEND); };
if ($step === 'init') {
    @mkdir("$A/acct1", 0755, true); @mkdir($N, 0755, true);
    foreach (["$A/acct1/shop-a.test", "$A/acct1/shop-a.test-ssl_log", "$N/blog-b.test-ssl_log", "$N/blog-c.test"] as $f) file_put_contents($f, '');
    Database::setSetting('bf_whitelist', '185.220.103.250');
    Database::setSetting('signin_since', '1');   // past the first day, when no range is blocked
    WPLoginGuard::run();
    echo json_encode(['backend' => FirewallEngine::detect()]);
    exit;
}
if ($step === 'attack') {
    $t = []; for ($i = 1; $i <= 30; $i++) $t['185.220.102.' . $i] = 2 + $i % 4;            // 21 Dec shape, ~105 tries
    $put("$A/acct1/shop-a.test", array_slice($t, 0, 15, true));                             // HTTP
    $put("$A/acct1/shop-a.test-ssl_log", array_slice($t, 15, null, true));                  // HTTPS
    $s = []; for ($i = 1; $i <= 30; $i++) $s['45.' . (10 + $i) . '.7.9'] = $i <= 20 ? 6 : 3;  // 30 /24s, one site, nginx
    $put("$N/blog-b.test-ssl_log", $s);
    $w = []; for ($i = 1; $i <= 12; $i++) $w['185.220.103.' . $i] = $i <= 4 ? 7 : 3; $w['185.220.103.250'] = 9;
    $put("$N/blog-c.test", $w);                                                             // /24 with an allow-listed address
    $own = []; foreach (array_slice(HttpFlood::serverIPs(), 0, 1) as $ip) $own[$ip] = 60;
    if ($own) $put("$N/blog-c.test", $own);                                                 // this server: never counted
    $r = WPLoginGuard::run();
    $deny = FirewallEngine::listBlocked();
    $in = function ($t) use ($deny) { return in_array($t, $deny, true); };
    $st = function ($t) { return Database::fetchOne('SELECT status, reason FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', [$t]); };
    $six = 0; foreach ($s as $ip => $n) if ($n > 5 && $in($ip)) $six++;
    $three = 0; foreach ($s as $ip => $n) if ($n <= 5 && $in($ip)) $three++;
    echo json_encode([
        'range_status' => $st('185.220.102.0/24'), 'range_in_fw' => $in('185.220.102.0/24'),
        'site_event' => (int) Database::fetchOne("SELECT COUNT(*) c FROM security_events WHERE type='wp_login_site_attack' AND target='blog-b.test'")['c'],
        'six_blocked' => $six, 'three_blocked' => $three,
        'wl_range' => $st('185.220.103.0/24'), 'wl_range_in_fw' => $in('185.220.103.0/24'), 'wl_ip_in_fw' => $in('185.220.103.250'),
        'wl_singles' => count(array_filter(['185.220.103.1', '185.220.103.2', '185.220.103.3', '185.220.103.4'], $in)),
        'own' => array_keys($own), 'own_in_fw' => $own ? $in(array_keys($own)[0]) : false,
        'run' => $r]);
}
PHP
b=$(tier_exec "$srv" "php /t/wpl.php init 2>&1 | tail -1"); echo "   firewall: $b"
r=$(tier_exec "$srv" "php /t/wpl.php attack 2>&1 | tail -1"); echo "   result: ${r:0:900}"
[[ "$r" == *'"range_status":{"status":"blocked"'* && "$r" == *'"range_in_fw":true'* ]] \
  && ok "the 21 Dec shape (30 addresses x 2-5, one /24, HTTP+HTTPS): the /24 is in the firewall's deny list" || bad "RANGE NOT BLOCKED: ${r:0:300}"
[[ "$r" == *'(range)'* ]] && ok "the block reason names the range" || bad "reason does not name the aggregation"
[[ "$r" == *'"site_event":1'* && "$r" == *'"six_blocked":20'* && "$r" == *'"three_blocked":0'* ]] \
  && ok "30 /24s on one site (nginx, HTTPS): reported, the 20 addresses over 5 tries blocked, none under" || bad "per-site: ${r:0:300}"
[[ "$r" == *'"wl_range":{"status":"skipped"'* && "$r" == *'"wl_range_in_fw":false'* && "$r" == *'"wl_ip_in_fw":false'* && "$r" == *'"wl_singles":4'* ]] \
  && ok "a /24 holding an allow-listed address: no range block, its 4 addresses over 5 blocked one by one" || bad "allow-listed range: ${r:0:300}"
[[ "$r" == *'"own_in_fw":false'* ]] && ok "this server's own address is never blocked" || bad "OWN ADDRESS BLOCKED"
tier_exec "$srv" "nft list ruleset 2>/dev/null | grep -c '185.220.102.0/24'; iptables -S 2>/dev/null | grep -c '185.220.102.0/24'" | tr '\n' ' ' | sed 's/^/   rules naming the range (nft, iptables): /'; echo
tier_result
