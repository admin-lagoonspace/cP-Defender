<?php
/**
 * WordPress sign-in brute force spread over many addresses (SERV-183).
 *
 * Prod, 21 Dec 2026: 60 POSTs to wp-login.php from about 30 addresses in one
 * /24, 2 to 5 each, on one site, inside 10 minutes. WPLoginGuard (SERV-135)
 * counted per address only, over 20 tries, so no address came near the line
 * and nothing was blocked; the range was blocked by hand. Now a /24 over 40
 * tries is blocked as a range, and one site over 100 tries from 10+ addresses
 * is reported and every address over 5 tries on it is blocked. A range that
 * holds an address on the never-block list is never blocked whole.
 *
 * The firewall is a seam (block + read-back); the logs are real files, under
 * an Apache domlogs folder and an nginx domains folder, HTTP and HTTPS.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPLoginGuard.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$ap = "$sb/domlogs"; $ng = "$sb/nginx-domains";
@mkdir("$ap/acct1", 0755, true); @mkdir($ng, 0755, true);
WPLoginGuard::$dirs = [$ap, $ng];
NetworkGuard::$procDir = "$sb/no-proc";
file_put_contents("$sb/resolv.conf", "nameserver 8.8.8.8\n");
NetworkGuard::$resolvConf = "$sb/resolv.conf";
Database::setSetting('ng_update_ips', json_encode(['ts' => time(), 'ips' => ['192.0.2.10']]));   // no DNS in a test
Database::setSetting('bf_whitelist', '');
Database::setSetting('signin_since', '1');   // who signs in here has been watched for long enough

$now = 1797840000;   // 2026-12-21 08:00 UTC
WPLoginGuard::$clock = function () use (&$now) { return $now; };
$blocked = []; $deny = []; $addrOnly = false;
WPLoginGuard::$blocker = function (string $t, string $reason, int $secs) use (&$blocked, &$deny, &$addrOnly) {
    $blocked[$t] = ['secs' => $secs, 'reason' => $reason];
    $deny[] = $addrOnly && strpos($t, '/') !== false ? explode('/', $t)[0] : $t;
    return ['success' => true];
};
WPLoginGuard::$denyList = function () use (&$deny) { return $deny; };

$line = function (string $ip, int $at) {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', $at) . ' +0000] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"' . "\n";
};
$write = function (string $file, array $tries) use ($line, &$now) {
    $s = ''; $k = 0;
    foreach ($tries as $ip => $n) for ($i = 0; $i < $n; $i++) $s .= $line($ip, $now - 300 + ($k++ % 280));
    file_put_contents($file, $s, FILE_APPEND);
};
$reset = function () use (&$blocked, &$deny, &$now) {
    foreach (['wpl_hits', 'wpl_blocks', 'security_events'] as $t) Database::query("DELETE FROM $t");
    $blocked = []; $deny = []; $now += 7200;
};
$last = function (string $t) {
    return Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', [$t]);
};

$siteA_http = "$ap/acct1/shop-a.test"; $siteA_https = "$ap/acct1/shop-a.test-ssl_log";
$siteB = "$ng/blog-b.test-ssl_log";
foreach ([$siteA_http, $siteA_https, $siteB] as $f) file_put_contents($f, '');
WPLoginGuard::run();   // first sight: logs read from their end from now on

// ── 1. The 21 Dec shape: 30 addresses x 2-5 tries in one /24, one site ──────
$tries = []; $total = 0;
for ($i = 1; $i <= 30; $i++) { $tries['185.220.102.' . $i] = 2 + $i % 4; $total += 2 + $i % 4; }
$h = array_slice($tries, 0, 15, true); $s = array_slice($tries, 15, null, true);
$write($siteA_http, $h); $write($siteA_https, $s);
$r = WPLoginGuard::run();
t_eq(0, $r['over'], 'no single address is over 20 tries (the reason nothing was blocked on 21 Dec)');
t_ok(isset($blocked['185.220.102.0/24']), "THE /24 IS BLOCKED: $total tries from 30 addresses, 2-5 each, over HTTP and HTTPS");
t_eq(3600, $blocked['185.220.102.0/24']['secs'] ?? null, 'for 60 minutes');
t_ok(strpos($blocked['185.220.102.0/24']['reason'] ?? '', '(range)') !== false, 'the block reason names the aggregation: range');
t_eq('blocked', $last('185.220.102.0/24')['status'] ?? null, 'recorded as blocked only after read-back from the deny list');
t_eq(1, count($blocked), 'and its addresses are not blocked one by one as well');

// One address in the deny list is not the range: 256 addresses are claimed.
$reset(); $addrOnly = true;
$write($siteA_https, $tries);
WPLoginGuard::run();
t_eq('unconfirmed', $last('185.220.102.0/24')['status'] ?? null, 'a deny list holding only x.x.x.0 does not confirm a /24 block');
$addrOnly = false;

// ── 2. The same tries from 30 different /24s: per-site report + per-source ──
$reset();
$spread = [];
for ($i = 1; $i <= 30; $i++) $spread['45.' . (10 + $i) . '.7.9'] = $i <= 20 ? 6 : 3;   // 20 x 6 + 10 x 3 = 150
$write($siteB, $spread);
$r = WPLoginGuard::run();
t_eq(0, $r['ranges_over'], 'no /24 is over 40');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM security_events WHERE type = 'wp_login_site_attack' AND severity = 'high' AND target = 'blog-b.test'")['c'],
     'ONE SITE ATTACKED FROM 30 /24s IS REPORTED (high), read from the nginx domains log over HTTPS');
$six = array_keys(array_filter($spread, function ($n) { return $n > 5; }));
t_eq(20, count(array_intersect($six, array_keys($blocked))), 'every address over 5 tries on that site is blocked');
t_eq(20, count($blocked), 'and none with 5 or fewer');
t_ok(strpos($blocked['45.11.7.9']['reason'] ?? '', '(site)') !== false, 'the block reason names the aggregation: site');

// ── 3. A /24 holding an allow-listed address is never blocked whole ─────────
$reset();
Database::setSetting('bf_whitelist', '185.220.103.250');
$t3 = [];
for ($i = 1; $i <= 12; $i++) $t3['185.220.103.' . $i] = $i <= 4 ? 7 : 3;   // 28 + 24 = 52
$t3['185.220.103.250'] = 9;
$write($siteA_http, $t3);
WPLoginGuard::run();
t_ok(!isset($blocked['185.220.103.0/24']), 'A /24 HOLDING AN ALLOW-LISTED ADDRESS IS NOT BLOCKED AS A RANGE');
$rr = $last('185.220.103.0/24');
t_ok(($rr['status'] ?? '') === 'skipped' && strpos((string) $rr['reason'], '185.220.103.250') !== false,
     'the skip is recorded, naming the address that protects the range');
t_eq(['185.220.103.1', '185.220.103.2', '185.220.103.3', '185.220.103.4'],
     array_values(array_filter(array_keys($blocked), function ($k) { return strpos($k, '185.220.103.') === 0; })),
     'its addresses over 5 tries are blocked one by one');
t_ok(!isset($blocked['185.220.103.250']), 'the allow-listed address itself is never blocked');
Database::setSetting('bf_whitelist', '');

// A resolver is never counted: 39 tries from the range plus the resolver's own stay under 40.
$reset();
file_put_contents("$sb/resolv.conf", "nameserver 185.220.104.53\n");
$t4 = ['185.220.104.53' => 30];
for ($i = 1; $i <= 13; $i++) $t4['185.220.104.' . $i] = 3;   // 39
$write($siteA_https, $t4);
WPLoginGuard::run();
t_eq([], $blocked, 'tries from this server\'s resolver are not counted towards its /24, nor blocked');
file_put_contents("$sb/resolv.conf", "nameserver 8.8.8.8\n");

// ── 4. Normal sign-ins are untouched ────────────────────────────────────────
$reset();
$write($siteA_https, ['93.184.216.34' => 2, '151.101.1.69' => 3, '104.16.1.1' => 1]);
$r = WPLoginGuard::run();
t_eq([], $blocked, 'a handful of people signing in blocks nobody');

// ── Firewall: the range itself ──────────────────────────────────────────────
t_eq('185.220.102.0/24', Firewall::validRange('185.220.102.77/24'), 'a range is normalised to its network address');
t_eq(null, Firewall::validRange('185.0.0.0/8'), 'nothing wider than a /16 is blocked as a range');
t_eq(null, Firewall::validRange('2001:db8::/48'), 'IPv6 ranges are not handed to the firewall');
t_eq('2a01:4f8:c0c::/48', WPLoginGuard::rangeOf('2a01:4f8:c0c:1a2b::1'), 'an IPv6 address is counted in its /48');

// A range block goes through the real Firewall and engine (iptables runner
// seam), is recorded, and is released when it expires like any other block.
$ref = new ReflectionProperty('FirewallEngine', 'backend');
if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
$ref->setValue(null, 'iptables');
$cmds = [];
FirewallEngine::setRunner(function ($cmd) use (&$cmds) {
    $cmds[] = $cmd;
    return ['out' => '', 'code' => strpos($cmd, ' -C ') !== false ? 1 : 0];
});
$res = (new Firewall())->blockRange('185.220.105.9/24', 'test', 3600, 'wp_login');
t_ok(!empty($res['success']) && count(preg_grep('#-I \S+ 1 -s .?185\.220\.105\.0/24.? -j DROP#', $cmds)) === 1,
     'Firewall::blockRange hands the /24 to the firewall: ' . json_encode(array_slice($cmds, -1)));
Database::query("UPDATE blocked_ips SET expires_at = 1 WHERE ip_address = '185.220.105.0/24'");
$before = count($cmds);
$x = Firewall::expireBlocks();
t_ok($x['released'] >= 1 && !Database::fetchOne("SELECT id FROM blocked_ips WHERE ip_address = '185.220.105.0/24'"),
     'AN EXPIRED RANGE BLOCK IS RELEASED (unblockIP refused a range before, which would have kept it for ever)');
t_eq(0, count(preg_grep('#iptables -I#', array_slice($cmds, $before))), 'and releasing it adds no new rule');
t_ok(count(preg_grep('#-D \\S+ -s .?185\\.220\\.105\\.0/24#', array_slice($cmds, $before))) >= 1, 'it deletes the range rule');
FirewallEngine::setRunner(null);

WPLoginGuard::$clock = null; WPLoginGuard::$blocker = null; WPLoginGuard::$denyList = null; WPLoginGuard::$dirs = null;
