<?php
/**
 * SERV-183 rebased on 4.42.4: the per-/24 and per-site counts must keep what
 * 4.42.4 fixed in the per-address count.
 *
 * SERV-183 was written on 4.42.1 and replaced the per-address block loop. Three
 * 4.42.4 fixes lived in that loop, and a plain rebase drops them silently:
 *  - SERV-192: a site's own proxy passes every visitor's sign-in tries to that
 *    site. Firewalling it gives the site's visitors a 502. Its tries on its own
 *    site must not be counted -- not for itself, and not towards its /24.
 *  - SERV-195: a visitor behind Cloudflare is queued at the web server, not
 *    put in the firewall. Reading the firewall's deny list for it proves
 *    nothing; only the web server's own list does.
 *  - SERV-202: an allow-listed range protected nothing until 4.42.4. A /24
 *    holding one must not be blocked whole.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPLoginGuard.php';
require_once $repo . '/backend/lib/SiteFront.php';
require_once $repo . '/backend/lib/VisitorBlock.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$dl = "$sb/domlogs"; @mkdir($dl, 0755, true); @mkdir("$sb/self", 0755, true);
file_put_contents("$sb/self/mainip", '192.0.2.10');
putenv("SG_SELF_IP_FILES=fib=$sb/self/no,inet6=$sb/self/no,ips=$sb/self/no,cpnat=$sb/self/no,mainip=$sb/self/mainip");
SiteLogs::$dirs = [$dl]; WPLoginGuard::$dirs = [$dl];
NetworkGuard::$procDir = "$sb/no-proc";
file_put_contents("$sb/resolv.conf", "nameserver 8.8.8.8\n");
NetworkGuard::$resolvConf = "$sb/resolv.conf";
Database::setSetting('ng_update_ips', json_encode(['ts' => time(), 'ips' => ['192.0.2.10']]));
Database::setSetting('bf_whitelist', '');
Database::setSetting('signin_since', '1');

$now = time();
$clock = function () use (&$now) { return $now; };
WPLoginGuard::$clock = $clock; SiteFront::$clock = $clock;

$FRONT = '185.220.101.77';
$zone = ['shop.example' => [$FRONT]];
SiteFront::$groups = [['shop.example'], ['other.example']];
SiteFront::$resolver = function (string $n, string $t) use (&$zone) {
    return ['ok' => true, 'ips' => $t === 'A' ? ($zone[$n] ?? []) : [], 'err' => ''];
};
$fw = []; $queued = [];
// A firewall seam that also lists queued addresses: the deny list must not be
// what decides a Cloudflare visitor's block.
WPLoginGuard::$blocker = function (string $t, string $r, int $s) use (&$fw, &$queued) {
    $fw[$t] = $r;
    return isset($queued[$t]) ? ['success' => true, 'queued' => true] : ['success' => true];
};
WPLoginGuard::$denyList = function () use (&$fw) { return array_map('strval', array_keys($fw)); };

$ln = function (string $ip, int $k) use (&$now) {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', $now - 200 + $k % 180) . " +0000] \"POST /wp-login.php HTTP/1.1\" 200 9 \"-\" \"Mozilla/5.0\"\n";
};
$put = function (string $site, array $tries) use ($dl, $ln) {
    $s = ''; $k = 0;
    foreach ($tries as $ip => $n) for ($i = 0; $i < $n; $i++) $s .= $ln((string) $ip, $k++);
    file_put_contents("$dl/$site", $s, FILE_APPEND); clearstatcache();
};
$reset = function () use (&$fw, &$queued, &$now, $dl) {
    $fw = []; $queued = []; $now += 7200;
    foreach (['wpl_hits', 'wpl_blocks', 'site_dns', 'site_fronts', 'security_events', 'wpl_offsets'] as $t) Database::query("DELETE FROM $t");
    foreach (['shop.example', 'other.example'] as $s) file_put_contents("$dl/$s", '');
    clearstatcache(); WPLoginGuard::run();
};
$row = function (string $t) { return Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', [$t]) ?: []; };
WPLoginGuard::ensureSchema(); SiteFront::ensureSchema();

// ── SERV-192: the site's own proxy, and the /24 it sits in ─────────────────
$reset();
$t = [$FRONT => 100];
for ($i = 1; $i <= 10; $i++) $t['185.220.101.' . $i] = 2;   // 20 more: the range is over 40 only with the proxy
$put('shop.example', $t);
WPLoginGuard::run();
t_ok(!isset($fw[$FRONT]), 'THE SITE\'S OWN PROXY IS NOT FIREWALLED: every visitor of shop.example would get a 502');
t_eq('skipped', $row($FRONT)['status'] ?? '', 'and the decision not to block it is recorded');
t_ok(!isset($fw['185.220.101.0/24']), 'ITS /24 IS NOT BLOCKED on the tries it passed to its own site: that range block is the proxy block by another name');

$reset();
$put('other.example', [$FRONT => 100]);
WPLoginGuard::run();
t_ok(isset($fw[$FRONT]), 'a customer\'s DNS excuses nothing on another site: the address is blocked');

// ── SERV-195: a Cloudflare visitor is blocked only when the web server says so ─
$reset();
$V = '185.220.103.9'; $queued[$V] = true;
$put('other.example', [$V => 30]);
WPLoginGuard::run();
t_ok(isset($fw[$V]), 'the block is asked for');
t_ok(($row($V)['status'] ?? '') !== 'blocked',
     'A QUEUED VISITOR IS NOT CALLED BLOCKED from the firewall deny list: nothing at the web server says it is in force (status '
     . ($row($V)['status'] ?? '?') . ')');
$act = t_fn_body((string) file_get_contents($repo . '/backend/lib/WPLoginGuard.php'), 'act', 'php');
t_ok($act !== '' && strpos($act, 'VisitorBlock::state') !== false,
     'the decision reads the web server\'s own list for a queued visitor');
t_ok(strpos($act, "'wp_login'") !== false,
     'single-address blocks name the WordPress sign-in guard as their source, so Firewall can route them');

// ── SERV-202: an allow-listed range inside the /24 ─────────────────────────
$reset();
Database::setSetting('bf_whitelist', '185.220.104.0/28');
$t = [];
for ($i = 20; $i < 50; $i++) $t['185.220.104.' . $i] = 2 + $i % 4;
$put('shop.example', $t);
WPLoginGuard::run();
t_ok(!isset($fw['185.220.104.0/24']), 'A /24 HOLDING AN ALLOW-LISTED RANGE IS NEVER BLOCKED WHOLE: the listed addresses would be locked out');
t_contains($row('185.220.104.0/24')['reason'] ?? '', 'allow list', 'and the record says why');

$reset();
$put('shop.example', ['185.220.104.3' => 30]);
WPLoginGuard::run();
t_ok(!isset($fw['185.220.104.3']), 'an address inside the allow-listed range is not blocked however many tries it makes');
Database::setSetting('bf_whitelist', '');

WPLoginGuard::$clock = null; WPLoginGuard::$blocker = null; WPLoginGuard::$denyList = null; WPLoginGuard::$dirs = null;
SiteFront::$resolver = null; SiteFront::$groups = null; SiteFront::$clock = null;
