<?php
/**
 * SERV-192: a site's own front proxy is not blocked for its visitors' doings.
 *
 * 21 Dec 2026: 21 WordPress sign-in tries in 10 minutes reached a customer
 * site through one of its three front proxies. The sign-in guard firewalled
 * that proxy for an hour and everybody routed through it got 502. HTTP flood,
 * Bot Shield and the scanner rule would each have done the same: Cloudflare
 * was the only proxy the product knew.
 *
 * The proof is the site's public DNS and counts for that site alone, or any
 * customer could excuse an attacker by pointing a domain at it. Half of the
 * cases below are therefore about addresses that must STILL be blocked.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPLoginGuard.php';
require_once $repo . '/backend/lib/BotShield.php';
if (!is_file($repo . '/backend/lib/SiteFront.php')) { t_ok(false, 'nothing in the product can tell a site\'s own proxy from an attacker'); return; }
require_once $repo . '/backend/lib/SiteFront.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$dl = "$sb/domlogs"; @mkdir($dl, 0755, true); @mkdir("$sb/self", 0755, true);
file_put_contents("$sb/self/mainip", '192.0.2.10');
putenv("SG_SELF_IP_FILES=fib=$sb/self/no,inet6=$sb/self/no,ips=$sb/self/no,cpnat=$sb/self/no,mainip=$sb/self/mainip");
SiteLogs::$dirs = [$dl]; WPLoginGuard::$dirs = [$dl];
$now = time();
$clock = function () use (&$now) { return $now; };
WPLoginGuard::$clock = $clock; SiteFront::$clock = $clock;

// Documentation addresses only.
$P = '198.51.100.3'; $P2 = '198.51.100.11'; $X = '203.0.113.7'; $V = '203.0.113.9';
$zone = []; $down = null; $asked = 0;
SiteFront::$groups = [['shop.example'], ['other.example'], ['addon.main.example', 'addon.example']];
SiteFront::$resolver = function (string $n, string $t) use (&$zone, &$down, &$asked) {
    $asked++;
    if ($down !== null) { return ['ok' => false, 'ips' => [], 'err' => $down]; }
    return ['ok' => true, 'ips' => $t === 'A' ? ($zone[$n] ?? []) : [], 'err' => ''];
};
$fw = [];
WPLoginGuard::$blocker = function (string $ip, string $r, int $s) use (&$fw) { $fw[$ip] = $r; return ['success' => true]; };
WPLoginGuard::$denyList = function () use (&$fw) { return array_map('strval', array_keys($fw)); };

$ln = function (string $ip, string $m, string $path, int $st, string $ua = 'Mozilla/5.0', string $more = '') use (&$now) {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', $now - 20) . " +0000] \"$m $path HTTP/1.1\" $st 9 \"-\" \"$ua\"$more\n";
};
$put = function (string $site, string $s) use ($dl) { file_put_contents("$dl/$site", $s, FILE_APPEND); clearstatcache(); };
$reset = function () use (&$fw, &$down, $dl) {
    $fw = []; $down = null;
    foreach (['wpl_hits', 'wpl_blocks', 'site_dns', 'site_fronts'] as $t) { Database::query("DELETE FROM $t"); }
    Database::query("DELETE FROM security_events");
    foreach (['shop.example', 'other.example', 'addon.main.example'] as $s) { file_put_contents("$dl/$s", ''); }
    Database::query('DELETE FROM wpl_offsets'); clearstatcache(); WPLoginGuard::run();
};
$row = function (string $ip) { return Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', [$ip]) ?: []; };
$login = function (string $ip, int $n, string $ua = 'Mozilla/5.0', string $more = '') use ($ln) { return str_repeat($ln($ip, 'POST', '/wp-login.php', 200, $ua, $more), $n); };
WPLoginGuard::ensureSchema(); SiteFront::ensureSchema();

// ── The sign-in guard ───────────────────────────────────────────────────────
$zone = ['shop.example' => [$P2, $P], 'other.example' => ['192.0.2.10'], 'addon.example' => [$P]];
$reset(); $put('shop.example', $login($P, 30)); WPLoginGuard::run();
t_ok(!isset($fw[$P]), 'THE SITE\'S OWN PROXY IS NOT FIREWALLED: its visitors would get 502');
t_eq('skipped', $row($P)['status'] ?? '', 'and the decision is recorded');
t_contains($row($P)['reason'] ?? '', 'shop.example', 'naming the site');
t_contains($row($P)['reason'] ?? '', 'not limited', 'and never suggesting that the tries were stopped');

$reset(); $put('shop.example', $login($X, 30, 'WordPress/6.9; https://shop.example', " \"$P\"")); WPLoginGuard::run();
t_ok(isset($fw[$X]), 'an ordinary address is blocked, whatever user agent and forwarded address it claims');

$reset(); $put('addon.main.example', $login($P, 30)); WPLoginGuard::run();
t_ok(!isset($fw[$P]), 'an addon domain logs under a subdomain: its own name is what DNS has');

$reset(); $put('other.example', $login($P, 30)); WPLoginGuard::run();
t_ok(isset($fw[$P]), 'A CUSTOMER\'S DNS EXCUSES NOTHING ON ANOTHER SITE: the address is blocked');
$reset(); $put('shop.example', $login($P, 30)); $put('other.example', $login($P, 21)); WPLoginGuard::run();
t_ok(isset($fw[$P]), 'nor when it also serves its own site');
t_eq([21, 'other.example'], [(int) ($row($P)['tries'] ?? 0), $row($P)['sites'] ?? ''], 'and the report counts only the tries that decided');
$reset(); $put('shop.example', $login($P, 30)); $put('other.example', $login($P, 5)); WPLoginGuard::run();
t_ok(!isset($fw[$P]), 'a few tries elsewhere are under the limit, as for anybody');

// The visitor the proxy names, last hop only, and only in the report.
$reset(); $put('shop.example', $login($P, 30)); WPLoginGuard::run();
$now += 660; $put('shop.example', $login($P, 30, 'x', " \"203.0.113.200, $V\"")); WPLoginGuard::run();
t_contains($row($P)['reason'] ?? '', "$V (30)", 'the visitor the proxy saw is named');
t_ok(strpos($row($P)['reason'] ?? '', '203.0.113.200') === false, 'not the address that visitor wrote in front');
t_eq([], $fw, 'and is not firewalled on a customer proxy\'s word');

// ── DNS that cannot be read ─────────────────────────────────────────────────
$reset(); $down = 'noreply'; $put('shop.example', $login($X, 30)); WPLoginGuard::run();
t_eq([], $fw, 'FAIL SAFE: DNS unreadable, volume alone blocks nobody');
t_eq('not_blocked', $row($X)['status'] ?? '', 'recorded as not blocked, not as protected');
t_contains($row($X)['reason'] ?? '', 'could not be read', 'with the reason');
$down = null; $now += 660; $put('shop.example', $login($X, 30)); WPLoginGuard::run();
t_ok(isset($fw[$X]), 'DNS back: the same address is blocked at the next look');

$reset(); $put('shop.example', $login($P, 30) . $login($V, 30)); WPLoginGuard::run(); $fw = [];
$down = 'noreply'; $now += 3600; $put('shop.example', $login($P, 30)); $put('shop.example', $login($X, 30)); WPLoginGuard::run();
t_ok(!isset($fw[$P]) && isset($fw[$X]), 'an answer from the last 24 h still tells the proxy from the attacker');

$reset(); $down = 'broken'; $put('shop.example', $login($X, 30)); WPLoginGuard::run();
t_eq([], $fw, 'the site\'s own DNS failing holds the block too');
$now += 86500; $put('shop.example', $login($X, 30)); WPLoginGuard::run();
t_ok(isset($fw[$X]), 'but not for ever: a name nobody could resolve for a day hides no visitors');

// ── Bounds ──────────────────────────────────────────────────────────────────
$reset(); $asked = 0; $many = [];
for ($i = 0; $i < 60; $i++) { $many[] = "s$i.example"; }
$s = SiteFront::split($X, $many);
t_eq(SiteFront::MAX_NAMES, $asked, 'at most 20 names are asked about one address');
t_eq(60, count($s['other']), 'an address on 60 sites and the proxy of none of the first is an attacker, not a question');
$zone['s50.example'] = [$P]; Database::query('DELETE FROM site_dns');
for ($i = 0; $i < 12; $i++) { SiteFront::newRun(); $s = SiteFront::split($P, $many); $now += 700; }
t_eq(['s50.example'], $s['own'], 'later runs reach the names the first had no room for');

// ── HTTP flood ──────────────────────────────────────────────────────────────
$reset(); HttpFlood::ensureSchema();
Database::setSetting('hf_monitor_only', '0'); Database::setSetting('hf_enabled', '1'); Database::setSetting('bf_whitelist', '');
$put('shop.example', str_repeat($ln($P, 'GET', '/gone', 404), 300));
$put('other.example', str_repeat($ln($X, 'GET', '/gone', 404), 300));
HttpFlood::enforce();
$err = function (string $ip) { return (string) (Database::fetchOne('SELECT block_error AS e FROM http_flood_offenders WHERE ip_address = ?', [$ip])['e'] ?? ''); };
t_contains($err($P), 'proxy in front of shop.example', 'HTTP flood leaves the site\'s proxy alone and says why');
t_ok(strpos($err($X), 'proxy') === false, 'and treats an ordinary address as before');
$put('other.example', str_repeat($ln($P, 'GET', '/gone', 404), 300)); HttpFlood::enforce();
t_ok(strpos($err($P), 'proxy in front') === false, 'a flood of another site by that proxy goes to the firewall');

// ── Bot Shield ──────────────────────────────────────────────────────────────
class BotRec extends BotShield {
    public $hit = [];
    public function blockBot(string $ip, string $ua, string $reason, int $ttl = 0, array $proof = []): bool { $this->hit[] = $ip; return true; }
    protected function tailFile(string $path, int $lines): array { return array_slice((array) file($path, FILE_IGNORE_NEW_LINES), -$lines); }
}
$reset(); putenv("SG_BOT_LOGS=$sb/none");
$bot = function (string $ip) use ($ln) { return str_repeat($ln($ip, 'GET', '/', 200, 'sqlmap/1.8'), 6); };
$put('shop.example', $bot($P) . $bot($X));
$b = new BotRec(); $r = $b->runAnalysis();
t_eq([$X], $b->hit, 'sqlmap run through the proxy does not take the site off the air; run directly it is blocked');
t_contains($r['spared'][$P] ?? '', 'proxy in front of shop.example', 'and the one left alone is named with its reason');
$put('other.example', $bot($P));
$b = new BotRec(); $b->runAnalysis();
t_ok(in_array($P, $b->hit, true), 'the same from that address on another site is blocked');

// ── The scanner rule ────────────────────────────────────────────────────────
$reset(); $plain = WAFScanBlock::render();
t_ok(strpos($plain, '30159') === false, 'no known proxy: the scanner rule is exactly as before');
$applied = 0; SiteFront::$reapply = function () use (&$applied) { $applied++; return ['applied' => true]; };
Database::setSetting('sf_waf_pairs', ''); Database::setSetting('sf_waf_tried', '0');
$put('shop.example', str_repeat($ln($P, 'GET', '/gone', 404), 40)); WPLoginGuard::run();
t_eq('applied', SiteFront::sync(), 'a burst of missing pages through the proxy: the WAF is told within the minute');
t_eq('unchanged', SiteFront::sync(), 'once');
t_eq(1, $applied, 'so Apache is not reloaded every minute');
$c = WAFScanBlock::render();
preg_match('/SG_SB_PAIR "@rx ([^"]+)"/', $c, $m);
$rx = '~' . ($m[1] ?? '(?!)') . '~';
t_eq([1, 1, 0, 0, 0], [preg_match($rx, "$P shop.example"), preg_match($rx, "$P www.shop.example"), preg_match($rx, "$P other.example"),
     preg_match($rx, "$X shop.example"), preg_match($rx, "$P shopxexample")], 'excused is this proxy on this site, nothing else');
t_ok((bool) preg_match('/id:30123[^\n]*chain"\n\s*SecRule &TX:SG_SB_FRONT "@eq 0" "chain"\n\s*SecRule USER:BLOCK/', $c), 'its refusal for the count is skipped');
t_ok((bool) preg_match('/id:30126[^\n]*chain"\n\s*SecRule REQUEST_FILENAME/', $c), 'a probe for secrets through it is still refused');
$zone['shop.example'] = [$P2]; $now += 90000;
SiteFront::sync();
t_ok(strpos(WAFScanBlock::render(), $P) === false, 'DNS no longer points to it: the excuse ends');

// ── Blocks from before the update ───────────────────────────────────────────
$zone = ['shop.example' => [$P, $P2]]; $reset();
Database::query('DELETE FROM blocked_ips');
$bl = function (string $ip, string $reason, string $src) use (&$now) {
    Database::insert('blocked_ips', ['ip_address' => $ip, 'reason' => $reason, 'permanent' => 0, 'blocked_at' => $now, 'expires_at' => $now + 3600, 'source' => $src]);
};
$bl($P, 'WordPress sign-in brute force: 21 tries in 10 min (0 HTTP, 21 HTTPS)', 'manual');
$bl($P2, 'blocked by me', 'manual');
$bl($X, 'Bot Shield: scanner', 'bot_shield');
$put('shop.example', $ln($P, 'GET', '/', 200) . $ln($P2, 'GET', '/', 200) . $ln($X, 'GET', '/', 200));
$lift = []; SiteFront::$lifter = function (string $ip) use (&$lift) { $lift[] = $ip; return true; };
$down = 'noreply'; SiteFront::newRun(); SiteFront::liftOld();
t_eq([], $lift, 'DNS unreadable: nothing is lifted on a guess');
$down = null; $now += 120; SiteFront::newRun(); SiteFront::liftOld(); SiteFront::liftOld();
t_eq([$P], $lift, 'the proxy\'s automatic block is lifted once; the operator\'s own block and an attacker\'s stay');

// ── Names and name servers ──────────────────────────────────────────────────
SiteFront::$groups = SiteFront::cpanelGroups("addon.example: u==root==addon==addon.main.example==/home/u/a\nblog.main.example: u==root==sub==main.example==/home/u/b\n");
t_ok(in_array('addon.example', SiteFront::names('addon.main.example'), true), 'cPanel: an addon domain belongs to the log of its subdomain');
t_ok(!in_array('blog.main.example', SiteFront::names('main.example'), true), 'a subdomain is another site');
file_put_contents("$sb/v.conf", "server {\n  server_name a.example www.a.example;\n}\nserver {\n server_name b.example;\n}\n<VirtualHost *:80>\n ServerName c.example:80\n ServerAlias d.example\n</VirtualHost>\n");
t_eq([['a.example', 'www.a.example'], ['b.example'], ['c.example', 'd.example']], SiteFront::vhostGroups(["$sb/v.conf"]), 'plain Linux: names from nginx and Apache virtual hosts');
t_eq(['9.9.9.9', '1.1.1.1'], SiteFront::servers("nameserver 127.0.0.1\nnameserver 192.0.2.10\nnameserver 9.9.9.9\n", ['192.0.2.10']),
     'this server is never asked: its own zone files are not the public DNS');

// The real question over UDP, against a name server on this machine.
file_put_contents("$sb/dns.php", '<?php $s = stream_socket_server("udp://127.0.0.1:0", $e, $m, STREAM_SERVER_BIND);
fwrite(STDOUT, stream_socket_get_name($s, false) . "\n"); fflush(STDOUT); stream_set_timeout($s, 8);
for ($i = 0; $i < 3; $i++) { $q = stream_socket_recvfrom($s, 512, 0, $p); if (!$q) { break; }
 $rc = [0, 3, 2][$i]; $h = substr($q, 0, 2) . pack("nnnnn", 0x8180 | $rc, 1, $i ? 0 : 2, 0, 0) . substr($q, 12);
 if (!$i) { $h .= "\xc0\x0c" . pack("nnNn", 5, 1, 60, 4) . "\x01x\xc0\x0c" . "\x01x\xc0\x0c" . pack("nnNn", 1, 1, 60, 4) . inet_pton("203.0.113.77"); }
 stream_socket_sendto($s, $h, 0, $p); }');
$pr = proc_open([PHP_BINARY, "$sb/dns.php"], [1 => ['pipe', 'w']], $pipes);
SiteFront::$servers = [trim((string) fgets($pipes[1]))];
t_eq(['ok' => true, 'ips' => ['203.0.113.77'], 'err' => ''], SiteFront::query('shop.example', 'A'), 'a real answer is read, through a CNAME');
t_eq(['ok' => true, 'ips' => [], 'err' => ''], SiteFront::query('gone.example', 'A'), 'no such name is an answer: it points to nobody');
t_eq('broken', SiteFront::query('bad.example', 'A')['err'], 'server failure is not');
fclose($pipes[1]); proc_close($pr);
t_eq('noreply', SiteFront::query('shop.example', 'A')['err'], 'silence is not an answer either');
