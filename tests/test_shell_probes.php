<?php
/**
 * SERV-217: web-shell path probes answered with redirects were never counted.
 *
 * Prod, 4.42.4: five cloud addresses with no user agent sent 4,389 requests to
 * one site for web-shell names (wp_filemanager.php, <word>_hello_world.php,
 * 222.php and the like). Every answer was a 301 they never followed. The flood
 * guard counted misses only on 404/403 and knew no such names, so nothing
 * counted them and nothing blocked them.
 *
 * Now a shipped list of probe paths is counted whatever the answer; 10
 * distinct paths in 10 minutes (5 with no user agent) block for an hour through
 * the existing path; a probe answered 200 by a file the site really has is a
 * possible live web shell, reported critical and never counted; verified
 * crawlers, local hosting software and the never-block list are not counted.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/HttpFlood.php';

$ref = new ReflectionClass('FirewallEngine'); $bp = $ref->getProperty('backend');
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
$fw = [];
FirewallEngine::setRunner(function ($cmd) use (&$fw) { $fw[] = $cmd; return ['out' => '', 'code' => (strpos($cmd, '-C ') !== false ? 1 : 0)]; });
$fx = $ctx['sandbox'] . '/selfip-sp'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.5\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");
GoodBots::$digStub = function (array $a) { return []; };

$sb = str_replace('\\', '/', $ctx['sandbox']);
$root = "$sb/sp-root"; @mkdir("$root/wp-content/plugins/real", 0755, true);
ShellProbes::reset();
ShellProbes::$docrootOverride = ['shop.example.com' => $root, 'blog.example.com' => $root];

$stamp = date('d/M/Y:H:i:s O');
$mk = function (string $ip, string $path, int $status, string $ua, string $m = 'GET') use ($stamp): string {
    return sprintf('%s - - [%s] "%s %s HTTP/1.1" %d 199 "-" "%s"', $ip, $stamp, $m, $path, $status, $ua);
};
$UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
$GB = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
$probeSet = ['/wp_filemanager.php', '/abc_hello_world.php', '/222.php', '/wp-content/plugins/x/wso.php', '/alfa-rex.php',
    '/wp-admin/css/up.php', '/xyz_hello_world.php', '/1.php', '/wp-includes/c99.php', '/shell.php', '/mini.php',
    '/wp-content/uploads/indoxploit.php', '/priv8.php', '/0x.php', '/gel4y.php', '/q_hello_world.php'];

eval('class HttpFloodSP extends HttpFlood {
    public static $dir = "";
    public static function logFiles(int $max = 25): array { return glob(self::$dir . "/*/*") ?: []; }
}');
$run = function (array $byFile) use ($sb): array {
    static $n = 0; $n++;
    $d = "$sb/sp-logs-$n";
    foreach ($byFile as $f => $lines) { @mkdir(dirname("$d/$f"), 0700, true); file_put_contents("$d/$f", implode("\n", $lines) . "\n"); }
    HttpFloodSP::$dir = $d;
    ShellProbes::newRun();
    return HttpFloodSP::analyse();
};
$kinds = function (array $res): array { $o = []; foreach ($res['findings'] as $f) { $o[$f['ip']] = $f['kind']; } return $o; };
Database::setSetting('hf_enabled', '1'); Database::setSetting('hf_monitor_only', '0'); Database::setSetting('bf_whitelist', '');

// ── 1. Champu's shape: 5 addresses, no user agent, 4,389 requests, all 301 ──
$lines = []; $ips = ['192.0.2.11', '192.0.2.12', '192.0.2.13', '192.0.2.14', '192.0.2.15'];
for ($i = 0; $i < 4389; $i++) { $lines[] = $mk($ips[$i % 5], $probeSet[$i % 16] . ($i % 3 ? '' : '?x=' . $i), 301, '-'); }
$res = $run(['apache/shop.example.com-ssl_log' => $lines]);
$k = $kinds($res);
foreach ($ips as $ip) { t_eq('shell_probe', $k[$ip] ?? null, "Champu's shape replayed, all 301: $ip is a shell-path prober (was never counted)"); }
$f0 = $res['findings'][0] ?? [];
t_ok(strpos((string) ($f0['reason'] ?? ''), 'web-shell path probes') !== false && strpos((string) $f0['reason'], 'no user agent') !== false
     && substr_count((string) $f0['reason'], '.php') === 5, 'the reason names web-shell path probes, no user agent, and 5 sample paths: ' . ($f0['reason'] ?? ''));
t_eq(3600, (int) ($f0['secs'] ?? 0), 'blocked for 60 minutes by default');
t_eq(4389, (int) $res['probes']['requests'], 'every probe request is counted for the panel');

$fw = [];
$e = HttpFloodSP::enforce();
t_eq(5, (int) $e['blocked'], 'enforce blocks all five through the firewall');
$rows = Database::fetchAll("SELECT ip_address, kind, reason, blocked FROM http_flood_offenders WHERE kind = 'shell_probe'");
t_eq(5, count(array_filter($rows, function ($r) { return (int) $r['blocked'] === 1; })), 'and the blocked list shows them with their reason');
$st = HttpFlood::status();
t_ok((int) $st['probes_blocked'] >= 5 && (int) ($st['probes_last']['requests'] ?? 0) === 4389, 'the flood page has shell-path probes seen / blocked');

// ── 2. The same paths answered 404, 403 or 302 ──────────────────────────────
foreach ([404, 403, 302, 200, 500] as $code) {
    $l = []; foreach ($probeSet as $p) { $l[] = $mk('192.0.2.30', $p, $code, $UA); }
    t_eq('shell_probe', $kinds($run(['nginx/blog.example.com' => $l]))['192.0.2.30'] ?? null, "the same 16 paths answered $code: counted alike (nginx log)");
}

// ── 3. Thresholds ───────────────────────────────────────────────────────────
$l = []; foreach (array_slice($probeSet, 0, 9) as $p) { $l[] = $mk('192.0.2.40', $p, 301, $UA); $l[] = $mk('192.0.2.40', $p, 301, $UA); }
foreach (array_slice($probeSet, 0, 5) as $p) { $l[] = $mk('192.0.2.41', $p, 301, '-'); }
foreach (array_slice($probeSet, 0, 4) as $p) { $l[] = $mk('192.0.2.42', $p, 301, ''); }
$k = $kinds($run(['apache/shop.example.com' => $l]));
t_ok(!isset($k['192.0.2.40']), '9 distinct probes with a user agent: not blocked');
t_eq('shell_probe', $k['192.0.2.41'] ?? null, '5 distinct probes with no user agent: blocked');
t_ok(!isset($k['192.0.2.42']), '4 with an empty user agent: not blocked (no user agent is never the only reason)');

// ── 4. A verified crawler, local hosting software, real traffic ─────────────
$l = [];
foreach ($probeSet as $p) { $l[] = $mk('66.249.66.1', $p, 301, $GB); }                       // Googlebot, published range
foreach ($probeSet as $p) { $l[] = $mk('198.51.100.5', $p, 404, 'JetBackup/5 cPanel WP Toolkit'); }  // this server
foreach (['/', '/shop/', '/?wc-ajax=update_order_review', '/?wc-ajax=checkout', '/checkout/', '/cart/', '/my-account/',
          '/wp-admin/admin-ajax.php', '/wp-json/elementor/v1/globals', '/wp-admin/post.php?post=42&action=elementor',
          '/wp-content/plugins/elementor/assets/js/frontend.min.js', '/wp-json/wc/store/v1/cart', '/wp-login.php',
          '/wp-cron.php', '/xmlrpc.php', '/feed/', '/sitemap.xml', '/robots.txt', '/cpanel', '/whm'] as $p) {
    for ($i = 0; $i < 20; $i++) { $l[] = $mk('192.0.2.50', $p, ($i % 4) ? 200 : 301, $UA, $i % 2 ? 'POST' : 'GET'); }
}
$res = $run(['apache/shop.example.com-ssl_log' => $l]);
$k = $kinds($res);
t_ok(!isset($k['66.249.66.1']), 'a verified Googlebot fetching old shell paths that now 301: not counted');
t_ok(!isset($k['198.51.100.5']), 'hosting software on this server (JetBackup, cPanel, WP Toolkit): never counted');
t_ok(!isset($k['192.0.2.50']), 'browsing, Elementor editing, WooCommerce checkout, cPanel paths: nothing counted');
t_eq(0, (int) $res['probes']['addresses'], 'and no address had a single probe counted');

// ── 5 + 6. A file the site really has ───────────────────────────────────────
file_put_contents("$root/wp-content/plugins/real/up.php", "<?php // genuine uploader of a real plugin\n");
file_put_contents("$root/mini.php", "<?php // unknown\n");
$l = [];
foreach (array_slice($probeSet, 0, 8) as $p) { $l[] = $mk('192.0.2.60', $p, 301, $UA); }
$l[] = $mk('192.0.2.60', '/wp-content/plugins/real/up.php', 200, $UA);
$l[] = $mk('192.0.2.60', '/mini.php', 200, $UA);
$res = $run(['apache/shop.example.com' => $l]);
t_ok(!isset($kinds($res)['192.0.2.60']), 'paths the site really has are not probes: 8 left, under the limit');
$live = array_column($res['probes']['live'], 'path');
sort($live);
t_eq(['/mini.php', '/wp-content/plugins/real/up.php'], $live, 'answered 200 from files that exist and are not known clean: possible live web shells');
$h = hash_file('sha256', "$root/wp-content/plugins/real/up.php");
Database::insert('threats', ['file_path' => str_replace('\\', '/', (string) realpath("$root/wp-content/plugins/real/up.php")), 'threat_name' => 'x', 'status' => 'not_malware', 'hash' => $h]);
$res = $run(['apache/shop.example.com' => $l]);
t_eq(['/mini.php'], array_column($res['probes']['live'], 'path'), 'a file known clean (closed as not malware) is genuine: not reported, not counted');
$logFile = SG_LOGS . '/' . date('Y-m-d') . '.log';
$before = is_file($logFile) ? count(file($logFile)) : 0;
$fw = [];
HttpFloodSP::enforce();
$new = implode("\n", array_slice(is_file($logFile) ? file($logFile, FILE_IGNORE_NEW_LINES) : [], $before));
t_ok(strpos($new, 'Possible live web shell') !== false && strpos($new, 'mini.php') !== false, 'reported, with the path');
t_ok(strpos(implode("\n", $fw), '192.0.2.60') === false, 'and never blocked as noise');
$ev = Database::fetchOne("SELECT severity FROM security_events WHERE type = 'possible_web_shell' ORDER BY id DESC LIMIT 1");
t_eq('critical', $ev['severity'] ?? null, 'as a critical event');

// ── Failure: the list does not load ─────────────────────────────────────────
ShellProbes::reset(); ShellProbes::$listFile = "$sb/no-such-list.json"; ShellProbes::$docrootOverride = [];
$l = []; foreach ($probeSet as $p) { $l[] = $mk('192.0.2.70', $p, 404, '-'); }
for ($i = 0; $i < 150; $i++) { $l[] = $mk('192.0.2.71', '/missing-' . $i, 404, $UA); }
$res = $run(['apache/shop.example.com' => $l]);
$k = $kinds($res);
t_ok(($k['192.0.2.70'] ?? '') !== 'shell_probe' && empty($res['probes']['on']), 'the list fails to load: the rule is off');
t_eq('scanner', $k['192.0.2.71'] ?? null, 'and the other flood rules work as before');

// ── The list is data, bounded ───────────────────────────────────────────────
ShellProbes::reset();
$j = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/shell-probe-paths.json'), true);
t_ok(count($j['patterns']) <= ShellProbes::MAX_PATTERNS && in_array('wp_filemanager.php', $j['names'], true), 'shipped as data, at most 50 patterns, seeded from the prod log');
foreach (['/wp-admin/admin-ajax.php', '/index.php', '/wp-login.php', '/xmlrpc.php', '/wp-cron.php', '/?wc-ajax=checkout',
          '/wp-content/plugins/woocommerce/woocommerce.php', '/wp-content/plugins/elementor/elementor.php', '/2024/12/hello-world/'] as $p) {
    t_ok(!ShellProbes::matches($p), "$p is not a probe");
}
FirewallEngine::setRunner(null); GoodBots::$digStub = null; ShellProbes::reset();
