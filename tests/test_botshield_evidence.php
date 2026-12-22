<?php
/**
 * 21 Dec 2026: Bot Shield ran every hour and firewalled an address off every
 * site and port for 24 hours on ONE matching log line. No allow list, no
 * administrator, no signed-in editor was spared; the Settings switch was read
 * by nothing; the scheduler log said "0 blocked" whatever happened. A replay
 * of one production day named 208 addresses: 138 were SEO crawlers reading
 * pages, one of them for a single robots.txt, and 67 could not be explained
 * from the report, because log lines of any age counted.
 */
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/BotShield.php';

/** The real decision and the real blockBot(); only the firewall itself is a stand-in. */
class FakeFw extends Firewall
{
    public static $calls = [];
    public function blockIP(string $ip, string $reason = '', bool $permanent = false, int $ttl = 86400, bool $force = false, string $source = 'manual'): array
    {
        self::$calls[$ip] = ['ttl' => $ttl, 'reason' => $reason];
        Database::query('DELETE FROM blocked_ips WHERE ip_address = ?', [$ip]);
        Database::insert('blocked_ips', ['ip_address' => $ip, 'reason' => $reason, 'permanent' => 0, 'blocked_at' => time(), 'expires_at' => time() + $ttl, 'source' => $source]);
        return ['success' => true];
    }
}
class TestBot extends BotShield
{
    protected function firewall(): Firewall { return new FakeFw(); }
    // tail(1) does not exist on a Windows workstation.
    protected function tailFile(string $path, int $lines): array
    {
        return PHP_OS_FAMILY === 'Windows' ? array_slice(file($path, FILE_IGNORE_NEW_LINES) ?: [], -$lines) : parent::tailFile($path, $lines);
    }
}

$box = str_replace('\\', '/', sys_get_temp_dir()) . '/sg-bse-' . getmypid() . '-' . bin2hex(random_bytes(3));
$apache = "$box/usr/local/apache/domlogs"; $nginx = "$box/var/log/nginx/domains"; $main = "$box/access_log";
@mkdir($apache, 0755, true); @mkdir($nginx, 0755, true); @mkdir("$box/self", 0755, true);
register_shutdown_function(function () use ($box) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($box);
});
SiteLogs::$dirs = [$apache, $nginx]; putenv("SG_BOT_LOGS=$main");
$self = function (string $ip) use ($box) {
    file_put_contents("$box/self/mainip", $ip);
    putenv("SG_SELF_IP_FILES=fib=$box/self/none,inet6=$box/self/none,ips=$box/self/none,cpnat=$box/self/none,mainip=$box/self/mainip");
};
$self('45.10.0.24');
$bs = new TestBot();

$NIK = 'Mozilla/5.00 (Nikto/2.5.0)'; $PYR = 'python-requests/2.31'; $FF = 'Mozilla/5.0 Firefox/130';
$l = function (string $ip, string $ua, string $path = '/x', int $n = 1, int $ago = 60, string $m = 'GET', int $st = 200): string {
    $o = '';
    for ($i = 0; $i < $n; $i++) { $o .= $ip . ' - - [' . gmdate('d/M/Y:H:i:s', time() - $ago - $i) . " +0000] \"$m $path HTTP/1.1\" $st 512 \"-\" \"$ua\"\n"; }
    return $o;
};
$logs = function (array $files) use ($apache, $nginx, $main) {
    foreach (array_merge(glob("$apache/*"), glob("$nginx/*"), [$main]) as $f) { if (is_file($f)) { unlink($f); } }
    foreach ($files as $f => $t) { file_put_contents($f, $t); }
    clearstatcache();
};
$run = function (array $files, bool $fresh = true) use ($bs, $logs): array {
    $logs($files); FakeFw::$calls = [];
    if ($fresh) { Database::query('DELETE FROM bot_events'); Database::query('DELETE FROM blocked_ips'); }
    return $bs->runAnalysis();
};
foreach (['bf_whitelist', 'hf_admin_ips', 'hf_signed_in'] as $k) { Database::setSetting($k, ''); }
$A = '45.10.0.66'; $E = '45.10.0.7';

foreach (['Apache' => $apache, 'nginx' => $nginx] as $name => $d) {
    $f = "$d/shop.example-ssl_log";
    // ── Enough evidence, or none ────────────────────────────────────────────
    $r = $run([$f => $l($A, $NIK) . $l($E, $PYR, '/xmlrpc.php')]);
    t_eq([[], 0, 2], [FakeFw::$calls, $r['newly_blocked'], $r['too_few']], "$name log: ONE LINE IS NEVER A BLOCK");
    $run([$f => $l($A, $NIK, '/x', 4) . $l($E, $PYR, '/wp-login.php', 9)]);
    t_eq([], FakeFw::$calls, "$name log: nor are four from an attack tool, or nine from a script");
    $r = $run([$f => $l($A, $NIK, '/x', 5) . $l($E, $PYR, '/wp-login.php', 10)]);
    t_eq([$A => 3600, $E => 3600], array_map(function ($c) { return $c['ttl']; }, FakeFw::$calls),
         "$name log: A REAL SCANNER AND A LOGIN SCRIPT ARE STILL BLOCKED, one hour the first time");
    t_eq(2, $r['newly_blocked'], "$name log: and the count says two");

    // ── Who is never blocked ────────────────────────────────────────────────
    $mine = $l($E, $PYR, '/xmlrpc.php', 50);
    $r = $run([$f => $mine . $l($E, $FF, '/wp-admin/post.php?post=1&action=elementor') . $l($A, $NIK, '/x', 9)]);
    t_eq([$A], array_keys(FakeFw::$calls), "$name log: A SIGNED-IN EDITOR IS NOT FIREWALLED, the scanner on the same site is");
    t_contains((string) ($r['spared'][$E] ?? ''), 'signed in', "$name log: and the reason is recorded");
    $run([$f => $mine . $l($E, $FF, '/wp-admin/post.php?post=1', 1, 60, 'GET', 302)]);
    t_eq([$E], array_keys(FakeFw::$calls), "$name log: asking for wp-admin and getting a 302 excuses nobody");
    $run([$f => $l($A, $NIK, '/x', 250) . $l($A, $FF, '/wp-admin/profile.php')]);
    t_eq([$A], array_keys(FakeFw::$calls), "$name log: nor does an account on the site excuse 250 scanner requests");
    $run([$f => $l($A, $FF, '/wp-admin/profile.php'), "$d/other.example" => $l($A, $NIK, '/x', 9)]);
    t_eq([$A], array_keys(FakeFw::$calls), "$name log: nor does it excuse scanning another site");

    // ── Declared crawlers ───────────────────────────────────────────────────
    $seo = '';
    foreach (['SemrushBot/7', 'AhrefsBot/7.0', 'DotBot/1.2', 'PetalBot', 'MJ12bot/v1'] as $i => $ua) {
        $seo .= $l('45.10.1.' . ($i + 1), "Mozilla/5.0 (compatible; $ua)", $i ? '/page' : '/robots.txt', 300);
    }
    $r = $run([$f => $seo . $l($A, 'python-requests/2.31 (AhrefsBot)', '/xmlrpc.php', 12)]);
    t_eq([[$A], 5], [array_keys(FakeFw::$calls), $r['crawlers']], "$name log: SEO CRAWLERS ARE NOT FIREWALLED for their name, and the name does not hide an attack");
}
$f = "$nginx/shop.example-ssl_log";

// ── One request, two logs ───────────────────────────────────────────────────
$three = $l($A, $NIK, '/x', 3);
$run([$f => $three, "$apache/shop.example-ssl_log" => $three, $main => $three]);
t_eq([], FakeFw::$calls, 'three requests written to the nginx, Apache and server-wide logs are three, not nine');
$run([$f => $three, "$apache/other.example" => $three]);
t_eq([$A], array_keys(FakeFw::$calls), 'three on each of two sites are six');
$run([$main => $l($A, $NIK, '/x', 6) . $l($E, $NIK, '/x', 6) . $l($E, $FF, '/wp-admin/edit.php')]);
t_eq([$A], array_keys(FakeFw::$calls), 'the server-wide log alone (plain Linux) blocks a scanner and spares an editor');

// ── The other rails ─────────────────────────────────────────────────────────
$six = $l($E, $NIK, '/x', 6);
Database::setSetting('bf_whitelist', $E); $r = $run([$f => $six]);
t_eq([[], 'allow list'], [FakeFw::$calls, $r['spared'][$E] ?? ''], 'THE ALLOW LIST IS HONOURED');
Database::setSetting('bf_whitelist', '');
HttpFlood::rememberAdminIp($E); $r = $run([$f => $six]);
t_eq([], FakeFw::$calls, 'an administrator who used the panel today is not locked out of the server');
Database::setSetting('hf_admin_ips', '');
Database::setSetting('hf_signed_in', (string) json_encode(["$E|shop.example" => time() - 3600])); $run([$f => $six]);
t_eq([], FakeFw::$calls, 'a session HTTP flood proved earlier is remembered here too');
Database::setSetting('hf_signed_in', '');
$run([$f => $l('45.10.0.24', $NIK, '/x', 9)]);
t_eq([], FakeFw::$calls, 'the server does not block itself');
$self(''); $r = $run([$f => $six]);
t_eq([], FakeFw::$calls, 'FAIL SAFE: own addresses unreadable, nothing is blocked');
t_contains((string) ($r['spared'][$E] ?? ''), 'own addresses', 'and the reason is given');
$self('45.10.0.24');

// ── Time ────────────────────────────────────────────────────────────────────
$run([$f => $l($A, $NIK, '/x', 50, 90000)]);
t_eq([], FakeFw::$calls, 'requests older than 24 hours are not evidence (67 production entries had none newer)');
$old = $l($A, $NIK, '/x', 9);
$run([$f => $old]); $r = $run([$f => $old], false);
t_eq([[], 0, 1], [FakeFw::$calls, $r['newly_blocked'], $r['already_blocked']], 'an active block is counted as already blocked, once, not per log line');
$age = function (int $s) { Database::query('UPDATE bot_events SET timestamp = timestamp - ?', [$s]); Database::query('UPDATE blocked_ips SET expires_at = expires_at - ?', [$s]); };
$age(7200);
$run([$f => $l($A, $NIK, '/x', 50, 7300)], false);
t_eq([], FakeFw::$calls, 'after the block ends, the requests that caused it do not cause another');
$run([$f => $l($A, $NIK, '/x', 6)], false);
t_eq(86400, FakeFw::$calls[$A]['ttl'] ?? null, 'IT CAN BE BLOCKED AGAIN when it returns, now for a day');
Database::query('DELETE FROM blocked_ips');
Database::query("UPDATE bot_events SET action = 'unblocked', timestamp = strftime('%s','now')");
$run([$f => $old], false);
t_eq([], FakeFw::$calls, 'requests from before an operator\'s unblock do not undo it');
Database::query('DELETE FROM bot_events');
Database::insert('bot_events', ['ip_address' => $A, 'user_agent' => $NIK, 'threat_type' => 'scanner', 'action' => 'block', 'timestamp' => time() - 90000]);
$run([$f => $old], false);
t_eq(3600, FakeFw::$calls[$A]['ttl'] ?? null, 'a one-line block from an older version is not a first offence');

// ── Every block can be explained ────────────────────────────────────────────
$run([$f => $l($A, $NIK, '/.env', 5, 100) . $l($A, $NIK, '/wp-login.php?key=SECRET', 1, 50)]);
$why = FakeFw::$calls[$A]['reason'] ?? '';
foreach (['scanner: 6 requests', 'blocked for 1 h', 'Nikto', 'GET /.env on shop.example at ', 'GET /wp-login.php?...'] as $part) {
    t_contains($why, $part, 'the block names the requests behind it: ' . $part);
}
t_ok(strpos($why, 'SECRET') === false, 'without the query string, which can hold a reset key');
$row = Database::fetchOne("SELECT uri, method, threat_type FROM bot_events WHERE ip_address = ?", [$A]);
t_eq(['uri' => '/wp-login.php', 'method' => 'GET', 'threat_type' => 'scanner'], $row, 'the panel row has the request, and its kind stays one word');
$ev = Database::fetchOne("SELECT description FROM security_events WHERE type = 'bot_blocked' ORDER BY id DESC LIMIT 1");
t_contains((string) ($ev['description'] ?? ''), '/.env', 'and so has the security event');

// ── The switch ──────────────────────────────────────────────────────────────
Database::setSetting('bot_shield_enabled', '0');
$r = $run([$f => $old]);
t_eq([], FakeFw::$calls, 'SWITCHED OFF MEANS OFF: nothing is blocked');
t_contains((string) ($r['error'] ?? ''), 'switched off in Settings', 'and a manual analysis says why, not "0 found"');
t_eq(false, $bs->getStats()['enabled'], 'the panel is told');
Database::setSetting('bot_shield_enabled', '1');
$run([$f => $old]);
t_eq([$A], array_keys(FakeFw::$calls), 'switched on again, it works again');

// ── The scheduler log and the panel ─────────────────────────────────────────
$repo = dirname(__DIR__);
$sch = (string) file_get_contents("$repo/backend/cron/scheduler.php");
preg_match("/'botshield' => \[.*?\n    \],/s", $sch, $m); $task = $m[0] ?? '';
$r = $run([$f => $old]);
preg_match_all("/\\\$r\['(\w+)'\]/", $task, $keys);
t_ok(count($keys[1]) > 5, 'the scheduler reports each outcome');
t_eq([], array_values(array_diff(array_unique($keys[1]), array_keys($r), ['error'])), 'THE LOG SAID 0 EVERY HOUR: every count it prints is one the analysis returns');
$js = (string) file_get_contents("$repo/frontend/js/app.js");
t_contains(t_fn_body($js, 'loadBotShield'), 'Switched off in Settings: bots are not watched', 'the page says when it is off');
t_contains(t_fn_body($js, 'saveSettings'), "g('set-bot-enabled') ?", 'saving Settings on a page with no switch does not turn it off');
putenv('SG_BOT_LOGS'); putenv('SG_SELF_IP_FILES'); SiteLogs::$dirs = null;
