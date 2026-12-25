<?php
/**
 * SERV-195: behind Cloudflare, attackers were never blocked, and visitor
 * "blocks" in the firewall did nothing but show as blocked.
 *
 * Shakaal, 4.42.3 findings 91 and 92 (accepted by the user):
 *   - the WordPress sign-in guard counted the Cloudflare EDGE; the firewall
 *     rightly refuses to block an edge, so the attacker was never blocked;
 *   - the flood guard and Bot Shield put the real visitor's address into the
 *     firewall. That address never connects to this server (the edge does),
 *     so the block stopped nothing, yet the panel listed it as blocked.
 * Now such a visitor is blocked at the web server (ModSecurity, from
 * CF-Connecting-IP, believed only from a Cloudflare address), and it is
 * called blocked only after Apache accepted and reloaded the list and the
 * list was read back with the address in it. The real module runs it in
 * docker/waf-visitor-block.sh.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/VisitorBlock.php';
require_once $ctx['repo'] . '/backend/lib/WPLoginGuard.php';

$cdir = $ctx['sandbox'] . '/wafconf-vb'; $idir = $ctx['sandbox'] . '/wafinc-vb';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir); WAFInstaller::setIncludeDir($idir);
$apache = ['t' => 0, 'reload' => 0, 'syntax' => true];
WAFInstaller::setRunner(function (string $c) use (&$apache) {
    if (preg_match('/ -t$/', $c)) { $apache['t']++; return $apache['syntax'] ? ['out' => 'Syntax OK', 'code' => 0] : ['out' => 'AH00526: Syntax error', 'code' => 1]; }
    if (preg_match('/graceful|restartsrv|reload/', $c)) { $apache['reload']++; return ['out' => '', 'code' => 0]; }
    return ['out' => '', 'code' => 0];
});
$fw = [];
FirewallEngine::setRunner(function ($cmd) use (&$fw) { $fw[] = $cmd; return ['out' => '', 'code' => 0]; });
$fx = $ctx['sandbox'] . '/selfip-vb'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.5\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");

$t0 = 1766000000; VisitorBlock::$now = $t0;
$edge = '104.21.83.159';                  // Cloudflare (104.16.0.0/13)
$visitor = '203.0.113.77';
$line = function (string $from, string $path = '/wp-login.php', string $xff = '') {
    return $from . ' - - [24/Dec/2026:10:00:00 +0000] "POST ' . $path . ' HTTP/1.1" 200 1234 "-" "Mozilla/5.0 (X11; Linux) Chrome/120"'
         . ($xff !== '' ? ' "' . $xff . '"' : '') . "\n";
};

// ── The rule, with the WAF set up as the product does it ─────────────────────
$r = WAFInstaller::setMode('on');
$apache['reload'] = 0;   // setMode's own reload
t_ok(!empty($r['success']), 'the WAF config is written with the visitor-block rule (' . json_encode($r['error'] ?? '') . ')');
$conf = (string) @file_get_contents($cdir . '/serverscrub-waf.conf');
$rules = (string) @file_get_contents(VisitorBlock::rulesPath());
t_ok(preg_match('#IncludeOptional \S+/serverscrub-visitor-block\*\.conf#', $conf) === 1, 'the WAF config includes the visitor rules by wildcard');
t_ok(strpos($conf, '@ipMatchFromFile') === false, 'and never names the list itself: a missing list would stop Apache loading ANY config (4.42.4 gate)');
t_contains($rules, 'id:30171,', 'the refusal rule is in the included file');
t_ok(preg_match('/SecRule REMOTE_ADDR "@ipMatch [^"]*104\.16\.0\.0\/13[^"]*" "id:30170,[^"]*chain"\s*\n\s*SecRule REQUEST_HEADERS:CF-Connecting-IP "@ipMatchFromFile /', $rules) === 1,
     'CF-Connecting-IP is read only on a connection from a Cloudflare address: anyone else could name whom we refuse');
t_ok(is_file(VisitorBlock::listPath()), 'the list file exists before the rules that read it');
t_ok(strpos($rules, 'ctl:ruleEngine=On') !== false && strpos($rules, "msg:'ServerScrub: visitor blocked at the web server") !== false,
     'refused in Detection only too, with a message the operator can find in the logs');
t_ok(strpos($conf, 'serverscrub-visitor-block*') < strpos($conf, 'id:30120,'), 'included before the scanner rules: a blocked visitor is refused first, in phase 1');

// ── Who arrives through Cloudflare ──────────────────────────────────────────
$p = HttpFlood::parseLine($line($edge, '/x', $visitor));
t_eq($visitor, $p['ip'], 'the flood guard counts the visitor Cloudflare names, not the edge');
t_eq('Cloudflare', VisitorBlock::arrivesVia($visitor), 'and remembers that this visitor arrives through Cloudflare');
$p = HttpFlood::parseLine($line('198.51.100.40', '/x', '203.0.113.99'));
t_eq('198.51.100.40', $p['ip'], 'the same header from a non-Cloudflare address is ignored: the connecting address is judged');
t_ok(VisitorBlock::arrivesVia('203.0.113.99') === null, 'and nobody is recorded as arriving through Cloudflare');
VisitorBlock::flushSeen();
t_eq('Cloudflare', VisitorBlock::arrivesVia($visitor), 'the sighting survives the run (written to the database)');

// ── A block of such a visitor ───────────────────────────────────────────────
$fw = [];
$res = (new Firewall())->blockIP($visitor, 'HTTP flood: test', false, 3600, false, 'http_flood');
t_ok(empty($res['success']) && !empty($res['queued']), 'queued for the web server, not reported as blocked before it is loaded');
t_eq([], $fw, 'and nothing is put in the firewall, where it would stop nothing and count as protection');
t_ok(Database::fetchOne('SELECT 1 AS x FROM blocked_ips WHERE ip_address = ?', [$visitor]) === null, 'no firewall row to show as blocked');
t_contains(VisitorBlock::state($visitor)['label'], 'NOT blocked yet', 'until loaded, the panel says NOT blocked');

$a = VisitorBlock::apply();
t_eq(1, $a['loaded'], 'apply() validates, reloads and reads the list back');
t_eq(1, $apache['reload'], 'one reload');
t_contains((string) file_get_contents(VisitorBlock::listPath()), $visitor . "\n", 'the visitor is in the list Apache reads');
t_eq('Cannot be firewalled: arrives through Cloudflare; blocked at the web server', VisitorBlock::state($visitor)['label'],
     'the panel says how it was blocked');
$list = (new Firewall())->getBlockedIPs(100, 0);
$row = array_values(array_filter($list, function ($r) use ($visitor) { return $r['ip_address'] === $visitor; }))[0] ?? [];
t_ok(!empty($row['webserver']) && strpos((string) $row['reason'], 'Cannot be firewalled') === 0, 'the Firewall page lists it as a web-server block, never as a firewall block');

// An edge is still never blocked, anywhere.
$res = (new Firewall())->blockIP($edge, 'x', false, 3600, false, 'http_flood');
t_ok(empty($res['success']) && !empty($res['proxy']), 'a Cloudflare edge is never blocked (unchanged)');
t_ok(VisitorBlock::state($edge) === null, 'not at the web server either');
Database::setSetting('bf_whitelist', '203.0.113.90');
VisitorBlock::sawVia('203.0.113.90', 'Cloudflare');
$res = (new Firewall())->blockIP('203.0.113.90', 'x', false, 3600, false, 'http_flood');
t_ok(empty($res['success']) && !empty($res['allowed']) && VisitorBlock::state('203.0.113.90') === null, 'the allow list applies to web-server blocks too');
Database::setSetting('bf_whitelist', '');

// ── Batched: at most one reload a minute ────────────────────────────────────
VisitorBlock::$now = $t0 + 10;
VisitorBlock::sawVia('203.0.113.78', 'Cloudflare');
(new Firewall())->blockIP('203.0.113.78', 'HTTP flood: second', false, 3600, false, 'http_flood');
$a = VisitorBlock::apply();
t_eq(1, $apache['reload'], 'a second block 10 s later does not reload Apache again');
t_eq('pending', VisitorBlock::state('203.0.113.78')['state'], 'it waits, and says why');
t_contains(VisitorBlock::state('203.0.113.78')['label'], 'NOT blocked yet', 'still not claimed');
VisitorBlock::$now = $t0 + 70;
$a = VisitorBlock::apply();
t_eq(2, $apache['reload'], 'a minute later it is loaded in one reload');
t_eq('loaded', VisitorBlock::state('203.0.113.78')['state'], 'and only then called blocked');

// ── Failure: the config test fails ──────────────────────────────────────────
VisitorBlock::$now = $t0 + 200;
$before = (string) file_get_contents(VisitorBlock::listPath());
VisitorBlock::sawVia('203.0.113.79', 'Cloudflare');
(new Firewall())->blockIP('203.0.113.79', 'Bot Shield: x', false, 3600, false, 'bot_shield');
$apache['syntax'] = false; $reloads = $apache['reload'];
$a = VisitorBlock::apply();
t_eq($before, (string) file_get_contents(VisitorBlock::listPath()), 'the previous list is put back: the web server is never left failing its config test');
t_eq($reloads, $apache['reload'], 'and Apache is not reloaded with a config it refused');
t_contains(VisitorBlock::state('203.0.113.79')['label'], 'NOT blocked: Apache refused the config', 'the block says NOT blocked, with the reason');
$alerts = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM security_events WHERE type = 'visitor_block_failed'")['c'] ?? 0);
VisitorBlock::$now = $t0 + 300; VisitorBlock::apply();
t_eq(1, $alerts, 'one alert');
t_eq($alerts, (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM security_events WHERE type = 'visitor_block_failed'")['c'] ?? 0), 'and not one per run while the reason is the same');
$apache['syntax'] = true;
VisitorBlock::$now = $t0 + 400; VisitorBlock::apply();
t_eq('loaded', VisitorBlock::state('203.0.113.79')['state'], 'retried on the next run once Apache accepts it');

// ── The WAF off: no claim ───────────────────────────────────────────────────
file_put_contents($cdir . '/serverscrub-waf.conf', str_replace('SecRuleEngine On', 'SecRuleEngine Off', $conf));
VisitorBlock::$now = $t0 + 500;
VisitorBlock::sawVia('203.0.113.80', 'Cloudflare');
(new Firewall())->blockIP('203.0.113.80', 'x', false, 3600, false, 'http_flood');
VisitorBlock::apply();
t_eq('NOT blocked: the WAF is switched off', substr(VisitorBlock::state('203.0.113.80')['label'], -36), 'with the WAF off it is NOT blocked, and says why');
file_put_contents($cdir . '/serverscrub-waf.conf', $conf);
unlink(VisitorBlock::rulesPath());
t_ok(VisitorBlock::unavailable() === '' && is_file(VisitorBlock::rulesPath()), 'a deleted rules file is written again before the next load');

// ── Expiry and Unblock ──────────────────────────────────────────────────────
VisitorBlock::$now = $t0 + 3600 + 100;     // the first two have ended
$a = VisitorBlock::apply();
t_ok(VisitorBlock::state($visitor) === null, 'an ended block is removed');
t_ok(strpos((string) file_get_contents(VisitorBlock::listPath()), $visitor . "\n") === false, 'from the list the web server reads too');
VisitorBlock::$now = $t0 + 3600 + 200;
$u = (new Firewall())->unblockIP('203.0.113.79');
t_ok(!empty($u['success']), 'the operator can Unblock it');
VisitorBlock::$now = $t0 + 3600 + 300; VisitorBlock::apply();
t_ok(strpos((string) file_get_contents(VisitorBlock::listPath()), "203.0.113.79\n") === false, 'and it leaves the web server the same way');

// ── Upgrade: firewall blocks of such visitors are not protection ────────────
Database::insert('blocked_ips', ['ip_address' => '203.0.113.81', 'reason' => 'HTTP flood: old', 'permanent' => 0,
                                 'blocked_at' => $t0, 'expires_at' => $t0 + 86400, 'source' => 'http_flood']);
Database::insert('blocked_ips', ['ip_address' => '198.51.100.81', 'reason' => 'HTTP flood: direct', 'permanent' => 0,
                                 'blocked_at' => $t0, 'expires_at' => $t0 + 86400, 'source' => 'http_flood']);
VisitorBlock::sawVia('203.0.113.81', 'Cloudflare'); VisitorBlock::flushSeen();
$fw = [];
VisitorBlock::$now = $t0 + 3600 + 400; $a = VisitorBlock::apply();
t_eq(1, $a['moved'], 'an existing firewall block of a visitor seen through Cloudflare is moved, once seen');
t_ok(Database::fetchOne('SELECT 1 AS x FROM blocked_ips WHERE ip_address = ?', ['203.0.113.81']) === null, 'no longer listed as a firewall block');
t_eq('loaded', VisitorBlock::state('203.0.113.81')['state'], 'blocked at the web server instead');
t_ok(Database::fetchOne('SELECT 1 AS x FROM blocked_ips WHERE ip_address = ?', ['198.51.100.81']) !== null, 'a firewall block of an address that connects directly is untouched');

// ── Bound: at most MAX, soonest to expire dropped first ─────────────────────
$db = Database::get(); $db->beginTransaction();
$ins = $db->prepare("INSERT INTO visitor_blocks (ip, via, reason, source, blocked_at, expires_at, state) VALUES (?, 'Cloudflare', 'bulk', 'http_flood', ?, ?, 'pending')");
for ($i = 0; $i < VisitorBlock::MAX + 5; $i++) { $ins->execute(['10.' . intdiv($i, 65536) . '.' . intdiv($i % 65536, 256) . '.' . ($i % 256), $t0, $t0 + 90000 + $i]); }
$db->commit();
VisitorBlock::$now = $t0 + 3600 + 500; $a = VisitorBlock::apply();
$n = count(array_filter(explode("\n", (string) file_get_contents(VisitorBlock::listPath()))));
t_eq(VisitorBlock::MAX, $n, 'the web server never holds more than 10,000 blocks');
t_ok($a['dropped'] >= 5, 'the excess is dropped and counted (' . $a['dropped'] . ')');
t_ok(VisitorBlock::state('10.0.0.0') === null && VisitorBlock::state('10.0.39.20') !== null, 'the ones expiring soonest go first');

// ── The sign-in guard counts the visitor, not the edge ──────────────────────
$src = t_code($ctx['repo'] . '/backend/lib/WPLoginGuard.php');
t_ok(strpos($src, "ProxyRanges::nameFor(\$r['ip']) === 'Cloudflare'") !== false && strpos($src, "\$r['ip'] = \$real; VisitorBlock::sawVia(\$real, 'Cloudflare');") !== false,
     'WordPress sign-in tries through Cloudflare are counted by visitor: counted by edge, the attacker was never blocked');

WAFInstaller::setRunner(null); FirewallEngine::setRunner(null);
