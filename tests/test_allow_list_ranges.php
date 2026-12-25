<?php
/**
 * SERV-202: the allow list ignored address ranges. A listed /22 protected
 * nothing.
 *
 * bf_whitelist was read as exact addresses only, by every guard that uses it
 * (sign-in, flood, scanner, Bot Shield, WordPress sign-in). The user approved
 * trusting Anthropic's crawler range 216.73.216.0/22; it was stored and shown,
 * and the flood guard still blocked the crawler 5 times on a cleaned site's
 * dead spam links, so the coordinator added its 4 addresses seen so far by
 * hand. Now ranges (IPv4 /8-/32, IPv6 /16-/128) work for every guard and for
 * Firewall::blockIP, entries are checked at save (one bad line refuses the
 * whole save, naming the line), stored normalised, and the panel says per
 * entry how many blocks it prevented in the last 7 days.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WPLoginGuard.php';

$fwCalls = [];
$ref = new ReflectionClass('FirewallEngine');
$bp  = $ref->getProperty('backend');
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
FirewallEngine::setRunner(function ($cmd) use (&$fwCalls) {
    $fwCalls[] = $cmd;
    if (strpos($cmd, '-C ') !== false) { return ['out' => '', 'code' => 1]; }
    return ['out' => '', 'code' => 0];
});

// ── Saving: every entry checked, nothing half-saved ─────────────────────────
$v = BruteForce::validateAllowList("203.0.113.5\n999.1.1.1\n10.0.0.0/33, 0.0.0.0/0\n::/0\nnot-an-address\n216.73.216.0/22");
t_eq(5, count($v['errors']), 'all five bad entries are refused: ' . json_encode($v['errors']));
foreach (['line 2: "999.1.1.1"', 'line 3: "10.0.0.0/33"', 'line 3: "0.0.0.0/0"', 'line 4: "::/0"', 'line 5: "not-an-address"'] as $want) {
    t_ok((bool) array_filter($v['errors'], function ($e) use ($want) { return strpos($e, $want) === 0; }), 'the refusal names the line and the entry: ' . $want);
}
$v = BruteForce::validateAllowList("10.0.0.5/24\n2001:DB8:1:0:0:0:0:5/48\n203.0.113.5");
t_eq([], $v['errors'], 'a range written from inside it is usable');
t_eq('10.0.0.0/24, 2001:db8:1::/48, 203.0.113.5', $v['value'], 'and is stored normalised');
t_ok((bool) array_filter($v['notes'], function ($n) { return strpos($n, 'stored as 10.0.0.0/24') !== false; }), 'with a note saying what it was stored as');

// The API refuses the whole save on one bad line.
$src = t_code($ctx['repo'] . '/backend/api/index.php');
$set = substr($src, (int) strpos($src, "case 'set':"), 4000);
t_ok(strpos($set, 'BruteForce::validateAllowList') !== false
     && strpos($set, 'validateAllowList') < strpos($set, 'Database::setSetting($k'), 'settings/set checks the allow list before storing anything');

// ── Matching ────────────────────────────────────────────────────────────────
Database::setSetting('bf_whitelist', '198.51.100.7, 216.73.216.0/22, 2001:db8:1::/48');
t_eq('216.73.216.0/22', BruteForce::allowedBy('216.73.219.10'), 'an address inside a listed /22 is covered, and the range is named');
t_ok(BruteForce::allowedBy('216.73.220.1') === null, 'the next address outside it is not');
t_eq('2001:db8:1::/48', BruteForce::allowedBy('2001:db8:1:ffff::1'), 'an IPv6 /48 covers its addresses');
t_ok(BruteForce::allowedBy('2001:db8:2::1') === null, 'and not the next /48');
t_eq('198.51.100.7', BruteForce::allowedBy('198.51.100.7'), 'an exact address still works (old lists unchanged)');
t_ok(isset(BruteForce::whitelist()['198.51.100.7']), 'whitelist() still holds the exact addresses for older callers');
t_ok(BruteForce::allowedBy('198.51.100.8') === null, 'and only that address');

// An entry stored before validation existed is skipped, the rest applies.
Database::setSetting('bf_whitelist', 'garbage, 216.73.216.0/22, 10.0.0.0/4');
t_eq('216.73.216.0/22', BruteForce::allowedBy('216.73.219.10'), 'an unusable stored entry does not break the list');
t_ok(BruteForce::allowedBy('10.1.1.1') === null, 'a stored range wider than /8 is not trusted');
$bad = array_values(array_filter(BruteForce::allowListPanel(), function ($e) { return $e['entry'] === 'garbage'; }));
t_ok($bad && strpos($bad[0]['note'], 'cannot be used') === 0, 'and the panel says which entry cannot be used');

// ── Every guard that reads the list ─────────────────────────────────────────
Database::setSetting('bf_whitelist', '216.73.216.0/22');
$fwCalls = [];
$r = (new Firewall())->blockIP('216.73.219.10', 'Manual block', false, 3600, false, 'manual');
t_ok(empty($r['success']), 'a block of an address inside a listed range is refused');
t_eq('216.73.219.10 is on the allow list (216.73.216.0/22)', $r['error'] ?? '', 'with the reason naming the range');
t_eq([], $fwCalls, 'and nothing reaches the firewall');
$r = (new Firewall())->blockIP('216.73.220.1', 'Manual block', false, 3600, false, 'manual');
t_ok(!empty($r['success']), 'an address outside it is blocked as usual');

// Sign-in guard (SSH/FTP/mail/cPanel): 50 failed sign-ins from inside the range.
BruteForce::ensureSchema(); Database::query('DELETE FROM brute_force_attempts'); Database::query('DELETE FROM brute_force_offenders'); Database::query('DELETE FROM blocked_ips');
Database::setSetting('bf_auto_block', '1');
foreach (['216.73.219.10' => 50, '216.73.220.1' => 50] as $ip => $n) {
    for ($i = 0; $i < $n; $i++) {
        Database::insert('brute_force_attempts', ['ip_address' => $ip, 'service' => 'ssh', 'username' => 'root', 'attempted_at' => time()]);
    }
}
$fwCalls = [];
BruteForce::evaluate();
$joined = implode("\n", $fwCalls);
t_ok(strpos($joined, '216.73.219.10') === false, '50 failed sign-ins from inside the range: never blocked by the sign-in guard');
t_ok(strpos($joined, '216.73.220.1') !== false, 'the same from outside it: blocked as usual');

// Flood, Bot Shield and WordPress sign-in ask HttpFlood::neverWhy().
t_eq('allow list (216.73.216.0/22)', HttpFlood::neverWhy(HttpFlood::neverBlock(), '216.73.219.10'), 'the flood guard leaves the range out');
t_ok(HttpFlood::neverWhy(HttpFlood::neverBlock(), '216.73.220.1') === null, 'and judges everyone else');
foreach (['HttpFlood.php' => "self::neverWhy(\$never, \$ip)", 'BotShield.php' => "HttpFlood::neverWhy(\$never, \$ip, true)", 'WPLoginGuard.php' => "HttpFlood::neverWhy(\$never, \$ip, true)"] as $f => $call) {
    t_ok(strpos(t_code($ctx['repo'] . '/backend/lib/' . $f), $call) !== false, "$f asks neverWhy(), so ranges count there: it read the exact-address map only");
}
t_ok(strpos(t_code($ctx['repo'] . '/backend/lib/BotShield.php'), 'isset($never[$ip])') === false
     && strpos(t_code($ctx['repo'] . '/backend/lib/WPLoginGuard.php'), 'isset($never[$ip])') === false, 'no guard is left reading the exact map alone');

// ── The panel: blocks prevented per entry, and ranges now active ────────────
$p = array_values(array_filter(BruteForce::allowListPanel(), function ($e) { return $e['entry'] === '216.73.216.0/22'; }));
t_ok($p && $p[0]['prevented_7d'] === 1, 'the panel counts the blocks the range prevented: one address, one day, whichever guards refused it (' . json_encode($p) . ')');
(new Firewall())->blockIP('216.73.219.10', 'again', false, 3600, false, 'manual');
$p2 = array_values(array_filter(BruteForce::allowListPanel(), function ($e) { return $e['entry'] === '216.73.216.0/22'; }));
t_eq($p[0]['prevented_7d'], $p2[0]['prevented_7d'], 'one per address per day, not one per attempt');
t_eq('216.73.216.0/22,2001:db8:1::/48', (string) Database::setting('bf_allow_ranges_activated', ''), 'ranges saved before the update are recorded once');
t_ok(strpos($p[0]['note'], 'now active') === 0, 'and listed as "now active"');
t_ok(Database::onceDone('serv202_allow_ranges_activated'), 'through Database::runOnce, so concurrent openers do not repeat it');

FirewallEngine::setRunner(null);
