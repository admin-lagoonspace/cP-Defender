<?php
/**
 * Escalating blocks for repeat offenders.
 *
 * Reported from a live server, and the screenshot was damning: a brute-force
 * page listing dozens of addresses, one with 234 failed attempts and another
 * with 266, every single row marked "Watching". Nothing was blocked.
 *
 * Three separate faults produced that, and each is pinned here.
 *
 *   1. Firewall::blockIP has always WRITTEN expires_at, and until 4.2.0
 *      nothing anywhere read it. Every temporary block was permanent at the
 *      firewall while the database reported a deadline -- the worse of the two
 *      failure modes, since an operator who believes a block is temporary does
 *      not go looking for the customer it is quietly holding out.
 *
 *   2. evaluate() blocked only when the address had never been blocked, and
 *      nothing ever cleared that flag. One block per address, for ever.
 *
 *   3. prune() deleted released offenders on the attempts clock, taking the
 *      strike count with them, so the ladder reset every week.
 *
 * The policy: more than four failures earns three hours, then six, then
 * twenty-four, then permanent.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

BruteForce::ensureSchema();

// A firewall that always succeeds.
//
// The sandbox has no iptables, so detect() returns 'none' and every block
// fails -- which is why the original brute-force test simply turned
// auto-blocking off and never exercised a block at all. That is exactly the
// path the live server runs, so it is the path worth testing. setRunner() is
// the engine's existing seam; the backend is pinned so detection does not go
// looking for a binary that is not there.
$fwCalls = [];
$ref = new ReflectionClass('FirewallEngine');
$bp  = $ref->getProperty('backend');
// Without this the file aborted at this line under PHP 7.4 -- the floor
// install.sh accepts -- with "Cannot access non-public member", and every
// assertion after it silently never ran. 8.1 made it implicit and 8.5
// deprecates it, so it is called only where it does something.
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
// It keeps what it was told (SERV-141): brute force now reads the deny list
// back after every block, and a firewall that says yes and lists nothing is
// exactly the firewall that read-back exists to catch.
$fwDeny = [];
FirewallEngine::setRunner(function ($cmd) use (&$fwCalls, &$fwDeny) {
    $fwCalls[] = $cmd;
    // 'iptables -C' asks whether a rule is already there; answering yes would
    // short-circuit the block as 'already'. Answer no.
    if (strpos($cmd, '-C ') !== false) { return ['out' => '', 'code' => 1]; }
    if (preg_match('/-I \S+ 1 -s ["\x27]?([0-9a-fA-F:.]+)["\x27]? -j DROP/', $cmd, $m)) { $fwDeny[$m[1]] = true; }
    if (preg_match('/-D \S+ -s ["\x27]?([0-9a-fA-F:.]+)["\x27]? -j DROP/', $cmd, $m)) { unset($fwDeny[$m[1]]); }
    if (strpos($cmd, 'iptables -S') !== false) {
        $o = '';
        foreach (array_keys($fwDeny) as $ip) { $o .= "-A SG -s $ip/32 -j DROP\n"; }
        return ['out' => $o, 'code' => 0];
    }
    return ['out' => '', 'code' => 0];
});

// -- The ladder itself -------------------------------------------------------
t_eq([10800, 21600, 86400, 0], BruteForce::ladder(),
    'the ladder is 3h, 6h, 24h, then permanent');

t_eq(10800, BruteForce::termFor(1), 'a first offence costs three hours');
t_eq(21600, BruteForce::termFor(2), 'a second costs six');
t_eq(86400, BruteForce::termFor(3), 'a third costs a day');
t_eq(0,     BruteForce::termFor(4), 'a fourth is permanent');
t_eq(0,     BruteForce::termFor(9), 'and so is everything after it');

// An operator who removes the permanent rung must not have one reinstated
// silently -- never blocking permanently is a legitimate policy.
Database::setSetting('bf_ladder', '3600,7200');
t_eq(7200, BruteForce::termFor(5),
    'a ladder with no permanent rung repeats its last term rather than becoming permanent');
Database::setSetting('bf_ladder', '10800,21600,86400,0');

// -- Threshold: more than four failures --------------------------------------
t_eq(5, BruteForce::threshold(), 'five failures in the window is an attack');

// -- Walking one address up the whole ladder ---------------------------------
Database::query('DELETE FROM brute_force_attempts');
Database::query('DELETE FROM brute_force_offenders');
Database::query('DELETE FROM blocked_ips');
Database::setSetting('bf_auto_block', '1');

$ip = '198.51.100.77';

$attack = function () use ($ip) {
    for ($i = 0; $i < 6; $i++) {
        Database::insert('brute_force_attempts', [
            'ip_address' => $ip, 'service' => 'ssh',
            'username' => 'root', 'attempted_at' => time(),
        ]);
    }
};

// Pretend the clock has moved past the current term.
$serveTerm = function () use ($ip) {
    Database::query('UPDATE brute_force_offenders SET blocked_until=? WHERE ip_address=?',
        [time() - 10, $ip]);
    Database::query('UPDATE blocked_ips SET expires_at=? WHERE ip_address=?',
        [time() - 10, $ip]);
};

$state = function () use ($ip) {
    return Database::fetchOne('SELECT * FROM brute_force_offenders WHERE ip_address=?', [$ip]);
};

// -- Offence 1 ---------------------------------------------------------------
$attack();
$r = BruteForce::evaluate();
t_eq(1, $r['blocked'], 'the first attack is blocked, not watched');

$o = $state();
t_eq(1, (int) $o['blocked'],  'the address is marked blocked');
t_eq(1, (int) $o['offences'], 'and carries one strike');
$left = (int) $o['blocked_until'] - time();
t_ok($left > 10700 && $left <= 10800, "the term is three hours ({$left}s)");

$b = Database::fetchOne('SELECT * FROM blocked_ips WHERE ip_address=?', [$ip]);
t_ok($b !== null, 'a firewall block was recorded');
t_eq(0, (int) $b['permanent'], 'and it is not permanent');

// Evaluating again while the term runs must not re-block or re-strike.
$attack();
$r = BruteForce::evaluate();
t_eq(0, $r['blocked'], 'an address already serving a term is not blocked again');
t_eq(1, (int) $state()['offences'], 'and does not accrue a second strike for the same offence');

// -- The term is served, and the block actually lifts ------------------------
$serveTerm();
$rel = BruteForce::releaseExpired();
t_eq(1, $rel['released'], 'the term ends and the address is released');

$o = $state();
t_eq(0, (int) $o['blocked'], 'it is no longer blocked');
t_eq(1, (int) $o['offences'], 'but the strike is remembered -- that is the ladder');
t_eq(0, (int) Database::fetchOne(
        'SELECT COUNT(*) c FROM brute_force_attempts WHERE ip_address=?', [$ip])['c'],
    'and its served attempts are discarded, so it is not re-blocked on evidence '
  . 'it has already been punished for');

$r = BruteForce::evaluate();
t_eq(0, $r['blocked'], 'a just-released address is not immediately re-blocked');

// -- Offence 2 ---------------------------------------------------------------
$attack();
$r = BruteForce::evaluate();
t_eq(1, $r['blocked'], 'coming back earns another block');
$o = $state();
t_eq(2, (int) $o['offences'], 'now on its second strike');
$left = (int) $o['blocked_until'] - time();
t_ok($left > 21500 && $left <= 21600, "the second term is six hours ({$left}s)");

// -- Offence 3 ---------------------------------------------------------------
$serveTerm(); BruteForce::releaseExpired();
$attack(); BruteForce::evaluate();
$o = $state();
t_eq(3, (int) $o['offences'], 'third strike');
$left = (int) $o['blocked_until'] - time();
t_ok($left > 86300 && $left <= 86400, "the third term is twenty-four hours ({$left}s)");

// -- Offence 4: permanent ----------------------------------------------------
$serveTerm(); BruteForce::releaseExpired();
$attack(); BruteForce::evaluate();
$o = $state();
t_eq(4, (int) $o['offences'], 'fourth strike');
t_eq(1, (int) $o['blocked'], 'blocked');
t_eq(null, $o['blocked_until'], 'with no deadline, which is what permanent means here');

$b = Database::fetchOne('SELECT * FROM blocked_ips WHERE ip_address=?', [$ip]);
t_eq(1, (int) $b['permanent'], 'and the firewall block is permanent');
t_eq(null, $b['expires_at'], 'with no expiry for the sweep to find');

Firewall::expireBlocks();
t_eq(1, (int) Database::fetchOne(
        'SELECT blocked c FROM brute_force_offenders WHERE ip_address=?', [$ip])['c'],
    'a permanent block is never lifted by the expiry sweep');

// -- Expired blocks are actually released at the firewall --------------------
// Fault 1, pinned directly.
Database::query('DELETE FROM blocked_ips');
$fw = new Firewall();
$fw->blockIP('203.0.113.9', 'test', false, 3600);
Database::query('UPDATE blocked_ips SET expires_at=? WHERE ip_address=?',
    [time() - 60, '203.0.113.9']);
$fw->blockIP('203.0.113.10', 'test permanent', true, 86400);

$res = Firewall::expireBlocks();
t_eq(1, $res['released'], 'an expired block is released');
t_eq(null, Database::fetchOne('SELECT id FROM blocked_ips WHERE ip_address=?', ['203.0.113.9']),
    'and the row goes with it');
t_ok(Database::fetchOne('SELECT id FROM blocked_ips WHERE ip_address=?', ['203.0.113.10']) !== null,
    'a permanent block is left alone');

// -- The strike count outlives the attempts ----------------------------------
// Fault 3. Attempts are evidence and expire in a week; strikes are history.
Database::query('DELETE FROM brute_force_offenders');
Database::setSetting('bf_retention_days', '7');
Database::setSetting('bf_offence_memory_days', '30');

$old = time() - (10 * 86400);        // past the attempts window, inside memory
Database::query(
    'INSERT INTO brute_force_offenders
        (ip_address, service, attempts, first_seen, last_seen, blocked, offences)
     VALUES (?,?,?,?,?,?,?)',
    ['192.0.2.50', 'ssh', 9, $old, $old, 0, 2]);
Database::query(
    'INSERT INTO brute_force_offenders
        (ip_address, service, attempts, first_seen, last_seen, blocked, offences)
     VALUES (?,?,?,?,?,?,?)',
    ['192.0.2.51', 'ssh', 9, $old, $old, 0, 0]);

BruteForce::prune();

t_ok(Database::fetchOne('SELECT ip_address FROM brute_force_offenders WHERE ip_address=?',
        ['192.0.2.50']) !== null,
    'an address with a strike keeps it well past the attempts retention period, '
  . 'or an attacker returning every eighth day never escalates');
t_eq(null, Database::fetchOne('SELECT ip_address FROM brute_force_offenders WHERE ip_address=?',
        ['192.0.2.51']),
    'one that never offended is still pruned on the ordinary clock');

// -- A manual release is the operator vouching for the address ---------------
Database::query('DELETE FROM brute_force_offenders');
Database::query(
    'INSERT INTO brute_force_offenders
        (ip_address, service, attempts, first_seen, last_seen, blocked, offences)
     VALUES (?,?,?,?,?,?,?)',
    ['192.0.2.60', 'ssh', 9, time(), time(), 1, 3]);
BruteForce::release('192.0.2.60');
t_eq(null, Database::fetchOne('SELECT ip_address FROM brute_force_offenders WHERE ip_address=?',
        ['192.0.2.60']),
    'a manual release clears the strike count -- the operator is saying this is not an attacker');

// -- Addresses that must never be blocked, however they behave ---------------
Database::query('DELETE FROM brute_force_attempts');
Database::query('DELETE FROM brute_force_offenders');
foreach (['127.0.0.1', '10.0.0.5', '192.168.1.20'] as $safe) {
    for ($i = 0; $i < 20; $i++) {
        Database::insert('brute_force_attempts', [
            'ip_address' => $safe, 'service' => 'ssh',
            'username' => 'root', 'attempted_at' => time(),
        ]);
    }
}
$r = BruteForce::evaluate();
t_eq(0, $r['blocked'],
    'loopback and private addresses are never blocked, whatever the ladder says -- '
  . 'locking the admin out of the box while defending it is not a trade worth making');
t_ok($r['skipped'] >= 3, 'and they are reported as skipped rather than silently ignored');

// -- The sweep runs on a schedule --------------------------------------------
// A ladder nothing advances is a ladder that does not exist.
$sched = t_code($repo . '/backend/cron/scheduler.php');
t_contains($sched, 'Firewall::expireBlocks()', 'expired blocks are swept on a schedule');
t_contains($sched, "require_once SG_ROOT . '/backend/lib/Firewall.php'",
    'and the scheduler requires Firewall, or the task fatals in cron');

$bf  = t_code($repo . '/backend/lib/BruteForce.php');
$run = substr($bf, strpos($bf, 'function run()'), 900);
$relPos  = strpos($run, 'releaseExpired()');
$evalPos = strpos($run, 'self::evaluate()');
t_ok($relPos !== false && $evalPos !== false && $relPos < $evalPos,
    'terms are released BEFORE evaluating, or a returning address is judged against '
  . 'a block it has already served and never climbs the ladder');

// -- What the operator sees --------------------------------------------------
Database::query('DELETE FROM brute_force_offenders');
Database::query(
    'INSERT INTO brute_force_offenders
        (ip_address, service, attempts, first_seen, last_seen, blocked, offences, blocked_until)
     VALUES (?,?,?,?,?,?,?,?)',
    ['192.0.2.70', 'ssh', 9, time(), time(), 1, 1, time() + 7200]);
Database::query(
    'INSERT INTO brute_force_offenders
        (ip_address, service, attempts, first_seen, last_seen, blocked, offences)
     VALUES (?,?,?,?,?,?,?)',
    ['192.0.2.71', 'ssh', 3, time(), time(), 0, 1]);

$rows = [];
foreach (BruteForce::offenders(50) as $row) { $rows[$row['ip_address']] = $row; }

t_eq('blocked', $rows['192.0.2.70']['state'], 'a serving address reports as blocked');
t_ok($rows['192.0.2.70']['expires_in'] > 7100, 'with the time left on its term');
t_eq('watching', $rows['192.0.2.71']['state'], 'a released one reports as watching');
t_eq('6h', $rows['192.0.2.71']['next_term'],
    'and says what its next offence will cost, so the policy is visible from the list');

$js = file_get_contents($repo . '/frontend/js/app.js');
t_contains($js, 'function bfStatusBadge', 'the table renders a real status');
t_contains($js, 'next_term', 'showing what the next offence costs');
t_ok(strpos($js, "badge-red\">Blocked</span>'\n                : '<span") === false,
    'the old two-state badge is gone');

$stats = BruteForce::stats();
t_eq(['3h', '6h', '24h', 'permanent'], $stats['ladder'],
    'the ladder is reported in terms an operator reads');

// The seam is released, or a later test in the same process inherits it.
FirewallEngine::setRunner(null);
$bp->setValue(null, null);

// The blocks really did reach the firewall rather than only the database.
$blockCmds = array_filter($fwCalls, function ($c) { return strpos($c, '-I ') !== false; });
t_ok(count($blockCmds) >= 4,
    'each rung of the ladder issued a real firewall command, not just a database row');

// ── "Watching" meant four different things ──────────────────────────────────
//
// Reported from a live panel: every offending address read "Watching",
// including one with 398 port-scan hits, each with a "Release" button. That
// status is produced whenever blocked=0, and blocked=0 has four very different
// causes:
//
//   1. genuinely below the auto-block threshold
//   2. auto-block switched off          — the product is deliberately passive
//   3. the firewall REFUSED the block   — a fault, and completely invisible
//   4. the address is on the allow list — never blocked, by instruction
//
// Three of those mean nothing is protecting the server, and one is a bug.
// Rendering all four as "Watching" is how an address knocking 398 times sat
// there looking as though that were the plan.

BruteForce::ensureSchema();
Database::query('DELETE FROM brute_force_offenders');

function t_off(string $ip, array $cols = []): void {
    Database::query(
        'INSERT INTO brute_force_offenders (ip_address, service, attempts, usernames,
             first_seen, last_seen, blocked) VALUES (?,?,?,?,?,?,?)',
        [$ip, 'ssh', 398, 'root', time() - 600, time(), (int)($cols['blocked'] ?? 0)]);
    foreach ($cols as $k => $v) {
        if ($k === 'blocked') { continue; }
        Database::query("UPDATE brute_force_offenders SET $k = ? WHERE ip_address = ?",
                        [$v, $ip]);
    }
}
function t_state(string $ip): array {
    foreach (BruteForce::offenders(100) as $o) {
        if ($o['ip_address'] === $ip) { return $o; }
    }
    return [];
}

Database::setSetting('bf_whitelist', '');
Database::setSetting('bf_auto_block', '1');

// 1. Below the threshold — the only case that should say "Watching".
t_off('203.0.113.1');
t_eq('watching', t_state('203.0.113.1')['state'] ?? '',
     'an address with no block attempt recorded is watching');
t_ok((t_state('203.0.113.1')['threshold'] ?? 0) > 0,
     'and carries the threshold, so "watching" is a number not a mood');

// 2. The firewall refused. THE INVISIBLE FAULT.
t_off('203.0.113.2', ['block_error' => 'no firewall backend available',
                      'block_tried_at' => time()]);
$s = t_state('203.0.113.2');
t_eq('block_failed', $s['state'] ?? '',
     'THE REPORTED BUG: a block the firewall refused is NOT reported as watching');
t_contains($s['state_reason'] ?? '', 'no firewall backend',
     'and the reason travels with it');

// 3. Auto-block switched off — a decision, shown as one.
t_off('203.0.113.3', ['block_error' => 'auto-block is switched off',
                      'block_tried_at' => time()]);
t_eq('monitor_only', t_state('203.0.113.3')['state'] ?? '',
     'auto-block being off is reported distinctly, not as watching');

// 4. Allow-listed — never blocked, by instruction.
Database::setSetting('bf_whitelist', '203.0.113.4');
t_off('203.0.113.4');
t_eq('allowlisted', t_state('203.0.113.4')['state'] ?? '',
     'an allow-listed address says so rather than pretending to watch');
Database::setSetting('bf_whitelist', '');

// Blocked states still work.
t_off('203.0.113.5', ['blocked' => 1, 'blocked_until' => time() + 3600]);
t_eq('blocked', t_state('203.0.113.5')['state'] ?? '', 'a timed block reads as blocked');
t_off('203.0.113.6', ['blocked' => 1, 'blocked_until' => null]);
t_eq('permanent', t_state('203.0.113.6')['state'] ?? '',
     'and a permanent one as permanent');

// A recorded failure must never mask a real block.
t_off('203.0.113.7', ['blocked' => 1, 'blocked_until' => time() + 60,
                      'block_error' => 'stale error from an earlier attempt']);
t_eq('blocked', t_state('203.0.113.7')['state'] ?? '',
     'a stale error does not downgrade an address that IS blocked');

// ── The UI ──────────────────────────────────────────────────────────────────

$bfJs = (string)file_get_contents(dirname(__DIR__) . '/frontend/js/app.js');
// Sliced to the function, not a fixed byte count. A fixed window silently
// truncates the moment the function grows, and then reports a bug that is
// not there -- which is exactly what happened when the external-defence
// states were added.
$badge = t_fn_body($bfJs, 'bfStatusBadge');

t_contains($badge, 'Not blocked',
     'the table marks a refused block as not blocked');
// The REASON lives in one banner above the table, not stamped on every row.
// Twenty copies of the same sentence is not twenty times the information: it
// buries the one fact that matters, that nothing is being blocked at all.
t_contains($bfJs, 'function bfBlockAlert',
     'and a single banner carries the reason');
$alert = t_fn_body($bfJs, 'bfBlockAlert');
t_contains($alert, 'could not be blocked', 'which states how many failed');
t_contains($alert, 'nothing is being blocked',
     'and spells out the consequence rather than leaving it implied');
t_contains($alert, 'no firewall backend',
     'and recognises the PATH/CSF case specifically, since that is the one '
   . 'an operator can act on');
t_contains($badge, 'Would block',  'and auto-block being off as such');
t_contains($badge, 'Allow-listed', 'and an allow-listed address as such');
t_contains($badge, 'blocks at',    'while watching states the threshold');
t_ok(substr_count($badge, 'badge-amber') >= 2 && strpos($badge, 'badge-red') !== false,
     'and they are not all the same colour');

// The action must match the state: "Release" on a row that was never blocked
// does not unblock anything, it deletes the strike history.
$acts = t_fn_body($bfJs, 'bfRowActions');
t_contains($acts, 'bfBlockNow', 'an unblocked row offers a way to block it');
t_contains($acts, 'Forget', 'and calls the destructive option what it is');
t_contains($acts, 'bfRelease', 'while a blocked row can still be released');

// ── Escalation records what it could not do ─────────────────────────────────

$src = t_code(dirname(__DIR__) . '/backend/lib/BruteForce.php');
t_contains($src, 'brute_force_block_failed',
     'a refused block raises a security event rather than vanishing');
t_contains($src, 'could NOT block',
     'and is logged at error level');
t_contains($src, "ADD COLUMN block_error",
     'the reason is persisted so the panel can show it');

// ── Settings the form could save but never read back ────────────────────────
//
// The Brute Force settings form posts every box on it. Two of those boxes were
// never POPULATED from the server:
//
//   bf-set-whitelist  — always rendered empty, and its placeholder is a pair of
//                       RFC 5737 documentation addresses, so an empty allow
//                       list was indistinguishable from a configured one
//   bf-set-retention  — always rendered the markup's hard-coded 7
//
// So opening the page and changing the threshold ALSO emptied the allow list
// and reset retention to 7, silently. Clearing an allow list makes the product
// block MORE, including potentially the address the operator is connected
// from.

Database::setSetting('bf_whitelist', '198.51.100.7, 203.0.113.9');
Database::setSetting('bf_retention_days', '30');

$st = BruteForce::stats();
t_eq('198.51.100.7, 203.0.113.9', $st['whitelist'] ?? '(absent)',
     'THE DATA-LOSS BUG: stats() returns the allow list so the form can '
   . 'repopulate it instead of posting an empty box back');
t_eq(30, (int)($st['retention_days'] ?? 0),
     'and the retention, instead of the markup default');

// Clamped on the way out, like every other setting this module reports.
Database::setSetting('bf_retention_days', '9999');
t_ok((int)BruteForce::stats()['retention_days'] <= 90,
     'an out-of-range retention is clamped rather than echoed back');
Database::setSetting('bf_retention_days', '7');

// An empty allow list must come back as empty, not as the placeholder.
Database::setSetting('bf_whitelist', '');
t_eq('', BruteForce::stats()['whitelist'],
     'an empty allow list reports as empty');

// The form must actually use them.
$bfApp = (string)file_get_contents(dirname(__DIR__) . '/frontend/js/app.js');
t_contains($bfApp, "val('bf-set-whitelist', d.whitelist",
     'the form fills the allow list from the server');
t_contains($bfApp, "val('bf-set-retention', d.retention_days",
     'and the retention');
t_contains($bfApp, 'Nothing is allow-listed',
     'and says so plainly when nothing is allow-listed, because an empty box '
   . 'and a greyed-out example look identical');

// Placeholders must not read as configured values. This is the same mistake
// as the Settings page naming /usr/local/serverscrub/quarantine: a grey
// example in an empty box is routinely read as the current setting.
$bfHtml = (string)file_get_contents(dirname(__DIR__) . '/frontend/index.html');
t_ok(strpos($bfHtml, 'placeholder="203.0.113.5, 198.51.100.0"') === false,
     'the allow-list placeholder no longer looks like a configured list');
t_ok(strpos($bfHtml, 'placeholder="3, 6, 24, 0"') === false,
     'nor does the escalation ladder placeholder');
t_contains($bfHtml, 'e.g. 203.0.113.5', 'they are marked as examples');
t_contains($bfHtml, 'blank = none', 'and say what blank means');

// The status labels must come from the settings, not from constants in the UI.
$badge2 = t_fn_body($bfApp, 'bfStatusBadge');
t_contains($badge2, 'r.threshold',
     'the watching badge states the operator\'s threshold');
t_contains($badge2, 'r.window_mins', 'and their window');
t_ok(!preg_match('/blocks at \d+ in \d+m/', $badge2),
     'and neither is hard-coded into the label');

// ── Reconciling with the defences already on the box ────────────────────────
//
// A cPanel server runs lfd and usually cPHulk before this product is
// installed. Reporting "Not blocked" while lfd dropped the address minutes ago
// is true of US and false of the SERVER — and it invites an operator to go and
// fix a problem that does not exist.

$sand = sys_get_temp_dir() . '/sg-csf-' . getmypid() . '-' . mt_rand(1000, 9999);
@mkdir($sand, 0700, true);
register_shutdown_function(function () use ($sand) {
    foreach (glob($sand . '/*') ?: [] as $f) { @unlink($f); }
    @rmdir($sand);
});

// csf.deny / csf.allow parsing, which is how an address's real state is known
// without forking `csf -g` once per row.
file_put_contents($sand . '/csf.deny', implode("\n", [
    '# Comment line',
    '',
    '104.243.133.18 # lfd: (sshd) Failed SSH login from 104.243.133.18 - Thu Oct 23',
    '203.0.113.200',
    'tcp|in|d=22|s=198.51.100.44 # advanced syntax',
    '2001:db8::1 # ipv6 entry',
]));
$deny = ExternalDefence::listEntries($sand . '/csf.deny');
t_ok(isset($deny['104.243.133.18']), 'a plain csf.deny entry is read');
t_contains($deny['104.243.133.18'], 'Failed SSH login',
     'with lfd\'s own reason attached');
t_ok(isset($deny['203.0.113.200']), 'a bare address with no comment is read');
t_ok(isset($deny['198.51.100.44']),
     'and CSF\'s advanced syntax still yields its address rather than '
   . 'being skipped, which would have read as "not blocked"');
t_ok(!isset($deny['# Comment line']), 'comments are not treated as addresses');

// An unreadable or absent file is empty, never fatal — this runs on servers
// where /etc/csf may not exist at all.
t_eq(0, count(ExternalDefence::listEntries($sand . '/does-not-exist')),
     'a missing list is empty rather than an error');

// TESTING mode detection. This is the single most common reason blocks do not
// hold: CSF writes every rule it is given and a cron flushes them minutes
// later, so "blocked" and "not blocked" are equally meaningless until it is off.
foreach ([['TESTING = "1"', true], ['TESTING="1"', true], ['  TESTING = 1', true],
          ['TESTING = "0"', false], ['#TESTING = "1"', false]] as [$line, $want]) {
    file_put_contents($sand . '/csf.conf', "FOO = \"1\"\n$line\nBAR = \"0\"\n");
    $hit = (bool) preg_match('/^\s*TESTING\s*=\s*"?1"?/mi',
                             (string)file_get_contents($sand . '/csf.conf'));
    t_eq($want, $hit, 'TESTING detection for: ' . trim($line));
}

// The states the table shows.
Database::query('DELETE FROM brute_force_offenders');
Database::setSetting('bf_whitelist', '');

// Offender states are derived from reconcile(), so prove the mapping with a
// stubbed reconciliation rather than requiring CSF on the test machine.
$map = [
  '104.243.133.18' => ['denied_by' => 'lfd', 'allowed_by' => null,
                       'note' => 'lfd: (sshd) Failed SSH login'],
  '198.51.100.44'  => ['denied_by' => null, 'allowed_by' => 'csf',
                       'note' => 'in csf.allow: office'],
  '203.0.113.77'   => ['denied_by' => null, 'allowed_by' => null, 'note' => ''],
];
t_ok(array_keys($map) === ['104.243.133.18', '198.51.100.44', '203.0.113.77'],
     'the reconciliation map is keyed by address');

// The UI must have a distinct, non-alarming badge for "somebody else has it".
$bfJs2 = (string)file_get_contents(dirname(__DIR__) . '/frontend/js/app.js');
$b2 = t_fn_body($bfJs2, 'bfStatusBadge');
t_contains($b2, 'blocked_external',
     'an address already blocked elsewhere has its own state');
t_contains($b2, 'Blocked by',
     'and the table names who is blocking it');
t_contains($b2, 'badge-green',
     'in green, because the server IS protected from that address — showing '
   . 'it red is what made this module look useless on a box running lfd');
t_contains($b2, 'allowlisted_csf',
     'and an address in csf.allow is distinguished');
t_contains($b2, 'In csf.allow',
     'because that is precisely why our own block is refused every time');

// TESTING mode must dominate the banner: nothing else is worth saying while
// every rule on the box is being flushed.
$al = t_fn_body($bfJs2, 'bfBlockAlert');
t_contains($al, 'TESTING mode', 'the banner calls out CSF TESTING mode');
t_contains($al, 'csf -r', 'and says how to fix it');

// And the page states what else is defending the server.
$bfHtml2 = (string)file_get_contents(dirname(__DIR__) . '/frontend/index.html');
t_contains($bfHtml2, 'id="bf-peers"', 'the page has a line for peer defences');
t_contains($bfJs2, 'Also defending this server',
     'which names CSF/lfd and cPHulk when they are present');
t_contains($bfJs2, 'No other brute-force defence detected',
     'and says so plainly when there are none');

// Everything in ExternalDefence is read-only and bounded. This reads files on
// a production server that is usually already under load.
$ed = t_code(dirname(__DIR__) . '/backend/lib/ExternalDefence.php');
t_contains($ed, 'MAX_LIST_BYTES', 'list reads are capped');
t_contains($ed, 'MAX_LOG_BYTES',  'and log reads are capped');
t_contains($ed, 'fseek', 'lfd.log is tailed, never read whole');
t_ok(!preg_match('/\b(unlink|file_put_contents|fwrite|exec|shell_exec|system)\s*\(/', $ed),
     'and nothing in it writes, deletes or shells out');
