<?php
/**
 * SERV-141: control-panel sign-ins on a plain-Linux server are protected like
 * cPanel's.
 *
 * Before 4.43.0 a server without cPanel had nothing blocking panel guesses.
 * Our own standalone panel slowed a guesser to one try a minute (SignInLimit,
 * 4.41.1) and never blocked it, so a bot could keep trying for ever. Webmin on
 * port 10000 was not read at all. On a cPanel server the same attack is
 * counted from login_log and blocked at the firewall.
 *
 * Pinned here:
 *   - our panel's failures and Webmin's feed the brute-force engine: same
 *     threshold, same firewall block, same list;
 *   - a panel log is read from the end on first sight, so history is not
 *     stamped as an attack from the last minute;
 *   - this server's addresses, the allow list, a live panel session and any
 *     address the owner signed in from are never blocked -- the shared-
 *     address case, where the owner and a bot are behind one carrier address;
 *   - a block is confirmed by reading the firewall's deny list back, and is
 *     "NOT blocked" otherwise;
 *   - a missing log or a changed format is "not watched", never "no attacks";
 *   - at most N blocks an hour, then report only; at most N bytes a run.
 *
 * IPv4 addresses are from the RFC 5737 documentation ranges. The IPv6 one is
 * made up: PHP 8.2 treats 2001:db8::/32 as reserved and skips it before any
 * of this is reached.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

BruteForce::ensureSchema();
Database::get()->exec('CREATE TABLE IF NOT EXISTS signin_limits (who TEXT PRIMARY KEY, fails INTEGER, last INTEGER, until INTEGER)');

// A firewall that keeps what it is told, and can be made to lie.
$ref = new ReflectionClass('FirewallEngine');
$bp  = $ref->getProperty('backend');
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
$deny = [];
$lie  = false;          // accept every block and keep none of them
$fwCalls = [];
FirewallEngine::setRunner(function ($cmd) use (&$deny, &$lie, &$fwCalls) {
    $fwCalls[] = $cmd;
    if (strpos($cmd, '-C ') !== false) { return ['out' => '', 'code' => 1]; }
    if (!$lie && preg_match('/-I \S+ 1 -s ["\x27]?([0-9a-fA-F:.]+)["\x27]? -j DROP/', $cmd, $m)) { $deny[$m[1]] = true; }
    if (strpos($cmd, 'iptables -S') !== false) {
        $o = '';
        foreach (array_keys($deny) as $ip) { $o .= "-A SERVERSCRUB -s $ip/32 -j DROP\n"; }
        return ['out' => $o, 'code' => 0];
    }
    return ['out' => '', 'code' => 0];
});

BruteForce::$serverIps = ['127.0.0.1', '::1', '192.0.2.250'];   // the "public" address of this box
$reset = function () use (&$deny, &$lie, &$fwCalls) {
    foreach (['brute_force_attempts', 'brute_force_offenders', 'blocked_ips', 'signin_limits'] as $t) {
        Database::query("DELETE FROM $t");
    }
    Database::query("DELETE FROM settings WHERE key LIKE 'bf_%' OR key = 'hf_admin_ips'");
    Database::setSetting('bf_auto_block', '1');
    $deny = []; $lie = false; $fwCalls = [];
};
$off = function (string $ip): ?array {
    foreach (BruteForce::offenders(500) as $r) { if ($r['ip_address'] === $ip) { return $r; } }
    return null;
};

// ── A Webmin server ─────────────────────────────────────────────────────────
$root = $sandbox . '/fakeroot';
@mkdir($root . '/etc/webmin', 0700, true);
@mkdir($root . '/var/webmin', 0700, true);
file_put_contents($root . '/etc/webmin/miniserv.conf', "port=10000\nlog=1\nsession=1\nlogfile=/var/webmin/miniserv.log\n");
$wlog = $root . '/var/webmin/miniserv.log';
$fail = function (string $ip, int $n) {
    $s = '';
    for ($i = 0; $i < $n; $i++) {
        $s .= $ip . ' - - [18/Dec/2026:10:00:' . sprintf('%02d', $i % 60) . ' +0000] "POST /session_login.cgi HTTP/1.1" 401 3120' . "\n";
    }
    return $s;
};
BruteForce::$panelRoot = $root;
BruteForce::$standalone = false;
// A test server has a real /var/log/secure full of real attacks.
BruteForce::$onlySources = ['webmin'];
$reset();

// Installed, and the log does not exist yet: Webmin creates it on the first
// request. When it appears, all of it is new -- on a real Webmin the first
// version skipped exactly that attack as "history".
@unlink($wlog);
BruteForce::collect();
file_put_contents($wlog, $fail('198.51.100.30', 4)
    . str_replace('" 401 ', '" 403 ', $fail('198.51.100.30', 26)));
t_eq(30, BruteForce::collect(), 'a Webmin log that appears after Webmin was found is read from the top, and Webmin\'s own 403 for a held host counts as a guess');
$reset();

// Last month's history: forty failures from an address. Not an attack now.
file_put_contents($wlog, $fail('198.51.100.40', 40));
t_eq(0, BruteForce::collect(), 'a Webmin log seen for the first time is read from its end: a month of history is not forty failures from the last minute');

// Now thirty bad passwords from one address, plus people just opening the form.
file_put_contents($wlog, $fail('198.51.100.41', 30)
    . "198.51.100.42 - - [18/Dec/2026:10:01:00 +0000] \"GET /session_login.cgi HTTP/1.1\" 401 3120\n"
    . "198.51.100.42 - - [18/Dec/2026:10:01:01 +0000] \"GET / HTTP/1.1\" 401 3120\n", FILE_APPEND);
t_eq(30, BruteForce::collect(), 'thirty failed Webmin sign-ins are thirty attempts; opening the sign-in form is not one');
$e = BruteForce::evaluate();
t_ok(isset($deny['198.51.100.41']), 'the Webmin guesser is in the firewall deny list');
$o = $off('198.51.100.41');
t_eq('blocked', $o['state'] ?? null, 'and listed as blocked with the other brute-force offenders');
t_contains((string) ($o['service'] ?? ''), 'webmin', 'against Webmin');
t_eq(null, $off('198.51.100.42'), 'an address that only opened the form is not an offender');

$p = BruteForce::panels();
$wm = array_values(array_filter($p, function ($x) { return $x['key'] === 'webmin'; }))[0] ?? null;
t_ok($wm !== null && $wm['watched'] === true, 'Webmin is listed as watched while its log is readable');
t_eq(30, (int) ($wm['attempts_24h'] ?? -1), 'with its attempts counted');
$s = BruteForce::stats();
t_ok(!isset($s['sources']['webmin']), 'panels are listed once, under panels, not again as a log source');
t_ok(in_array('Webmin / Virtualmin', $s['panels_supported'], true), 'the page can say which panels are supported');
t_ok(!in_array('aaPanel', $s['panels_supported'], true), 'and does not claim one it cannot read');

// ── Never blocked ───────────────────────────────────────────────────────────
$reset();
file_put_contents($wlog, '');
BruteForce::collect();                       // first sight
Database::setSetting('bf_whitelist', '203.0.113.5');
SignInLimit::succeeded('203.0.113.6', 'boss');          // the owner signed in from here
SignInLimit::succeeded('2a0f:5c0:1:2::10', 'boss');     // and from this IPv6 /64
HttpFlood::rememberAdminIp('203.0.113.7');              // somebody is using the panel from here
file_put_contents($wlog, $fail('203.0.113.5', 30) . $fail('203.0.113.6', 30) . $fail('203.0.113.7', 30)
    . $fail('192.0.2.250', 30) . $fail('2a0f:5c0:1:2::99', 30) . $fail('198.51.100.50', 30), FILE_APPEND);
BruteForce::collect();
$e = BruteForce::evaluate();
t_eq(['198.51.100.50'], array_keys($deny), 'of six addresses with thirty failures each, only the stranger is blocked');
t_eq(null, $off('203.0.113.5'), 'the allow list is never blocked, as before');
t_eq('protected', $off('203.0.113.6')['state'] ?? null, 'an address the owner signed in from is never blocked: a shared address must not lock the owner out');
t_contains((string) ($off('203.0.113.6')['state_reason'] ?? ''), 'owner signed in', 'and the list says why, rather than looking like a failed block');
t_eq('protected', $off('2a0f:5c0:1:2::99')['state'] ?? null, 'the same holds for another address in the owner\'s IPv6 /64');
t_eq('protected', $off('203.0.113.7')['state'] ?? null, 'an address with a live panel session is never blocked');
t_eq('protected', $off('192.0.2.250')['state'] ?? null, 'this server\'s own address is never blocked');
t_eq(1, (int) $e['offenders'], 'protected addresses are not counted as acted on');
foreach ($fwCalls as $c) {
    if (preg_match('/203\.0\.113\.[567]|192\.0\.2\.250|2001:db8/', $c)) { t_ok(false, 'a protected address reached the firewall: ' . $c); }
}

// ── Read-back ───────────────────────────────────────────────────────────────
$reset();
$lie = true;
for ($i = 0; $i < 30; $i++) { BruteForce::recordPanelFailure('198.51.100.60', 'admin'); }
BruteForce::evaluate();
$o = $off('198.51.100.60');
t_eq(0, (int) ($o['blocked'] ?? -1), 'a block the firewall accepted but does not list is not recorded as a block');
t_eq('block_failed', $o['state'] ?? null, 'it is shown as NOT blocked');
t_contains((string) ($o['state_reason'] ?? ''), 'NOT blocked', 'with the reason');
t_eq(null, Database::fetchOne('SELECT 1 x FROM blocked_ips WHERE ip_address=?', ['198.51.100.60']), 'and the Firewall page does not list it as blocked either');

// ── Our own panel ───────────────────────────────────────────────────────────
$reset();
for ($i = 0; $i < 30; $i++) { BruteForce::recordPanelFailure('198.51.100.70', 'admin'); }
BruteForce::recordPanelFailure('uid:1001', 'admin');
BruteForce::evaluate();
t_ok(isset($deny['198.51.100.70']), 'thirty bad passwords on our own panel from one address end in a firewall block');
t_eq('serverscrub', $off('198.51.100.70')['service'] ?? null, 'listed against this panel');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) c FROM brute_force_attempts WHERE ip_address LIKE 'uid:%'")['c'],
    'an account on this machine coming through the SSH tunnel is not an address and is never recorded');
BruteForce::$standalone = true;
$sp = array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'serverscrub'; }));
t_ok(($sp[0]['watched'] ?? false) === true, 'on a standalone install our own panel is listed as watched');
BruteForce::$standalone = false;
t_eq([], array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'serverscrub'; })),
    'on cPanel it is not: cPanel\'s login_log already covers it');
t_ok(isset(BruteForce::sources()['cpanel']), 'and the cPanel source is still read');

$api = (string) file_get_contents($repo . '/backend/api/index.php');
$body = t_fn_body($api, 'signInLocal', 'php');
t_eq(2, substr_count($body, 'BruteForce::recordPanelFailure('), 'a wrong password and a guess refused during the wait both reach brute force');
t_ok(strpos($body, 'recordPanelFailure') > strpos($body, 'SignInLimit::claim('), 'after the try is counted, never instead of it');

// ── Hourly cap ──────────────────────────────────────────────────────────────
$reset();
Database::setSetting('bf_max_blocks_per_hour', '2');
foreach (['198.51.100.81', '198.51.100.82', '198.51.100.83'] as $ip) {
    for ($i = 0; $i < 10; $i++) { BruteForce::recordPanelFailure($ip, 'x'); }
}
BruteForce::evaluate();
t_eq(2, count($deny), 'no more blocks in an hour than the cap allows');
$capped = array_values(array_filter(BruteForce::offenders(), function ($r) { return $r['state'] === 'report_only'; }));
t_eq(1, count($capped), 'the rest are reported, not silently dropped and not shown as a firewall failure');

// ── Not watched ─────────────────────────────────────────────────────────────
$reset();
file_put_contents($wlog, '');
BruteForce::collect();
$junk = '';
for ($i = 0; $i < 20; $i++) { $junk .= '{"t":"2026-12-18T10:00:00Z","client":"198.51.100.90","ok":false}' . "\n"; }
file_put_contents($wlog, $junk, FILE_APPEND);
BruteForce::collect();
$wm = array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'webmin'; }))[0];
t_ok($wm['watched'] === false, 'a Webmin log that has changed format is not watched');
t_contains($wm['reason'], 'format is not recognised', 'and says so, instead of reporting no attacks');

@unlink($wlog);
$wm = array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'webmin'; }))[0];
t_ok($wm['watched'] === false, 'with the Webmin log removed, Webmin is not watched');
t_contains($wm['reason'], 'no readable log', 'and the reason is the missing log');

file_put_contents($root . '/etc/webmin/miniserv.conf', "log=0\nsession=1\n");
file_put_contents($root . '/var/webmin/miniserv.log', '');
$wm = array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'webmin'; }))[0];
t_contains($wm['reason'], 'logging is off', 'Webmin with request logging switched off is not watched, and says why');

@mkdir($root . '/usr/local/CyberCP', 0700, true);
$cp = array_values(array_filter(BruteForce::panels(), function ($x) { return $x['key'] === 'cyberpanel'; }))[0] ?? null;
t_ok($cp !== null && $cp['watched'] === false && $cp['reason'] !== '', 'a panel found but not supported is listed as not watched, with the reason');

// ── The other panels' formats, as their own code writes them ────────────────
$hit = function (string $key, string $line) {
    foreach (BruteForce::sources()[$key]['patterns'] as $re) {
        if (preg_match($re, $line, $m)) { return $m['ip']; }
    }
    return null;
};
t_eq('198.51.100.91', $hit('hestia', "2026-12-18 10:00:00 admin 198.51.100.91 failed to login (wrong password)\n"), 'HestiaCP failures are recognised');
t_eq('198.51.100.92', $hit('vesta', "2026-12-18 10:00:00 admin 198.51.100.92 failed to login\n"), 'VestaCP failures are recognised');
t_eq('198.51.100.93', $hit('ispconfig', "Failed login for user 'admin' from 198.51.100.93 at 2026-12-18 10:00:00\n"), 'ISPConfig failures are recognised');
t_eq('198.51.100.94', $hit('phpmyadmin', "Dec 18 10:00:00 host phpMyAdmin[1234]: user denied: root (mysql-denied) from 198.51.100.94\n"), 'phpMyAdmin failures are recognised');
t_eq(null, $hit('ispconfig', "Successful login for user 'admin' from 198.51.100.95 at 2026-12-18 10:00:00\n"), 'a successful sign-in is not a failure');

// ── Read budget ─────────────────────────────────────────────────────────────
$reset();
$big = $sandbox . '/secure';
$line = "Dec 18 10:00:00 host sshd[1]: Failed password for root from 198.51.100.99 port 22 ssh2\n";
file_put_contents($big, str_repeat($line, (int) ceil(2621440 / strlen($line))));
Database::setSetting('bf_log_ssh', $big);
BruteForce::$onlySources = ['ssh'];
Database::setSetting('bf_max_bytes_per_run', '1048576');
BruteForce::collect();
$offset = (int) Database::setting('bf_offset_ssh', '0');
t_ok($offset > 0 && $offset <= 1048576 + strlen($line), 'one run reads no more than its byte budget (' . $offset . ' bytes)');
BruteForce::collect();
t_ok((int) Database::setting('bf_offset_ssh', '0') > $offset, 'and the next run carries on from there');

BruteForce::$panelRoot = '';
BruteForce::$serverIps = null;
BruteForce::$standalone = null;
BruteForce::$onlySources = null;
FirewallEngine::setRunner(null);
