<?php
/**
 * Panel sign-in logs read by collect(), not just by the patterns.
 *
 * 4.42.0 (Shakaal 64/66/67) made collect() take the writer's lead off every
 * line (LINE_PREFIX) before the patterns see it. 4.43.0's panel sources
 * (SERV-141: Webmin, HestiaCP, VestaCP, ISPConfig, phpMyAdmin) were written
 * against whole lines. Rebased together, a HestiaCP line
 * "2026-12-18 10:00:00 admin IP failed to login" lost its date to the prefix
 * and matched nothing: HestiaCP and VestaCP guessers were never counted, while
 * test_panel_login_protect still passed, because it matches the patterns
 * directly and never runs collect() for those panels. ISPConfig and phpMyAdmin
 * patterns were unanchored, so a user name holding "from 9.9.9.9" chose the
 * address blocked -- the exact Shakaal 66/67 shape.
 *
 * Also: the SSH sign-in that keeps the administrator's address unblocked
 * (SERV-141 lock-out fix) is only an "Accepted" message at the start of
 * sshd's own message, never one embedded in a client-chosen user name.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$sandbox = $ctx['sandbox'];

BruteForce::ensureSchema();
$root = $sandbox . '/panels';
@mkdir($root . '/usr/local/hestia/bin', 0700, true);
@mkdir($root . '/usr/local/hestia/log', 0700, true);
@mkdir($root . '/usr/local/vesta/bin', 0700, true);
@mkdir($root . '/usr/local/vesta/log', 0700, true);
@mkdir($root . '/usr/local/ispconfig/interface', 0700, true);
@mkdir($root . '/var/log/ispconfig', 0700, true);
BruteForce::$panelRoot  = $root;
BruteForce::$standalone = false;

$V = '9.9.9.9';          // whom the attacker wants blocked
$read = function (string $key, string $file, string $lines) {
    Database::query('DELETE FROM brute_force_attempts');
    Database::query("DELETE FROM settings WHERE key LIKE 'bf_offset_%'");
    BruteForce::$onlySources = [$key];
    @unlink($file);
    BruteForce::collect();                 // installed, no log yet: read from the top when it appears
    file_put_contents($file, $lines);
    $n = BruteForce::collect();
    $ips = array_column(Database::fetchAll('SELECT DISTINCT ip_address FROM brute_force_attempts'), 'ip_address');
    return [$n, $ips];
};

[$n, $ips] = $read('hestia', $root . '/usr/local/hestia/log/auth.log',
    str_repeat("2026-12-18 10:00:00 admin 198.51.100.91 failed to login (wrong password)\n", 6));
t_eq(6, $n, 'HestiaCP failures are counted by collect(): the date is part of the panel line, not a prefix to strip');
t_eq(['198.51.100.91'], $ips, 'and the address is the guesser\'s');

[$n, $ips] = $read('vesta', $root . '/usr/local/vesta/log/auth.log',
    str_repeat("2026-12-18 10:00:00 admin 198.51.100.92 failed to login\n", 6));
t_eq(6, $n, 'VestaCP failures are counted by collect()');

[$n, $ips] = $read('ispconfig', $root . '/var/log/ispconfig/auth.log',
    str_repeat("Failed login for user 'admin' from 198.51.100.93 at 2026-12-18 10:00:00\n", 6)
    . str_repeat("Failed login for user 'x' from $V at 2026-12-18 10:00:00' from 203.0.113.10 at 2026-12-18 10:00:01\n", 6));
t_eq(12, $n, 'ISPConfig failures are counted by collect()');
t_ok(!in_array($V, $ips, true), 'A USER NAME HOLDING "from 9.9.9.9 at ..." DOES NOT CHOOSE THE ADDRESS BLOCKED (ISPConfig)');
t_ok(in_array('203.0.113.10', $ips, true), 'the address is the fixed tail ISPConfig writes after the name');

$pma = BruteForce::sources()['phpmyadmin']['patterns'][0];
t_ok(preg_match($pma, "Dec 18 10:00:00 host phpMyAdmin[1]: user denied: x) from $V (mysql-denied) from 203.0.113.10\n", $m) === 1
     && $m['ip'] === '203.0.113.10', 'A USER NAME HOLDING "from 9.9.9.9" DOES NOT CHOOSE THE ADDRESS BLOCKED (phpMyAdmin)');
t_ok(preg_match($pma, "Dec 18 10:00:00 host sshd[1]: Invalid user phpMyAdmin[1]: user denied: x (mysql-denied) from $V\n") === 0,
     'a phpMyAdmin line inside another daemon\'s message is not phpMyAdmin\'s');

// ---- SSH sign-ins: only sshd's own "Accepted" lead counts -------------------
t_eq('198.51.100.2', BruteForce::acceptedFrom("Dec 18 10:00:00 host sshd[12]: Accepted publickey for root from 198.51.100.2 port 50000 ssh2: RSA SHA256:x\n", true),
     'a successful SSH sign-in in a file line is read');
t_eq('198.51.100.2', BruteForce::acceptedFrom('Accepted password for admin from 198.51.100.2 port 50000 ssh2', false),
     'and in a journal message');
t_eq(null, BruteForce::acceptedFrom("Dec 18 10:00:00 host sshd[12]: Invalid user Accepted publickey for root from $V port 1 ssh2 from 203.0.113.10 port 2\n", true),
     'A USER NAME HOLDING "Accepted ... from 9.9.9.9" DOES NOT MAKE 9.9.9.9 UNBLOCKABLE');
t_eq(null, BruteForce::acceptedFrom("Dec 18 10:00:00 host sshd[12]: Failed password for root from 198.51.100.2 port 50000 ssh2\n", true),
     'a failed sign-in is not a sign-in');

BruteForce::$panelRoot   = '';
BruteForce::$standalone  = null;
BruteForce::$onlySources = null;
