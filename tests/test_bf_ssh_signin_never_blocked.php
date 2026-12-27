<?php
/**
 * A failed panel sign-in never locks the administrator out of SSH (4.44.0).
 *
 * SERV-141 (4.43.0) sends failed sign-ins on our own panel -- and, with
 * SERV-142, failed site-owner sign-ins -- to the brute-force ladder, whose
 * block is a firewall DROP of the whole address: every port, SSH included,
 * escalating to permanent. The exemptions were this server's addresses,
 * anybody who used the panel in the last day, and addresses the owner signed
 * in to the panel from. Not exempt: the address the administrator SSHes in
 * from. So an administrator who opened the panel to the network, from a new
 * address, and mistyped the password five times lost SSH to his own server.
 * On a customer server that is a lock-out with no way back but the console.
 *
 * Found while integrating 4.44.0, the day the test server stopped answering
 * SSH during a test run; whether that was this is not proven (the server was
 * not reachable to look), but the path exists and is closed here: an address
 * with a successful SSH sign-in in the last 30 days is never blocked, for any
 * service. The failures are still recorded and listed.
 *
 * Addresses are RFC 5737 documentation ranges.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$sandbox = $ctx['sandbox'];
require_once $ctx['repo'] . '/backend/lib/SignInLimit.php';

BruteForce::ensureSchema();
Database::get()->exec('CREATE TABLE IF NOT EXISTS signin_limits (who TEXT PRIMARY KEY, fails INTEGER, last INTEGER, until INTEGER)');

$ref = new ReflectionClass('FirewallEngine');
$bp  = $ref->getProperty('backend');
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
$deny = [];
FirewallEngine::setRunner(function ($cmd) use (&$deny) {
    if (strpos($cmd, '-C ') !== false) { return ['out' => '', 'code' => 1]; }
    if (preg_match('/-I \S+ 1 -s ["\x27]?([0-9a-fA-F:.]+)["\x27]? -j DROP/', $cmd, $m)) { $deny[$m[1]] = true; }
    if (strpos($cmd, 'iptables -S') !== false) {
        $o = '';
        foreach (array_keys($deny) as $ip) { $o .= "-A SERVERSCRUB -s $ip/32 -j DROP\n"; }
        return ['out' => $o, 'code' => 0];
    }
    return ['out' => '', 'code' => 0];
});
BruteForce::$serverIps = ['127.0.0.1', '::1', '192.0.2.250'];
BruteForce::$onlySources = ['ssh'];
Database::setSetting('bf_auto_block', '1');

$log = $sandbox . '/secure';
file_put_contents($log, '');
Database::setSetting('bf_log_ssh', $log);
BruteForce::collect();

// The administrator SSHes in from 198.51.100.7; an attacker never gets in from .66.
file_put_contents($log,
    "Dec 18 10:00:00 host sshd[101]: Accepted publickey for root from 198.51.100.7 port 51000 ssh2: ED25519 SHA256:x\n"
  . "Dec 18 10:00:01 host sshd[102]: Accepted password for deploy from 2001:470::7 port 51001 ssh2\n"
  . "Dec 18 10:00:02 host sshd[103]: Failed password for root from 198.51.100.66 port 51002 ssh2\n", FILE_APPEND);
BruteForce::collect();
t_ok(BruteForce::sshSignedInSince('198.51.100.7') !== null, 'a successful SSH sign-in (publickey) is remembered');
t_ok(BruteForce::sshSignedInSince('2001:470::7') !== null, 'and one by password, over IPv6');
t_ok(BruteForce::sshSignedInSince('198.51.100.66') === null, 'a failed one is not');
t_eq(null, BruteForce::sshSignedInSince('Accepted'), 'nothing that is not an address is stored');

// Then he mistypes the panel password, as the admin and as a site owner, 30 times.
for ($i = 0; $i < 15; $i++) {
    BruteForce::recordPanelFailure('198.51.100.7', 'admin');
    BruteForce::recordPanelFailure('198.51.100.7', 'owner:alice');
    BruteForce::recordPanelFailure('198.51.100.66', 'admin');
    BruteForce::recordPanelFailure('198.51.100.66', 'owner:alice');
}
BruteForce::evaluate();
t_ok(!isset($deny['198.51.100.7']),
     'THE ADMINISTRATOR\'S SSH ADDRESS IS NEVER BLOCKED for failed panel or owner sign-ins: that DROP would lock him out of SSH');
t_ok(isset($deny['198.51.100.66']), 'an address that never signed in over SSH is still blocked, as SERV-141 requires');
$why = BruteForce::protectedReason('198.51.100.7');
t_contains((string) $why, 'SSH', 'and the panel says why it was held');

// Not only panel failures: SSH failures from that address are not blocked either.
$line = "Dec 18 10:05:00 host sshd[200]: Failed password for root from 198.51.100.7 port 52000 ssh2\n";
file_put_contents($log, str_repeat($line, 30), FILE_APPEND);
BruteForce::collect();
BruteForce::evaluate();
t_ok(!isset($deny['198.51.100.7']), 'nor for failed SSH passwords from it');

// Bounded, and forgotten after the window.
Database::query('UPDATE ssh_signins SET last = ? WHERE ip_address = ?', [time() - 31 * 86400, '198.51.100.7']);
t_ok(BruteForce::sshSignedInSince('198.51.100.7') === null, 'after 30 days without an SSH sign-in the address is ordinary again');
t_ok(BruteForce::SSH_SIGNIN_ROWS <= 1000, 'at most 1,000 addresses are kept');

BruteForce::$serverIps = null;
BruteForce::$onlySources = null;
