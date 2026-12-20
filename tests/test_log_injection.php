<?php
/**
 * No account can get an address blocked by writing a log line.
 *
 * Shakaal 64 (a0d4417, blocker): `logger -t kernel 'Firewall: *TCP_IN Blocked*
 * SRC=9.9.9.9 ...'` from an account user, twelve times, made 9.9.9.9 a port
 * scanner. Every file syslog fills is the same: /var/log/secure, auth.log,
 * maillog, mail.log, messages, syslog take any line from /dev/log under any
 * tag, so `logger -t 'sshd[123]' 'Failed password for root from <victim> port
 * 22 ssh2'` was an SSH brute-force attempt by <victim>, and it was blocked at
 * the threshold -- already the case in 4.41.3 on prod.
 *
 * Now: syslog files are never read for blocking; sshd comes from the journal
 * with _UID=0, Dovecot / Postfix / pure-ftpd with their _SYSTEMD_UNIT, kernel
 * drops with _TRANSPORT=kernel. Daemons' own files (exim_mainlog, login_log,
 * vsftpd.log, Apache logs) only when no account can write them. The address
 * is taken from where the daemon writes it, so a user name holding
 * "from <address>" or an Exim HELO of "[<address>]" cannot choose it.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$V = '9.9.9.9';          // the victim an attacker wants blocked
$A = '203.0.113.50';     // the real attacker

// ---- syslog files are refused ------------------------------------------------
putenv("SG_SYS_ROOT=$sb/sys");
@mkdir("$sb/sys/var/log", 0755, true);
// Who is who, as on prod: magicspam-daemon is a system service at uid 1001;
// cust1 (uid 1000) is a cPanel account; nobody is what websites run as.
@mkdir("$sb/sys/etc", 0755, true); @mkdir("$sb/sys/var/cpanel/users", 0755, true);
file_put_contents("$sb/sys/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nmailnull:x:47:47::/var/spool/mqueue:/sbin/nologin\n"
    . "cust1:x:1000:1000::/home/cust1:/bin/bash\nmagicspam:x:1001:1001::/var/lib/magicspam:/sbin/nologin\n"
    . "dovecot:x:97:97::/usr/libexec/dovecot:/sbin/nologin\nnobody:x:65534:65534::/:/sbin/nologin\n");
file_put_contents("$sb/sys/var/cpanel/users/cust1", "USER=cust1\n");
LogTrust::reset();
t_eq(null, LogTrust::untrustedUid(1001), 'A SYSTEM SERVICE AT UID 1001 (magicspam) IS TRUSTED: trust is by account list, never by uid range');
t_ok(LogTrust::untrustedUid(1000) !== null, 'a cPanel account (uid 1000) is never a trusted writer');
t_ok(LogTrust::untrustedUid(65534) !== null, 'nobody, which websites run as, is never a trusted writer');
t_eq(null, LogTrust::untrustedUid(47), 'mailnull, which writes exim_mainlog, is trusted');
foreach (['secure', 'auth.log', 'maillog', 'mail.log', 'messages', 'syslog'] as $f) {
    file_put_contents("$sb/sys/var/log/$f", "Dec 19 12:00:00 srv sshd[123]: Failed password for root from $V port 22 ssh2\n");
    t_ok(LogTrust::file("$sb/sys/var/log/$f") !== null, "/var/log/$f IS NEVER TRUSTED: syslog fills it from /dev/log, which any account writes");
}
file_put_contents("$sb/own.log", "x\n");
t_eq(null, LogTrust::file("$sb/own.log"), 'a daemon\'s own root-owned log is trusted');
if (DIRECTORY_SEPARATOR !== '\\' && function_exists('posix_getuid') && posix_getuid() === 0) {
    file_put_contents("$sb/ww.log", "x\n"); chmod("$sb/ww.log", 0666);
    t_ok(LogTrust::file("$sb/ww.log") !== null, 'a world-writable log is not trusted');
    file_put_contents("$sb/acct.log", "x\n"); chmod("$sb/acct.log", 0644); chown("$sb/acct.log", 1000);
    t_ok(LogTrust::file("$sb/acct.log") !== null, 'a log an account owns is not trusted');
    file_put_contents("$sb/magicspam.log", "x\n"); chmod("$sb/magicspam.log", 0640); chown("$sb/magicspam.log", 1001);
    t_eq(null, LogTrust::file("$sb/magicspam.log"), 'a log magicspam (system uid 1001) writes itself is trusted');
    file_put_contents("$sb/nobody.log", "x\n"); chown("$sb/nobody.log", 65534);
    t_ok(LogTrust::file("$sb/nobody.log") !== null, 'a log owned by nobody is not trusted');
}

// Brute force: an operator path to a syslog file is refused, and so read nothing.
Database::setSetting('bf_enabled', '1');
Database::setSetting('bf_log_ssh', "$sb/sys/var/log/secure");
Database::setSetting('bf_log_mail', "$sb/sys/var/log/maillog");
Database::setSetting('bf_log_ftp', "$sb/sys/var/log/messages");
Database::setSetting('bf_log_cpanel', "$sb/no-login-log");
for ($i = 0; $i < 30; $i++) {
    file_put_contents("$sb/sys/var/log/secure", "Dec 19 12:00:00 srv sshd[123]: Failed password for root from $V port 22 ssh2\n", FILE_APPEND);
    file_put_contents("$sb/sys/var/log/maillog", "Dec 19 12:00:00 srv dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<a>, method=PLAIN, rip=$V, lip=198.51.100.10\n", FILE_APPEND);
    file_put_contents("$sb/sys/var/log/messages", "Dec 19 12:00:00 srv pure-ftpd: (?@$V) [WARNING] Authentication failed for user [a]\n", FILE_APPEND);
}

// The journal: what journald records for each sender.
$j = function (array $f, string $msg) { static $n = 0; $n++; return json_encode($f + ['MESSAGE' => $msg, '__CURSOR' => "c$n", '__REALTIME_TIMESTAMP' => (string) (time() * 1000000)]); };
$J = [
    'ssh' => [
        // a user's `logger -t sshd` and a process the user named sshd: _UID is theirs
        $j(['_COMM' => 'logger', '_UID' => '1000', 'SYSLOG_IDENTIFIER' => 'sshd', '_TRANSPORT' => 'syslog'], "Failed password for root from $V port 22 ssh2"),
        $j(['_COMM' => 'sshd', '_UID' => '1000', '_TRANSPORT' => 'syslog'], "Failed password for root from $V port 22 ssh2"),
        // the real sshd, root, and a user name built to name the victim
        $j(['_COMM' => 'sshd', '_UID' => '0', '_SYSTEMD_UNIT' => 'sshd.service', '_TRANSPORT' => 'syslog'], "Failed password for invalid user a from $V port 1 ssh2 from $A port 5022 ssh2"),
        $j(['_COMM' => 'sshd', '_UID' => '0', '_SYSTEMD_UNIT' => 'sshd.service', '_TRANSPORT' => 'syslog'], "Invalid user x from $V from $A port 5022"),
    ],
    'mail' => [
        $j(['_COMM' => 'logger', '_UID' => '1000', '_SYSTEMD_UNIT' => 'session-4.scope', '_TRANSPORT' => 'syslog'], "imap-login: Disconnected (auth failed, 1 attempts): user=<a>, method=PLAIN, rip=$V, lip=198.51.100.10"),
        $j(['_COMM' => 'imap-login', '_UID' => '97', '_SYSTEMD_UNIT' => 'dovecot.service', '_TRANSPORT' => 'syslog'], "imap-login: Disconnected (auth failed, 1 attempts): user=<a, rip=$V, lip=1.1.1.1>, method=PLAIN, rip=$A, lip=198.51.100.10"),
        // inside dovecot's unit, but sent as the hosting account
        $j(['_COMM' => 'imap', '_UID' => '1000', '_SYSTEMD_UNIT' => 'dovecot.service', '_TRANSPORT' => 'syslog'], "imap-login: Disconnected (auth failed, 1 attempts): user=<a>, method=PLAIN, rip=$V, lip=198.51.100.10"),
        // magicspam: a system service at uid 1001, not a source this reads for mail blocking
        $j(['_COMM' => 'magicspam-daemon', '_UID' => '1001', '_SYSTEMD_UNIT' => 'magicspam.service', '_TRANSPORT' => 'syslog'], "auth failed reject rip=$V, lip=198.51.100.10"),
    ],
    'ftp' => [
        $j(['_COMM' => 'logger', '_UID' => '1000', '_TRANSPORT' => 'syslog', 'SYSLOG_IDENTIFIER' => 'pure-ftpd'], "(?@$V) [WARNING] Authentication failed for user [a]"),
        $j(['_COMM' => 'pure-ftpd', '_UID' => '0', '_SYSTEMD_UNIT' => 'pure-ftpd.service', '_TRANSPORT' => 'syslog'], "(?@$A) [WARNING] Authentication failed for user [a]"),
    ],
];
LogTrust::$runner = function (string $c) use ($J) {
    $c = str_replace(['"', "'"], '', $c);          // escapeshellarg quotes differ by platform
    if (strpos($c, 'journalctl --version') === 0) { return ['code' => 0, 'out' => 'systemd 239']; }
    if (strpos($c, 'journalctl') !== 0) { return ['code' => 127, 'out' => '']; }
    $out = [];
    if (strpos($c, ' _COMM=sshd') !== false) { $out = $J['ssh']; }
    elseif (strpos($c, ' _SYSTEMD_UNIT=dovecot.service') !== false) { $out = $J['mail']; }
    elseif (strpos($c, ' _SYSTEMD_UNIT=pure-ftpd.service') !== false) { $out = $J['ftp']; }
    // journalctl itself applies the match; return only what it would let through
    $keep = [];
    foreach ($out as $l) {
        $e = json_decode($l, true);
        if (strpos($c, ' _COMM=sshd') !== false && !in_array($e['_COMM'] ?? '', ['sshd', 'sshd-session'], true)) { continue; }
        if (strpos($c, '_SYSTEMD_UNIT=') !== false && strpos($c . ' ', ' _SYSTEMD_UNIT=' . ($e['_SYSTEMD_UNIT'] ?? '-') . ' ') === false) { continue; }
        $keep[] = $l;
    }
    return ['code' => 0, 'out' => implode("\n", $keep)];
};
BruteForce::collect();
$by = [];
foreach (Database::fetchAll('SELECT ip_address, service, COUNT(*) n FROM brute_force_attempts GROUP BY ip_address, service') as $r) {
    $by[$r['service']][$r['ip_address']] = (int) $r['n'];
}
t_ok(!isset($by['ssh'][$V]) && !isset($by['mail'][$V]) && !isset($by['ftp'][$V]),
     'NO ACCOUNT CAN NAME A VICTIM: logger lines in secure/maillog/messages and the journal count for nobody: ' . json_encode($by));
t_eq(2, $by['ssh'][$A] ?? 0, 'the real sshd (root) failures count, for the address sshd put at the end of the line');
t_eq(1, $by['mail'][$A] ?? 0, 'Dovecot\'s failure counts for its own rip, not one hidden in the user name');
t_eq(1, $by['ftp'][$A] ?? 0, 'pure-ftpd\'s failure counts from its unit');
$st = BruteForce::stats()['sources'];
t_contains((string) ($st['ssh']['refused'] ?? ''), 'syslog', 'the panel says why /var/log/secure is not read');

// Exim's own log: an attacker's HELO of "[victim]" does not choose the address.
Database::setSetting('bf_log_mail', "$sb/exim_mainlog");
file_put_contents("$sb/exim_mainlog", "2026-12-19 12:00:00 dovecot_login authenticator failed for ([$V]) [$A]:51234 I=[198.51.100.10]:587: 535 Incorrect authentication data (set_id=a)\n"
    . "2026-12-19 12:00:01 dovecot_login authenticator failed for host.example ([$V]) [$A]:51235 I=[198.51.100.10]:587: 535 Incorrect authentication data\n");
Database::query('DELETE FROM brute_force_attempts');
LogTrust::$runner = function (string $c) { return ['code' => 0, 'out' => '']; };
BruteForce::collect();
$ips = array_column(Database::fetchAll("SELECT ip_address FROM brute_force_attempts WHERE service='mail'"), 'ip_address');
t_eq([$A, $A], $ips, 'EXIM: THE ADDRESS IS THE CONNECTING ONE, never a bracketed HELO naming the victim');

putenv('SG_SYS_ROOT');
LogTrust::reset();
foreach (['bf_log_ssh', 'bf_log_mail', 'bf_log_ftp', 'bf_log_cpanel'] as $k) { Database::setSetting($k, ''); }

// Every log-driven blocker goes through LogTrust.
foreach (['BruteForce' => 'sourcePath', 'BotShield' => 'analyzeLogs', 'HttpFlood' => 'logFiles', 'FirewallEngine' => 'dropLogProbes'] as $cls => $fn) {
    $body = t_fn_body(file_get_contents($ctx['repo'] . "/backend/lib/$cls.php"), $fn, 'php');
    t_ok(strpos($body, 'LogTrust::') !== false, "$cls::$fn() reads only logs LogTrust allows");
}
