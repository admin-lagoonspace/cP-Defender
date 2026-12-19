<?php
/**
 * Mail and FTP brute force are read on Debian/Ubuntu and with vsftpd/proFTPD (SERV-121, SERV-122).
 *
 * BruteForce read mail failures from exim_mainlog and maillog only, so on
 * Debian/Ubuntu (/var/log/mail.log) mail brute force went unseen. FTP
 * understood pure-ftpd's lines only: vsftpd and proFTPD failures were read
 * past without a match, and the panel showed a found log with 0 attempts as
 * if the server were clean. Now mail.log and postfix SASL failures are read,
 * vsftpd and proFTPD failures are recognised from their own logs, and an FTP
 * server this version does not understand is "not watched". Documentation
 * addresses (RFC 5737) only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
BruteForce::ensureSchema();
$got = function (string $svc): array {
    return array_map(function ($r) { return $r['ip_address'] . '/' . ($r['username'] ?? ''); },
        Database::fetchAll('SELECT ip_address, username FROM brute_force_attempts WHERE service=? ORDER BY id', [$svc]));
};
t_ok(in_array('/var/log/mail.log', BruteForce::sources()['mail']['paths'], true), 'Debian/Ubuntu mail.log is a mail source');

// Mail, Debian lines.
$m = "$sb/mail.log";
file_put_contents($m, "Dec 18 10:00:00 h dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip=198.51.100.4, lip=192.0.2.1\n"
    . "Dec 18 10:00:01 h postfix/smtpd[9]: warning: unknown[198.51.100.5]: SASL LOGIN authentication failed: UGFzc3dvcmQ6\n"
    . "Dec 18 10:00:02 h postfix/smtpd[9]: connect from unknown[198.51.100.6]\n");
Database::setSetting('bf_log_mail', $m); Database::setSetting('bf_offset_mail', '0');
BruteForce::collect();
t_eq(['198.51.100.4/', '198.51.100.5/'], $got('mail'), 'Dovecot and postfix SASL failures are read; a plain connection is not a failure');

// FTP: nothing understood installed.
putenv("SG_SYS_ROOT=$sb/sys");
@mkdir("$sb/sys/var/log", 0755, true);
file_put_contents("$sb/sys/var/log/syslog", "Dec 18 10:00:00 h someftpd: login failed from 192.0.2.50\n");
t_eq(null, BruteForce::ftpServer(), 'no FTP server this version understands');
t_eq(null, BruteForce::sourcePath('ftp'), 'so the readable syslog is not taken as an FTP log');
t_contains((string) BruteForce::stats()['sources']['ftp']['not_watched'], 'no FTP server this version understands',
           'the panel says FTP is not watched, instead of a found log with 0 attempts');

// vsftpd.
@mkdir("$sb/sys/etc", 0755, true);
file_put_contents("$sb/sys/etc/vsftpd.conf", "listen=YES\n");
file_put_contents("$sb/sys/var/log/vsftpd.log", "Fri Dec 18 10:00:00 2026 [pid 4] [carol] FAIL LOGIN: Client \"::ffff:203.0.113.9\"\n"
    . "Fri Dec 18 10:00:05 2026 [pid 4] [carol] OK LOGIN: Client \"::ffff:203.0.113.10\"\n");
t_eq('vsftpd', BruteForce::ftpServer(), 'vsftpd is recognised by its configuration');
t_eq("$sb/sys/var/log/vsftpd.log", BruteForce::sourcePath('ftp'), 'and its own log is read first');
BruteForce::collect();
t_eq(['203.0.113.9/carol'], $got('ftp'), 'a vsftpd failed login is recorded with address and user; a good login is not');

// proFTPD.
unlink("$sb/sys/etc/vsftpd.conf");
@mkdir("$sb/sys/etc/proftpd", 0755, true); file_put_contents("$sb/sys/etc/proftpd/proftpd.conf", "ServerName x\n");
@mkdir("$sb/sys/var/log/proftpd", 0755, true);
file_put_contents("$sb/sys/var/log/proftpd/proftpd.log",
    "2026-12-18 10:00:00,000 h proftpd[77] h (scan.example[203.0.113.20]): USER dave (Login failed): Incorrect password\n"
  . "2026-12-18 10:00:01,000 h proftpd[78] h (scan.example[203.0.113.21]): USER nobody2: no such user found from scan.example [203.0.113.21] to 192.0.2.1:21\n");
Database::setSetting('bf_offset_ftp', '0');
t_eq('proftpd', BruteForce::ftpServer(), 'proFTPD is recognised');
BruteForce::collect();
t_eq(['203.0.113.9/carol', '203.0.113.20/dave', '203.0.113.21/nobody2'], $got('ftp'), 'proFTPD wrong passwords and unknown users are recorded');
putenv('SG_SYS_ROOT');

// ── Finding 37 (Shakaal 2): "0 in 24h" beside "not watched" ─────────────────
// The FTP row said "not watched: no FTP server this version understands" and,
// in the same row, "0 in 24h" -- a count that reads as a source checked and
// quiet. A source that is not watched shows a dash, not a number.
$load = t_fn_body(t_js(dirname(__DIR__) . '/frontend/js/app.js'), 'loadBruteForce');
t_contains($load, "v.log_found ? fmtNum(v.attempts_24h || 0) + ' in 24h' : '\\u2014'",
           'AN UNWATCHED SOURCE HAS NO COUNT: the 24h figure is shown only where a log is read');
t_ok(strpos($load, '${fmtNum(v.attempts_24h || 0)} in 24h') === false,
     'and no row prints the count unconditionally');
