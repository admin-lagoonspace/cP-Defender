<?php
/**
 * 4.42.2: an address was blocked from log lines written by MagicSpam
 * (magicspam-daemon, uid 1001), and the line was questioned as possibly
 * forged. Shakaal 64's origin check is meant to trust a system service at
 * any uid and distrust anyone who can write a line with `logger`. On cPanel
 * it distrusts hosting accounts and the web server users. This pins that
 * MagicSpam's daemon and other no-shell services are trusted.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/LogTrust.php';

$sys = $ctx['sandbox'] . '/lt-sys';
@mkdir("$sys/etc", 0755, true); @mkdir("$sys/var/cpanel/users", 0755, true);
file_put_contents("$sys/etc/passwd", implode("\n", [
    'root:x:0:0:root:/root:/bin/bash',
    'mailnull:x:47:47::/var/spool/mqueue:/sbin/nologin',
    'cust1:x:1000:1000::/home/cust1:/bin/bash',
    'magicspam-daemon:x:1001:1001::/var/lib/magicspam:/sbin/nologin',
    'ops:x:1002:1002::/home/ops:/bin/bash',
    'backupsvc:x:1003:1003::/opt/backup:/bin/false',
    'nobody:x:65534:65534::/:/sbin/nologin',
]) . "\n");
file_put_contents("$sys/var/cpanel/users/cust1", "USER=cust1\n");
putenv("SG_SYS_ROOT=$sys");
LogTrust::reset();

t_eq(null, LogTrust::untrustedUid(1001), 'MagicSpam\'s daemon (uid 1001, no shell) is a trusted writer: its lines are not forged by being from uid 1001');
t_eq(null, LogTrust::untrustedUid(1003), 'nor is another service with no login shell');
t_eq(null, LogTrust::untrustedUid(47), 'nor mailnull, which writes exim_mainlog');
t_eq(null, LogTrust::untrustedUid(0), 'nor root');
t_ok(LogTrust::untrustedUid(1000) !== null, 'a hosting account is never trusted');
t_ok(LogTrust::untrustedUid(65534) !== null, 'nor nobody, which websites run as');
// NOT asserted: a local login user that is not a hosting account (ops, 1002)
// is trusted on cPanel today; test_plain_linux_accounts pins that on purpose
// ("decided by cPanel's list"). Raised for a decision, not changed here.
t_eq(null, LogTrust::untrustedUid(1002), 'today: on cPanel only the account list and web users are distrusted (open question, see hand-off)');
putenv('SG_SYS_ROOT');
LogTrust::reset();
