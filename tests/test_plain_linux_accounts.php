<?php
/**
 * Plain Linux: every site owner is an account, not only users with a home in /home (SERV-175, Shakaal 4.42.0 #70).
 *
 * Log lines written as a hosting account are never trusted for blocking
 * (4.42.0). Off cPanel the account list was "home under /home", so a site
 * owner whose home is /var/www/site or /srv/site was a trusted writer: it
 * could syslog a made-up failure "from" any address. Now an account is a home
 * under /home*, a uid >= 1000 with a login shell, or the owner of a web root;
 * a uid >= 1000 with no shell and no web root is a service. cPanel unchanged.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/LogTrust.php';

$sys = str_replace('\\', '/', $ctx['sandbox']) . '/pla';
@mkdir("$sys/etc", 0755, true);
foreach (['/var/www/shop', '/srv/blog', '/var/www/html', '/home/alice/public_html', '/srv/sysapp'] as $d) { @mkdir($sys . $d, 0755, true); }
file_put_contents("$sys/etc/passwd", implode("\n", [
    'root:x:0:0:root:/root:/bin/bash',
    'dovecot:x:97:97:Dovecot:/usr/libexec/dovecot:/sbin/nologin',
    'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
    'alice:x:1001:1001::/home/alice:/bin/bash',
    'shop:x:1002:1002::/var/www/shop:/bin/bash',
    'blog:x:1003:1003::/srv/blog:/usr/sbin/nologin',
    'sftponly:x:1004:1004::/srv/data:/bin/sh',
    'svc:x:1005:1005::/opt/svc:/usr/sbin/nologin',
    'legacy:x:998:998::/srv/sysapp:/sbin/nologin',
    'nobody:x:65534:65534::/:/usr/sbin/nologin',
]) . "\n");
$owners = ["$sys/var/www/shop" => 1002, "$sys/srv/blog" => 1003, "$sys/var/www/html" => 33,
           "$sys/home/alice/public_html" => 1001, "$sys/srv/sysapp" => 998];
putenv("SG_SYS_ROOT=$sys");
LogTrust::reset();
LogTrust::$owner = function (string $d) use ($owners) { return $owners[$d] ?? 0; };

t_ok(LogTrust::untrustedUid(1001) !== null, 'a user with a home in /home is an account, as before');
t_ok(LogTrust::untrustedUid(1002) !== null, 'THE GAP: a site owner whose home is /var/www/shop is an account');
t_ok(LogTrust::untrustedUid(1003) !== null, 'a nologin user who owns /srv/blog is an account (it owns a web root)');
t_contains((string) LogTrust::untrustedUid(1003), '/srv/blog', 'and the reason names the folder');
t_ok(LogTrust::untrustedUid(1004) !== null, 'a uid >= 1000 with a login shell is an account');
t_ok(LogTrust::untrustedUid(998) !== null, 'a system uid that owns a web root is an account');
t_eq(null, LogTrust::untrustedUid(1005), 'a uid >= 1000 with no shell and no web root is a service, trusted');
t_eq(null, LogTrust::untrustedUid(97), 'dovecot stays trusted');
t_eq(null, LogTrust::untrustedUid(0), 'root stays trusted');
t_ok(LogTrust::untrustedUid(33) !== null && LogTrust::untrustedUid(65534) !== null, 'the web server user and nobody are never trusted');

// cPanel: its account list alone, unchanged.
@mkdir("$sys/var/cpanel/users", 0755, true);
file_put_contents("$sys/var/cpanel/users/alice", '');
LogTrust::reset();
LogTrust::$owner = function (string $d) use ($owners) { return $owners[$d] ?? 0; };
t_ok(LogTrust::untrustedUid(1001) !== null, 'cPanel: an account on its list is an account');
t_eq(null, LogTrust::untrustedUid(1002), 'cPanel: decided by cPanel\'s list, as before');
putenv('SG_SYS_ROOT');
LogTrust::reset();
