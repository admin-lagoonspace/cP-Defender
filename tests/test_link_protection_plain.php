<?php
/**
 * Link protection on plain Apache and nginx is read from their real config (SERV-163).
 *
 * CrossAccount::linkProtection() looked only for cPanel's SymlinkProtect.
 * The distribution's Apache has no such directive, so on a plain Linux
 * install the hardening page said "off" whatever the server did, and nginx
 * said "does not apply". Found in the 4.41.3 claims review.
 *
 * Now plain Apache is judged from the Options each site folder gets
 * (FollowSymLinks off or SymLinksIfOwnerMatch on = on; a site folder that
 * follows links, or whose .htaccess may turn that on, = off, named); nginx
 * from disable_symlinks; anything this cannot follow is unknown, never a
 * guess. cPanel is unchanged.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/CrossAccount.php';

$SYS = str_replace('\\', '/', $ctx['sandbox']) . '/lp163';
putenv('SG_SYS_ROOT=' . $SYS);
$w = function (string $rel, string $c) use ($SYS): void { @mkdir(dirname("$SYS/$rel"), 0777, true); file_put_contents("$SYS/$rel", $c); };
$rmrf = function (string $d) use (&$rmrf): void {
    foreach (glob($d . '/{,.}[!.]*', GLOB_BRACE) ?: [] as $f) { is_dir($f) && !is_link($f) ? $rmrf($f) : @unlink($f); }
    @rmdir($d);
};
$lp = function (): array { CrossAccount::reset(); return CrossAccount::linkProtection(); };

// ── RHEL Apache, as dnf installs it, plus two sites ─────────────────────────
$w('etc/httpd/conf/httpd.conf', "ServerRoot \"/etc/httpd\"\nDocumentRoot \"/var/www/html\"\n"
 . "<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\n"
 . "<Directory \"/var/www/html\">\n    Options Indexes FollowSymLinks\n    AllowOverride None\n</Directory>\n"
 . "IncludeOptional conf.d/*.conf\n");
$w('etc/httpd/conf.d/welcome.conf', "<LocationMatch \"^/+$\">\n    Options -Indexes\n    ErrorDocument 403 /.noindex.html\n</LocationMatch>\n");
$w('etc/httpd/conf.d/sites.conf', "<VirtualHost *:80>\n  ServerName a.test\n  DocumentRoot /home/a/public_html\n</VirtualHost>\n"
 . "<VirtualHost *:80>\n  ServerName b.test\n  DocumentRoot /home/b/public_html\n</VirtualHost>\n"
 . "<Directory \"/home/*/public_html\">\n  Options Indexes SymLinksIfOwnerMatch\n  AllowOverride FileInfo AuthConfig\n</Directory>\n");
$r = $lp();
t_eq('on', $r['state'], 'THE GAP: plain Apache with SymLinksIfOwnerMatch on every site folder is protected, not "off": ' . $r['detail']);

$w('etc/httpd/conf.d/zz-b.conf', "<Directory /home/b/public_html>\n  Options +FollowSymLinks -SymLinksIfOwnerMatch\n</Directory>\n");
$r = $lp();
t_eq('off', $r['state'], 'one site folder that follows links makes it off');
t_contains($r['detail'], 'b.test', 'naming that site');
t_ok(strpos($r['detail'], 'a.test') === false, 'and not the protected one');
@unlink("$SYS/etc/httpd/conf.d/zz-b.conf");

$w('etc/httpd/conf.d/zz-ao.conf', "<Directory /home/a/public_html>\n  AllowOverride All\n</Directory>\n");
$r = $lp();
t_eq('off', $r['state'], 'a site whose .htaccess may turn FollowSymLinks back on is not protected');
t_contains($r['detail'], 'AllowOverride All', 'and the page says why');
@unlink("$SYS/etc/httpd/conf.d/zz-ao.conf");

$w('etc/httpd/conf.d/zz-rx.conf', "<DirectoryMatch \"^/home/.+\">\n  Options FollowSymLinks\n</DirectoryMatch>\n");
t_eq('unknown', $lp()['state'], 'a regex section setting the link options cannot be followed: unknown, never on');
@unlink("$SYS/etc/httpd/conf.d/zz-rx.conf");

$w('etc/httpd/conf.d/zz-var.conf', "<VirtualHost *:80>\n  DocumentRoot \${SITE_ROOT}\n</VirtualHost>\n");
t_eq('unknown', $lp()['state'], 'a site folder named by a variable: unknown');
@unlink("$SYS/etc/httpd/conf.d/zz-var.conf");

$w('etc/httpd/conf/httpd.conf', "Include conf.d/missing.conf\n");
t_eq('unknown', $lp()['state'], 'a config that cannot be read: unknown');
$rmrf("$SYS/etc/httpd");

// Debian: no site options at all means Apache's default, FollowSymLinks.
$w('etc/apache2/apache2.conf', "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None\n</Directory>\nIncludeOptional sites-enabled/*.conf\n");
$w('etc/apache2/sites-enabled/000-default.conf', "<VirtualHost *:80>\n\tServerName c.test\n\tDocumentRoot /srv/c\n</VirtualHost>\n");
$r = $lp();
t_eq('off', $r['state'], 'Debian site with no Options of its own gets Apache\'s default, FollowSymLinks: off');
t_contains($r['detail'], 'c.test', 'naming it');
$rmrf("$SYS/etc/apache2");

// ── nginx ───────────────────────────────────────────────────────────────────
$w('etc/nginx/nginx.conf', "events {}\nhttp {\n  disable_symlinks if_not_owner;\n  include /etc/nginx/conf.d/*.conf;\n}\n");
$w('etc/nginx/conf.d/a.conf', "server {\n  server_name a.test;\n  root /home/a/public_html;\n}\n");
$r = $lp();
t_eq('on', $r['state'], 'nginx with disable_symlinks if_not_owner: on, not "does not apply": ' . $r['detail']);
$w('etc/nginx/conf.d/b.conf', "server {\n  server_name b.test; # comment\n  disable_symlinks off;\n}\n");
$r = $lp();
t_eq('off', $r['state'], 'one nginx server that follows links: off');
t_contains($r['detail'], 'b.test', 'naming it');
$w('etc/nginx/conf.d/b.conf', "server {\n  server_name b.test;\n  location /x { disable_symlinks off; }\n}\n");
t_eq('unknown', $lp()['state'], 'a location that sets it: unknown');
$w('etc/nginx/nginx.conf', "http {\n  include /etc/nginx/missing.conf;\n}\n");
t_eq('unknown', $lp()['state'], 'an nginx config that cannot be read: unknown');
$rmrf("$SYS/etc/nginx");

// ── cPanel unchanged ────────────────────────────────────────────────────────
$w('etc/apache2/conf/httpd.conf', "<Directory \"/home\">\n Options SymLinksIfOwnerMatch\n</Directory>\nDocumentRoot /home/x\n");
t_eq('off', $lp()['state'], 'cPanel is still judged from SymlinkProtect alone (SERV-90), unchanged');
$w('etc/apache2/conf/httpd.conf', "SymlinkProtect On\n");
t_eq('on', $lp()['state'], 'and SymlinkProtect On is on');
$rmrf("$SYS/etc/apache2");
putenv('SG_SYS_ROOT');

// The page's "how to switch it on" named WHM on every server.
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains($js, 'XACCT_LINK_WHERE[L.server]', 'the advice follows the server: WHM only on cPanel');
t_contains($js, 'disable_symlinks if_not_owner;', 'and nginx is told its own directive');
