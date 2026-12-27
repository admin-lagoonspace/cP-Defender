<?php
/**
 * SERV-137: one inventory of accounts, sites, domains and document roots.
 *
 * Nine places read /var/cpanel/users and /var/cpanel/userdata. On a server
 * without cPanel each of them saw no sites, no domains and no document
 * roots, so every per-site feature silently did nothing (user, 18 Dec 2026:
 * "there should be absolutely no difference in both installations").
 * SiteInventory reads cPanel's files where they exist and Apache's and
 * nginx's own configuration where they do not, and lists what it could not
 * resolve instead of dropping it.
 *
 * Owners on plain Linux need real users and chown: that part runs as root on
 * Linux (testlinux) and is skipped, with a note, elsewhere.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/SiteInventory.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
$w = function (string $root, string $rel, string $c): void { @mkdir(dirname("$root/$rel"), 0755, true); file_put_contents("$root/$rel", $c); };

// ── parsers (pure) ──────────────────────────────────────────────────────────
$a = SiteInventory::parseApache("ServerRoot \"/etc/httpd\"\nInclude conf.d/*.conf\nDocumentRoot \"/var/www/html\"\n"
    . "<VirtualHost *:80>\n  ServerName Shop.Example:80\n  ServerAlias www.shop.example\n  DocumentRoot \${WWW}/shop\n"
    . "  CustomLog \"logs/shop-access.log\" combined\n  <FilesMatch \\.php$>\n    SetHandler \"proxy:unix:/run/php-fpm/shop.sock|fcgi://localhost\"\n  </FilesMatch>\n</VirtualHost>\n",
    ['WWW' => '/srv/www']);
t_eq('', $a['error'], 'an ordinary httpd.conf parses');
t_eq(['shop.example', 'www.shop.example'], $a['vhosts'][0]['names'] ?? [], 'ServerName first, lower case, port dropped; then aliases');
t_eq('/srv/www/shop', $a['vhosts'][0]['docroot'] ?? '', 'Debian envvars are expanded');
t_contains((string) ($a['vhosts'][0]['php'] ?? ''), 'proxy:unix:/run/php-fpm/shop.sock', 'the FPM socket is the PHP handler');
t_eq('/var/www/html', $a['global_docroot'], 'the main DocumentRoot is kept');
t_eq(['conf.d/*.conf'], $a['includes'], 'Includes are returned to be followed');
t_ok(SiteInventory::parseApache("<VirtualHost *:80>\nServerName x\n")['error'] !== '', 'an unclosed VirtualHost is an error, not a guess');

$n = SiteInventory::parseNginx("http { include /etc/nginx/conf.d/*.conf;\n server { listen 80; server_name blog.example www.blog.example;\n"
    . " root /home/bob/blog; access_log /var/log/nginx/blog.log;\n location ~ \\.php$ { fastcgi_pass unix:/run/php/bob.sock; } }\n"
    . " server { server_name _; location / { root \"/var/www/default\"; } } }");
t_eq('', $n['error'], 'an ordinary nginx.conf parses');
t_eq(['blog.example', 'www.blog.example'], $n['servers'][0]['names'] ?? [], 'server_name with an alias');
t_eq('/home/bob/blog', $n['servers'][0]['docroot'] ?? '', 'the server root');
t_eq('unix:/run/php/bob.sock', $n['servers'][0]['php'] ?? '', 'fastcgi_pass is the PHP handler');
t_eq('/var/www/default', $n['servers'][1]['docroot'] ?? '', 'a root only in location / counts when the server has none');
t_ok(SiteInventory::parseNginx("server { root /x;")['error'] !== '', 'an unclosed block is an error');

// ── cPanel: read exactly as the nine readers did ────────────────────────────
$cp = "$sb/cp";
$w($cp, 'var/cpanel/users/alice', "DNS=alice.example\nDNS1=addon.example\nPHPVERSION=ea-php82\n");
$w($cp, 'var/cpanel/users/root', "DNS=host.example\n");
$w($cp, 'var/cpanel/userdata/alice/main', "main_domain: alice.example\n");
$w($cp, 'var/cpanel/userdata/alice/alice.example', "documentroot: /home/alice/public_html\nservername: alice.example\nserveralias: www.alice.example\nphpversion: ea-php82\n");
$w($cp, 'var/cpanel/userdata/alice/alice.example_SSL', "documentroot: /home/alice/public_html\nservername: alice.example\n");
$w($cp, 'var/cpanel/userdata/alice/addon.example', "documentroot: /home/alice/addon\nservername: addon.example\n");
$w($cp, 'var/cpanel/userdata/alice/alice.example.cache', "documentroot: /nowhere\n");
@mkdir("$cp/home/alice", 0755, true);
SiteInventory::setRoot($cp);
SiteInventory::setCacheFile("$sb/inv-cp.json");
$inv = SiteInventory::get(true);
t_eq('cpanel', $inv['source'], 'cPanel files present: cPanel is the source');
t_eq(['alice'], array_keys($inv['accounts']), 'accounts from /var/cpanel/users, root excluded');
t_eq(['alice.example', 'addon.example'], SiteInventory::domainsFor('alice'), 'domains from DNS= lines, as before');
t_eq('ea-php82', SiteInventory::phpFor('alice'), 'PHP version from PHPVERSION=');
t_eq(2, count(SiteInventory::sitesOf('alice')), 'a domain and its _SSL twin are one site; .cache and main are not sites');
t_ok(isset(SiteInventory::docroots()['/home/alice/addon']), 'every documentroot is listed');
t_eq('addon.example', SiteInventory::siteForPath('/home/alice/addon/wp-login.php')['domain'] ?? '', 'a file maps to the deepest document root holding it');
t_eq('alice.example', SiteInventory::siteForPath('/home/alice/public_html/x.php')['domain'] ?? '', 'and the main site otherwise');
t_eq('/home/alice/public_html', SiteInventory::siteForDomain('www.alice.example')['docroot'] ?? '', 'an alias finds its site');

// ── plain Linux: Apache and nginx ──────────────────────────────────────────
$pl = "$sb/pl";
$w($pl, 'etc/httpd/conf/httpd.conf', "ServerRoot \"/etc/httpd\"\nDocumentRoot \"/var/www/html\"\nIncludeOptional conf.d/*.conf\nInclude /opt/elsewhere/x.conf\n");
$w($pl, 'etc/httpd/conf.d/a.conf', "<VirtualHost *:80>\nServerName a.example\nServerAlias www.a.example\nDocumentRoot /srv/a\n</VirtualHost>\n"
    . "<VirtualHost *:443>\nServerName a.example\nDocumentRoot /srv/a\n</VirtualHost>\n");
$w($pl, 'etc/httpd/conf.d/redirect.conf', "<VirtualHost *:80>\nServerName gone.example\nRedirect / https://elsewhere/\n</VirtualHost>\n");
$w($pl, 'etc/httpd/conf.d/broken.conf', "<VirtualHost *:80>\nServerName broken.example\n");
$w($pl, 'etc/httpd/conf.d/missing.conf', "<VirtualHost *:80>\nServerName nodir.example\nDocumentRoot /srv/nodir\n</VirtualHost>\n");
$w($pl, 'etc/nginx/nginx.conf', "http { include /etc/nginx/sites-enabled/*; }");
$w($pl, 'etc/nginx/sites-enabled/b', "server { server_name b.example; root /srv/b; }");
foreach (['/srv/a', '/srv/b', '/var/www/html'] as $d) { @mkdir("$pl$d", 0755, true); }
SiteInventory::setRoot($pl);
SiteInventory::setCacheFile("$sb/inv-pl.json");
$inv = SiteInventory::get(true);
t_eq('vhosts', $inv['source'], 'no cPanel: Apache and nginx are the source');
$by = [];
foreach ($inv['sites'] as $s) { $by[$s['domain']] = $s; }
t_ok(isset($by['a.example'], $by['b.example']), 'an Apache vhost and an nginx server are both found');
t_eq(['www.a.example'], $by['a.example']['aliases'] ?? [], 'the port 80 and 443 vhosts of one name are one site, with its alias');
t_eq('nginx vhost', $by['b.example']['source'] ?? '', 'each site says where it came from');
$why = implode("\n", array_map(function ($u) { return basename($u['file']) . ': ' . $u['reason']; }, $inv['unresolved']));
t_contains($why, 'broken.conf: not read:', 'a broken vhost file is named, and the others are still found');
t_contains($why, 'nodir.example', 'a document root that does not exist is listed, not dropped');
t_contains($why, 'gone.example', 'a redirect-only vhost is listed with why');
t_contains($why, 'Include outside /etc/httpd', 'an Include outside the web server directories is not followed, and that is said');
if (function_exists('posix_getpwuid') && function_exists('posix_geteuid') && posix_geteuid() === 0 && @posix_getpwnam('nobody')) {
    t_eq('server', $by['a.example']['owner'] ?? '', 'a root-owned document root belongs to "server"');
} else {
    echo "NOTE owners by uid need Linux as root: run on testlinux\n";
}

// ── /var/www/<site> served directly (Wasooli 1, 18 Dec): the vhost decides ──
// Plain Linux sites often live at /var/www/<site>/ with no html/ below. Only
// the DocumentRoot / root says where; no directory layout is assumed.
$vw = "$sb/vw";
$w($vw, 'etc/apache2/apache2.conf', "IncludeOptional sites-enabled/*.conf\n");
$w($vw, 'etc/apache2/sites-enabled/blog.conf', "<VirtualHost *:80>\nServerName blog.example\nDocumentRoot /var/www/blog\n</VirtualHost>\n");
$w($vw, 'etc/nginx/nginx.conf', "http { include /etc/nginx/conf.d/*.conf; }");
$w($vw, 'etc/nginx/conf.d/shop.conf', "server { server_name shop.example; root /var/www/shop; }");
foreach (['/var/www/blog', '/var/www/shop'] as $d) { @mkdir("$vw$d", 0755, true); }
SiteInventory::setRoot($vw);
SiteInventory::setCacheFile("$sb/inv-vw.json");
SiteInventory::get(true);
t_eq('/var/www/blog', SiteInventory::siteForDomain('blog.example')['docroot'] ?? '', 'an Apache site served from /var/www/<site> itself is found, at that path');
t_eq('/var/www/shop', SiteInventory::siteForDomain('shop.example')['docroot'] ?? '', 'and an nginx one');
t_ok(isset(SiteInventory::docroots()['/var/www/blog'], SiteInventory::docroots()['/var/www/shop']),
     'both are document roots every per-site check uses (CMS Guard, noscan, cleaner)');
t_eq('blog.example', SiteInventory::siteForPath('/var/www/blog/wp-content/x.php')['domain'] ?? '', 'a file there maps to its site');

// ── a vhost added in the same second the inventory was built ───────────────
// mtimes have one-second resolution. A site added in the second the cache was
// built leaves its folder's mtime unchanged against the stamp, and the cache
// looked fresh for up to 10 minutes without it. Simulated: the build is moved
// to the second of the newest stamp, then a site is added and the folder's
// mtime is put back to that same second.
$ss = "$sb/samesec";
$w($ss, 'etc/apache2/apache2.conf', "IncludeOptional sites-enabled/*.conf\n");
$w($ss, 'etc/apache2/sites-enabled/one.conf', "<VirtualHost *:80>\nServerName one.example\nDocumentRoot /var/www/one\n</VirtualHost>\n");
foreach (['/var/www/one', '/var/www/two'] as $d) { @mkdir("$ss$d", 0755, true); }
$cf = "$sb/inv-samesec.json";
SiteInventory::setRoot($ss);
SiteInventory::setCacheFile($cf);
SiteInventory::get(true);
$c = json_decode((string) file_get_contents($cf), true);
$sec = max(array_values($c['stamps']));
$c['built_at'] = $sec;
file_put_contents($cf, json_encode($c, JSON_UNESCAPED_SLASHES));
SiteInventory::reset();
t_ok(SiteInventory::siteForDomain('one.example') !== null, 'precondition: the cache is read back');
$en = "$ss/etc/apache2/sites-enabled";
$w($ss, 'etc/apache2/sites-enabled/two.conf', "<VirtualHost *:80>\nServerName two.example\nDocumentRoot /var/www/two\n</VirtualHost>\n");
touch("$en/two.conf", $sec); touch($en, $sec); clearstatcache();
SiteInventory::reset();
t_eq('/var/www/two', SiteInventory::siteForDomain('two.example')['docroot'] ?? '',
     'a site added in the same second as the build is seen at once, not 10 minutes later');
// And a cache built after everything it read is still used as it is: the
// check costs a rebuild only when a stamp falls in the build's own second.
$c2 = json_decode((string) file_get_contents($cf), true);
$c2['built_at'] = max(array_values($c2['stamps'])) + 1;
$c2['sites'][] = ['owner' => 'server', 'domain' => 'cached-only.example', 'aliases' => [], 'docroot' => '/var/www/one',
                  'php' => null, 'log' => null, 'source' => 'apache', 'file' => 'x'];
file_put_contents($cf, json_encode($c2, JSON_UNESCAPED_SLASHES));
SiteInventory::reset();
t_ok(SiteInventory::siteForDomain('cached-only.example') !== null,
     'a cache newer than every file it read is not rebuilt (no rebuild on every call)');

// ── neither: accounts from home directories, sites unknown ───────────────────
$hm = "$sb/hm";
@mkdir("$hm/home/carol", 0755, true);
SiteInventory::setRoot($hm);
SiteInventory::setCacheFile("$sb/inv-hm.json");
Database::setSetting('scan_paths', '/home');
$inv = SiteInventory::get(true);
t_eq('homes', $inv['source'], 'no cPanel and no web server config: home directories');
t_ok(!SiteInventory::sitesKnown() && isset($inv['accounts']['carol']), 'accounts are listed and sites are "unknown", never "none"');

// ── cache: rebuilt when a file it read changes ──────────────────────────────
SiteInventory::setRoot($pl);
SiteInventory::setCacheFile("$sb/inv-pl.json");
SiteInventory::get(true);
SiteInventory::reset();
t_eq(SiteInventory::get()['built_at'], json_decode(file_get_contents("$sb/inv-pl.json"), true)['built_at'], 'a fresh cache is reused');
$w($pl, 'etc/nginx/sites-enabled/b', "server { server_name b2.example; root /srv/b; }");
touch("$pl/etc/nginx/sites-enabled/b", time() + 5);
SiteInventory::reset();
t_ok(SiteInventory::siteForDomain('b2.example') !== null, 'a changed vhost file is read again at once, not after 10 minutes');

// ── R3: nothing else names cPanel's files (enforced once callers are wired) ──
SiteInventory::setRoot(null);
SiteInventory::setCacheFile(null);
