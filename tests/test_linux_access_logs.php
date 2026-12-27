<?php
/**
 * SERV-218: on a server without cPanel the flood guard read no log at all.
 *
 * It read cPanel's per-site folders only (/usr/local/apache/domlogs,
 * /etc/apache2/logs/domlogs, /var/log/nginx/domains). A plain AlmaLinux,
 * Rocky, Ubuntu or Debian server logs to /var/log/httpd/access_log,
 * /var/log/apache2/access.log or /var/log/nginx/access.log, so the 404 storm,
 * rate and (SERV-217) web-shell probe rules saw nothing there: a feature gap
 * between installs that the user rules out. Now the default access logs are
 * read when none of cPanel's folders exist, with the site taken from the file
 * or folder name, and Debian's other_vhosts_access.log parsed.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/HttpFlood.php';

$sb = str_replace('\\', '/', $ctx['sandbox']) . '/lx';
$stamp = date('d/M/Y:H:i:s O');
$line = function (string $ip, string $path, int $st, string $ua = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0') use ($stamp): string {
    return sprintf('%s - - [%s] "GET %s HTTP/1.1" %d 512 "-" "%s"', $ip, $stamp, $path, $st, $ua);
};
$files = [
    'httpd/access_log' => [], 'httpd/ssl_access_log' => [], 'httpd/shop.example-access_log' => [],
    'httpd/blog.example/access_log' => [], 'apache2/access.log' => [], 'apache2/other_vhosts_access.log' => [],
    'nginx/access.log' => [], 'nginx/news.example.access.log' => [],
    'nginx/access.log.1' => [], 'httpd/access_log-20261201' => [], 'httpd/error_log' => [], 'nginx/error.log' => [],
];
foreach ($files as $f => $_) { @mkdir(dirname("$sb/$f"), 0755, true); file_put_contents("$sb/$f", ''); }
SiteLogs::$dirs = [];
SiteLogs::$linuxGlobs = array_map(function ($g) use ($sb) { return str_replace('/var/log/', "$sb/", $g); }, SiteLogs::LINUX_GLOBS);

$got = array_map(function ($p) use ($sb) { return substr($p, strlen($sb) + 1); }, array_keys(SiteLogs::linuxLogs()));
sort($got);
t_eq(['apache2/access.log', 'apache2/other_vhosts_access.log', 'httpd/access_log', 'httpd/blog.example/access_log',
      'httpd/shop.example-access_log', 'httpd/ssl_access_log', 'nginx/access.log', 'nginx/news.example.access.log'], $got,
     'every current default access log is read: Alma/Rocky httpd, Debian/Ubuntu apache2, nginx; never rotated or error logs');
foreach (['httpd/access_log' => ['', 'http'], 'httpd/ssl_access_log' => ['', 'https'], 'httpd/shop.example-access_log' => ['shop.example', 'http'],
          'httpd/blog.example/access_log' => ['blog.example', 'http'], 'apache2/other_vhosts_access.log' => ['', 'http'],
          'nginx/news.example.access.log' => ['news.example', 'http'], 'nginx/access.log' => ['', 'http']] as $f => $want) {
    t_eq($want, SiteLogs::siteOf("$sb/$f"), "$f: the site is read from the name or folder; a server-wide log holds every site ('')");
}
t_eq(['shop.example', 'https'], SiteLogs::siteOf('/usr/local/apache/domlogs/shop.example-ssl_log'), 'cPanel domain logs keep their names');

SiteLogs::$dirs = ["$sb/httpd"];   // a cPanel folder exists: its own logs, not the server's
t_eq([], SiteLogs::linuxLogs(), 'on cPanel the default logs are not read too (nginx access.log there carries almost nothing, and twice)');
SiteLogs::$dirs = [];

// Debian's vhost_combined: "host:port" first.
$r = HttpFlood::parseLine('shop.example:443 192.0.2.9 - - [' . $stamp . '] "GET /wso.php HTTP/1.1" 404 199 "-" "-"');
t_eq(['192.0.2.9', '/wso.php', 404], [$r['ip'] ?? null, $r['path'] ?? null, $r['status'] ?? null], 'other_vhosts_access.log: the visitor is the second field');
$r = HttpFlood::parseLine('2001:db8::7 - - [' . $stamp . '] "GET / HTTP/1.1" 200 199 "-" "x"');
t_eq('2001:db8::7', $r['ip'] ?? null, 'an IPv6 visitor is not taken for a host:port');

// The flood guard on these logs, end to end.
$fx = $ctx['sandbox'] . '/selfip-lx'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.5\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");
GoodBots::$digStub = function (array $a) { return []; };
Database::setSetting('hf_enabled', '1'); Database::setSetting('bf_whitelist', ''); Database::setSetting('hf_miss_threshold', '100');
$probes = ['/wp_filemanager.php', '/abc_hello_world.php', '/222.php', '/wso.php', '/alfa-rex.php', '/up.php', '/c99.php', '/shell.php', '/mini.php', '/priv8.php', '/1.php'];
$put = function (string $f, array $l) use ($sb) { file_put_contents("$sb/$f", implode("\n", $l) . "\n"); };
$l = [];
for ($i = 0; $i < 150; $i++) { $l[] = $line('192.0.2.20', '/missing-' . $i, 404); }            // a 404 storm
foreach (['/', '/about/', '/shop/', '/?wc-ajax=checkout', '/wp-admin/admin-ajax.php', '/blog/hello/'] as $p) {
    for ($i = 0; $i < 30; $i++) { $l[] = $line('192.0.2.21', $p, 200); }                     // a real visitor
}
foreach ($probes as $p) { $l[] = $line('66.249.66.1', $p, 301, 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'); }
$put('nginx/access.log', $l);
$v = []; foreach ($probes as $p) { $v[] = 'news.example:80 192.0.2.22 - - [' . $stamp . '] "GET ' . $p . ' HTTP/1.1" 301 199 "-" "-"'; }
$put('apache2/other_vhosts_access.log', $v);
$s = []; foreach ($probes as $p) { $s[] = $line('192.0.2.23', $p, 302); }
$put('httpd/ssl_access_log', $s);
$res = HttpFlood::analyse();
$k = []; foreach ($res['findings'] as $f) { $k[$f['ip']] = $f['kind']; }
t_eq('scanner', $k['192.0.2.20'] ?? null, 'nginx access.log: a 404 storm is found (was never read)');
if (class_exists('ShellProbes')) {   // SERV-217, on its own branch: these run once both are merged
    t_eq('shell_probe', $k['192.0.2.22'] ?? null, 'Debian other_vhosts_access.log: web-shell probes answered 301 are found');
    t_eq('shell_probe', $k['192.0.2.23'] ?? null, 'httpd ssl_access_log: and answered 302');
} else {
    echo "  (the SERV-217 probe checks run once bug-serv-217 is merged)\n";
}
t_ok(!isset($k['192.0.2.21']), 'a real visitor is not');
t_ok(!isset($k['66.249.66.1']), 'nor a verified Googlebot fetching the same shell paths');
GoodBots::$digStub = null; SiteLogs::$linuxGlobs = null; SiteLogs::$dirs = null;
