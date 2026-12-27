<?php
/**
 * HTTP flood, scanner detection and Bot Shield read each site's own log on a
 * server without cPanel (SERV-138; Shakaal 2 P1 and P2, 18 Dec 2026).
 *
 * P1: HttpFlood read only cPanel's domain logs. On a plain AlmaLinux Apache
 * server logFiles() was [], analyse() said {"scanned":0,"logs":0}, through 160
 * sqlmap and Nikto requests to a real site. P2: Bot Shield read the one main
 * access_log (1,777 lines); a site with its own CustomLog took the same 160
 * requests and none were seen.
 *
 * Now both read every site's log from the site inventory (SERV-137), the web
 * servers' access logs and the defaults. A log in a format that is not
 * common/combined, missing or unreadable is "not watched", never quiet. A
 * rotation inside the window loses no lines. This server's own addresses are
 * never blocked.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/SiteLogs.php';
require_once $ctx['repo'] . '/backend/lib/SiteInventory.php';
require_once $ctx['repo'] . '/backend/lib/HttpFlood.php';
require_once $ctx['repo'] . '/backend/lib/BotShield.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$R  = "$sb/root";
$mk = function (string $p, string $body) use ($R): void { @mkdir(dirname($R . $p), 0755, true); file_put_contents($R . $p, $body); };

$OWN = '198.51.100.250';     // this server
$BAD = '203.0.113.66';       // the scanner
$now = time();
$line = function (string $ip, int $ts, string $path, int $status, string $ua = 'Mozilla/5.0') {
    return $ip . ' - - [' . date('d/M/Y:H:i:s O', $ts) . '] "GET ' . $path . ' HTTP/1.1" ' . $status . ' 512 "-" "' . $ua . '"' . "\n";
};

// A plain Apache server: two vhosts, one with its own CustomLog; nginx with a
// custom log_format; the inventory finds the vhosts.
$mk('/etc/httpd/conf/httpd.conf', "ServerRoot \"/etc/httpd\"\nIncludeOptional conf.d/*.conf\n");
$mk('/etc/httpd/conf.d/shop.conf', "<VirtualHost *:80>\n ServerName shop.example\n DocumentRoot /srv/shop\n CustomLog /srv/logs/shop-access.log combined\n</VirtualHost>\n"
   . "<VirtualHost *:80>\n ServerName blog.example\n DocumentRoot /srv/blog\n CustomLog logs/blog-gone.log combined\n</VirtualHost>\n");
@mkdir("$R/srv/shop", 0755, true); @mkdir("$R/srv/blog", 0755, true);
$mk('/etc/nginx/nginx.conf', "http { server { server_name odd.example; root /srv/shop; access_log /var/log/nginx/odd.log custom; } }\n");
$mk('/var/log/nginx/odd.access.log', "ts=1734500000 ip=203.0.113.9 path=/ status=200\n");

$shop = '';
for ($i = 0; $i < 70; $i++) { $shop .= $line($BAD, $now - 30, '/wp-content/x' . $i . '.php', 404, 'sqlmap/1.7'); }
for ($i = 0; $i < 70; $i++) { $shop .= $line($OWN, $now - 30, '/missing' . $i, 404, 'Nikto/2.5'); }
$shop .= $line('127.0.0.2', $now - 30, '/x', 404, 'sqlmap/1.7');   // loopback: a local probe, never a block
for ($i = 0; $i < 250; $i++) { $shop .= $line('192.0.2.' . (1 + $i % 50), $now - 20, '/xmlrpc.php', 200); }
$mk('/srv/logs/shop-access.log', $shop);
// The rotation: the first 60 of the scanner's misses went to the copy
// logrotate made a minute ago.
$old = '';
for ($i = 0; $i < 60; $i++) { $old .= $line($BAD, $now - 90, '/.env' . $i, 404, 'sqlmap/1.7'); }
$mk('/srv/logs/shop-access.log-20261218', $old);
$mk('/var/log/httpd/access_log', $line('192.0.2.77', $now - 10, '/', 200));
$mk('/var/log/httpd/ssl_access_log', $line('192.0.2.78', $now - 10, '/', 200, 'masscan/1.3'));
$mk('/var/log/httpd/error_log', "[error] not a request log\n");
$mk('/var/log/httpd/access_log-20261210', $line('192.0.2.79', $now - 9999, '/', 200));
$mk('/proc/net/fib_trie', "  |-- $OWN\n     /32 host LOCAL\n");
putenv("SG_SELF_IP_FILES=fib=$R/proc/net/fib_trie,inet6=$R/none,mainip=$R/none,ips=$R/none,cpnat=$R/none");

SiteInventory::setRoot($R);
SiteInventory::setCacheFile("$sb/site-inventory.json");
SiteInventory::setCpanelUsersDir("$R/var/cpanel/users");
SiteInventory::setUserdataDir("$R/var/cpanel/userdata");
SiteLogs::setRoot($R);

// ── What is read, and what is not ───────────────────────────────────────────
$f = SiteLogs::files();
$w = array_map(function ($p) use ($R) { return substr($p, strlen($R)); }, array_keys($f['watched']));
t_ok(in_array('/srv/logs/shop-access.log', $w, true), 'THE P2 MISS: a site\'s own CustomLog is read: ' . implode(' ', $w));
t_ok(in_array('/var/log/httpd/ssl_access_log', $w, true), 'the HTTPS log beside access_log is read');
t_ok(in_array('/var/log/httpd/access_log', $w, true), 'and the server\'s main log');
t_ok(!in_array('/var/log/httpd/error_log', $w, true), 'an error log is not read as requests');
t_ok(!in_array('/var/log/httpd/access_log-20261210', $w, true), 'a rotated copy is not listed as a live log');
$why = [];
foreach ($f['not_watched'] as $n) { $why[$n['path']] = $n['reason']; }
t_eq('format', $why['/var/log/nginx/odd.access.log'] ?? null, 'A LOG IN A FORMAT IT CANNOT PARSE IS "not watched: format", not a quiet site');
$gone = array_values(array_filter($f['not_watched'], function ($n) { return ($n['site'] ?? '') === 'blog.example'; }));
t_ok(count($gone) === 1, 'a vhost log that does not exist is listed as not watched, with its site');
t_eq(2000, SiteLogs::MAX_FILES, 'at most 2,000 log files');
t_eq(52428800, SiteLogs::BYTES_PER_RUN, 'at most 50 MB read a run');

// ── HTTP flood: 404 storm, xmlrpc flood, own address ────────────────────────
Database::setSetting('bf_whitelist', '');
Database::setSetting('hf_admin_ips', '');
Database::setSetting('hf_window', '300');
Database::setSetting('hf_miss_threshold', '100');
Database::setSetting('hf_rate_threshold', '600');
Database::setSetting('hf_endpoint_threshold', '200');
$logs = HttpFlood::logFiles();
t_ok(count($logs) >= 3, 'THE P1 MISS: flood detection finds logs on a server without cPanel (' . count($logs) . ')');
$a = HttpFlood::analyse();
$by = [];
foreach ($a['findings'] as $x) { $by[$x['ip']] = $x; }
t_ok(isset($by[$BAD]) && $by[$BAD]['kind'] === 'scanner',
     'the 404 storm is caught: 70 misses now + 60 in the copy rotated a minute ago (130 >= 100)');
t_ok(!isset($by[$OWN]), 'THIS SERVER\'S OWN ADDRESS IS NEVER A FINDING, read from /proc on a server without cPanel files');
$paths = array_column($a['endpoints'], 'path');
t_ok(in_array('/xmlrpc.php', $paths, true), 'the xmlrpc flood from 50 addresses is caught');
$st = HttpFlood::status();
t_ok(count($st['logs_not_watched']) >= 2, 'the panel is told which logs are not watched');

// Without the rotated copy the same storm is 70 misses: below the threshold.
rename("$R/srv/logs/shop-access.log-20261218", "$R/srv/logs/moved-away");
$a2 = HttpFlood::analyse();
$by2 = array_column($a2['findings'], 'ip');
t_ok(!in_array($BAD, $by2, true), 'and it is the rotated copy that made the difference (control)');
rename("$R/srv/logs/moved-away", "$R/srv/logs/shop-access.log-20261218");

// ── Bot Shield ──────────────────────────────────────────────────────────────
putenv('SG_BOT_LOGS');
SiteLogs::reset();
$bs = new BotShield();
$r = $bs->analyzeLogs();
$ips = array_unique(array_column($r['findings'], 'ip'));
t_ok(in_array($BAD, $ips, true), 'BOT SHIELD SEES THE SCANNER IN THE SITE\'S OWN LOG (P2)');
t_ok(in_array('192.0.2.78', $ips, true), 'and the one in the HTTPS log');
t_ok(!in_array($OWN, $ips, true), 'and never this server\'s own address');
t_ok(!in_array('127.0.0.2', $ips, true), 'nor a loopback address (testlinux: 80 local sqlmap lines from 127.0.0.2 were findings)');
t_ok(($r['log_count'] ?? 0) >= 3, 'every readable log was read, not just the first (' . ($r['log_count'] ?? 0) . ')');
$st = $bs->getStats();
t_ok($st['log_count'] >= 3 && count($st['logs_not_watched']) >= 2, 'the panel gets the count and the logs not watched');

// Common format (no user agent) cannot show a bot: not watched, for Bot Shield only.
$mk('/var/log/httpd/plain_access_log', "192.0.2.80 - - [" . date('d/M/Y:H:i:s O') . "] \"GET / HTTP/1.1\" 200 512\n");
SiteLogs::reset();
$lt = BotShield::logsToRead();
$nw = array_column($lt['not_watched'], 'reason', 'path');
t_contains((string) ($nw["$R/var/log/httpd/plain_access_log"] ?? ''), 'no user agent', 'a common-format log is not watched by Bot Shield, and says why');
t_ok(in_array("$R/var/log/httpd/plain_access_log", HttpFlood::logFiles(), true), 'while flood detection, which needs no user agent, reads it');

// ── The vhost's own LogFormat / log_format ──────────────────────────────────
// A server that logs "%v %h ..." (vhost first, as Debian's vhost_combined does)
// matched no fixed common/combined pattern: every line was dropped, silently.
t_eq(['ip', 'time', 'request', 'status', 'ua'],
     SiteLogs::compile('%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"', 'apache')['fields'] ?? null,
     'Apache combined compiles to the five fields read');
t_eq(null, SiteLogs::compile('%t "%r" %>s', 'apache'), 'a format without the client address cannot show an attacker: not supported');
$ng = SiteLogs::compile('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"', 'nginx');
$p = SiteLogs::parse('203.0.113.5 - - [' . date('d/M/Y:H:i:s O') . '] "GET /.env HTTP/1.1" 404 12 "-" "sqlmap/1.7" "-"', $ng);
t_eq(['203.0.113.5', '/.env', 404, 'sqlmap/1.7'], $p === null ? null : [$p['ip'], $p['path'], $p['status'], $p['ua']],
     'an nginx log_format with an extra field is parsed by its own definition');

$mk('/etc/httpd/conf.d/vf.conf', "LogFormat \"%v %h %l %u %t \\\"%r\\\" %>s %b \\\"%{User-Agent}i\\\"\" vhostua\n"
   . "LogFormat \"%t \\\"%r\\\" %>s\" noclient\n"
   . "<VirtualHost *:80>\n ServerName vf.example\n DocumentRoot /srv/vf\n CustomLog /srv/logs/vf.log vhostua\n</VirtualHost>\n"
   . "<VirtualHost *:80>\n ServerName nc.example\n DocumentRoot /srv/vf\n CustomLog /srv/logs/nc.log noclient\n</VirtualHost>\n");
@mkdir("$R/srv/vf", 0755, true);
$VF = '203.0.113.77';
$vf = '';
for ($i = 0; $i < 110; $i++) {
    $vf .= 'vf.example ' . $VF . ' - - [' . date('d/M/Y:H:i:s O', $now - 15) . '] "GET /wp-' . $i . '.php HTTP/1.1" 404 9 "Nikto/2.5"' . "\n";
}
$mk('/srv/logs/vf.log', $vf);
$mk('/srv/logs/nc.log', '[' . date('d/M/Y:H:i:s O') . '] "GET / HTTP/1.1" 200' . "\n");
SiteLogs::reset();
SiteInventory::get(true);   // the inventory stamps mtimes in seconds: a vhost added in the same second is seen on the next build
$f = SiteLogs::files();
t_ok(isset($f['watched']["$R/srv/logs/vf.log"]), 'a log in a declared vhost format is watched');
$why = array_column($f['not_watched'], 'reason', 'path');
t_eq('format', $why['/srv/logs/nc.log'] ?? null, 'a declared format with no client address is "not watched: format"');
$a = HttpFlood::analyse();
t_ok(in_array($VF, array_column($a['findings'], 'ip'), true),
     'THE FORMAT IS READ, NOT GUESSED: 110 misses in a "%v %h ..." log are a scanner');
$r = (new BotShield())->analyzeLogs();
t_ok(in_array($VF, array_column($r['findings'], 'ip'), true), 'and Bot Shield reads the user agent at its declared place');

// ── Offsets: every new line once, rotation followed by inode ────────────────
SiteLogs::resetOffsets();
Database::setSetting('log_offsets_t', '');
$L = "$sb/off/access_log"; @mkdir(dirname($L), 0755, true);
file_put_contents($L, "a\nb\nc\n");
t_eq(['a', 'b', 'c'], SiteLogs::readNew('t', $L, 1048576, 100)['lines'], 'first read: what is there');
file_put_contents($L, "d\ne\n", FILE_APPEND);
t_eq(['d', 'e'], SiteLogs::readNew('t', $L, 1048576, 100)['lines'], 'then only what was added');
file_put_contents($L, "f", FILE_APPEND);
t_eq([], SiteLogs::readNew('t', $L, 1048576, 100)['lines'], 'a line still being written is not read');
file_put_contents($L, "g\nh\ni\nj\nk\n", FILE_APPEND);
t_eq(['fg', 'h', 'i'], SiteLogs::readNew('t', $L, 1048576, 3)['lines'], 'once complete it is; a line cap stops early');
t_eq(['j', 'k'], SiteLogs::readNew('t', $L, 1048576, 3)['lines'], 'and the rest comes next time, nothing skipped');
SiteLogs::resetOffsets();
t_eq([], SiteLogs::readNew('t', $L, 1048576, 100)['lines'], 'the offsets are kept in the database between runs');
file_put_contents($L, "x\n");
t_eq(['x'], SiteLogs::readNew('t', $L, 1048576, 100)['lines'], 'a truncated log (copytruncate) is read from the start');
if (PHP_OS_FAMILY !== 'Windows') {
    file_put_contents($L, "y\nz\n", FILE_APPEND);          // written just before the rotation
    rename($L, "$L.1");
    file_put_contents($L, "new1\n");
    $r = SiteLogs::readNew('t', $L, 1048576, 100);
    t_eq(['y', 'z', 'new1'], $r['lines'], 'ROTATION LOSES NO LINES: the old file\'s rest by its inode, then the new file');
    t_ok($r['rotated'], 'and says it followed a rotation');
} else { echo "NEEDS-LINUX rotation is followed by inode\n"; }

// The scheduler's run reads only new lines; nothing new is not "empty".
$bs = new BotShield();
$bs->runAnalysis(true);
$r2 = $bs->runAnalysis(true);
t_eq(0, $r2['requests_analyzed'], 'a second scheduled run straight after reads nothing new');
t_eq(false, $bs->getStats()['log_empty'], 'and that is not reported as an empty log');
$sched = (string) file_get_contents($ctx['repo'] . '/backend/cron/scheduler.php');
t_contains($sched, '(new BotShield())->runAnalysis(true)', 'the scheduler reads by offset');

// ── The panel ───────────────────────────────────────────────────────────────
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'loadBotShield'), 'notWatchedText(d?.logs_not_watched)', 'Bot Shield\'s tile names the logs not watched');
t_contains($js, 'notWatchedText(d.logs_not_watched)', 'HTTP flood\'s state line does too');


