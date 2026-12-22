<?php
/**
 * Per-site logs from Apache AND nginx, for every reader (SERV-185).
 *
 * Since 18 Dec 2026, 279 of the 386 production sites log only to
 * /var/log/nginx/domains (cPanel ea-nginx). Three readers were wrong:
 *   - monitor.py's PEAR-installer write check read Apache's domlogs only:
 *     a PEAR config-create web shell on any of those 279 sites was judged by
 *     its bytes alone (tests/test_site_logs_pear.py);
 *   - Bot Shield read the server-wide access_log, which on cPanel carries
 *     almost nothing;
 *   - HTTP flood listed both folders but returned the FIRST one that had
 *     files, so with nginx present the 107 Apache sites were never read, and
 *     cPanel's per-account domlog folders never at all.
 * And the panel said none of it. Both layouts are built here.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/SiteLogs.php';
require_once dirname(__DIR__) . '/backend/lib/HttpFlood.php';
require_once dirname(__DIR__) . '/backend/lib/WPLoginGuard.php';
require_once dirname(__DIR__) . '/backend/lib/BotShield.php';

$box = sys_get_temp_dir() . '/sg-sitelogs-' . getmypid() . '-' . bin2hex(random_bytes(3));
register_shutdown_function(function () use ($box) {
    if (!is_dir($box)) { return; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($box);
});
$apache = "$box/usr/local/apache/domlogs";
$nginx  = "$box/var/log/nginx/domains";
@mkdir("$apache/shopacct", 0755, true);
@mkdir($nginx, 0755, true);
$now = time();
$stamp = function (int $t) { return gmdate('d/M/Y:H:i:s', $t) . ' +0000'; };
$line = function (int $t, string $url, string $ua = 'Mozilla/5.0') use ($stamp) {
    return "198.51.100.7 - - [" . $stamp($t) . "] \"GET $url HTTP/1.1\" 200 512 \"-\" \"$ua\" \"-\"\n";
};
$put = function (string $p, string $body, int $mtime) { file_put_contents($p, $body); touch($p, $mtime); };

// Layout 1: ea-nginx, the site logs only to nginx (279 of 386).
$put("$nginx/nginxonly.test", $line($now - 60, '/') . $line($now - 30, '/wp-login.php', 'nikto/2.5'), $now - 30);
$put("$nginx/nginxonly.test-ssl_log", $line($now - 20, '/cart'), $now - 20);
$put("$nginx/nginxonly.test-bytes_log", "1734567890 512 .\n", $now - 10);
// Layout 2: Apache, cPanel's per-account folder.
$put("$apache/shopacct/apacheonly.test", $line($now - 90, '/'), $now - 90);
// Both: nginx in front, Apache behind (nginx logs more: what it answered itself).
$put("$nginx/both.test", $line($now - 50, '/a.css') . $line($now - 49, '/b.js') . $line($now - 48, '/index.php'), $now - 48);
$put("$apache/both.test", $line($now - 48, '/index.php'), $now - 48);
// Stale: a log nobody wrote for a week.
$put("$apache/old.test", $line($now - 8 * 86400, '/'), $now - 8 * 86400);

SiteLogs::$dirs = [$apache, "$box/etc/apache2/logs/domlogs", $nginx];
SiteLogs::$userdomains = ['nginxonly.test' => 'nacct', 'apacheonly.test' => 'shopacct', 'both.test' => 'bacct',
                          'old.test' => 'oacct', 'nolog.test' => 'zacct'];
SiteLogs::$nginxConf = [];

// ── Discovery ───────────────────────────────────────────────────────────────
$all = SiteLogs::all();
t_ok(isset($all["$nginx/nginxonly.test"]) && isset($all["$nginx/nginxonly.test-ssl_log"]), 'nginx domain logs are found, http and https');
t_ok(isset($all["$apache/shopacct/apacheonly.test"]), 'and Apache logs inside cPanel\'s per-account folder');
t_ok(!isset($all["$nginx/nginxonly.test-bytes_log"]), 'byte logs are not request logs and are skipped');
t_eq(['nginxonly.test', 'https'], SiteLogs::siteOf("$nginx/nginxonly.test-ssl_log"), 'an nginx -ssl_log is the same site, https');
t_eq('nginx', SiteLogs::layout("$nginx/both.test"), 'nginx\'s folder is told apart from Apache\'s');
t_eq(2, count(SiteLogs::dirs()), 'a folder that does not exist is dropped, not reported as read');

$r = SiteLogs::recent(25);
t_eq("$nginx/nginxonly.test-ssl_log", $r[0], 'newest first, across both folders');
t_ok(in_array("$apache/shopacct/apacheonly.test", $r, true) && in_array("$nginx/nginxonly.test", $r, true), 'Apache and nginx logs both make the list');

// ── HTTP flood: the first-folder-wins bug ───────────────────────────────────
$hf = HttpFlood::logFiles(25);
t_ok(in_array("$apache/shopacct/apacheonly.test", $hf, true),
     'HTTP flood reads Apache sites while nginx\'s folder exists (it returned nginx\'s folder alone)');
t_ok(in_array("$nginx/nginxonly.test", $hf, true), 'and nginx-only sites');
t_ok(!in_array("$nginx/nginxonly.test-bytes_log", $hf, true), 'never a byte log');

// ── WP login guard: the shared, de-duplicated folder list ───────────────────
WPLoginGuard::$dirs = null;
$wl = WPLoginGuard::logFiles()['logs'];
t_ok(in_array("$nginx/nginxonly.test", $wl, true) && in_array("$apache/shopacct/apacheonly.test", $wl, true), 'WP login guard reads both layouts');
if (DIRECTORY_SEPARATOR === '/' && @symlink($apache, "$box/apache-link")) {
    SiteLogs::$dirs = [$apache, "$box/apache-link", $nginx];
    t_eq(2, count(SiteLogs::dirs()), 'a domlogs path that links to the other is read once (cPanel Ubuntu): no request counted twice');
    SiteLogs::$dirs = [$apache, "$box/etc/apache2/logs/domlogs", $nginx];
} else {
    echo "NEEDS-LINUX symlinked domlogs de-duplication\n";
}

// ── Bot Shield reads the nginx domain log ───────────────────────────────────
putenv("SG_BOT_LOGS=$box/none/access_log");
if (PHP_OS_FAMILY !== 'Windows') {   // tailFile() runs tail(1)
    $res = (new BotShield())->analyzeLogs();
    t_ok(!isset($res['error']), 'with no server-wide log, Bot Shield still reads the per-site logs instead of reporting nothing');
    $hit = array_filter($res['findings'] ?? [], function ($f) { return stripos($f['user_agent'], 'nikto') !== false; });
    t_eq(1, count($hit), 'the scanner in the nginx-only site\'s log is found');
    t_contains((string) $res['log_file'], 'nginx', 'and the panel says nginx logs were read');
} else {
    echo "NEEDS-LINUX Bot Shield reads logs with tail(1)\n";
}
putenv('SG_BOT_LOGS');

// ── Coverage: per site, per feature, and does ModSecurity see it ────────────
$c = SiteLogs::coverage($now);
$by = [];
foreach ($c['rows'] as $row) { $by[$row['site']] = $row; }
t_eq('no', $by['nginxonly.test']['waf']['sees'], 'nginx-only site: ModSecurity in Apache sees none of its requests, and says so');
t_eq('watched', $by['nginxonly.test']['features']['pear'], 'and the PEAR check watches it');
t_eq('partly', $by['both.test']['waf']['sees'], 'nginx in front of Apache: partly, never a flat yes');
t_eq('yes', $by['apacheonly.test']['waf']['sees'], 'Apache-only site: seen');
t_contains($by['nolog.test']['features']['bot'], 'not watched: no access log', 'a site with no log is "not watched", with the reason');
t_eq('unknown', $by['old.test']['waf']['sees'], 'a week-old log proves nothing: unknown, not yes');
t_eq(1, $c['waf_blind'], 'the summary counts the blind site');
t_eq(1, $c['nginx_only'], 'and the nginx-only sites');
$c2 = SiteLogs::coverage($now, 1);
foreach ($c2['rows'] as $row) { $by2[$row['site']] = $row; }
t_contains($by2['apacheonly.test']['features']['flood'], 'not among the 1 most recently written', 'a per-run cap is stated, not hidden behind "watched"');
SiteLogs::$nginxConf = ["$box/nginx.conf"];
file_put_contents("$box/nginx.conf", "load_module modules/ngx_http_modsecurity_module.so;\nhttp {\n  modsecurity on;\n}\n");
t_eq('yes', SiteLogs::coverage($now)['rows'][array_search('nginxonly.test', array_column(SiteLogs::coverage($now)['rows'], 'site'))]['waf']['sees'],
     'with ModSecurity running in nginx, nginx-only sites are seen');
SiteLogs::$nginxConf = [];

// ── Measured for one site ───────────────────────────────────────────────────
$m = SiteLogs::measure('both.test', $now);
t_eq([3, 1, 2], [$m['nginx_requests'], $m['apache_requests'], $m['unseen_by_apache']],
     'last hour: nginx 3, Apache 1, so 2 requests nginx answered alone were never seen by ModSecurity');
$m = SiteLogs::measure('nginxonly.test', $now);
t_eq(0, $m['apache_requests'], 'nginx-only: Apache saw none');
t_contains($m['note'], 'saw none', 'and the note says ModSecurity saw none');
t_eq(null, SiteLogs::measure('apacheonly.test', $now)['unseen_by_apache'], 'no nginx log: nothing to compare, not a zero');

// ── The panel ───────────────────────────────────────────────────────────────
$api = (string) file_get_contents(dirname(__DIR__) . '/backend/api/index.php');
t_contains($api, "'site-coverage'", 'the WAF API serves per-site coverage');
t_contains(t_fn_body((string) file_get_contents(dirname(__DIR__) . '/frontend/js/app.js'), 'renderSiteCoverage'), 'not seen', 'and the WAF page states what ModSecurity does not see');
