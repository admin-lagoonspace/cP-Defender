<?php
/**
 * WordPress sign-in brute force is counted per address, HTTP and HTTPS
 * together, and blocked (SERV-135).
 *
 * Prod, 18 Dec 2026: about 500 WordPress sign-in tries in one hour from one
 * address, to wp-login.php over plain HTTP (302 to HTTPS), and nothing was
 * blocked. Nothing in the product counted them: BruteForce reads SSH,
 * cPanel, mail and FTP logs; HttpFlood counts many addresses against one
 * path (200 in 5 minutes); Bot Shield goes by user agent. cPanel writes HTTP
 * to <domain> and HTTPS to <domain>-ssl_log, and neither was read per
 * address. On the old code this file stops at the require: there is no
 * counter to test.
 *
 * The firewall is replaced by a seam (block + read-back of the deny list);
 * the logs are real files in the sandbox.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPLoginGuard.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$dl = "$sb/domlogs";
@mkdir("$dl/acct1", 0755, true);
WPLoginGuard::$dirs = [$dl];

$now = 1797580800;   // 2026-12-18 08:00 UTC
WPLoginGuard::$clock = function () use (&$now) { return $now; };
$blocked = []; $deny = []; $refuse = null;
WPLoginGuard::$blocker = function (string $ip, string $reason, int $secs) use (&$blocked, &$deny, &$refuse) {
    if ($refuse !== null) return ['success' => false, 'error' => $refuse];
    $blocked[$ip] = $secs; $deny[] = $ip;
    return ['success' => true];
};
WPLoginGuard::$denyList = function () use (&$deny) { return $deny; };

$line = function (string $ip, string $method, string $uri, int $code, int $at) {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', $at) . ' +0000] "' . $method . ' ' . $uri . ' HTTP/1.1" ' . $code
         . ' 0 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"' . "\n";
};
$append = function (string $file, string $ip, string $method, string $uri, int $code, int $n, int $at) use ($line) {
    $s = '';
    for ($i = 0; $i < $n; $i++) $s .= $line($ip, $method, $uri, $code, $at + $i);
    file_put_contents($file, $s, FILE_APPEND);
};
$last = function (string $ip) {
    return Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', [$ip]);
};

// First sight of the logs: nothing in them yet.
$http  = "$dl/acct1/example-one.test";
$https = "$dl/acct1/example-one.test-ssl_log";
$two   = "$dl/example-two.test";
foreach ([$http, $https, $two] as $f) file_put_contents($f, '');
file_put_contents("$dl/example-one.test-bytes_log", "185.220.101.7 1234\n");
WPLoginGuard::run();

// ── 20 tries over plain HTTP, answered 302: at the limit, not over it ───────
$A = '185.220.101.7';
$append($http, $A, 'POST', '/wp-login.php', 302, 20, $now - 120);
$r = WPLoginGuard::run();
t_eq(0, $r['over'], '20 tries is the limit, not over it');
t_ok(!isset($blocked[$A]), 'so the address is not blocked yet');

// ── The 21st: blocked, over HTTP, which the old code never read ─────────────
$append($http, $A, 'POST', '/wp-login.php', 302, 1, $now - 10);
$r = WPLoginGuard::run();
t_eq(3600, $blocked[$A] ?? null, 'the 21st plain-HTTP try (302 to HTTPS) blocks the address for 60 minutes');
$b = $last($A);
t_eq(['blocked', 21, 21, 0], [$b['status'] ?? null, (int) $b['tries'], (int) $b['http'], (int) $b['https']],
     'recorded as blocked, read back from the deny list, with the HTTP/HTTPS split');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM security_events WHERE type = 'wp_login_bruteforce' AND source_ip = ?", [$A])['c'],
     'one event for the operator');

// Not counted twice: the next run reads only new bytes.
$r = WPLoginGuard::run();
t_eq(0, $r['hits'], 'a second run reads no line twice');
t_eq(1, count(Database::fetchAll('SELECT id FROM wpl_blocks WHERE ip = ?', [$A])), 'and does not block again while the block stands');

// ── HTTPS alone, and HTTP + HTTPS mixed over two sites ──────────────────────
$S = '45.95.147.3';
$append($https, $S, 'POST', '/wp-login.php', 200, 21, $now - 60);
WPLoginGuard::run();
t_eq('blocked', $last($S)['status'] ?? null, 'the same over HTTPS is blocked too');

$M = '91.92.240.11';
$append($http, $M, 'POST', '/xmlrpc.php', 403, 8, $now - 60);
$append($https, $M, 'POST', '/blog/wp-login.php?redirect_to=x', 200, 7, $now - 50);
$append($two, $M, 'POST', '/wp-login.php', 302, 6, $now - 40);
WPLoginGuard::run();
$b = $last($M);
t_eq(['blocked', 21, 14, 7], [$b['status'] ?? null, (int) ($b['tries'] ?? 0), (int) ($b['http'] ?? 0), (int) ($b['https'] ?? 0)],
     'xmlrpc and wp-login, HTTP and HTTPS, two sites, 200/302/403: counted together for one address');
t_ok(strpos((string) $b['sites'], 'example-one.test') !== false && strpos((string) $b['sites'], 'example-two.test') !== false, 'with every site named');

// ── Not counted: a normal sign-in, the editor, the REST API ─────────────────
$U = '81.2.69.142';
$append($https, $U, 'POST', '/wp-login.php', 302, 3, $now - 30);
$append($https, $U, 'POST', '/wp-admin/admin-ajax.php', 200, 200, $now - 30);
$append($https, $U, 'POST', '/wp-json/elementor/v1/save', 200, 50, $now - 30);
$append($https, $U, 'GET', '/wp-login.php', 200, 40, $now - 30);
WPLoginGuard::run();
t_eq(null, $last($U), 'a normal sign-in (3 tries) with 250 Elementor saves and 40 page views is never blocked');

// ── Never blocked: the allow list, loopback, private ─────────────────────────
$T = '24.48.0.1';
Database::setSetting('bf_whitelist', $T);
foreach ([$T, '127.0.0.1', '10.0.0.5'] as $ip) $append($http, $ip, 'POST', '/wp-login.php', 302, 30, $now - 20);
WPLoginGuard::run();
foreach ([$T, '127.0.0.1', '10.0.0.5'] as $ip) {
    $b = $last($ip);
    t_ok(!isset($blocked[$ip]) && ($b['status'] ?? null) === 'skipped', "$ip: over the limit, never blocked");
    t_ok(($b['reason'] ?? '') !== '', "$ip: and the skipped block says why");
}
t_contains((string) $last($T)['reason'], 'allow list', 'the allow list is named as the reason');

// ── The firewall refuses: NOT blocked, with its reason ──────────────────────
$F = '193.32.162.70';
$refuse = 'csf: not installed';
$append($http, $F, 'POST', '/wp-login.php', 302, 25, $now - 20);
WPLoginGuard::run();
$refuse = null;
t_eq(['not_blocked', 'csf: not installed'], [$last($F)['status'] ?? null, $last($F)['reason'] ?? null], 'a failed block is NOT blocked, with the firewall\'s reason');
$ev = Database::fetchOne("SELECT description FROM security_events WHERE type = 'wp_login_bruteforce' AND source_ip = ?", [$F]);
t_contains((string) ($ev['description'] ?? ''), 'NOT blocked: csf: not installed', 'and the event says so');

// Accepted but not in the deny list: not confirmed, never "blocked".
$C = '141.98.11.20';
WPLoginGuard::$blocker = function () { return ['success' => true]; };
$append($http, $C, 'POST', '/wp-login.php', 302, 25, $now - 20);
WPLoginGuard::run();
t_eq('unconfirmed', $last($C)['status'] ?? null, 'a block the deny list does not show is "not confirmed", never "blocked"');
$p = WPLoginGuard::panel();
$st = [];
foreach ($p['blocks'] as $b) $st[$b['ip']] = $b['status'];
t_eq(['blocked', 'not_blocked', 'unconfirmed'], [$st[$A] ?? null, $st[$F] ?? null, $st[$C] ?? null], 'the panel shows each as it is');
$deny = array_values(array_diff($deny, [$A]));
$st = [];
foreach (WPLoginGuard::panel()['blocks'] as $b) $st[$b['ip']] = $b['status'];
t_eq('unconfirmed', $st[$A] ?? null, 'a block that has left the deny list is no longer shown as blocked');
WPLoginGuard::$blocker = function (string $ip, string $reason, int $secs) use (&$blocked, &$deny) {
    $blocked[$ip] = $secs; $deny[] = $ip; return ['success' => true];
};

// ── Author enumeration ──────────────────────────────────────────────────────
$E1 = '62.60.131.9';
for ($i = 1; $i <= 10; $i++) $append($two, $E1, 'GET', '/?author=' . $i, 301, 1, $now - 30);
$E2 = '62.60.131.10';
foreach (['admin', 'editor', 'john', 'mary', 'web', 'test'] as $n) $append($https, $E2, 'GET', "/author/$n/", 200, 1, $now - 30);
$E3 = '62.60.131.11';
foreach (['admin', 'admin', 'john'] as $n) $append($https, $E3, 'GET', "/author/$n/", 200, 1, $now - 30);
$r = WPLoginGuard::run();
$ev = [];
foreach (Database::fetchAll("SELECT source_ip, target, severity FROM security_events WHERE type = 'wp_author_enum'") as $e) $ev[$e['source_ip']] = $e;
t_eq(['example-two.test', 'medium'], [$ev[$E1]['target'] ?? null, $ev[$E1]['severity'] ?? null], '?author=1..10: reported (medium) with the site');
t_eq('example-one.test', $ev[$E2]['target'] ?? null, '/author/<name>/ for 6 names: reported');
t_ok(!isset($ev[$E3]), 'a reader opening two author pages is not');
$E4 = '62.60.131.12';
for ($i = 1; $i <= 10; $i++) $append($two, $E4, 'GET', '/?author=' . $i, 301, 1, $now - 30);
$append($two, $E4, 'POST', '/wp-login.php', 200, 19, $now - 20);
WPLoginGuard::run();
t_eq('blocked', $last($E4)['status'] ?? null, '19 tries plus 10 enumerations (2 tries) is over 20: enumeration adds to the count');

// ── Rotation, first sight, and the 100-an-hour cap ──────────────────────────
file_put_contents($two, '');
$R = '5.188.62.140';
$append($two, $R, 'POST', '/wp-login.php', 302, 21, $now - 5);
WPLoginGuard::run();
t_eq('blocked', $last($R)['status'] ?? null, 'a rotated (truncated) log is read again from its start');

$hourBefore = (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wpl_blocks WHERE status IN ('blocked','unconfirmed') AND at >= ?", [$now - 3600])['c'];
$s = '';
for ($k = 0; $k < 101 - $hourBefore + 2; $k++) {
    $ip = '103.77.' . intdiv($k, 200) . '.' . (1 + $k % 200);
    for ($i = 0; $i < 21; $i++) $s .= $line($ip, 'POST', '/wp-login.php', 302, $now - 30);
}
file_put_contents($two, $s, FILE_APPEND);
WPLoginGuard::run();
$cnt = (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wpl_blocks WHERE status IN ('blocked','unconfirmed') AND at >= ?", [$now - 3600])['c'];
t_eq(100, $cnt, 'at most 100 blocks an hour');
$cap = Database::fetchOne("SELECT reason FROM wpl_blocks WHERE status = 'not_blocked' AND reason LIKE '%100 blocks%' LIMIT 1");
t_ok($cap !== null, 'past that, reported as NOT blocked with the reason');

// Bounds stated in the code.
t_eq(52428800, WPLoginGuard::MAX_BYTES, 'at most 50 MB of log a run');
t_ok(WPLoginGuard::isAccessLog('example.test-ssl_log') && !WPLoginGuard::isAccessLog('example.test-bytes_log')
     && !WPLoginGuard::isAccessLog('example.test-ftp_log') && !WPLoginGuard::isAccessLog('example.test.gz'), 'only access logs are read');

// ── An unreadable log: that site is not watched ─────────────────────────────
if (DIRECTORY_SEPARATOR === '/' && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    chmod($https, 0000);
    WPLoginGuard::run();
    chmod($https, 0644);
    t_ok(in_array($https, WPLoginGuard::panel()['not_watched'], true), 'an unreadable log is listed as not watched, never "no attacks"');
} else {
    echo "SKIP unreadable log: needs a non-root POSIX run (Docker)\n";
}

// ── Scheduled every minute, and on update ───────────────────────────────────
$cron = (string) file_get_contents($repo . '/backend/cron/wp-login-guard.php');
t_contains($cron, "require_once SG_ROOT . '/backend/lib/WPLoginGuard.php';", 'the cron script loads the class at the top, or it fatals silently');
$inst = (string) file_get_contents($repo . '/install.sh');
t_ok(substr_count($inst, 'backend/cron/wp-login-guard.php >> ') === 2, 'the minute line is in a new install and added by install.sh --register-only on update');
$js = t_fn_body((string) file_get_contents($repo . '/frontend/js/app.js'), 'loadWpLogin');
t_contains((string) file_get_contents($repo . '/frontend/js/app.js'), "not_blocked: ['badge badge-amber', 'NOT blocked']", 'the panel can say NOT blocked');
t_contains($js, 'WPL_STATE[b.status]', 'and labels each row by its recorded state');
t_contains($js, 'not_watched', 'and lists logs not watched');

WPLoginGuard::$clock = WPLoginGuard::$blocker = WPLoginGuard::$denyList = WPLoginGuard::$dirs = null;
