<?php
/**
 * Bot shield reads Apache's log on AlmaLinux/Rocky, and says when it reads none (SERV-118).
 *
 * BotShield looked only in /var/log/apache2, /usr/local/apache/logs and
 * /var/log/nginx. Plain Apache on the RHEL family logs to
 * /var/log/httpd/access_log, so there it read nothing, and the panel showed
 * "0 requests analyzed" and no bots as if it were watching. Now that path is
 * read, and with no readable log the analysis fails with that reason and the
 * panel shows "No log" instead of a zero. Also fixed on the way: the result
 * toast read two fields the API never returned, so it always said 0.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
t_ok(in_array('/var/log/httpd/access_log', BotShield::LOG_PATHS, true), 'the RHEL-family Apache log is in the list');

$log = "$sb/httpd/access_log"; @mkdir(dirname($log), 0755, true);
file_put_contents($log, '203.0.113.7 - - [18/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 200 512 "-" "sqlmap/1.7"' . "\n"
                      . '203.0.113.8 - - [18/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"' . "\n");
putenv("SG_BOT_LOGS=$sb/apache2/access.log,$log");
$bs = new BotShield();
$r = $bs->analyzeLogs();
t_eq($log, $r['log_file'] ?? null, 'the first readable log in the list is the one read');
if (PHP_OS_FAMILY !== 'Windows') {   // read with tail(1)
    t_eq(2, $r['requests_analyzed'] ?? null, 'every line of it is read');
    t_eq(1, count($r['findings'] ?? []), 'and the scanner in it is found');
} else { echo "NEEDS-LINUX the log is read with tail\n"; }
t_eq(false, $bs->getStats()['log_missing'], 'the panel is told a log was read');

putenv("SG_BOT_LOGS=$sb/none/a,$sb/none/b");
$r = $bs->runAnalysis();
t_contains((string) ($r['error'] ?? ''), 'not being watched', 'with no readable log the analysis says bots are not watched');
$st = $bs->getStats();
t_ok($st['log_missing'] === true && $st['requests_analyzed'] === 0, 'and the stats say no log, not a stale or meaningful zero');
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'loadBotShield'), "d?.log_missing ? 'No log'", 'the panel shows "No log" instead of 0 requests analyzed');
t_contains(t_fn_body($js, 'runBotScan'), 'd.newly_blocked', 'the result toast reads the field the API returns');
$api = (string) file_get_contents($ctx['repo'] . '/backend/api/index.php');
t_contains($api, "isset(\$r['error']) ? ['success' => false", 'the API reports the missing log as a failure, not as success with 0');

// ── Finding 36 (Shakaal 2): an EMPTY log read as a clean result ─────────────
// cPanel's /usr/local/apache/logs/access_log is often 0 bytes (traffic goes to
// the domlogs). Analysis then toasted "Analysis done - 0 bot requests found"
// in green and the tile read "0 Log entries scanned" in green. "No log" only
// covered a missing file.
$empty = "$sb/empty/access_log"; @mkdir(dirname($empty), 0755, true); file_put_contents($empty, '');
putenv("SG_BOT_LOGS=$empty");
$r = $bs->runAnalysis();
t_eq(0, $r['requests_analyzed'] ?? null, 'an empty log reads zero entries');
$st = $bs->getStats();
t_eq([false, true], [$st['log_missing'], $st['log_empty']],
     'AN EMPTY LOG IS NOT A CLEAN RESULT: the stats say a log was found and held nothing');
t_eq($empty, $st['log_file'], 'and name it, so the operator knows which file was empty');
putenv("SG_BOT_LOGS=$log");
$bs->analyzeLogs();
if (PHP_OS_FAMILY !== 'Windows') {
    t_eq(false, $bs->getStats()['log_empty'], 'a log with lines in it is not called empty');
}
$tile = t_fn_body($js, 'loadBotShield');
t_contains($tile, "d?.log_empty ? 'var(--amber)'", 'the tile is amber for an empty log, never green');
t_contains($tile, "'No log entries read: '", 'and says no entries were read');
$scan = t_fn_body($js, 'runBotScan');
t_contains($scan, "if (!(d.requests_analyzed > 0))", 'the analysis toast checks how much it read first');
t_contains($scan, "no bots were checked', 'warning'", 'and nothing read is a warning, not "Analysis done" in green');
putenv('SG_BOT_LOGS');
