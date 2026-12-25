<?php
/**
 * SERV-197: ServerScrub's logs were never rotated.
 *
 * Prod, 4.42.2: monitor.log 134 MB and the logs folder 256 MB against a
 * monitor_log_max_mb of 50. The cap was read only by the panel's maintenance
 * action, which renamed monitor.log to a dated .old file without telling the
 * monitor: systemd (StandardOutput=append) kept writing into the renamed file,
 * and no .old copy was ever capped or deleted.
 *
 * Now LogRotate keeps each of our logs within its cap from the scheduler: the
 * newest part goes to <name>.1, the live file is emptied in place (the same
 * inode, so a writer keeps its handle), at most 3 copies, copies within the
 * sum of the caps, nothing outside our names or folder touched.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/LogRotate.php';

$MB = 1048576;
$dir = $ctx['sandbox'] . '/rot';
@mkdir($dir, 0755, true);
$line = function (int $i): string { return sprintf("[2026-12-24 00:00:00] [INFO] line %09d %s\n", $i, str_repeat('x', 60)); };
$fill = function (string $f, int $bytes, int $from = 0) use ($line): int {
    $h = fopen($f, 'ab'); $i = $from; $n = 0; $buf = '';
    while ($n < $bytes) { $l = $line($i++); $buf .= $l; $n += strlen($l); if (strlen($buf) > 65536) { fwrite($h, $buf); $buf = ''; } }
    fwrite($h, $buf); fclose($h); return $i;
};
Database::setSetting('monitor_log_max_mb', '5');
Database::setSetting('log_max_mb', '2');

// ── The prod case, scaled: monitor.log 13.4 MB against a 5 MB cap, held open ──
$mon = "$dir/monitor.log";
$last = $fill($mon, (int) (13.4 * $MB));
$writer = fopen($mon, 'ab');                        // as systemd holds it
$ino = fileinode($mon);
$out = LogRotate::run(true, $dir);
clearstatcache();
t_ok(filesize($mon) <= 5 * $MB, 'monitor.log is within its cap after one check (' . filesize($mon) . ' bytes; was 13.4 MB)');
t_eq($ino, fileinode($mon), 'the same file, not a rename: whoever holds it open keeps writing to the live log');
fwrite($writer, "after rotation\n"); fclose($writer);
clearstatcache();
t_ok(strpos((string) file_get_contents($mon), 'after rotation') !== false, 'and a line the monitor writes after rotation lands in monitor.log');
$copy = (string) @file_get_contents("$mon.1");
t_ok(strlen($copy) > 0 && strlen($copy) <= 5 * $MB, 'the newest part, at most the cap, is kept in monitor.log.1');
t_ok(strpos($copy, sprintf('line %09d', $last - 1)) !== false && strpos($copy, sprintf('line %09d ', 0)) === false,
     'the copy holds the newest lines, not the oldest');
t_eq(1, preg_match('/^\[2026/', $copy), 'and starts on a whole line');
t_ok((bool) array_filter($out, function ($l) { return strpos($l, 'monitor.log:') === 0; }), 'and says what it did: ' . implode(' | ', $out));

// ── Rotated copies: at most 3, within the sum of the caps, oldest first ─────
for ($k = 0; $k < 5; $k++) { $fill($mon, 6 * $MB); touch("$mon.1", time() - 10 * (5 - $k)); LogRotate::run(true, $dir); }
clearstatcache();
t_ok(!is_file("$mon.4") && !is_file("$mon.5"), 'no more than 3 numbered copies of a log');
@file_put_contents("$mon.20261201-000000.old", str_repeat("old\n", (int) (4 * $MB / 4)));   // the old panel's copy
touch("$mon.20261201-000000.old", time() - 86400 * 20);
LogRotate::run(true, $dir);
clearstatcache();
t_ok(!is_file("$mon.20261201-000000.old"), 'the old panel\'s dated .old copy counts as a copy and, being oldest, goes first');
$total = 0; foreach (glob("$dir/*") as $f) { $total += filesize($f); }
t_ok($total <= 2 * 5 * $MB, "the folder stays within twice the sum of the caps ($total bytes, caps 5 MB)");

// ── Other logs: the default cap; names that are not ours are never touched ──
$fill("$dir/2026-12-24.log", 3 * $MB);
$fill("$dir/cron.log", (int) (2.5 * $MB));
file_put_contents("$dir/other-software.log", str_repeat('y', 3 * $MB));
file_put_contents("$dir/other-software.log.1", 'keep');
LogRotate::run(true, $dir);
clearstatcache();
t_ok(filesize("$dir/2026-12-24.log") <= 2 * $MB && filesize("$dir/cron.log") <= 2 * $MB, 'the daily log and cron.log are within log_max_mb');
t_eq(3 * $MB, filesize("$dir/other-software.log"), 'a log that is not ServerScrub\'s is left as it is, however large');
t_ok(is_file("$dir/other-software.log.1"), 'and its copies are never deleted');
if (function_exists('symlink') && PHP_OS_FAMILY !== 'Windows') {
    $outside = $ctx['sandbox'] . '/outside.log';
    file_put_contents($outside, str_repeat('z', 3 * $MB));
    @unlink("$dir/update.log"); symlink($outside, "$dir/update.log");
    LogRotate::run(true, $dir);
    clearstatcache();
    t_eq(3 * $MB, filesize($outside), 'a log swapped for a link to a file outside the folder is not followed');
    unlink("$dir/update.log");
}

// ── At most once a minute ────────────────────────────────────────────────────
Database::setSetting('log_rotate_last', (string) time());
$fill("$dir/cron.log", 3 * $MB);
t_eq([], LogRotate::run(false, $dir), 'a second check within a minute does nothing');
Database::setSetting('log_rotate_last', (string) (time() - 61));
LogRotate::run(false, $dir); clearstatcache();
t_ok(filesize("$dir/cron.log") <= 2 * $MB, 'and the next one a minute later rotates');

// ── A cap changed in Settings applies on the next check ──────────────────────
Database::setSetting('monitor_log_max_mb', '1');
$fill($mon, (int) (1.5 * $MB));
LogRotate::run(true, $dir); clearstatcache();
t_ok(filesize($mon) <= 1 * $MB, 'monitor_log_max_mb lowered to 1: applied on the next check');

// ── Failure: no copy can be made -> trimmed in place, one ERROR, a warning ──
if (PHP_OS_FAMILY !== 'Windows' && trim((string) shell_exec('id -u')) !== '0') {
    $fill($mon, 2 * $MB);
    chmod($dir, 0555);                              // folder read-only, the file still writable
    $out = LogRotate::run(true, $dir);
    clearstatcache();
    chmod($dir, 0755);
    t_ok(filesize($mon) <= 1 * $MB, 'with a read-only folder the log is still kept within its cap, trimmed in place');
    $st = LogRotate::status($dir);
    t_ok($st['error'] !== '', 'and the panel is told rotation failed: ' . $st['error']);
    $errs = substr_count((string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log'), 'Log rotation:');
    $fill($mon, 2 * $MB); chmod($dir, 0555); LogRotate::run(true, $dir); chmod($dir, 0755);
    t_eq($errs, substr_count((string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log'), 'Log rotation:'),
         'the same failure again is not logged again: one ERROR line, not one a minute');
} else {
    echo "  (the read-only folder case runs as a user on Linux)\n";
}

// ── The panel ────────────────────────────────────────────────────────────────
$st = LogRotate::status($dir);
$names = array_column($st['logs'], 'name');
t_ok(in_array('monitor.log', $names, true) && !in_array('other-software.log', $names, true), 'the panel lists our logs, each with size and cap');
t_eq(1 * $MB, $st['logs'][array_search('monitor.log', $names, true)]['cap'], 'monitor.log against monitor_log_max_mb');

// ── Wiring ───────────────────────────────────────────────────────────────────
$api = (string) file_get_contents($ctx['repo'] . '/backend/api/index.php');
t_ok(strpos($api, "@rename(\$monLog, \$monLog . '.' . date('Ymd-His') . '.old')") === false,
     'the maintenance action no longer renames monitor.log away from the monitor that writes it');
$sch = (string) file_get_contents($ctx['repo'] . '/backend/cron/scheduler.php');
t_ok(preg_match("#^require_once SG_ROOT \\. '/backend/lib/LogRotate\\.php';#m", $sch) === 1 && strpos($sch, 'LogRotate::run()') !== false,
     'the scheduler checks every tick, and loads LogRotate at the top (cron fatals silently otherwise)');
