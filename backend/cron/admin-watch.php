#!/usr/bin/env php
<?php
/**
 * ServerScrub — WordPress administrator watch (SERV-89, SERV-66).
 *
 * Runs every minute from cron and usually does nothing: a round of every site
 * is due every 10 minutes (admin_watch_interval), and lock-outs are checked
 * again 1 and 10 minutes after they were made. The 15-minute scheduler cannot
 * do either -- a password written into the database at :01 and replaced by the
 * attacker's own login at :03 would be gone before it ever looked.
 *
 * Low priority, one at a time: niced, and a lock so a slow round is never
 * joined by a second one.
 *
 * Usage: php backend/cron/admin-watch.php [--force] [--status]
 */

if (PHP_SAPI !== 'cli') { fwrite(STDERR, "admin-watch: CLI only\n"); exit(2); }

require_once __DIR__ . '/../config/config.php';
require_once SG_ROOT . '/backend/lib/Database.php';
require_once SG_ROOT . '/backend/lib/Logger.php';
require_once SG_ROOT . '/backend/lib/AccountRead.php';
require_once SG_ROOT . '/backend/lib/Scanner.php';
require_once SG_ROOT . '/backend/lib/CMSGuard.php';
require_once SG_ROOT . '/backend/lib/WPDatabaseScanner.php';
require_once SG_ROOT . '/backend/lib/ProxyRanges.php';
require_once SG_ROOT . '/backend/lib/PreventReport.php';
require_once SG_ROOT . '/backend/lib/AdminWatch.php';
require_once SG_ROOT . '/backend/lib/AdminLockout.php';

$args = array_slice($argv, 1);
if (in_array('--status', $args, true)) {
    $s = AdminWatch::status();
    unset($s['sites']);
    echo json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    exit(0);
}

if (function_exists('proc_nice')) { @proc_nice(19); }

if (!is_dir(SG_TMP)) { @mkdir(SG_TMP, 0700, true); }
$lock = @fopen(SG_TMP . '/admin-watch.lock', 'c');
if ($lock && !@flock($lock, LOCK_EX | LOCK_NB)) { exit(0); }

$now = time();
try {
    $rc = (new AdminLockout())->rechecks();
    if ($rc['reversed'] > 0) {
        Logger::warn(sprintf('admin-watch: %d lock-out(s) reversed on the site; critical alert raised', $rc['reversed']));
    }
    if (in_array('--force', $args, true) || AdminWatch::due($now)) {
        $r = (new AdminWatch())->round();
        Logger::info(sprintf('admin-watch: %d of %d sites read, %d not checked, %d alert(s), %.1fs%s',
                             $r['checked'], $r['sites'], $r['unchecked'], $r['alerts'], $r['seconds'],
                             $r['complete'] ? '' : ' (time limit reached; the next round resumes where this stopped)'));
        AdminLockout::prune($now);
    }
} catch (Throwable $e) {
    // Said, not swallowed: a watch that stopped and a server with no changes
    // look the same from the panel otherwise. The panel shows round times.
    Logger::error('admin-watch: ' . $e->getMessage());
    Database::setSetting('admin_watch_error', date('Y-m-d H:i') . ': ' . mb_substr($e->getMessage(), 0, 200));
    exit(1);
}
Database::setSetting('admin_watch_error', '');
