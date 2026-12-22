#!/usr/bin/env php
<?php
/**
 * WordPress sign-in brute force, every minute (SERV-135).
 *
 * Its own line rather than a scheduler task: the scheduler ticks every 15
 * minutes, and 500 tries an hour is 125 tries between ticks. Each minute it
 * reads only the bytes added to the access logs since the last run.
 */
if (PHP_SAPI !== 'cli') { fwrite(STDERR, "wp-login-guard: CLI only\n"); exit(2); }

require_once __DIR__ . '/../config/config.php';
require_once SG_ROOT . '/backend/lib/Database.php';
require_once SG_ROOT . '/backend/lib/Logger.php';
require_once SG_ROOT . '/backend/lib/License.php';
require_once SG_ROOT . '/backend/lib/BruteForce.php';
require_once SG_ROOT . '/backend/lib/HttpFlood.php';
require_once SG_ROOT . '/backend/lib/Firewall.php';
require_once SG_ROOT . '/backend/lib/FirewallEngine.php';
require_once SG_ROOT . '/backend/lib/WPLoginGuard.php';
require_once SG_ROOT . '/backend/lib/SiteFront.php';

if (function_exists('proc_nice')) { @proc_nice(10); }
@mkdir(SG_TMP, 0700, true);
$lock = @fopen(SG_TMP . '/wp-login-guard.lock', 'c');
if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) { exit(0); }   // the last run is still going

if (!License::protectionAllowed()) { exit(0); }
try {
    $r = WPLoginGuard::run();
    if (!empty($r['enabled']) && ($r['over'] || $r['enumerations'] || $r['unreadable'])) {
        echo date('c') . sprintf(' wp-login-guard: %d log(s), %d not readable, %d over the limit, %d blocked, %d not confirmed, %d NOT blocked, %d skipped (protected), %d author enumeration(s)',
                                 $r['logs'], $r['unreadable'], $r['over'], $r['blocked'], $r['unconfirmed'], $r['failed'], $r['skipped'], $r['enumerations']) . "\n";
    }
    // SERV-192: old blocks of a site's own proxy, and the scanner rule's list of them.
    WPLoginGuard::ensureSchema();
    $n = SiteFront::liftOld();
    $s = SiteFront::sync();
    if ($n || !in_array($s, ['unchanged', 'waiting', 'no WAF'], true)) {
        echo date('c') . " wp-login-guard: site proxies: $n old block(s) lifted, scanner rule $s\n";
    }
} catch (Throwable $e) {
    echo date('c') . ' wp-login-guard: FAILED: ' . $e->getMessage() . "\n";
    Logger::error('wp-login-guard failed: ' . $e->getMessage());
    exit(1);
}
