<?php
/**
 * Drives the administrator watch against real MariaDB/MySQL and real
 * WordPress, for docker/admin-watch/verify.sh. Development only; never
 * packaged. State lives in /work so successive calls see one product
 * database, as successive cron runs would.
 *
 *   php drive.php round [roots-file]       one round; prints the summary
 *   php drive.php alerts                   open alerts as JSON
 *   php drive.php status                   watch status as JSON
 *   php drive.php preview <alert-id> [parts-csv]
 *   php drive.php lock <alert-id> [parts-csv]
 *   php drive.php lock-user <root> <uid> [parts-csv]
 *   php drive.php recheck
 *   php drive.php undo <lockout-id> [sessions 0|1] [password 0|1]
 *   php drive.php giveback <lockout-id>
 *
 * AW_SKEW (seconds) is added to the clock, to stand in for time passing.
 */
define('SG_API', true);
define('SG_ROOT', '/work');
foreach (['database', 'logs', 'quarantine', 'tmp'] as $d) @mkdir("/work/$d", 0700, true);
define('QUARANTINE_DIR', '/work/quarantine');
define('SG_INSTALL_MARKER', '/work/installed-at');
define('INSTALL_MODE', 'cpanel');
define('SG_TMP', '/work/tmp');
require '/src/backend/config/config.php';
require_once '/src/backend/lib/AdminWatch.php';
require_once '/src/backend/lib/AdminLockout.php';

$clock = function () { return time() + (int) getenv('AW_SKEW'); };
$cmd = $argv[1] ?? '';
$parts = function (int $i) use ($argv) { return isset($argv[$i]) && $argv[$i] !== '' ? explode(',', $argv[$i]) : null; };
$out = null;
switch ($cmd) {
    case 'round':
        $roots = array_values(array_filter(array_map('trim', file($argv[2] ?? '/work/roots.txt'))));
        $out = (new AdminWatch(null, $clock))->round($roots);
        break;
    case 'alerts':  $out = AdminWatch::alerts(1000); break;
    case 'status':  $out = AdminWatch::status(); unset($out['sites']); break;
    case 'preview': $out = (new AdminLockout(null, $clock))->preview(AdminLockout::targetsFor((int) $argv[2], false), $parts(3)); break;
    case 'lock':
        $lk = new AdminLockout(null, $clock);
        $t = AdminLockout::targetsFor((int) $argv[2], false);
        $out = $lk->apply($t, $parts(3), $lk->preview($t, $parts(3))['token'], (int) $argv[2]);
        break;
    case 'lock-user':
        $lk = new AdminLockout(null, $clock);
        $t = [['install_path' => $argv[2], 'user_id' => (int) $argv[3], 'login' => '']];
        $out = ['preview' => $lk->preview($t, $parts(4))];
        $out['result'] = $lk->apply($t, $parts(4), $out['preview']['token']);
        break;
    // The 7 learning days and 30-day address history, without waiting a week:
    // moves every site's first check back N days.
    case 'age-baseline':
        Database::query('UPDATE wp_admin_sites SET baseline_at = baseline_at - ?', [(int) $argv[2] * 86400]);
        // The logins seen so far move back with it, as a week of history would.
        Database::query('UPDATE wp_admin_logins SET login_at = login_at - ?', [(int) $argv[2] * 86400]);
        $out = ['aged' => (int) $argv[2]];
        break;
    case 'recheck':  $out = (new AdminLockout(null, $clock))->rechecks(); break;
    case 'undo':     $out = (new AdminLockout(null, $clock))->undo((int) $argv[2],
                         isset($argv[3]) ? $argv[3] === '1' : null, isset($argv[4]) ? $argv[4] === '1' : null); break;
    case 'giveback': $out = (new AdminLockout(null, $clock))->giveBack((int) $argv[2]); break;
    default: fwrite(STDERR, "unknown command\n"); exit(2);
}
echo json_encode($out, JSON_UNESCAPED_SLASHES), "\n";
