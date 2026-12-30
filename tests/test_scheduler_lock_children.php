<?php
/**
 * SERV-260: the daily core check held the scheduler lock for up to 45 minutes.
 *
 * scheduler.php takes an flock on /tmp/serverscrub/scheduler.lock for the
 * whole tick. The 04:30 core check is started with exec('... &'), and a child
 * started that way inherits every open descriptor: PHP sets no close-on-exec
 * on an fopen()ed file. So the core check kept the lock fd open for as long as
 * it ran (up to 45 min), and every tick in that window logged "skipped:
 * another scheduler run is still going" and ran nothing: due scans, blocks,
 * signature updates (Shakaal, 4.43.1 #10; pre-existing since 4.40.0).
 *
 * Scan processes had been started with the descriptors closed since SERV-61
 * (Scanner::closeFdSuffix); nothing else had. The helper now lives in
 * BoundedRun and every background launch the scheduler can reach uses it:
 * the core check, the nginx-cache clear, the real-time monitor fallback, the
 * Mail Shield job and the Exim/Postfix redelivery runs.
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/BoundedRun.php';

// ── every background launch goes through BoundedRun::shLine (source) ──
// Shakaal #21: "10>&-" is not POSIX. dash (/bin/sh on Debian and Ubuntu)
// read it as the word "10" and ">&-", closing stdout, so the core check,
// monitor, mail-queue and scan launches got junk arguments and no stdout.
$files = array_merge(glob("$repo/backend/lib/*.php") ?: [], ["$repo/backend/cron/scheduler.php"]);
$launches = 0; $bad = [];
foreach ($files as $f) {
    $src = t_code($f);
    $launches += substr_count($src, 'BoundedRun::shLine(');
    if (basename($f) === 'BoundedRun.php') { continue; }
    // A command string that ends in " &" (or "& echo $!") built by hand must
    // close our fds and pass through BoundedRun::shLine() before exec().
    if (preg_match_all('/\s&\s*(?:echo \$!\s*)?[\'"]\s*[,;).]/', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [$hit, $off]) {
            $near = substr($src, max(0, $off - 700), 1400);
            if (strpos($near, 'closeFdSuffix(') === false || strpos($near, 'BoundedRun::shLine(') === false) {
                $bad[] = basename($f) . ': ...' . trim($hit);
            }
        }
    }
}
t_ok($launches >= 8, "the scheduler-reachable launches go through BoundedRun::shLine ($launches found: core check, scans, update, monitor, nginx cache, Mail Shield job, exim -M, postqueue)");
t_eq([], $bad, 'every " &" launch closes our descriptors and goes through BoundedRun::shLine(), so sh on every distribution can parse it');

$sched = t_code("$repo/backend/cron/scheduler.php");
t_ok(preg_match("/'corecheck'\s*=>.*?BoundedRun::shLine\([^;]*core-check[^;]*closeFdSuffix\(\)[^;]*' &'/s", $sched) === 1,
     'the core check, the launch that held the lock for 45 minutes, is started without our descriptors');
t_ok(strpos($sched, "require_once SG_ROOT . '/backend/lib/BoundedRun.php';") !== false
     && strpos($sched, "require_once SG_ROOT . '/backend/lib/BoundedRun.php';") < strpos($sched, '$schedLock'),
     'scheduler.php requires BoundedRun at the top, not inline (a missing require fatals silently in cron)');
t_eq(' 3>&- 7>&-', BoundedRun::closeFdSuffix([0, 1, 2, 3, 7]), 'stdin, stdout and stderr are left to the caller; every other descriptor is closed');
t_eq('', BoundedRun::closeFdSuffix([]), 'nothing open: the command is unchanged');
BoundedRun::$bash = '/bin/bash';
t_eq('run 3>&- 7>&- &', BoundedRun::shLine('run' . BoundedRun::closeFdSuffix([3, 7]) . ' &'), 'fds 3-9 only: the line is left for sh, which parses it');
t_eq(escapeshellarg('/bin/bash') . ' -c ' . escapeshellarg('run 3>&- 11>&- &'), BoundedRun::shLine('run 3>&- 11>&- &'),
     'an fd of 10 or more: the line goes to bash, which parses multi-digit fds');
t_eq(escapeshellarg('/bin/bash') . ' -c ' . escapeshellarg('run 11>&- & echo $!'), BoundedRun::shLine('run 11>&- & echo $!'), 'and a pid can still be read back');
BoundedRun::$bash = '';
t_eq('x 3>&- &', BoundedRun::shLine('x 3>&- 12>&- &'), 'no bash: never hand "12>&-" to sh; only what it can parse');
BoundedRun::$bash = null;

// ── behaviour: a child started this way does not hold our flock ────────────
if (PHP_OS_FAMILY !== 'Linux' || !is_dir('/proc/self/fd')) {
    echo "NEEDS-LINUX background child and the scheduler lock: needs /proc\n";
    return;
}
$d = sys_get_temp_dir() . '/sg-260-' . getmypid();
@mkdir($d, 0700, true);
$lockFile = "$d/scheduler.lock";
$holders = function () use ($lockFile): array {
    $p = [];
    foreach (glob('/proc/[0-9]*/fd/*') ?: [] as $fd) {
        if (@readlink($fd) === $lockFile) { $p[] = (int) explode('/', $fd)[2]; }
    }
    return array_values(array_unique(array_diff($p, [getmypid()])));
};
$canLock = function () use ($lockFile): bool {
    $o = []; exec('flock -n ' . escapeshellarg($lockFile) . ' true 2>/dev/null', $o, $rc);
    return $rc === 0;
};
$lock = fopen($lockFile, 'c');
t_ok(flock($lock, LOCK_EX | LOCK_NB), 'the test holds the lock, as a tick does');

// Control: the old way. Proves the check below can see an inherited lock.
exec("sleep 20 > /dev/null 2>&1 < /dev/null & echo \$!", $o1);
fclose($lock);   // the tick ends: exit closes our fd (no LOCK_UN, which would free a shared one)
usleep(200000);
$old = $holders();
t_ok(count($old) >= 1 && !$canLock(), 'control: a child started without closing fds keeps the lock after the tick ends (the bug)');
foreach ($old as $p) { exec('kill -9 ' . (int) $p . ' 2>/dev/null'); } exec('kill -9 ' . (int) ($o1[0] ?? 0) . ' 2>/dev/null');
usleep(200000);

// Shakaal #21, on the real /bin/sh (dash on Debian/Ubuntu): with the lock at
// fd 10 or above, as in the scheduler, the child keeps its arguments and stdout.
$pad = []; for ($k = 0; $k < 10; $k++) { $pad[] = fopen('/dev/null', 'r'); }
$lock = fopen($lockFile, 'c');
flock($lock, LOCK_EX | LOCK_NB);
$hi = max(BoundedRun::fdsAboveStderr());
t_ok($hi >= 10, "the lock fd is now above 9 ($hi), as the scheduler's is");
$outF = "$d/out.txt";
exec(BoundedRun::shLine('printf "%s|" a b > ' . escapeshellarg($outF) . ' 2>&1 < /dev/null' . BoundedRun::closeFdSuffix() . ' &'), $o0, $rc0);
usleep(300000);
t_eq('a|b|', (string) @file_get_contents($outF), 'under ' . trim((string) @readlink('/bin/sh') ?: '/bin/sh') . ': the child got exactly its own arguments and its stdout');
exec('sleep 20 > /dev/null 2>&1 < /dev/null & echo $!', $o3);   // control at a high fd, the old way
fclose($lock);
usleep(200000);
t_ok(!$canLock(), 'control: with an inherited high fd the lock is still held after the tick ends');
exec('kill -9 ' . (int) ($o3[0] ?? 0) . ' 2>/dev/null');
usleep(200000);
$lock = fopen($lockFile, 'c');
flock($lock, LOCK_EX | LOCK_NB);
exec(BoundedRun::shLine('sleep 20 > /dev/null 2>&1 < /dev/null' . BoundedRun::closeFdSuffix() . ' & echo $!'), $o2);
fclose($lock);   // the tick ends: exit closes our fd (no LOCK_UN, which would free a shared one)
usleep(200000);
t_eq([], $holders(), 'started with closeFdSuffix(), the child holds no descriptor on scheduler.lock');
t_ok($canLock(), 'so the next tick gets the lock while the background job is still running');
t_ok(is_dir('/proc/' . (int) ($o2[0] ?? 0)), 'and the background job is indeed still running');
exec('kill -9 ' . (int) ($o2[0] ?? 0) . ' 2>/dev/null');
exec('rm -rf ' . escapeshellarg($d));
