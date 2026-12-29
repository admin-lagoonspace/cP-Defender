<?php
/**
 * SERV-246: the scheduler started a scan in the middle of an install.
 *
 * On a production server scan job 12722 started at 06:52, while an update
 * was installing, and died. install.sh stops every running scan before it
 * replaces the code; the cron, knowing nothing of the update, started a new
 * one after that stop, on half-replaced files.
 *
 * What must hold:
 *   - while an update or install runs, the scheduler tick and the minute
 *     customer-scan cron start nothing;
 *   - a failed update clears the hold (its exit handler leaves "failed");
 *   - a hold whose owner is dead, or older than 30 minutes, is ignored, so a
 *     killed update cannot leave the server unprotected indefinitely.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/UpdateHold.php';

$dir = $ctx['sandbox'] . '/t246';
@mkdir($dir, 0700, true);
UpdateHold::$holdFile  = $dir . '/scheduler-hold';
UpdateHold::$stateFile = $dir . '/update-state.json';
$live = [4242 => true];
UpdateHold::$alive = function (int $pid) use (&$live) { return !empty($live[$pid]); };
$now = 1800000000;
$clear = function () { @unlink(UpdateHold::$holdFile); @unlink(UpdateHold::$stateFile); };
$state = function (string $status, int $age, int $pid = 4242) use ($now) {
    file_put_contents(UpdateHold::$stateFile, json_encode([
        'status' => $status, 'phase' => 'applying', 'from_version' => '4.43.1', 'to_version' => '4.43.2',
        'pid' => $pid, 'updated_at' => $now - $age]));
};

// ── update.sh's progress file ──────────────────────────────────────────────
$clear();
t_eq(false, UpdateHold::check($now)['held'], 'no update: the scheduler runs as normal');
$state('running', 60);
$h = UpdateHold::check($now);
t_eq(true, $h['held'], 'AN UPDATE IS INSTALLING: the scheduler stands aside (job 12722 started here and died)');
t_contains($h['why'], '4.43.2', 'and the cron log says which update it is waiting for');
$state('failed', 60);
t_eq(false, UpdateHold::check($now)['held'], 'A FAILED UPDATE CLEARS THE HOLD: update.sh leaves "failed", and the next tick runs');
$state('success', 60);
t_eq(false, UpdateHold::check($now)['held'], 'and a finished one too');
$state('running', 31 * 60);
$h = UpdateHold::check($now);
t_eq(false, $h['held'], 'A HOLD IS IGNORED AFTER 30 MINUTES: a hung update must not stop protection for good');
t_contains($h['ignored'], 'ignored', 'and the cron log says it was ignored');
$state('running', 60, 999);
t_eq(false, UpdateHold::check($now)['held'], 'an update killed outright (pid gone, state still "running") is not waited for');
$state('running', 29 * 60);
t_eq(true, UpdateHold::check($now)['held'], 'but a slow live update under 30 minutes still holds');

// ── install.sh's hold file ─────────────────────────────────────────────────
$clear();
file_put_contents(UpdateHold::$holdFile, ($now - 120) . " 4242\n");
t_eq(true, UpdateHold::check($now)['held'], 'a manual install.sh (no progress file) holds the scheduler too');
file_put_contents(UpdateHold::$holdFile, ($now - 120) . " 999\n");
t_eq(false, UpdateHold::check($now)['held'], 'an installer that was killed does not hold');
file_put_contents(UpdateHold::$holdFile, ($now - 1801) . " 4242\n");
t_eq(false, UpdateHold::check($now)['held'], 'nor does an install hold over 30 minutes old');
$clear();

// ── Wiring: both cron entry points honour it, before they start anything ──
$sched = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_ok(preg_match("~^require_once SG_ROOT \\. '/backend/lib/UpdateHold\\.php';~m", $sched) === 1,
     'the scheduler loads UpdateHold at the top (an inline require fatals silently in cron)');
$pHold = strpos($sched, 'UpdateHold::check()');
$pUser = strpos($sched, 'UserScanRequest::process()');
t_ok($pHold !== false && $pUser !== false && $pHold < $pUser,
     'the hold is checked before the customer-scan fallback, which also starts scans');
t_ok($pHold !== false && $pHold < strpos($sched, '// ── Dispatch'), 'and before any task is dispatched');
$us = (string) file_get_contents($repo . '/backend/cron/user-scans.php');
t_ok(preg_match("~^require_once SG_ROOT \\. '/backend/lib/UpdateHold\\.php';~m", $us) === 1, 'the minute cron loads it at the top');
$pass = substr($us, (int) strpos($us, '$sg_pass = function'));
t_ok(strpos($pass, "UpdateHold::check()['held']") !== false
     && strpos($pass, "UpdateHold::check()['held']") < strpos($pass, 'UserScanRequest::process()'),
     'and checks it every pass, before it picks a request up (a --watch process outlives one update)');

// ── install.sh writes the hold and removes it on any exit ──────────────────
$inst = (string) file_get_contents($repo . '/install.sh');
$a = strpos($inst, '# ── Hold the scheduler until this install finishes');
$b = strpos($inst, '# ── Banner');
t_ok($a !== false && $b !== false && $a < $b, 'install.sh takes the hold before it touches anything');
$block = $a !== false ? substr($inst, $a, $b - $a) : '';
t_contains($block, 'trap sg_hold_release EXIT', 'and releases it on exit, success or failure');

if (PHP_OS_FAMILY !== 'Linux' || !is_file('/bin/bash')) {
    echo "NEEDS-LINUX install.sh hold block run (bash, /proc)\n";
} else {
    // Run the real block, pointed at a scratch file, and exit both ways.
    $f = $dir . '/hold-from-install';
    $code = str_replace('/var/lib/serverscrub/scheduler-hold', $f, $block);
    $code = str_replace('mkdir -p /var/lib/serverscrub', 'mkdir -p ' . escapeshellarg($dir), $code);
    $code = str_replace('[[ $EUID -eq 0 ]]', 'true', $code);
    foreach (['exit 0' => 'success', 'false; exit 1' => 'failure'] as $end => $what) {
        @unlink($f);
        $sh = $dir . '/blk.sh';
        file_put_contents($sh, $code . "\n[[ -s " . escapeshellarg($f) . " ]] && echo HELD\n" . $end . "\n");
        $o = (string) shell_exec('bash ' . escapeshellarg($sh) . ' 2>&1');
        t_contains($o, 'HELD', "while install.sh runs the hold file exists ($what)");
        t_eq(false, is_file($f), "and it is gone after install.sh exits on $what");
    }
    // A hold another live installer owns is left alone.
    file_put_contents($f, time() . ' ' . getmypid() . "\n");
    file_put_contents($sh, $code . "\nexit 0\n");
    shell_exec('bash ' . escapeshellarg($sh) . ' 2>&1');
    clearstatcache();
    t_eq(true, is_file($f), 'a nested install.sh does not remove a hold that a live process owns');
    // One left by a killed installer is replaced, and then released.
    file_put_contents($f, time() . " 999999\n");
    shell_exec('bash ' . escapeshellarg($sh) . ' 2>&1');
    clearstatcache();
    t_eq(false, is_file($f), 'a stale hold from a killed installer is taken over and released');
    @unlink($f);
}
