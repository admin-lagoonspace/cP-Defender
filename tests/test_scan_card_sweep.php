<?php
/**
 * The dashboard's scanner card, and the nightly sweep nobody restarted.
 *
 * Seen on a live server on 4.40.3, while a command-line full scan of one site
 * folder was walking several thousand files:
 *
 *     SCANNER STATUS                       Partial
 *     No complete server scan
 *     Scan in progress
 *     0 Scanned   0 Clean   0 Quarantined   0 Deleted
 *
 * Nothing on it said what was being scanned, how far it had got, or why there
 * was no complete server scan. The four figures were the running job's, so
 * they said 0. And the why mattered: scan_schedule was 'daily', yet the last
 * whole-server scan that finished was on 5 Nov. Every one since had been
 * stopped -- by an update, or by scan-stop-all -- and nothing ever started
 * one again until the next night, when the same thing happened.
 *
 * Now the card says what is running (path, files so far, when it started),
 * when the last complete server scan finished or why there is none, and when
 * the next one runs. A stopped scheduled sweep is retried later the same day,
 * a limited number of times, and never while an update is running.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
// The running scan below is a real process started with sh, as the reaper
// sees one. Windows has no such process: the file defers to the Docker step,
// which scripts/preflight.py requires to run it with a pass.
if (PHP_OS_FAMILY === 'Windows') { echo "NEEDS-LINUX needs Linux: run in the Docker step\n"; exit(0); }
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/ServerSweep.php';

$now = time();
$day = 86400;

// ── When the next scheduled run is ──────────────────────────────────────────
$at = function (string $hm, int $plusDays = 0) use ($now) {
    [$h, $m] = explode(':', $hm);
    return mktime((int) $h, (int) $m, 0, (int) date('n', $now), (int) date('j', $now) + $plusDays, (int) date('Y', $now));
};
t_eq(null, Schedule::nextRun('off', $now - 100, $now, '02:00', 0), 'a schedule that is off has no next run');
$two = $at('02:00');
$exp = $now < $two ? $two : $at('02:00', 1);
t_eq($exp, Schedule::nextRun('daily', $now < $two ? $two - $day : $two, $now, '02:00', 0), 'daily: the next 02:00 that has not run yet');
t_eq($now, Schedule::nextRun('daily', $now - 3 * $day, $now, date('H:i', $now - 60), 0), 'daily and overdue: now');
t_eq($now + 600, Schedule::nextRun('hourly', $now - 3000 + 300, $now, '02:00', 0), 'hourly: an hour after the last, less the slack');

// ── The retry decision ──────────────────────────────────────────────────────
$slot = $now - 5 * 3600;     // the scheduled scan started five hours ago
$base = ['schedule' => 'daily', 'last_run' => $slot, 'now' => $now, 'max' => 3, 'delay' => 3600,
         'retries' => 0, 'updating' => false, 'live' => false, 'resume_pending' => false, 'done_since' => false,
         'job' => ['id' => 9, 'status' => 'cancelled', 'stop_reason' => 'stopped by the 4.40.3 update',
                   'started_at' => $slot, 'finished_at' => $now - 2 * 3600]];
$d = function (array $over) use ($base) { return ServerSweep::decide(array_replace($base, $over)); };
t_eq(true, $d([])['retry'], 'a scheduled sweep stopped by an update two hours ago is started again');
t_eq(false, $d(['updating' => true])['retry'], 'NOT WHILE AN UPDATE RUNS: the update would stop it again, half way');
t_contains($d(['updating' => true])['why'], 'update', 'and the card can say that is why');
t_eq(false, $d(['retries' => 3])['retry'], 'at most three times for one scheduled slot');
t_eq(false, $d(['job' => ['status' => 'done'] + $base['job']])['retry'], 'a sweep that finished is not run again');
t_eq(false, $d(['job' => ['status' => 'incomplete'] + $base['job']])['retry'], 'nor one that finished with limits hit: that is a finding, not a stop');
t_eq(false, $d(['live' => true])['retry'], 'nor while a scheduled scan is running');
t_eq(false, $d(['done_since' => true])['retry'], 'nor when a whole-server scan has finished since');
t_eq(false, $d(['schedule' => 'off'])['retry'], 'nor when the schedule is off');
t_eq(false, $d(['resume_pending' => true])['retry'], 'nor when the update\'s own resume is still waiting to start it');
$soon = $d(['job' => ['finished_at' => $now - 600] + $base['job']]);
t_eq(false, $soon['retry'], 'not straight after the stop: an hour later');
t_eq($now - 600 + 3600, $soon['at'], 'and it says when');
t_eq(false, $d(['last_run' => $now - 23 * 3600, 'job' => ['started_at' => $now - 23 * 3600] + $base['job']])['retry'],
     'not near the next scheduled run: the same day only');
t_eq(false, $d(['job' => ['started_at' => $slot - 7200] + $base['job']])['retry'], 'only a sweep started by this slot, not an older one');
t_eq(true, $d(['job' => ['status' => 'interrupted', 'stop_reason' => 'worker gone'] + $base['job']])['retry'], 'interrupted is a stop too');

// ── The tick that acts on it ────────────────────────────────────────────────
Database::setSetting('scan_schedule', 'daily');
Database::setSetting('scan_paths', '/home');
Database::setSetting('scan_type', 'full');
Database::setSetting('last_run_scan', (string) $slot);
$sweep = Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'cancelled', 'started_at' => $slot, 'finished_at' => $now - 7200,
    'scan_path' => '/', 'files_scanned' => 81233, 'requested_by' => '@schedule', 'stop_reason' => 'stopped by the 4.40.3 update']);
$started = [];
ServerSweep::$start = function (string $path, string $type) use (&$started) { $started[] = [$path, $type]; return 4242; };
ServerSweep::$updating = function () { return true; };
ServerSweep::tick($now);
t_eq([], $started, 'the tick starts nothing while an update runs');
ServerSweep::$updating = function () { return false; };
$msg = ServerSweep::tick($now);
t_eq([['/home', 'full']], $started, 'and starts the scheduled sweep again once it is over, with the schedule\'s own paths and type: ' . $msg);
t_eq('1', Database::setting('scan_retry_count', ''), 'counted against this slot');
Database::query("UPDATE scan_jobs SET status='cancelled', finished_at=?, stop_reason='stopped by request' WHERE id=?", [$now - 7200, $sweep]);
ServerSweep::tick($now); ServerSweep::tick($now);
t_eq(3, count($started), 'three times at most');
ServerSweep::tick($now);
t_eq(3, count($started), 'and not a fourth');
Database::setSetting('last_run_scan', (string) ($slot + 60));
Database::query('UPDATE scan_jobs SET started_at=? WHERE id=?', [$slot + 60, $sweep]);
ServerSweep::tick($now);
t_eq(4, count($started), 'a new scheduled slot has its own three');
Database::query('DELETE FROM scan_jobs');
Database::setSetting('scan_retry_count', '0');

// ── A busy scanner does not use up the tries (Shakaal 3, 15 Dec) ────────────
// A folder scan held the only slot. Each minute's tick tried, was refused,
// and counted it: three minutes later all three tries were gone, no sweep had
// started, and the card said "started again 3 times already".
$slot2 = $now - 5 * 3600;
Database::setSetting('last_run_scan', (string) $slot2);
Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'cancelled', 'started_at' => $slot2, 'finished_at' => $now - 7200,
    'scan_path' => '/', 'requested_by' => '@schedule', 'stop_reason' => 'stopped by request']);
$started = [];
ServerSweep::$start = function (string $path, string $type) use (&$started) {
    throw new RuntimeException('Already running 1 of a maximum 1 scan(s) (job 21).');
};
foreach ([0, 60, 120, 180] as $k) { ServerSweep::tick($now + $k); }
t_eq('0', (string) Database::setting('scan_retry_count', '0'), 'THE LOST TRIES: a start the scanner refused is not a try');
$w = ServerSweep::decide(ServerSweep::contextFor($now + 240));
t_eq(false, $w['retry'], 'and the next minute does not try again at once');
t_ok($w['at'] >= $now + 600 && $w['at'] <= $now + 1800, 'it waits a while first, and says until when');
t_contains($w['why'], 'job 21', 'the card says what was in the way');
t_ok(strpos($w['why'], 'started again') === false, 'and never that it was started again when it was not');
ServerSweep::$start = function (string $path, string $type) use (&$started) { $started[] = $path; return 77; };
ServerSweep::tick($w['at']);
t_eq(1, count($started), 'once the slot is free the sweep starts');
t_eq('1', (string) Database::setting('scan_retry_count', '0'), 'and that is the one try counted');
Database::query('DELETE FROM scan_jobs');
Database::setSetting('scan_retry_count', '0');
Database::setSetting('scan_retry_wait_until', '0');

// ── The operator's own Stop in the panel is not undone ──────────────────────
t_eq(false, $d(['job' => ['stop_reason' => Scanner::STOP_BY_OPERATOR] + $base['job']])['retry'],
     'a sweep the operator stopped in the panel is not started again an hour later');
t_eq(true, $d(['job' => ['stop_reason' => 'stopped by request'] + $base['job']])['retry'],
     'scan-stop-all on the command line still is, as the brief asked');
$api = t_code($repo . '/backend/api/index.php');
t_contains($api, 'Scanner::stopScan(isset($body[\'job_id\']) ? (int)$body[\'job_id\'] : null, Scanner::STOP_BY_OPERATOR)', 'the panel Stop says who stopped it');
t_contains($api, 'Scanner::stopAllScans(Scanner::STOP_BY_OPERATOR)', 'and so does the panel Stop all');

// ── The card ────────────────────────────────────────────────────────────────
// The last whole-server scan that finished, forty days ago; four scheduled
// sweeps since, all stopped; and a folder scan running now.
Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'done', 'started_at' => $now - 40 * $day - 9000,
    'finished_at' => $now - 40 * $day, 'scan_path' => '/', 'files_scanned' => 912004, 'requested_by' => '@schedule']);
foreach ([['stopped by request', 4], ['stopped by the 4.40.2 update', 3], ['stopped by request', 2], ['stopped by the 4.40.3 update', 1]] as [$why, $ago]) {
    Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'cancelled', 'started_at' => $now - $ago * $day,
        'finished_at' => $now - $ago * $day + 3000, 'scan_path' => '/', 'files_scanned' => 30000, 'requested_by' => '@schedule', 'stop_reason' => $why]);
}
$fin = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'done', 'started_at' => $now - 9000, 'finished_at' => $now - 8000,
    'scan_path' => '/home/acct1/public_html/blog', 'files_scanned' => 211, 'threats_found' => 0, 'requested_by' => '@cli']);
$run = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => $now - 720,
    'scan_path' => '/home/acct1/public_html/shop', 'files_scanned' => 3412, 'threats_found' => 2, 'requested_by' => '@cli',
    'progress_at' => $now]);
// A process that is that job's worker, as far as the reaper can tell.
$worker = proc_open(['sh', '-c', 'sleep 20; :', $repo . '/backend/cron/scan.php', '--job-id=' . $run],
                    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
Database::query('UPDATE scan_jobs SET worker_pid=? WHERE id=?', [(int) proc_get_status($worker)['pid'], $run]);
register_shutdown_function(function () use ($worker) { proc_terminate($worker); });
Database::setSetting('last_run_scan', (string) ($now - $day + 3000));

$s = (new Scanner())->getStats($now);
$c = $s['scan_card'] ?? [];
t_ok(isset($c['running']), 'the stats carry the card\'s own figures');
t_eq(1, count($c['running'] ?? []), 'THE SCAN THAT WAS RUNNING: one scan is running, and the card has it');
$r0 = $c['running'][0] ?? [];
t_eq('/home/acct1/public_html/shop', $r0['label'] ?? null, 'named by its path');
t_eq(3412, $r0['files_scanned'] ?? null, 'with the files it has examined so far, not 0');
t_eq($now - 720, $r0['started_at'] ?? null, 'and when it started');
t_eq($fin, (int) ($s['last_scan_stats']['job_id'] ?? 0), 'THE ZEROS: the four figures are the last scan that finished, not the one still running');
t_eq($now - 40 * $day, (int) ($c['last_complete']['finished_at'] ?? 0), 'the last complete server scan, with its date');
t_eq(4, count($c['stopped'] ?? []), 'and the four whole-server scans since, none of which finished');
t_contains((string) ($c['summary'] ?? ''), 'last 4 whole-server scans were stopped', 'said in words');
t_contains((string) ($c['summary'] ?? ''), '2 by request', 'how many by request');
t_contains((string) ($c['summary'] ?? ''), '2 by an update', 'and how many by an update');
t_ok((int) ($c['next_at'] ?? 0) > $now - 60, 'when the next scheduled one runs');

Database::setSetting('scan_schedule', 'off');
$c = (new Scanner())->getStats($now)['scan_card'];
t_eq(null, $c['next_at'], 'with the schedule off there is no next run');
t_contains((string) $c['next_text'], 'off', 'and it says the schedule is off rather than nothing');

// ── The scheduler runs it, and the update's resume waits for the update ─────
$sched = t_code($repo . '/backend/cron/scheduler.php');
t_contains($sched, "require_once SG_ROOT . '/backend/lib/ServerSweep.php';", 'the scheduler loads the retry at the top, as cron needs');
t_contains($sched, "'sweepretry' => [", 'and runs it on its ordinary tick');
$i = strpos($sched, "'resumescan' => [");
$block = $i === false ? '' : substr($sched, $i, strpos($sched, "\n    ],", $i) - $i);
t_contains($block, 'Updater::state()', 'the resume of an update-stopped scan also waits until no update is running');

// ── The card's words ────────────────────────────────────────────────────────
$js = t_js($repo . '/frontend/js/app.js');
$lines = t_fn_body($js, 'scanCardLines', 'js');
t_ok($lines !== '', 'the card\'s lines are built in one place, which the browser check drives');
t_contains(t_fn_body($js, 'refreshDashboard', 'js'), 'scanCardLines(', 'and the dashboard uses it');
t_ok(strpos(t_fn_body($js, 'refreshDashboard', 'js'), "'Scan in progress'") === false, 'the bare "Scan in progress" is gone');
t_contains($lines, "why.indexOf('could not be started') === 0", 'a refused start is told apart from one that started');
t_contains($lines, "why.indexOf('stopped by the operator') === 0", 'and so is the operator\'s own Stop');
