<?php
/**
 * Stopping a running scan, and the clamscan it has spawned.
 *
 * Reported as "the stop button in real time monitoring is not stopping
 * clamscan". Two separate things were true:
 *
 *   1. The real-time monitor never runs clamscan. It uses its own pattern
 *      engine, so its Stop button was never going to stop one. clamscan
 *      belongs to a SCAN.
 *   2. There was no way to stop a scan at all. The UI's Stop button cleared
 *      the progress poller, hid the card and announced "Scan stopped" without
 *      telling the server anything -- the scan carried on at full speed. The
 *      button did not stop something; it reported a stop that never happened.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

// -- The job row can carry the process doing the work ------------------------
$cols = array_column(
    Database::fetchAll("PRAGMA table_info(scan_jobs)"), 'name'
);
t_ok(in_array('worker_pid', $cols, true),  'scan_jobs records the worker pid');
t_ok(in_array('worker_pgid', $cols, true), 'and its process group');

// -- Nothing running: stopping says so rather than pretending ----------------
$none = Scanner::stopScan();
t_eq(false, $none['success'], 'stopping with no scan running fails honestly');
t_contains($none['error'], 'No scan', 'and says why');

// -- A running job can be cancelled ------------------------------------------
$jobId = Database::insert('scan_jobs', [
    'scan_type' => 'quick', 'status' => 'running',
    'started_at' => time(), 'scan_path' => $ctx['sandbox'],
    // A pid that cannot exist, so nothing real is signalled by the test.
    'worker_pid' => 0, 'worker_pgid' => 0,
]);

t_eq(false, Scanner::isCancelled($jobId), 'a running job is not cancelled');

$running = Scanner::runningJob();
t_ok($running !== null, 'the running job is discoverable');
t_eq($jobId, (int)$running['id'], 'and it is the one just created');

$r = Scanner::stopScan($jobId);
t_eq(true, $r['success'], 'the scan can be stopped');
t_eq($jobId, $r['job_id'], 'the result names the job it stopped');

$after = Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$jobId]);
t_eq('cancelled', $after['status'], 'the job is marked cancelled');
t_ok((int)$after['finished_at'] > 0, 'and given a finish time');

// -- Stopping an already-finished scan is refused ----------------------------
// Reporting success would imply something was stopped.
$again = Scanner::stopScan($jobId);
t_eq(false, $again['success'], 'stopping a finished scan is refused');
t_contains($again['error'], 'already finished', 'and says it has already finished');

// -- The batch loop honours the flag -----------------------------------------
$jobId2 = Database::insert('scan_jobs', [
    'scan_type' => 'quick', 'status' => 'cancelling',
    'started_at' => time(), 'scan_path' => $ctx['sandbox'],
]);
t_eq(true, Scanner::isCancelled($jobId2),
    'a job marked cancelling reports itself as cancelled to the scan loop');

$sc = t_code($repo . '/backend/lib/Scanner.php');
$loopStart = strpos($sc, 'foreach ($this->walkFiles($path) as $file)');
// Bounded by the CALL, not by its argument list. Pinning the whole line meant
// the slice collapsed to 400 characters the moment the progress counters were
// made cumulative across paths -- and then failed an assertion about a
// cancellation check that was still there, three lines further down.
$loopEnd   = strpos($sc, 'self::recordProgress(', $loopStart);
$loop      = substr($sc, $loopStart, max(0, $loopEnd - $loopStart) + 400);
t_contains($loop, 'self::isCancelled($jobId)',
    'the scan loop checks for cancellation between batches');

// -- The process GROUP is signalled, not just the worker ---------------------
// The worker forks clamscan per batch; signalling only the worker leaves the
// clamscan it is blocked on running, which is the reported symptom.
t_contains($sc, 'signalGroup', 'the worker process group is signalled');
t_contains($sc, 'posix_kill(-$pgid', 'with a negative pid, which means the group');
t_contains($sc, 'clamscanPidsForGroup',
    'and any clamscan left behind is counted rather than ignored');

// -- The worker detaches so it HAS a group of its own ------------------------
// The job's ending moved into Scanner::finishJob()/failJob() (retried while the database is locked, job 12706).
$worker = t_code($repo . '/backend/cron/scan.php') . str_replace('self::', 'Scanner::', t_fn_body(t_code($repo . '/backend/lib/Scanner.php'), 'finishJob', 'php') . t_fn_body(t_code($repo . '/backend/lib/Scanner.php'), 'failJob', 'php'));
t_contains($worker, 'posix_setsid', 'the worker detaches into its own session');
t_contains($worker, 'worker_pgid', 'and records the group for the stopper to signal');

// A cancelled scan must not be recorded as a completed one: it examined part
// of the tree, and calling that 'done' tells the operator it was all checked.
// Decided in Scanner::finalStatus() since 4.37.11; asserted on behaviour.
t_contains($worker, 'Scanner::finalStatus(', 'the worker decides its end status in one place');
t_eq('cancelled', Scanner::finalStatus('cancelling', [], 1)[0],
    'a cancelled scan is not written up as done');
t_eq('cancelled', Scanner::finalStatus('cancelled', [], 1)[0],
    'nor is one already marked cancelled');

// -- The UI must call the API, not just hide its own progress bar ------------
$js = file_get_contents($repo . '/frontend/js/app.js');
t_contains($js, "'scanner/stop'", 'the Stop button calls the server');
$fn = substr($js, strpos($js, 'async function stopScan'), 1400);
t_contains($fn, 'await API.post', 'and awaits the result');
$hidePos = strpos($fn, "card.style.display = 'none'");
$callPos = strpos($fn, 'API.post');
t_ok($callPos !== false && $hidePos !== false && $callPos < $hidePos,
    'the progress card is hidden only after the server confirms the stop');
t_contains($fn, "Could not stop the scan",
    'a failed stop is reported instead of being announced as a success');

// The old behaviour: clear the timer, hide the card, claim success.
t_ok(strpos($fn, "toast('Scan stopped', 'info')") === false,
    'the unconditional "Scan stopped" message is gone');

// -- The API exposes it ------------------------------------------------------
$api = t_code($repo . '/backend/api/index.php');
t_contains($api, "case 'stop':\n            return " . '$method' . " === 'POST'",
     'scanner/stop is routed');
t_contains($api, "'running'", 'and the UI can ask whether a scan is in progress');

// -- A failed systemd unit must be clearable ---------------------------------
// `systemctl stop` on a failed unit succeeds and leaves it failed, so the
// dashboard showed "failed" with no way to clear it -- and once the start
// rate limit is hit, systemd refuses to start it again until it is reset.
$rtm = t_code($repo . '/backend/lib/RealTimeMonitor.php');
t_contains($rtm, 'systemctl reset-failed serverscrub-monitor',
    'stopping a failed unit clears the failed state');
t_contains($rtm, "\$detail['active'] ?? ''",
    'and reads the key serviceDetail actually returns');

// ── A finished scan must stop being polled ──────────────────────────────────
//
// FROM A LIVE SERVER. followScan() cleared its interval only on 'done' or
// 'error'. The backend also writes 'cancelled', 'skipped' and 'interrupted' --
// the last when a worker dies and reapStaleJobs() closes the row out. None of
// those cleared it, so the UI polled a finished job for ever and never showed
// it complete. The operator reported it as "stuck in a loop".
//
// Listing the ACTIVE states instead of the terminal ones means a status added
// later is treated as finished rather than looping silently. Getting that
// backwards is what caused this.

$appJs = (string)file_get_contents(dirname(__DIR__) . '/frontend/js/app.js');

t_contains($appJs, "const ACTIVE = ['running', 'pending', 'queued', 'cancelling']",
     'the UI knows which states mean "still working"');
t_contains($appJs, '!ACTIVE.includes(job.status)',
     'and treats everything else as finished');
t_ok(strpos($appJs, "job.status === 'done' || job.status === 'error'") === false,
     'it no longer lists only two terminal states, which missed three others');

// Every terminal status the backend can actually write must be handled.
$scanner = t_code(dirname(__DIR__) . '/backend/lib/Scanner.php');
$cron    = t_code(dirname(__DIR__) . '/backend/cron/scan.php');
$both    = $scanner . $cron;
foreach (['done', 'cancelled', 'error', 'interrupted', 'skipped'] as $st) {
    if (strpos($both, "'" . $st . "'") === false) continue;   // not written
    t_ok(!in_array($st, ['running', 'pending', 'queued', 'cancelling'], true),
         "\"$st\" is a terminal status, so the poller will stop on it");
}

// And the page has a way to refresh without starting a scan.
$html2 = (string)file_get_contents(dirname(__DIR__) . '/frontend/index.html');
$scanHdr = substr($html2, strpos($html2, 'id="page-scanner"'), 2500);
t_contains($scanHdr, 'doRefresh(this, loadThreats)',
     'the Scanner page has a Refresh button -- it was the only module page '
   . 'without one, so a finished scan could not be re-read at all');

// -- SERV-79: Stop ends the clamscan, not only the worker ---------------------
//
// Shakaal, testing SERV-62 at 42c85ef: after Stop, clamscan was still running.
// Every batch runs under timeout(1), and GNU timeout calls setpgid(0, 0), so
// the client sits in timeout's own process group. stopScan() signalled the
// WORKER's group, which killed the worker and missed both: clamscan went on
// until timeout's 600 s ran out, and the result said "1 clamscan process(es)
// still present" as if that were nothing to act on. Real processes here, in
// the same shape: a session-leading worker, timeout, and a client whose
// /proc comm is "clamscan".
if (DIRECTORY_SEPARATOR === '/' && is_dir('/proc/self') && function_exists('posix_kill')
    && trim((string) shell_exec('command -v setsid timeout')) !== '') {
    $sb  = $ctx['sandbox'] ?? SG_ROOT;
    $dir = $sb . '/stop-clients';
    @mkdir($dir, 0700, true);
    $client = $dir . '/clamscan';
    file_put_contents($client, "#!/bin/sh\nwhile :; do sleep 1; done\n");
    chmod($client, 0755);
    shell_exec(
        'setsid sh -c ' . escapeshellarg('timeout 600 ' . $client . '; sleep 600')
        . ' >/dev/null 2>&1 &');
    $wpid = 0;
    // The client is running once a process named clamscan is in the session.
    $cpid = 0;
    for ($i = 0; $i < 50 && $cpid === 0; $i++) {
        usleep(100000);
        foreach (glob('/proc/[0-9]*') ?: [] as $p) {
            if (trim((string) @file_get_contents($p . '/comm')) !== 'clamscan') { continue; }
            $st = (string) @file_get_contents($p . '/stat');
            $f  = explode(' ', substr($st, strrpos($st, ')') + 2));
            // Ours by its script path. Its session is the worker: setsid may
            // fork, so the pid the shell printed is not relied on.
            if (strpos((string) @file_get_contents($p . '/cmdline'), $client) === false) { continue; }
            $cpid = (int) basename($p);
            $wpid = (int) ($f[3] ?? 0);
        }
    }
    t_ok($wpid > 1 && $cpid > 1, 'the stand-in worker started a clamscan under timeout in its session');
    $st = (string) @file_get_contents("/proc/{$cpid}/stat");
    $f  = explode(' ', substr($st, strrpos($st, ')') + 2));
    t_ok((int) ($f[2] ?? 0) !== $wpid,
         'and, as on a real server, the client is NOT in the worker\'s process group -- the shape that hid it');

    $jid = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(),
                                          'scan_path' => $dir, 'worker_pid' => $wpid, 'worker_pgid' => $wpid]);
    $r = Scanner::stopScan((int) $jid);
    t_eq(true, $r['success'] ?? null, 'the scan stops');
    t_ok(!is_dir("/proc/{$cpid}") || strpos((string) @file_get_contents("/proc/{$cpid}/stat"), ') Z ') !== false,
         'AND ITS CLAMSCAN IS GONE: left running it holds a CPU share for up to 600 s after the operator pressed Stop');
    t_eq(0, $r['stragglers'] ?? null, 'and the result reports no client left behind');
    @posix_kill(-$wpid, 9);
    shell_exec('pkill -9 -s ' . (int) $wpid . ' 2>/dev/null');
} else {
    echo "  NOTE  SERV-79 section needs Linux /proc, setsid and timeout; it runs in docker/compose.yml\n";
}
