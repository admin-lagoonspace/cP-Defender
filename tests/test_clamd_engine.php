<?php
/**
 * SERV-52: a scan uses clamd when it is reachable, and never scans less for it.
 *
 * Measured on a production host, a full /home scan ran at about 1.5 files/s.
 * Every batch of 200 files started a new clamscan, and every clamscan loaded
 * the whole signature database -- about a gigabyte, tens of seconds -- before
 * it read a file. A clamd with that database already loaded was running on
 * the same host, and nothing used it.
 *
 * The speed is demonstrated in docker by tests/probes/probe_clamd_engine.php
 * (it takes minutes, so it is not in this suite). What this file holds is the
 * part that must never regress: the rules under which clamd is NOT used,
 * because each one is a way for a faster engine to report a file clean that
 * clamscan would have read --
 *
 *   - a clamd whose MaxFileSize is below our 50M skips the files between, and
 *     says nothing about them;
 *   - a daemon that dies mid-batch prints a connection error and exits 2, and
 *     a parser that only looks for FOUND reads that as "nothing found";
 *   - a reaper that matches 'clamscan' does not match 'clamdscan' (there is a
 *     d in the middle), so a killed worker's client would be left running.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'] ?? SG_ROOT;

$src = t_code($repo . '/backend/lib/Scanner.php');

// ══ 1. Limits: clamd must be at least as thorough as clamscan ═══════════════
$v14 = 'ClamAV 1.4.7/27846/Thu Dec 10 09:00:00 2026';

t_eq(52428800, Scanner::clamSize('50M'), 'a clamd size of 50M is read as 50 MiB, as ClamAV reads it');
t_eq(0, Scanner::clamSize('0'), '0 is kept as 0, which ClamAV treats as no limit');
t_eq(null, Scanner::clamSize('fifty'), 'an unreadable size is unknown, not zero -- zero would mean unlimited');

t_eq(null, Scanner::clamdScanProblem([], $v14),
     'a 1.x clamd with the limits left out runs on 100M/400M/17/10000, all at or above '
   . 'what clamscan is given, so it is used');
$p = Scanner::clamdScanProblem(['MaxFileSize' => '10M'], $v14);
t_ok($p !== null && strpos($p, 'MaxFileSize') !== false,
     'MaxFileSize 10M would skip every file between 10M and 50M that clamscan reads, '
   . 'so the engine is clamscan and the reason names the setting: ' . (string) $p);
t_ok(Scanner::clamdScanProblem(['MaxScanSize' => '100M'], $v14) !== null,
     'MaxScanSize below 200M scans less of an archive than clamscan does');
t_eq(null, Scanner::clamdScanProblem(['MaxFileSize' => '50M', 'MaxScanSize' => '200M'], $v14),
     'limits exactly equal to clamscan\'s are acceptable, as the spec says');
t_eq(null, Scanner::clamdScanProblem(['MaxFileSize' => '0', 'MaxScanSize' => '0'], $v14),
     '0 means no limit and is never below ours');
t_ok(Scanner::clamdScanProblem(['MaxRecursion' => '5'], $v14) !== null,
     'a shallower archive recursion than clamscan\'s default 17 misses nested payloads');
t_ok(Scanner::clamdScanProblem([], 'ClamAV 0.102.4/26000') !== null,
     'an old clamd with limits omitted runs on 25M/100M -- below ours -- so it is not used');
t_ok(Scanner::clamdScanProblem([], '') !== null,
     'a daemon whose version cannot be read is not assumed to have the larger defaults');

foreach (['ScanArchive', 'ScanPE', 'ScanHTML'] as $k) {
    t_ok(Scanner::clamdScanProblem([$k => 'no'], $v14) !== null,
         "{$k} no makes clamd skip content clamscan reads, so it is not used");
}
$conf = Scanner::parseClamdConf("# comment\nLocalSocket /run/c.sock\nExcludePath ^/home/x/\n"
                              . "ExcludePath ^/home/y/\nMaxFileSize 60M\n");
t_eq('/run/c.sock', $conf['LocalSocket'] ?? null, 'the socket is read from the config, not assumed');
t_eq(2, count($conf['ExcludePath'] ?? []), 'a repeated ExcludePath is kept, all of it');
t_ok(Scanner::clamdScanProblem($conf, $v14) !== null,
     'an ExcludePath makes clamd skip files that clamscan scans, so it is not used');
t_ok(Scanner::clamdScanProblem(['DetectPUA' => 'yes'], $v14) !== null,
     'DetectPUA on would make the two engines disagree in the other direction');

// ══ 2. Selection fails closed, with a reason ════════════════════════════════
// PHP_BINARY stands in for clamdscan: it is executable on every platform, so
// the checks AFTER the binary are the ones exercised.
Database::setSetting('clamdscan_path', PHP_BINARY);
Scanner::setClamdConfPaths([$sandbox . '/no-such-clamd.conf']);
$e = Scanner::selectScanEngine();
t_eq('clamscan', $e['engine'], 'no clamd.conf: clamscan, exactly as 4.40.0');
t_contains(Scanner::engineLine($e), 'scan engine: clamscan (no clamd config',
           'and the log line says why, in the words the spec gives');

file_put_contents($sandbox . '/clamd-tcp.conf', "TCPSocket 3310\n");
Scanner::setClamdConfPaths([$sandbox . '/clamd-tcp.conf']);
$e = Scanner::selectScanEngine();
t_ok($e['engine'] === 'clamscan' && strpos($e['reason'], 'LocalSocket') !== false,
     'a TCP-only clamd cannot take a passed descriptor, so it is not used: ' . $e['reason']);

file_put_contents($sandbox . '/clamd-gone.conf', "LocalSocket {$sandbox}/gone.sock\n");
Scanner::setClamdConfPaths([$sandbox . '/clamd-gone.conf']);
$e = Scanner::selectScanEngine();
t_ok($e['engine'] === 'clamscan' && strpos($e['reason'], 'does not exist') !== false,
     'a stopped clamd leaves no socket: clamscan, and the log says so: ' . $e['reason']);

// A path that exists but answers nothing -- what a clamd that died without
// cleaning up its socket looks like. The probe must fail, and fail quickly.
file_put_contents($sandbox . '/stale.sock', '');
file_put_contents($sandbox . '/clamd-stale.conf', "LocalSocket {$sandbox}/stale.sock\n");
Scanner::setClamdConfPaths([$sandbox . '/clamd-stale.conf']);
$t0 = microtime(true);
$e  = Scanner::selectScanEngine();
t_eq('clamscan (clamd ping failed)', $e['engine'] . ' (' . $e['reason'] . ')',
     'a socket that does not answer PING is not used');
t_ok(microtime(true) - $t0 < 6.0, 'and the probe is bounded by its 5 s timeout');
Database::setSetting('clamdscan_path', '');

// ══ 3. Daemon output: a batch it did not finish is never clean ══════════════
$r = Scanner::parseDaemonOutput(['/home/a/x.php: Php.Webshell-1 FOUND'], 1);
t_eq([['/home/a/x.php', 'Php.Webshell-1']], $r['found'], 'FOUND lines parse to the same path and name as clamscan\'s');
t_eq('', $r['error'], 'exit 1 with FOUND lines is a normal, complete batch');
t_eq('', Scanner::parseDaemonOutput([], 0)['error'], 'exit 0 and silence is a clean batch');

$r = Scanner::parseDaemonOutput([
    '/home/a/x.php: Php.Webshell-1 FOUND',
    'ERROR: Could not connect to clamd on LocalSocket /run/clamd.sock: Connection refused',
], 2);
t_eq(1, count($r['found']), 'a detection printed before clamd died is KEPT');
t_ok($r['error'] !== '', 'and the connection error marks the batch as not finished, so the rest is re-scanned');
t_ok(Scanner::parseDaemonOutput([], 2)['error'] !== '',
     'exit 2 with no output at all is still an error -- silence from a failed client is not "clean"');
t_ok(Scanner::parseDaemonOutput([], 137)['error'] !== '', 'a killed client (137) is an error');
t_eq('', Scanner::parseDaemonOutput([], 124)['error'],
     'the parser leaves 124 (batch timeout) to its caller: not read as a daemon error here; the '
     . 'batch-level re-scan on clamscan is asserted in test_clamd_engine_failures.php');

$here = $sandbox . '/still-here.php';
file_put_contents($here, '<?php');
t_ok(Scanner::parseDaemonOutput([$here . ': Access denied. ERROR'], 2)['error'] !== '',
     'a file that exists but clamd could not read must not count as clean');
t_eq('', Scanner::parseDaemonOutput(['/sg-no-such-dir-' . getmypid() . '/deleted-since.php: lstat() failed: No such file or directory. ERROR'], 2)['error'],
     'a file deleted between the walk and the scan is not a daemon failure -- clamscan could not read it either');

// ══ 4. The fallback, end to end, with stand-in binaries ═════════════════════
if (DIRECTORY_SEPARATOR === '/' && is_executable('/bin/sh') && trim((string) shell_exec('command -v timeout ionice')) !== '') {
    // Shakaal 4 on 6d290d5: the stand-ins were #! scripts that matched by name
    // and never read a byte, so they could not see that the real client was
    // never used. Now: a clamd that reads the descriptors it is sent
    // (fake_clamd.py), and a clamscan that reads them too.
    require_once __DIR__ . '/fake_clamd.php';
    $dir = $sandbox . '/fb';
    @mkdir($dir, 0700, true);
    $files = [];
    foreach (['a', 'b', 'c'] as $n) { file_put_contents("{$dir}/{$n}.php", "<?php // {$n}"); $files[] = "{$dir}/{$n}.php"; }

    // clamd that finds a.php and then loses the connection.
    $sock = fake_clamd_start($dir, ['found' => ['// a' => 'Test.Daemon-1'], 'after' => 1, 'then' => 'die', 'dead' => "{$dir}/dead",
                                    'log' => "{$dir}/daemon-log"]);
    // clamscan that reports every file it is handed, so the list it got is visible.
    $fakeC = fake_clamscan($dir . '/clamscan', 'readlink "$t" >> ' . $dir . '/clamscan-list; echo "$t: Test.Clamscan-1 FOUND"; v=1');

    $jobId = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                            'started_at' => time(), 'scan_path' => $dir]);
    $s  = new Scanner();
    $rp = new ReflectionProperty(Scanner::class, 'engine');
    $rp->setAccessible(true);
    $rp->setValue($s, ['job' => (int) $jobId, 'engine' => 'clamd', 'bin' => '/usr/bin/clamdscan',
                       'conf' => '/dev/null', 'socket' => $sock, 'multiscan' => false, 'reason' => '']);
    $m = new ReflectionMethod(Scanner::class, 'scanBatchOnEngine');
    $m->setAccessible(true);
    $got = $m->invoke($s, $fakeC, $files, (int) $jobId);

    $names = [];
    foreach ($got as $t) { $names[basename($t['file'])] = $t['name']; }
    ksort($names);
    t_eq(['a.php' => 'Test.Daemon-1', 'b.php' => 'Test.Clamscan-1', 'c.php' => 'Test.Clamscan-1'], $names,
         'clamd died mid-batch: its detection is kept, and the two files it never reported are '
       . 'scanned by clamscan instead of being counted clean');
    t_eq("{$dir}/b.php\n{$dir}/c.php\n", (string) @file_get_contents($dir . '/clamscan-list'),
         'clamscan is handed only what the daemon did not report, so a.php is not recorded twice');
    t_eq('clamscan', $rp->getValue($s)['engine'], 'the rest of the job runs on clamscan');

    $log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
    t_contains($log, "Scan job {$jobId}: scan engine: clamd -> clamscan after batch error",
               'and the switch is in the scan log, with the job, so an operator can see it happened');

    $before = count(file("{$dir}/daemon-log") ?: []);
    $m->invoke($s, $fakeC, [$files[1]], (int) $jobId);
    t_eq($before, count(file("{$dir}/daemon-log") ?: []), 'the next batch does not go back to the dead daemon');
} else {
    echo "  NOTE  section 4 (fallback with stand-in binaries) needs /bin/sh, timeout and ionice;"
       . " it runs in docker/compose.yml\n";
}

// ══ 4b. A whole path on clamd never touches clamscan (SERV-78) ═════════════
//
// Shakaal on 42c85ef (SERV-62): section 6 guarded the dispatcher by looking for
// `$this->scanBatch($bin` in runClamScan. scanBatch() no longer exists and
// batches leave through flushBatch(), so a batch sent straight to clamscan from
// there -- or from any helper -- passed every check here. This runs the real
// path, runClamScan() over a folder, with clamd chosen and healthy, and asks the
// stand-in clamscan whether it was ever started.
if (DIRECTORY_SEPARATOR === '/' && is_executable('/bin/sh')
    && trim((string) shell_exec('command -v timeout ionice')) !== '' && Scanner::clamSignaturesPresent()) {
    require_once __DIR__ . '/fake_clamd.php';
    $dir = $sandbox . '/nobypass';
    @mkdir($dir . '/site', 0700, true);
    foreach (['a', 'b', 'c'] as $n) { file_put_contents("{$dir}/site/{$n}.php", "<?php // daemon-sees {$n}"); }

    // A clamd that answers for every file and stays up.
    $sock  = fake_clamd_start($dir, ['found' => ['daemon-sees' => 'Test.Daemon-1'], 'log' => "{$dir}/daemon-log"]);
    // A clamscan that leaves a mark if it is ever run, for any file.
    $fakeC = fake_clamscan($dir . '/clamscan', 'readlink "$t" >> ' . $dir . '/clamscan-ran; echo "$t: Test.Clamscan-1 FOUND"; v=1');
    Database::setSetting('clamscan_path', $fakeC);

    $jobId = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                            'started_at' => time(), 'scan_path' => $dir . '/site']);
    $s  = new Scanner();
    $rp = new ReflectionProperty(Scanner::class, 'engine');
    $rp->setAccessible(true);
    $rp->setValue($s, ['job' => (int) $jobId, 'engine' => 'clamd', 'bin' => '/usr/bin/clamdscan',
                       'conf' => '/dev/null', 'socket' => $sock, 'multiscan' => false, 'reason' => '']);
    $got = $s->runClamScan($dir . '/site', (int) $jobId);

    $names = [];
    foreach ($got as $t) { $names[basename($t['file'])] = $t['name']; }
    ksort($names);
    t_eq(['a.php' => 'Test.Daemon-1', 'b.php' => 'Test.Daemon-1', 'c.php' => 'Test.Daemon-1'], $names,
         'A JOB ON CLAMD IS ANSWERED BY CLAMD: every file\'s result came from the daemon');
    t_ok(!file_exists($dir . '/clamscan-ran'),
         'and clamscan was never started -- a batch routed round the dispatcher would run it, '
       . 'at full CPU, beside a daemon already holding 1 GB of signatures');
    t_eq('clamd', $rp->getValue($s)['engine'], 'and the job is still on clamd afterwards');
    Database::setSetting('clamscan_path', '');
} else {
    echo "  NOTE  section 4b (no dispatcher bypass, end to end) needs Linux, timeout, ionice and a"
       . " ClamAV signature database; it runs in docker/compose.yml\n";
}

// ══ 5. The reapers see clamdscan, and never clamd ═══════════════════════════
t_ok(Scanner::isClamClient("clamdscan\n"), 'a clamdscan child is one of ours to reap -- the old substring test missed it');
t_ok(Scanner::isClamClient("clamscan\n"), 'clamscan still is');
t_ok(!Scanner::isClamClient("clamd\n"), 'the daemon is never matched: the scanner does not signal clamd');
t_ok(!Scanner::isClamClient("freshclam\n"), 'nor is freshclam');

// Behaviour, on a fake process table: a dead worker's group holds a clamdscan
// and a clamd. Pids above the kernel's maximum, so a stray signal hits nothing.
$proc = $sandbox . '/proc-clamd';
Scanner::setProcDir($proc);
$mk = function (int $pid, string $comm, int $pgid, int $sid) use ($proc) {
    @mkdir("{$proc}/{$pid}", 0700, true);
    file_put_contents("{$proc}/{$pid}/comm", $comm . "\n");
    // after ')': state ppid pgrp session tty
    file_put_contents("{$proc}/{$pid}/stat", "{$pid} ({$comm}) S 1 {$pgid} {$sid} 0");
};
$deadWorker = 4199000;
// The shape docker actually showed: timeout(1) moves itself and the client
// into ITS OWN process group, so only the session still names the worker.
$mk(4199001, 'clamdscan', 4199005, $deadWorker);
$mk(4199004, 'clamscan', $deadWorker, $deadWorker);
$mk(4199002, 'clamd', $deadWorker, $deadWorker);
$mk(4199003, 'clamdscan', 4198000, 4198000);   // someone else's session: cPanel's mail side
Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'error', 'started_at' => time(),
                               'scan_path' => '/home', 'worker_pid' => $deadWorker, 'worker_pgid' => $deadWorker]);
$reaped = Scanner::reapOrphanClamscans();
sort($reaped);
t_eq([4199001, 4199004], $reaped,
     'the dead worker\'s clients are reaped -- the clamdscan that timeout(1) moved into its own group '
   . '(matched by session; by group alone it was never found, for clamscan either) and the clamscan '
   . 'still in the group. clamd in the same session, and a clamdscan in a session that is not ours, are left alone');
Scanner::setProcDir('/proc');

// ══ 6. Structure the speed depends on ═══════════════════════════════════════
// One function builds both commands since SERV-65; the first half is clamd's.
$daemon = (string) strstr(t_fn_body($src, 'ask', 'php'), '} else {', true);
t_ok($daemon !== '', 'ask() exists');
t_ok(strpos($daemon, 'cpuCapPrefix(') === false,
     'the clamd client is NOT wrapped in the CPU quota: the quota would cap the thin client, '
   . 'not the daemon, and only make the client wait');
t_contains($daemon, 'timeout %d nice -n%d ionice -c3', 'timeout, nice and ionice stay on the client');
t_contains($daemon, '--fdpass', 'descriptors are passed, so clamd running unprivileged can read customer files');
t_ok(strpos($daemon, '--stream') === false, 'no --stream: it is capped by StreamMaxLength and would scan less');

$run = t_fn_body($src, 'runClamScan', 'php');
// SERV-62 changed this rule. It was "chosen before the walk"; whether our own clamd
// is worth starting depends on how big the job is, and only the walk knows that.
// tests/test_own_clamd.php section 7 runs it: files are held until the choice is made.
t_ok(strpos($run, '$this->scanEngine($jobId, true)') !== false
     && strpos($run, '$this->scanEngine($jobId, true)') < strpos($run, '$this->flushBatch('),
     'the engine is chosen before the first batch is handed over');
t_ok(strpos($run, '$this->scanBatch($bin') === false,
     'every batch goes through the engine dispatcher, so a job on clamd never quietly runs clamscan for half its batches');
// SERV-78: the line above looks for a method that no longer exists, so on its
// own it cannot fail. Batches leave through flushBatch(); both bodies are held
// to the one dispatcher, and to nothing that starts a scanner itself.
$flush = t_fn_body($src, 'flushBatch', 'php');
t_contains($flush, '$this->scanBatchOnEngine($bin', 'flushBatch() hands its batch to the engine dispatcher');
foreach (['runClamScan' => $run, 'flushBatch' => $flush] as $fn => $body) {
    t_eq(0, preg_match('/->(?:ask|answerAll|runClamScanLegacy)\(|\b(?:shell_exec|exec|proc_open|popen|passthru|system)\(/', $body),
         "{$fn}() starts no scanner itself: anything that does is a way round the dispatcher (section 4b runs it)");
}
$sel = t_fn_body($src, 'scanEngine', 'php');
t_contains($sel, "\$this->engine['job'] === \$jobId", 'the choice is cached per job, so 120 account paths cost one probe');
