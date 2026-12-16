<?php
/**
 * SERV-52, Shakaal NO-GO on 69c2ea6: the clamd path's failure behaviour.
 *
 * Reproduced in docker by tests/probes/probe_clamd_break.php:
 *
 *   - hungmid: clamd SIGSTOPped after the first 100 files. Every later batch
 *     ran into the batch timeout, and the clamd path treated 124 as the
 *     clamscan path does -- "abandoned". 6/6 batches were dropped, the EICAR
 *     file in the tree was never reported, and the job said 601 files scanned
 *     and ended 'done'. A hung daemon turned a full scan into a green nothing.
 *
 *   - raw: clamdscan 1.4.7 with --fdpass prints
 *         ERROR: Can't access file /home/x/gone.php
 *     for a file deleted between the walk and the scan. The parser only knew
 *     the "<path>: <reason> ERROR" form, so this line fell through to the
 *     generic ERROR match and pushed the whole job back to clamscan -- on a
 *     busy server, every scan, because caches churn.
 *
 *   - parity: a 51 MB file was flagged by clamd and skipped by clamscan
 *     (--max-filesize=50M). The two engines must report the same thing.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'] ?? SG_ROOT;

// ══ 1. The vanished-file line clamdscan 1.4.7 actually prints ═══════════════
$gone = '/sg-no-such-dir-' . getmypid() . '/gone.php';
$r = Scanner::parseDaemonOutput(["ERROR: Can't access file {$gone}"], 2);
t_eq('', $r['error'],
     'a file deleted between walk and scan is skipped, not a daemon failure -- '
   . 'otherwise every churned cache file forces the job back onto clamscan');
$r = Scanner::parseDaemonOutput(["ERROR: Can't access file {$gone}", '/home/a/e.com: Eicar-Test-Signature FOUND'], 1);
t_eq('', $r['error'], 'the exact docker output (a vanished file plus a detection, exit 1) is a complete batch');
t_eq(1, count($r['found']), 'and the detection beside it is kept');

$here = $sandbox . '/fail-still-here.php';
file_put_contents($here, '<?php');
t_ok(Scanner::parseDaemonOutput(["ERROR: Can't access file {$here}"], 2)['error'] !== '',
     'the same line for a file that STILL EXISTS is a failure: clamd did not read it, so it is not clean');
t_ok(Scanner::parseDaemonOutput(['ERROR: Could not connect to clamd on LocalSocket /x: Connection refused'], 2)['error'] !== '',
     'a connection error is still a daemon failure -- the new pattern must not swallow it');

// ══ 2. Behaviour, with stand-in binaries ════════════════════════════════════
if (!(DIRECTORY_SEPARATOR === '/' && is_executable('/bin/sh')
      && trim((string) shell_exec('command -v timeout ionice')) !== '')) {
    echo "  NOTE  section 2 needs /bin/sh, timeout and ionice; it runs in docker/compose.yml\n";
    return;
}

$dir = $sandbox . '/fail';
@mkdir($dir, 0700, true);
$files = [];
foreach (['a', 'b', 'c'] as $n) { file_put_contents("{$dir}/{$n}.php", "<?php // {$n}"); $files[] = "{$dir}/{$n}.php"; }

$s  = new Scanner();
$rp = new ReflectionProperty(Scanner::class, 'engine');       $rp->setAccessible(true);
$bs = new ReflectionProperty(Scanner::class, 'batchScanned'); $bs->setAccessible(true);
$us = new ReflectionProperty(Scanner::class, 'unscannedFiles'); $us->setAccessible(true);
$m  = new ReflectionMethod(Scanner::class, 'scanBatchOnEngine'); $m->setAccessible(true);
$job = function () use ($dir) {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                                'started_at' => time(), 'scan_path' => $dir]);
};
// Shakaal 4 on 6d290d5: the stand-ins were #! scripts matching by name, so the
// real client never ran. Now a clamd that reads the descriptors it is sent
// (fake_clamd.py) and a clamscan that reads them too (fake_clamd.php).
require_once __DIR__ . '/fake_clamd.php';
$sock = fake_clamd_start($dir, []);
$onClamd = function (array $rules, int $id) use ($s, $rp, $sock, $dir) {
    @unlink("{$dir}/stuck");
    fake_clamd_rules($dir, $rules + ['stuck' => "{$dir}/stuck"]);
    $rp->setValue($s, ['job' => $id, 'engine' => 'clamd', 'bin' => '/usr/bin/clamdscan', 'conf' => '/dev/null',
                       'socket' => $sock, 'multiscan' => false, 'reason' => '']);
};
// clamscan that flags every file it is handed, and keeps the list it got.
$fakeC = fake_clamscan($dir . '/clamscan', 'readlink "$t" >> ' . $dir . '/clamscan-list; echo "$t: Test.Clamscan-1 FOUND"; v=1');

// A hang is timeout(1) cutting the client off: fake_clamd.py sends it the
// alarm it would get when the limit passed (exit 124), as the floor on
// scan_batch_timeout is 60 s, which this suite will not spend four times over.

// 2a. clamd hangs: flags a.php, then is cut off by the batch timeout.
$hangD = ['found' => ['// a' => 'Test.Daemon-1'], 'after' => 1, 'then' => 'hang'];
$id = $job();
$onClamd($hangD, $id);
$us->setValue($s, 0);
@unlink($dir . '/clamscan-list');
$got = $m->invoke($s, $fakeC, $files, $id);
$names = [];
foreach ($got as $x) { $names[basename($x['file'])] = $x['name']; }
ksort($names);
t_eq(['a.php' => 'Test.Daemon-1', 'b.php' => 'Test.Clamscan-1', 'c.php' => 'Test.Clamscan-1'], $names,
     'A HUNG CLAMD MISSES NOTHING: the batch it timed out on is re-scanned by clamscan '
   . '(the probe had EICAR missed and 6/6 batches dropped)');
t_eq("{$dir}/b.php\n{$dir}/c.php\n", (string) @file_get_contents($dir . '/clamscan-list'),
     'clamscan gets only what clamd did not report');
t_eq('clamscan', $rp->getValue($s)['engine'], 'and the rest of the job switches to clamscan, not back to the hung daemon');
t_eq(3, $bs->getValue($s), 'all three files had a result from an engine, so all three count as scanned');
t_eq(0, $us->getValue($s), 'and nothing is left unscanned');
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_contains($log, "Scan job {$id}: scan engine: clamd -> clamscan after batch error (clamd batch timed out",
           'the switch, and that it was a timeout, are in the scan log');

// 2b. Both engines time out: nothing it did not flag is counted.
$hangC = $dir . '/clamscan-hang';
file_put_contents($hangC, "#!/bin/sh\nexit 124\n");
chmod($hangC, 0755);
$id = $job();
$onClamd($hangD, $id);
$us->setValue($s, 0);
$m->invoke($s, $hangC, $files, $id);
t_eq(1, $bs->getValue($s),
     'NEVER COUNTED CLEAN WITHOUT A RESULT: only a.php (flagged by clamd) counts -- the probe '
   . 'reported 601 files scanned for a run that read about 100');
t_eq(2, $us->getValue($s), 'the two files no engine returned are recorded as not scanned');

// 2c. clamscan alone times out (the 4.40.0 path): same accounting.
$id = $job();
$rp->setValue($s, ['job' => $id, 'engine' => 'clamscan', 'bin' => null, 'conf' => null,
                   'socket' => null, 'multiscan' => false, 'reason' => 'test']);
$us->setValue($s, 0);
$m->invoke($s, $hangC, $files, $id);
t_eq([0, 3], [$bs->getValue($s), $us->getValue($s)],
     'an abandoned clamscan batch counts nothing scanned and three files unscanned');

// 2d. Unscanned files make the job incomplete, end to end through runPaths().
if (Scanner::clamSignaturesPresent()) {
    $tree = $dir . '/tree';
    @mkdir($tree, 0700, true);
    file_put_contents("{$tree}/x.php", '<?php');
    Database::setSetting('clamscan_path', $hangC);
    Scanner::setClamdConfPaths([]);          // no clamd: the job runs on the stand-in clamscan
    $id  = $job();
    $res = (new Scanner())->runPaths([$tree], $id, 'custom');
    $row = Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id]);
    t_eq(0, (int) $row['files_scanned'], 'files_scanned stays at 0 when no batch returned a result');
    t_ok(count($res['incomplete']) === 1 && strpos($res['incomplete'][0], '1 file(s) not scanned') !== false,
         'and the path is reported incomplete, so the job cannot end done/green: '
       . json_encode($res['incomplete']));
    Database::setSetting('clamscan_path', '');
} else {
    echo "  NOTE  2d needs a ClamAV signature database; it runs in docker/compose.yml\n";
}

// 2e. Size parity: clamd is not handed a file clamscan would skip.
$big = $dir . '/big51.bin';
$fh = fopen($big, 'wb'); ftruncate($fh, 51 * 1048576); fclose($fh);
$listD = $dir . '/clamdscan-list';
$id = $job();
$onClamd(['list' => $listD], $id);
$m->invoke($s, $fakeC, [$files[0], $big], $id);
t_eq("{$files[0]}\n", (string) @file_get_contents($listD),
     'a 51 MB file is not sent to clamd: clamscan skips it at --max-filesize=50M, and the '
   . 'parity probe had clamd flagging it while clamscan did not');
t_eq(2, $bs->getValue($s), 'and it counts as scanned exactly as the clamscan path counts it');
@unlink($big);
