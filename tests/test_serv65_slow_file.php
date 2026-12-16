<?php
/**
 * One slow file cost a scan 200 files and four fifths of its speed (SERV-65).
 *
 * Seen in 4.40.2: after 575,000 files one batch of 200 passed 600 s. The whole
 * job went to clamscan for good, our own daemon stopped for lack of a lease,
 * the same 200 files passed 600 s again there, and were dropped. The speed fell
 * from 124,000 to 24,000 files an hour for hours, and nothing said so.
 *
 * Driven with stand-in engines that print a line per file as the real ones do
 * and stop with timeout(1)'s own status, 124. The same with real ClamAV and
 * real waiting is tests/probes/probe_slow_file.php.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

// ══ 1. Reading the engines' lines ═══════════════════════════════════════════
$asked = array_fill_keys(['/h/a', '/h/b: OK', '/h/c', '/h/d', '/h/e', '/h/f'], true);
$o = ['ok' => [], 'found' => [], 'bad' => [], 'other' => [], 'talks' => false];
foreach (['/h/a: OK', '/h/b: OK: Eicar-Test FOUND', "ERROR: Can't access file /h/c", '/h/d: Empty file',
          "WARNING: /h/e: Can't access file", '/h/f: Access denied. ERROR', 'LibClamAV Error: x'] as $l) { EngineRun::line($l, $asked, $o); }
t_eq(['/h/a', '/h/d'], array_keys($o['ok']), 'a file is done when the engine says so');
t_eq(['/h/b: OK' => 'Eicar-Test'], $o['found'], 'a name that looks like an answer does not hide a finding');
t_eq(['/h/c', '/h/e', '/h/f'], array_keys($o['bad']), 'files it could not read are not clean');
t_eq(['LibClamAV Error: x'], $o['other'], 'and a line about no file is kept for the error');

// ══ 2. Is it slower than it was? ════════════════════════════════════════════
$line = function (array $rates): array {                  // files a minute, one entry per minute
    $s = [[0, 0]]; $n = 0;
    foreach ($rates as $i => $r) { $n += $r; $s[] = [($i + 1) * 60, $n]; }
    return Scanner::speedOf($s, 0, 0, count($rates) * 60, $n);
};
$fast = array_fill(0, 60, 2000);
t_eq(['rate10' => 120000, 'rate' => 120000, 'slow' => false], $line($fast), 'an even speed');
t_ok($line(array_merge($fast, array_fill(0, 19, 400)))['slow'], 'a fifth of it: said within 20 minutes');
t_ok(!$line(array_merge($fast, array_fill(0, 5, 400)))['slow'], 'a slow five minutes is not a warning');
t_ok(!$line(array_merge($fast, array_fill(0, 30, 400), array_fill(0, 20, 2000)))['slow'], 'it clears by itself');
t_ok(!$line([2000, 2000, 10, 10, 10])['slow'], 'nothing is said before there is a usual speed');

if (!(DIRECTORY_SEPARATOR === '/' && trim((string) shell_exec('command -v timeout ionice')) !== '')) {
    echo "  NOTE  the rest needs /bin/sh, timeout and ionice; it runs in docker/compose.yml\n";
    return;
}

// ══ 3. One slow file among 200 ══════════════════════════════════════════════
$dir  = $ctx['sandbox'] . '/s65';
$tree = $dir . '/tree';
@mkdir($tree, 0700, true);
// The markers are in the bytes: the engines are handed /dev/fd/N, not names.
$mk = function (string $n, ?string $c = null) use ($tree) {
    $c = $c ?? '<?php // x' . (strpos($n, 'virus') !== false ? ' VIRUS-MARK' : '') . (strpos($n, 'slow_') === 0 ? ' SLOW-MARK' : '');
    file_put_contents("$tree/$n", $c); return "$tree/$n";
};
$files = [];
for ($i = 0; $i < 200; $i++) { $files[] = $mk(sprintf('f%03d.php', $i)); }

/* Two engines that read what they are handed: "OK" per file, "FOUND" for a
 * file with VIRUS-MARK in it, and cut off at one with SLOW-MARK, as by
 * timeout(1), unless $dir/fast exists. $dir/log gets one line per run;
 * $dir/dead-<engine> makes every run fail.
 * Shakaal 4 on 6d290d5: these were #! scripts matching by name, and the clamd
 * one stood in for the client, so the real client never ran. clamd is now
 * fake_clamd.py, sent the descriptors by engine_fds.py's own client. */
require_once __DIR__ . '/fake_clamd.php';
$sock = fake_clamd_start($dir, ['found' => ['VIRUS-MARK' => 'Test.Virus'], 'slow' => 'SLOW-MARK', 'fast' => "$dir/fast",
                                'dead' => "$dir/dead-clamdscan", 'log' => "$dir/log", 'prefix' => 'clamdscan ']);
$clamd = '/usr/bin/clamdscan';
$clamscan = fake_clamscan("$dir/clamscan",
    "case \$c in *SLOW-MARK*) [ -e $dir/fast ] || exit 124;; esac\n"
  . "case \$c in *VIRUS-MARK*) echo \"\$t: Test.Virus FOUND\"; v=1;; *) echo \"\$t: OK\";; esac",
    "n=0; first=\nwhile read -r t; do case \$(head -c 4096 \"\$t\") in *EICAR-STANDARD-ANTIVIRUS-TEST-FILE*) ;; "
  . "*) n=\$((n+1)); [ -n \"\$first\" ] || first=\$(readlink \"\$t\");; esac; done < \"\$l\"\n"
  . "echo \"clamscan \$n \$first\" >> $dir/log\n"
  . "[ -e $dir/dead-clamscan ] && { echo 'ERROR: Could not connect'; exit 2; }\n");
$prop = function (string $n) { $p = new ReflectionProperty(Scanner::class, $n); $p->setAccessible(true); return $p; };
$call = function (string $n) { $m = new ReflectionMethod(Scanner::class, $n); $m->setAccessible(true); return $m; };
$job  = function () use ($tree): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => $tree]);
};
/** One batch on the stand-in clamd, then the end of the job. */
$run = function (array $files, ?callable $between = null) use ($dir, $clamd, $clamscan, $prop, $call, $job, $sock): array {
    @unlink("$dir/log");
    $s = new Scanner(); $id = $job();
    Database::setSetting('clamscan_path', $clamscan);
    $prop('engine')->setValue($s, ['job' => $id, 'engine' => 'clamd', 'kind' => 'shared', 'bin' => $clamd, 'conf' => '/dev/null',
                                   'socket' => $sock, 'multiscan' => false, 'settled' => true, 'reason' => '']);
    $prop('acctNow')->setValue($s, 'acct');
    $found = $call('scanBatchOnEngine')->invoke($s, $clamscan, $files, $id);
    $out = ['scanned' => $prop('batchScanned')->getValue($s), 'late' => $prop('unscannedFiles')->getValue($s),
            'engine' => $prop('engine')->getValue($s)['engine'], 'id' => $id];
    if ($between) { $between(); }
    [$more, $out['lines']] = $call('lateFiles')->invoke($s, $id, null);
    $out['found']  = array_map(function ($t) { return basename($t['file']); }, array_merge($found, $more));
    $out['missed'] = array_map(function ($r) { return basename($r['path']) . ' ' . $r['why']; }, SlowFiles::of($id));
    $out['log']    = file("$dir/log", FILE_IGNORE_NEW_LINES) ?: [];
    return $out;
};

$mk('a_virus.php'); $mk('z_virus.php');
foreach (['in the middle' => 100, 'first' => 0, 'last' => 199] as $where => $at) {
    $slow = $mk('slow_' . str_replace(' ', '', $where) . '.php');
    $b = $files; array_splice($b, $at, 1, [$slow]); array_splice($b, 50, 0, ["$tree/a_virus.php"]); $b[] = "$tree/z_virus.php";
    $r = $run($b);
    t_eq([201, 1], [$r['scanned'], $r['late']], "the slow file $where: every other file of its batch has a result");
    sort($r['found']);
    t_eq(['a_virus.php', 'z_virus.php'], $r['found'], 'the infected files before and after it are found, once each');
    t_eq('clamd', $r['engine'], 'THE JOB KEEPS ITS FAST ENGINE for the next batch');
    t_eq([basename($slow) . ' time limit'], $r['missed'], 'only the slow file is named as not scanned, after a second try');
    t_eq(['acct: 1 file(s) not scanned'], $r['lines'], 'and the job is incomplete');
}
t_ok(count(preg_grep('/clamscan/', $r['log'])) === 0, 'clamscan, which loads every signature first, was never needed');

$b = $files; foreach ([20, 90, 160] as $i => $at) { $b[$at] = $mk("slow_$i.php"); }
$r = $run($b);
sort($r['missed']);
t_eq([197, ['slow_0.php time limit', 'slow_1.php time limit', 'slow_2.php time limit']], [$r['scanned'], $r['missed']], 'three slow files: only those three');
t_ok(count($r['log']) < 25, 'and not file by file: ' . count($r['log']) . ' runs');

$r = $run($b, function () use ($dir) { touch("$dir/fast"); });
t_eq([[], [], 200], [$r['missed'], $r['lines'], (int) Database::fetchOne('SELECT files_scanned AS n FROM scan_jobs WHERE id=?', [$r['id']])['n'] + 197],
     'slow once and normal at the end of the job: scanned, and the job is complete');
unlink("$dir/fast");

// Slow in two scans: tried alone from the start in the third.
$r = $run($b);
$runs = preg_grep('/^clamdscan 197 /', $r['log']);
t_ok(strpos($r['log'][0], 'clamdscan 197 ') === 0, 'a file that slowed two scans is tried on its own from the start: ' . $r['log'][0]);
t_eq(3, count($r['missed']), 'and is never skipped without a try');
touch("$tree/slow_0.php", time() - 5000); clearstatcache();
t_ok(strpos($run($b)['log'][0], 'clamdscan 198 ') === 0, 'until it changes');
Database::query('DELETE FROM scan_slow');

// ══ 4. The engine, not a file ═══════════════════════════════════════════════
touch("$dir/dead-clamdscan");
$r = $run(array_merge($files, ["$tree/z_virus.php"]));
t_eq([201, ['z_virus.php'], []], [$r['scanned'], $r['found'], $r['missed']], 'the daemon dies: clamscan does the batch, and no file is lost or blamed');
t_eq('clamscan', $r['engine'], 'for now');
$s = new Scanner(); $id = $job();
$prop('engine')->setValue($s, ['job' => $id, 'engine' => 'clamscan', 'kind' => 'clamscan', 'bin' => null, 'conf' => null, 'socket' => null,
                               'multiscan' => false, 'settled' => true, 'reason' => 'x', 'fell' => 'x', 'retry_at' => time() + 100]);
$call('engineAgain')->invoke($s, $id);
t_eq('x', $prop('engine')->getValue($s)['reason'], 'a daemon is not asked for before its time');
$prop('engine')->setValue($s, ['retry_at' => time() - 1] + $prop('engine')->getValue($s));
$call('engineAgain')->invoke($s, $id);
t_ok($prop('engine')->getValue($s)['reason'] !== 'x', 'and then it is');

// Our own daemon is started again three times an hour, a shared one never.
$down = function (string $kind, array $before) use ($prop, $call, $job): array {
    $s = new Scanner(); $id = $job();
    $prop('restarts')->setValue($s, $before);
    $prop('engine')->setValue($s, ['job' => $id, 'engine' => 'clamd', 'kind' => $kind, 'bin' => '/x', 'conf' => '/x', 'socket' => '/x',
                                   'multiscan' => false, 'settled' => true, 'reason' => '']);
    $call('engineDown')->invoke($s, $id, 'test', 1);
    $e = $prop('engine')->getValue($s);
    return [$e['engine'], (int) round(($e['retry_at'] - time()) / 60), count($prop('restarts')->getValue($s))];
};
t_eq(['clamscan', 60, 3], $down('own', [time() - 60, time() - 50, time() - 40]), 'the fourth failure within an hour: clamscan for one hour');
t_eq(['clamscan', 10, 1], $down('own', [time() - 4000, time() - 3900, time() - 3800]), 'older ones do not count: it is started again (there is no systemd here, so clamscan for 10 minutes)');
t_eq(['clamscan', 10, 0], $down('shared', []), 'a shared daemon is not touched, and asked again in 10 minutes');

touch("$dir/dead-clamscan");
$r = $run($files);
t_eq([0, 200, ['acct: 200 file(s) not scanned']], [$r['scanned'], $r['late'], $r['lines']], 'no engine works: nothing is called clean');
t_ok(count($r['log']) < 12, 'and it is not tried file by file: ' . count($r['log']) . ' runs');
t_eq(200, count($r['missed']), 'every file is named');
unlink("$dir/dead-clamscan"); unlink("$dir/dead-clamdscan");

// A name with a line break cannot be in the list, and used to count as clean.
$odd = $mk("odd\nvirus.php");
$r = $run([$files[0], $odd, $files[1]]);
t_eq(3, $r['scanned'], 'a file with a line break in its name gets an answer of its own');

// ══ 5. Batches by size ══════════════════════════════════════════════════════
$big = [];
for ($i = 0; $i < 8; $i++) { $p = "$tree/big$i"; $h = fopen($p, 'wb'); ftruncate($h, 45 * 1048576); fclose($h); $big[] = $p; }
@unlink("$dir/log");
$s = new Scanner(); $id = $job(); $threats = []; $n = 0; $batch = $big;
$prop('engine')->setValue($s, ['job' => $id, 'engine' => 'clamd', 'kind' => 'shared', 'bin' => $clamd, 'conf' => '/dev/null',
                               'socket' => $sock, 'multiscan' => false, 'settled' => true, 'reason' => '']);
$m = $call('flushBatch');
$args = [$clamscan, &$batch, 200, $id, &$threats, &$n, 0, 0];
$m->invokeArgs($s, $args);
t_eq([5, 3], [$n, count($batch)], 'a batch ends at 256 MB: 5 of 8 files of 45 MB, the other 3 in the next');
foreach ($big as $p) { unlink($p); }

// ══ 6. Stopping, and what it leaves behind ══════════════════════════════════
file_put_contents("$dir/hang", "#!/bin/sh\necho '{$files[0]}: OK'\nsleep 300 &\nwait\n"); chmod("$dir/hang", 0755);
$t = microtime(true);
$r = EngineRun::run('timeout 100 ' . "$dir/hang", $files, 100, 100, false, function (int $n): bool { return false; });
t_ok($r['stopped'] && microtime(true) - $t < 15, 'a stop takes effect while the engine works, in ' . round(microtime(true) - $t, 1) . ' s');
t_eq([$files[0]], array_keys($r['ok']), 'what it had answered is kept');
usleep(300000);
t_eq('', trim((string) shell_exec("ps -eo args | grep '[s]leep 300'")), 'and nothing it started is left running');
$t = microtime(true);
$r = EngineRun::run('timeout 100 ' . "$dir/hang", $files, 100, 4);
t_ok($r['cut'] && microtime(true) - $t < 15, 'no new answer for the time of one file: cut off then, not at the limit of the batch');
Database::setSetting('clamscan_path', '');
