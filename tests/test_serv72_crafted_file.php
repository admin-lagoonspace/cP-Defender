<?php
/**
 * One crafted file ended a whole scan (SERV-72, also in 4.40.1).
 *
 * A 400 KB plugin file of short assignments ("$a=1;" 80,000 times) took the
 * self_healing_dropper check past PHP's 128 MB. PHP cannot catch that: the scan
 * process died, the job stayed "running", and every file after it was never
 * read. Four shapes did it, the smallest from about 30 KB, because one call to
 * a name that a thousand functions share is a million assignments to the check.
 *
 * Here: 200 files after the crafted ones are still scanned, the job ends, and
 * its reason counts the files the rules could not judge, because "no finding"
 * on those is not "clean".
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
ini_set('memory_limit', '128M');

$head = '<?php file_put_contents($p, $q); $z = get_option("x"); ';
$SHAPES = [
    'assign' => $head . str_repeat('$a=1;', 80000),
    'list'   => $head . str_repeat('list(' . implode(',', array_fill(0, 160, '$a')) . ')='
              . implode('.', array_map(function ($i) { return '$v' . $i; }, range(0, 300))) . ';', 200),
    'calls'  => $head . str_repeat('function f($a,$b,$c){} f(1,$x,g());', 3000),
    'inplace'=> $head . implode('', array_map(function ($i) {
                    return "\$r=file_get_contents(\$p$i); file_put_contents(\$p$i,\$r);"; }, range(0, 6000))),
    'heredoc'=> $head . str_repeat("<<<A\n", 60000),
];
$bad = '/home/a/public_html/wp-content/plugins/z/z.php';
foreach ($SHAPES as $n => $c) {
    $t = microtime(true);
    $h = Heuristics::evaluate($bad, $c);
    t_ok($h === null || !empty($h['report_only']), "$n: the crafted file is not accused of anything");
    t_ok(strpos(implode(' ', Heuristics::unchecked()), 'self_healing_dropper') !== false,
         "$n: and the rule that could not follow it says so, rather than passing it as clean");
    t_ok(microtime(true) - $t < 30, "$n: in bounded time");
}
t_ok(memory_get_peak_usage(true) < 100 * 1048576,
     'peak memory stays well below PHP\'s 128 MB: ' . (memory_get_peak_usage(true) >> 20) . ' MB');
Heuristics::evaluate($bad, "<?php echo 1;\n");
t_eq([], Heuristics::unchecked(), 'an ordinary file after them has nothing left unchecked');

// The bounds must not cost the detection itself: a real dropper shape, padded
// with 5,000 assignments, is still found.
$drop = '<?php $v = base64_decode(get_option("cache_blob")); file_put_contents(WP_CONTENT_DIR . "/mu-plugins/a.php", $v); ';
$h = Heuristics::evaluate($bad, $drop . str_repeat('$a=1;', 5000));
t_eq('self_healing_dropper', $h['name'] ?? null, 'a stored payload written to mu-plugins is still found when padded');

// ── A whole scan ─────────────────────────────────────────────────────────────
$R = str_replace('\\', '/', $ctx['sandbox']) . '/home/acct';
$put = function (string $rel, string $c) use ($R): string {
    @mkdir(dirname("$R/$rel"), 0777, true);
    file_put_contents("$R/$rel", $c);
    return "$R/$rel";
};
Database::setSetting('auto_quarantine', '0');
$put('public_html/wp-content/plugins/a/crafted.php', $SHAPES['assign']);
$put('public_html/wp-content/plugins/a/crafted2.php', $SHAPES['calls']);
for ($i = 0; $i < 200; $i++) { $put(sprintf('public_html/wp-content/plugins/b/f%03d.php', $i), "<?php // $i\n"); }
$put('public_html/wp-content/plugins/c/dropper.php', $drop);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running',
                                            'started_at' => time(), 'scan_path' => $R]);
$sc = new Scanner();
$run = $sc->runPaths([$R], $job, 'full');
$n = (int) Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$job])['files_scanned'];
t_ok($n >= 203, "every file was read, the 200 after the crafted ones included ($n)");
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND file_path LIKE '%/c/dropper.php'", [$job])['c'],
     'and malware after them is found');
[$st, $why] = Scanner::finalStatus('running', $run['incomplete'], 1);
t_eq('incomplete', $st, 'the job ends, and does not claim the account is clean');
t_contains($why, '2 file(s) not fully checked by the rules', 'its reason counts the files');
t_contains($why, 'crafted.php', 'and names them, so somebody can read one');

// ── A death PHP cannot catch ─────────────────────────────────────────────────
t_ok(!Scanner::closeAfterFatal($job, null), 'a normal end is left alone');
t_ok(!Scanner::closeAfterFatal($job, ['type' => E_WARNING, 'message' => 'x']), 'so is a warning');
t_ok(Scanner::closeAfterFatal($job, ['type' => E_ERROR, 'message' => 'Allowed memory size of 134217728 bytes exhausted']),
     'running out of memory closes the job');
$j = Database::fetchOne('SELECT status, stop_reason, finished_at FROM scan_jobs WHERE id=?', [$job]);
t_eq('error', $j['status'], 'it is not left "running"');
t_contains($j['stop_reason'], 'remaining files were not scanned', 'and it says the rest was not read');
t_contains($j['stop_reason'], 'while reading', 'and which file it was on');
t_ok(!Scanner::closeAfterFatal($job, ['type' => E_ERROR, 'message' => 'x']), 'a job already closed is not rewritten');
t_contains((string) file_get_contents($ctx['repo'] . '/backend/cron/scan.php'), 'Scanner::closeAfterFatal((int) $jobId, error_get_last())',
           'the scan process registers it');

