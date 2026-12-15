<?php
/**
 * One 1 MB file still ended a whole scan (SERV-72, found by Shakaal).
 *
 * A few file-manager words and then "$a=$b;" 170,000 times: preg_match_all()
 * held every match before the limit of 600 was asked about, past PHP's 128 MB.
 * That cannot be caught. 302 files, none read, the web shell beside it not
 * found, and on PHP 7.4 the job stayed "running". Ten shapes of 130 did it.
 *
 * Each is judged here in a PHP of its own, with the limit a server has.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$up = 'move_up' . 'loaded_file';
$HEAD = ['a file manager' => "<?php \$_GET; $up(); tmp_name; unlink(); rename(); chmod(); scandir(); glob(); ",
         'an upload page' => "<?php echo '<input type=file name=f>'; $up(\$_FILES['f']['tmp_name'],\$_FILES['f']['name']);"];
$UNIT = ['$a=$b;', '$t->x=$b;', "\$a['x']=1;", '[$a]=$b;', ';', 'a:', "'a'."];
$one = $ctx['sandbox'] . '/one.php';
file_put_contents($one, "<?php define('SG_ROOT', sys_get_temp_dir()); require '" . $ctx['repo'] . "/backend/lib/Heuristics.php';\n"
    . "Heuristics::evaluate('/h/public_html/x/zz.php', file_get_contents(\$argv[1])); echo 'JUDGED ', memory_get_peak_usage(true) >> 20;\n");
foreach ($HEAD as $what => $h) {
    foreach ($UNIT as $u) {
        $f = $ctx['sandbox'] . '/zz.php';
        file_put_contents($f, $h . str_repeat($u, intdiv(1000000 - strlen($h), strlen($u))));
        $o = [];
        exec(escapeshellarg(PHP_BINARY) . ' -d memory_limit=128M ' . escapeshellarg($one) . ' ' . escapeshellarg($f) . ' 2>&1', $o);
        $o = (string) end($o);
        t_ok(strpos($o, 'JUDGED') === 0 && (int) substr($o, 7) < 110, "1 MB of $u after $what does not end the scan: " . substr($o, 0, 90));
    }
}

$h = $HEAD['a file manager'] . str_repeat('$a=$b;', 160000);
Heuristics::evaluate('/h/public_html/x/zz.php', $h);
t_ok(strpos(implode(' ', Heuristics::unchecked()), 'file_manager') !== false, 'the rule that stopped reading says so: ' . implode(' | ', Heuristics::unchecked()));

// A whole scan with that file in it: the rest is read and malware beside it found.
ini_set('memory_limit', '128M');
$R = str_replace('\\', '/', $ctx['sandbox']) . '/home/acct/public_html';
$put = function (string $rel, string $c) use ($R) { @mkdir(dirname("$R/$rel"), 0777, true); file_put_contents("$R/$rel", $c); };
Database::setSetting('auto_quarantine', '0');
$put('wp-content/plugins/a/zz.php', $h);
for ($i = 0; $i < 50; $i++) { $put("wp-content/plugins/b/f$i.php", "<?php // $i\n"); }
$put('wp-content/plugins/c/dropper.php', '<?php $v = base64_decode(get_option("cache_blob")); file_put_contents(WP_CONTENT_DIR . "/mu-plugins/a.php", $v); ');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $R]);
$run = (new Scanner())->runPaths([$R], $job, 'full');
t_ok((int) Database::fetchOne('SELECT files_scanned AS n FROM scan_jobs WHERE id=?', [$job])['n'] >= 52, 'every file of the scan is read');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND file_path LIKE '%/c/dropper.php'", [$job])['c'],
     'and the malware after the crafted file is found');
t_ok(!empty($run['incomplete']), 'and the scan says one file was not fully judged');

// The bounded reader answers as preg_match_all() does, below its limit.
$s = 'a1 b c22 ($x) d'; $rx = '/([a-d])(\d+)?/';
foreach ([0, PREG_SET_ORDER, PREG_OFFSET_CAPTURE, PREG_SET_ORDER | PREG_OFFSET_CAPTURE, PREG_SET_ORDER | PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL] as $fl) {
    preg_match_all($rx, $s, $want, $fl);
    PhpFlow::all($rx, $s, $got, $fl);
    t_ok($want === $got, "all() gives what preg_match_all() gives, flags $fl");
}
PhpFlow::all('/(z)(y)/', $s, $got);
t_eq([[], [], []], $got, 'and empty lists when nothing matches');
$why = '';
$was = ini_get('pcre.backtrack_limit'); $jit = ini_get('pcre.jit');
ini_set('pcre.jit', '0'); ini_set('pcre.backtrack_limit', '100');
try { PhpFlow::all('/(?:a|aa)+$/', str_repeat('a', 5000) . 'b', $got); } catch (\Throwable $e) { $why = $e->getMessage(); }
ini_set('pcre.backtrack_limit', $was); ini_set('pcre.jit', $jit);
t_ok(strpos($why, 'gave up') !== false, 'a pattern that fails says so; the rule is then noted as not judged');
