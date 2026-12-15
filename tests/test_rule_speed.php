<?php
/**
 * No file may be slow to read because of how it was written (found by Shakaal).
 *
 * 2 MB of "eval(" took the scanner 20 seconds and the monitor 10; 1 MB of tiny
 * functions after a few file manager words 47 seconds; 100 KB of "\ took 29,
 * and that one was in 4.40.2 as well. A handful of such files holds a nightly
 * scan for hours, and the monitor reads nothing else meanwhile. Three causes:
 *
 *   - "A, then B within 400 characters" read those 400 again from every A;
 *   - PCRE looks 5,000 bytes ahead for a character a match must contain, from
 *     every place a match could begin (2 MB of "user " took /eval\s*\(\s*"/ 8 s);
 *   - the same question asked again: for every name, every call, every quote.
 *
 * The goal is one second a rule on 2 MB. The limit here is for a whole file and
 * loose, so that a busy machine does not fail it; every shape below took far
 * longer before. "~" splits the names: nothing here is run.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Heuristics.php';

const LIMIT = 6.0;
$up = 'move_up' . 'loaded_file'; $ev = 'ev' . 'al';
$page = "<?php echo '<input type=file name=f>'; $up(\$_FILES['f']['tmp_name'],\$_FILES['f']['name']);";
$fm = "<?php tmp_name; rename(\$_GET[1],2); chmod(\$_GET[1]); scandir(\$_GET[1]); glob(); unlink(\$_GET[1]); $up(\$_GET[1]); ";
$fill = function (string $head, string $unit, int $size): string { return substr($head . str_repeat($unit, intdiv($size, strlen($unit)) + 1), 0, $size); };
$many = $chain = '';
for ($i = 0; strlen($many) < 1000000; $i++) { $many .= "function f$i(\$a,\$b){return \$a;} f$i(\$_GET[1],2);"; }
for ($i = 1; $i < 40; $i++) { $chain .= "function f$i(){" . str_repeat('f' . ($i - 1) . '();', 32) . '}'; }
$S = [
    'eval( over and over'            => $fill('<?php ', $ev . '(', 2000000),
    'eval($a( over and over'         => $fill('<?php ', $ev . '($a(', 2000000),
    'an ordinary word after an eval' => $fill("<?php $ev(\$c(\$d)); ", 'user', 2000000),
    'words after add_action'         => $fill('<?php add_action ', str_repeat('A', 63) . ' ', 2000000),
    'a gambling word and slots'      => $fill('<?php ', 'slot gacor ', 2000000),
    'a file manager, then $_COOKIE;' => $fill(str_replace('$_GET', '$_COOKIE', $fm), '$_COOKIE;', 1000000),
    'an upload page, then $_POST=='  => $fill($page, '$_POST==', 1000000),
    'a file manager of 20,000 functions' => $fm . $many,
    'an upload function 39 calls deep, 32 ways each' => "<?php echo '<input type=file name=f>'; function f0(){" . substr($page, strpos($page, $up)) . '}' . $chain,
    'quotes that never close'        => $fill('<?php ', '"\\', 300000),
];
$dir = $ctx['sandbox'] . '/speed'; @mkdir($dir);
$n = 0; $file = [];
foreach ($S as $what => $c) { $file[$what] = "$dir/" . $n . '.php'; file_put_contents($file[$what], $c); $n++; }

file_put_contents("$dir/ask.inc", '<?php define("SG_ROOT", $argv[2]); require $argv[1] . "/backend/lib/Heuristics.php"; require_once $argv[1] . "/backend/lib/LearnedSignatures.php";
for ($i = 0; $i < ' . $n . '; $i++) { $c = file_get_contents("$argv[2]/$i.php"); $t = microtime(true);
Heuristics::evaluate("/home/a/public_html/shop/$i.php", $c); LearnedSignatures::shape($c); LearnedSignatures::hosts($c); echo round(microtime(true) - $t, 2), "\n"; }');
file_put_contents("$dir/ask.py", "import sys, os, time, importlib.util\nos.environ['SG_ROOT'] = sys.argv[2]\n"
    . "s = importlib.util.spec_from_file_location('m', sys.argv[1] + '/backend/daemon/monitor.py'); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
    . "m.log.disabled = True\nfor i in range($n):\n    d = open('%s/%d.php' % (sys.argv[2], i), 'rb').read(); t = time.time()\n"
    . "    m.heuristic('/home/a/public_html/shop/%d.php' % i, d); m.learned_shape(d)\n    print(round(time.time() - t, 2), flush=True)\n");
$py = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
foreach (['the scan' => [PHP_BINARY, '-d', 'memory_limit=256M', "$dir/ask.inc"], 'the monitor' => [$py, '-B', "$dir/ask.py"]] as $who => $cmd) {
    // In a process of its own: a pattern that has started cannot be stopped from inside.
    $out = "$dir/out"; @unlink($out);
    $cmd = implode(' ', array_map('escapeshellarg', array_merge($cmd, [$ctx['repo'], $dir])));
    $p = proc_open(DIRECTORY_SEPARATOR === '/' ? "exec $cmd" : $cmd, [['file', DIRECTORY_SEPARATOR === '/' ? '/dev/null' : 'NUL', 'r'], ['file', $out, 'w'], ['file', "$dir/err", 'w']],
                   $pipes, null, null, ['bypass_shell' => true]);
    $end = microtime(true) + LIMIT * $n;
    while (($st = proc_get_status($p))['running'] && microtime(true) < $end) { usleep(50000); }
    if ($st['running']) { proc_terminate($p, 9); }
    proc_close($p);
    $took = array_map('floatval', file($out, FILE_IGNORE_NEW_LINES) ?: []);
    foreach (array_keys($S) as $i => $what) {
        t_ok(isset($took[$i]) && $took[$i] < LIMIT, "$who reads \"$what\" in " . ($took[$i] ?? 'more than ' . LIMIT) . ' s'
            . (isset($took[$i]) ? '' : ' ' . substr((string) file_get_contents("$dir/err"), -200)));
    }
}

// The same question, asked the quick way, has the same answer.
$a = '/ab/'; $b = '/cd/'; $rx = '/ab[^;]{0,9}?cd/';
mt_srand(7); $same = true;
for ($i = 0; $i < 20000; $i++) {
    $s = '';
    for ($j = mt_rand(1, 14); $j; $j--) { $s .= ['ab', 'cd', ';', 'xxxx', 'a', 'd', "\n"][mt_rand(0, 6)]; }
    preg_match_all($rx, $s, $m, PREG_OFFSET_CAPTURE);
    $want = array_map(function ($x) { return $x[1]; }, $m[0]);
    $got = array_map(function ($x) { return $x[0][0][1]; }, PhpFlow::pairs($a, 9, $b, $s));
    if ($want !== $got || PhpFlow::near($a, 9, $b, $s) !== (bool) $want) { $same = false; break; }
}
t_ok($same, 'pairs() finds what the one pattern finds' . ($same ? '' : ': ' . json_encode($s)));
$big = str_repeat('x ', 10000);
foreach (['/eval\s*\(/i', '~(a|b)c~', '#\Aeval#', '{e(v)al}i'] as $rx) {
    foreach (['eval(', 'bc', 'nothing', "\xff\xfe"] as $s) {
        $one = [preg_match($rx, $big . $s, $x), $x]; $two = [preg_match(PhpFlow::fast($rx, $big . $s), $big . $s, $y), $y];
        t_eq($one, $two, "fast($rx) changes nothing about what is found");
    }
}
