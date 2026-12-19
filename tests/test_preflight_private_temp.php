<?php
/**
 * Preflight's lib-standalone check gets its own temp folder per run.
 *
 * check-lib-standalone.php wrote every probe to one fixed file,
 * %TEMP%/sg-libload/probe.php, shared by every preflight on the machine. On
 * 18 Dec five developers ran preflight at once; one run's probe was
 * overwritten by another's between writing it and running it, and libs that
 * load fine were reported as "failed to load" at random. Its SQLite file sat
 * in the repo's database/ folder, shared the same way by runs in one tree.
 *
 * Behaviour: two runs at once both pass, and neither leaves a folder behind.
 */

require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
$tmp  = str_replace('\\', '/', sys_get_temp_dir());
$script = $repo . '/scripts/check-lib-standalone.php';

$src = (string) file_get_contents($script);
t_ok(strpos($src, "'/sg-libload'") === false, 'no fixed, shared temp folder name is left in the check');
t_ok(strpos($src, '/database/check-libload.db') === false, 'nor a database file shared by every run in the tree');

$before = glob($tmp . '/sg-libload-*') ?: [];

$procs = [];
for ($i = 0; $i < 3; $i++) {
    $p = proc_open([PHP_BINARY, $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $procs[] = [$p, $pipes];
}
$codes = [];
$outs  = [];
foreach ($procs as [$p, $pipes]) {
    $outs[]  = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    $codes[] = proc_close($p);
}
t_eq([0, 0, 0], $codes, 'three runs at the same time all pass: none reads another\'s probe ('
    . trim(substr(implode(' | ', array_filter($outs, function ($o) { return strpos($o, '[x]') !== false; })), 0, 300)) . ')');

$after = glob($tmp . '/sg-libload-*') ?: [];
t_eq([], array_values(array_diff($after, $before)), 'each run removes its own temp folder when it ends');
