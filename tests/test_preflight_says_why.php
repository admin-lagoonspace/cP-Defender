<?php
/**
 * A failing preflight says which step failed.
 *
 * On 14 Dec it ended with rc 1 and an empty log. Its output was held back
 * until the end, and on Windows a process that is ended from outside returns
 * 1 as well: nobody could tell a failed check from an interrupted run.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$py  = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
$run = function (string $code) use ($ctx, $py): array {
    $f = $ctx['sandbox'] . '/p.py';
    file_put_contents($f, "import sys, os\nsys.path.insert(0, " . json_encode($ctx['repo'] . '/scripts', JSON_UNESCAPED_SLASHES) . ")\nimport preflight as p\n" . $code);
    $o = []; exec(escapeshellarg($py) . ' -B ' . escapeshellarg($f) . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
[$rc, $o] = $run("p.step('regression tests')\nos._exit(1)\n");
t_ok($rc === 1 && strpos($o, 'regression tests') !== false, 'ended from outside: the log already names the step that was running');
[$rc, $o] = $run("def m():\n    p.ok('syntax')\n    p.step('plugin gate')\n    raise ValueError('boom')\nsys.exit(p.run(m))\n");
t_ok($rc === 1 && preg_match('/PREFLIGHT FAILED.*plugin gate.*\n?.*boom/s', $o) === 1, 'an error in preflight itself: the step and the error are named');
[$rc, $o] = $run("def m():\n    p.fail('version mismatch')\n    return p.verdict(1)\nsys.exit(p.run(m))\n");
t_ok($rc === 1 && preg_match('/PREFLIGHT FAILED.*\n.*version mismatch\s*$/', $o) === 1, 'the last lines repeat what failed');
