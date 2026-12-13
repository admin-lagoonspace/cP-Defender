<?php
/**
 * SERV-68 and SERV-69 quarantine on sight, so what they must NOT take matters
 * more than what they do. At 8cd30c8 a review found both moving genuine
 * files: recovery scripts and CSV imports with a fixed login and a random
 * password, code that is only defined and never run, and encoded modules of a
 * billing system that read $_REQUEST and carry a packed blob. Version 4.40.1
 * had left every one of them alone.
 *
 * The review's two sets of fixtures are in genuine_tools.py, whole, with the
 * neighbours that decide where the line is. Each is put to the rule itself, in
 * both engines: 'report' leaves the file where it is (test_act_or_report.php
 * proves that end to end), 'act' moves it.
 *
 * Docker only: shaped like malware, and generated at test time. INERT.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (runs in docker: fixtures are shaped like malware)\n";
    return;
}
$dir = $ctx['sandbox'] . '/genuine';
@mkdir($dir, 0755, true);
exec('python3 ' . escapeshellarg(__DIR__ . '/genuine_tools.py') . ' ' . escapeshellarg($ctx['repo']) . ' ' . escapeshellarg($dir) . ' 2>&1', $o, $rc);
t_eq(0, $rc, 'the fixtures are generated and the monitor reads them: ' . implode(' ', array_slice($o, -3)));
$all = json_decode((string) @file_get_contents("$dir/index.json"), true) ?: [];
t_ok(count($all) >= 80, 'every fixture of both sets is there, got ' . count($all));
$acts = 0;
foreach ($all as [$rule, $want, $label, $path, $file, $mon, $took]) {
    $c = (string) file_get_contents($file);
    $t = microtime(true);
    $got = $rule === 'sqla' ? Heuristics::sqlAdminCreator($path, $c) : Heuristics::packedCode($path, $c);
    $t = microtime(true) - $t;
    $acts += $want === 'act' ? 1 : 0;
    $say = $want === 'act' ? 'is taken out of the site' : 'is never moved';
    t_eq($want, $got, "the scanner, $rule: $label $say");
    t_eq($want, $mon, "the monitor, $rule: $label $say");
    t_ok($t < 3 && $took < 5, sprintf('%s is read in a moment: %.1f s and %.1f s', $label, $t, $took));
}
t_ok($acts >= 8, 'and the planted files are still taken');
