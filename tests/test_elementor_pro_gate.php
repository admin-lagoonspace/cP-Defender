<?php
/**
 * Elementor Pro was never in the plugin gate.
 *
 * scripts/plugin_gate.py downloads its corpus from wordpress.org, and
 * Elementor Pro is sold, so it cannot be fetched. Its only coverage was "a
 * read-only dry run on production, done outside the repo" (plugin_gate.py's
 * own note), and Shakaal's private script, run by hand. 130 of 174
 * production sites run Elementor; a rule that fires on Pro quarantines live
 * customer code with nobody watching.
 *
 * Now scripts/elementor_pro_gate.sh runs both engines over genuine Elementor
 * 4.1.1 and Pro 3.9.1, read in place from the fixture folder mounted at /fix
 * (tests/tiers/run.sh mounts C:\tmp\genuine-fixtures, or SG_PRO_FIXTURES).
 * The paid code never enters the repo. A missing /fix is a FAIL, not a skip:
 * a release run without the fixtures has not checked Pro.
 *
 * Here: the real check, then the same check on a copy with one file
 * replaced by an inert eval line (it must fail), then with /fix absent.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$script = $ctx['repo'] . '/scripts/elementor_pro_gate.sh';
$src = (string) file_get_contents($script);
t_contains($src, 'set -euo pipefail', 'the check cannot abort silently half way');
t_ok(strpos($src, 'skip') === false || strpos($src, 'never a skip') !== false, 'the check has no skip path');

// The first 4.42.6 gate was BLOCKED here: run.sh and preflight mounted /fix,
// but the gate's compose-suite scenario, which runs this same suite, did not.
foreach (['tests/tiers/run.sh', 'docker/tiers/compose-suite.sh', 'scripts/preflight.py'] as $f) {
    t_ok(strpos((string) file_get_contents($ctx['repo'] . '/' . $f), ':/fix:ro') !== false,
         "$f mounts the fixtures at /fix, so the suite it runs can reach them");
}

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (the rest runs in docker, with the fixtures mounted at /fix)\n";
    return;
}

$run = function (string $fix) use ($script): array {
    $out = []; $rc = 0;
    exec('SG_FIX=' . escapeshellarg($fix) . ' bash ' . escapeshellarg($script) . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
};

[$rc, $out] = $run('/fix');
t_eq(0, $rc, 'both engines are silent on genuine Elementor and Elementor Pro: ' . substr(str_replace("\n", ' | ', $out), -300));
t_contains($out, 'ELEMENTOR PRO GATE PASSED', 'the check reached its verdict');

// A copy with one Pro file replaced (count unchanged), so only the engines can catch it.
$copy = $ctx['sandbox'] . '/fix-copy';
@mkdir($copy, 0755, true);
exec('cp -r /fix/elementor-4.1.1 /fix/elementor-pro-3.9.1 ' . escapeshellarg($copy) . '/ 2>&1', $o, $crc);
if ($crc === 0) {
    $php = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$copy/elementor-pro-3.9.1/modules", FilesystemIterator::SKIP_DOTS)) as $f) {
        if (substr($f->getFilename(), -4) === '.php') { $php[] = $f->getPathname(); }
    }
    sort($php);
    $victim = $php[0] ?? '';
    t_ok($victim !== '', 'there is a Pro module file to replace in the copy');
    file_put_contents($victim, '<?php @eval($_' . 'POST["c"]);' . "\n");
    [$rc, $out] = $run($copy);
    t_eq(1, $rc, 'a planted eval file in the Pro tree fails the gate');
    t_contains($out, 'ELEMENTOR PRO GATE FAILED', 'and says so');
    t_ok(preg_match('/[1-9]\d* finding\(s\)/', $out) === 1 && strpos($out, 'expected') === false,
         'it failed because an engine found the file, not because the file count moved');
} else {
    t_ok(false, 'the fixture copy could be made (no /fix mounted?)');
}

[$rc, $out] = $run($ctx['sandbox'] . '/no-such-fixtures');
t_eq(1, $rc, 'no fixture folder is a failure, never a pass or a skip');
t_contains($out, 'did not run', 'and says the check did not run');
