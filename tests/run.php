<?php
/**
 * ServerScrub — test runner.
 *
 * DEVELOPMENT ONLY. Never packaged. No external dependencies: adding a
 * dependency manager to run a few dozen assertions is not worth the weight, and
 * the checks that matter here are about the product's own wiring.
 *
 * Every test file is a regression test for a fault that actually reached a
 * production server. If a test looks obvious, it is because the bug it guards
 * against was obvious in hindsight and still shipped.
 *
 *   php tests/run.php            run everything
 *   php tests/run.php auth       run files matching "auth"
 */

$repo = dirname(__DIR__);
$filter = $argv[1] ?? '';

$files = array_merge(
    glob($repo . '/tests/test_*.php'),
    // The real-time monitor is Python. Its resource limits are the part most
    // likely to be got wrong quietly, so they are tested in the same run rather
    // than in a separate suite nobody remembers to invoke.
    glob($repo . '/tests/test_*.py')
);
sort($files);
if ($filter !== '') {
    $files = array_values(array_filter($files, fn($f) => stripos(basename($f), $filter) !== false));
}

$GREEN = "\033[0;32m"; $RED = "\033[0;31m"; $DIM = "\033[2m"; $NC = "\033[0m";

$total = 0; $failed = 0; $failures = [];
// Files that could not run on this host and said so (NEEDS-LINUX). They are
// neither passed nor failed here; scripts/preflight.py requires the Docker
// step to have run them with a pass.
$deferred = [];

// One temp folder for the whole run, given to every test through TMPDIR,
// TEMP and TMP (PHP's sys_get_temp_dir() and Python's tempfile read them), and
// removed at the end. Tests that forgot to clean up left 73,642 sg-* folders,
// about 14 GB, in %TEMP%.
$runTmp = rtrim(str_replace('\\', '/', sys_get_temp_dir()), '/') . '/sg-run-' . getmypid() . '-' . mt_rand(1000, 9999);
// 0755, not 0700: tests that drop to `nobody` (panel_split, signin_limit,
// panel_setup.py) must reach their sandbox inside it. With 0700 their attack
// was never tried and the assertion that it was failed in Docker.
@mkdir($runTmp, 0755, true);
@chmod($runTmp, 0755);
if (is_dir($runTmp)) {
    putenv('TMPDIR=' . $runTmp); putenv('TEMP=' . $runTmp); putenv('TMP=' . $runTmp);
    register_shutdown_function(function () use ($runTmp) {
        if (!is_dir($runTmp)) { return; }
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($runTmp, FilesystemIterator::SKIP_DOTS),
                                            RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            if ($f->isLink() || !$f->isDir()) { @chmod($f->getPathname(), 0600); @unlink($f->getPathname()); }
            else { @chmod($f->getPathname(), 0700); @rmdir($f->getPathname()); }
        }
        @rmdir($runTmp);
    });
}

foreach ($files as $file) {
    $name = basename($file, '.php');
    echo "\n" . substr($name, 5) . "\n";

    // Each file runs in its own process: the product is built on constants and
    // static state, so one test file must not be able to poison the next.
    // exec(), not shell_exec(): the exit code matters. A test file that dies
    // with a fatal emits no FAIL lines, and an earlier version of this runner
    // reported "71 assertions passed" while two files had crashed outright.
    // A harness that cannot fail is not a harness.
    if (substr($file, -3) === '.py') {
        $python = null;
        foreach ([$repo . '/python/python.exe', $repo . '/python/python',
                  'python3', 'python'] as $cand) {
            if (strpos($cand, '/') !== false || strpos($cand, DIRECTORY_SEPARATOR) !== false) {
                if (is_file($cand)) { $python = $cand; break; }
            } else {
                $probe = [];
                $rc = 0;
                @exec(escapeshellarg($cand) . ' --version 2>&1', $probe, $rc);
                if ($rc === 0) { $python = $cand; break; }
            }
        }
        if ($python === null) {
            // Silently skipping would report a green run for tests that never
            // executed, which is the failure mode this project keeps hitting.
            $total++; $failed++;
            $failures[] = substr($name, 5) . ': no Python interpreter to run it';
            echo "  {$RED}SKIP{$NC} no Python interpreter available
";
            continue;
        }
        $cmd = escapeshellarg($python) . ' ' . escapeshellarg($file) . ' 2>&1';
    } else {
        $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($file) . ' 2>&1';
    }
    $lines = [];
    $exit = 0;
    exec($cmd, $lines, $exit);
    $out = implode("
", $lines);

    if ($exit !== 0 || stripos($out, 'Fatal error') !== false
                    || stripos($out, 'Parse error') !== false) {
        $total++; $failed++;
        $first = '';
        foreach ($lines as $l) {
            if (stripos($l, 'error') !== false) { $first = trim($l); break; }
        }
        $failures[] = substr($name, 5) . ': CRASHED — ' . ($first ?: "exit {$exit}");
        echo "  {$RED}CRASH{$NC} " . ($first ?: "exit {$exit}") . "
";
        continue;
    }

    foreach (explode("\n", trim($out)) as $line) {
        if ($line === '') { continue; }
        if (strpos($line, 'PASS ') === 0) {
            $total++;
            echo "  {$GREEN}ok{$NC}   " . substr($line, 5) . "\n";
        } elseif (strpos($line, 'NEEDS-LINUX ') === 0) {
            $deferred[] = substr($name, 5);
            echo "  {$RED}DEFER{$NC} " . substr($line, 12) . "\n";
        } elseif (strpos($line, 'FAIL ') === 0) {
            $total++; $failed++;
            $failures[] = substr($name, 5) . ': ' . substr($line, 5);
            echo "  {$RED}FAIL{$NC} " . substr($line, 5) . "\n";
        } else {
            echo "  {$DIM}{$line}{$NC}\n";
        }
    }
}

echo "\n";
if ($deferred) {
    // One fixed line, parsed by scripts/preflight.py. Not a pass.
    echo "needs Linux, not counted as passed: " . implode(', ', $deferred) . "\n";
}
if ($failed) {
    echo "{$RED}{$failed} of {$total} assertions failed{$NC}\n";
    foreach ($failures as $f) { echo "  - {$f}\n"; }
    exit(1);
}
echo "{$GREEN}{$total} assertions passed{$NC}\n";
exit(0);
