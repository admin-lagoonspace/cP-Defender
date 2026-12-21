<?php
/**
 * Tests find a Python that really runs, on every developer's machine.
 *
 * 18 Dec 2026: preflight from a git worktree on Windows reported about 50
 * failed assertions, and none of them was about the product.
 *   - Eight tests took `$repo/python/python.exe` and otherwise 'python3'
 *     untried. A worktree has no python/ folder, and on Windows 'python3' is
 *     the Microsoft Store stub: "Python was not found", exit 9009.
 *   - test_monitor_account_open.py built its back-door stand-in by
 *     concatenation in its own source, and Windows' antivirus took that
 *     source for a trojan (Wacatac.H!ml) and removed it from 26 checkouts,
 *     which also crashed bash_locator.py, which reads every test file.
 *   - test_monitor_seo.py wrote a back-door stand-in to %TEMP%; the antivirus
 *     removed it before the monitor read it. It passes on Linux; on Windows it
 *     now says NEEDS-LINUX, as t_hostile_skip() does for PHP tests.
 */

require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);

$py = t_python();
t_ok($py !== null, 'a Python 3 is found to run the tests with');
if ($py !== null) {
    $o = []; $rc = 1;
    exec(escapeshellarg($py) . ' -c "import sys; print(sys.version_info[0])" 2>&1', $o, $rc);
    t_eq('3', trim((string) ($o[0] ?? '')), 'and it runs: what is found was tried, not assumed');
}

// An interpreter named in PYTHON_BIN that does not run is passed over: the
// answer is the same as with PYTHON_BIN unset.
$ask = function (string $env) {
    $tmp = sys_get_temp_dir() . '/sg-pyfound-' . getmypid() . '-' . mt_rand(1000, 9999) . '.php';
    file_put_contents($tmp, '<?php putenv(' . var_export($env, true) . ');'
        . ' require ' . var_export(__DIR__ . '/assert.php', true) . ';'
        . ' echo var_export(t_python(), true);');
    $got = trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($tmp) . ' 2>&1'));
    @unlink($tmp);
    return $got;
};
t_eq($ask('PYTHON_BIN'), $ask('PYTHON_BIN=' . sys_get_temp_dir() . '/no-such-python-' . getmypid()),
    'a PYTHON_BIN that does not exist is passed over, not trusted');

$bad = [];
foreach (glob(__DIR__ . '/test_*.php') ?: [] as $f) {
    if (preg_match("~/python/python\\.exe'\\)\\s*\\?[^;]*:\\s*'python3'~", (string) file_get_contents($f))) { $bad[] = basename($f); }
}
t_eq([], $bad, 'no test falls back to an untried python3 (the Windows Store stub)');

$pf = (string) file_get_contents($repo . '/scripts/preflight.py');
t_contains($pf, 'suite_env.setdefault("PYTHON_BIN", sys.executable)', 'preflight hands the suite the Python it runs on');

$ao = (string) file_get_contents(__DIR__ . '/test_monitor_account_open.py');
t_ok(strpos($ao, "'ev' + 'al('") === false, 'the account_open test no longer carries the stand-in the antivirus removes it for');

$seo = (string) file_get_contents(__DIR__ . '/test_monitor_seo.py');
t_ok(strpos($seo, "if os.name == 'nt':") !== false && strpos($seo, 'NEEDS-LINUX') !== false,
    'the monitor SEO test defers its back-door stand-in on Windows instead of failing');
