<?php
/**
 * scheduler.php does not run while ServerScrub is being uninstalled, and the
 * logger does not make a removed install folder again.
 *
 * Shakaal, finding 52 (19 Dec 2026, gate run 2 on a2626e0): cron's 15-minute tick
 * started scheduler.php just before an uninstall. The uninstall removed
 * /usr/local/serverscrub with that copy still running. Its next
 * Logger::info() did mkdir(SG_LOGS, 0750, true), which made
 * /usr/local/serverscrub/logs/2026-12-19.log and so the install folder again,
 * after uninstall had said rc 0.
 *
 * uninstall.sh now writes <install>/.uninstalling before it removes
 * anything (tests/test_uninstall_stops_scheduler.py). scheduler.php refuses
 * to start when the marker is there or its tree is gone, and stops between
 * tasks once the marker appears. Logger writes nothing while the marker is
 * there or once the folder is gone.
 */
require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

$run = function (string $code): array {
    $f = tempnam(sys_get_temp_dir(), 'sg52');
    file_put_contents($f, $code);
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($f) . ' 2>&1', $o, $rc);
    @unlink($f);
    return [$rc, implode("\n", $o)];
};

// A copy of scheduler.php in a tree of its own, so the marker never lands in the repo.
$tree = "$sandbox/u52";
@mkdir("$tree/backend/cron", 0700, true);
@mkdir("$tree/backend/config", 0700, true);
copy("$repo/backend/cron/scheduler.php", "$tree/backend/cron/scheduler.php");
// Stands in for config.php. Reaching it means the scheduler went on past the check.
file_put_contents("$tree/backend/config/config.php", "<?php fwrite(STDERR, \"WENT-ON\\n\"); exit(7);");
$sched = function () use ($tree): array {
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$tree/backend/cron/scheduler.php") . ' --status 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
[$rc, $out] = $sched();
t_eq(7, $rc, 'without the marker the scheduler goes on to load its config, so the check below is what stops it: ' . $out);
touch("$tree/.uninstalling");
[$rc, $out] = $sched();
t_ok($rc === 3 && strpos($out, 'WENT-ON') === false, 'A TICK DURING AN UNINSTALL DOES NOT RUN: refused before loading anything: ' . "rc $rc $out");
t_contains($out, 'being uninstalled', 'and it says why, in cron.log');
unlink("$tree/.uninstalling");
unlink("$tree/backend/config/config.php");
[$rc, $out] = $sched();
t_ok($rc === 3 && strpos($out, 'Failed opening') === false, 'a tree already removed is the same answer, not a PHP fatal: ' . "rc $rc $out");

// It stops between tasks too: a copy that was already running when uninstall began.
$src = (string) file_get_contents("$repo/backend/cron/scheduler.php");
$loop = strpos($src, "\nforeach (\$tasks as \$name => \$t) {\n    \$due");
t_ok($loop === false, 'the dispatch loop no longer starts straight with the due check');
t_ok((bool) preg_match('/\nforeach \(\$tasks as \$name => \$t\) \{\n    if \(sgUninstalling\(\)\) \{[^\n]*break; \}/', $src),
     'every task is preceded by the uninstall check, so a running copy stops at the next one');

// Logger: no folder made while going, or once gone.
$logger = var_export("$repo/backend/lib/Logger.php", true);
$gone = "$sandbox/gone52";
[$rc, $out] = $run("<?php define('SG_ROOT', " . var_export($gone, true) . "); define('SG_LOGS', SG_ROOT . '/logs'); require $logger; Logger::info('x'); echo 'done';");
t_ok(!file_exists($gone), 'A LOG LINE FROM A PROCESS THAT OUTLIVED THE UNINSTALL DOES NOT MAKE THE FOLDER AGAIN: ' . $out);
$going = "$sandbox/going52";
@mkdir($going, 0700, true);
touch("$going/.uninstalling");
$run("<?php define('SG_ROOT', " . var_export($going, true) . "); define('SG_LOGS', SG_ROOT . '/logs'); require $logger; Logger::info('x');");
t_ok(!file_exists("$going/logs"), 'nor while uninstall is removing it');
unlink("$going/.uninstalling");
$run("<?php define('SG_ROOT', " . var_export($going, true) . "); define('SG_LOGS', SG_ROOT . '/logs'); require $logger; Logger::info('x');");
t_ok(is_file("$going/logs/" . date('Y-m-d') . '.log'), 'an install that is not going logs as before');

// A failed uninstall's marker does not survive a re-install.
$ins = (string) file_get_contents("$repo/install.sh");
$at = strpos($ins, 'rm -f "$INSTALL_DIR/.uninstalling"');
t_ok($at !== false && $at < strpos($ins, 'cp -r "${SCRIPT_DIR}/backend"'), 'install.sh clears a marker left by a half-done uninstall, or the scheduler would never run again');
