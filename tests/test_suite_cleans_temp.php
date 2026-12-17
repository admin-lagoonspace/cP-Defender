<?php
/**
 * The test suite leaves nothing in the temp folder.
 *
 * December 2026: 73,642 sg-* folders, about 14 GB, had piled up in %TEMP% on
 * the development machine. 56,239 were sg-test-<pid>-<n> sandboxes holding
 * only database/serverscrub.db: bootstrap.php's shutdown handler deleted the
 * sandbox while the SQLite connection was still open, and Windows refuses to
 * delete an open file. The rest (sg-corrob-, sg-env-, sg-upd-, ...) came from
 * a dozen PHP and Python tests that never removed what they made. Now the
 * sandbox closes the database before deleting, and run.php points TMPDIR,
 * TEMP and TMP of every test at one folder of its own, removed at the end,
 * whoever created what inside it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

// The sandbox goes, database included, when a test process ends.
$php = PHP_BINARY;
$probe = $ctx['sandbox'] . '/probe.php';
file_put_contents($probe, '<?php $c = require ' . var_export($ctx['repo'] . '/tests/bootstrap.php', true) . ';'
    . ' Database::setSetting("x", "1"); echo $c["sandbox"];');
$out = []; exec(escapeshellarg($php) . ' ' . escapeshellarg($probe) . ' 2>&1', $out);
$sb = (string) end($out);
t_ok($sb !== '' && strpos($sb, 'sg-test-') !== false, 'the probe test ran in a sandbox: ' . substr($sb, -40));
clearstatcache();
t_ok(!file_exists($sb), 'the sandbox is gone after the test, its open SQLite database included');

t_ok(method_exists('Database', 'close'), 'the database connection can be closed');
Database::setSetting('y', '2');
Database::close();
t_eq('2', Database::setting('y'), 'and a closed connection reopens on the next query');

$run = (string) file_get_contents($ctx['repo'] . '/tests/run.php');
t_ok(preg_match("/putenv\('TMPDIR=/", $run) && preg_match("/putenv\('TEMP=/", $run) && preg_match("/putenv\('TMP=/", $run),
     'run.php gives every test one temp folder of its own, for PHP and Python alike');
t_contains($run, "'/sg-run-'", 'named so it can be recognised');
t_ok(preg_match('/register_shutdown_function\(function \(\) use \(\$runTmp\)/', $run) === 1, 'and removed however the run ends');
// It was created 0700 at first. panel_split, signin_limit and panel_setup.py
// drop to `nobody` for their attack and could not reach their sandbox inside
// it: the attack never ran and three checks failed in Docker.
t_ok(preg_match('/@mkdir\(\$runTmp, 0755, true\);\s*@chmod\(\$runTmp, 0755\);/', $run) === 1, 'the run folder can be entered by tests that drop privileges (0755)');
if (getenv('TMPDIR') && strpos((string) getenv('TMPDIR'), '/sg-run-') !== false && PHP_OS_FAMILY !== 'Windows') {
    t_eq('0755', substr(sprintf('%o', fileperms((string) getenv('TMPDIR'))), -4), 'and on Linux it is: a test run by run.php sits in a 0755 folder');
}
