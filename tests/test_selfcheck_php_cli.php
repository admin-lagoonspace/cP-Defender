<?php
/**
 * The post-update self-check must use a CLI PHP, never php-cgi.
 *
 * 4.41.0 on prod, 16 Dec 2026: test.sh, run by the update through
 * install.sh --register-only, reported PASS 40 FAIL 8: "Table missing" for
 * scan_jobs, threats, firewall_rules, waf_events, security_events, settings
 * and cron_log, and the sign-in check FAILED with "Usage: php-cgi [-q] [-h]".
 * Every table existed and the panel answered 200. In the update's environment
 * `php` on PATH was php-cgi, which does not take -r; an interactive shell got
 * /usr/local/bin/php, the 8.2 CLI. 4.40.6 had reported 50/0. An operator was
 * told a healthy install was broken. test.sh now asks each candidate its SAPI,
 * as install.sh and update.sh do, and says so when no CLI exists.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$sh = (string) file_get_contents($repo . '/test.sh');
$code = implode("\n", array_filter(explode("\n", str_replace("\r", '', $sh)), function ($l) { return !preg_match('/^\s*#/', $l); }));
t_eq(0, preg_match_all('/(?:^|[\s(;|&])php (?:-r|")/m', $code), 'no check runs a bare `php` from PATH, which was php-cgi in the update');
// Changed on purpose (4.41.2): the candidate is asked its SAPI AND whether it
// has pdo_sqlite, in one call, so the old literal no longer appears.
t_ok(strpos($code, "-r 'echo PHP_SAPI, extension_loaded(\"pdo_sqlite\")") !== false && strpos($code, '== "cli+sqlite"') !== false, 'the PHP is chosen by asking its SAPI and whether it can open the database, not by its name');
t_ok(strpos($code, 'Could not read the database with') !== false, 'a database it cannot read is one FAIL with the reason, not seven "Table missing"');
t_ok(preg_match('/if \[\[ -z "\$PHP" \]\]; then.{0,400}fail "No CLI PHP found.{0,300}exit 1/s', $code) === 1, 'with no CLI PHP the check fails once and says why, instead of listing seven missing tables');
$ins = (string) file_get_contents($repo . '/install.sh');
t_ok(strpos($ins, 'SG_PHP="${SG_PHP:-}" bash "$TEST_SCRIPT"') !== false, 'install.sh hands the CLI it found to the self-check');

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash')) {
    echo "NEEDS-LINUX test.sh with php-cgi first on PATH: run in the Docker step\n";
    exit(0);
}

// Behaviour: php-cgi first on PATH, and also handed in as SG_PHP.
$d = sys_get_temp_dir() . '/sg-selfcheck-' . getmypid();
@mkdir("$d/inst/database", 0755, true); @mkdir("$d/bin", 0755, true);
$cgi = "$d/bin/php";
file_put_contents($cgi, "#!/bin/sh\necho 'Usage: php-cgi [-q] [-h] [-s] [-v] [-i] [-f <file>]'\nexit 0\n");
chmod($cgi, 0755);
$pdo = new PDO('sqlite:' . "$d/inst/database/serverscrub.db");
foreach (['scan_jobs', 'threats', 'firewall_rules', 'waf_events', 'security_events', 'cron_log'] as $t) { $pdo->exec("CREATE TABLE $t (id INTEGER)"); }
$pdo->exec("CREATE TABLE settings (key TEXT, value TEXT)");
$pdo = null;

foreach (['' => 'php-cgi first on PATH', $cgi => 'php-cgi first on PATH and passed as SG_PHP'] as $sgphp => $what) {
    $cmd = 'env PATH=' . escapeshellarg("$d/bin:/usr/local/bin:/usr/bin:/bin") . ' SG_TEST_INSTALL_DIR=' . escapeshellarg("$d/inst")
         . ' SG_PHP=' . escapeshellarg($sgphp) . ' bash ' . escapeshellarg($repo . '/test.sh') . ' 2>&1';
    $out = preg_replace('/\e\[[0-9;]*m/', '', (string) shell_exec($cmd));
    t_eq(0, substr_count($out, 'Table missing'), "$what: no table is reported missing from a database that has all seven");
    t_eq(7, preg_match_all('/\[PASS\] Table: /', $out), "$what: all seven tables are found");
    t_ok(strpos($out, 'Usage: php-cgi') === false, "$what: php-cgi's usage text never reaches the report");
    t_ok(preg_match('#\[PASS\] PHP found: (/\S+)#', $out, $m) === 1 && $m[1] !== $cgi, "$what: the PHP reported is a CLI, not the php-cgi on PATH (" . ($m[1] ?? 'none') . ')');
    t_ok(preg_match('#Self-check:  /\S+/test\.sh \(installed version #', $out) === 1, "$what: the report names the test.sh that ran, so an update's report says whether it was the new one");
}
// 4.41.1 on prod printed the same 8 false FAILs again after its update. A CLI
// PHP that cannot open SQLite gives exactly that: it must be passed over.
$nosql = "$d/bin2/php";
@mkdir("$d/bin2", 0755, true);
file_put_contents($nosql, "#!/bin/sh\ncase \"\$2\" in *pdo_sqlite*) echo cli ;; *PHP_VERSION*) echo 8.1.0 ;; *) echo 'PHP Fatal error:  Uncaught PDOException: could not find driver' ;; esac\nexit 0\n");
chmod($nosql, 0755);
$cmd = 'env PATH=' . escapeshellarg("$d/bin2:/usr/local/bin:/usr/bin:/bin") . ' SG_TEST_INSTALL_DIR=' . escapeshellarg("$d/inst")
     . ' SG_PHP=' . escapeshellarg($nosql) . ' bash ' . escapeshellarg($repo . '/test.sh') . ' 2>&1';
$out = preg_replace('/\e\[[0-9;]*m/', '', (string) shell_exec($cmd));
t_eq(7, preg_match_all('/\[PASS\] Table: /', $out), 'a CLI PHP without pdo_sqlite, even handed in as SG_PHP, is passed over for one that has it');
t_eq(0, substr_count($out, 'Table missing'), 'and no table is reported missing');
shell_exec('rm -rf ' . escapeshellarg($d));
