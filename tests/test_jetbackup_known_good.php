<?php
/**
 * SERV-211: while the package database is broken, a root binary under
 * /usr/local/jetapps/ was trusted whatever it was.
 *
 * SERV-205 made a failing rpm "unknown" rather than "not owned", so JetBackup
 * would not be flagged while prod's rpmdb has been failing (since 20 Dec 2026,
 * BDB DB_RUNRECOVERY). The cost was that any file a root attacker dropped in
 * JetBackup's tree ran trusted. Now the scheduler records JetBackup's package
 * files by hash daily while rpm answers, and while it does not, a binary is
 * trusted only if it matches that record. With no record yet the old
 * behaviour stays (never flag JetBackup), with a warning.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/TrustedSoftware.php';

// ── Wiring ──────────────────────────────────────────────────────────────────
$sch = (string) file_get_contents($ctx['repo'] . '/backend/cron/scheduler.php');
t_ok(strpos($sch, "'jetbackup_known'") !== false && strpos($sch, 'TrustedSoftware::recordKnown()') !== false, 'the scheduler records the list daily');

if (PHP_OS_FAMILY !== 'Linux') { echo "NEEDS-LINUX absolute paths and file owners\n"; exit(0); }

// A package check never asks about files under /home or /tmp, where the
// sandbox is, so as root the fixture tree lives in /run (tmpfs), removed after.
$root = trim((string) shell_exec('id -u')) === '0';
$t = $root ? '/run/sg-jk-' . getmypid() : str_replace('\\', '/', $ctx['sandbox']) . '/jk';
if ($root) { register_shutdown_function(function () use ($t) { shell_exec('rm -rf ' . escapeshellarg($t)); }); }
$jet = "$t/usr/local/jetapps/";
@mkdir("{$jet}usr/bin", 0755, true);
$bin = "{$jet}usr/bin/jetbackup5d"; $cli = "{$jet}usr/bin/jetcli"; $edited = "{$jet}usr/bin/jetagent";
file_put_contents($bin, "\x7fELF jetbackup daemon v5\n");
file_put_contents($cli, "\x7fELF jetbackup cli\n");
file_put_contents($edited, "\x7fELF jetbackup agent\n");
$list = "$t/jetbackup-known.sha256";

$db = 'ok';
$runner = function (array $a) use (&$db, $bin, $cli, $edited): array {
    $broken = "error: rpmdb: BDB0113 Thread/process 1234/0 failed\nerror: cannot open Packages index using db5\n";
    if ($a[0] === 'rpm' && $a[1] === '-qa') { return $db === 'ok' ? [0, "bash\njetbackup5-base\nkernel\n"] : [1, $broken]; }
    if ($a[0] === 'rpm' && $a[1] === '-ql') { return [0, "$bin\n$cli\n$edited\n/etc/jetbackup5/x.conf\n"]; }
    if ($a[0] === 'rpm' && $a[1] === '-V')  { return [1, "S.5....T.    $edited\n"]; }   // changed since install
    if ($a[0] === 'rpm' && $a[1] === '-qf') {
        if ($db !== 'ok') { return [1, $broken . 'file ' . end($a) . " is not owned by any package\n"]; }
        return [0, "jetbackup5-base\n"];
    }
    return [127, ''];
};
$fresh = function () use ($runner, $list, $jet) {
    TrustedSoftware::reset();
    TrustedSoftware::$runner = $runner; TrustedSoftware::$knownFile = $list; TrustedSoftware::$jetappsRoot = $jet;
};

// ── No record yet: the SERV-205 behaviour, never flag JetBackup ─────────────
$fresh(); $db = 'broken';
if ($root) { t_ok(TrustedSoftware::trustedProcess(0, $bin), 'no record and a broken database: JetBackup is still not flagged'); }
t_eq(null, TrustedSoftware::knownMatch($bin), 'and the record says it cannot tell');

// ── Recording ───────────────────────────────────────────────────────────────
$fresh(); $db = 'broken';
$r = TrustedSoftware::recordKnown();
t_ok(!$r['ok'] && !is_file($list), 'a broken database records nothing (and would keep an older record)');
$fresh(); $db = 'ok';
$r = TrustedSoftware::recordKnown();
t_eq([true, 2, true], [$r['ok'], $r['files'], $r['complete']], 'a healthy database records the two files that verify, not the one rpm -V says changed');
$txt = (string) @file_get_contents($list);
t_ok(strpos($txt, hash_file('sha256', $bin) . '  ' . $bin) !== false && strpos($txt, $edited) === false, 'by sha256 and path; the changed file is left out');
if (DIRECTORY_SEPARATOR === '/') { t_eq('600', substr(sprintf('%o', fileperms($list)), -3), 'readable by its owner only'); }

if (!$root) {
    $fresh(); $db = 'broken';
    t_eq(null, TrustedSoftware::knownMatch($bin), 'a record not written by root proves nothing: ignored');
    echo "  (the rest needs root: the record must be root's)\n";
    exit(0);
}

// ── Broken database, with a record ──────────────────────────────────────────
$fresh(); $db = 'broken';
t_ok(TrustedSoftware::trustedProcess(0, $bin), 'JetBackup\'s binary as recorded: trusted while rpm cannot answer');
file_put_contents("{$jet}usr/bin/dropped", "\x7fELF something else\n");
$fresh(); $db = 'broken';
t_ok(!TrustedSoftware::trustedProcess(0, "{$jet}usr/bin/dropped"), 'a root binary in JetBackup\'s tree that was never JetBackup\'s: no longer trusted (was trusted in 4.42.4)');
t_ok(!TrustedSoftware::trustedProcess(0, $edited), 'nor one that did not verify when it was recorded');
file_put_contents($cli, "\x7fELF replaced\n");
$fresh(); $db = 'broken';
t_ok(!TrustedSoftware::trustedProcess(0, $cli), 'nor a recorded one whose content has since been replaced');
t_ok(!TrustedSoftware::trustedProcess(1001, $bin), 'and an account running it is never trusted by this');

// ── A record that is not whole only answers for what it holds ───────────────
file_put_contents($list, str_replace(' complete=1', ' complete=0', (string) file_get_contents($list)));
$fresh(); $db = 'broken';
t_eq(null, TrustedSoftware::knownMatch("{$jet}usr/bin/dropped"), 'an incomplete record cannot say a file is not JetBackup\'s');
t_ok(TrustedSoftware::trustedProcess(0, $bin), 'but still vouches for what it holds');

// ── Healthy database: unchanged behaviour ───────────────────────────────────
$fresh(); $db = 'ok';
t_ok(TrustedSoftware::trustedProcess(0, $bin), 'a healthy database: the package check decides, as before');

