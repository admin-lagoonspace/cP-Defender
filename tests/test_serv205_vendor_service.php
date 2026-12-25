<?php
/**
 * SERV-205: JetBackup's daemon is not the hidden cron daemon, and a broken
 * package database does not make it one.
 *
 * Prod: alarm 198013 (19 Dec) named JetBackup's MainPID, exe
 * /usr/local/jetapps/var/lib/php83/bin/php, as cron_php_daemon_process. The
 * exemption needed rpm to say a JetBackup package owns the exe. From 20 to 24
 * Dec the rpm database was broken (BDB DB_RUNRECOVERY), and a broken database
 * makes `rpm -qf` print "file ... is not owned by any package" and exit 1 for
 * every file, exactly as for a file nobody owns; only its "error:" lines
 * differ (checked in the AlmaLinux image). So the exemption read "unowned".
 * Now a failing lookup is "unknown": JetBackup's binary in its own tree is not
 * flagged for it. Second, the MainPID of a packaged systemd unit running from
 * a hosting vendor's tree is never flagged; anything systemd or the package
 * database cannot vouch for is judged as before.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$J = '/usr/local/jetapps/var/lib/php83/bin/php';
$U = '/usr/lib/systemd/system/jetbackup5d.service';
$db = 'ok'; $mainpid = 8001; $unitPath = $U; $unitOwned = true;
$runner = function (array $a) use (&$db, &$mainpid, &$unitPath, &$unitOwned, $J, $U): array {
    if ($a[0] === 'systemctl') { return [0, "MainPID=$mainpid\nFragmentPath=$unitPath\n"]; }
    if ($a[0] === 'rpm' && $a[1] === '-qf') {
        $p = end($a);
        if ($db === 'broken') {
            return [1, "error: rpmdb: BDB0113 Thread/process 1234/0 failed: BDB1507 Thread died in Berkeley DB library\n"
                     . "error: db5 error(-30973) from dbenv->failchk: BDB0087 DB_RUNRECOVERY: Fatal error, run database recovery\n"
                     . "error: cannot open Packages index using db5\nfile $p is not owned by any package\n"];
        }
        if ($db === 'slow') { return [124, '']; }
        if ($p === $J) { return [0, "jetphp83\n"]; }
        if ($p === $U && $unitOwned) { return [0, "jetbackup5-base\n"]; }
        return [1, "file $p is not owned by any package\n"];
    }
    if ($a[0] === 'rpm' && $a[1] === '-V') { return [0, '']; }
    return [127, ''];
};
$fresh = function () use ($runner) { TrustedSoftware::reset(); TrustedSoftware::$runner = $runner; CronDaemon::reset(); };

// ── A package database that fails is "unknown", never "unowned" ─────────────
$fresh();
t_ok(TrustedSoftware::trustedProcess(0, $J), 'a healthy database: JetBackup\'s packaged php83 is trusted');
foreach (['broken', 'slow'] as $db) {
    $fresh();
    t_ok(TrustedSoftware::trustedProcess(0, $J), "a $db package database: JetBackup's own binary is still not flagged (unknown, not unowned)");
    t_ok(TrustedSoftware::ownerUnknown($J), "and the lookup is known to have failed ($db)");
    t_eq(null, TrustedSoftware::packaged($U), "a unit file's owner is unknown too ($db), not \"not owned\"");
    t_ok(!TrustedSoftware::trustedProcess(0, '/usr/local/bin/php'), "unknown trusts nothing outside JetBackup's tree ($db)");
    t_ok(!TrustedSoftware::trustedProcess(1001, $J), "nor an account's process ($db)");
    t_ok(!TrustedSoftware::trustedProcess(0, "$J (deleted)"), "nor a deleted binary ($db)");
}
$db = 'ok'; $fresh();
t_ok(!TrustedSoftware::trustedProcess(0, '/usr/local/jetapps/usr/bin/php'), 'a healthy database that says nobody owns it: not trusted (Shakaal 62)');
t_eq(false, TrustedSoftware::packaged('/etc/systemd/system/copy.service'), 'an unowned file is "not owned"');

// ── The MainPID of a packaged vendor unit ────────────────────────────────────
$sb = str_replace('\\', '/', $ctx['sandbox']); $proc = "$sb/proc205";
$mk = function (int $pid, string $title, string $exe, string $cwd, string $unit, int $uid = 0) use ($proc): bool {
    $d = "$proc/$pid"; @mkdir($d, 0755, true);
    file_put_contents("$d/cmdline", $title . "\0");
    file_put_contents("$d/stat", "$pid (x) S 1 $pid $pid 0 -1");
    file_put_contents("$d/status", "Name:\tx\nUid:\t$uid\t$uid\t$uid\t$uid\n");
    file_put_contents("$d/cgroup", "0::/system.slice/$unit\n");
    return @symlink($exe, "$d/exe") && @symlink($cwd, "$d/cwd");
};
// Renamed and working in /tmp: the family's place, so the old rule flags it.
if (!$mk(8001, 'kworker/2:1', $J, '/tmp', 'jetbackup5d.service')) {
    echo "NEEDS-LINUX symlinks for /proc fixtures\n";
} else {
    $pids = function () use ($proc, $fresh) { $fresh(); return array_column(CronDaemon::processes($proc)['hits'], 'pid'); };
    $db = 'ok';
    t_ok(!in_array(8001, $pids(), true), 'JetBackup\'s MainPID, its unit file packaged, its exe in its own tree: silent');
    $mainpid = 9999;
    t_ok(in_array(8001, $pids(), true), 'the same exe, not the unit\'s main process (started by hand): flagged');
    $mainpid = 8001; $unitOwned = false;
    t_ok(in_array(8001, $pids(), true), 'a unit file no package owns (root can write one): flagged');
    $unitOwned = true; $unitPath = '/etc/systemd/system/jetbackup5d.service';
    t_ok(in_array(8001, $pids(), true), 'a unit file outside /usr/lib/systemd/system: flagged');
    $unitPath = $U; $db = 'broken';
    t_ok(in_array(8001, $pids(), true), 'a package database that fails cannot vouch for a unit: judged as before, flagged');
    $db = 'ok'; @unlink("$proc/8001/exe"); symlink('/tmp/.x/php', "$proc/8001/exe");
    t_ok(in_array(8001, $pids(), true), 'the same daemon renamed in /tmp, under the unit: flagged');
    $fresh();
    t_ok(!CronDaemon::vendorService($proc, 8001, "$J (deleted)"), 'a deleted exe is never a vendor service, whatever its unit says');
}
TrustedSoftware::reset(); CronDaemon::reset();
