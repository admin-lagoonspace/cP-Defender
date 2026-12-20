<?php
/**
 * A packaged PHP daemon under systemd is not the hidden cron daemon, and a
 * process finding can be marked not malware (SERV-165).
 *
 * Prod, after 4.41.3: SG.WP.cron_php_daemon_process flagged JetBackup's own
 * daemon. It shows as "jetbackup5d-main", runs JetBackup's packaged php83
 * binary, is started by systemd (so its parent is PID 1) and works outside
 * any home. The Shakaal 27 rule counted ANY detached PHP process with a
 * changed title. Shakaal 59 showed the first fix (hex file must be in the
 * working folder) missed 4 of 5 of the family's variants. Now a renamed PHP
 * process counts when it runs as an account, or its working folder is gone,
 * or that folder or its PHP binary is in a home/tmp/shm, or the hex file is
 * there. A root daemon in its vendor's own folder is none of these. Package
 * and systemd details never decide.
 *
 * The operator could not clear the finding either. Verdicts::clearThreat
 * refused it with "File is gone from disk", because a process finding names
 * a folder or a script, not bytes to hash. Now it is keyed on the finding
 * and the place it names, and the next scan does not raise it again.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$hex = '.' . substr(str_repeat('9b1e04c7d2fa', 4), 0, 41);

$proc = "$sb/proc165";
$mk = function (int $pid, string $title, string $exe, string $cwd, int $uid = 0) use ($proc): bool {
    $d = "$proc/$pid";
    @mkdir($d, 0755, true);
    file_put_contents("$d/cmdline", $title . "\0");
    file_put_contents("$d/stat", "$pid (" . substr($title, 0, 15) . ") S 1 $pid $pid 0 -1");
    file_put_contents("$d/status", "Name:\t" . basename($exe) . "\nUid:\t$uid\t$uid\t$uid\t$uid\n");
    file_put_contents("$d/cgroup", "0::/system.slice/jetbackup5d.service\n");
    return @symlink($exe, "$d/exe") && @symlink($cwd, "$d/cwd");
};

// JetBackup-like: renamed, packaged php83, parent PID 1, systemd unit, no hex file where it works.
$jet = '/usr/local/jetapps/var/run/jetbackup5';   // the vendor's own folder (need not exist here)
// The family: renamed, plain php, parent PID 1, working where the hidden hex file is.
$fam = "$sb/home/acct/.cache"; @mkdir($fam, 0755, true);
file_put_contents("$fam/$hex", "<?php /* inert stand-in */\n");
// Root, renamed, working in /tmp: a root-run copy of the family.
$rtmp = "$sb/rootwork"; @mkdir($rtmp, 0755, true);

$ok = $mk(7001, 'jetbackup5d-main', '/usr/local/jetapps/usr/bin/php83', $jet)
   && $mk(7002, 'kworker/u8:2', '/usr/local/bin/php', $fam, 1001)
   && $mk(7003, 'kworker/0:1', '/usr/local/bin/php', $rtmp, 0)
   && $mk(7004, 'jetbackup5d-main', '/usr/local/jetapps/usr/bin/php83', '/');
if (!$ok) {
    echo "NEEDS-LINUX symlinks for /proc fixtures\n";
} else {
    CronDaemon::reset();
    $hits = CronDaemon::processes($proc)['hits'];
    $pids = array_column($hits, 'pid');
    t_ok(!in_array(7001, $pids, true) && !in_array(7004, $pids, true),
         'JETBACKUP\'S DAEMON IS NOT THE HIDDEN CRON DAEMON: a renamed packaged php83 under systemd is not reported: ' . json_encode($pids));
    t_ok(in_array(7002, $pids, true), 'the family still is: renamed, detached, working where the hidden hex file is');
    // Changed on purpose (Shakaal 59): this said an account's renamed worker
    // with no hex file is not reported. Running as an account is now one of
    // the signs, since the family's variants run as the cPanel user.
    t_ok(in_array(7003, $pids, true) === (strpos($rtmp, '/tmp/') === 0), 'root, renamed, working in /tmp is reported (the sandbox is under /tmp on Linux)');
    // Systemd or not never decides: the family under a unit is still caught.
    file_put_contents("$proc/7002/cgroup", "0::/system.slice/anything.service\n");
    t_ok(in_array(7002, array_column(CronDaemon::processes($proc)['hits'], 'pid'), true), 'a systemd unit does not excuse the family');
}

// The daemon side mirrors it.
$py = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_ok(strpos($py, 'cron_renamed_suspect(uid, cwd, exep)') !== false, 'monitor.py applies the same rule to renamed processes');

// "Not malware" on a process finding.
$tid = (int) Database::insert('threats', ['file_path' => $jet, 'threat_name' => 'SG.WP.cron_php_daemon_process', 'threat_type' => 'backdoor',
    'severity' => 'high', 'status' => 'active', 'detected_at' => time(), 'detail' => 'A PHP process, PID 7001 ...']);
$r = Verdicts::clearThreat($tid, 'JetBackup', 'tester');
t_ok(!empty($r['success']), 'A PROCESS FINDING CAN BE MARKED NOT MALWARE, not refused as "File is gone from disk": ' . ($r['error'] ?? ''));
t_eq('not_malware', (string) Database::fetchOne('SELECT status FROM threats WHERE id=?', [$tid])['status'], 'and the finding reads not malware');
$again = ThreatStore::record(['file_path' => $jet, 'threat_name' => 'SG.WP.cron_php_daemon_process', 'threat_type' => 'backdoor',
    'severity' => 'high', 'status' => 'active', 'hash' => Verdicts::processHash('SG.WP.cron_php_daemon_process', $jet), 'detail' => 'PID 7999 after a restart']);
t_eq(null, $again, 'and the next scan does not raise it again, whatever its PID');
$other = ThreatStore::record(['file_path' => $fam, 'threat_name' => 'SG.WP.cron_php_daemon_process', 'threat_type' => 'backdoor',
    'severity' => 'high', 'status' => 'active', 'hash' => Verdicts::processHash('SG.WP.cron_php_daemon_process', $fam), 'detail' => 'PID 7002']);
t_ok($other !== null, 'the verdict covers that place only: the family elsewhere is still recorded');
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
t_ok(strpos($src, "'hash' => Verdicts::processHash('SG.WP.cron_php_daemon_process', \$h['target'])") !== false, 'the scan keys its process findings the same way');
