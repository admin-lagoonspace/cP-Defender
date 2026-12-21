<?php
/**
 * A root-run /dev/shm daemon is reported by an account's quick scan too.
 *
 * Shakaal 31 (18 Dec 2026, re-test at cbf27b2): with `php /dev/shm/.<hex>`
 * running as root, parent PID 1, the full scan of /home reported it as
 * cron_php_daemon_process and the per-account quick scan did not. The quick
 * scan kept only processes whose file was in a scanned home or whose owner
 * was a scanned account, so a daemon outside every home, run by root,
 * belonged to no scan but the full one. The same daemon run by the account
 * was listed. A process outside every home owned by root or a system user
 * belongs to no account, so every scan reports it; another customer's file
 * or process stays out of this customer's scan. Report only: nothing is
 * killed. /proc fixtures are text; no payload is written.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb  = str_replace('\\', '/', $ctx['sandbox']);
$hex = '.' . substr(str_repeat('7c21d9e04b5a', 4), 0, 41);

$proc = "$sb/proc31";
$mk = function (int $pid, int $uid, string $target) use ($proc) {
    @mkdir("$proc/$pid", 0755, true);
    file_put_contents("$proc/$pid/cmdline", "php\0$target\0");
    file_put_contents("$proc/$pid/stat", "$pid (php) S 1 $pid $pid 0 -1");
    file_put_contents("$proc/$pid/status", "Name:\tphp\nUid:\t$uid\t$uid\t$uid\t$uid\n");
};
$mk(7001, 0, "/dev/shm/$hex");             // root, outside every home: the finding
$mk(7002, 0, "/home/otheracct/$hex");      // in another customer's home: not this scan's

// Behaviour: a quick scan of one account through the real sweep.
putenv('SG_CRON_SPOOL=' . "$sb/no-spool"); putenv("SG_PROC_ROOT=$proc");
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
CronDaemon::reset();
$j = (int) Database::insert('scan_jobs', ['scan_type' => 'quick', 'status' => 'running', 'started_at' => time(),
                                          'scan_path' => '/home/acctq', 'requested_by' => '@cli']);
(new Scanner())->runPaths(['/home/acctq'], $j, 'quick');
$rows = Database::fetchAll("SELECT file_path, detail FROM threats WHERE scan_job_id = ? AND threat_name = 'SG.WP.cron_php_daemon_process'", [$j]);
$paths = array_column($rows, 'file_path');
t_ok(in_array("/dev/shm/$hex", $paths, true), 'a quick scan of one account reports the root-run /dev/shm daemon the full scan reports');
t_ok(!in_array("/home/otheracct/$hex", $paths, true), 'a file in another customer\'s home stays out of this customer\'s scan');
t_ok(strpos((string) ($rows[0]['detail'] ?? ''), 'PID 7001') !== false, 'the finding names the PID, so the operator can find it');
t_ok(is_dir("$proc/7001"), 'report only: the process was not touched');
putenv('SG_CRON_SPOOL'); putenv('SG_PROC_ROOT');

// The rule, with owners named the way posix_getpwuid names them.
$pw = function (int $uid): ?array {
    $t = [0 => ['name' => 'root', 'dir' => '/root'], 99 => ['name' => 'nobody', 'dir' => '/'],
          1001 => ['name' => 'acctq', 'dir' => '/home/acctq'], 1002 => ['name' => 'otheracct', 'dir' => '/home2/otheracct']];
    return $t[$uid] ?? null;
};
$in = function (int $uid, string $t, ?array $users = ['acctq']) use ($pw) {
    return CronDaemon::inScope(['uid' => $uid, 'target' => $t], $users, $pw);
};
t_ok($in(0, "/dev/shm/$hex"), 'root, /dev/shm: in every account\'s scan');
t_ok($in(0, "/var/tmp/$hex"), 'root, /var/tmp: likewise');
t_ok($in(99, "/tmp/$hex"), 'a system user (nobody, e.g. PHP run by the web server) outside every home: likewise');
t_ok($in(4242, "/tmp/$hex"), 'an owner that cannot be named: reported, not dropped');
t_ok($in(1001, "/tmp/$hex"), 'the scanned account\'s own process in /tmp: reported, as before');
t_ok($in(1002, "/home/acctq/$hex"), 'any process running a file in the scanned home: reported, as before');
t_ok(!$in(1002, "/tmp/$hex"), 'another customer\'s process in /tmp: left to that customer\'s scan');
t_ok(!$in(0, "/home/otheracct/$hex"), 'root running a file in another customer\'s home: left to that customer\'s scan');
t_ok(!$in(0, "/home/acctqx/$hex"), 'a home whose name only starts with the account\'s is another account');
t_ok($in(1002, "/tmp/$hex", null), 'the full scan keeps everything');
