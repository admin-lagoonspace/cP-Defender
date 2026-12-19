<?php
/**
 * A hidden PHP daemon restarted by a user crontab is found and taken out.
 *
 * Prod, 18 Dec 2026 (SERV-126): one cPanel account ran it, a second held a
 * dormant copy, and ServerScrub had no record of either. Three identical
 * copies, ~/.<41 hex>, ~/.cache/.<41 hex> and /tmp/.<41 hex>, 123,860 bytes
 * of PHP on one line, started every minute by
 * `* * * * * /usr/local/bin/php '<home>/.<hex>'`. It forks, calls setsid and
 * runs commands through proc_open/shell_exec, with no eval. Twelve dropper
 * hashes of the family were already learned, so the next copy is judged by
 * behaviour: the shape under a hidden hex name, or run by cron, is
 * quarantined; the shape alone is reported; the crontab line and a detached
 * php process are reported and never edited or killed. Inert stand-ins.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb   = str_replace('\\', '/', $ctx['sandbox']);
$home = "$sb/home/acct";
$hex  = '.' . substr(str_repeat('3fa94c0d1e7b', 4), 0, 41);
@mkdir("$home/.cache", 0755, true); @mkdir("$home/public_html", 0755, true);
// One line, over 50 KB, the three calls named in strings: never run.
$daemon = "<?php /* inert stand-in */ \$k = 'pcntl_fork posix_setsid proc_open shell_exec base64_decode ignore_user_abort /tmp'; \$p = '"
        . str_repeat('QUJD', 32000) . "';";
t_ok(CronDaemon::shape($daemon), 'the family\'s shape: one line over 50 KB, fork + setsid + a command runner');
t_ok(!CronDaemon::shape(str_replace('posix_setsid', 'posix_getpid', $daemon)), 'without setsid it does not detach: not the shape');
// Changed on purpose (Shakaal 27, 18 Dec 2026): the shape may span a few
// lines, since splitting the payload over 4 lines escaped it; 60 lines do not.
t_ok(!CronDaemon::shape(str_replace("';", "';" . str_repeat("\n", 60), $daemon) . "\n// more\n"), 'many lines: not the shape');
t_ok(!CronDaemon::shape(substr($daemon, 0, 40000) . "';"), 'under 50 KB: not the shape');

// Crontabs: the family's line, and three genuine every-minute crons.
$spool = "$sb/spool"; @mkdir($spool, 0755, true);
file_put_contents("$spool/acct", "MAILTO=\"\"\n* * * * * /usr/local/bin/php '/home/acct/$hex' >/dev/null 2>&1\n"
    . "*/5 * * * * /usr/local/bin/php /home/acct/public_html/wp-cron.php\n");
file_put_contents("$spool/other", "* * * * * /usr/local/cpanel/3rdparty/bin/php -d auto_prepend_file=/usr/local/psa/admin/plib/modules/wp-toolkit/sw-engine.php /usr/local/cpanel/whostmgr/docroot/cgi/wpt/cron.php\n"
    . "*/1 * * * * /usr/local/bin/php /usr/local/cpanel/whostmgr/docroot/cgi/softaculous/cli.php --cron\n# * * * * * php /tmp/.aaaaaaaaaaaaaaaaaaaa\n");
CronDaemon::reset();
$c = CronDaemon::crontabs(null, $spool);
t_ok($c['checked'], 'the spool was read');
t_eq(1, count($c['hits']), 'exactly the family\'s line: wp-cron, WP Toolkit, Softaculous and a commented line are not');
t_eq("/home/acct/$hex", $c['hits'][0]['target'] ?? null, 'and it names the file cron runs');
file_put_contents("$sb/not-a-dir", 'x');
t_eq(false, CronDaemon::crontabs(null, "$sb/not-a-dir")['checked'], 'a spool that cannot be listed is "not checked", never clean');
t_eq(true, CronDaemon::crontabs(null, "$sb/no-such-spool")['checked'], 'no spool at all has no crontab to find');
t_eq(0, count(CronDaemon::crontabs(['nobody'], $spool)['hits']), 'a customer scan reads only its own crontab');

// /proc: php on a hidden hex file, reparented to PID 1; and one that is not.
$proc = "$sb/proc";
foreach (['4242' => '1', '4343' => '999'] as $pid => $pp) {
    @mkdir("$proc/$pid", 0755, true);
    file_put_contents("$proc/$pid/cmdline", "/usr/local/bin/php\0/tmp/$hex\0");
    file_put_contents("$proc/$pid/stat", "$pid (php) S $pp $pid $pid 0 -1");
    file_put_contents("$proc/$pid/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
}
$pr = CronDaemon::processes($proc);
t_eq([4242], array_column($pr['hits'], 'pid'), 'the detached php process is reported, with its PID; one with a living parent is not');
t_eq(1000, $pr['hits'][0]['uid'] ?? null, 'with its owner');
t_eq(false, CronDaemon::processes("$sb/not-a-dir")['checked'], 'a /proc that cannot be listed is "not checked"');
// Shakaal 26 (18 Dec 2026): php /dev/shm/.<hex> with ppid 1 was invisible.
$shm = "$sb/proc-shm/5151"; @mkdir($shm, 0755, true);
file_put_contents("$shm/cmdline", "php\0/dev/shm/$hex\0");
file_put_contents("$shm/stat", "5151 (php) S 1 5151 5151 0 -1");
file_put_contents("$shm/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
t_eq([5151], array_column(CronDaemon::processes("$sb/proc-shm")['hits'], 'pid'), 'a daemon running from /dev/shm is reported too');

// The scan: both copies taken with a copy kept, the shape alone reported, state files left.
CronDaemon::reset();
putenv("SG_CRON_SPOOL=$sb/no-such-spool"); putenv("SG_PROC_ROOT=$sb/no-proc");
$kit = ["$home/$hex" => $daemon, "$home/.cache/$hex" => $daemon . ' '];
foreach ($kit as $f => $b) { file_put_contents($f, $b); }
file_put_contents("$home/public_html/daemon.php", $daemon . '  ');
$state = ["$home/{$hex}b" => '1', "$home/{$hex}c" => "1734500\n", "$home/.cache/notes" => 'x'];
foreach ($state as $f => $b) { file_put_contents($f, $b); }
Database::setSetting('auto_quarantine', '1');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
$j = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home, 'requested_by' => '@cli']);
(new Scanner())->runPaths([$home], $j, 'full');
clearstatcache();
$rows = [];
foreach (Database::fetchAll('SELECT file_path, threat_name, status FROM threats WHERE scan_job_id=?', [$j]) as $r) { $rows[$r['file_path']] = $r; }
foreach ($kit as $f => $_) {
    t_eq('SG.WP.cron_php_daemon', $rows[$f]['threat_name'] ?? null, substr($f, strlen($home)) . ': named as the cron daemon (the dormant copy too, with no crontab line)');
    t_ok(!file_exists($f), substr($f, strlen($home)) . ': quarantined');
}
t_eq('SG.WP.cron_php_daemon_review', $rows["$home/public_html/daemon.php"]['threat_name'] ?? null, 'the shape under an ordinary name: reported');
t_ok(is_file("$home/public_html/daemon.php"), 'and left in place');
foreach ($state as $f => $_) { t_ok(is_file($f) && !isset($rows[$f]), basename($f) . ': state files and notes are never findings by themselves'); }
t_eq(0, count(Database::fetchAll("SELECT id FROM threats WHERE scan_job_id=? AND status='deleted'", [$j])), 'nothing deleted: copies kept');
t_ok(in_array('cron_php_daemon', Heuristics::QUARANTINE_ONLY, true) && in_array('cron_php_daemon_cron', Heuristics::PREVENT_REPORT, true),
     'quarantined with a copy, never deleted; the crontab line only ever reported');

// The crontab line itself becomes a report-only finding naming the file it runs.
CronDaemon::reset();
putenv("SG_CRON_SPOOL=$spool"); putenv("SG_PROC_ROOT=$proc");
$j2 = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home, 'requested_by' => '@cli']);
(new Scanner())->runPaths([$home], $j2, 'full');
$byName = [];
foreach (Database::fetchAll('SELECT file_path, threat_name, detail FROM threats WHERE scan_job_id=?', [$j2]) as $r) { $byName[$r['threat_name']][] = $r; }
$cl = $byName['SG.WP.cron_php_daemon_cron'][0] ?? [];
t_eq("$spool/acct", $cl['file_path'] ?? null, 'the crontab line is a finding on the crontab');
t_ok(strpos((string) ($cl['detail'] ?? ''), "/home/acct/$hex") !== false, 'and names the file it runs, so both are removed together');
t_ok(strpos((string) file_get_contents("$spool/acct"), $hex) !== false, 'the crontab was not edited');
t_eq(1, count($byName['SG.WP.cron_php_daemon_process'] ?? []), 'the detached process is reported once');
t_ok(is_dir("$proc/4242"), 'and was not touched');
putenv('SG_CRON_SPOOL'); putenv('SG_PROC_ROOT');

// Shakaal 27 (18 Dec 2026): three ways round the report-only paths.
$sp2 = "$sb/spool27"; @mkdir($sp2, 0755, true);
file_put_contents("$sp2/acct", "* * * * * cd ~/.cache && php $hex >/dev/null 2>&1\n*/5 * * * * cd public_html && php wp-cron.php\n");
$c27 = CronDaemon::crontabs(null, $sp2);
t_eq(['/home/acct/.cache/' . $hex], array_column($c27['hits'], 'target'), 'a crontab line with a relative path (cd ~/.cache && php .<hex>) is reported; wp-cron is not');
$pr27 = "$sb/proc27/6161"; @mkdir($pr27, 0755, true);
file_put_contents("$pr27/cmdline", "kworker/u8:2\0");
file_put_contents("$pr27/stat", "6161 (kworker) S 1 6161 6161 0 -1");
file_put_contents("$pr27/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
if (@symlink('/usr/local/bin/php', "$pr27/exe") && @symlink('/home/acct/.cache', "$pr27/cwd")) {
    $h27 = CronDaemon::processes("$sb/proc27")['hits'];
    t_ok(count($h27) === 1 && !empty($h27[0]['renamed']), 'a detached PHP process with its title changed is reported by its binary');
    t_eq('/home/acct/.cache', $h27[0]['target'] ?? null, 'with the folder it works in');
} else { echo "NEEDS-LINUX symlinks for /proc fixtures\n"; }
$split = "<?php\n" . implode("\n", [str_repeat('$x=1;', 6000), str_repeat('$y=2;', 6000), 'pcntl_fork(); posix_setsid();', 'proc_open($c, [], $p);']) . "\n";
t_ok(substr_count($split, "\n") <= 6 && strlen($split) >= CronDaemon::SHAPE_MIN && CronDaemon::shape($split), 'the same payload split over a few lines keeps its shape');
t_ok(!CronDaemon::shape(str_repeat("\n", 60) . $split), 'a long file with these calls is not the shape');
