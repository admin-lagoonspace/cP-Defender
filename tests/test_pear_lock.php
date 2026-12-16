<?php
/**
 * pearcmd.php and peclcmd.php are kept out of websites' reach.
 *
 * Production, 3 Dec 2026: a theme's file include (double-encoded ../ in
 * pagename) was pointed at pearcmd.php, which sits on every ea-php include
 * path, and "config-create" wrote /.Nx_l574di.php, an uploader that went
 * unseen for 12 days. A site's PHP cannot include a file it cannot read: the
 * scheduler now keeps both files root-owned and 0600, hourly, because a PHP
 * package update puts them back 0644. Where they do not exist it does nothing.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/PearLock.php';

$src = (string) file_get_contents($ctx['repo'] . '/backend/cron/scheduler.php');
t_ok(preg_match("#^require_once SG_ROOT \\. '/backend/lib/PearLock\\.php';#m", $src) === 1, 'the scheduler loads PearLock at the top: an inline require fatals silently in cron');
t_contains($src, "'pearlock' => [", 'the scheduler has the pear lock task');
t_contains($src, "setting('pear_lock', '1') === '1' ? 'hourly'", 'it runs hourly unless pear_lock is 0: package updates reset the mode');

// Nothing there: nothing done, and said so.
$none = $ctx['sandbox'] . '/pear-none';
@mkdir($none, 0700, true);
PearLock::setBase($none);
$r = PearLock::apply();
t_eq(0, $r['found'], 'a server without PEAR: nothing found');
t_contains(PearLock::summary($r), 'nothing to do', 'and the log says so, not that it locked anything');

if (PHP_OS_FAMILY === 'Windows') { echo "NEEDS-LINUX file modes: run in the Docker step\n"; exit(0); }

$b = $ctx['sandbox'] . '/pear';
$dirs = ['/opt/cpanel/ea-php74/root/usr/share/pear', '/opt/cpanel/ea-php82/root/usr/share/pear', '/usr/share/pear'];
foreach ($dirs as $d) {
    @mkdir($b . $d, 0755, true);
    foreach (['pearcmd.php', 'peclcmd.php', 'PEAR.php'] as $f) { file_put_contents("$b$d/$f", "<?php\n"); chmod("$b$d/$f", 0644); }
}
@mkdir("$b/opt/cpanel/ea-php83/root/usr/share/pear", 0755, true);
symlink("$b/usr/share/pear/PEAR.php", "$b/opt/cpanel/ea-php83/root/usr/share/pear/pearcmd.php");
PearLock::setBase($b);
$r = PearLock::apply();
t_eq(6, $r['found'], 'both files under each of the three PHP versions are found');
t_eq(6, count($r['locked']), 'all six are locked on the first run');
t_eq([], $r['failed'], 'none failed');
$modes = [];
foreach ($dirs as $d) { foreach (['pearcmd.php', 'peclcmd.php', 'PEAR.php'] as $f) { clearstatcache(); $modes[] = sprintf('%o', fileperms("$b$d/$f") & 0777); } }
t_eq(['600', '600', '644', '600', '600', '644', '600', '600', '644'], $modes, 'pearcmd.php and peclcmd.php are 0600; PEAR.php, which sites may use, is untouched');
clearstatcache();
t_eq('644', sprintf('%o', fileperms("$b/usr/share/pear/PEAR.php") & 0777), 'a symlink named pearcmd.php is not followed onto another file');
$again = PearLock::apply();
t_eq([0, 6], [count($again['locked']), $again['already']], 'the second run changes nothing and says they were already locked');
chmod("$b/usr/share/pear/pearcmd.php", 0644);   // a php package update
$r = PearLock::apply();
t_eq(["$b/usr/share/pear/pearcmd.php"], $r['locked'], 'after a package update put one back 0644, the next run locks it again');
if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
    chown("$b/usr/share/pear/peclcmd.php", 65534); chmod("$b/usr/share/pear/peclcmd.php", 0600);
    $r = PearLock::apply(); clearstatcache();
    t_eq(0, fileowner("$b/usr/share/pear/peclcmd.php"), 'as root, a file owned by someone else is given back to root: 0600 for its owner is still readable');
}
