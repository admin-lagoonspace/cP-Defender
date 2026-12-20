<?php
/**
 * Hosting software is never a finding; the hidden PHP daemon still is.
 *
 * Prod, 18 Dec 2026: JetBackup 5's own daemon was reported as
 * SG.WP.cron_php_daemon_process (threat 198013): PID 1518683, root, parent
 * PID 1, title "jetbackup5d-main", exe /usr/local/jetapps/var/lib/php83/bin/php
 * (rpm jetphp83-8.3.37.1), unit /usr/lib/systemd/system/jetbackup5d.service.
 * Backup jobs show as "jetbackup5d-backup Account <user>" (root) and copy with
 * /usr/local/jetapps/usr/bin/rsync. The user: "jetbackups files should never
 * be flagged, its main backup engine". JetBackup is now built in as trusted
 * (TrustedSoftware) on what cannot be borrowed (Shakaal 62: b0b704d trusted
 * by name and folder, so /etc/cron.d/jetbackup-miner and anything planted
 * under /usr/local/jetapps were never reported): files a JetBackup package
 * owns that verify unchanged, root processes whose exe is one, and the Local
 * destinations / workspace / downloads folders JetBackup's API lists. A
 * changed package file is reported and never moved; unpackaged files in
 * JetBackup's folders are judged like any other.
 *
 * Shapes: JetBackup, php-fpm master/pool, mariadbd and the cPanel 3rdparty php
 * paths are copied from prod's process list (the 15-18 Dec IR log). The other
 * daemons (cpsrvd, cpanellogd, queueprocd, tailwatchd, cphulkd, lfd,
 * Imunify360, CloudLinux, lsphp, Softaculous, clamd, exim, dovecot) are
 * modelled on their install paths and titles and still need checking against
 * prod's real list. Shakaal's five variants (shk_cron_daemon_evasion.php) and
 * six that borrow JetBackup's binary or folder must still be reported.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (runs in docker: /proc fixtures, root-owned folders and rpm answers need Linux)\n";
    return;
}
// JetBackup folders must be root-owned and outside any temp folder, as on a server.
$jb = '/var/lib/st-jb-test-' . getmypid();

// ---- rpm, as JetBackup's packages answer it. Nothing changed unless listed. ----
$changed = [];
TrustedSoftware::reset();
$runner = function (array $a) use (&$changed): array {
    // What the packages own (prod: rpm -qf of the daemon's exe said jetphp83).
    static $own = [
        '/usr/local/jetapps/var/lib/php83/bin/php' => 'jetphp83',
        '/usr/local/jetapps/usr/bin/rsync' => 'jetbackup5-cpanel', '/usr/local/jetapps/usr/bin/jetmongod' => 'jetmongod',
        '/usr/local/jetapps/usr/bin/jetbackup5d' => 'jetbackup5-cpanel',
        '/usr/lib/systemd/system/jetbackup5d.service' => 'jetbackup5-cpanel',
        '/usr/lib/systemd/system/jetmongod.service' => 'jetmongod',
        '/usr/local/cpanel/whostmgr/docroot/cgi/addons/jetbackup5/index.php' => 'jetbackup5-cpanel',
        '/usr/local/cpanel/cpsrvd' => 'cpanel', '/usr/sbin/exim' => 'exim',
    ];
    if ($a[0] === 'rpm' && $a[1] === '-qf') {
        return isset($own[$a[4]]) ? [0, $own[$a[4]] . "\n"] : [1, "file {$a[4]} is not owned by any package\n"];
    }
    if ($a[0] === 'rpm' && $a[1] === '-V') {
        return [count($changed) ? 1 : 0, implode("\n", array_map(function ($p) { return "S.5....T.    $p"; }, $changed))];
    }
    return [127, ''];
};
TrustedSoftware::$runner = $runner;

// ---- processes ---------------------------------------------------------------
$hex = '.' . substr(str_repeat('3fa94c0d1e7b', 4), 0, 41);
$mk = function (string $root, int $pid, array $argv, int $ppid, int $uid, string $exe, string $cwd): bool {
    $p = "$root/$pid"; @mkdir($p, 0755, true);
    file_put_contents("$p/cmdline", implode("\0", $argv) . "\0");
    file_put_contents("$p/stat", "$pid (" . substr(basename($argv[0]), 0, 15) . ") S $ppid $pid $pid 0 -1");
    file_put_contents("$p/status", "Name:\tx\nUid:\t$uid\t$uid\t$uid\t$uid\n");
    return @symlink($exe, "$p/exe") && @symlink($cwd, "$p/cwd");
};
$J = '/usr/local/jetapps/var/lib/php83/bin/php';
$CP = '/usr/local/cpanel/3rdparty/bin/php';
$PERL = '/usr/local/cpanel/3rdparty/perl/536/bin/perl';
// [name, argv, ppid, uid, exe, cwd]
$HOSTING = [
    ['JetBackup jetbackup5d-main (prod)',        ['jetbackup5d-main'], 1, 0, $J, '/'],
    ['JetBackup backup job in an account (prod)', ['jetbackup5d-backup Account acct'], 1, 0, $J, '/home/acct'],
    ['JetBackup backup job, working in its own folder', ['jetbackup5d-backup Account acct'], 1, 0, $J, '/usr/local/jetapps/var/lib/jetbackup5'],
    ['JetBackup rsync (prod)',                    ['/usr/local/jetapps/usr/bin/rsync', '--delete', '--perms', '-e', 'ssh -p 22'], 9, 0, '/usr/local/jetapps/usr/bin/rsync', '/'],
    ['JetBackup jetmongod',                       ['/usr/local/jetapps/usr/bin/jetmongod', '--config', '/usr/local/jetapps/etc/jetmongod.conf'], 1, 0, '/usr/local/jetapps/usr/bin/jetmongod', '/'],
    ['JetBackup php83 restoring into a home',     [$J, '/usr/local/jetapps/var/lib/jetbackup5/restore.php'], 1, 0, $J, '/home/acct/public_html'],
    ['cpsrvd',                                    ['cpsrvd (SSL) - waiting for connections'], 1, 0, '/usr/local/cpanel/cpsrvd', '/'],
    ['cpanellogd',                                ['cpanellogd - sleeping for logs'], 1, 0, $PERL, '/'],
    ['queueprocd',                                ['queueprocd - wait to process a task'], 1, 0, $PERL, '/'],
    ['tailwatchd',                                ['tailwatchd'], 1, 0, $PERL, '/'],
    ['cphulkd',                                   ['cPhulkd - processor'], 1, 0, $PERL, '/'],
    ['WP Toolkit (cPanel php, prod path)',        [$CP, '/usr/local/cpanel/3rdparty/wp-toolkit/scripts/execute-background-task.php'], 1, 0, $CP, '/'],
    ['WP Toolkit as the account',                 [$CP, '-d', 'memory_limit=512M', '/home/acct/public_html/wp-cli.phar'], 1, 1000, $CP, '/home/acct/public_html'],
    ['CSF lfd',                                   ['lfd - sleeping'], 1, 0, '/usr/bin/perl', '/'],
    ['Imunify360 agent',                          ['/opt/alt/python311/bin/python3', '/usr/bin/imunify-service'], 1, 0, '/opt/alt/python311/bin/python3.11', '/'],
    ['Imunify ai-bolit',                          ['/opt/alt/php-internal/usr/bin/php', '/opt/ai-bolit/ai-bolit-hoster.php', '--path=/home/acct'], 1, 0, '/opt/alt/php-internal/usr/bin/php', '/'],
    ['CloudLinux lvestats',                       ['/opt/cloudlinux/venv/bin/python3', '/usr/sbin/lvestats-server'], 1, 0, '/opt/cloudlinux/venv/bin/python3', '/'],
    ['CloudLinux alt-php cron as the account',    ['/opt/alt/php81/usr/bin/php', '/home/acct/public_html/wp-cron.php'], 1, 1000, '/opt/alt/php81/usr/bin/php', '/home/acct/public_html'],
    ['LiteSpeed lsphp',                           ['lsphp'], 8, 1000, '/usr/local/lsws/lsphp81/bin/lsphp', '/home/acct/public_html'],
    ['LiteSpeed lsphp detached',                  ['lsphp:/home/acct/public_html/index.php'], 1, 1000, '/opt/alt/php81/usr/bin/lsphp', '/home/acct/public_html'],
    ['Softaculous cron',                          [$CP, '/usr/local/cpanel/whostmgr/docroot/cgi/softaculous/cron.php'], 1, 0, $CP, '/'],
    ['ClamAV clamd',                              ['/usr/local/cpanel/3rdparty/bin/clamd'], 1, 0, '/usr/local/cpanel/3rdparty/bin/clamd', '/'],
    ['MariaDB (prod)',                            ['/usr/sbin/mariadbd'], 1, 27, '/usr/sbin/mariadbd', '/var/lib/mysql'],
    ['Exim',                                      ['/usr/sbin/exim', '-bd', '-q1h'], 1, 47, '/usr/sbin/exim', '/var/spool/exim'],
    ['Dovecot',                                   ['/usr/sbin/dovecot', '-F'], 1, 0, '/usr/sbin/dovecot', '/'],
    ['Dovecot imap as the account',               ['dovecot/imap'], 900, 1000, '/usr/libexec/dovecot/imap', '/home/acct'],
    ['ea-php-fpm master (prod)',                  ['php-fpm: master process (/opt/cpanel/ea-php82/root/etc/php-fpm.conf)'], 1, 0, '/opt/cpanel/ea-php82/root/usr/sbin/php-fpm', '/'],
    ['ea-php-fpm pool (prod)',                    ['php-fpm: pool acct_com'], 900, 1000, '/opt/cpanel/ea-php82/root/usr/sbin/php-fpm', '/'],
    ['cPanel php-fpm master (prod)',              ['php-fpm: master process (/usr/local/cpanel/etc/php-fpm.conf)'], 1, 0, '/usr/local/cpanel/3rdparty/sbin/php-fpm', '/'],
];
$linux = true;
foreach ($HOSTING as $i => [$name, $argv, $ppid, $uid, $exe, $cwd]) {
    $linux = $mk("$sb/ph", 7100 + $i, $argv, $ppid, $uid, $exe, $cwd) && $linux;
}
if (!$linux) {
    echo "NEEDS-LINUX symlinks for /proc fixtures; the process half did not run\n";
} else {
    CronDaemon::reset();
    $hits = CronDaemon::processes("$sb/ph")['hits'];
    $byPid = [];
    foreach ($hits as $h) { $byPid[] = $HOSTING[$h['pid'] - 7100][0]; }
    t_eq([], $byPid, 'NO HOSTING DAEMON IS THE HIDDEN PHP DAEMON: JetBackup, cPanel, CSF, Imunify, CloudLinux, LiteSpeed, Softaculous, ClamAV, MariaDB, Exim, Dovecot, php-fpm');

    // The attacker's shapes: Shakaal's five as the account, six borrowing JetBackup's binary.
    $a = "$sb/hA/acct/.cache"; @mkdir($a, 0755, true); file_put_contents("$a/$hex", "<?php /* inert */\n");
    $b = "$sb/hB/acct/.cache"; @mkdir($b, 0755, true);
    $e = "$sb/hE/acct/.cache"; @mkdir($e, 0755, true); file_put_contents("$e/" . ltrim($hex, '.'), "<?php /* inert */\n");
    $EVIL = [
        'hex file present'                   => [['kworker/u8:2'], 1, 1000, '/usr/local/bin/php', $a],
        'script unlinked after start'        => [['kworker/u8:2'], 1, 1000, '/usr/local/bin/php', $b],
        'working folder deleted'             => [['kworker/u8:2'], 1, 1000, '/usr/local/bin/php', "$sb/hC/acct/.cache (deleted)"],
        'chdir to /'                         => [['kworker/u8:2'], 1, 1000, '/usr/local/bin/php', '/'],
        'hex name without the dot'           => [['kworker/u8:2'], 1, 1000, '/usr/local/bin/php', $e],
        'an account running JetBackup\'s php83 under its title' => [['jetbackup5d-main'], 1, 1000, $J, '/home/acct'],
        'root, JetBackup\'s php83 changed from its package, in a home' => [['jetbackup5d-backup Account acct'], 1, 0, $J, '/home/acct'],
        'root, JetBackup\'s php83, beside the hex file (Shakaal 62)' => [['jetbackup5d-main'], 1, 0, $J, $a],
        'root, JetBackup\'s php83, folder deleted (Shakaal 62)'      => [['jetbackup5d-main'], 1, 0, $J, "$sb/hC/acct/.cache (deleted)"],
        'root, JetBackup\'s php83 under a kworker title, in a home' => [['kworker/u8:2'], 1, 0, $J, '/home/acct'],
        'root, an unpackaged php under /usr/local/jetapps (Shakaal 62)' => [['jetbackup5d-main'], 1, 0, '/usr/local/jetapps/usr/bin/php', '/home/acct'],
    ];
    foreach ($EVIL as $k => [$argv, $ppid, $uid, $exe, $cwd]) {
        $root = "$sb/pe" . md5($k);
        $mk($root, 6161, $argv, $ppid, $uid, $exe, $cwd);
        $changed = strpos($k, 'changed from its package') !== false ? [$J] : [];
        TrustedSoftware::reset(); TrustedSoftware::$runner = $runner; CronDaemon::reset();
        t_eq(1, count(CronDaemon::processes($root)['hits']), "THE HIDDEN PHP DAEMON IS STILL REPORTED: $k");
    }
    $changed = [];
    TrustedSoftware::reset(); TrustedSoftware::$runner = $runner;
}

// ---- cron ----------------------------------------------------------------------
$spool = "$sb/spool"; @mkdir($spool, 0755, true);
file_put_contents("$spool/root", implode("\n", [
    '0 1 * * * /usr/local/cpanel/scripts/upcp --cron',
    '0 2 * * * /usr/local/cpanel/bin/backup',
    '*/5 * * * * /usr/local/jetapps/usr/bin/jetbackup5 --cron >/dev/null 2>&1',
    '0 6 * * * /usr/local/sbin/csf --update',
    '*/30 * * * * ' . $CP . ' /usr/local/cpanel/whostmgr/docroot/cgi/softaculous/cron.php',
    '0 3 * * * /usr/local/cpanel/3rdparty/bin/freshclam --quiet',
]) . "\n");
file_put_contents("$spool/acct", "*/5 * * * * /usr/local/bin/php /home/acct/public_html/wp-cron.php >/dev/null 2>&1\n"
                                . "0 4 * * * /usr/local/cpanel/3rdparty/bin/php /usr/local/cpanel/3rdparty/wp-toolkit/bin/wpt-cron.php\n");
CronDaemon::reset();
t_eq([], CronDaemon::crontabs(null, $spool)['hits'], 'NO HOSTING CRON LINE IS THE DAEMON\'S CRONTAB: cPanel, JetBackup, CSF, Softaculous, ClamAV, wp-cron, WP Toolkit');
t_ok(!TrustedSoftware::trustedCronLine('*/5 * * * * root /usr/local/jetapps/usr/bin/jetbackup5 --cron', 'root'),
     'no cron LINE is trusted for naming JetBackup (Shakaal 62: "php -r eval(base64_decode(...))" hid behind it)');
$rk = t_fn_body(file_get_contents($ctx['repo'] . '/backend/lib/RootkitEngine.php'), 'checkCronPersistence', 'php');
t_contains($rk, 'TrustedSoftware::silent($f)', 'the rootkit cron check skips only a cron file a JetBackup package owns, unchanged');
t_ok(strpos($rk, 'trustedCronLine') === false, 'the rootkit cron check reads every line of a shared crontab');

// ---- files -----------------------------------------------------------------------
$name = 'SG.WP.cron_php_daemon';
$rec = function (string $p) use ($name) {
    return ThreatStore::record(['file_path' => $p, 'threat_name' => $name, 'threat_type' => 'backdoor',
                                'severity' => 'critical', 'status' => 'active', 'hash' => str_repeat('a', 64)]);
};
// Destinations and the workspace/downloads folders, as jetbackup5api answers them.
$dest = "$jb/backup"; @mkdir("$dest/acct/files", 0755, true);
file_put_contents("$dest/acct/files/wp-login.php", t_inert_payload('a customer file inside a JetBackup backup'));
$api = json_encode(['success' => 1, 'data' => ['destinations' => [
    ['_id' => 'a1', 'name' => 'Local', 'type' => 'Local', 'options' => ['path' => $dest]],
    ['_id' => 'a2', 'name' => 'Remote', 'type' => 'SSH', 'options' => ['path' => '/srv/remote']],
    ['_id' => 'a3', 'name' => 'Bad', 'type' => 'Local', 'options' => ['path' => '/']],
]], 'total' => 3]);
$set = json_encode(['success' => 1, 'data' => ['workspace_path' => "$jb/workspace",
                                               'downloads_path' => "$jb/downloads"]]);
t_eq([$dest, '/'], TrustedSoftware::parseDestinations($api), 'local destination paths are read from JetBackup; remote ones are not');
t_eq(["$jb/workspace", "$jb/downloads"], TrustedSoftware::parseSettings($set), 'workspace and downloads folders come from the general settings');
$remote = json_encode(['data' => ['destinations' => [['type' => 'SSH', 'options' => ['path' => '/home', 'workspace_path' => '/home/acct', 'downloads_path' => '/srv/x']]]]]);
t_eq([], array_merge(TrustedSoftware::parseDestinations($remote), TrustedSoftware::parseSettings($remote)),
     'a remote destination\'s path, workspace_path or downloads_path is never taken (Shakaal 62)');
t_ok(!TrustedSoftware::acceptable('/') && !TrustedSoftware::acceptable('/home') && !TrustedSoftware::acceptable('/tmp/x'),
     'a destination of /, /home or a temp folder is never trusted: every account could plant files there');
@mkdir("$jb/downloads", 0755, true); @mkdir("$jb/workspace", 0755, true);
TrustedSoftware::reset();
$apiRunner = function (array $a) use ($runner, $api, $set): array {
    if ($a[0] === 'jetbackup5api') { return [0, $a[2] === 'listDestinations' ? $api : $set]; }
    return $runner($a);
};
TrustedSoftware::$runner = $apiRunner;
Database::setSetting(TrustedSoftware::CACHE_KEY, '');
$dirs = TrustedSoftware::dirs();
t_ok(in_array($dest, $dirs, true) && in_array("$jb/downloads", $dirs, true) && in_array("$jb/workspace", $dirs, true) && !in_array('/', $dirs, true),
     'the destination, workspace and downloads folders JetBackup names are trusted, "/" is refused: ' . json_encode($dirs));
t_ok(in_array($dest, (array) (json_decode((string) Database::setting(TrustedSoftware::CACHE_KEY, ''), true)['dirs'] ?? []), true),
     'the folders are cached for the monitor, which cannot ask JetBackup itself');

ThreatStore::resetSuppressedCount();
$silent = [
    $J, '/usr/local/jetapps/usr/bin/jetmongod', '/usr/lib/systemd/system/jetbackup5d.service',
    '/usr/lib/systemd/system/jetmongod.service', '/usr/local/cpanel/whostmgr/docroot/cgi/addons/jetbackup5/index.php',
    "$dest/acct/files/wp-login.php", "$jb/downloads/acct-download.tar.gz", "$jb/workspace/acct/restore/x.php",
    '/usr/local/jetapps/../jetapps/usr/bin/rsync',
];
$got = [];
foreach ($silent as $p) { if ($rec($p) !== null) { $got[] = $p; } }
t_eq([], $got, 'NO FINDING IS RECORDED ON REAL JETBACKUP: its package files unchanged, its units and plugin, its backups, workspace and downloads');
t_eq(count($silent), ThreatStore::trustedCount(), 'each silenced JetBackup finding is counted, not lost');

// The same finding anywhere an account can write is recorded as before.
foreach (['/home/acct/public_html/wp-login.php', '/home/acct/usr/local/jetapps/x.php', '/tmp/usr/local/jetapps/x.php',
          '/usr/local/jetapps-evil/x.php', '/home/acct/../acct/.cache/' . $hex,
          // Shakaal 62: a JetBackup-looking name or folder borrows nothing.
          '/usr/local/jetapps/var/shell.php', '/usr/local/jetapps/etc/jetbackup5/x.php',
          '/usr/local/cpanel/whostmgr/docroot/cgi/addons/jetbackup5/x.php',
          '/usr/local/cpanel/base/frontend/jupiter/jetbackup5/x.php', '/usr/local/bin/jetbackupx',
          '/etc/cron.d/jetbackup-miner', '/etc/systemd/system/jetbackup5d-helper.service',
          "$jb/backupx/x.php"] as $p) {
    t_ok($rec($p) !== null, "NOT JETBACKUP'S OWN, STILL A FINDING: $p");
}

// A package file changed from its package: reported, never moved.
$changed = ['/usr/local/jetapps/usr/bin/jetbackup5d'];
TrustedSoftware::reset(); TrustedSoftware::$runner = $runner;
$tid = $rec('/usr/local/jetapps/usr/bin/jetbackup5d');
t_ok($tid !== null, 'A JETBACKUP PACKAGE FILE CHANGED FROM ITS PACKAGE (rpm -V) IS REPORTED');
$row = Database::fetchOne('SELECT detail FROM threats WHERE id=?', [(int) $tid]);
t_contains((string) ($row['detail'] ?? ''), 'no longer matches its package', 'the finding says why it was reported');
$sc = new Scanner();
$pol = $sc->applyThreatPolicy('/usr/local/jetapps/usr/bin/jetbackup5d', (int) $tid, 'critical', $name);
t_ok(!empty($pol['report_only']), 'the changed JetBackup file is left in place by the policy: ' . json_encode($pol));
$changed = [];
TrustedSoftware::reset(); TrustedSoftware::$dirsOverride = [$dest];
$q = $sc->quarantine("$dest/acct/files/wp-login.php", 999999);
t_ok(empty($q['success']) && strpos((string) ($q['error'] ?? ''), 'JetBackup') !== false,
     'a file in a JetBackup backup is never quarantined, not even by hand: ' . json_encode($q));
t_ok(is_file("$dest/acct/files/wp-login.php"), 'and the backup file is still there');

// Built in, not a setting.
t_ok(strpos(file_get_contents($ctx['repo'] . '/backend/lib/TrustedSoftware.php'), "PACKAGE = '/^jet[a-z0-9]/i'") !== false,
     'JetBackup\'s packages are named in the code: no setting or exclusion can remove the trust');
TrustedSoftware::reset();
exec('rm -rf ' . escapeshellarg($jb));
