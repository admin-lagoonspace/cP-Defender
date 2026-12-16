<?php
/**
 * The engines themselves, with EICAR: real clamd, real clamscan, and the
 * wrappers distributions put in their place.
 *
 * Shakaal 4 on 6d290d5 (BLOCKER): clamdscan was a one-line `#!` script around
 * the real binary, as packagers ship it. Scanner took any `#!` client for a
 * test stand-in and handed it /dev/fd/N; clamdscan answers "OK" for /dev/fd/N
 * without reading it (1.4.7), and the job ended "done, 0 threats" with EICAR
 * in the tree. The stand-in tests could not see it: they were `#!` scripts
 * that matched by file name and never read a byte.
 *
 * Here nothing is a stand-in except the one client that is meant to lie: it
 * answers OK for everything unread, and must not make a single file clean.
 * Needs ClamAV with its database, as in docker/compose.yml.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$clamd = trim((string) shell_exec('command -v clamd 2>/dev/null'));
$cs    = trim((string) shell_exec('command -v clamscan 2>/dev/null'));
$cds   = trim((string) shell_exec('command -v clamdscan 2>/dev/null'));
if (DIRECTORY_SEPARATOR !== '/' || posix_geteuid() !== 0 || $clamd === '' || $cs === '' || $cds === ''
    || !Scanner::clamSignaturesPresent() || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  NOTE  needs root, clamd, clamscan, clamdscan and the ClamAV database: runs in docker/compose.yml\n";
    return;
}

$dir = $ctx['sandbox'] . '/realclam';
@mkdir($dir, 0755, true);
// EICAR, reversed and encoded so that this file is not itself a detection.
$eicar = strrev(base64_decode('KkgrSCQhRUxJRi1UU0VULVNVUklWSVROQS1EUkFETkFUUy1SQUNJRSR9NylDQzcpXlAoNDVYWlBcNFtQQUAlUCFPNVg='));
t_ok(strpos($eicar, 'EICAR-STANDARD') !== false, 'the EICAR string decodes');

// ── clamd of our own, on a socket in the sandbox ──
$sock = "$dir/c.sock";
$conf = "$dir/clamd.conf";
file_put_contents($conf, "LocalSocket $sock\nPidFile $dir/clamd.pid\nDatabaseDirectory /var/lib/clamav\n"
                       . "Foreground no\nUser root\nMaxThreads 2\nLogFile $dir/clamd.log\n");
exec(escapeshellarg($clamd) . ' -c ' . escapeshellarg($conf) . ' >/dev/null 2>&1');
register_shutdown_function(function () use ($dir) {
    $pid = (int) @file_get_contents("$dir/clamd.pid");
    if ($pid > 0) { posix_kill($pid, SIGTERM); }
});
$up = false;
for ($i = 0; $i < 180 && !$up; $i++) { $up = OwnClamd::talk($sock, 'PING', 2) === 'PONG'; if (!$up) { sleep(1); } }
t_ok($up, 'clamd answers on the test socket');
if (!$up) { return; }

// ── an account, its files, and root's ──
$user = 'sgrc' . getmypid();
exec('useradd -m -d /home/' . $user . ' ' . $user);
register_shutdown_function(function () use ($user) { exec('userdel -r ' . $user . ' 2>/dev/null'); });
$pw   = posix_getpwnam($user);
$site = '/home/' . $user . '/public_html';
mkdir($site, 0755);
file_put_contents("$site/eicar.com", $eicar);
file_put_contents("$site/clean.php", '<?php echo "hello";');
mkdir("$site/race");
file_put_contents("$site/race/eicar.com", 'benign, with the name of root\'s file');
exec('chown -R ' . $user . ': /home/' . $user);
$root = '/root/sg-realclam-' . getmypid();
mkdir($root, 0700);
file_put_contents("$root/eicar.com", $eicar);
register_shutdown_function(function () use ($root) { exec('rm -rf ' . escapeshellarg($root)); });

$wrap = function (string $name, string $body) use ($dir): string {
    file_put_contents("$dir/$name", "#!/bin/sh\n$body\n");
    chmod("$dir/$name", 0755);
    return "$dir/$name";
};
$cdsWrap = $wrap('clamdscan-wrapper', 'exec ' . escapeshellarg($cds) . ' "$@"');
$csWrap  = $wrap('clamscan-wrapper', 'exec ' . escapeshellarg($cs) . ' "$@"');
// The liar: OK for every line of its list, nothing read.
$liar = $wrap('clamscan-liar', 'for a; do case $a in --file-list=*) l=${a#--file-list=};; esac; done' . "\n"
            . 'while read -r t; do echo "$t: OK"; done < "$l"');

$rp  = new ReflectionProperty(Scanner::class, 'engine');         $rp->setAccessible(true);
$bs  = new ReflectionProperty(Scanner::class, 'batchScanned');   $bs->setAccessible(true);
$us  = new ReflectionProperty(Scanner::class, 'unscannedFiles'); $us->setAccessible(true);
$sbe = new ReflectionMethod(Scanner::class, 'scanBatchOnEngine'); $sbe->setAccessible(true);
$job = function () use ($site): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => $site]);
};
$onClamd = function (Scanner $s, int $id, string $client) use ($rp, $conf, $sock) {
    $rp->setValue($s, ['job' => $id, 'engine' => 'clamd', 'kind' => 'shared', 'bin' => $client, 'conf' => $conf,
                       'socket' => $sock, 'multiscan' => false, 'settled' => true, 'reason' => '']);
};
$onClamscan = function (Scanner $s, int $id) use ($rp) {
    $rp->setValue($s, ['job' => $id, 'engine' => 'clamscan', 'kind' => 'clamscan', 'bin' => null, 'conf' => null, 'socket' => null,
                       'multiscan' => false, 'settled' => true, 'reason' => '']);
};
/** One batch: [file basenames found => signature, files counted scanned, files left unscanned, engine after] */
$batch = function (callable $setup, string $clamscan, array $files) use ($job, $sbe, $bs, $us, $rp): array {
    $s = new Scanner(); $id = $job();
    $setup($s, $id);
    $us->setValue($s, 0);
    $found = [];
    foreach ($sbe->invoke($s, $clamscan, $files, $id) as $t) { $found[basename($t['file'])] = $t['name']; }
    return [$found, $bs->getValue($s), $us->getValue($s), $rp->getValue($s)['engine']];
};
$files = ["$site/eicar.com", "$site/clean.php"];
$hit   = ['eicar.com' => 'Eicar-Test-Signature'];

[$f, $n] = $batch(function ($s, $id) use ($onClamd, $cds) { $onClamd($s, $id, $cds); }, $cs, $files);
t_eq([$hit, 2], [$f, $n], 'clamd, ClamAV\'s clamdscan as the client: EICAR found, both files scanned');

[$f, $n, , $eng] = $batch(function ($s, $id) use ($onClamd, $cdsWrap) { $onClamd($s, $id, $cdsWrap); }, $cs, $files);
t_eq([$hit, 2, 'clamd'], [$f, $n, $eng],
     'THE BLOCKER: clamdscan as a one-line #! wrapper -- EICAR found on clamd, not "done, 0 threats"');

[$f, $n] = $batch(function ($s, $id) use ($onClamscan) { $onClamscan($s, $id); }, $cs, $files);
t_eq([$hit, 2], [$f, $n], 'clamscan: EICAR found');

[$f, $n] = $batch(function ($s, $id) use ($onClamscan) { $onClamscan($s, $id); }, $csWrap, $files);
t_eq([$hit, 2], [$f, $n], 'clamscan as a #! wrapper: the descriptors reach it, EICAR found');

[$f, $n, $left] = $batch(function ($s, $id) use ($onClamscan) { $onClamscan($s, $id); }, $liar, $files);
t_eq([[], 0, 2], [$f, $n, $left],
     'a client that answers OK without reading: no file is called clean, both are left unscanned');
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_contains($log, 'did not report the EICAR test file', 'and the scan log says why');

// A folder swapped for a link to root's EICAR after the walk: neither engine reads it.
rename("$site/race", "$site/race.d");
symlink($root, "$site/race");
lchown("$site/race", $pw['uid']);
// It is reported as leading out of the tree: not scanned, not counted, not queued.
[$f, $n, $left] = $batch(function ($s, $id) use ($onClamd, $cds) { $onClamd($s, $id, $cds); }, $cs, ["$site/race/eicar.com", "$site/clean.php"]);
t_eq([[], 1, 0], [$f, $n, $left], "clamd: root's EICAR behind the swapped folder is not read, and not asked again");
[$f, $n, $left] = $batch(function ($s, $id) use ($onClamscan) { $onClamscan($s, $id); }, $cs, ["$site/race/eicar.com", "$site/clean.php"]);
t_eq([[], 1, 0], [$f, $n, $left], "clamscan: the same");
