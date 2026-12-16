<?php
/**
 * SERV-62: file scans run on a clamd of our own, and everything that can go
 * wrong with that ends in another engine and a true sentence.
 *
 * 4.40.1 used the server's clamd when it scanned as much as clamscan. On a
 * production cPanel host it did not -- `PhishingSignatures no`, set up for
 * mail -- so that host stayed on clamscan at about 4,000 files an hour. Two
 * things were also wrong in 4.40.1 itself:
 *
 *   - `PhishingScanURLs no` was not checked. With it off, a mail file with a
 *     spoofed link that clamscan reports came back clean, and nothing said so.
 *   - the panel said "In force: cgroup CPU quota at 30%" over a shared clamd
 *     that was measured at 70-95% of a core and that no limit of ours covers.
 *
 * And one that was older: the cpulimit fallback passed `-f`, which the
 * cpulimit EPEL ships does not have. It printed its usage and exited 1.
 * clamscan never started, and every batch was counted as scanned and clean.
 *
 * Starting the daemon, the quota, the lease and the kill cases need systemd
 * and the real signatures: tests/probes/probe_own_clamd.php.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'] ?? SG_ROOT;
$linux   = DIRECTORY_SEPARATOR === '/';

$v14 = 'ClamAV 1.4.7/28208/Fri Dec 11 06:28:04 2026';

// ══ 1. The shared clamd is refused for PhishingScanURLs too ═════════════════
t_eq('clamd PhishingScanURLs is off, clamscan scans it',
     Scanner::clamdScanProblem(['PhishingSignatures' => 'yes', 'PhishingScanURLs' => 'no'], $v14),
     'PhishingScanURLs off loses spoofed-link detections clamscan makes, so the shared clamd is refused by name');
t_ok(strpos((string) Scanner::clamdScanProblem(['PhishingSignatures' => 'no', 'PhishingScanURLs' => 'no'], $v14),
            'PhishingSignatures') !== false, 'the config the report came from is still refused');
t_eq(null, Scanner::clamdScanProblem(['PhishingSignatures' => 'yes', 'PhishingScanURLs' => 'yes'], $v14),
     'with both on it is accepted');

// ══ 2. What our own daemon is told to scan ══════════════════════════════════
$fake = $sandbox . '/fake-clamd';
$opts = ['Foreground', 'LogFile', 'PidFile', 'LocalSocket', 'LocalSocketMode', 'MaxFileSize', 'MaxScanSize',
         'PhishingSignatures', 'PhishingScanURLs', 'ScanArchive', 'ScanHTML', 'ScanMail', 'DetectPUA',
         'ConcurrentDatabaseReload', 'SelfCheck', 'TemporaryDirectory'];
file_put_contents($fake, "\x7fELF\0" . implode("\0", $opts) . "\0");
$text = (string) OwnClamd::configText($fake, '/var/lib/clamav');
$conf = Scanner::parseClamdConf($text);
t_eq(null, Scanner::clamdScanProblem($conf, $v14),
     'our own config passes the very check the shared one has to: it scans no less than clamscan');
t_eq(['50M', '200M'], [$conf['MaxFileSize'], $conf['MaxScanSize']], 'the limits are the ones on the clamscan command line');
t_eq(['yes', 'yes', 'no'], [$conf['PhishingSignatures'], $conf['PhishingScanURLs'], $conf['DetectPUA']],
     'phishing signatures and URL checks are on and PUA is off, written out and not left to a default');
t_eq('600', $conf['LocalSocketMode'], 'the socket is root only: whoever can write to a clamd socket can send it SHUTDOWN');
t_eq('no', $conf['ConcurrentDatabaseReload'],
     'a reload must not hold two databases: that would pass the 2.5 GB limit and kill the daemon mid-scan');
t_eq('/var/lib/clamav', $conf['DatabaseDirectory'], 'the signature directory is clamscan\'s');
t_ok(!isset($conf['ScanOneNote']),
     'an option this clamd does not know is left out: ClamAV refuses to start on one, and the list grows with versions');
t_ok(strpos($text, 'User ') === false && strpos($text, '/usr/local/cpanel') === false,
     'nothing of it is under cPanel\'s directories');
file_put_contents($fake, "\x7fELF\0" . implode("\0", array_diff($opts, ['PhishingScanURLs'])) . "\0");
t_eq(null, OwnClamd::configText($fake, null),
     'a clamd that does not know PhishingScanURLs cannot be told to scan like clamscan, so it is not used');

t_eq('1.4.7/28208', OwnClamd::versionPair($v14), 'program and signature version are compared together');
t_eq(null, OwnClamd::versionPair('ClamAV 1.4.7'),
     'a daemon with no signature version is unknown, and unknown is never "the same as clamscan"');

// ══ 3. Memory: refused below 3 GB, and when it cannot be read ═══════════════
$proc = $sandbox . '/own-proc'; $cg = $sandbox . '/own-cg'; $run = $sandbox . '/own-run';
@mkdir($proc, 0700, true); @mkdir($cg, 0700, true); @mkdir($run . '/serverscrub-scanav', 0700, true);
OwnClamd::setRoots($proc, $cg, $run);
t_eq('free memory could not be read, needs 3 GB', OwnClamd::memoryProblem(), 'unreadable memory is a refusal, not a yes');
file_put_contents($proc . '/meminfo', "MemTotal: 8000000 kB\nMemAvailable:    3145727 kB\n");
t_eq('2.9 GB free, needs 3 GB', OwnClamd::memoryProblem(),
     'one kB short is refused, and rounded DOWN: "3.0 GB free, needs 3 GB" would read as a bug');
file_put_contents($proc . '/meminfo', "MemAvailable:    3145728 kB\n");
t_eq(null, OwnClamd::memoryProblem(), 'exactly 3 GB is enough');

// ══ 4. The limit is read from the kernel, on both cgroup versions ═══════════
$put = function (string $f, string $s) { @mkdir(dirname($f), 0700, true); file_put_contents($f, $s); };
$unit = '/system.slice/serverscrub-scanav.service';
$put("{$proc}/700/cgroup", "0::{$unit}\n");
t_eq(['known' => false, 'pct' => null, 'memory' => null], OwnClamd::cgroupLimits(700),
     'a limit that cannot be read is unknown -- not "none", and not whatever was asked for');
$put("{$cg}{$unit}/cpu.max", "30000 100000\n");
$put("{$cg}{$unit}/memory.max", "2684354560\n");
t_eq(['known' => true, 'pct' => 30, 'memory' => 2684354560], OwnClamd::cgroupLimits(700), 'v2 (AlmaLinux 9)');
$put("{$cg}{$unit}/cpu.max", "max 100000\n");
t_eq(null, OwnClamd::cgroupLimits(700)['pct'], 'v2 "max" is no limit');
if ($linux) {   // Windows will not make a directory with a comma-free twin of the mount name
    $put("{$proc}/701/cgroup", "5:memory:{$unit}\n4:cpu,cpuacct:{$unit}\n1:name=systemd:{$unit}\n0::{$unit}\n");
    $put("{$cg}/cpu,cpuacct{$unit}/cpu.cfs_quota_us", "30000\n");
    $put("{$cg}/cpu,cpuacct{$unit}/cpu.cfs_period_us", "100000\n");
    $put("{$cg}/memory{$unit}/memory.limit_in_bytes", "2684354560\n");
    t_eq(['known' => true, 'pct' => 30, 'memory' => 2684354560], OwnClamd::cgroupLimits(701),
         'v1 (a stock AlmaLinux 8, which is what cPanel servers run)');
    $put("{$cg}/cpu,cpuacct{$unit}/cpu.cfs_quota_us", "-1\n");
    t_eq(null, OwnClamd::cgroupLimits(701)['pct'], 'v1 -1 is no limit');
}

// ══ 5. The log line and the panel agree with what is scanning ═══════════════
t_eq('scan engine: own clamd (cpu limit 30% of one core; shared clamd not used: PhishingSignatures is off)',
     Scanner::engineLine(['engine' => 'clamd', 'kind' => 'own', 'pct' => 30, 'multiscan' => false, 'socket' => '/x',
                          'shared' => 'clamd PhishingSignatures is off, clamscan scans it']),
     'the line the spec gives, word for word');
t_eq('scan engine: shared clamd (socket /x; cpu limit not applied; own clamd: 2.1 GB free, needs 3 GB)',
     Scanner::engineLine(['engine' => 'clamd', 'kind' => 'shared', 'multiscan' => false, 'socket' => '/x',
                          'own' => '2.1 GB free, needs 3 GB']), 'a shared clamd is always said to be uncapped');

$job = function (string $status, ?array $engine) {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => $status, 'started_at' => time(),
        'scan_path' => '/x', 'progress_at' => time(), 'worker_pid' => 0,
        'scan_engine' => $engine === null ? null : json_encode($engine)]);
};
$id = $job('running', ['kind' => 'own', 'cap' => 'quota', 'pct' => 30]);
$r  = Scanner::engineReport();
t_eq([true, 'own', 'unknown'], [$r['running'], $r['scans'][0]['kind'], $r['scans'][0]['cap']],
     'the job says it has a quota but no daemon is there to have one: the panel gets unknown, not "in force"');
$put("{$cg}{$unit}/cpu.max", "20000 100000\n");
file_put_contents($run . '/serverscrub-scanav/av.pid', "700\n");
$r = Scanner::engineReport();
t_eq(['quota', 20], [$r['scans'][0]['cap'], $r['scans'][0]['pct']],
     'with one there, the number is the kernel\'s (20), not the one on the job (30)');
Database::query("UPDATE scan_jobs SET status='done' WHERE id=?", [$id]);
$job('done', ['kind' => 'shared', 'cap' => 'none', 'pct' => null]);
$job('skipped', null);
$r = Scanner::engineReport();
t_eq([false, 'shared'], [$r['running'], $r['scans'][0]['kind']], 'with none running it is the last scan, and a skipped one is not a scan');
$job('done', null);
t_eq('unknown', Scanner::engineReport()['scans'][0]['cap'], 'a job from before this version reports unknown');
OwnClamd::setRoots('/proc', '/sys/fs/cgroup', '/run');

// The panel's own words, run, where node is available; read, where it is not.
$js = t_js($repo . '/frontend/js/app.js');
$fn = t_fn_body($js, 'cpuCapText');
t_ok($fn !== '' && substr_count($fn, 'In force') === 1, '"In force" is written in exactly one place');
t_ok(strpos($fn, "kind === 'shared'") < strpos($fn, "mode === 'quota'"),
     'and the shared clamd is answered before that place is reached, whatever cap the host supports');
t_contains($fn, 'limit does not cover it.', 'the shared clamd sentence is the one in the spec');

// ══ 6. A clamscan that did not run is not a clean batch ═════════════════════
t_eq('', Scanner::clamscanFailure([], 0), 'exit 0 is a clean batch');
t_eq('', Scanner::clamscanFailure(['/a/x.php: Test FOUND'], 1), 'exit 1 with a detection is a complete batch');
t_ok(Scanner::clamscanFailure(["cpulimit: invalid option -- 'f'", 'Usage: cpulimit [OPTIONS...] TARGET'], 1) !== '',
     'EXIT 1 WITH NOTHING FOUND IS NOT CLAMSCAN SPEAKING: this is the exact output the -f flag produced, '
   . 'and it was counted as 200 clean files');
t_ok(Scanner::clamscanFailure(['LibClamAV Error: cl_load(): No such file or directory: /x', "ERROR: Can't get file status"], 2) !== '',
     'no signatures loaded: nothing was read');
t_eq('', Scanner::clamscanFailure(['/a/gone.php: No such file or directory', "WARNING: /a/gone.php: Can't access file"], 2),
     'one file that vanished is exit 2 as well, and the rest of that batch was read');
t_ok(Scanner::clamscanFailure([], 137) !== '', 'killed, by the memory limit for instance, is no result');

$src = t_code($repo . '/backend/lib/Scanner.php');
t_contains(t_fn_body($src, 'cpuCapPrefix', 'php'), '%s -l %d -i --',
           'cpulimit gets -i: without it only timeout(1) is limited, and clamscan under it is not');

// ══ 7. When one is started, and when it is let go ═══════════════════════════
if ($linux && trim((string) shell_exec('command -v timeout ionice')) !== '' && Scanner::clamSignaturesPresent()) {
    // No systemd here, so the answer is always "no" -- but which question was
    // asked, and that a small job is never held up, is the same code.
    $dir = $sandbox . '/own-job';
    @mkdir($dir, 0700, true);
    $cs = $dir . '/clamscan'; $cd = $dir . '/clamdscan';
    // It reads what it is handed: the EICAR test file each run carries is
    // found and not counted as a batch file (fake_clamd.php).
    require_once __DIR__ . '/fake_clamd.php';
    fake_clamscan($cs, 'n=$((n+1))', "n=0\n");
    file_put_contents($cs, str_replace("exit \${v:-0}\n", "echo \$n >> {$dir}/batches\nexit \${v:-0}\n", (string) file_get_contents($cs)));
    file_put_contents($cd, "#!/bin/sh\necho '--fdpass --file-list'\n");
    chmod($cd, 0755);
    Database::setSetting('clamscan_path', $cs); Database::setSetting('clamdscan_path', $cd);
    Database::setSetting('clamd_path', $cs); Database::setSetting('scan_batch_size', '25');
    Scanner::setClamdConfPaths([]);
    $runOn = function (array $sizes) use ($dir, $job) {
        @unlink($dir . '/batches');
        $paths = [];
        foreach ($sizes as $i => $n) {
            $paths[] = $p = "{$dir}/t{$i}";
            shell_exec('rm -rf ' . escapeshellarg($p)); mkdir($p);
            for ($k = 0; $k < $n; $k++) { file_put_contents("{$p}/f{$k}.txt", "x{$k}"); }
        }
        $id = $job('running', null);
        (new Scanner())->runPaths($paths, $id, 'custom');
        $row = Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id]);
        Database::query("UPDATE scan_jobs SET status='done' WHERE id=?", [$id]);
        preg_match_all("/Scan job {$id}: (scan engine.*)/", (string) file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log'), $m);
        return [(int) $row['files_scanned'],
                array_map('intval', file($dir . '/batches', FILE_IGNORE_NEW_LINES)), $m[1]];
    };
    $booted = is_dir('/run/systemd/system');
    [$n, $b, $log] = $runOn([50]);
    t_eq([50, [25, 25], 1], [$n, $b, count($log)], 'exactly two batches: scanned in full, one engine line');
    t_contains($log[0], 'scan engine: clamscan (own clamd: ', 'and both refusals are in it');
    if (!$booted) {
        t_contains($log[0], 'own clamd: no systemd', 'in a container without systemd the reason says so: ' . $log[0]);
    }
    [$n, $b, $log] = $runOn([51]);
    t_eq([51, [25, 25, 1]], [$n, $b], 'one file over two batches: every file is scanned, none twice, in batches of the set size');
    t_eq(1, count($log), 'and the engine was chosen once, with the size known');
    [$n, $b, $log] = $runOn([30, 30, 5]);
    t_eq([65, [25, 5, 25, 5, 5]], [$n, $b], 'THREE SMALL ACCOUNTS, ONE BIG JOB: files held for the size check are '
       . 'scanned before their account ends, so no account is reported short');
    t_eq(2, count($log), 'the engine is looked at again once the job passes two batches, and no more after that');
    foreach (['clamscan_path', 'clamdscan_path', 'clamd_path'] as $k) { Database::setSetting($k, ''); }
    Database::setSetting('scan_batch_size', '200');
} else {
    echo "  NOTE  section 7 needs Linux and a ClamAV signature database; it runs in docker/compose.yml\n";
}

// ══ 8. What stops it, and what it can never touch ═══════════════════════════
t_ok(!Scanner::isClamClient(OwnClamd::PROC_NAME . "\n"),
     'the clamscan reapers do not match our daemon: they match clients, and another scan may be using it');
t_ok(stripos(OwnClamd::PROC_NAME, 'clamd') === false && strlen(OwnClamd::PROC_NAME) <= 15,
     'its process name does not contain "clamd" and is not cut short by the kernel: a service check that '
   . 'looks for clamd must not take ours for the mail system\'s, or a dead mail clamd would show as up');
$own = t_code($repo . '/backend/lib/OwnClamd.php');
t_ok(!preg_match('/posix_kill|pkill|killall|[\'"]kill /', $own),
     'OwnClamd signals nothing by pid or name; systemctl on our unit name is the only way to stop it');
t_eq(1, substr_count($own, ' stop " . '), 'and there is one place that does it');
t_contains($own, "stop \" . self::UNIT", 'with the unit name as a constant');
t_contains(t_fn_body($src, 'runPaths', 'php'), 'OwnClamd::release();', 'the lease is given up however the job ends');
t_ok(strpos(t_fn_body($own, 'takeLease', 'php'), "'ce'") !== false,
     'the lease is close-on-exec: a client left behind by a killed worker must not keep the daemon alive');
t_contains(t_fn_body($src, 'reapStaleJobs', 'php'), 'OwnClamd::reapIdle();',
           'and the reconcile pass stops a daemon whose own supervisor is stuck');
$sup = t_shell($repo . '/backend/daemon/scan-av.sh');
t_ok(strpos($sup, 'pkill') === false && strpos($sup, 'killall') === false && strpos($sup, 'clamd') === false,
     'the supervisor signals only the child it started');
t_contains(t_shell($repo . '/uninstall.sh'), 'stop_service "serverscrub-scanav"', 'uninstalling stops a running one');
t_contains(t_code($repo . '/backend/lib/Database.php'), "('scan_own_clamd',          '1')", 'on by default, and one setting turns it off');

// ══ 9. A start is judged by systemd, not by a directory that may be late ════
//
// systemd-run returns when the unit's process is forked; that process then
// makes /run/serverscrub-scanav. start() looked for the directory at once and
// read "not there" as "it exited". Idle that never happened (0 of 120). On a
// loaded machine it stopped a healthy daemon in 12 of 142 starts, and the
// whole job ran on clamscan instead.
//
// systemd-run and systemctl are stand-ins here, so the delay is exact and not
// a matter of load. The same two cases under real systemd are the sections
// `slowdir` and `failstart` of tests/probes/probe_own_clamd.php.
if ($linux && function_exists('posix_geteuid') && posix_geteuid() === 0) {
    $d   = $sandbox . '/own-start';
    $run = $d . '/run';
    $rd  = $run . '/serverscrub-scanav';
    $bin = $d . '/bin/';
    @mkdir($bin, 0700, true); @mkdir($run . '/systemd/system', 0700, true);
    $exe = function (string $f, string $s) { file_put_contents($f, $s); chmod($f, 0755); };

    // The "unit": what the forked process does, in a given order and time.
    $php = escapeshellarg(PHP_BINARY);
    file_put_contents($d . '/unit.php', '<?php
[, $d, $rd, $how] = $argv;
$wait = function (float $s) { usleep((int) ($s * 1e6)); };
$end  = function (string $st) use ($d, $rd) { file_put_contents("$d/state", $st); @rmdir($rd); exit(1); };
if ($how === "dead")   { $wait(1); $end("failed"); }                       // never gets as far as the directory
if ($how === "dies")   { mkdir($rd, 0700); $wait(1.5); $end("inactive"); } // has it, then goes
if ($how === "stuck" || $how === "mute") { $wait(60); exit; }              // never makes it
$wait(3);                                                                  // "late": healthy, on a busy host
mkdir($rd, 0700);
file_put_contents("$rd/av.pid", "700\n");
$s = stream_socket_server("unix://$rd/av.sock");
while ($c = @stream_socket_accept($s, 60)) {
    $q = fread($c, 64);
    fwrite($c, strpos($q, "VERSION") !== false ? "ClamAV 1.4.7/28208/x\0" : "PONG\0");
    fclose($c);
}');
    $exe($bin . 'systemd-run', "#!/bin/sh\necho active > {$d}/state\n"
        . "setsid {$php} {$d}/unit.php {$d} {$rd} \$(cat {$d}/how) >/dev/null 2>&1 </dev/null &\n"
        . "echo \$! > {$d}/pid\n");
    $exe($bin . 'systemctl', "#!/bin/sh\ncase \"\$1\" in\n"
        . "show) [ \"\$(cat {$d}/how)\" = mute ] && exit 1; echo \"ActiveState=\$(cat {$d}/state)\";;\n"
        . "stop) echo stop >> {$d}/stops; [ -f {$d}/pid ] && kill \$(cat {$d}/pid) 2>/dev/null\n"
        . "      rm -rf {$d}/pid {$rd}; echo inactive > {$d}/state;;\nesac\nexit 0\n");
    $exe($d . '/clamscan', "#!/bin/sh\necho '{$v14}'\n");
    $exe($d . '/clamd', "\x7fELF\0" . implode("\0", $opts) . "\0");
    $put("{$proc}/700/cgroup", "0::{$unit}\n");
    $put("{$cg}{$unit}/cpu.max", "30000 100000\n");

    $prop = function (string $name, $value) {
        $p = new ReflectionProperty('OwnClamd', $name);
        $p->setAccessible(true);
        $was = $p->getValue();
        $p->setValue(null, $value);
        return $was;
    };
    OwnClamd::setRoots($proc, $cg, $run);
    $dirs  = $prop('binDirs', [$bin, '/usr/bin/', '/bin/', '/usr/sbin/', '/sbin/']);
    $was   = (string) Database::setting('cpu_limit_percent', '50');
    Database::setSetting('cpu_limit_percent', '30');
    Database::setSetting('clamd_path', $d . '/clamd');

    $try = function (string $how) use ($d, $rd, $bin) {
        file_put_contents($d . '/how', $how);
        file_put_contents($d . '/stops', '');
        $t0 = microtime(true);
        $r  = OwnClamd::acquire($d . '/clamscan', true, '', function () { return true; });
        $s  = microtime(true) - $t0;
        $stops = substr_count((string) file_get_contents($d . '/stops'), 'stop');
        OwnClamd::release();
        clearstatcache();
        $left = file_exists($d . '/pid') || is_dir($rd);
        shell_exec(escapeshellarg($bin . 'systemctl') . ' stop x');
        return [$r['ok'], $r['reason'], $s, $stops, $left];
    };

    [$ok, $why, $s, $stops] = $try('late');
    t_eq([true, '', 1], [$ok, $why, $stops],
         'THE DIRECTORY CAME 3 s LATE AND THE UNIT WAS ACTIVE: the daemon is used. Stopping it here is the '
       . 'defect, and the whole job falls back to clamscan (the one stop is the clean-up before every start)');

    foreach (['dead' => 'before it made its directory', 'dies' => 'while loading'] as $how => $when) {
        [$ok, $why, $s, $stops, $left] = $try($how);
        t_ok(!$ok && strpos($why, 'it exited while starting') === 0, "a unit that ended {$when} is a failed start: {$why}");
        t_ok($s < 10, sprintf('and it is noticed at once, not after the grace period or the ten minutes (%.1f s)', $s));
        t_eq([2, false], [$stops, $left], 'and the unit is stopped, so nothing of it is left');
    }

    $grace = $prop('runDirGrace', 2);
    t_eq(60, $grace, 'the grace period is bounded, and longer than any delay seen');
    foreach (['stuck' => 'active but never has a directory', 'mute' => 'that systemctl will not talk about'] as $how => $what) {
        [$ok, $why, $s, $stops, $left] = $try($how);
        t_ok(!$ok && strpos($why, 'its runtime directory was missing for 2 s') === 0,
             "a unit {$what} is given up after the grace period: {$why}");
        t_ok($s >= 2 && $s < 10, sprintf('not before it and not long after (%.1f s)', $s));
        t_eq([2, false], [$stops, $left], 'and is stopped');
    }

    $prop('runDirGrace', $grace); $prop('binDirs', $dirs);
    Database::setSetting('clamd_path', ''); Database::setSetting('cpu_limit_percent', $was);
    OwnClamd::setRoots('/proc', '/sys/fs/cgroup', '/run');
} else {
    echo "  NOTE  section 9 needs Linux and root; it runs in docker/compose.yml\n";
}
