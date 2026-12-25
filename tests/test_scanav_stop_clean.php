<?php
/**
 * serverscrub-scanav logged "Failed with result 'exit-code'" at the end of
 * every scan (prod, scans 12710 and 12711).
 *
 * The scan stops the engine with `systemctl stop`, which sends TERM to the
 * whole unit. scan-av.sh trapped TERM, killed clamd, and then `set -e` turned
 * the interrupted `sleep 5` into exit 143: a normal stop read as a failure in
 * the journal, beside real crashes. Reproduced on a test server under
 * systemd-run: Result=exit-code, ExecMainStatus=143. Now a TERM or INT ends
 * the script with 0; clamd dying on its own still exits 1.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sh = $ctx['repo'] . '/backend/daemon/scan-av.sh';
$src = (string) file_get_contents($sh);
t_ok(preg_match('/^\s*trap "[^"]*exit 0" TERM INT$/m', $src) === 1, 'a stop (TERM or INT) ends the script with 0, so systemd records success');
t_ok(preg_match('/^\s*trap "[^"]*" TERM INT EXIT$/m', $src) === 0, 'the TERM trap no longer falls through to set -e and exit 143');
t_ok(strpos($src, 'exited on its own" >&2' . "\n    exit 1") !== false || strpos($src, "exited on its own\" >&2\r\n    exit 1") !== false,
     'clamd dying by itself is still a failure: a crash must not read as success');

if (PHP_OS_FAMILY !== 'Linux' || trim((string) shell_exec('command -v flock')) === '') {
    echo "NEEDS-LINUX the TERM-exit run needs bash and flock\n";
    exit(0);
}
$d = str_replace('\\', '/', $ctx['sandbox']) . '/sav';
@mkdir($d, 0700, true);
// The fake engine records its own pid. Matching it by command line ("sleep
// 300") failed where sleep is coreutils' multi-call binary, whose command line
// is "/usr/bin/coreutils --coreutils-prog-shebang=sleep /usr/bin/sleep 300";
// the engine was never killed, and the sleep it left behind failed
// serv65_slow_file, which looks for any leftover "sleep 300".
file_put_contents("$d/fake", "#!/bin/bash\necho \$\$ > '$d/fake.pid'\nexec sleep 297\n"); chmod("$d/fake", 0755);
$fakePid = function () use ($d): int { clearstatcache(); return (int) trim((string) @file_get_contents("$d/fake.pid")); };
touch("$d/lease");
$hold = proc_open(['flock', '-s', "$d/lease", 'sleep', '60'], [], $p1);   // a scan holds the lease
usleep(300000);
$run = function (bool $stop) use ($sh, $d, $fakePid): int {
    @unlink("$d/fake.pid");
    $p = proc_open(['bash', $sh, "$d/fake", "$d/c", "$d/lease", $d], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pp);
    sleep(2);
    $pid = proc_get_status($p)['pid'];
    if ($stop) { shell_exec('kill -TERM ' . (int) $pid); }
    elseif ($fakePid() > 0) { shell_exec('kill -KILL ' . $fakePid()); }   // clamd dies by itself
    $end = time() + 15; $st = proc_get_status($p);
    while ($st['running'] && time() < $end) { usleep(200000); $st = proc_get_status($p); }
    if ($st['running']) { proc_terminate($p, 9); }
    if ($fakePid() > 0) { shell_exec('kill -KILL ' . $fakePid() . ' 2>/dev/null'); }   // never leave the fake engine behind
    if ($st['running']) { return -1; }
    proc_close($p);
    return (int) $st['exitcode'];
};
t_eq(0, $run(true), 'stopped with TERM, as systemctl stop does: exit 0, not 143');
t_eq(1, $run(false), 'the engine exiting by itself: still exit 1');
proc_terminate($hold, 9); proc_close($hold);
