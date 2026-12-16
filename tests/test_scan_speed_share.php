<?php
/**
 * Every scan on an 8-core production server ran at 13 to 23 files a second.
 *
 * cpu_limit_percent=50 was given to the kernel as CPUQuota=50%, which is half
 * of ONE core: a sixteenth of that machine. Our own clamd sat at 47.6 % the
 * whole time while a third to a half of the server did nothing, and 1.8 million
 * files would have taken more than a day.
 *
 * Now the limit is where the scan starts and what it falls back to. While the
 * server has time to spare it may use half of what is spare, up to that share
 * of the whole machine and never more than a quarter of the cores.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/OwnClamd.php';
require_once __DIR__ . '/../backend/lib/Scanner.php';

// ══ 1. How far it may go ════════════════════════════════════════════════════
t_eq([50, 50, 100, 200, 400], array_map(function ($c) { return OwnClamd::ceiling(50, $c); }, [1, 2, 4, 8, 16]),
     'the default: never more than a quarter of the cores, and never less than before');
t_eq([80, 200, 200], array_map(function ($p) { return OwnClamd::ceiling($p, 8); }, [10, 30, 95]),
     'a low setting is a share of the machine too: 10 % of 8 cores is 80 % of one');
t_eq(50, OwnClamd::ceiling(50, 0), 'cores that cannot be counted: today\'s level');
Database::setSetting('scan_cpu_share_max', '12');
t_eq(96, OwnClamd::ceiling(50, 8), 'the quarter is a setting');
Database::setSetting('scan_cpu_share_max', '0');
t_eq(50, OwnClamd::ceiling(50, 8), '0 switches it off');
Database::setSetting('scan_cpu_share_max', '900');
t_eq(400, OwnClamd::ceiling(50, 8), 'and half of the machine is the most it can be');
Database::setSetting('scan_cpu_share_max', '25');

// ══ 2. What it takes of the spare time ══════════════════════════════════════
// want(floor, ceiling, quota now, cores, share of the machine idle, ours in cores, load)
t_eq(100, OwnClamd::want(50, 200, 50, 8, 0.40, 0.47, 5.0), 'a third to a half idle: it goes up, 50 points at a time');
t_eq(184, OwnClamd::want(50, 200, 150, 8, 0.40, 0.47, 5.0), 'to half of what is spare, not all of it');
t_eq(200, OwnClamd::want(50, 200, 180, 8, 0.95, 0.40, 0.5), 'an idle server: the ceiling and no more');
t_eq(60, OwnClamd::want(50, 200, 200, 8, 0.05, 0.80, 7.0), 'the server gets busy: down at once, not in steps');
t_eq(50, OwnClamd::want(50, 200, 200, 8, 0.0, 0.50, 7.0), 'nothing idle: today\'s level, and not below it');
t_eq(50, OwnClamd::want(50, 200, 200, 8, 0.60, 1.90, 12.0), 'more waiting than there are cores: today\'s level, whatever looks idle');
t_eq(200, OwnClamd::want(50, 200, 200, 8, 0.50, 1.90, 9.5), 'but our own work is not somebody else\'s load');

// ══ 3. On the kernel's files, both cgroup versions ══════════════════════════
$root = $ctx['sandbox'] . '/share';
$proc = $root . '/proc'; $cg = $root . '/cg'; $run = $root . '/run';
$put  = function (string $f, string $s) { @mkdir(dirname($f), 0700, true); file_put_contents($f, $s); };
$unit = '/system.slice/serverscrub-scanav.service';
$stat = function (int $idle, int $busy, int $own, string $load = '1.00') use ($put, $proc) {
    $cpu = ''; for ($i = 0; $i < 8; $i++) { $cpu .= "cpu{$i} 1 1 1 1\n"; }
    $put("$proc/stat", "cpu  {$busy} 0 0 {$idle} 0 0 0 0 0 0\n{$cpu}intr 1\n");
    $put("$proc/900/stat", "900 (serverscrub-av x) S 1 1 1 0 -1 0 0 0 0 0 {$own} 0 0 0 39 19 5 0 1\n");
    $put("$proc/loadavg", "$load 1.00 1.00 2/300 9999\n");
};
$put("$proc/900/cgroup", "0::{$unit}\n");
$put("$run/serverscrub-scanav/av.pid", "900\n");
$put("$run/serverscrub-scanav/state.json", json_encode(['stamp' => 'x', 'pct' => 50]));
$put("$cg$unit/cpu.max", "50000 100000\n");
$put("$cg$unit/memory.max", "2684354560\n");
OwnClamd::setRoots($proc, $cg, $run);
$max = function () use ($cg, $unit) { return trim((string) file_get_contents("$cg$unit/cpu.max")); };

$stat(1000, 1000, 10);
OwnClamd::pace(50, 0.0);
t_eq(['50000 100000', 1], [$max(), OwnClamd::streams()], 'one look is not a measurement: it starts at the old level, one file at a time');
$stat(1500, 1500, 35);
OwnClamd::pace(50, 1.0);
t_eq('50000 100000', $max(), 'nor is a second look one second later');
OwnClamd::pace(50, 5.0);
t_eq(['100000 100000', 2], [$max(), OwnClamd::streams()], 'half of the server idle: up');
$stat(2000, 2000, 80);   OwnClamd::pace(50, 10.0);
$stat(2500, 2500, 130);  OwnClamd::pace(50, 15.0);
$stat(3000, 3000, 220);  OwnClamd::pace(50, 20.0);
t_eq(['200000 100000', 3], [$max(), OwnClamd::streams()], 'and up to a quarter of 8 cores');
t_eq('2684354560', trim(file_get_contents("$cg$unit/memory.max")), 'the memory limit is not touched');
t_eq(200, OwnClamd::inForce()['pct'], 'the panel reads the new number from the kernel');
$stat(3000, 4000, 320, '30.00'); OwnClamd::pace(50, 25.0);
t_eq(['50000 100000', 1], [$max(), OwnClamd::streams()], 'the server gets busy: back to the old level at the next look');
$stat(4000, 4100, 340); OwnClamd::pace(50, 30.0);
t_eq('100000 100000', $max(), 'quiet again: up again');
file_put_contents("$proc/stat", ''); OwnClamd::pace(50, 35.0);
t_eq('50000 100000', $max(), 'it cannot tell how busy the server is: the old level');

$stat(5000, 4200, 340); OwnClamd::pace(50, 40.0);
$stat(6000, 4300, 360); OwnClamd::pace(50, 45.0);
t_eq('100000 100000', $max(), 'up once more');
OwnClamd::release();
t_eq(['50000 100000', 1], [$max(), OwnClamd::streams()], 'a scan that is done leaves the old limit behind');

// Only ever our own unit.
$put("$proc/900/cgroup", "0::/system.slice/mail.service\n");
$put("$cg/system.slice/mail.service/cpu.max", "max 100000\n");
$stat(7000, 4400, 380); OwnClamd::pace(50, 50.0);
$stat(8000, 4500, 400); OwnClamd::pace(50, 55.0);
t_eq(['max 100000', 1], [trim(file_get_contents("$cg/system.slice/mail.service/cpu.max")), OwnClamd::streams()],
     'a process that is not in our unit never has its limit changed');

$put("$proc/900/cgroup", "4:cpu:{$unit}\n5:memory:{$unit}\n");
$put("$cg/cpu$unit/cpu.cfs_quota_us", "50000\n");
$put("$cg/cpu$unit/cpu.cfs_period_us", "100000\n");
$stat(9000, 4600, 420); OwnClamd::pace(50, 60.0);
$stat(9900, 4700, 440); OwnClamd::pace(50, 65.0);
t_eq('100000', trim(file_get_contents("$cg/cpu$unit/cpu.cfs_quota_us")), 'AlmaLinux 8 has the older files');
OwnClamd::release();
if (DIRECTORY_SEPARATOR === '/') {
    $put("$proc/900/cgroup", "11:cpu,cpuacct:{$unit}\n5:memory:{$unit}\n1:name=systemd:{$unit}\n0::{$unit}\n");
    $put("$cg/cpu,cpuacct$unit/cpu.cfs_quota_us", "50000\n");
    $put("$cg/cpu,cpuacct$unit/cpu.cfs_period_us", "100000\n");
    $stat(9900, 4700, 440); OwnClamd::pace(50, 66.0);
    $stat(10800, 4800, 460); OwnClamd::pace(50, 71.0);
    t_eq('100000', trim(file_get_contents("$cg/cpu,cpuacct$unit/cpu.cfs_quota_us")), 'under the name a stock server gives them');
    OwnClamd::release();
}
OwnClamd::pace(null, 80.0);
t_eq(1, OwnClamd::streams(), 'no limit at all (100 or switched off) is left as it was');

// ══ 4. It stays a background job ════════════════════════════════════════════
$m = new ReflectionMethod(OwnClamd::class, 'unitCommand'); $m->setAccessible(true);
$cmd = str_replace(['"', "'"], '', $m->invoke(null, '/x/av', 50));
foreach (['Nice=19', 'CPUWeight=10', 'IOWeight=10', 'IOSchedulingClass=idle', 'CPUQuota=50%', 'MemoryMax=2684354560'] as $p) {
    t_contains(str_replace('%%', '%', $cmd), $p === 'CPUQuota=50%' && DIRECTORY_SEPARATOR !== '/' ? 'CPUQuota=50' : $p,
               "the daemon is started with $p: lowest priority, the old level, the same memory");
}
t_eq('scan engine: own clamd (cpu limit 50% of one core, up to 200% when the server is quiet; shared clamd not used: x)',
     Scanner::engineLine(['engine' => 'clamd', 'kind' => 'own', 'pct' => 50, 'max' => 200, 'multiscan' => false, 'socket' => '/x', 'shared' => 'x']),
     'the log says both numbers');
OwnClamd::setRoots('/proc', '/sys/fs/cgroup', '/run');

// ══ 5. Several connections, and no file lost ════════════════════════════════
// One connection to clamd is one file at a time, so a second core needs a
// second connection. The answers then arrive in any order.
if (!(DIRECTORY_SEPARATOR === '/' && trim((string) shell_exec('command -v timeout ionice')) !== '')) {
    echo "  NOTE  the rest needs /bin/sh, timeout and ionice; it runs in docker/compose.yml\n";
    return;
}
$dir = $root . '/par'; $tree = $dir . '/tree';
@mkdir($tree, 0700, true);
$files = [];
// Shakaal 4 on 6d290d5: the stand-in was a #! clamdscan matching by name, so
// the real client never ran. Now a clamd that reads the descriptors it is
// sent (fake_clamd.py): the markers are in the files' bytes.
require_once __DIR__ . '/fake_clamd.php';
for ($i = 0; $i < 200; $i++) {
    $f = sprintf('%s/f%03d%s.php', $tree, $i, $i % 40 === 7 ? '_virus' : '');
    file_put_contents($f, '<?php // x' . ($i % 40 === 7 ? ' VIRUS-MARK' : '')); $files[] = $f;
}
$sock = fake_clamd_start($dir, ['found' => ['VIRUS-MARK' => 'Test.Virus'], 'slow' => 'SLOW-MARK',
                                'dead' => "$dir/dead", 'log' => "$dir/log"]);
$prop = function (string $c, string $n) { $p = new ReflectionProperty($c, $n); $p->setAccessible(true); return $p; };
$call = function (string $n) { $m = new ReflectionMethod(Scanner::class, $n); $m->setAccessible(true); return $m; };
$go = function (array $files, int $quota) use ($dir, $prop, $call, $sock): array {
    @unlink("$dir/log");
    $s  = new Scanner();
    $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => '/x']);
    $prop(Scanner::class, 'engine')->setValue($s, ['job' => $id, 'engine' => 'clamd', 'kind' => 'own', 'bin' => '/usr/bin/clamdscan', 'conf' => '/dev/null',
        'socket' => $sock, 'multiscan' => false, 'settled' => true, 'reason' => '', 'pct' => 50, 'max' => 200]);
    $prop(OwnClamd::class, 'quota')->setValue(null, $quota);
    $prop(OwnClamd::class, 'look')->setValue(null, [microtime(true), 0, 0, 0]);   // looked just now
    $r = $call('ask')->invoke($s, '/bin/false', $files, $id, 60, true);
    return $r + ['runs' => array_map(function ($l) { return (int) $l; }, file("$dir/log", FILE_IGNORE_NEW_LINES) ?: [])];
};
$lists = glob(sys_get_temp_dir() . '/sg-scan-*') ?: [];
$one = $go($files, 50); $three = $go($files, 200);
sort($three['runs']);
t_eq([[200], [66, 67, 67]], [$one['runs'], $three['runs']], 'one connection at the old level, three at 200 %, and every file in exactly one of them');
ksort($one['found']); ksort($three['found']);
t_eq([5, 200, []], [count($one['found']), $one['done'], $one['left']], 'one connection: five findings, all done');
t_eq([$one['found'], 200, [], ''], [$three['found'], $three['done'], $three['left'], $three['error']], 'three: the same, word for word');

$slow = $files; $slow[90] = "$tree/slow.php"; file_put_contents($slow[90], 'x SLOW-MARK');
$r = $go($slow, 200);
t_ok($r['cut'] && $r['left'][0] === $slow[90], 'a slow file in one of them: it is still the first one without an answer');
t_eq(200, $r['done'] + count($r['left']), 'and every file is either done or asked again, never silently clean');
touch("$dir/dead");
$r = $go($files, 200);
t_eq([0, 200], [$r['done'], count($r['left'])], 'no daemon: nothing is called clean');
t_ok($r['error'] !== '', 'and it is an error: ' . $r['error']);
foreach (['quota', 'look'] as $n) { $prop(OwnClamd::class, $n)->setValue(null, null); }
t_eq($lists, glob(sys_get_temp_dir() . '/sg-scan-*') ?: [], 'the lists are removed');
