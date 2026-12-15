<?php
/**
 * SERV-65 -- one slow file, a dead engine and a full mailbox, with real ClamAV,
 * our own clamd under real systemd, and the detached worker the panel starts.
 *
 * NOT part of tests/run.php: it waits for real time limits. Needs the systemd
 * image with the product installed (docker/Dockerfile.systemd):
 *
 *   php tests/probes/probe_slow_file.php [slow killed frozen idle mail stop speed]
 *
 * Real everything, but for one thing: /root/cds is a clamdscan that does what
 * it is told up to a file named stall*, and then nothing.
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) { require_once $BASE . '/' . $f; }
$want = array_slice($argv, 1) ?: ['slow', 'killed', 'frozen', 'idle', 'mail', 'stop', 'speed'];
$new  = class_exists('SlowFiles');
$bad  = 0;
function sh(string $c): string { return trim((string) shell_exec($c . ' 2>&1')); }
function check(bool $ok, string $what, string $detail = ''): void {
    global $bad;
    if (!$ok) { $bad++; }
    echo ($ok ? '  PASS  ' : '  FAIL  ') . $what . ($detail === '' ? '' : '  [' . $detail . ']') . "\n";
}
function eicar(): string { return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'; }
function tree(string $d, int $n): void {
    sh('rm -rf ' . escapeshellarg($d));
    for ($i = 0; $i < $n; $i++) {
        $s = sprintf('%s/d%03d', $d, intdiv($i, 100));
        if (!is_dir($s)) { mkdir($s, 0755, true); }
        file_put_contents("{$s}/f{$i}." . ['php', 'html', 'js', 'css', 'txt'][$i % 5], str_repeat("line {$i} " . md5((string) $i) . "\n", 40));
    }
}
function job(string $path): int { return (int) (new Scanner())->startScan($path, 'custom', true); }
function row(int $id): array { return Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$id]) ?: []; }
/** Wait for the end. Also: the longest the counter stood still. @return array{0:array,1:int} */
function finish(int $id, int $secs): array {
    $t0 = $moved = time(); $n = -1; $still = 0;
    while (time() - $t0 < $secs) {
        $r = row($id);
        if ((int) $r['files_scanned'] !== $n) { $n = (int) $r['files_scanned']; $moved = time(); }
        $still = max($still, time() - $moved);
        if (!in_array($r['status'], ['running', 'pending', 'cancelling'], true)) { return [$r, $still]; }
        usleep(500000);
    }
    return [row($id), $still];
}
function waitFor(callable $f, int $secs): bool {
    for ($t0 = microtime(true); microtime(true) - $t0 < $secs; usleep(200000)) { clearstatcache(); if ($f()) { return true; } }
    return false;
}
function names(int $id): array {
    $o = array_map('basename', array_column(Database::fetchAll('SELECT file_path FROM threats WHERE scan_job_id=?', [$id]), 'file_path'));
    sort($o);
    return $o;
}
function missed(int $id): array { global $new; return $new ? array_map('basename', array_column(SlowFiles::of($id), 'path')) : []; }
function said(int $id): string {
    $o = [];
    foreach (array_merge([], ...array_map('file', glob(SG_LOGS . '/20*.log') ?: [])) as $l) {
        if (strpos($l, "Scan job {$id}: ") !== false && preg_match('/engine|not finished|not scanned|batch|tried/', $l)) {
            $o[] = trim(preg_replace('/^.*?Scan job \d+: /', '', $l));
        }
    }
    return "\n        " . implode("\n        ", array_map(function ($l) { return substr($l, 0, 190); }, array_slice($o, 0, 14)));
}
function scanning(): bool { return sh('pgrep -x clamdscan; pgrep -x clamscan; pgrep -f "[s]leep 987"') !== ''; }

/* Up to the first name with "stall" in it the real clamdscan answers. */
file_put_contents('/root/cds', <<<'SH'
#!/bin/bash
[ "$1" = --help ] && exec /usr/bin/clamdscan --help
[ -e /root/idle ] && exec sleep 987
for a; do case $a in --file-list=*) l=${a#--file-list=};; esac; done
if [ -n "$l" ] && grep -q stall "$l" && [ ! -e /root/nostall ]; then
  sed '/stall/,$d' "$l" > "/root/l.$$"
  if [ -s "/root/l.$$" ]; then /usr/bin/clamdscan "${@/--file-list=*/--file-list=/root/l.$$}"; fi
  rm -f "/root/l.$$"; exec sleep 987
fi
exec /usr/bin/clamdscan "$@"
SH
);
chmod('/root/cds', 0755); @unlink('/root/idle'); @unlink('/root/nostall');
foreach (['scan_cpu_hard_cap' => '0', 'cpu_limit_percent' => '100', 'scan_batch_size' => '200', 'scan_batch_timeout' => getenv('BT') ?: '600',
          'auto_quarantine' => '0', 'policy_high_action' => 'report', 'policy_critical_action' => 'report', 'scan_own_clamd' => '1',
          'scan_max_concurrent' => '1', 'clamdscan_path' => '/root/cds', 'realtime_protection' => '0'] as $k => $v) { Database::setSetting($k, $v); }
OwnClamd::reapIdle();
echo ($new ? 'this build' : 'the old build') . "\n";
$D = '/home/probe/slow';

if (in_array('slow', $want, true)) {
    // 2,201 files: the batch with the slow one has EICAR before and after it.
    tree($D, 2198);
    file_put_contents("$D/d004/a-eicar.txt", eicar()); file_put_contents("$D/d004/stall.zip", str_repeat('x', 5000)); file_put_contents("$D/d004/z-eicar.txt", eicar());
    $t = time(); $id = job($D); [$r, $still] = finish($id, 3000);
    $e = json_decode((string) $r['scan_engine'], true);
    check(names($id) === ['a-eicar.txt', 'z-eicar.txt'], 'both EICAR files are found', implode(',', names($id)));
    check((int) $r['files_scanned'] === 2200, 'every other file is scanned', $r['files_scanned'] . ' of 2201');
    check(missed($id) === ['stall.zip'], 'only the slow file is named', implode(',', missed($id)));
    check($r['status'] === 'incomplete' && ($e['kind'] ?? '') === 'own', 'incomplete, and still on our own clamd', $r['status'] . ', ' . ($e['kind'] ?? '') . ', ' . $r['stop_reason']);
    check(time() - $t < 900, 'within 15 minutes', (time() - $t) . ' s in all, counter still for ' . $still . ' s at most');
    echo '        log:' . said($id) . "\n";
}
foreach (['killed' => 'systemctl kill -s KILL --kill-who=all serverscrub-scanav', 'frozen' => 'pkill -STOP -x serverscrub-av', 'idle' => 'touch /root/idle'] as $how => $cmd) {
    if (!in_array($how, $want, true)) { continue; }
    tree($D, 12000); sh('find ' . $D . ' -name "*.js" -exec sh -c \'for f; do head -c 60000 /dev/urandom >> $f; done\' _ {} +');
    file_put_contents("$D/d000/e.txt", eicar()); file_put_contents("$D/d119/e2.txt", eicar());
    $t = time(); $id = job($D);
    check(waitFor(function () use ($id) { return (int) row($id)['files_scanned'] > 1000; }, 300), "$how: running");
    sh($cmd); $at = row($id)['files_scanned'];
    if ($how === 'idle') { sleep(200); unlink('/root/idle'); }
    [$r, $still] = finish($id, 2400);
    $e = json_decode((string) $r['scan_engine'], true);
    check(names($id) === ['e.txt', 'e2.txt'] && (int) $r['files_scanned'] === 12002 && $r['status'] === 'done',
          "$how at $at files: nothing is lost", implode(',', names($id)) . ', ' . $r['files_scanned'] . ', ' . $r['status']);
    check(($e['kind'] ?? '') === 'own', 'and our own daemon is back', ($e['kind'] ?? '') . ' after ' . (time() - $t) . ' s, counter still for ' . $still . ' s');
    echo '        log:' . said($id) . "\n";
}
if (in_array('mail', $want, true)) {
    sh("rm -rf $D; mkdir -p $D/cur");
    for ($i = 0; $i < 90; $i++) {
        $h = fopen("$D/cur/$i.M1P1.mail:2,S", 'wb');
        fwrite($h, "From: a@example.invalid\r\nSubject: $i\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        for ($k = 0; $k < 20; $k++) { fwrite($h, chunk_split(base64_encode(random_bytes(760000)), 76, "\r\n")); }
        fwrite($h, "--B--\r\n"); fclose($h);
    }
    $mb = (int) sh("du -sm $D | cut -f1");
    $t = time(); $id = job($D); [$r, $still] = finish($id, 3000);
    check((int) $r['files_scanned'] === 90 && $r['status'] === 'done', "$mb MB of mail: every file has a result", $r['files_scanned'] . ', ' . $r['status'] . ', ' . (time() - $t) . ' s');
    check($still <= 120, 'and the counter moved at least every 2 minutes', $still . ' s');
}
if (in_array('stop', $want, true)) {
    tree($D, 600); file_put_contents("$D/d003/stall.bin", 'x');
    $id = job($D);
    check(waitFor(function () use ($id) { return strpos(said($id), 'smaller groups') !== false; }, 400), 'the batch is being taken apart');
    $t = time(); Scanner::stopScan($id);
    check(waitFor(function () use ($id) { return !in_array(row($id)['status'], ['running', 'cancelling'], true) && !scanning(); }, 120),
          'stopped, and nothing is left running', (time() - $t) . ' s, ' . row($id)['status'] . ' ' . sh('pgrep -a clam; pgrep -fa "[s]leep 987"'));
}
if (in_array('speed', $want, true)) {
    tree($D, 20000);
    Database::setSetting('clamdscan_path', '/usr/bin/clamdscan');
    foreach ([1, 2, 3] as $n) {
        // Counted from the first result: loading the signatures is the same in both.
        $id = job($D); waitFor(function () use ($id) { return (int) row($id)['files_scanned'] > 0; }, 300);
        $t = microtime(true); $f = (int) row($id)['files_scanned']; [$r] = finish($id, 1500);
        printf("  SPEED run %d: %d files, %.1f files/s, %s\n", $n, $r['files_scanned'], ((int) $r['files_scanned'] - $f) / (microtime(true) - $t), $r['status']);
        waitFor(function () { return !file_exists(OwnClamd::runDir()); }, 60);
    }
}
echo $bad ? "$bad FAILED\n" : "all passed\n";
exit($bad ? 1 : 0);
