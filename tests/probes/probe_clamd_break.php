<?php
/**
 * SERV-52 -- adversarial checks on the clamd engine (Shakaal). Docker only.
 *
 *   docker compose -f docker/compose.yml run --rm --entrypoint bash test -c \
 *     '/usr/local/bin/entrypoint.sh install >/dev/null 2>&1; \
 *      php tests/probes/probe_clamd_break.php [parity|hungstart|hungmid|reaper|stop|raw]'
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) {
    require_once $BASE . '/' . $f;
}
$what = $argv[1] ?? 'parity';
function out(string $s): void { echo $s . PHP_EOL; }
function sh(string $cmd): string { return (string) shell_exec($cmd . ' 2>&1'); }
function clamd(string $verb): bool { exec('/usr/local/bin/clamd-ctl ' . $verb . ' >/dev/null 2>&1', $o, $rc); return $rc === 0; }
function clamdPid(): int { return (int) trim(sh('pgrep -x clamd | head -1')); }
function eicar(): string { return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'; }
$ALPHA = "SERVERSCRUB-TEST-MARKER-ALPHA-7f3a";

$owner = trim(sh("awk -F: '\$3>=1000 && \$6 ~ /^\\/home\\// {print \$1; exit}' /etc/passwd"));
if ($owner === '') { sh('useradd -m -d /home/clamdtest clamdtest'); $owner = 'clamdtest'; }
$home = '/home/' . $owner;
Database::setSetting('scan_paused_for_backup', '0');
Database::setSetting('policy_high_action', 'quarantine');
Database::setSetting('auto_quarantine', '0');

function logFor(int $id): string {
    $lines = [];
    foreach (@file(SG_LOGS . '/' . date('Y-m-d') . '.log') ?: [] as $l) {
        if (strpos($l, "Scan job {$id}") !== false) { $lines[] = trim(preg_replace('/^.*?Scan job \d+:? ?/', '', $l)); }
    }
    return implode("\n      ", $lines);
}
function runJob(string $path): array {
    Database::query('DELETE FROM threats');
    $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                         'started_at' => time(), 'scan_path' => $path]);
    $t0 = microtime(true);
    (new Scanner())->runPaths([$path], $id, 'custom');
    $dt = microtime(true) - $t0;
    $row = Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$id]);
    $hits = [];
    foreach (Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id=?', [$id]) as $t) {
        $hits[] = $t['file_path'] . ' | ' . $t['threat_name'];
    }
    sort($hits);
    return ['id' => $id, 'secs' => round($dt, 1), 'files' => (int) $row['files_scanned'],
            'status' => $row['status'] ?? '', 'hits' => $hits, 'log' => logFor($id)];
}
function makeTree(string $dir, int $n, string $owner): void {
    sh('rm -rf ' . escapeshellarg($dir));
    for ($i = 0; $i < $n; $i++) {
        $d = $dir . '/d' . intdiv($i, 100);
        if (!is_dir($d)) { mkdir($d, 0755, true); }
        file_put_contents("{$d}/f{$i}.php", str_repeat("line {$i}\n", 30));
    }
    sh('chown -R ' . escapeshellarg("$owner:$owner") . ' ' . escapeshellarg($dir));
}

// ── varied parity ───────────────────────────────────────────────────────────
if ($what === 'parity') {
    $d = $home . '/brk';
    sh('rm -rf ' . escapeshellarg($d));
    mkdir($d . '/rootdir', 0700, true);
    file_put_contents("$d/eicar-owner.com", eicar());
    file_put_contents("$d/rootdir/eicar-root0400.com", eicar());
    file_put_contents("$d/eicar-0000.com", eicar());
    file_put_contents("$d/name with spaces.php", eicar());
    file_put_contents("$d/colon: x.php", eicar());
    file_put_contents("$d/bad\xff\xfename.php", eicar());
    file_put_contents("$d/empty.php", '');
    file_put_contents("$d/marker-tail.js", str_repeat("var a=1;\n", 5000) . "/* $ALPHA */\n");
    sh("cd $d && python3 -c \"import zipfile;z=zipfile.ZipFile('eicar.zip','w');z.writestr('in/e.com',open('eicar-owner.com').read());z.close()\"");
    sh("cd $d && python3 -c \"import tarfile,io;t=tarfile.open('eicar.tgz','w:gz');b=open('eicar-owner.com','rb').read();i=tarfile.TarInfo('x/e.com');i.size=len(b);t.addfile(i,io.BytesIO(b));t.close()\"");
    // Nested zip 5 deep.
    sh("cd $d && python3 -c \"
import zipfile,io
data=open('eicar-owner.com','rb').read(); name='e.com'
for k in range(5):
    b=io.BytesIO(); z=zipfile.ZipFile(b,'w'); z.writestr(name,data); z.close(); data=b.getvalue(); name='l%d.zip'%k
open('nested5.zip','wb').write(data)\"");
    // Size edges, marker anywhere (ndb offset *).
    foreach (['big49' => 49, 'big51' => 51, 'big120' => 120] as $n => $mb) {
        sh("head -c " . ($mb * 1048576) . " /dev/zero > $d/$n.bin");
        file_put_contents("$d/$n.bin", "/* $ALPHA */\n", FILE_APPEND);
    }
    sh('chown -R ' . escapeshellarg("$owner:$owner") . " $d; find $d -type f -exec chmod 0600 {} +; chmod 0000 $d/eicar-0000.com; chown -R root:root $d/rootdir; chmod 0400 $d/rootdir/eicar-root0400.com");
    out('clamd user can read owner file: ' . trim(sh("runuser -u clamscan -- cat $d/eicar-owner.com >/dev/null 2>&1 && echo yes || echo no")));

    clamd('start');
    $a = runJob($d);
    clamd('stop');
    $b = runJob($d);
    clamd('start');
    out("clamd run:   {$a['files']} files, " . count($a['hits']) . " hits, {$a['secs']}s");
    out("      " . $a['log']);
    out("clamscan run: {$b['files']} files, " . count($b['hits']) . " hits, {$b['secs']}s");
    out("      " . $b['log']);
    $onlyA = array_diff($a['hits'], $b['hits']); $onlyB = array_diff($b['hits'], $a['hits']);
    out('PARITY ' . ((!$onlyA && !$onlyB) ? 'IDENTICAL' : 'DIFFERENT'));
    foreach ($a['hits'] as $h) { out('  both/clamd: ' . $h); }
    foreach ($onlyA as $h) { out('  ONLY clamd: ' . $h); }
    foreach ($onlyB as $h) { out('  ONLY clamscan: ' . $h); }
    sh("rm -rf $d");
}

// ── raw clamdscan output for odd cases (classification) ─────────────────────
if ($what === 'raw') {
    clamd('start');
    $d = $home . '/raw'; @mkdir($d, 0700, true);
    file_put_contents("$d/ok.php", 'x');
    file_put_contents("$d/e.com", eicar());
    sh("mkfifo $d/fifo; ln -s /nonexistent $d/dangling");
    file_put_contents('/tmp/rl', "$d/ok.php\n$d/e.com\n$d/gone.php\n$d/fifo\n$d/dangling\n$d\n");
    out(sh('timeout 20 clamdscan --config-file=/etc/clamd.d/scan.conf --fdpass --infected --no-summary --file-list=/tmp/rl; echo rc=$?'));
    sh("rm -rf $d");
}

// ── clamd hung (SIGSTOP) before the job starts ──────────────────────────────
if ($what === 'hungstart' || $what === 'hungmid') {
    clamd('start');
    $tree = $home . '/hung';
    makeTree($tree, 600, $owner);
    file_put_contents("$tree/zzz-eicar.com", eicar());   // walked last-ish
    sh("chown $owner:$owner $tree/zzz-eicar.com");
    Database::setSetting('scan_batch_timeout', '60');
    Database::setSetting('scan_batch_size', '100');
    $cp = clamdPid();
    if ($what === 'hungstart') {
        sh("kill -STOP $cp");
        $r = runJob($tree);
        sh("kill -CONT $cp");
    } else {
        $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                                 'started_at' => time(), 'scan_path' => $tree]);
        Database::query('DELETE FROM threats');
        $cmd = sprintf('php -r %s > /tmp/hung.out 2>&1 & echo $!', escapeshellarg(
            'foreach (["config/config.php","lib/Database.php","lib/Logger.php","lib/Scanner.php"] as $f)'
            . ' require_once "' . $BASE . '/" . $f;'
            . ' (new Scanner())->runPaths(["' . $tree . '"], ' . $id . ', "custom");'));
        $t0 = microtime(true);
        $pid = (int) trim(sh($cmd));
        while (microtime(true) - $t0 < 60) {
            $f = (int) Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id])['files_scanned'];
            if ($f >= 100) { break; }
            usleep(100000);
        }
        sh("kill -STOP $cp");
        $alive = function (int $p): bool { $st = @file_get_contents("/proc/{$p}/stat");
            return $st !== false && substr($st, strrpos($st, ')') + 2, 1) !== 'Z'; };
        while ($alive($pid) && microtime(true) - $t0 < 900) { usleep(500000); }
        sh("kill -CONT $cp");
        $row = Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$id]);
        $hits = array_column(Database::fetchAll('SELECT file_path FROM threats WHERE scan_job_id=?', [$id]), 'file_path');
        $r = ['id' => $id, 'secs' => round(microtime(true) - $t0, 1), 'files' => (int) $row['files_scanned'],
              'status' => $row['status'], 'hits' => $hits, 'log' => logFor($id)];
    }
    out("$what: {$r['secs']}s, files_scanned {$r['files']}, status {$r['status']}, hits " . count($r['hits']));
    out("      " . $r['log']);
    out('clamd alive after CONT: ' . (clamd('status') ? 'yes' : 'no'));
    Database::setSetting('scan_batch_timeout', '600');
    Database::setSetting('scan_batch_size', '200');
    sh("rm -rf $tree");
}

// ── reaper scope: unrelated clam clients must survive ───────────────────────
if ($what === 'reaper' || $what === 'stop') {
    clamd('start');
    $tree = $home . '/reap';
    makeTree($tree, 4000, $owner);
    // Unrelated clients, each in its own session, like a cPanel-run scan.
    sh("find /usr/share -type f | head -20000 > /tmp/unrel.list");
    $u1 = (int) trim(sh('setsid sh -c "exec clamdscan --config-file=/etc/clamd.d/scan.conf --fdpass --no-summary --file-list=/tmp/unrel.list >/dev/null 2>&1" & sleep 0.5; pgrep -nx clamdscan'));
    $u2 = (int) trim(sh('setsid sh -c "exec clamscan --no-summary -r /usr/share >/dev/null 2>&1" & sleep 0.5; pgrep -nx clamscan'));
    // And one in a plain child of this probe (same session as nothing of ours).
    Database::setSetting('scan_batch_size', '1000');
    $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'pending',
                                             'started_at' => time(), 'scan_path' => $tree]);
    $wpid = (int) trim(sh('cd ' . escapeshellarg($BASE . '/cron') . " && (php scan.php --job-id=$id --path="
        . escapeshellarg($tree) . ' >/tmp/reap.out 2>&1 & echo $!)'));
    $child = 0; $t0 = time();
    while (time() - $t0 < 60 && !$child) {
        foreach (array_filter(explode("\n", trim(sh('pgrep -x clamdscan')))) as $p) {
            if ((int) $p !== $u1) { $child = (int) $p; }
        }
        usleep(100000);
    }
    $row = Database::fetchOne('SELECT worker_pid, worker_pgid FROM scan_jobs WHERE id=?', [$id]);
    out("unrelated clamdscan $u1, clamscan $u2; worker {$row['worker_pid']} pgid {$row['worker_pgid']}; our clamdscan $child");
    out('  our child pgid/sid: ' . trim(sh("ps -o pgid=,sid= -p $child")) . '; u1: ' . trim(sh("ps -o pgid=,sid= -p $u1")) . '; u2: ' . trim(sh("ps -o pgid=,sid= -p $u2")));
    if ($what === 'reaper') {
        sh('kill -9 ' . (int) $row['worker_pid']);
        usleep(300000);
        $reaped = Scanner::reapOrphanClamscans();
        usleep(800000);
        out('  reaped: ' . implode(',', $reaped));
    } else {
        $t1 = microtime(true);
        $res = Scanner::stopScan($id, 'shakaal test');
        out('  stopScan: ' . json_encode($res) . ' in ' . round(microtime(true) - $t1, 1) . 's');
        usleep(1500000);
        out('  our clamdscan alive 1.5s after stop: ' . (file_exists("/proc/$child") ? 'YES' : 'no'));
        $reaped = Scanner::reapOrphanClamscans();
        usleep(800000);
        out('  reaper after stop: ' . implode(',', $reaped));
        out('  job status: ' . Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$id])['status']);
    }
    $alive = function (int $p): bool { $st = @file_get_contents("/proc/{$p}/stat");
        return $st !== false && substr($st, strrpos($st, ')') + 2, 1) !== 'Z'; };
    out('  our clamdscan alive: ' . ($alive($child) ? 'YES' : 'no'));
    out('  unrelated clamdscan alive: ' . ($alive($u1) ? 'yes' : 'NO'));
    out('  unrelated clamscan alive: ' . ($alive($u2) ? 'yes' : 'NO'));
    out('  clamd alive: ' . (clamd('status') ? 'yes' : 'NO'));
    sh("kill $u1 $u2 2>/dev/null; pkill -x clamdscan; rm -rf $tree");
    Database::setSetting('scan_batch_size', '200');
}
