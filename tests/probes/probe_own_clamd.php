<?php
/**
 * SERV-62 -- the scanner's own clamd, on real ClamAV under real systemd.
 *
 * NOT part of tests/run.php: it loads the full signature database under a CPU
 * quota several times, which takes about half an hour. Needs the systemd image
 * (docker/Dockerfile.systemd says how to start it), with the product installed:
 *
 *   docker exec serv62-systemd /usr/local/bin/entrypoint.sh install
 *   docker exec serv62-systemd php /opt/serverscrub-src/tests/probes/probe_own_clamd.php [section...]
 *
 * Sections: basic parity memory kill hang crash cancel concurrent small reload leftover slowdir failstart
 * The shared clamd here is the EPEL one with a mail-style config. It is NOT
 * cPanel's: service checks, restarts and paths on a cPanel host are not proven
 * by anything in this file.
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) {
    require_once $BASE . '/' . $f;
}
$want = array_slice($argv, 1) ?: ['basic', 'parity', 'memory', 'kill', 'hang', 'crash', 'cancel',
                                  'concurrent', 'small', 'reload', 'leftover', 'slowdir', 'failstart'];
const CONF  = '/etc/clamd.d/scan.conf';
const SSOCK = '/run/clamav/clamd.sock';
const CG    = '/sys/fs/cgroup/system.slice/serverscrub-scanav.service';
$bad = 0;

function sh(string $c): string { return trim((string) shell_exec($c . ' 2>&1')); }
function say(string $s): void { echo $s . "\n"; }
function check(bool $ok, string $what, string $detail = ''): void {
    global $bad;
    if (!$ok) { $bad++; }
    say(($ok ? '  PASS  ' : '  FAIL  ') . $what . ($detail === '' ? '' : '  [' . $detail . ']'));
}
function eicar(): string { return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'; }
function unitUp(): bool { return sh('systemctl is-active serverscrub-scanav') === 'active'; }
function traces(): string {
    return trim((unitUp() ? 'unit ' : '') . (file_exists(OwnClamd::runDir()) ? 'rundir ' : '')
              . (sh('pgrep -x serverscrub-av') !== '' ? 'process ' : '')
              . (count(glob(OwnClamd::workDir() . '/tmp/*') ?: []) ? 'tmp' : ''));
}
function goneWithin(int $secs): int {
    $t0 = time();
    while (time() - $t0 <= $secs) { clearstatcache(); if (traces() === '') { return time() - $t0; } sleep(1); }
    return -1;
}
function tree(string $d, int $n, int $lines = 40): void {
    sh('rm -rf ' . escapeshellarg($d));
    for ($i = 0; $i < $n; $i++) {
        $s = $d . '/d' . intdiv($i, 100);
        if (!is_dir($s)) { mkdir($s, 0755, true); }
        file_put_contents("{$s}/f{$i}." . ['php', 'html', 'js', 'css', 'txt'][$i % 5],
                          str_repeat("line {$i} " . md5((string) $i) . "\n", $lines));
    }
}
/** Start a job the way the panel does: a real detached worker. */
function job(string $path): int { return (new Scanner())->startScan($path, 'custom', true); }
function row(int $id): array { return Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$id]) ?: []; }
function finish(int $id, int $secs = 1200): array {
    $t0 = time();
    while (time() - $t0 < $secs) {
        $r = row($id);
        if (!in_array($r['status'], ['running', 'pending', 'cancelling'], true)) { return $r; }
        usleep(500000);
    }
    return row($id);
}
function waitFor(callable $f, int $secs): bool {
    for ($t0 = microtime(true); microtime(true) - $t0 < $secs; usleep(200000)) { clearstatcache(); if ($f()) { return true; } }
    return false;
}
function ready(): bool { return file_exists(OwnClamd::runDir() . '/state.json'); }
function hits(int $id): array {
    $o = [];
    foreach (Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id=?', [$id]) as $t) {
        $o[] = basename($t['file_path']) . ' | ' . $t['threat_name'];
    }
    sort($o);
    return $o;
}
function engineLog(int $id): string {
    $o = [];
    // Every day's log: a run can cross midnight.
    foreach (array_merge([], ...array_map('file', glob(SG_LOGS . '/20*.log') ?: [])) as $l) {
        if (strpos($l, "Scan job {$id}: scan engine") !== false) {
            $o[] = trim(preg_replace('/^.*?Scan job \d+: /', '', $l));
        }
    }
    return implode("\n        ", $o);
}
function shared(string $phish, string $urls): void {
    sh('pkill -x clamd; sleep 2; mkdir -p /run/clamav; chown clamscan /run/clamav');
    file_put_contents(CONF, "PidFile /run/clamav/clamd.pid\nLocalSocket " . SSOCK . "\nFixStaleSocket yes\n"
        . "ScanMail yes\nPhishingSignatures {$phish}\nPhishingScanURLs {$urls}\n");
    sh('clamd -c ' . CONF);
    if (!waitFor(function () { return OwnClamd::talk(SSOCK, 'PING', 3) === 'PONG'; }, 120)) { die("shared clamd did not start\n"); }
}
function usage(): int { return preg_match('/usage_usec (\d+)/', (string) @file_get_contents(CG . '/cpu.stat'), $m) ? (int) $m[1] : 0; }

Scanner::setClamdConfPaths([CONF]);
foreach (['scan_cpu_hard_cap' => '1', 'cpu_limit_percent' => '30', 'scan_batch_size' => '200',
          'scan_batch_timeout' => '600', 'policy_high_action' => 'report', 'auto_quarantine' => '0',
          'scan_own_clamd' => '1', 'scan_max_concurrent' => '2', 'scan_cpu_cap_probe' => ''] as $k => $v) {
    Database::setSetting($k, $v);
}
// Signatures of our own with the names PhishingSignatures=no leaves out.
file_put_contents('/var/lib/clamav/serv62.ndb',
    'HTML.Phishing.Serv62Test-1:0:*:' . bin2hex('serv62-phish-marker-4c1d') . "\n"
    . 'Php.Webshell.Serv62Test-1:0:*:' . bin2hex('serv62-shell-marker-9ab2') . "\n");
OwnClamd::reapIdle();
// The last two sections do not look at the shared one, and it takes a gigabyte.
if (array_diff($want, ['slowdir', 'failstart'])) { shared('no', 'no'); } else { sh('pkill -x clamd; sleep 2'); }
$sum = sha1_file(CONF);
$pid = sh('cat /run/clamav/clamd.pid');

function parityTree(string $d): void {
    tree($d, 450);
    file_put_contents("$d/eicar.com", eicar());
    file_put_contents("$d/phish.html", "<html><body><form>serv62-phish-marker-4c1d</form></body></html>");
    file_put_contents("$d/shell.php", "<?php /* serv62-shell-marker-9ab2 */ echo 1;");
    file_put_contents("$d/spoof.eml", "From: a@example.com\r\nTo: b@example.com\r\nSubject: account\r\n"
        . "MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<html><body>"
        . "<a href=\"http://login.example.net/x\">https://www.paypal.com/signin</a></body></html>\r\n");
    sh("head -c " . (51 * 1048576) . " /dev/zero > $d/big51.bin; printf %s " . escapeshellarg(eicar()) . " >> $d/big51.bin");
    sh("cd $d && python3 -c \"
import zipfile
z=zipfile.ZipFile('bomb60.zip','w',zipfile.ZIP_DEFLATED)
z.writestr('a.bin', b'0'*(60*1048576)); z.writestr('b.com', open('eicar.com').read()); z.close()\"");
}

foreach ($want as $sec) {
    say("== {$sec}");
    if ($sec === 'basic') {
        tree('/home/serv62-a', 6000);
        Scanner::setClamdConfPaths([CONF]);
        $t0 = microtime(true);
        $id = job('/home/serv62-a');
        waitFor('unitUp', 30);
        $loadMax = 0.0; $last = [microtime(true), usage()]; $marks = [$last];
        waitFor(function () use (&$marks) { $marks[] = [microtime(true), usage()]; return ready(); }, 600);
        $tReady = microtime(true);
        say('    time to ready: ' . round($tReady - $t0) . ' s');
        $cl = sh('tr "\0" " " < /proc/$(cat ' . OwnClamd::runDir() . '/av.pid)/cmdline');
        check(stripos($cl . sh('readlink /proc/$(cat ' . OwnClamd::runDir() . '/av.pid)/exe')
                          . sh('cat /proc/$(cat ' . OwnClamd::runDir() . '/av.pid)/comm'), 'clamd') === false,
              'req 8: nothing in comm, command line or exe says clamd', $cl);
        check(count(explode("\n", sh('pgrep -x clamd'))) === 1 && sh('pidof clamd') === $pid,
              'pgrep -x and pidof clamd find only the shared one', sh('pidof clamd') . " / {$pid}");
        check(count(explode("\n", sh('pgrep -f "[c]lamd( |$)"'))) === 1, 'pgrep -f clamd: only the shared daemon', sh('pgrep -af clamd'));
        $nonroot = sh('runuser -u nobody -- python3 -c "
import socket
s=socket.socket(socket.AF_UNIX)
try:
    s.connect(\'' . OwnClamd::socket() . '\'); print(\'CONNECTED\')
except Exception as e: print(type(e).__name__)"');
        check($nonroot === 'PermissionError', 'AC9: a non-root user cannot connect', $nonroot);
        say('    panel while running: ' . json_encode(Scanner::engineReport()));
        $r = null;
        waitFor(function () use (&$marks, $id, &$r) {
            $marks[] = [microtime(true), usage()];
            $r = row($id);
            return $r['status'] !== 'running';
        }, 1500);
        $secs = microtime(true) - $tReady;
        // Any 60 s window.
        $worst = 0.0;
        foreach ($marks as $i => $a) {
            foreach (array_slice($marks, $i + 1) as $b) {
                if ($b[0] - $a[0] >= 60) { if ($b[1] > $a[1] && $a[1] > 0) { $worst = max($worst, ($b[1] - $a[1]) / 1e6 / ($b[0] - $a[0])); } break; }
            }
        }
        check($worst > 0 && $worst <= 0.33, 'AC4: CPU in the worst 60 s window <= 33% of one core', round($worst * 100, 1) . '%');
        say('    peak memory MB: ' . round((int) sh('cat ' . CG . '/memory.peak') / 1048576)
          . '   files: ' . $r['files_scanned'] . '   files/h: ' . round($r['files_scanned'] / $secs * 3600));
        check(strpos(engineLog($id), 'scan engine: own clamd (cpu limit 30% of one core; shared clamd not used: PhishingSignatures is off)') === 0,
              'AC1: the log line', engineLog($id));
        check($r['status'] === 'done' && (int) $r['files_scanned'] === 6000, 'the job is done, all files', $r['status']);
        $g = goneWithin(60);
        check($g >= 0, 'AC7: nothing of ours left after done', $g . ' s');
        check(sha1_file(CONF) === $sum && sh('cat /run/clamav/clamd.pid') === $pid
              && OwnClamd::talk(SSOCK, 'PING', 3) === 'PONG', 'AC1: shared config, pid and PING unchanged');
        say('    panel after: ' . json_encode(Scanner::engineReport()));
    }
    if ($sec === 'parity') {
        parityTree('/home/serv62-p');
        $a = job('/home/serv62-p'); $ra = finish($a); $sigA = sh('grep -o "Loaded [0-9]* signatures" ' . SG_LOGS . '/scan-av.log | tail -1');
        goneWithin(60);
        Database::query('DELETE FROM threats');   // the same file is one row otherwise
        Database::setSetting('scan_own_clamd', '0');
        $b = job('/home/serv62-p'); $rb = finish($b);
        Database::setSetting('scan_own_clamd', '1');
        say('    ' . engineLog($a) . "\n    " . engineLog($b));
        $cs = sh('clamscan --max-filesize=50M --max-scansize=200M /home/serv62-p/eicar.com | grep -i "known viruses"');
        $hb = hits($b);
        // The same file is one row per table, so run again on an empty one.
        $c = job('/home/serv62-p'); Database::query('DELETE FROM threats'); $rc = finish($c); $ha = hits($c);
        check($ha === $hb && count($hb) >= 5, 'AC3: identical files and names, own clamd vs clamscan', json_encode($ha === $hb ? $ha : [$ha, $hb]));
        check(preg_replace('/\D/', '', $sigA) === preg_replace('/\D/', '', $cs), 'AC3: same number of signatures', $sigA . ' / ' . $cs);
        check($ra['files_scanned'] === $rb['files_scanned'], 'same files_scanned', $ra['files_scanned'] . ' / ' . $rb['files_scanned']);
        goneWithin(60);
    }
    if ($sec === 'memory') {
        // The reading is faked for this process only, so the scan runs in it.
        @mkdir('/tmp/fakeproc', 0700);
        file_put_contents('/tmp/fakeproc/meminfo', "MemAvailable: 3045000 kB\n");
        OwnClamd::setRoots('/tmp/fakeproc', '/sys/fs/cgroup', '/run');
        tree('/home/serv62-m', 450);
        $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(),
                                                   'scan_path' => '/home/serv62-m', 'worker_pid' => getmypid()]);
        (new Scanner())->runPaths(['/home/serv62-m'], $id, 'custom');
        OwnClamd::setRoots('/proc', '/sys/fs/cgroup', '/run');
        check(strpos(engineLog($id), 'own clamd: 2.9 GB free, needs 3 GB') !== false && traces() === '',
              'AC5: 2.9 GB free starts nothing and says so', engineLog($id));
        check((int) row($id)['files_scanned'] === 450, 'and the job completes on the next engine');
        Database::query("UPDATE scan_jobs SET status='done' WHERE id=?", [$id]);
    }
    if (in_array($sec, ['kill', 'hang'], true)) {
        tree('/home/serv62-k', 1600, 400);
        file_put_contents('/home/serv62-k/d15/zz-eicar.com', eicar());
        if ($sec === 'hang') { Database::setSetting('scan_batch_timeout', '60'); }
        Database::setSetting('cpu_limit_percent', '50');
        $id = job('/home/serv62-k');
        waitFor('ready', 600);
        waitFor(function () use ($id) { return (int) row($id)['files_scanned'] >= 200; }, 300);
        sh('kill -' . ($sec === 'kill' ? 'KILL' : 'STOP') . ' $(cat ' . OwnClamd::runDir() . '/av.pid)');
        $r = finish($id, 1500);
        Database::setSetting('cpu_limit_percent', '30'); Database::setSetting('scan_batch_timeout', '600');
        check(in_array('zz-eicar.com | Eicar-Test-Signature', hits($id), true) || preg_grep('/zz-eicar/', hits($id)),
              'AC6: EICAR still reported after ' . $sec, json_encode(hits($id)));
        check($r['status'] === 'done' && (int) $r['files_scanned'] === 1601, 'every file has a result, job completes',
              $r['status'] . ' ' . $r['files_scanned'] . ' ' . $r['stop_reason']);
        check(strpos(engineLog($id), 'own clamd -> clamscan after batch error') !== false, 'the change is logged', engineLog($id));
        $g = goneWithin(60);
        check($g >= 0, 'nothing of ours left', $g . ' s ' . traces());
    }
    if ($sec === 'crash') {
        tree('/home/serv62-c', 5000, 400);
        $id = job('/home/serv62-c');
        waitFor('ready', 600);
        waitFor(function () use ($id) { return (int) row($id)['files_scanned'] >= 200; }, 300);
        sh('kill -9 ' . (int) row($id)['worker_pid']);
        $g = goneWithin(60);
        check($g >= 0, 'AC7: kill -9 of the worker, nothing left within 60 s', $g . ' s');
        // Past the 120 s startup grace the reaper gives every job.
        Database::query('UPDATE scan_jobs SET started_at = started_at - 300 WHERE id=?', [$id]);
        Scanner::reapStaleJobs();
        check(row($id)['status'] === 'interrupted', 'the row is reaped', row($id)['status']);
        check(OwnClamd::talk(SSOCK, 'PING', 3) === 'PONG' && sh('cat /run/clamav/clamd.pid') === $pid, 'the shared clamd still answers, same pid');
    }
    if ($sec === 'cancel') {
        tree('/home/serv62-c', 1000);
        $id = job('/home/serv62-c');
        waitFor('unitUp', 30); sleep(5);
        $loading = !ready();
        Scanner::stopScan($id);
        $g = goneWithin(60);
        check($loading && $g >= 0, 'AC7: cancelled while signatures load, gone within 60 s', $g . ' s');
        check(row($id)['status'] === 'cancelled' && (int) row($id)['files_scanned'] === 0, 'the job is cancelled', row($id)['status']);
    }
    if ($sec === 'concurrent') {
        tree('/home/serv62-c1', 600); tree('/home/serv62-c2', 12000);
        $a = job('/home/serv62-c1'); sleep(2); $b = job('/home/serv62-c2');
        waitFor('ready', 600);
        $p1 = sh('pgrep -x serverscrub-av');
        check(strpos($p1, "\n") === false && $p1 !== '', 'AC8: one daemon for two jobs', $p1);
        $ra = finish($a); sleep(25);
        check(row($b)['status'] === 'running' && sh('pgrep -x serverscrub-av') === $p1, 'and it survives the first job ending', $ra['status'] . ', other ' . row($b)['status']);
        $rb = finish($b);
        check($ra['status'] === 'done' && $rb['status'] === 'done' && (int) $rb['files_scanned'] === 12000, 'both done', engineLog($a) . ' // ' . engineLog($b));
        check(goneWithin(60) >= 0, 'gone after the last');
    }
    if ($sec === 'small') {
        tree('/home/serv62-s', 400);
        $id = job('/home/serv62-s'); $seen = false;
        waitFor(function () use ($id, &$seen) { $seen = $seen || traces() !== ''; return row($id)['status'] !== 'running'; }, 600);
        check(!$seen && row($id)['status'] === 'done', 'AC11: a 2-batch job starts no daemon', engineLog($id));
        shared('yes', 'no');
        $id = job('/home/serv62-s'); finish($id);
        check(strpos(engineLog($id), 'shared clamd: PhishingScanURLs is off') !== false, 'AC2: URLs off is refused by name', engineLog($id));
        shared('yes', 'yes');
        $id = job('/home/serv62-s'); finish($id);
        check(strpos(engineLog($id), 'scan engine: shared clamd (socket') === 0, 'AC2: both on is accepted', engineLog($id));
        say('    panel: ' . json_encode(Scanner::engineReport()));
        shared('no', 'no'); $pid = sh('cat /run/clamav/clamd.pid');
    }
    if ($sec === 'reload') {
        // A4: does a signature reload stay inside the memory limit?
        tree('/home/serv62-r', 12000, 200);
        $id = job('/home/serv62-r');
        waitFor('ready', 600);
        $before = round((int) sh('cat ' . CG . '/memory.peak') / 1048576);
        OwnClamd::talk(OwnClamd::socket(), 'RELOAD', 5);
        $ok = waitFor(function () { return strpos((string) @file_get_contents(SG_LOGS . '/scan-av.log'), 'Database correctly reloaded') !== false; }, 300);
        $peak = round((int) sh('cat ' . CG . '/memory.peak') / 1048576);
        check($ok && $peak > 0 && $peak < 2560, 'A4: a reload stays under the 2560 MB limit', "peak MB {$before} before, {$peak} after");
        $r = finish($id);
        check($r['status'] === 'done' && (int) $r['files_scanned'] === 12000 && strpos(engineLog($id), 'batch error') === false,
              'and the scan carries on through it', $r['files_scanned'] . ' ' . engineLog($id));
        goneWithin(60);
    }
    if ($sec === 'leftover') {
        // The supervisor is stuck and its worker dead: reapIdle() is what is left.
        tree('/home/serv62-c', 5000, 400);
        $id = job('/home/serv62-c');
        waitFor('ready', 600);
        sh('kill -STOP $(systemctl show -p MainPID --value serverscrub-scanav)');
        sh('kill -9 ' . (int) row($id)['worker_pid']); sleep(2);
        // Past the 120 s startup grace the reaper gives every job.
        Database::query('UPDATE scan_jobs SET started_at = started_at - 300 WHERE id=?', [$id]);
        Scanner::reapStaleJobs();
        check(traces() === '', 'a stuck supervisor is stopped by the reconcile pass', traces());
        check(sh('cat /run/clamav/clamd.pid') === $pid && OwnClamd::talk(SSOCK, 'PING', 3) === 'PONG', 'shared clamd untouched');
    }
    if ($sec === 'slowdir') {
        // systemd opens a unit's stdin before it makes RuntimeDirectory=, and
        // opening a FIFO waits for a writer (held open: it may open it twice). So the unit is active and has no
        // directory for exactly as long as we like, at any load.
        $drop = '/run/systemd/system/serverscrub-scanav.service.d';
        sh("mkdir -p {$drop}; rm -f /run/serv62-fifo; mkfifo /run/serv62-fifo");
        file_put_contents("{$drop}/slow.conf", "[Service]\nStandardInput=file:/run/serv62-fifo\n");
        sh('systemctl daemon-reload');
        shell_exec('setsid sh -c \'until systemctl is-active -q serverscrub-scanav; do sleep 0.1; done; sleep 4;'
                 . ' [ -e ' . OwnClamd::runDir() . ' ] || echo late > /run/serv62-late; exec 5<>/run/serv62-fifo; sleep 300; : serv62-fifo\' >/dev/null 2>&1 &');
        $r = OwnClamd::acquire('/usr/bin/clamscan', true, '', function () { return true; });
        check(is_file('/run/serv62-late'), 'the unit was active without its directory 4 s in (else this proves nothing)');
        check($r['ok'], 'a healthy daemon whose directory is late is used', $r['reason']);
        OwnClamd::release();
        $g = goneWithin(60);
        check($g >= 0, 'and it goes when released', $g . ' s ' . traces());
        sh("pkill -f '[s]erv62-fifo'");   // on its own: the next line names it too
        sh("rm -rf {$drop} /run/serv62-fifo /run/serv62-late; systemctl daemon-reload");
    }
    if ($sec === 'failstart') {
        // A "clamd" that knows every option and exits at once.
        file_put_contents('/root/serv62-clamd', "#!/bin/sh\nexit 1\n" . file_get_contents('/usr/sbin/clamd'));
        chmod('/root/serv62-clamd', 0755);
        Database::setSetting('clamd_path', '/root/serv62-clamd');
        $t0 = microtime(true);
        $r  = OwnClamd::acquire('/usr/bin/clamscan', true, '', function () { return true; });
        $s  = round(microtime(true) - $t0, 1);
        check(!$r['ok'] && strpos($r['reason'], 'it exited while starting') === 0 && $s < 15,
              'a unit that really failed is a failed start, and soon', "{$s} s: {$r['reason']}");
        check(traces() === '', 'and nothing of it is left', traces());
        Database::setSetting('clamd_path', '');
        sh('rm -f /root/serv62-clamd');
    }
}
@unlink('/var/lib/clamav/serv62.ndb');
sh('rm -rf /home/serv62-*');
say($bad ? "{$bad} FAILED" : 'ALL PASSED');
exit($bad ? 1 : 0);
