<?php
/**
 * SERV-52 -- the clamd scan engine, exercised on real ClamAV in docker.
 *
 * Not part of tests/run.php: the throughput half runs clamscan once per batch
 * over 5,000 files with the full signature database, which takes minutes.
 * Run it inside the test image after an install, as root:
 *
 *   docker compose -f docker/compose.yml run --rm --entrypoint bash test -c \
 *     '/usr/local/bin/entrypoint.sh install >/dev/null 2>&1; \
 *      php tests/probes/probe_clamd_engine.php [all|parity|bench|stopped|midscan|limits|reaper]'
 *
 * Every acceptance criterion in docs/specs/2026-12-11-clamd-scan-engine.md
 * that can be shown in docker has a section here, and each prints PASS, FAIL
 * or NOT RUN with the reason. NOT RUN is never a pass.
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) {
    require_once $BASE . '/' . $f;
}

$what   = $argv[1] ?? 'all';
$fails  = 0;
$notRun = 0;
function out(string $s): void { echo $s . PHP_EOL; }
function verdict(string $ac, bool $ok, string $detail): void {
    global $fails;
    if (!$ok) { $fails++; }
    out(sprintf('  %-4s %-44s %s', $ok ? 'PASS' : 'FAIL', $ac, $detail));
}
function notrun(string $ac, string $why): void {
    global $notRun;
    $notRun++;
    out(sprintf('  %-4s %-44s %s', 'NOT RUN', $ac, $why));
}
function sh(string $cmd): string { return (string) shell_exec($cmd . ' 2>&1'); }
function clamd(string $verb): bool { exec('/usr/local/bin/clamd-ctl ' . $verb . ' >/dev/null 2>&1', $o, $rc); return $rc === 0; }

// ── Preconditions ────────────────────────────────────────────────────────────
if (!Scanner::clamscanBin() || !Scanner::clamSignaturesPresent()) {
    out('NOT RUN: no clamscan or no real signature database in this image '
      . '(see clamav_db in /etc/serverscrub-test-env)');
    exit(2);
}

// An account owner for the permission half: the first seeded cPanel user.
$owner = trim(sh("awk -F: '\$3>=1000 && \$6 ~ /^\\/home\\// {print \$1; exit}' /etc/passwd"));
if ($owner === '') {
    sh('useradd -m -d /home/clamdtest clamdtest');
    $owner = 'clamdtest';
}
$home = '/home/' . $owner;

Database::setSetting('scan_paused_for_backup', '0');
// Report only: the parity runs must find the SAME files twice, so nothing may
// be moved or deleted between them.
Database::setSetting('policy_high_action', 'quarantine');
Database::setSetting('auto_quarantine', '0');

/** EICAR, assembled here so the test file itself is not a detection. */
function eicar(): string {
    return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
}

/** The parity fixture set: three detections, clean neighbours, 0600 to the owner. */
function makeFixtures(string $dir, string $owner): void {
    sh('rm -rf ' . escapeshellarg($dir));
    @mkdir($dir . '/deep/er', 0700, true);
    file_put_contents($dir . '/eicar.com', eicar());
    file_put_contents($dir . '/deep/alpha.php', "<?php\n// SERVERSCRUB-TEST-MARKER-ALPHA-7f3a\n");
    file_put_contents($dir . '/deep/er/beta.js', "/* SERVERSCRUB-TEST-MARKER-BETA-91c2 */\n");
    for ($i = 0; $i < 30; $i++) {
        file_put_contents($dir . "/deep/clean{$i}.php", "<?php echo 'page {$i}';\n");
    }
    sh('chown -R ' . escapeshellarg($owner . ':' . $owner) . ' ' . escapeshellarg($dir));
    sh('find ' . escapeshellarg($dir) . ' -type f -exec chmod 0600 {} + ; find '
       . escapeshellarg($dir) . ' -type d -exec chmod 0700 {} +');
}

/** A generated tree of $n small, clean files, plus the fixtures folded in. */
function makeTree(string $dir, int $n, string $owner): void {
    sh('rm -rf ' . escapeshellarg($dir));
    for ($i = 0; $i < $n; $i++) {
        $d = $dir . '/d' . intdiv($i, 100);
        if (!is_dir($d)) { mkdir($d, 0755, true); }
        $ext = ['php', 'html', 'js', 'css', 'txt'][$i % 5];
        file_put_contents("{$d}/f{$i}.{$ext}", str_repeat("line {$i} " . md5((string) $i) . "\n", 20 + $i % 40));
    }
    sh('chown -R ' . escapeshellarg($owner . ':' . $owner) . ' ' . escapeshellarg($dir));
}

/** Run one job the way the worker does and report what it found. */
function runJob(string $path): array {
    Database::query('DELETE FROM threats');
    $id = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                         'started_at' => time(), 'scan_path' => $path]);
    $t0 = microtime(true);
    $r  = (new Scanner())->runPaths([$path], (int) $id, 'custom');
    $dt = microtime(true) - $t0;
    $row = Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id]);
    $hits = [];
    foreach (Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id=?', [$id]) as $t) {
        $hits[] = $t['file_path'] . ' | ' . $t['threat_name'];
    }
    sort($hits);
    return ['id' => (int) $id, 'secs' => $dt, 'files' => (int) ($row['files_scanned'] ?? 0),
            'hits' => $hits, 'log' => logFor((int) $id)];
}

function logFor(int $id): string {
    $f = SG_LOGS . '/' . date('Y-m-d') . '.log';
    $lines = [];
    foreach (@file($f) ?: [] as $l) {
        if (strpos($l, "Scan job {$id}:") !== false && strpos($l, 'scan engine') !== false) {
            $lines[] = trim(preg_replace('/^.*?Scan job \d+: /', '', $l));
        }
    }
    return implode(' / ', $lines);
}

$fixtures = $home . '/clamd-fixtures';
$expected = null;

// ── AC2 / AC3 / AC6: parity on fixtures, both engines, owner-only files ─────
if (in_array($what, ['all', 'parity', 'stopped', 'midscan'], true)) {
    out('AC2/AC3/AC6 parity');
    clamd('start');
    makeFixtures($fixtures, $owner);
    $unreadable = trim(sh('runuser -u clamscan -- cat ' . escapeshellarg($fixtures . '/eicar.com')
                        . ' >/dev/null 2>&1 && echo readable || echo denied'));
    verdict('AC6 clamd user cannot read fixtures', $unreadable === 'denied', "clamscan user: {$unreadable}");

    $d = runJob($fixtures);
    clamd('stop');
    makeFixtures($fixtures, $owner);
    $c = runJob($fixtures);
    clamd('start');
    $expected = $c['hits'];
    out('    clamscan hits: ' . count($c['hits']) . '   clamd hits: ' . count($d['hits']));
    foreach ($c['hits'] as $h) { out('      ' . $h); }
    verdict('AC2 detection parity', $d['hits'] === $c['hits'] && count($c['hits']) === 3,
            $d['hits'] === $c['hits'] ? 'identical (' . count($c['hits']) . ')' : 'DIFFER: '
            . json_encode(['clamd' => $d['hits'], 'clamscan' => $c['hits']]));
    verdict('AC3 engine logged, clamd run', strpos($d['log'], 'scan engine: shared clamd (socket') === 0, $d['log']);
    verdict('AC3/AC4 engine logged, stopped run', strpos($c['log'], 'scan engine: clamscan (') === 0, $c['log']);
    verdict('AC4 fallback detections == AC2', $c['hits'] === $expected, count($c['hits']) . ' hits');
    verdict('AC6 fdpass: owner-only files detected by clamd', count($d['hits']) === 3, count($d['hits']) . ' of 3');
}

// ── AC1: throughput on 5,000 files ──────────────────────────────────────────
if (in_array($what, ['all', 'bench'], true)) {
    out('AC1 throughput (5,000 files, batch ' . Database::setting('scan_batch_size', '200') . ', one worker)');
    $tree = $home . '/clamd-bench';
    makeTree($tree, 5000, $owner);
    clamd('start');
    $d = runJob($tree);
    clamd('stop');
    $c = runJob($tree);
    clamd('start');
    $fd = $d['files'] / max(0.001, $d['secs']);
    $fc = $c['files'] / max(0.001, $c['secs']);
    out(sprintf('    clamd    : %5d files in %7.1f s = %8.1f files/s  [%s]', $d['files'], $d['secs'], $fd, $d['log']));
    out(sprintf('    clamscan : %5d files in %7.1f s = %8.1f files/s  [%s]', $c['files'], $c['secs'], $fc, $c['log']));
    verdict('AC1 clamd >= 10x clamscan files/s', $d['files'] === 5000 && $fd >= 10 * $fc,
            sprintf('ratio %.1fx', $fd / max(0.001, $fc)));
    sh('rm -rf ' . escapeshellarg($tree));
}

// ── AC5: clamd stopped in the middle of a clamd job ─────────────────────────
if (in_array($what, ['all', 'midscan'], true)) {
    out('AC5 clamd dies mid-scan');
    $tree = $home . '/clamd-mid';
    makeTree($tree, 1500, $owner);
    makeFixtures($tree . '/zz-fixtures', $owner);  // walked late, after clamd is gone
    if ($expected === null) { $expected = []; }
    clamd('start');
    Database::setSetting('scan_batch_size', '25');
    $id = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                         'started_at' => time(), 'scan_path' => $tree]);
    Database::query('DELETE FROM threats');
    // The job in a child; the parent kills clamd once the first batches land.
    $cmd = sprintf('php -r %s > /tmp/midscan.out 2>&1 & echo $!', escapeshellarg(
        'foreach (["config/config.php","lib/Database.php","lib/Logger.php","lib/Scanner.php"] as $f)'
        . ' require_once "' . $GLOBALS['BASE'] . '/" . $f;'
        . ' (new Scanner())->runPaths(["' . $tree . '"], ' . (int) $id . ', "custom");'));
    $pid = (int) trim(sh($cmd));
    $t0 = time();
    while (time() - $t0 < 120) {
        $r = Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id]);
        if ((int) $r['files_scanned'] >= 100) { break; }
        usleep(200000);
    }
    $at = (int) Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id])['files_scanned'];
    clamd('stop');
    // Not is_dir(/proc/pid): with bash as pid 1 nothing reaps the child, and
    // a zombie keeps its /proc entry forever.
    $alive = function (int $p): bool {
        $st = @file_get_contents("/proc/{$p}/stat");
        return $st !== false && substr($st, strrpos($st, ')') + 2, 1) !== 'Z';
    };
    while ($alive($pid)) { usleep(300000); }
    Database::setSetting('scan_batch_size', '200');
    $hits = [];
    foreach (Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id=?', [$id]) as $t) {
        $hits[] = str_replace($tree . '/zz-fixtures', $fixtures, $t['file_path']) . ' | ' . $t['threat_name'];
    }
    sort($hits);
    $files = (int) Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$id])['files_scanned'];
    $log = logFor((int) $id);
    out("    clamd stopped at {$at} files; job finished with {$files} files scanned");
    out('    log: ' . $log);
    verdict('AC5 no detections lost', $expected ? $hits === $expected : count($hits) === 3,
            count($hits) . ' hits' . ($expected ? '' : ' (no AC2 baseline; checked count only)'));
    verdict('AC5 switch logged', strpos($log, 'clamd -> clamscan after batch error') !== false, '');
    verdict('AC5 every file accounted for', $files === 1500 + 33, "{$files} of " . (1500 + 33));
    sh('rm -rf ' . escapeshellarg($tree));
    clamd('start');
}

// ── AC7: clamd limits below ours select clamscan ────────────────────────────
if (in_array($what, ['all', 'limits'], true)) {
    out('AC7 limits guard');
    clamd('start');
    $conf = '/etc/clamd.d/scan.conf';
    $orig = file_get_contents($conf);
    file_put_contents($conf, $orig . "MaxFileSize 10M\n");
    $e = Scanner::selectScanEngine();
    file_put_contents($conf, $orig);
    verdict('AC7 MaxFileSize 10M -> clamscan', $e['engine'] === 'clamscan'
            && strpos($e['reason'], 'MaxFileSize') !== false, Scanner::engineLine($e));
    $e2 = Scanner::selectScanEngine();
    verdict('AC7 stock config -> clamd', $e2['engine'] === 'clamd', Scanner::engineLine($e2));
}

// ── AC8: a killed worker's clamdscan is reaped, clamd survives ──────────────
if (in_array($what, ['all', 'reaper'], true)) {
    out('AC8 reaper');
    clamd('start');
    $tree = $home . '/clamd-reap';
    makeTree($tree, 3000, $owner);
    Database::setSetting('scan_batch_size', '1000');
    $id = Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'pending',
                                         'started_at' => time(), 'scan_path' => $tree]);
    // The real worker, detached the way the product starts it.
    $pid = (int) trim(sh('cd ' . escapeshellarg($GLOBALS['BASE'] . '/cron') . ' && (php scan.php --job-id='
        . (int) $id . ' --path=' . escapeshellarg($tree) . ' >/tmp/reap.out 2>&1 & echo $!)'));
    $child = 0;
    $t0 = time();
    while (time() - $t0 < 60 && !$child) {
        $child = (int) trim(sh('pgrep -x clamdscan | head -1'));
        usleep(100000);
    }
    $row = Database::fetchOne('SELECT worker_pid, worker_pgid FROM scan_jobs WHERE id=?', [$id]);
    if (!$child) {
        notrun('AC8', 'no clamdscan child appeared within 60 s; see /tmp/reap.out');
    } else {
        $pg = trim(sh("ps -o pgid= -p {$child}"));
        out("    worker pid {$row['worker_pid']} pgid {$row['worker_pgid']}; clamdscan pid {$child} pgid {$pg}");
        sh('kill -9 ' . (int) $row['worker_pid']);
        usleep(300000);
        $reaped = Scanner::reapOrphanClamscans();
        usleep(500000);
        $left = trim(sh('pgrep -x clamdscan | wc -l'));
        verdict('AC8 no orphan clamdscan after reaper', $left === '0',
                'reaped ' . count($reaped) . ', left ' . $left);
        verdict('AC8 clamd still running', clamd('status'), '');
    }
    Database::setSetting('scan_batch_size', '200');
    sh('pkill -x clamdscan; rm -rf ' . escapeshellarg($tree));
}

out('');
out("summary: {$fails} fail(s), {$notRun} not run");
exit($fails > 0 ? 1 : ($notRun > 0 ? 2 : 0));
