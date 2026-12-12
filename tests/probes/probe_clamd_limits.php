<?php
/**
 * SERV-52 round 2 (Shakaal) -- clamd vs clamscan parity INSIDE archives.
 * The 50M pre-filter in scanBatchDaemon() only sees the outer file; ClamAV's
 * MaxFileSize also applies to archive members, and MaxScanSize to the total
 * extracted. clamd's compiled defaults (100M / 400M) exceed clamscan's flags
 * (50M / 200M). Docker only:
 *   docker compose -f docker/compose.yml run --rm --entrypoint bash test -c \
 *     '/usr/local/bin/entrypoint.sh install >/dev/null 2>&1; php tests/probes/probe_clamd_limits.php'
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) {
    require_once $BASE . '/' . $f;
}
function sh(string $c): string { return (string) shell_exec($c . ' 2>&1'); }
function clamd(string $v): void { exec('/usr/local/bin/clamd-ctl ' . $v . ' >/dev/null 2>&1'); }
$owner = trim(sh("awk -F: '\$3>=1000 && \$6 ~ /^\\/home\\// {print \$1; exit}' /etc/passwd"));
if ($owner === '') { sh('useradd -m -d /home/clamdtest clamdtest'); $owner = 'clamdtest'; }
Database::setSetting('scan_paused_for_backup', '0');
Database::setSetting('auto_quarantine', '0');
$d = "/home/$owner/lim";
sh("rm -rf $d"); mkdir($d, 0700, true);
$M = 'SERVERSCRUB-TEST-MARKER-ALPHA-7f3a';
// member60: one 60 MB member (> clamscan 50M, < clamd 100M), marker at its end.
// scan225: five 45 MB members (each < 50M, total 225M > clamscan 200M), marker in the last.
sh("cd $d && python3 -c \"
import zipfile
m=b'$M'
z=zipfile.ZipFile('member60.zip','w',zipfile.ZIP_DEFLATED); z.writestr('big.bin', b'\\0'*(60*1048576)+b'/* '+m+b' */\\n'); z.close()
z=zipfile.ZipFile('scan225.zip','w',zipfile.ZIP_DEFLATED)
for i in range(5): z.writestr('p%d.bin'%i, b'\\0'*(45*1048576)+(b'/* '+m+b' */\\n' if i==4 else b''))
z.close()\"");
sh("chown -R $owner:$owner $d; ls -la $d | tail -2");
echo trim(sh("ls -l $d")), PHP_EOL;
$run = function () use ($d): array {
    Database::query('DELETE FROM threats');
    $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running',
                                             'started_at' => time(), 'scan_path' => $d]);
    (new Scanner())->runPaths([$d], $id, 'custom');
    $h = array_map(function ($r) { return basename($r['file_path']) . '|' . $r['threat_name']; },
        Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id=?', [$id]));
    sort($h); return $h;
};
clamd('start'); $a = $run();
clamd('stop');  $b = $run();
clamd('start');
echo 'clamd:    ', json_encode($a), PHP_EOL, 'clamscan: ', json_encode($b), PHP_EOL;
echo 'raw clamscan: ', trim(sh("clamscan --infected --no-summary --max-filesize=50M --max-scansize=200M $d/*.zip; echo rc=\$?")), PHP_EOL;
echo 'raw clamdscan: ', trim(sh("clamdscan --config-file=/etc/clamd.d/scan.conf --fdpass --infected --no-summary $d/*.zip; echo rc=\$?")), PHP_EOL;
echo 'LIMITS PARITY ', ($a === $b ? 'IDENTICAL' : 'DIFFERENT'), PHP_EOL;
sh("rm -rf $d");
