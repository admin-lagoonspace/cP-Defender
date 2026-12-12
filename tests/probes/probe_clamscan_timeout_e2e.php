<?php
/**
 * SERV-52 round 2 (Shakaal) -- an abandoned clamscan batch, end to end
 * through cron/scan.php: final status, stop_reason, files_scanned, and what
 * the dashboard/API read. clamd stopped; clamscan replaced by a stub that
 * hangs. Docker only:
 *   docker compose -f docker/compose.yml run --rm --entrypoint bash test -c \
 *     '/usr/local/bin/entrypoint.sh install >/dev/null 2>&1; php tests/probes/probe_clamscan_timeout_e2e.php'
 */
$BASE = '/usr/local/serverscrub/backend';
foreach (['config/config.php', 'lib/Database.php', 'lib/Logger.php', 'lib/Scanner.php'] as $f) {
    require_once $BASE . '/' . $f;
}
function sh(string $c): string { return (string) shell_exec($c . ' 2>&1'); }
exec('/usr/local/bin/clamd-ctl stop >/dev/null 2>&1');
$owner = trim(sh("awk -F: '\$3>=1000 && \$6 ~ /^\\/home\\// {print \$1; exit}' /etc/passwd"));
$d = "/home/$owner/to";
sh("rm -rf $d"); mkdir($d, 0755, true);
for ($i = 0; $i < 30; $i++) { file_put_contents("$d/f$i.php", "<?php echo $i;"); }
sh("chown -R $owner:$owner $d");
file_put_contents('/tmp/hang-clamscan', "#!/bin/sh\nsleep 600\n"); chmod('/tmp/hang-clamscan', 0755);
Database::setSetting('scan_paused_for_backup', '0');
Database::setSetting('clamscan_path', '/tmp/hang-clamscan');
Database::setSetting('scan_batch_timeout', '60');
Database::setSetting('scan_batch_size', '200');
foreach (['custom', 'full'] as $type) {
    $id = (int) Database::insert('scan_jobs', ['scan_type' => $type, 'status' => 'pending',
                                             'started_at' => time(), 'scan_path' => $d]);
    $t0 = time();
    sh('cd ' . escapeshellarg($BASE . '/cron') . " && php scan.php --job-id=$id --path=" . escapeshellarg($d));
    $r = Database::fetchOne('SELECT status, files_scanned, threats_found, stop_reason FROM scan_jobs WHERE id=?', [$id]);
    echo "$type job $id (" . (time() - $t0) . "s): " . json_encode($r) . PHP_EOL;
}
Database::setSetting('clamscan_path', '');
Database::setSetting('scan_batch_timeout', '600');
// What the dashboard's "files scanned" and protection inputs read now.
$done = Database::fetchOne("SELECT id FROM scan_jobs WHERE status='done' ORDER BY id DESC LIMIT 1");
echo 'latest done job (dashboard files-scanned source): ' . json_encode($done) . PHP_EOL;
sh("rm -rf $d /tmp/hang-clamscan");
exec('/usr/local/bin/clamd-ctl start >/dev/null 2>&1');
