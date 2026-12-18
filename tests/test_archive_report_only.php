<?php
/**
 * A whole archive is reported, never moved, for a match inside it.
 *
 * Prod, 16 Dec 2026: the daily scan quarantined cPanel backups
 * /home/<user>/backup-*.tar.gz -- a customer's whole account -- for one ClamAV
 * hit inside. An engine's finding on an archive is now report only, with why;
 * our own rules that judge an archive by what it is (the vault kit's
 * snapshot zips) still act.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = $ctx['sandbox'];
Database::setSetting('quarantine_dir', "$sb/q-store");
Database::setSetting('auto_quarantine', '1');
$home = "$sb/home/acct"; @mkdir("$home/public_html/wp-content/uploads", 0755, true);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$s = new Scanner();
foreach (["$home/backup-12.15.2026_03-00-00_acct.tar.gz", "$home/public_html/wp-content/uploads/site.zip", "$home/softaculous_backups/wp.17.tar"] as $f) {
    @mkdir(dirname($f), 0755, true);
    file_put_contents($f, str_repeat('inert archive bytes ', 50));
    $id = (int) Database::insert('threats', ['scan_job_id' => $job, 'file_path' => $f, 'threat_name' => '{HEX}php.cmdshell.generic.UNOFFICIAL',
        'threat_type' => 'malware', 'severity' => 'critical', 'status' => 'active', 'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'cpanel_user' => 'acct']);
    $r = $s->applyThreatPolicy($f, $id, 'critical', '{HEX}php.cmdshell.generic.UNOFFICIAL', $job);
    t_ok(!empty($r['report_only']) && is_file($f), basename($f) . ': reported, and the archive is still where it was');
    $row = Database::fetchOne('SELECT status, action_taken, detail FROM threats WHERE id=?', [$id]);
    t_eq([Scanner::FLAGGED_ONLY, 'active'], [$row['action_taken'], $row['status']], basename($f) . ': the finding stays open for a person, marked report only');
    t_ok(strpos((string) $row['detail'], 'not moved') !== false, basename($f) . ': and says why it was not moved');
}
t_eq(null, Scanner::archiveLeftInPlace("$home/x.php", '{HEX}php.cmdshell.generic.UNOFFICIAL'), 'a script is acted on as before');
t_eq(null, Scanner::archiveLeftInPlace("$home/public_html/wp-content/uploads/.cache/assets/a/full_snapshot_2026_ab12cd.zip", 'SG.WP.vault_kit_snapshot'),
     'our own rule that judges an archive by what it is still acts (vault kit snapshots)');
