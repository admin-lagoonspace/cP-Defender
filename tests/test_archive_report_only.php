<?php
/**
 * A whole archive is reported, never moved, for a match inside it.
 *
 * Prod, 16 Dec 2026: the daily scan quarantined cPanel backups
 * /home/<user>/backup-*.tar.gz -- a customer's whole account -- for one ClamAV
 * hit inside. The user decided on 18 Dec 2026 (SERV-56) that a hit on an
 * archive is reported only and never moved, whichever rule it is. Until
 * 4.42.3 our own rules were left out of that: a customer's backup named by one
 * of them, and the vault kit's snapshot zips (copies of the customer's site),
 * were still moved by every automatic path. A person's own Quarantine works.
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

// ── Our own rules, on every automatic path (SERV-56) ───────────────────────
$PHPSAVE = "PK\x03\x04 inert archive bytes ";
$put = function (string $f, string $name, string $sev, string $bytes) use ($job): int {
    @mkdir(dirname($f), 0755, true);
    file_put_contents($f, $bytes);
    return (int) Database::insert('threats', ['scan_job_id' => $job, 'file_path' => $f, 'threat_name' => $name, 'threat_type' => 'malware',
        'severity' => $sev, 'status' => 'active', 'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'cpanel_user' => 'acct', 'detail' => 'what the rule saw']);
};
$row = function (int $id): array { return (array) Database::fetchOne('SELECT status, action_taken, detail, quarantine_path FROM threats WHERE id=?', [$id]); };
$snap = "$home/public_html/wp-content/uploads/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f";
$archives = [
    'a cPanel account backup'      => "$home/backup-12.20.2026_03-00-00_acct.tar.gz",
    'a cPanel move file'           => "$home/cpmove-acct.tar.gz",
    'an UpdraftPlus backup'        => "$home/public_html/wp-content/updraft/backup_2026-12-20-0300_Site_0a1b2c3d4e5f-plugins.zip",
    'an All-in-One WP Migration'   => "$home/public_html/wp-content/ai1wm-backups/site-20261220.wpress",
    'an Akeeba backup'             => "$home/public_html/administrator/components/com_akeeba/backup/site.jpa",
    'a JetBackup download'         => "$home/jetbackup/download_acct_1766200000.tar.gz",
    'a JetBackup database dump'    => "$home/jetbackup/acct_wp.sql.gz",
    'a rotated backup'             => "$home/backups/site.tar.gz.1",
    'a backup set aside'           => "$home/backups/site.zip.bak",
    'an attacker kit zip'          => "$home/public_html/kit.zip",
    'the vault kit\'s snapshot'    => "$snap/full_snapshot_20261216_1a2b3c4d.zip",
];
$rules = ['SG.WP.vault_kit_snapshot' => 'high', 'SG.WP.vault_kit_file' => 'critical', 'SG.WP.webshell_kit' => 'critical',
          'SG.Learned.exact.SG.WP.webshell_kit' => 'critical', 'SG.PHP.EvalBase64' => 'critical', 'SG.Prevent.core_extra_php' => 'high'];
$bad = [];
foreach (['1', '0'] as $aq) {
    Database::setSetting('auto_quarantine', $aq);
    Database::setSetting('auto_prevent', '1');
    foreach (['delete', 'quarantine'] as $high) {
        Database::setSetting('policy_high_action', $high);
        foreach ($archives as $what => $f) {
            foreach ($rules as $name => $sev) {
                $id = $put($f, $name, $sev, $PHPSAVE . $what);
                $mode = fileperms($f);
                $r = $s->applyThreatPolicy($f, $id, $sev, $name, $job);
                clearstatcache();
                $w = $row($id);
                if (empty($r['report_only']) || !is_file($f) || fileperms($f) !== $mode || $w['status'] !== 'active'
                    || $w['action_taken'] !== Scanner::FLAGGED_ONLY || stripos((string) $w['detail'], 'Reported, not moved') === false) {
                    $bad[] = "$what by $name (auto-quarantine $aq, high: $high): " . json_encode([$r['action'] ?? null, is_file($f), $w['status'], $w['action_taken']]);
                }
                @unlink($f);
            }
        }
    }
}
t_eq([], array_slice($bad, 0, 5), 'the scans and the live monitor (apply-policy) leave every archive where it is, whichever rule hit, and say so: ' . count($bad) . ' did not');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) n FROM threats WHERE status IN ('quarantined','deleted')")['n'], 'and no row claims one was moved or deleted');

// The other automatic caller: quarantine() with a policy severity
// (CoreIntegrity's extra core files, a loader's payload beside it).
$f = "$home/public_html/wp-includes/payload.zip";
$id = $put($f, 'SG.WP.loader_payload', 'critical', $PHPSAVE);
$q = $s->quarantine($f, $id, 'critical');
t_ok(empty($q['success']) && !empty($q['report_only']) && is_file($f), 'an automatic quarantine called directly leaves it too');
t_ok(stripos((string) $row($id)['detail'], 'Reported, not moved') !== false && $row($id)['action_taken'] === Scanner::FLAGGED_ONLY, 'and its finding says so');

// A person decides: the Quarantine button of its own row still moves it.
$q = $s->quarantine($f, $id);
t_ok(!empty($q['success']) && !is_file($f) && is_file((string) $row($id)['quarantine_path']), 'the Quarantine button moves the archive, with a copy kept: ' . ($q['error'] ?? ''));
$f = "$home/public_html/kit.zip";
$id = $put($f, 'SG.WP.vault_kit_snapshot', 'high', $PHPSAVE);
$s->applyThreatPolicy($f, $id, 'high', 'SG.WP.vault_kit_snapshot', $job);
// Not as one of many: a selection skips it, and says how many were skipped.
$other = $put("$home/public_html/bad.php", 'X.Test', 'high', 'inert');
foreach (['quarantine', 'delete'] as $act) {
    $b = $s->bulkAction([$id], $act);
    t_ok(is_file($f) && [$b['ok'], $b['failed'], $b['skipped_archives']] === [0, 0, 1] && strpos((string) $b['error'], 'skipped 1 archive') !== false,
         "bulk $act of an archive alone does nothing and says one archive was skipped, not that the finding does not exist");
}
$b = $s->bulkAction([$id, $other], 'quarantine');
t_ok(is_file($f) && !is_file("$home/public_html/bad.php") && [$b['ok'], $b['failed'], $b['skipped_archives']] === [1, 0, 1], 'in a mixed selection the other file goes, the archive stays, and it is not counted as a failure');
$q = $s->quarantine($f, $id);
t_ok(!empty($q['success']) && !is_file($f), 'the same archive, reported only and skipped in bulk, still goes with its own button');

// A quick scan of a site with the kit's snapshot, a backup and a JetBackup file.
Database::setSetting('auto_quarantine', '1');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
$site = "$sb/home/quick/public_html"; $nest = "$site/wp-content/uploads/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f";
$stay = ["$nest/full_snapshot_20261216_1a2b3c4d.zip", "$sb/home/quick/backup-12.20.2026_03-00-00_quick.tar.gz", "$sb/home/quick/jetbackup/download_quick_1.tar.gz"];
foreach ($stay as $f) { @mkdir(dirname($f), 0755, true); file_put_contents($f, $PHPSAVE); }
$qj = (int) Database::insert('scan_jobs', ['scan_type' => 'quick', 'status' => 'running', 'started_at' => time(), 'scan_path' => "$sb/home/quick", 'requested_by' => '@cli']);
(new Scanner())->runPaths(["$sb/home/quick"], $qj, 'quick');
clearstatcache();
t_eq($stay, array_values(array_filter($stay, 'is_file')), 'a quick scan with auto-quarantine on moves none of them');
$got = (array) Database::fetchOne('SELECT threat_name, action_taken, detail FROM threats WHERE scan_job_id=? AND file_path LIKE ?', [$qj, "%/full_snapshot_20261216_1a2b3c4d.zip"]);
t_eq(['SG.WP.vault_kit_snapshot', Scanner::FLAGGED_ONLY], [$got['threat_name'] ?? null, $got['action_taken'] ?? null], 'and the kit\'s snapshot is found and reported, so the line above is not a scan that saw nothing');

// What is not an archive is acted on as before.
foreach (['x.php', 'shell.zip.php', 'zip', 'site.tar.gz.php'] as $n) {
    t_eq(null, Scanner::archiveLeftInPlace("$home/public_html/$n", 'SG.WP.webshell_kit'), "$n is not an archive");
}
@mkdir("$home/public_html/img", 0755, true);
file_put_contents("$home/public_html/img/logo.zip", "\n<?php echo 'inert';");
t_eq(null, Scanner::archiveLeftInPlace("$home/public_html/img/logo.zip", 'SG.WP.webshell_kit'),
     'nor is a PHP script that only has an archive\'s name: a handler line in .htaccess would run it');

$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'reportedOnly', 'js'), "'flagged: report only'", 'the panel knows a finding that was only reported');
t_contains($js, 'Reported, not moved', 'and says "Reported, not moved", not "Still on disk - no action taken"');
t_contains(t_fn_body($js, 'quarantineThreat'), "title: 'Quarantine this archive?'", 'its own button asks first: the whole archive is moved');
t_contains(t_fn_body($js, 'bulkThreatAction'), "'. Skipped ' + arch + ' archive(s)", 'the bulk message says how many archives were skipped');
t_contains((string) file_get_contents($ctx['repo'] . '/backend/api/index.php'), "\$t['archive'] = Scanner::archiveLeftInPlace(", 'the list tells the page which findings are archives');
$sc = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
t_ok(strpos($sc, 'Its own files are quarantined with a copy kept; files it changed') === false, 'the kit alert does not say every kit file was quarantined: its archives are not');
