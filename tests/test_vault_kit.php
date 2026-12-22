<?php
/**
 * The "vault" attack kit in WordPress uploads is found and quarantined, all of it.
 *
 * Prod, 16 Dec 2026, one WordPress site: wp-content/uploads/.<random>/ held
 * manifest_latest.json (v, cms, vault_relpath, vault_abs, ts, ts_close,
 * files[] with role index|ttc_dashicons|pseudo_php|wp_lifecycle_load|
 * wp_lifecycle_plugin, target, pre_md5, post_md5, backup_blob), history/,
 * LATEST and read-only (0444) PHP blobs named .jpeg/.old/.dat. The payload was
 * uploads/.static/fonts/.core.ttc (text, not a font), the snapshots
 * uploads/.cache/assets/.<hex>/.<hex>/.<hex>/.<hex>/{pre_sed,post_sed,
 * full_snapshot}_<date>_<hash>.zip. The scanner's walk reads none of those
 * names (.json, .zip, .ttc), so nothing was reported. Synthetic, inert
 * stand-ins here: the kit's own bytes never left prod.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb   = str_replace('\\', '/', $ctx['sandbox']);
$site = "$sb/home/acct/public_html";
$up   = "$site/wp-content/uploads";
$v    = "$up/.q7w3e9";
foreach (["$v/history", "$up/.static/fonts", "$up/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f", "$up/.cache/assets/.a1b2c3/x",
          "$up/.wellknown", "$up/2026/12", "$site/wp-includes"] as $d) { @mkdir($d, 0777, true); }
file_put_contents("$site/wp-includes/version.php", "<?php\n\$wp_version = '6.4.3';\n");
$index = "<?php /* synthetic stand-in for the kit's changed index.php */ define('WP_USE_THEMES', true);\n";
file_put_contents("$site/index.php", $index);
file_put_contents("$site/wp-load.php", "<?php /* untouched */\n");
$manifest = json_encode(['v' => 3, 'cms' => 'wordpress', 'vault_relpath' => 'wp-content/uploads/.q7w3e9', 'vault_abs' => $v,
    'ts' => 1765843200, 'ts_close' => 1765843260, 'files' => [
        ['role' => 'index', 'target' => 'index.php', 'pre_md5' => str_repeat('a', 32), 'post_md5' => md5($index), 'backup_blob' => 'b1.jpeg'],
        ['role' => 'wp_lifecycle_load', 'target' => 'wp-load.php', 'pre_md5' => str_repeat('b', 32), 'post_md5' => str_repeat('c', 32), 'backup_blob' => 'b2.old'],
        ['role' => 'pseudo_php', 'target' => '../../etc/passwd', 'pre_md5' => 'x', 'post_md5' => md5(''), 'backup_blob' => 'b3.dat'],
    ]]);
$kit = ["$v/manifest_latest.json" => $manifest, "$v/LATEST" => "1765843260\n", "$v/history/1765843200.json" => $manifest,
        "$v/b1.jpeg" => "<?php /* inert blob */ ?>\n", "$v/b2.old" => "<?php /* inert blob */ ?>\n", "$v/b3.dat" => "<?php /* inert blob */ ?>\n",
        "$up/.static/fonts/.core.ttc" => "synthetic payload text, not a font\n",
        "$up/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f/pre_sed_20261216_9f8e7d6c.zip" => "PK\x03\x04 synthetic",
        "$up/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f/full_snapshot_20261216_1a2b3c4d.zip" => "PK\x03\x04 synthetic"];
foreach ($kit as $f => $c) { file_put_contents($f, $c); }
foreach (["$v/b1.jpeg", "$v/b2.old", "$v/b3.dat"] as $f) { chmod($f, 0444); }
// Look-alikes that must stay.
$keep = ["$up/.wellknown/manifest_latest.json" => json_encode(['name' => 'a plugin', 'files' => [['path' => 'a.css', 'md5' => 'x']]]),
         "$up/.static/fonts/real.ttc" => "ttcf\x00\x01\x00\x00 synthetic font",
         "$up/.cache/assets/.a1b2c3/x/pre_sed_20261216_9f8e7d6c.zip" => "PK\x03\x04 one level only",
         "$up/2026/12/photo.jpeg" => "\xFF\xD8\xFF\xE0 synthetic jpeg"];
foreach ($keep as $f => $c) { file_put_contents($f, $c); }

// Judged one file at a time (the monitor's view).
$want = ["$v/manifest_latest.json" => 'vault_kit_manifest', "$v/LATEST" => 'vault_kit_file', "$v/history/1765843200.json" => 'vault_kit_manifest',
         "$v/b1.jpeg" => 'vault_kit_file', "$v/b3.dat" => 'vault_kit_file', "$up/.static/fonts/.core.ttc" => 'vault_kit_payload',
         "$up/.cache/assets/.a1b2c3/.d4e5f6/.0a1b2c/.3d4e5f/pre_sed_20261216_9f8e7d6c.zip" => 'vault_kit_snapshot'];
foreach ($want as $f => $n) { t_eq($n, VaultKit::judge($f)['name'] ?? null, basename($f) . ': recognised as part of the kit'); }
foreach ($keep as $f => $c) { t_eq(null, VaultKit::judge($f), basename(dirname($f)) . '/' . basename($f) . ': a look-alike is not the kit'); }

// The whole folder, as the scanner finds it.
$found = [];
foreach (VaultKit::find($up) as $x) { $found[$x['file']] = $x['name']; }
t_eq(count($kit), count(array_filter($found, function ($n) { return $n !== 'vault_kit_target'; })), 'every kit file is found from the uploads folder: ' . count($kit));
t_eq('vault_kit_target', $found["$site/index.php"] ?? null, 'the site file the kit changed, still with its post_md5, is named');
t_ok(!isset($found["$site/wp-load.php"]), 'a listed file that no longer has the kit\'s checksum is not');
t_ok(!isset($found['/etc/passwd']) && count(array_filter(array_keys($found), function ($f) use ($site) { return strpos($f, $site) !== 0; })) === 0,
     'a target outside the site (../) is never looked at');

// End to end: the scan of the site quarantines the kit (copy kept) and leaves the site's own files.
// Its snapshot zips are archives: reported, never moved (the user, 18 Dec 2026, SERV-56).
$isZip = function (string $f): bool { return substr($f, -4) === '.zip'; };
Database::setSetting('auto_quarantine', '0');
Database::setSetting('auto_prevent', '1');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
$j = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $site, 'requested_by' => '@cli']);
(new Scanner())->runPaths([$site], $j, 'full');
clearstatcache();
$rows = [];
foreach (Database::fetchAll('SELECT file_path, threat_name, status, action_taken FROM threats WHERE scan_job_id=?', [$j]) as $r) { $rows[$r['file_path']] = $r; }
foreach ($kit as $f => $c) {
    t_eq('SG.WP.' . ($want[$f] ?? (strpos($f, 'snapshot') !== false ? 'vault_kit_snapshot' : 'vault_kit_file')), $rows[$f]['threat_name'] ?? null, basename($f) . ': recorded by the scan');
    if ($isZip($f)) {
        t_ok(is_file($f) && $rows[$f]['status'] === 'active' && $rows[$f]['action_taken'] === Scanner::FLAGGED_ONLY, basename($f) . ': an archive, reported and not moved');
        continue;
    }
    t_ok(!file_exists($f), basename($f) . ': taken out of the site (auto-quarantine is off; the kit is a reinfection indicator)');
}
$n = (int) Database::fetchOne('SELECT COUNT(*) n FROM threats WHERE scan_job_id=? AND file_path LIKE ?', [$j, "$up/%"])['n'];
t_eq(count($kit), $n, 'one finding per kit file: the walk does not report them a second time under another rule');
$q = Database::fetchAll("SELECT quarantine_path FROM threats WHERE scan_job_id=? AND status='quarantined' AND file_path LIKE ?", [$j, "$up/%"]);
t_eq(count($kit) - count(array_filter(array_keys($kit), $isZip)), count(array_filter($q, function ($r) { return is_file((string) $r['quarantine_path']); })), 'each one that is not an archive quarantined with a copy kept, never deleted');
t_eq($index, (string) @file_get_contents("$site/index.php"), 'the changed index.php is left in place for a person');
t_eq('SG.WP.vault_kit_target', $rows["$site/index.php"]['threat_name'] ?? null, 'and reported, with the kit named');
foreach ($keep as $f => $c) { t_eq($c, (string) @file_get_contents($f), basename($f) . ': the look-alike is untouched'); }

$sc = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
t_contains(t_fn_body($sc, 'getPhpFiles', 'php'), '$this->vaultSeen(', 'the pattern walk looks for the kit in every uploads folder it passes');
foreach (['vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot'] as $r) {
    t_ok(in_array($r, Heuristics::NEVER_LEARN, true), "$r is never learned from: a snapshot is a copy of the customer's site");
}
