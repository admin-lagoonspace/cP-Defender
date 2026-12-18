<?php
/**
 * The vault kit is found wherever it is put, not at fixed paths.
 *
 * Prod, 17 Dec 2026, a second site: the manifest was in var/cache/.<12
 * random>/, the backups in runtime/cache/.26inj_bak/ and
 * wp-content/uploads/.static/vendor/, the payload at cache/.sys.ttc, and the
 * pseudo_php files under .woff2/.webp/.png names in nested .<6 hex> folders.
 * Detection was tied to wp-content/uploads and .core.ttc, so none of that
 * would have been seen. Now: manifest by structure in any dot-folder, backups
 * by what the manifest names, any hidden "font" that is not one, and two or
 * more .<6 hex> folders in a row anywhere. Inert, synthetic stand-ins.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb   = str_replace('\\', '/', $ctx['sandbox']);
$site = "$sb/home/acct2/public_html";
$v    = "$site/var/cache/.k3j9x2m7q1p0";
foreach (["$v", "$site/runtime/cache/.26inj_bak/2026", "$site/wp-content/uploads/.static/vendor", "$site/cache",
          "$site/wp-content/themes/t/assets/.0f9e8d/.7c6b5a", "$site/wp-content/themes/t/assets/.abcdef", "$site/var/cache/.git", "$site/wp-includes"] as $d) {
    @mkdir($d, 0777, true);
}
file_put_contents("$site/wp-includes/version.php", "<?php\n\$wp_version = '6.4.3';\n");
$index = "<?php /* synthetic stand-in, changed index */ define('WP_USE_THEMES', true);\n";
file_put_contents("$site/index.php", $index);
$m = json_encode(['v' => 4, 'cms' => 'wordpress', 'vault_relpath' => 'var/cache/.k3j9x2m7q1p0', 'ts' => 1765929600, 'files' => [
    ['role' => 'index', 'target' => 'index.php', 'pre_md5' => str_repeat('a', 32), 'post_md5' => md5($index), 'backup_blob' => '../../runtime/cache/.26inj_bak/2026/i.bin'],
    ['role' => 'wp_lifecycle_plugin', 'target' => 'wp-settings.php', 'pre_md5' => str_repeat('b', 32), 'post_md5' => str_repeat('c', 32),
     'backup_blob' => "$site/runtime/cache/.26inj_bak/2026/s.bin"],
    ['role' => 'ttc_dashicons', 'target' => 'x', 'pre_md5' => 'x', 'post_md5' => 'y', 'backup_blob' => "$site/wp-content/uploads/.static/vendor/d.bin"],
]]);
$kit = ["$v/state.json" => $m,
        "$site/runtime/cache/.26inj_bak/2026/s.bin" => "<?php /* inert blob */\n",
        "$site/wp-content/uploads/.static/vendor/d.bin" => "<?php /* inert blob */\n",
        "$site/cache/.sys.ttc" => "synthetic payload text, not a font\n",
        "$site/wp-content/themes/t/assets/.0f9e8d/.7c6b5a/icons.woff2" => "<?php /* inert pseudo_php */\n",
        "$site/wp-content/themes/t/assets/.0f9e8d/.7c6b5a/bg.webp" => "<?php /* inert pseudo_php */\n"];
foreach ($kit as $f => $c) { file_put_contents($f, $c); }
$keep = ["$site/runtime/cache/.26inj_bak/2026/i.bin" => "a ../ backup path is never followed (and is not this one)",
         "$site/var/cache/.git/config.json" => json_encode(['files' => [['role' => 'index']]]),
         "$site/wp-content/themes/t/assets/.abcdef/logo.png" => "\x89PNG synthetic",
         "$site/wp-content/themes/t/assets/.realfont.woff2" => "wOF2 synthetic font"];
foreach ($keep as $f => $c) { file_put_contents($f, $c); }

t_eq('vault_kit_manifest', VaultKit::judge("$v/state.json")['name'] ?? null, 'a manifest under any name in any dot-folder, by structure');
t_eq('vault_kit_payload', VaultKit::judge("$site/cache/.sys.ttc")['name'] ?? null, '.sys.ttc, not only .core.ttc: any hidden font that is not one');
t_eq('vault_kit_file', VaultKit::judge("$site/wp-content/themes/t/assets/.0f9e8d/.7c6b5a/icons.woff2")['name'] ?? null, 'pseudo_php under a font name two hex dot-folders deep');
foreach ($keep as $f => $_) { t_eq(null, VaultKit::judge($f), substr($f, strlen($site)) . ': not the kit'); }

Database::setSetting('auto_quarantine', '0');
Database::setSetting('auto_prevent', '1');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
$j = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $site, 'requested_by' => '@cli']);
(new Scanner())->runPaths([$site], $j, 'full');
clearstatcache();
$rows = [];
foreach (Database::fetchAll('SELECT file_path, threat_name, action_taken FROM threats WHERE scan_job_id=?', [$j]) as $r) { $rows[$r['file_path']] = $r; }
foreach ($kit as $f => $_) {
    t_ok(strpos((string) ($rows[$f]['threat_name'] ?? ''), 'SG.WP.vault_kit_') === 0, substr($f, strlen($site)) . ': recorded as the kit');
    t_ok(!file_exists($f), substr($f, strlen($site)) . ': taken out (the backups the manifest names, wherever they are)');
}
t_eq('SG.WP.vault_kit_target', $rows["$site/index.php"]['threat_name'] ?? null, 'the changed index.php is named for review');
t_ok(is_file("$site/index.php"), 'and left in place');
foreach ($keep as $f => $_) { t_ok(is_file($f) && !isset($rows[$f]), substr($f, strlen($site)) . ': untouched'); }
t_ok(count(Database::fetchAll("SELECT id FROM threats WHERE scan_job_id=? AND status='deleted'", [$j])) === 0, 'nothing deleted: copies kept');
