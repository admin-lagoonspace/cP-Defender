<?php
/**
 * WordPress core integrity with automatic restore (SERV-45 R3, R2.5).
 *
 * In December 2026 the attacker overwrote a site's root index.php and set it
 * to 0444 so it could not be put back, and dropped extra PHP in wp-includes.
 * Nothing in the product compared core against what WordPress ships: a
 * search of backend/ for checksum and api.wordpress.org found only package-
 * manager checks. Now the daily run verifies each install against the
 * checksums for its OWN version and locale and restores from the official zip
 * of that version -- and refuses, loudly, in every case where restoring could
 * be worse than the attack: mid-update, more than 50 differences, no
 * checksums, another locale's checksums, a pre-release.
 *
 * wordpress.org is replaced by a local fixture directory (SG_WPORG_API /
 * SG_WPORG_DL as file:// URLs, which fetch() accepts only from the
 * environment); the real API is exercised in docker.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/CoreIntegrity.php';

$S = str_replace('\\', '/', $ctx['sandbox']);
$ORG = $S . '/wporg';
putenv('SG_WPORG_API=file://' . $ORG . '/api');
putenv('SG_WPORG_DL=file://' . $ORG . '/dl');
putenv('SG_CORE_CACHE=' . $S . '/core-cache');
putenv('SG_CORE_MIN_FREE=1');
// The releases below are made up, so the product's own list of real ones must
// not answer for them (SERV-84): here it is empty.
file_put_contents($S . '/releases.json', json_encode(['v' => [], 's' => [], 'f' => new stdClass()]));
putenv('SG_CORE_RELEASES=' . $S . '/releases.json');

// A miniature WordPress: what the checksums cover, and a zip of it.
$core = [
    'index.php'                     => "<?php\n// core index\ndefine('WP_USE_THEMES', true);\nrequire __DIR__ . '/wp-blog-header.php';\n",
    'wp-load.php'                   => "<?php\n// core wp-load\n",
    'wp-blog-header.php'            => "<?php\n// core blog header\n",
    'wp-settings.php'               => "<?php\n// core settings\n",
    'wp-admin/index.php'            => "<?php\n// admin index\n",
    'wp-admin/edit.php'             => "<?php\n// admin edit\n",
    'wp-includes/load.php'          => "<?php\n// includes load\n",
    'wp-includes/blocks/index.php'  => "<?php\n// blocks index\n",
    'wp-includes/js/x.js'           => "// js\n",
    'wp-content/index.php'          => "<?php\n// Silence is golden.\n",
];
$mk = function (string $v, string $locale) use ($core, $ORG) {
    $files = $core;
    $files['wp-includes/version.php'] = "<?php\n\$wp_version = '$v';\n"
        . ($locale !== 'en_US' ? "\$wp_local_package = '$locale';\n" : '');
    $sums = [];
    foreach ($files as $rel => $c) { $sums[$rel] = md5($c); }
    @mkdir($ORG . '/api/core/checksums/1.0', 0777, true);
    file_put_contents($ORG . "/api/core/checksums/1.0/$v-$locale.json", json_encode(['checksums' => $sums]));
    $dir = $ORG . '/dl/release' . ($locale === 'en_US' ? '' : '/' . $locale);
    @mkdir($dir, 0777, true);
    $z = new ZipArchive();
    $z->open("$dir/wordpress-$v.zip", ZipArchive::CREATE | ZipArchive::OVERWRITE);
    foreach ($files as $rel => $c) { $z->addFromString('wordpress/' . $rel, $c); }
    $z->close();
    return $files;
};
$install = function (string $name, array $files) use ($S): string {
    $root = $S . '/chome/acct/' . $name;
    foreach ($files as $rel => $c) {
        @mkdir(dirname($root . '/' . $rel), 0777, true);
        file_put_contents($root . '/' . $rel, $c);
        touch($root . '/' . $rel, time() - 7200);   // not "just updated"
    }
    @mkdir($root . '/wp-content/upgrade', 0777, true);
    file_put_contents($root . '/wp-config.php', "<?php\ndefine('DB_NAME','x');\nrequire_once ABSPATH . 'wp-settings.php';\n");
    file_put_contents($root . '/wp-content/plugins-note.txt', 'customer content');
    return $root;
};
$dirHash = function (string $d): string {
    $h = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) { if ($f->isFile()) { $h[] = str_replace('\\', '/', $f->getPathname()) . '=' . md5_file($f->getPathname()); } }
    sort($h);
    return md5(implode("\n", $h));
};
$acts = function (string $path): array { return Database::fetchAll('SELECT * FROM prevent_actions WHERE path=? ORDER BY id', [$path]); };

// Releases newer than our own list (SERV-84): there are none.
@mkdir($ORG . '/api/core/stable-check/1.0', 0777, true);
file_put_contents($ORG . '/api/core/stable-check/1.0/index.json', json_encode(['6.4.3' => 'latest']));
// Two minutes on: a file changed this second may be half written and waits a minute (SERV-84).
$check = function (string $root): array { return CoreIntegrity::checkInstall($root, null, time() + 120); };

$en = $mk('6.4.3', 'en_US');
$de = $mk('6.4.3', 'de_DE');
$mk('6.3.5', 'en_US');
$old = $core; $old['wp-includes/version.php'] = "<?php\n\$wp_version = '6.3.5';\n";

// ── 1. A compromised install: changed files, a 0444 index, extra PHP ─────────
foreach (['current' => $en, 'older' => $old, 'locale' => $de] as $label => $files) {
    $root = $install("site-$label", $files);
    $ix = $root . '/index.php';
    file_put_contents($ix, "<?php /* INERT: overwritten root index */\n");
    @chmod($ix, 0444);
    file_put_contents($root . '/wp-includes/blocks/index.php', "<?php /* INERT: changed */\n");
    file_put_contents($root . '/wp-includes/x.php', t_inert_payload('extra PHP in wp-includes'));
    file_put_contents($root . '/wp-admin/.htaccess', "AuthType Basic\nRequire valid-user\n");
    unlink($root . '/wp-admin/edit.php');
    $wc = $dirHash($root . '/wp-content');
    $cfg = md5_file($root . '/wp-config.php');

    $r = $check($root);
    t_eq('repaired', $r['state'], "$label: the install is repaired: " . $r['detail']);
    t_eq(md5($files['index.php']), md5_file($ix), "$label: the 0444 root index.php is back to the official bytes");
    if (DIRECTORY_SEPARATOR === '/') { t_eq(0644, fileperms($ix) & 0777, "$label: and mode 0644 (R2 b)"); }
    t_eq(md5($files['wp-includes/blocks/index.php']), md5_file($root . '/wp-includes/blocks/index.php'),
         "$label: wp-includes/blocks/index.php matches its checksum again");
    t_ok(!file_exists($root . '/wp-includes/x.php'), "$label: the extra PHP in wp-includes is quarantined (R3.5)");
    t_ok(is_file($root . '/wp-admin/.htaccess'), "$label: wp-admin/.htaccess (Directory Privacy) is left: extra non-PHP is report only");
    t_ok(!file_exists($root . '/wp-admin/edit.php'), "$label: a missing core file is NOT recreated (R3.4)");
    t_ok(in_array('wp-admin/edit.php', $r['missing'], true), "$label: it is reported as missing");
    t_eq($wc, $dirHash($root . '/wp-content'), "$label: nothing under wp-content/ changed");
    t_eq($cfg, md5_file($root . '/wp-config.php'), "$label: wp-config.php did not change");

    $a = array_values(array_filter($acts($ix), function ($x) { return $x['kind'] === 'core_restore'; }));
    t_eq('done', $a[0]['status'] ?? null, "$label: the restore is one prevent_actions row");
    $u = Prevent::undo((int) ($a[0]['id'] ?? 0), 'test');
    t_ok(!empty($u['success']), "$label: and Undo puts the previous file back: " . ($u['error'] ?? ''));
    t_eq(md5("<?php /* INERT: overwritten root index */\n"), md5_file($ix), "$label: with its bytes");
}

// ── 2. Safety: each of these restores nothing ────────────────────────────────
$root = $install('maint', $en);
file_put_contents($root . '/index.php', "<?php /* changed */\n");
file_put_contents($root . '/.maintenance', "<?php \$upgrading = time();\n");
// SERV-84 replaced R3.6 ("skip an install that is being updated"): anybody could
// leave such a sign and switch repair off. Files of another release are told by
// their content, see test_serv84_core_updates.php.
t_eq('repaired', $check($root)['state'], '.maintenance present: a file no release has is repaired all the same');
t_eq(md5($en['index.php']), md5_file($root . '/index.php'), 'with the official bytes');
unlink($root . '/.maintenance');

$big = $en;
for ($i = 0; $i < 60; $i++) { $big["wp-includes/f$i.php"] = "<?php // $i\n"; }
$sums = [];
foreach ($big as $rel => $c) { $sums[$rel] = md5($c); }
file_put_contents($ORG . '/api/core/checksums/1.0/6.4.9-en_US.json', json_encode(['checksums' => $sums]));
$big['wp-includes/version.php'] = "<?php\n\$wp_version = '6.4.9';\n";
$sums['wp-includes/version.php'] = md5($big['wp-includes/version.php']);
file_put_contents($ORG . '/api/core/checksums/1.0/6.4.9-en_US.json', json_encode(['checksums' => $sums]));
$root = $install('sixty', $big);
for ($i = 0; $i < 60; $i++) { file_put_contents($root . "/wp-includes/f$i.php", "<?php // changed $i\n"); }
$r = $check($root);
t_eq('too_many', $r['state'], '60 differing files: nothing restored (R3.7)');
t_eq("<?php // changed 0\n", file_get_contents($root . '/wp-includes/f0.php'), 'not even one');
t_ok((bool) Database::fetchOne("SELECT id FROM security_events WHERE severity='critical' AND description LIKE ?", ['%core differs in 60 files%']),
     'and a critical event says why: likely a version or locale mismatch');

$fr = $en; $fr['wp-includes/version.php'] = "<?php\n\$wp_version = '6.4.3';\n\$wp_local_package = 'fr_FR';\n";
$root = $install('nolocale', $fr);
file_put_contents($root . '/index.php', "<?php /* changed */\n");
$r = $check($root);
t_eq('not_verified', $r['state'], 'a locale with no checksums: not verified (R3.8)');
t_eq(md5("<?php /* changed */\n"), md5_file($root . '/index.php'), 'and en_US checksums were NOT used instead');

$rc = $en; $rc['wp-includes/version.php'] = "<?php\n\$wp_version = '6.5-RC1';\n";
t_eq('not_verified', $check($install('rc', $rc))['state'], 'a pre-release version: not verified');

putenv('SG_WPORG_API=file://' . $S . '/nowhere');
Database::setSetting('core_http_count', '0');
@unlink($S . '/core-cache/checksums-6.3.5-en_US.json');
$root = $install('offline', $old);
file_put_contents($root . '/index.php', "<?php /* changed */\n");
$r = $check($root);
t_eq('not_verified', $r['state'], 'wordpress.org unreachable and nothing cached: not verified');
t_contains($r['detail'], 'not verified', 'and the reason says so, for the morning report');
t_eq(md5("<?php /* changed */\n"), md5_file($root . '/index.php'), 'and nothing changed');
putenv('SG_WPORG_API=file://' . $ORG . '/api');

// ── 3. auto_prevent off: verified and reported, nothing changed ─────────────
Database::setSetting('auto_prevent', '0');
$root = $install('off', $en);
file_put_contents($root . '/index.php', "<?php /* changed */\n");
$r = $check($root);
t_eq('differs', $r['state'], 'with auto_prevent off the difference is found');
t_eq(md5("<?php /* changed */\n"), md5_file($root . '/index.php'), 'and left in place');
t_eq('report', $acts($root . '/index.php')[0]['status'] ?? null, 'and listed as reported');
Database::setSetting('auto_prevent', '1');

// ── 4. The daily request budget is a hard stop ──────────────────────────────
Database::setSetting('core_http_day', date('Y-m-d'));
Database::setSetting('core_http_count', (string) CoreIntegrity::REQ_PER_DAY);
$f = CoreIntegrity::fetch('https://api.wordpress.org/core/checksums/1.0/?version=1.0&locale=en_US');
t_eq(null, $f['body'], 'past 200 requests in a day, wordpress.org is not asked again');
Database::setSetting('core_http_count', '0');

// Structural: wp-content and wp-config.php are out of scope by construction.
t_ok(!CoreIntegrity::inScope('wp-content/index.php') && !CoreIntegrity::inScope('wp-config.php'),
     'wp-content/ and wp-config.php are never in scope (R3.2)');
