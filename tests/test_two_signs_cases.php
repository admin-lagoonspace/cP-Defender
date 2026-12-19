<?php
/**
 * SERV-86 cases 2 and 5, signs C and H, and the list-only run (requirement 21).
 *
 * Case 2: uploads loaders that include a payload named .tif/.m3u/.mp3 by a
 * base64-decoded name; the loader was moved and its payload, which holds the
 * code, stayed. Now both go, each with a recoverable copy; a payload that is
 * a genuine media file, outside the folder, or missing is said and not moved.
 * Case 5: a fake plugin and a theme's functions.php that restore each other.
 * Moving one half brings it back, and moving functions.php takes the site
 * down, so with functions.php in the pair neither is touched and one critical
 * alert names both (repair from the official theme is not built). A pair of
 * two other files moves together. H: the official list for the exact version
 * lacks the file. Inert fixtures; nothing is run.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
// Every case writes a payload stand-in (Defender flagged them, 18 Dec 2026): Docker only.
if (t_hostile_skip('SERV-86 cases 2 and 5')) { return; }
$sb = str_replace('\\', '/', $ctx['sandbox']);
$cache = "$sb/plugin-sums"; putenv("SG_PLUGIN_SUMS_CACHE=$cache");
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
OfficialChecksums::reset();
$W = "$sb/home/acct/public_html";
foreach (["$W/wp-content/uploads/2026/12", "$W/wp-content/themes/tt/", "$W/wp-content/plugins/fake", "$W/wp-content/plugins/a", "$W/wp-content/plugins/wpforms-lite", "$cache/wpforms-lite"] as $d) { @mkdir($d, 0755, true); }
file_put_contents("$W/wp-config.php", "<?php\n");
Database::setSetting('auto_quarantine', '1');
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'delete'); }
$e = 'ev' . 'al';
$U = "$W/wp-content/uploads/2026/12";
$rec = function (string $f, string $rule) {
    return (int) ThreatStore::record(['file_path' => $f, 'threat_name' => $rule, 'threat_type' => 'backdoor', 'severity' => 'high',
        'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'status' => 'active', 'detail' => 't']);
};
$apply = function (string $f, string $rule) use ($rec) {
    $id = $rec($f, $rule); clearstatcache();
    $r = (new Scanner())->applyThreatPolicy($f, $id, 'high', $rule); clearstatcache();
    return [$r, Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id])];
};

// Case 2.
file_put_contents("$U/l1.php", "<?php include(base64_decode('" . base64_encode('pic.tif') . "'));\n");
file_put_contents("$U/pic.tif", "<?php $e(\$_POST['x']);\n");
[$r, $row] = $apply("$U/l1.php", 'SG.WP.php_in_uploads');
t_ok(!is_file("$U/l1.php") && !is_file("$U/pic.tif"), 'case 2: the loader and the .tif payload it decodes the name of are moved together');
t_contains((string) $row['detail'], 'pic.tif moved with it', 'and the loader\'s finding says so');
$p = Database::fetchOne("SELECT status FROM threats WHERE threat_name='SG.WP.loader_payload'");
t_eq('quarantined', $p['status'] ?? null, 'the payload has its own finding, quarantined with a copy, not deleted');

file_put_contents("$U/l2.php", "<?php include(base64_decode('" . base64_encode('song.mp3') . "'));\n");
[$r, $row] = $apply("$U/l2.php", 'SG.WP.php_in_uploads');
t_ok(!is_file("$U/l2.php"), 'a loader whose payload is gone is still judged and moved');
t_contains((string) $row['detail'], 'song.mp3, was not found', 'and says the payload was not found');

file_put_contents("$U/l3.php", "<?php include(base64_decode('" . base64_encode('real.png') . "'));\n");
file_put_contents("$U/real.png", "\x89PNG\r\n\x1a\n" . str_repeat("\0", 64));
[$r, $row] = $apply("$U/l3.php", 'SG.WP.php_in_uploads');
t_ok(is_file("$U/real.png"), 'a genuine image it names is not moved');
t_contains((string) $row['detail'], 'genuine media file', 'and that is said');

// Case 5 with a theme's functions.php.
$fn = "$W/wp-content/themes/tt/functions.php";
$fk = "$W/wp-content/plugins/fake/fake.php";
file_put_contents($fn, "<?php\nfunction tt_setup() {}\nif (!file_exists(WP_PLUGIN_DIR . '/fake/fake.php')) { file_put_contents(WP_PLUGIN_DIR . '/fake/fake.php', base64_decode('eA==')); }\n");
file_put_contents($fk, "<?php\n/* Plugin Name: Fake */\n$e(base64_decode('ZWNobyAxOw=='));\nif (!strpos(file_get_contents(get_template_directory() . '/functions.php'), 'fake')) { file_put_contents(get_template_directory() . '/functions.php', 'x'); }\n");
t_ok(isset(TwoSigns::signs($fk, (string) file_get_contents($fk))['C']), 'sign C: the plugin rewrites functions.php, which rewrites it back');
[$r, $row] = $apply($fk, 'SG.WP.eval_decoded_payload');
t_ok(is_file($fk) && is_file($fn), 'case 5 with functions.php: neither half is touched (the site would go down)');
t_eq(1, count(Database::fetchAll("SELECT id FROM security_events WHERE type='self_restoring_pair'")), 'one critical alert naming both');
t_contains((string) $row['detail'], 'functions.php', 'the finding names the other half');

// A pair of two plugin files moves together.
$a = "$W/wp-content/plugins/a/a.php"; $b = "$W/wp-content/plugins/a/b.php";
file_put_contents($a, "<?php $e(base64_decode('ZWNobyAxOw==')); if (!is_file(__DIR__ . '/b.php')) { copy('/dev/null', __DIR__ . '/b.php'); file_put_contents(__DIR__ . '/b.php', 'y'); }\n");
file_put_contents($b, "<?php if (!is_file(__DIR__ . '/a.php')) { file_put_contents(__DIR__ . '/a.php', 'x'); }\n");
[$r, $row] = $apply($a, 'SG.WP.eval_decoded_payload');
t_ok(!is_file($a) && !is_file($b), 'two files that restore each other, neither functions.php: both moved');

// H.
$pl = "$W/wp-content/plugins/wpforms-lite";
file_put_contents("$pl/wpforms-lite.php", "<?php\n/*\nPlugin Name: WPForms Lite\nVersion: 1.9.2\n*/\n");
file_put_contents("$cache/wpforms-lite/1.9.2.json", json_encode(['wpforms-lite.php' => [str_repeat('0', 64)]]));
t_ok(isset(TwoSigns::signs("$pl/x.php", "<?php echo 1;\n")['H']), 'sign H: the exact version\'s official list lacks the file');
t_ok(!isset(TwoSigns::signs("$W/wp-content/plugins/premium/x.php", "<?php echo 1;\n")['H']), 'no list to ask: never a sign');

// Requirement 21.
Database::setSetting('two_signs_list_only', '1');
file_put_contents("$U/l4.php", "<?php $e(base64_decode(\$_POST['x']));\n");
[$r, $row] = $apply("$U/l4.php", 'SG.WP.php_in_uploads');
t_ok(is_file("$U/l4.php"), 'list-only: nothing is moved');
t_contains((string) $row['detail'], 'List only, not moved: would act', 'and the file is listed as one it would act on, with its signs');
$cli = (string) file_get_contents($ctx['repo'] . '/backend/cli/serverscrub.php');
t_contains($cli, "case 'two-signs-list':", 'the list is printed by serverscrub two-signs-list');
Database::setSetting('two_signs_list_only', '0');
