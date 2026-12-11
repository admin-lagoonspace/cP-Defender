<?php
/**
 * A file wordpress.org ships, byte for byte, is not a heuristic finding.
 *
 * The read-only production dry run of SERV-46 (78e3ced) found 1,392 high and
 * critical heuristic hits on plugin files whose sha256 matched wordpress.org's
 * published plugin checksums: charmap_obfuscation 845, login_token_plant 203,
 * auth_cookie_from_request 140, admin_creator 100, self_healing_dropper 47,
 * self_deleting_script 40, session_cookie_harvest 15, upload_backdoor_gifmask
 * 2 -- on Elementor's vendor/composer/ClassLoader.php, WooCommerce's
 * wc-user-functions.php and many more. Each was a working plugin file; with
 * auto_quarantine on, it would have been moved out of a live site.
 *
 * Asserted: an official file at its official path and version is suppressed
 * for heuristics; the same bytes with one byte changed, at another path, or
 * under another version are not; a fingerprint still matches an official
 * path; offline means no suppression; a 404 is remembered for a day.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/OfficialChecksums.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';

$sb  = str_replace('\\', '/', $ctx['sandbox']);
$dl  = $sb . '/wporg-dl';
putenv('SG_WPORG_DL=file://' . $dl);
putenv('SG_PLUGIN_SUMS_CACHE=' . $sb . '/plugin-sums');
putenv('SG_CORE_CACHE=' . $sb . '/core-sums');
putenv('SG_WPORG_API=file://' . $sb . '/wporg-api');

// A plugin whose official file trips an old heuristic (self_deleting_script's shape).
// It carries an identifier a heuristic fires on, so "not found" can only mean suppressed.
$OFFICIAL = "<?php\n// INERT TEST FIXTURE standing in for an official plugin file a heuristic misreads\n"
          . "\$GLOBALS['__ALFA_SHELL_CODE'] = '';\n";
$plug = $sb . '/osite/public_html/wp-content/plugins/demo-plugin';
@mkdir($plug . '/includes', 0777, true);
file_put_contents($plug . '/demo-plugin.php', "<?php\n/*\nPlugin Name: Demo Plugin\nVersion: 2.1.0\n*/\n");
file_put_contents($plug . '/includes/tool.php', $OFFICIAL);
@mkdir($dl . '/plugin-checksums/demo-plugin', 0777, true);
file_put_contents($dl . '/plugin-checksums/demo-plugin/2.1.0.json', json_encode([
    'plugin' => 'demo-plugin', 'version' => '2.1.0',
    'files'  => ['includes/tool.php' => ['md5' => md5($OFFICIAL), 'sha256' => [hash('sha256', $OFFICIAL), str_repeat('a', 64)]],
                 'demo-plugin.php'   => ['md5' => 'x', 'sha256' => hash('sha256', '')]],
]));

OfficialChecksums::reset();
t_eq('plugin demo-plugin 2.1.0', OfficialChecksums::verify($plug . '/includes/tool.php', $OFFICIAL),
     'wordpress.org\'s own file for the installed version is recognised (sha256 may be a list)');
t_eq(null, OfficialChecksums::verify($plug . '/includes/tool.php', $OFFICIAL . ' '),
     'one byte appended (the injection shape) and it is no longer official');
t_eq(null, OfficialChecksums::verify($plug . '/includes/other.php', $OFFICIAL),
     'the same bytes under a name the release does not have are not official: a dropped copy is still scanned');
t_ok(is_file($sb . '/plugin-sums/demo-plugin/2.1.0.json'), 'the list is cached, so the next scan makes no request');

// Another version installed: its own list, which does not exist -> no suppression, remembered.
$plug2 = $sb . '/osite2/public_html/wp-content/plugins/demo-plugin';
@mkdir($plug2 . '/includes', 0777, true);
file_put_contents($plug2 . '/demo-plugin.php', "<?php\n/*\nPlugin Name: Demo Plugin\nVersion: 9.9.9\n*/\n");
file_put_contents($plug2 . '/includes/tool.php', $OFFICIAL);
// wordpress.org answers, but with no list for that version (its 404 body).
file_put_contents($dl . '/plugin-checksums/demo-plugin/9.9.9.json', '{"error":"not found"}');
t_eq(null, OfficialChecksums::verify($plug2 . '/includes/tool.php', $OFFICIAL),
     'a version wordpress.org has no list for is not suppressed: never on another version\'s list');
t_ok(is_file($sb . '/plugin-sums/demo-plugin/9.9.9.json.miss'), 'and the miss is remembered for a day, not asked every file');

// Offline: no list cached, nothing reachable.
putenv('SG_WPORG_DL=file://' . $sb . '/nowhere');
OfficialChecksums::reset();
$plug3 = $sb . '/osite3/public_html/wp-content/plugins/other-plugin';
@mkdir($plug3, 0777, true);
file_put_contents($plug3 . '/other-plugin.php', "<?php\n/*\nPlugin Name: Other\nVersion: 1.0\n*/\n");
file_put_contents($plug3 . '/x.php', $OFFICIAL);
t_eq(null, OfficialChecksums::verify($plug3 . '/x.php', $OFFICIAL), 'offline: no suppression, the file is scanned as before');
putenv('SG_WPORG_DL=file://' . $dl);

// Through the scanner: official file -> no finding; a fingerprinted official path still found.
Database::setSetting('auto_quarantine', '0');
Database::setSetting('auto_prevent', '0');
OfficialChecksums::reset();
$sc  = new Scanner();
$job = function (string $p): int { return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $p]); };
$tampered = $sb . '/osite/public_html/wp-content/plugins/demo-plugin/includes/tool2.php';
file_put_contents($tampered, $OFFICIAL);
$j = $job($sb . '/osite');
$sc->runPaths([$sb . '/osite'], $j, 'full');
$rows = Database::fetchAll('SELECT file_path, threat_name FROM threats WHERE scan_job_id = ?', [$j]);
$names = [];
foreach ($rows as $r) { $names[basename($r['file_path'])] = $r['threat_name']; }
t_ok(!isset($names['tool.php']), 'the scanner records nothing for the official file: ' . json_encode($names));
t_ok(isset($names['tool2.php']), 'the same bytes at an unlisted path are still found (so the rule does fire on them)');

// Structure: the suppression sits before the heuristics in both scanner paths, and keeps fingerprints.
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
$ki  = t_fn_body($src, 'kitInspect', 'php');
t_ok(strpos($ki, 'OfficialChecksums::verify') !== false && strpos($ki, 'OfficialChecksums::verify') < strpos($ki, 'Heuristics::evaluate'),
     'the ClamAV walk checks wordpress.org\'s list before any heuristic too');
t_ok(strpos($ki, 'recordLearned') !== false, 'and an official path still gets the fingerprint check');
