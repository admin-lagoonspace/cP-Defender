<?php
/**
 * A plugin's own update was mistaken for malware (SERV-77).
 *
 * While WordPress updates a plugin it keeps the old version in
 * wp-content/upgrade-temp-backup and unpacks the new one in
 * wp-content/upgrade. Genuine plugin files there matched one flat pattern (a
 * 500-character base64 run) and were taken away: the wordpress.org check only
 * knew wp-content/plugins. The copy an update needs to roll back was gone.
 *
 * The folders must not become a hiding place either: with a list to compare
 * with, a file that differs is judged as anywhere. Without one, two signs are
 * needed. See test_serv77_unpacked_late.php for a package half written.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
putenv('SG_WPORG_DL=file://' . $sb . '/dl');
putenv('SG_PLUGIN_SUMS_CACHE=' . $sb . '/plugin-sums');
$W = $sb . '/home/acct/public_html/wp-content';
$mk = function (string $p, string $c) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };

$blob = "<?php\n\$d = '" . str_repeat('QUFB', 200) . "';\n";
$head = function (string $v) { return "<?php\n/*\nPlugin Name: Demo\nVersion: $v\n*/\n"; };
// Already in the shared cache, as after any scan that asked wordpress.org.
foreach (['1.0', '2.0'] as $v) {
    $mk("$sb/plugin-sums/demo/$v.json", json_encode(['inc/f.php' => [hash('sha256', $blob)], 'demo.php' => [hash('sha256', $head($v))]]));
}
$own = [];
foreach (["$W/upgrade-temp-backup/plugins/demo" => '1.0', "$W/upgrade/demo.2.0-a1b2/demo" => '2.0'] as $d => $v) {
    $mk("$d/demo.php", $head($v)); $own[$v] = $mk("$d/inc/f.php", $blob);
}
$bad = $mk("$W/upgrade-temp-backup/plugins/demo/inc/g.php", $blob . "// one byte more\n");
$evil = $mk("$W/upgrade-temp-backup/plugins/demo/inc/h.php", "<?php\n@ev" . "al(base64_" . "decode(\$d));\n");
$paid = $mk("$W/upgrade-temp-backup/plugins/paid/f.php", $blob);
$theme = $mk("$W/upgrade-temp-backup/themes/t/f.php", $blob);
$new = $mk("$W/upgrade/paid-x1/paid/f.php", $blob);
$out = $mk("$sb/home/acct/public_html/inc/f.php", $blob . '//');
// "~" keeps the shape out of this file.
$door = $mk("$W/upgrade-temp-backup/plugins/paid/door.php",
            str_replace('~', '', '<?php goto Xa1b2; Xa1b2: $u = "http://x.invalid/a"; goto Qz9; Qz9: $u = "";'));

OfficialChecksums::reset();
t_eq('plugin demo 1.0', OfficialChecksums::verify($own['1.0'], $blob), 'the old version, kept for a rollback, is wordpress.org\'s own');
t_eq('plugin demo 2.0', OfficialChecksums::verify($own['2.0'], $blob), 'so is the new one being unpacked');
t_eq(null, OfficialChecksums::verify($own['1.0'], $blob . ' '), 'one byte changed and it is not');
t_eq(null, OfficialChecksums::verify($paid, $blob), 'a plugin wordpress.org does not know cannot be vouched for');

// ── A scan without ClamAV, where the flat patterns run and act ───────────────
Database::setSetting('auto_quarantine', '1');
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $W]);
// The monitor first: it reads the files, and the scan is about to take some away.
$files = [$own['1.0'], $own['2.0'], $bad, $paid, $theme, $new, $out, $door];
$m = t_monitor($ctx, array_map(function ($f) { return [$f, '']; }, $files), true);
$s = new Scanner();
$s->runPatternScan("$sb/home/acct/public_html", $job);
$row = function (string $f) { return Database::fetchOne('SELECT * FROM threats WHERE file_path=? ORDER BY id DESC LIMIT 1', [$f]); };
foreach ($own as $v => $f) {
    t_ok(is_file($f) && !$row($f), "the plugin's own file, version $v, is not a finding");
}
foreach (['a premium plugin' => $paid, 'a theme' => $theme, 'a premium plugin being unpacked' => $new] as $what => $f) {
    $r = $row($f);
    t_eq('SG.PHP.long_base64', $r['threat_name'] ?? null, "$what: the pattern is reported");
    t_ok(is_file($f), "$what: and left in place");
    t_ok(Scanner::flaggedOnly((int) ($r['id'] ?? 0)) !== null, "$what: nothing acts on the row later either");
}
t_ok(!is_file($evil), 'a changed file of a plugin wordpress.org has a list for is judged as anywhere');
// It was taken until 4.40.3: a list can be of the version before the one being
// unpacked, so "differs, and something is encoded" is what a genuine file can be.
t_ok(is_file($bad) && strpos((string) ($row($bad)['detail'] ?? ''), 'is encoded') !== false, 'but not for encoding alone, with a list or without');
// SERV-209 changed this: a long encoded string with nothing else against the
// file is reported anywhere and moves nothing (a site builder's contact form).
t_ok(is_file($out) && Scanner::flaggedOnly((int) ($row($out)['id'] ?? 0)) !== null, 'the same shape outside an update folder is reported, not moved (SERV-209: encoding alone)');
t_eq(['SG.WP.goto_flattened_dropper', 'quarantined'], [$row($door)['threat_name'] ?? null, $row($door)['status'] ?? null],
     'a backdoor in the update folder is quarantined: it is no hiding place');

// ── The monitor ──────────────────────────────────────────────────────────────
foreach ([[0, null, 'the old version'], [1, null, 'the new version'], [2, 'SG.RT.long_b64', 'a changed file'], [3, 'SG.RT.long_b64', 'a premium plugin'],
          [6, 'SG.RT.long_b64', 'outside'], [7, 'SG.WP.goto_flattened_dropper', 'the backdoor']] as [$i, $want, $what]) {
    t_eq($want, $m[$i][0] ?? null, "the monitor: $what is " . ($want ?? 'not a finding'));
}
$mk("$W/plugins/zz/bare.php", "<?php\n/* " . str_repeat('QUFB', 200) . " */\n");
$bare = t_monitor($ctx, [["$W/plugins/zz/bare.php", '']], true);
t_eq(null, $bare[0][0] ?? null, 'an unquoted run in a comment is nothing to the scanner, and now nothing to the monitor');
