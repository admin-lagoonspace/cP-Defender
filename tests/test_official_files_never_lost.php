<?php
/**
 * WordPress 7.2's own wp-includes/user.php and ms-functions.php were taken by
 * two rules of 4.39.2. Sites went down, the quarantine copies reached their
 * deadline and were deleted, and the fingerprint learned from user.php outlived
 * the update that corrected the rule: anywhere outside a WordPress folder the
 * monitor went on removing the official file within seconds. The same happened
 * to a plugin's own file in a renamed plugins folder.
 *
 * So: an update forgets what was learned from official files and it is never
 * learned again; an official file, or the only copy of a file a live WordPress
 * lacks, outlives its deadline; and one command lists what is missing.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
define('SG_LEARNED_FILE', "$sb/learned/own.json");
define('SG_LEARNED_SEED', "$sb/learned/no-seed.json");
define('SG_WITHDRAWN_FP_FILE', "$sb/learned/withdrawn.json");
$O = "$sb/org";
foreach (['DL' => 'dl', 'API' => 'api', 'SVN' => 'svn'] as $k => $d) { putenv("SG_WPORG_$k=file://$O/$d"); }
putenv("SG_PLUGIN_SUMS_CACHE=$sb/sums"); putenv("SG_CORE_CACHE=$sb/core"); putenv("SG_CORE_RELEASES=$sb/releases.json");
foreach (['GenuineQuarantine', 'RuleWithdrawal', 'CMSGuard'] as $c) { require_once $ctx['repo'] . "/backend/lib/$c.php"; }
$mk = function (string $p, string $c): string { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };
$sha = function (string $c): string { return hash('sha256', $c); };

// WordPress 7.1 and 7.2, and the plugin "demo".
$pad = '// ' . str_repeat('official text ', 40) . "\n";
$C = ['wp-load.php' => "<?php\n// load\n", 'wp-includes/version.php' => "<?php\n\$wp_version = '7.2';\n", 'wp-includes/user.php' => "<?php\n{$pad}function wp_signon() {}\n",
      'wp-includes/ms-functions.php' => "<?php\n{$pad}function wpmu_create_user() {}\n", 'wp-includes/load.php' => "<?php\n{$pad}function wp_load() {}\n", 'wp-admin/menu.php' => "<?php\n{$pad}\$menu = [];\n"];
$f = []; foreach ($C as $rel => $c) { $f[$rel] = md5($c) . ':1'; }
$user71 = "<?php\n{$pad}function wp_signon() { return 71; }\n"; $f['wp-includes/user.php'] = md5($user71) . ':0 ' . md5($C['wp-includes/user.php']) . ':1';
$mk("$sb/releases.json", json_encode(['v' => ['7.1', '7.2'], 's' => [[0, 0], [1, 1]], 'f' => $f]));
$api = "<?php\n{$pad}class Demo_API { const KEY = 'secret_key'; }\n"; $oldapi = "<?php\n{$pad}class Demo_API {}\n";
foreach (['1.0' => $oldapi, '2.0' => $api] as $v => $c) {
    $mk("$O/dl/plugin-checksums/demo/$v.json", json_encode(['version' => $v, 'files' => ['modules/api.php' => ['sha256' => $sha($c)], 'inc/b.php' => ['sha256' => $sha("b$v")]]]));
}
$mk("$O/api/plugins/info/1.0/demo.json", json_encode(['slug' => 'demo', 'version' => '2.0']));
new CMSGuard();
$site = function (string $name, array $less = []) use ($sb, $C, $mk): string {
    $r = "$sb/home/$name/public_html";
    foreach ($C as $rel => $c) { if (!in_array($rel, $less, true)) { $mk("$r/$rel", $c); } }
    Database::insert('cms_installs', ['install_path' => $r, 'cms_type' => 'wordpress', 'cpanel_user' => $name]);
    return $r;
};
$plugin = function (string $dir, string $v) use ($mk) { $mk("$dir/demo.php", "<?php\n/*\nPlugin Name: Demo\nVersion: $v\n*/\n"); };
$A = $site('one', ['wp-includes/user.php', 'wp-includes/ms-functions.php', 'wp-includes/load.php', 'wp-admin/menu.php']); $B = $site('two');
$plugin("$A/wp-content/plugins/demo", '2.0'); $mk("$A/wp-content/plugins/demo/inc/b.php", 'b2.0');
$plugin("$B/wp-content/plugins.old/demo", '2.0'); $mk("$B/wp-content/plugins.old/demo/modules/api.php", $api);

// ── 1. What was learned from official files goes, and nothing else ───────────
$listed = '<?php // an old release nobody has any more ' . $pad; $evil = "<?php\n{$pad}\$x = 'not official at all';\n"; $taught = $C['wp-includes/load.php'];
$mk(SG_WITHDRAWN_FP_FILE, json_encode(['official' => ['files' => [['core' => '6.0', 'path' => 'wp-includes/user.php', 'sha256' => $sha($listed)]]]]));
$row = function (string $c, string $from, string $example, string $why = '') use ($sha): array {
    $x = ['from' => $from, 'example' => $example, 'why' => $why, 'source_sha256' => $sha($c), 'source_shape' => $sha(LearnedSignatures::shape($c)), 'learned_at' => '2026-12-03'];
    return [['kind' => 'exact', 'value' => $sha($c)] + $x, ['kind' => 'variant', 'value' => $sha(LearnedSignatures::shape($c))] + $x];
};
$mk(SG_LEARNED_FILE, json_encode(array_merge(
    $row($C['wp-includes/user.php'], 'SG.WP.auth_cookie_from_request', "$A/wp-includes/user.php"),
    $row($listed, 'SG.WP.auth_cookie_from_request', "$sb/home/gone/wp-includes/user.php"),
    $row($api, 'SG.WP.payment_key_harvest', "$B/wp-content/plugins.old/demo/modules/api.php"),
    $row($oldapi, 'SG.WP.payment_key_harvest', "$A/wp-content/plugins/demo/modules/api.php"),
    $row($taught, 'operator:load.php', "$A/wp-includes/load.php", 'taught by an operator'),
    $row($evil, 'SG.WP.auth_cookie_from_request', "$A/wp-includes/evil.php"))));
$left = function () use ($sha, $C, $listed, $api, $oldapi, $taught, $evil): array {
    $h = []; foreach (LearnedSignatures::all() as $r) { $h[$r['source_sha256']] = true; }
    return array_keys(array_filter(['core' => $C['wp-includes/user.php'], 'listed' => $listed, 'renamed plugin' => $api, 'older plugin' => $oldapi, 'taught' => $taught, 'evil' => $evil],
                                   function ($c) use ($h, $sha) { return isset($h[$sha($c)]); }));
};
Database::setSetting('plugin_sums_http_day', ''); $mk("$sb/sums/demo/1.0.json", json_encode(['modules/api.php' => [$sha($oldapi)]]));
$before = (string) file_get_contents(SG_LEARNED_FILE);
$d = RuleWithdrawal::official(true);
t_eq([8, $before], [$d['rows'], (string) file_get_contents(SG_LEARNED_FILE)], 'a dry run counts and changes nothing');
$r = RuleWithdrawal::official();
t_eq(['taught', 'evil'], $left(), 'official WordPress and plugin files are forgotten; what an operator taught, and malware, stay');
t_eq([4, 8], [$r['sources'], $r['rows']], 'exact and variant of each');
t_eq(null, LearnedSignatures::match($C['wp-includes/user.php']), 'the official file matches nothing any more');
t_eq(0, RuleWithdrawal::official()['rows'], 'the next update finds nothing to do');

// ── Never learned again ──────────────────────────────────────────────────────
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
Database::setSetting('auto_quarantine', '1');
$hit = function (string $p, string $name = 'SG.WP.payment_key_harvest') use ($sha): array {
    $id = (int) ThreatStore::record(['file_path' => $p, 'threat_name' => $name, 'threat_type' => 'backdoor', 'severity' => 'critical', 'hash' => hash_file('sha256', $p), 'size' => 1, 'status' => 'active']);
    return [$id, (new Scanner())->applyThreatPolicy($p, $id, 'critical', $name)];
};
foreach (glob("$sb/sums/demo/*") as $one) { unlink($one); } @unlink("$sb/sums/known.idx"); OfficialChecksums::reset();
$hit("$B/wp-content/plugins.old/demo/modules/api.php");
$loose = $mk("$sb/home/two/backup/user.php", $C['wp-includes/user.php']); $hit($loose, 'SG.WP.auth_cookie_from_request');
t_ok(is_file("$B/wp-content/plugins.old/demo/modules/api.php") && is_file($loose), 'a plugin\'s own file in a renamed folder, and WordPress\'s own outside one, are left');
t_eq(['taught', 'evil'], $left(), 'and nothing is learned from them');
t_eq([], LearnedSignatures::learn($loose, 'SG.WP.auth_cookie_from_request'), 'not even when asked to');
t_ok(count(LearnedSignatures::learn($loose, 'operator:user.php', 'taught by an operator')) > 0, 'unless an operator teaches it');
LearnedSignatures::forget($sha($C['wp-includes/user.php']));
$mk("$B/wp-content/plugins.old/demo/modules/x.php", $evil . '//'); $hit("$B/wp-content/plugins.old/demo/modules/x.php");
t_ok(!is_file("$B/wp-content/plugins.old/demo/modules/x.php"), 'a foreign file in that folder is taken as before');

// ── 2. The deadline ──────────────────────────────────────────────────────────
$take = function (string $p, string $c) use ($mk): int {
    $mk($p, $c);
    $id = (int) ThreatStore::record(['file_path' => $p, 'threat_name' => 'SG.RT.eval_base64', 'threat_type' => 'malware', 'severity' => 'high', 'hash' => hash('sha256', $c), 'size' => strlen($c), 'status' => 'active']);
    t_ok((new Scanner())->quarantine($p, $id)['success'], 'in quarantine: ' . basename($p));
    return $id;
};
$q = ['official' => $take("$A/wp-includes/user.php", $C['wp-includes/user.php']), 'changed' => $take("$A/wp-includes/load.php", $evil), 'plugin' => $take("$A/wp-content/plugins/demo/modules/api.php", $api),
      'elsewhere' => $take("$B/copy/wp-includes/user.php", $C['wp-includes/user.php']), 'malware' => $take("$A/wp-content/uploads/a.php", $evil), 'extra' => $take("$A/wp-includes/zz.php", $evil . "\n")];
$st = function () use (&$q): array { $o = []; foreach ($q as $k => $id) { $o[$k] = Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status']; } return $o; };
$alerts = function (): int { return (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type='genuine_quarantined'")['n']; };
$due = function () { Database::query("UPDATE threats SET quarantined_at=quarantined_at-9999999, detected_at=detected_at-9999999, quarantine_expires_at=quarantined_at-9999998 WHERE status='quarantined' AND quarantined_at > ?", [time() - 999999]); };
$due(); Quarantine::sweep();
$want = ['official' => 'quarantined', 'changed' => 'quarantined', 'plugin' => 'quarantined', 'elsewhere' => 'quarantined', 'malware' => 'deleted', 'extra' => 'deleted'];
t_eq($want, $st(), 'past the deadline only malware is deleted, not an official file nor the only copy of one WordPress lacks');
t_eq(1, $alerts(), 'one alert for all of them');
$say = function (string $k) use (&$q): string { return (string) Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$q[$k]])['detail']; };
t_contains($say('official'), 'Restore puts it back', 'the official one is offered for restore');
t_contains($say('changed'), 'not the original', 'the changed one is not called official');
t_eq(null, Database::fetchOne('SELECT quarantine_expires_at AS x FROM threats WHERE id=?', [$q['official']])['x'], 'it has no deadline any more');
Quarantine::sweep(); Quarantine::prune(1);
t_eq([$want, 1], [$st(), $alerts()], 'later sweeps and a prune by age keep them too, without another alert');
// wordpress.org does not answer, so nobody can say whether the file is official.
rename("$O/dl", "$O/dl-off"); rename("$O/api", "$O/api-off"); foreach (glob("$sb/sums/demo/*") as $one) { unlink($one); } @unlink("$sb/sums/known.idx"); OfficialChecksums::reset();
$q = ['unknown' => $take("$A/wp-content/plugins/demo/inc/c.php", $evil)]; $due(); Quarantine::sweep();
t_eq(['unknown' => 'quarantined'], $st(), 'a check that could not run is not a no: the file waits for the next sweep');
rename("$O/dl-off", "$O/dl"); rename("$O/api-off", "$O/api"); OfficialChecksums::reset(); Quarantine::sweep();
t_eq(['unknown' => 'deleted'], $st(), 'and goes once the plugin\'s list says it is not one of its files');

// ── 3. What is missing from the sites ────────────────────────────────────────
Database::insert('threats', ['file_path' => "$A/wp-includes/ms-functions.php", 'threat_name' => 'SG.WP.admin_creator', 'threat_type' => 'backdoor', 'severity' => 'critical', 'status' => 'deleted', 'action_taken' => 'expired', 'hash' => $sha($C['wp-includes/ms-functions.php']), 'detected_at' => time()]);
Database::insert('threats', ['file_path' => "$B/wp-includes/user.php", 'threat_name' => 'x', 'threat_type' => 'backdoor', 'severity' => 'critical', 'status' => 'deleted', 'detected_at' => time()]);
Database::insert('threats', ['file_path' => "$B/wp-content/plugins/demo/modules/api.php", 'threat_name' => 'x', 'threat_type' => 'backdoor', 'severity' => 'critical', 'status' => 'deleted', 'detected_at' => time()]);
Database::query('DELETE FROM threats WHERE id=?', [$q['unknown']]);
@unlink("$A/wp-content/plugins/demo/inc/b.php"); @mkdir(SG_LOGS, 0777, true);
file_put_contents(SG_LOGS . '/2026-12-01.log', "[2026-12-01 04:00:00] [INFO] Quarantined threat 77: $A/wp-content/plugins/demo/inc/b.php -> /q/b.php_77.quarantine\n");
$snap = function () use ($sb): array {
    $o = []; foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$sb/home", FilesystemIterator::SKIP_DOTS)) as $f) { $o[$f->getPathname()] = md5_file($f->getPathname()); }
    ksort($o); return [$o, Database::fetchAll('SELECT * FROM threats ORDER BY id'), Database::fetchOne('SELECT COUNT(*) AS n FROM security_events')];
};
$was = $snap(); $m = GenuineQuarantine::missing();
t_eq($was, $snap(), 'it reads and changes nothing');
$got = []; foreach ($m['files'] as $x) { $got[substr($x['path'], strlen("$sb/home/"))] = [$x['official'], $x['id'], $x['removed']]; } ksort($got);
t_eq(['one/public_html/wp-admin/menu.php' => ['WordPress 7.2', 0, false],
      'one/public_html/wp-content/plugins/demo/inc/b.php' => ['demo 2.0', 0, true],
      'one/public_html/wp-content/plugins/demo/modules/api.php' => ['demo 2.0', $m['ids']["$A/wp-content/plugins/demo/modules/api.php"] ?? -1, true],
      'one/public_html/wp-includes/load.php' => ['WordPress 7.2', $m['ids']["$A/wp-includes/load.php"] ?? -1, true],
      'one/public_html/wp-includes/ms-functions.php' => ['WordPress 7.2', 0, true],
      'one/public_html/wp-includes/user.php' => ['WordPress 7.2', $m['ids']["$A/wp-includes/user.php"] ?? -1, true]], $got,
     'every official file that is gone, with its version, the quarantine copy if one is left, and whether we took it; not one that is there, nor one of a plugin that is not installed');
t_eq(['success' => true], GenuineQuarantine::restore((int) $m['ids']["$A/wp-includes/user.php"]), 'restoring is a separate step, and works');
t_eq($C['wp-includes/user.php'], (string) @file_get_contents("$A/wp-includes/user.php"), 'the official file is back');

// ── At an update ─────────────────────────────────────────────────────────────
$sh = str_replace("\r", '', (string) file_get_contents($ctx['repo'] . '/install.sh'));
$fn = (string) substr($sh, $at = (int) strpos($sh, '_sg_withdraw_learned() {'), strpos($sh, "\n}\n", $at) - $at);
t_contains($fn, 'learned withdraw-official', 'install.sh forgets them, in the part --register-only runs, before contain-active');
t_contains($fn, 'quarantine missing', 'and lists what is missing');
$real = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/withdrawn-false-positives.json'), true)['official']['files'] ?? [];
t_ok(in_array('6bb238c1722984d83e3d460e8d8d66d5f76e7f86c4489f01ca85846f88d713b7', array_column($real, 'sha256'), true), 'WordPress 7.2\'s user.php is on the shipped list');
