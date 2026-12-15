<?php
/**
 * Genuine plugin files that 4.40.2 took must be found again and put back, but
 * only into the version they belong to (SERV-77). One old WooCommerce file in
 * a newer WooCommerce breaks the site a second time.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/GenuineQuarantine.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$O = "$sb/org";
putenv("SG_WPORG_DL=file://$O/dl"); putenv("SG_WPORG_API=file://$O/api"); putenv("SG_PLUGIN_SUMS_CACHE=$sb/sums");
$mk = function (string $p, string $c) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };
$c = ['1.0' => '<?php // menus, 1.0', '2.0' => '<?php // menus, 2.0'];
foreach ($c as $v => $x) {
    $mk("$O/dl/plugin-checksums/demo/$v.json", json_encode(['version' => $v, 'files' => ['inc/menus.php' => ['sha256' => hash('sha256', $x)], 'inc/b.php' => ['sha256' => hash('sha256', "b$v")]]]));
}
$mk("$O/api/plugins/info/1.0/demo.json", json_encode(['slug' => 'demo', 'version' => '2.0']));
$P = "$sb/home/acct/public_html/wp-content";
$main = function (string $v) use ($mk, $P) { $mk("$P/plugins/demo/demo.php", "<?php\n/*\nPlugin Name: Demo\nVersion: $v\n*/\n"); OfficialChecksums::reset(); };
$main('1.0'); $mk("$P/plugins/demo/inc/b.php", 'b1.0');
$take = function (string $from, string $bytes) use ($mk): int {
    $mk($from, $bytes);
    $id = (int) ThreatStore::record(['file_path' => $from, 'threat_name' => 'SG.RT.long_b64', 'threat_type' => 'malware', 'severity' => 'high', 'hash' => hash('sha256', $bytes), 'size' => strlen($bytes), 'status' => 'active']);
    t_ok((new Scanner())->quarantine($from, $id)['success'], 'in quarantine: ' . basename($from));
    return $id;
};
$was = "$P/upgrade/demo.1.0-ab/demo/inc/menus.php"; $to = "$P/plugins/demo/inc/menus.php";
$old = $take($was, $c['1.0']); $new = $take("$P/upgrade/demo.2.0-cd/demo/inc/menus.php", $c['2.0']); $mal = $take("$P/uploads/x.php", '<?php // not genuine');

$ids = array_column(GenuineQuarantine::mark(), 'can', 'id'); ksort($ids);
t_eq([$old => true, $new => false], $ids, 'both genuine files are listed, the other is not; only the one of this version can go back');
$row = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
t_contains((string) $row($old)['detail'], 'Genuine file: demo 1.0', 'the row says so in the panel');
t_contains((string) $row($new)['detail'], 'Reinstall the plugin', 'and where it cannot go back, what to do');
$n = (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type='genuine_quarantined'")['n'];
GenuineQuarantine::mark();
t_eq([1, 1], [$n, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type='genuine_quarantined'")['n']], 'the administrator is told once, not at every update');

$r = GenuineQuarantine::restore($new);
t_ok(empty($r['success']) && strpos($r['error'], 'version 1.0, not 2.0') !== false && !is_file($to), 'a file of another version is refused, with the reason: ' . ($r['error'] ?? ''));
t_eq(['success' => true], GenuineQuarantine::restore($old), 'one click puts the right one back');
t_eq($c['1.0'], (string) @file_get_contents($to), 'into the plugin, not into the update folder it was taken from');
t_eq('restored', $row($old)['status'], 'and the finding is closed');
$again = $take("$P/upgrade/demo.1.0-ef/demo/inc/menus.php", $c['1.0']);
$r = GenuineQuarantine::restore($again);
t_ok(empty($r['success']) && is_file($to), 'with the file there already nothing is overwritten: ' . ($r['error'] ?? ''));
t_eq(null, GenuineQuarantine::restore($mal), 'what is not genuine is left to the ordinary restore');
