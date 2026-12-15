<?php
/**
 * A plugin lost in the middle of its installation (SERV-77, seen on 4.40.2).
 *
 * WooCommerce 11.1.3 and 11.3.2 were being installed; one flat pattern matched
 * their genuine class-wc-admin-menus.php in wp-content/upgrade, the file was
 * moved and the installation failed. The wordpress.org check needs the version,
 * the version is in woocommerce.php, and that file had not been unpacked yet:
 * the answer was "cannot tell", and then the pattern decided. A finding inside
 * a package now waits until the package is quiet and says what it is.
 *
 * Also: a genuine file is never moved wherever it lies and whatever matches
 * it, and a fingerprint that matches one is reported as wrong.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$O = "$sb/org";
putenv("SG_WPORG_DL=file://$O/dl"); putenv("SG_WPORG_API=file://$O/api"); putenv("SG_PLUGIN_SUMS_CACHE=$sb/sums");
putenv("SG_LEARNED_FILE=$sb/learned.json");
$mk = function (string $p, string $c) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };
$head = function (string $v) { return "<?php\n/*\nPlugin Name: Demo\nVersion: $v\n*/\n"; };
$blob = function (string $v) { return "<?php // $v\n\$d = '" . str_repeat('QUFB', 200) . "';\n"; };
$sha = function (string $c) { return ['sha256' => hash('sha256', $c)]; };
foreach (['11.1.3', '11.3.2'] as $v) {
    $mk("$O/dl/plugin-checksums/demo/$v.json", json_encode(['version' => $v, 'files' => ['inc/menus.php' => $sha($blob($v)), 'demo.php' => $sha($head($v))]]));
}
$mk("$O/api/plugins/info/1.0/demo.json", json_encode(['slug' => 'demo', 'version' => '11.3.2']));
$site = "$sb/home/acct/public_html"; $W = "$site/wp-content";
$shell = str_replace('~', '', '<?php @sys~tem($_PO~ST["c"]);');
Database::setSetting('auto_quarantine', '1');
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
$row = function (string $f) { return Database::fetchOne('SELECT * FROM threats WHERE file_path=? ORDER BY id DESC LIMIT 1', [$f]); };
$job = function () use ($site) { return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $site]); };
$priv = function (string $name) { $m = new ReflectionProperty('Scanner', $name); $m->setAccessible(true); return $m; };
$late = new ReflectionMethod('Scanner', 'judgeWaiting'); $late->setAccessible(true);

// ── The scan: the plugin's main file is written last ─────────────────────────
OfficialChecksums::reset();
OfficialChecksums::$wait = ['quiet' => 2, 'max' => 8, 'plugin' => 8];
$new = "$W/upgrade/demo.11.1.3-x1/demo";
$own = $mk("$new/inc/menus.php", $blob('11.1.3'));
$bad = $mk("$new/inc/planted.php", $shell);
$gone = $mk("$W/upgrade/other-x2/other/f.php", $shell);
$bare = $mk("$W/upgrade/door.php", $shell);
$fresh = $mk("$W/plugins/demo/inc/menus.php", $blob('11.1.3'));
$s = new Scanner(); $j = $job();
$priv('waiting')->setValue($s, []);
$s->runPatternScan($site, $j);
t_ok(is_file($own) && !$row($own), 'the main file is not there yet: the finding waits, and nothing is recorded');
t_ok(is_file($bad) && !$row($bad), 'so does a planted file beside it');
t_ok(is_file($fresh) && !$row($fresh), 'and a file of a new folder in plugins/');
t_ok(!is_file($bare), 'a shell lying in upgrade/ itself, in no package, is taken at once');
$mk("$new/demo.php", $head('11.1.3')); $mk("$W/plugins/demo/demo.php", $head('11.1.3'));
unlink($gone); rmdir(dirname($gone));
$from = microtime(true);
[$found, $left] = $late->invoke($s, $j);
t_ok(microtime(true) - $from >= 1.5, 'judged only after the package was quiet');
t_eq(0, $left, 'every waiting file was judged');
t_ok(is_file($own) && !$row($own), 'the plugin\'s own file is not a finding once the version is known');
t_ok(is_file($fresh) && !$row($fresh), 'nor is it in plugins/');
t_ok(!is_file($bad) && ($row($bad)['status'] ?? '') === 'quarantined', 'the planted file is taken, late');
t_ok(!$row($gone), 'a file that went away meanwhile is not recorded');

// ── The monitor, on a clock of its own ───────────────────────────────────────
$root = "$sb/mon"; $up = "$W/upgrade/demo.11.3.2-y1/demo";
$mk("$sb/ask2.py", <<<'PY'
import importlib.util, json, os, sys
os.environ['SG_ROOT'] = sys.argv[2]
s = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
m.log.disabled = True
got = []
m.judge = lambda conn, p, hit, full=False: got.append([os.path.basename(p), hit[0], full])
def put(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'w', newline='').write(c)
j = json.load(open(sys.argv[3])); up = j['up']; T = 1000.0; out = {}
clock = [T]; m.time.time = lambda: clock[0]
def at(t): clock[0] = T + t; m.packages_due(None); r = list(got); del got[:]; return r
put(up + '/inc/menus.php', j['own']); m.handle(None, up + '/inc/menus.php')
put(up + '/inc/planted.php', j['shell']); m.handle(None, up + '/inc/planted.php')
out['first'] = at(1); out['quiet, no version'] = at(45)
put(up + '/demo.php', j['main']); clock[0] = T + 60; m.handle(None, up + '/demo.php')
out['main file just written'] = at(61); out['30 s later'] = at(91)
put(j['bare'], j['shell']); m.handle(None, j['bare']); out['bare'] = at(92)
put(j['w'] + '/upgrade/p-1/paid/f.php', j['shell']); m.handle(None, j['w'] + '/upgrade/p-1/paid/f.php')
out['never named, 9 min'] = at(92 + 540); out['never named, 10 min'] = at(92 + 601)
m.PKG_FILES = 0; put(j['w'] + '/upgrade/q-1/paid/f.php', j['shell']); m.handle(None, j['w'] + '/upgrade/q-1/paid/f.php'); out['full'] = list(got); del got[:]
out['known'] = [m.known_official(j['own'].encode()), m.known_official((j['own'] + ' ').encode())]
print('JSON' + json.dumps(out))
PY
);
$py = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
OfficialChecksums::pluginList('demo', '11.3.2'); OfficialChecksums::known('build the index');
$mk("$sb/j.json", json_encode(['up' => $up, 'w' => $W, 'bare' => "$W/upgrade/door2.php", 'own' => $blob('11.3.2'), 'main' => $head('11.3.2'), 'shell' => $shell]));
@mkdir($root);
exec(escapeshellarg($py) . ' -B ' . implode(' ', array_map('escapeshellarg', ["$sb/ask2.py", $ctx['repo'] . '/backend/daemon/monitor.py', $root, "$sb/j.json"])) . ' 2>&1', $o);
$m = json_decode(substr((string) end($o), 4), true);
t_ok(is_array($m), 'the monitor ran: ' . substr(implode(' ', $o), -300));
$m = (array) $m;
t_eq([[], [], []], [$m['first'] ?? 0, $m['quiet, no version'] ?? 0, $m['main file just written'] ?? 0], 'the monitor waits, 60 seconds for the main file as well');
t_eq(['planted.php'], array_column($m['30 s later'] ?? [], 0), 'then only the planted file is a finding');
t_eq(['door2.php'], array_column($m['bare'] ?? [], 0), 'a shell in no package is judged at once');
t_eq([[], ['f.php']], [$m['never named, 9 min'] ?? 0, array_column($m['never named, 10 min'] ?? [], 0)], 'a package that never says what it is waits ten minutes, not longer');
t_eq([['f.php', true]], array_map(function ($x) { return [$x[0], $x[2]]; }, $m['full'] ?? []), 'when too many wait, the rest are only reported');
t_eq([true, false], $m['known'] ?? null, 'the monitor knows official content by itself too');

// ── Genuine content anywhere, whatever matched ───────────────────────────────
$names = ['a rule' => 'SG.WP.standalone_file_manager', 'ClamAV' => 'Php.Webshell.Test-1', 'a fingerprint' => 'SG.Learned.exact.incident-x', 'a flat pattern' => 'SG.PHP.long_base64'];
foreach (["$W/uploads/a.php", "$site/b.php", "$site/xk2/c.php"] as $f) {
    foreach ($names as $who => $n) {
        $mk($f, $blob('11.3.2'));
        $id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => $n, 'threat_type' => 'malware', 'severity' => 'critical', 'hash' => hash_file('sha256', $f), 'size' => 1, 'status' => 'active']);
        $r = (new Scanner())->applyThreatPolicy($f, $id, 'critical', $n);
        t_ok(is_file($f) && ($r['action'] ?? '') === 'flagged', "official content in " . substr($f, strlen($site)) . " matched by $who: reported, not moved");
    }
}
t_eq(3, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type='faulty_fingerprint' AND severity='critical'")['n'], 'the administrator is told about the wrong fingerprint, once for each file');
t_ok(!is_file("$sb/learned.json") || strpos((string) file_get_contents("$sb/learned.json"), hash('sha256', $blob('11.3.2'))) === false, 'and nothing was learned from it');
$f = $mk("$W/uploads/d.php", $blob('11.3.2') . ' ');
$id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'Php.Webshell.Test-1', 'threat_type' => 'malware', 'severity' => 'critical', 'hash' => '', 'size' => 1, 'status' => 'active']);
(new Scanner())->applyThreatPolicy($f, $id, 'critical', 'Php.Webshell.Test-1');
t_ok(!is_file($f), 'one byte changed and it is acted on');

// Written over the old version: its header still names 11.1.3.
$mk("$W/plugins/demo/demo.php", $head('11.1.3')); $f = $mk("$W/plugins/demo/inc/menus.php", $blob('11.3.2'));
$id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'SG.PHP.long_base64', 'threat_type' => 'malware', 'severity' => 'high', 'hash' => '', 'size' => 1, 'status' => 'active']);
(new Scanner())->applyThreatPolicy($f, $id, 'high', 'SG.PHP.long_base64');
t_ok(is_file($f) && !$row($f), 'a file of the newest version beside the old main file is the plugin\'s own');

// ── No list to compare with ──────────────────────────────────────────────────
OfficialChecksums::$wait = ['quiet' => 0, 'max' => 0, 'plugin' => 0];
foreach ([['one sign', $blob('paid'), true], ['a shell, two signs', $shell, false]] as [$what, $c, $stays]) {
    $f = $mk("$W/upgrade/paid-$stays/paid/inc/f.php", $c); $mk("$W/upgrade/paid-$stays/paid/paid.php", $head('3.0'));
    (new Scanner())->runPatternScan("$W/upgrade/paid-$stays", $job());
    t_eq($stays, is_file($f), "a paid plugin's package, $what: " . ($stays ? 'reported, not moved' : 'taken'));
    t_ok($row($f) !== null, "a paid plugin's package, $what: on the list");
}

// ── A script that deletes itself ─────────────────────────────────────────────
$sign = "<?php require 'wp-load.php'; \$u = get_users(['role' => 'administrator']); wp_set_current_user(\$u[0]->ID); wp_set_auth_cookie(\$u[0]->ID); @unlink(__FILE__); wp_redirect(admin_url());";
t_engines($ctx, [
    ['only deletes itself', "$site/one.php", '<?php echo 1; unlink(__FILE__);', 'self_deleting_script_review', 'medium'],
    ['and creates an administrator', "$site/two.php", "<?php require 'wp-load.php'; \$i = wp_insert_user(['user_login' => 'x', 'role' => 'administrator']); unlink(__FILE__);", 'admin_creator', 'critical'],
    ['and plants a key to sign in with', "$site/four.php", "<?php \$u = get_users(['role' => 'administrator']); update_user_meta(\$u[0]->ID, '_t', 'ZweH4vu_thj1BEWmOgGjau31HMXi'); unlink(__FILE__);", 'self_deleting_script', 'critical'],
    ['and runs what it is sent', "$site/three.php", str_replace('~', '', '<?php ev~al($_PO~ST[1]); unlink(__FILE__);'), 'self_deleting_script', 'critical'],
]);
$h = Heuristics::evaluate("$site/sapp-wp-signon.php", $sign);
t_ok(!empty($h['report_only']) || $h === null, 'a hosting panel\'s sign-on file is reported at most: ' . ($h['name'] ?? 'nothing'));
