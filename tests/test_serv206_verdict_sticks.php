<?php
/**
 * SERV-206: "not malware" sticks, however the finding was closed.
 *
 * Prod, 24 Dec 2026: Loginizer 2.1.5's init.php (sha 6ae67d468932805f...) was
 * marked not malware and raised again as 198032 three hours later. Cause:
 * 198029 had been closed by an UPDATE of threats.status in the database, which
 * writes no file_verdicts row, so nothing stood in the way of the next scan.
 * The engines now also honour a finding closed as not malware on the same
 * bytes at the same path, and `serverscrub not-malware <id>` does what the
 * panel does, for a shell.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$d = "$sb/home/brand/public_html/wp-content/plugins/loginizer-security"; @mkdir($d, 0755, true);
$f = "$d/init.php"; file_put_contents($f, "<?php // Loginizer 2.1.5 stand-in\n");
$sha = hash_file('sha256', $f);
$row = function (string $name) use ($f, $sha) {
    return ['file_path' => $f, 'threat_name' => $name, 'threat_type' => 'heuristic', 'severity' => 'high', 'status' => 'active', 'hash' => $sha, 'detected_at' => time()];
};

// As on prod: closed by hand, no verdict row.
$id = (int) Database::insert('threats', $row('SG.WP.login_password_capture'));
Database::query("UPDATE threats SET status='not_malware' WHERE id=?", [$id]);
t_eq(0, (int) Database::fetchOne('SELECT COUNT(*) n FROM file_verdicts')['n'], 'the prod case: no verdict row was written');
foreach (['SG.WP.login_password_capture', 'SG.WP.login_password_capture.recurring', 'SG.Learned.exact.SG.WP.login_password_capture', 'Php.Malware.Other'] as $n) {
    t_eq(null, ThreatStore::record($row($n)), "the same bytes at the same path are not raised again as $n");
}
// Other bytes, or another path, are judged as ever.
file_put_contents($f, "<?php // Loginizer 2.1.6 stand-in\n");
$other = $row('SG.WP.login_password_capture'); $other['hash'] = hash_file('sha256', $f);
t_ok(ThreatStore::record($other) !== null, 'changed bytes at the same path are a new finding: an update can bring real malware');
$elsewhere = $row('SG.WP.login_password_capture'); $elsewhere['file_path'] = "$sb/home/other/public_html/wp-content/plugins/loginizer-security/init.php";
t_ok(ThreatStore::record($elsewhere) !== null, 'a finding closed by hand is never carried to another site');

// The monitor reads the same.
$py = t_python();
if ($py === null) { t_ok(false, 'a Python to run the monitor with'); } else {
    $s = "import sys, os, sqlite3, importlib.util\nos.environ['SG_ROOT'] = sys.argv[2]\n"
       . "sp = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)\n"
       . "c = sqlite3.connect(':memory:'); c.execute('CREATE TABLE file_verdicts (id INTEGER PRIMARY KEY, file_path TEXT, sha256 TEXT, verdict TEXT)')\n"
       . "c.execute('CREATE TABLE threats (file_path TEXT, hash TEXT, status TEXT, action_taken TEXT, detail TEXT)')\n"
       . "c.execute(\"INSERT INTO threats (file_path, hash, status) VALUES ('/home/b/x.php', '" . $sha . "', 'not_malware')\")\n"
       . "print('R', m.is_cleared(c, '/home/b/x.php', '" . strtoupper($sha) . "'.lower()), m.is_cleared(c, '/home/b/y.php', '" . $sha . "'), m.is_cleared(c, '/home/b/x.php', '0' * 64))\n";
    file_put_contents("$sb/v206.py", $s);
    exec(escapeshellarg($py) . ' ' . escapeshellarg("$sb/v206.py") . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py') . ' ' . escapeshellarg($sb) . ' 2>&1', $o);
    t_eq('R True False False', (string) end($o), 'the monitor honours a finding closed by hand: these bytes at this path, nothing else');
}

// A verdict withdrawn stops counting, even though its finding still reads not malware.
$g = "$sb/home/brand/public_html/wp-content/plugins/other/x.php"; @mkdir(dirname($g), 0755, true); file_put_contents($g, "<?php // other\n");
$gid = (int) Database::insert('threats', ['file_path' => $g, 'threat_name' => 'SG.WP.x', 'threat_type' => 'heuristic', 'severity' => 'high', 'status' => 'active', 'hash' => hash_file('sha256', $g), 'detected_at' => time()]);
$v = Verdicts::clearThreat($gid, 'test', 'tester');
t_ok(Verdicts::isCleared($g, hash_file('sha256', $g)), 'marked through the panel: cleared');
Verdicts::revoke((int) $v['verdict_id']);
t_ok(!Verdicts::isCleared($g, hash_file('sha256', $g)), 'and once that verdict is withdrawn, reportable again: the closed finding does not stand in for it');

// The shell has the panel's command now, so nobody edits the database again.
$cli = (string) file_get_contents($ctx['repo'] . '/backend/cli/serverscrub.php');
t_contains($cli, "case 'not-malware':", 'serverscrub not-malware <id> exists');
t_contains($cli, 'Verdicts::clearThreat($id', 'and writes the verdict the panel writes');
