<?php
/**
 * The ALFA toolkit's own folder was walked past (SERV-76).
 *
 * A finished scan left a folder holding command scripts with an .alfa name,
 * links to the server's root, and copies of several sites' settings files
 * with their database passwords. Nothing opened an .alfa file, and a settings
 * file is not malware by its content.
 *
 * What must never happen is as important. The folder sits beside the
 * customer's real index.php, so nothing outside it is touched. A copied
 * settings file is byte for byte the live one, so its fingerprint must not be
 * learned. And a password must not reach a log, a row or an alert.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$B = str_replace('\\', '/', $ctx['sandbox']) . '/home/acct/public_html';
$mk = function (string $p, string $c) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); };
$PW = 'zz-FAKE-pw-7731';
$cfg = "<?php\ndefine('DB_NAME', 'x'); define('DB_PASSWORD', '$PW');\n";

// ── The name ─────────────────────────────────────────────────────────────────
foreach (['/a/ALFA_DATA' => '/a/ALFA_DATA', '/a/ALFA_DATA/alfacgiapi/x.alfa' => '/a/ALFA_DATA', '/a/ALFA_DATA__0aF3/b' => '/a/ALFA_DATA__0aF3',
          '/a/ALFA_DATA/ALFA_DATA/c' => '/a/ALFA_DATA', '/a/MY_ALFA_DATA/b' => null, '/a/ALFA_DATABASE/b' => null, '/a/alfacgiapi/b' => null] as $p => $w) {
    t_eq($w, ToolkitFolder::of($p), "the top folder of $p");
}

// ── What a file in it is ─────────────────────────────────────────────────────
foreach ([['WordPress settings', $cfg, 'configs'],
          ['WHMCS-style settings', "<?php\n\$db_host = 'localhost'; \$db_username = 'u'; \$db_password = '$PW';", 'configs'],
          ['Joomla settings', "<?php class JConfig { public \$host = 'h'; public \$user = 'u'; public \$password = '$PW'; }", 'configs'],
          ['a Laravel .env', "DB_HOST=127.0.0.1\nDB_PASSWORD=$PW\n", 'configs'],
          ['Drupal settings', "<?php \$databases = ['database' => 'd', 'password' => '$PW'];", 'configs'],
          ['Magento settings', "<config><dbname>x</dbname><password><![CDATA[$PW]]></password></config>", 'configs'],
          ['a settings template with no password', "DB_PASSWORD=\n", null],
          ['a Perl script', "#!/usr/bin/perl\nprint 1;\n", 'scripts'], ['a Python script', "#!/usr/bin/env python\n", 'scripts'],
          ['a shell script', "#!/bin/sh\nid\n", 'scripts'], ['a Perl script with no first line', "use strict;\nprint 1;\n", 'scripts'],
          ['any PHP', '<?php echo 1;', 'scripts'], ['a shell that sets a password', '<?php $password = "x1"; $user = "u"; @sys' . 'tem($c);', 'scripts'],
          ['a CSV', "name,total\nuse of funds,3\n", null], ['plain HTML', '<html>index</html>', null]] as [$what, $c, $w]) {
    t_eq($w, ToolkitFolder::kind('/a/ALFA_DATA/f.alfa', $c), "$what is " . ($w ?? 'neither'));
}

// ── A scan ───────────────────────────────────────────────────────────────────
Database::setSetting('auto_quarantine', '0');
Database::setSetting('policy_high_action', 'delete');
$mk("$B/index.php", $cfg . '/* the customer\'s own */');
$mk("$B/wp-config.php", $cfg);
$mk("$B/ALFA_DATA/alfacgiapi/perl.alfa", "#!/usr/bin/perl -w\n# inert\n");
$mk("$B/ALFA_DATA/index.php", "<?php\n// Silence is gold.\n");
foreach (['other1~site', 'other2~site', 'other3~site'] as $n) { $mk("$B/ALFA_DATA/alfasymlink/$n.txt", $cfg); }
$mk("$B/ALFA_DATA/notes.csv", "a,b\n1,2\n");
$linked = @symlink('/', "$B/ALFA_DATA/root") && @symlink('../index.php', "$B/ALFA_DATA/own");

$job = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => $B]);
(new Scanner())->runPaths([$B], $job, 'custom');
$rows = Database::fetchAll('SELECT * FROM threats WHERE scan_job_id=? ORDER BY id', [$job]);
$by = [];
foreach ($rows as $r) { $by[$r['threat_name']][] = $r; }
t_eq(1, count($by['SG.WP.attack_toolkit_dir'] ?? []), 'one finding for the folder, not one per file');
$d = $by['SG.WP.attack_toolkit_dir'][0] ?? [];
t_eq('high', $d['severity'] ?? null, 'high');
t_eq('active', $d['status'] ?? null, 'and left in place');
t_eq(3, count($by['SG.WP.copied_site_config'] ?? []), 'three copied settings files');
t_eq(2, count($by['SG.WP.attack_toolkit_file'] ?? []), 'the script and the index page');
foreach (array_merge($by['SG.WP.copied_site_config'] ?? [], $by['SG.WP.attack_toolkit_file'] ?? []) as $r) {
    t_eq(['critical', 'quarantined', false], [$r['severity'], $r['status'], is_file($r['file_path'])], basename($r['file_path']) . ' quarantined, not deleted');
    t_ok(is_file((string) $r['quarantine_path']), 'with a copy to put back');
}
t_ok(is_file("$B/index.php") && is_file("$B/wp-config.php"), 'the customer\'s own files beside the folder are untouched');
t_ok(is_file("$B/ALFA_DATA/notes.csv"), 'a file that neither runs nor holds a password stays');
t_eq(null, LearnedSignatures::match($cfg), 'the live settings file, same bytes, has not become a fingerprint');
t_eq(null, LearnedSignatures::match("<?php\n// Silence is golden.\n"), 'nor has WordPress\'s empty index.php');
if ($linked) {
    t_contains($d['detail'], '2 link(s), 1 of them to outside this account', 'links are counted, and those that leave the account named');
    t_ok(is_link("$B/ALFA_DATA/root") && is_link("$B/ALFA_DATA/own"), 'and neither followed nor moved');
} else { echo "  --   symbolic links cannot be made here; not tested\n"; }

// One alert, with the number, and the password nowhere.
$ev = Database::fetchAll("SELECT * FROM security_events WHERE type='attack_toolkit'");
t_eq(1, count($ev), 'one alert for the administrator');
t_contains($ev[0]['description'], '3 copied settings file(s)', 'it says how many');
t_contains($ev[0]['description'], 'Change those database passwords', 'and what to do');
t_ok(strpos($ev[0]['description'], 'other1') === false, 'and names no other account');
$pdo = Database::get();
foreach ($pdo->query("SELECT name FROM sqlite_master WHERE type='table'")->fetchAll(PDO::FETCH_COLUMN) as $tab) {
    t_ok(strpos(json_encode($pdo->query("SELECT * FROM \"$tab\"")->fetchAll(PDO::FETCH_ASSOC)) ?: '', $PW) === false, "the password is not in table $tab");
}
$seen = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($ctx['sandbox'], FilesystemIterator::SKIP_DOTS)) as $f) {
    if ($f->isLink() || !$f->isFile() || !preg_match('/\.(?:log|json|txt|jsonl)$/', $f->getFilename())) { continue; }
    if (strpos((string) file_get_contents($f->getPathname()), $PW) !== false) { $seen[] = $f->getPathname(); }
}
t_eq([], $seen, 'nor in any log or store');

// The customer's own page.
$rep = json_encode(UserReport::build('acct', dirname($B)), JSON_UNESCAPED_SLASHES);
t_ok(strpos($rep, 'other1') === false && strpos($rep, 'other2') === false, 'the customer\'s panel does not name the other accounts');
t_contains($rep, 'public_html/ALFA_DATA', 'it does show the folder');

// ── Nothing to act on ────────────────────────────────────────────────────────
@mkdir("$B/e/ALFA_DATA__9f", 0777, true);
$mk("$B/c/ALFA_DATA/report.csv", "a,b\n");
foreach (["$B/e/ALFA_DATA__9f" => 'an empty folder', "$B/c/ALFA_DATA" => 'a folder holding a CSV'] as $p => $what) {
    $r = (new Scanner())->toolkitCheck($p);
    t_eq([1, 0, 0], [count($r['threats']), $r['configs'], $r['scripts']], "$what: the folder is reported and nothing is acted on");
}
t_ok(is_file("$B/c/ALFA_DATA/report.csv"), 'the CSV is still there');
$r = (new Scanner())->toolkitCheck("$B/wp-content");
t_eq([], $r['threats'], 'a folder that is not the toolkit\'s is never judged this way');

// Bounds.
for ($i = 0; $i < 505; $i++) { $mk("$B/big/ALFA_DATA/f$i.csv", 'a'); }
$mk("$B/big/ALFA_DATA/1/2/3/4/5/deep.alfa", "#!/bin/sh\n");
$x = ToolkitFolder::examine("$B/big/ALFA_DATA", dirname($B));
t_eq([500, true], [$x['files'], $x['more']], 'five hundred files, then it says there are more');

// ── The monitor hands the folder to this code ────────────────────────────────
$m = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_contains($m, "'toolkit-check', d]", 'the monitor runs the same check');
t_contains(t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php'), 'walkFiles', 'php'), 'toolkitSeen', 'the ClamAV walk looks for the folder');
t_contains(t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php'), 'getPhpFiles', 'php'), 'toolkitSeen', 'and so does the walk without ClamAV');
