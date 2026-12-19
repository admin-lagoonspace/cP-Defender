<?php
/**
 * Two genuine files that were taken or reported, and their lookalikes that still are.
 *
 * SERV-125 (prod, 17 Dec 2026): php_in_uploads quarantined
 * wp-content/uploads/backwpup-restore/index.php on a production site: 99
 * bytes, three lines, sha256 76e7cd67..., the 404 stub BackWPup's
 * WorkingDirectoryProtector writes (byte for byte what WPForms writes, which
 * was already pinned to WPForms' folders only). Now pinned to both places.
 * Only those bytes there: one changed byte, or the folder name alone,
 * excuses nothing, and a stub that reads the request or evals is taken.
 *
 * SERV-127 (Shakaal, finding 19): GoDaddy's mu-plugins/sso.php raised
 * auth_cookie_in_dropin CRITICAL on any site without a verdict. Pinned by
 * sha256 and place, not a finding; the file itself is not in this public
 * repository, so the pin is asserted here and the file in genuine-real.sh.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);

$stub = "<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n";
t_eq('76e7cd6781911a19d14c02f36b30ef35ebf891c9bcff7bdce70b366f66d06c6f', hash('sha256', $stub), 'the fixture is the 99-byte stub quarantined on production');

$list = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/withdrawn-false-positives.json'), true);
$pin = function (string $rule, string $sha) use ($list) {
    foreach ((array) ($list[$rule]['files'] ?? []) as $e) { if (($e['sha256'] ?? '') === $sha) { return $e; } }
    return null;
};
$p = $pin('php_in_uploads', hash('sha256', $stub));
t_ok($p !== null && preg_match($p['place'], '/home/a/public_html/wp-content/uploads/backwpup-restore/index.php') === 1,
     'the shipped pin covers BackWPup\'s restore folder');
t_ok($p !== null && preg_match($p['place'], '/home/a/public_html/wp-content/uploads/wpforms/cache/index.php') === 1,
     'and still WPForms\' folders: one sha256 has one entry, a second would replace the first');
$sso = $pin('auth_cookie_in_dropin', '5189fd1ef9d519d2c1e8a1118e81a093147c767e3773b6ec5fd860b0afd50c7d');
t_eq('none', $sso['exempt'] ?? null, 'GoDaddy sso.php is not a finding at all (finding 19)');
t_ok($sso !== null && preg_match($sso['place'], '/home/a/public_html/wp-content/mu-plugins/sso.php') === 1
     && preg_match($sso['place'], '/home/a/public_html/wp-content/plugins/x/sso.php') === 0, 'at the place GoDaddy puts it only');

$dir = "$sb/home/a/public_html/wp-content/uploads/backwpup-restore";
@mkdir($dir, 0755, true);
$variants = [
    'the stub'               => [$stub, false],
    // Pinned by its bytes only: one changed byte is judged as any upload (the WPForms rule).
    // Changed on purpose (SERV-86, Shakaal 1 to verify): a variant with one
    // sign (the uploads place) is reported, not taken; with a sign about what
    // the code does as well, it is taken. Either way the folder name excuses
    // nothing: it is a finding.
    'the stub, CRLF'         => [str_replace("\n", "\r\n", $stub), 'report'],
    'reads $_GET'            => [$stub . "echo \$_GET['x'];\n", 'report'],
    'evals the request'      => ["<?php header('Status: 404 Not Found'); eval(\$_REQUEST['c']);\n", true],
    'decodes and runs'       => ["<?php header( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' ); system(base64_decode(\$_POST['c']));\n", true],
];
$mon = [];
foreach ($variants as $what => [$c, $bad]) {
    $f = "$dir/index.php";
    file_put_contents($f, $c);
    $h = Heuristics::evaluate($f, $c);
    if ($bad === 'report') {
        t_ok($h !== null && !empty($h['report_only']), "$what in backwpup-restore/: one sign, so reported, not excused (got " . ($h['name'] ?? 'nothing') . ')');
    } elseif ($bad) {
        t_ok($h !== null && empty($h['report_only']), "$what in backwpup-restore/: taken, the folder name excuses nothing (got " . ($h['name'] ?? 'nothing') . ')');
    } else {
        t_eq(null, $h['name'] ?? null, "$what in backwpup-restore/: not a finding");
        t_ok(GenuineFiles::excuse('SG.WP.php_in_uploads', $f) !== null, "$what: excused by its exact bytes at this place");
    }
    $mon[] = ["$dir/index.php", $c];
}
// Scan, auto-quarantine on: the genuine stub stays, byte for byte.
file_put_contents("$dir/index.php", $stub);
Database::setSetting('auto_quarantine', '1');
$j = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $dir, 'requested_by' => '@cli']);
(new Scanner())->runPatternScan("$sb/home/a/public_html", $j); clearstatcache();
t_eq($stub, (string) @file_get_contents("$dir/index.php"), 'a scan leaves BackWPup\'s stub where it was');
t_eq(0, (int) Database::fetchOne('SELECT COUNT(*) c FROM threats WHERE scan_job_id=?', [$j])['c'], 'and records nothing');

require_once __DIR__ . '/engines.php';
$m = t_monitor($ctx, $mon);
if (($m[0][0] ?? null) !== 'not opened') {
    $i = 0;
    foreach ($variants as $what => [$c, $bad]) {
        t_eq((bool) $bad, ($m[$i][0] ?? null) !== null, "monitor, $what: " . ($bad ? 'found' : 'not a finding'));
        $i++;
    }
}
