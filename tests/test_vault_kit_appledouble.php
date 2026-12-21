<?php
/**
 * macOS AppleDouble metadata is not the vault kit's font payload (SERV-149).
 *
 * 18 Dec 2026, one site: SG.WP.vault_kit_payload quarantined 9 files under
 * __MACOSX/<theme>/fonts/revicons/._*.woff2/.woff/.ttf, from a zip made on a
 * Mac. 537-594 bytes, 5 distinct hashes, every one starting 00 05 16 07: the
 * AppleDouble header, no PHP, no eval, no base64. The rule saw "a hidden file
 * named as a font that is not a font" and took them.
 *
 * Now a valid AppleDouble file (magic, version 2, an entry table that fits,
 * every entry inside the file) with no PHP anywhere is left alone, in the
 * scan (VaultKit::judge, its only writer in PHP; ClamAV never names it) and in the monitor.
 * Never by the ._ name or the __MACOSX folder: content decides. AppleDouble
 * with PHP appended, PHP under the name with no header, and a truncated
 * header are still taken. The ones already quarantined are listed once for
 * the operator; none is restored.
 *
 * Inert fixtures: the PHP is `echo 1;`.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/VaultKit.php';
require_once $ctx['repo'] . '/backend/lib/ThreatStore.php';
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/ad';

/** An AppleDouble file as macOS writes one beside a font: Finder info + resource fork. */
$ad = function (int $total = 560): string {
    $n = 2;
    $hdr = "\x00\x05\x16\x07\x00\x02\x00\x00" . str_pad('Mac OS X', 16) . pack('n', $n);
    $fiOff = 26 + 12 * $n; $fiLen = 32;
    $rfOff = $fiOff + $fiLen; $rfLen = $total - $rfOff;
    $hdr .= pack('NNN', 9, $fiOff, $fiLen) . pack('NNN', 2, $rfOff, $rfLen);
    return $hdr . str_pad('ATTR', $fiLen, "\x00") . str_repeat("\x00", $rfLen);
};
$mk = function (string $rel, string $body) use ($sb): string {
    $p = "$sb/site/$rel"; @mkdir(dirname($p), 0755, true); file_put_contents($p, $body); return $p;
};
$rule = function (string $p): ?string { $j = VaultKit::judge($p); return $j['name'] ?? null; };

$good = $ad();
t_eq(560, strlen($good), 'the stand-in is the size of the ones taken (537-594 bytes)');
t_ok(VaultKit::appleDoubleBytes($good), 'a header as macOS writes it is recognised');

$p1 = $mk('wp-content/themes/t/__MACOSX/fonts/revicons/._revicons.woff2', $good);
t_eq(null, $rule($p1), 'THE FALSE POSITIVE: macOS metadata beside a font is not the kit\'s payload');
$p2 = $mk('wp-content/uploads/.core.ttf', $good);
t_eq(null, $rule($p2), 'the same content under any hidden font name is left alone: content decides, not the folder');

$php = '<' . '?php echo 1;';
$p3 = $mk('wp-content/themes/t/__MACOSX/fonts/._x.woff2', $good . $php);
t_eq('vault_kit_payload', $rule($p3), 'AppleDouble with PHP appended is still taken');
$p4 = $mk('wp-content/themes/t/__MACOSX/fonts/._y.woff2', $php . str_repeat(' ', 500));
t_eq('vault_kit_payload', $rule($p4), 'PHP under the ._ name and in __MACOSX, without the header: taken (names are copied)');
$trunc = substr($good, 0, 26) . pack('NNN', 9, 50, 4000) . pack('NNN', 2, 82, 4000) . $php;
$p5 = $mk('wp-content/themes/t/__MACOSX/fonts/._z.ttf', $trunc);
t_eq('vault_kit_payload', $rule($p5), 'a header whose entries do not fit the file, with PHP: taken');
$p6 = $mk('wp-content/themes/t/__MACOSX/fonts/._w.ttf', substr($good, 0, 300));
t_eq('vault_kit_payload', $rule($p6), 'a truncated header is not excused, PHP or not');
$p7 = $mk('wp-content/themes/t/__MACOSX/fonts/._v.woff', str_repeat('A', 560));
t_eq('vault_kit_payload', $rule($p7), 'the ._ name alone excuses nothing');
$short = $good; $short[25] = "\x00";        // zero entries
t_ok(!VaultKit::appleDoubleBytes($short), 'a header with no entries is not one');
t_ok(!VaultKit::appleDoubleBytes($good . '<?= 1 ?>'), 'nor one with a short echo tag');

// ── The monitor says the same ───────────────────────────────────────────────
$py = t_python();
if ($py === null) { echo "NEEDS-LINUX no Python to run the monitor with\n"; }
else {
    $script = "$sb/ask_monitor.py";
    file_put_contents($script, "import sys\nsys.path.insert(0, sys.argv[1])\nimport monitor as m\n"
        . "print(','.join(str((m.vault_kit(p) or ('none',))[0]) for p in sys.argv[2:]))\n");
    $out = []; $rc = 1;
    exec(escapeshellarg($py) . ' ' . escapeshellarg($script) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon')
         . ' ' . implode(' ', array_map('escapeshellarg', [$p1, $p2, $p3, $p4, $p5, $p6, $p7])) . ' 2>&1', $out, $rc);
    t_eq('none,none,vault_kit_payload,vault_kit_payload,vault_kit_payload,vault_kit_payload,vault_kit_payload',
         trim((string) end($out)), 'the monitor agrees on all seven (rc ' . $rc . ')');
}

// ── What was taken before is listed once, by content ────────────────────────
$q = "$sb/quarantine"; @mkdir($q, 0700, true);
file_put_contents("$q/a", $good); file_put_contents("$q/b", $good . $php);
$ids = [];
foreach (['a' => '/home/acct/public_html/__MACOSX/f/._a.woff2', 'b' => '/home/acct/public_html/__MACOSX/f/._b.woff2'] as $k => $orig) {
    $ids[$k] = (int) ThreatStore::record(['file_path' => $orig, 'threat_name' => 'SG.WP.vault_kit_payload', 'threat_type' => 'backdoor',
        'severity' => 'critical', 'hash' => str_repeat($k, 64), 'size' => 560, 'status' => 'quarantined', 'detail' => 't']);
    Database::query("UPDATE threats SET quarantine_path=? WHERE file_path=?", ["$q/$k", $orig]);
}
$db = Database::get();
$db->exec("DELETE FROM settings WHERE key='appledouble_taken_4421'");
$m = new ReflectionMethod('Database', 'migrate'); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); } $m->invoke(null, $db);
$ev = Database::fetchAll("SELECT * FROM security_events WHERE type='appledouble_taken_review'");
t_eq(1, count($ev), 'the macOS files already quarantined are listed for the operator');
t_ok(strpos((string) $ev[0]['raw_data'], '._a.woff2') !== false && strpos((string) $ev[0]['raw_data'], '._b.woff2') === false,
     'the metadata file is listed; the one with PHP in it is not');
$listed = json_decode((string) Database::setting('appledouble_taken_ids', '[]'), true);
t_eq(1, count((array) $listed), 'and only it is offered for restore in the panel');
t_eq('quarantined', Database::fetchOne("SELECT status FROM threats WHERE file_path LIKE '%._a.woff2'")['status'], 'nothing is restored automatically');
$m->invoke(null, $db);
t_eq(1, count(Database::fetchAll("SELECT id FROM security_events WHERE type='appledouble_taken_review'")), 'once');

$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'loadTwinTaken'), 'API.appleDoubleTaken()', 'the Settings list shows them with a Restore button');
