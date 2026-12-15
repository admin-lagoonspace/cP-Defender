<?php
/**
 * PHP hidden in a file whose name should not hold PHP (SERV-75).
 *
 * A finished scan left PHP in .gif and .ico files, and the same payload in
 * .js, .css, .ttf, .tif, .m4v and .php.bak files, several of them inside
 * wp-includes: neither engine's own rules opened those names, and ClamAV,
 * which does, has no signature for these. A web
 * server does not run an image, so some other file loads it, and the finding
 * has to say that rather than let the operator think the job is done.
 *
 * The cost side matters as much: an account holds far more images than PHP, so
 * a real image costs one open and 512 bytes. Samples are inert and their words
 * split, so this file is not itself one.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$R = str_replace('\\', '/', $ctx['sandbox']) . '/home/acct/public_html/wp-content/uploads/';
$bad  = '<?php if (false) { $x = base64' . '_decode($_PO' . 'ST["x"]); }';
$word = "<?php\necho 'hello';\n";
$C = [];
foreach (['gif', 'png', 'jpg', 'ico', 'jpeg', 'webp', 'bmp', 'GIF'] as $e) {
    $C[] = ["PHP named .$e", ($e === 'GIF' ? 'a/q.' : 'a/p.') . $e, $bad, 'php_disguised', 'critical'];
}
$C[] = ['after blank lines', 'b/ws.gif', " \r\n\t\n" . $bad, 'php_disguised', 'critical'];
$C[] = ['after a byte-order mark', 'b/bom.ico', "\xEF\xBB\xBF" . $bad, 'php_disguised', 'critical'];
$C[] = ['after 600 spaces', 'b/far.png', str_repeat(' ', 600) . $bad, 'php_disguised', 'critical'];
foreach ([508, 509, 510, 511] as $n) {
    $C[] = ["with the tag across the first read ($n)", "b/edge$n.png", str_repeat(' ', $n) . $bad, 'php_disguised', 'critical'];
}
$C[] = ['with its code after the first 512 bytes', 'b/long.jpg', '<?php /* ' . str_repeat('a ', 400) . "*/\n" . substr($bad, 5), 'php_disguised', 'critical'];
$C[] = ['a short echo tag', 'b/short.gif', '<?= $_GE' . 'T["x"] ?>', 'php_disguised', 'critical'];
$C[] = ['one that only loads another file', 'b/inc.ico', '<?php @include "x.txt";', 'php_disguised', 'critical'];
$C[] = ['PHP that only prints a word', 'c/word.gif', $word, 'php_disguised_review', 'medium'];
foreach (['a real GIF' => ['r.gif', 'GIF89a' . str_repeat("\0", 900)], 'a real PNG' => ['r.png', "\x89PNG\r\n\x1a\n" . str_repeat("\1", 900)],
          'PHP after a valid header (out of scope)' => ['r2.gif', 'GIF89a' . $bad], 'a truncated JPEG' => ['r.jpg', "\xff\xd8"],
          'an HTML page named .ico' => ['r.ico', '<!DOCTYPE html><title>404</title>'], 'an XML file named .png' => ['x.png', '<?xml version="1.0"?><svg/>'],
          'blank space only' => ['s.png', str_repeat(' ', 700)]] as $what => [$f, $c]) {
    $C[] = [$what, "d/$f", $c, null, null];
}
// The same payload under the other names it was found with.
$run  = '<?php $z = gzin' . 'flate(base64' . '_decode("x")); if (false) { ev' . 'al($z); }';
$core = '/wp/wp-includes/';
foreach (["{$core}images/smilies/icon_zz.png", "{$core}js/dist/server-zz.min.js", "{$core}blocks/cover/style-zz.css",
          "{$core}Text/Diff/Engine/zz.ttf", '/wp/wp-admin/js/zz.js', '/wp/wp-admin/css/zz.css.map', "{$core}zz.txt", "{$core}zz.inc",
          'e/zz.tif', 'e/zz.m4v', 'e/zz.woff2', 'e/zz.js', 'e/zz.css', 'e/index.php.bak', 'e/index.php.old'] as $f) {
    $C[] = ["the payload as $f", ltrim($f, '/'), $run, 'php_disguised', 'critical'];
}
$C[] = ['a script in wp-includes that only reads a request', 'wp/wp-includes/js/rq.js', '<?php echo $_GE' . 'T["x"];', 'php_disguised', 'critical'];
$C[] = ['PHP in wp-includes that only prints', 'wp/wp-includes/js/pr.js', $word, 'php_disguised_review', 'medium'];

// PHP that is honestly there.
$C[] = ['a stylesheet built by PHP', 'f/theme.css', '<?php header("Content-type: text/css"); include "c.php"; ?> a{}', null, null];
$C[] = ['a script built by PHP', 'f/app.js', '<?php require "../c.php"; echo json_encode($x); ?>', null, null];
$C[] = ['an administrator\'s own backup', 'f/index.php.bak', '<?php require "wp-blog-header.php"; $x = $_GE' . 'T["p"]; $f($x);', null, null];
$C[] = ['a real script that names eval', 'f/j.js', 'function a(){eval(atob("x"))}', null, null];
$C[] = ['a real script in wp-includes', 'wp/wp-includes/js/jq.js', '/*! jq */ eval(x);', null, null];
foreach (["txt", "inc", "stub", "tpl"] as $e) {
    $C[] = ["a plugin's .$e template holding PHP", "v/wp-content/plugins/zz/vendor/q/t.$e", $run, null, null];
}
foreach ($C as &$c) { $c[1] = $R . $c[1]; }
unset($c);
t_engines($ctx, $C);

// ── The same files, read from disk ───────────────────────────────────────────
Database::setSetting('auto_quarantine', '1');
Database::setSetting('policy_high_action', 'delete');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $R]);
$C[] = ['an empty file', $R . 'd/empty.gif', '', null, null];
foreach ($C as [, $p, $c]) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); }
$m = t_monitor($ctx, array_map(function (array $c): array { return [$c[1], '']; }, $C), true);
foreach ($C as $i => [$what, , , $n, $sev]) {
    $got = ($m[$i][0] ?? null) === 'not opened' ? [null, null] : ($m[$i] ?? null);
    t_eq([$n === null ? null : 'SG.WP.' . $n, $sev], $got, "from disk, the monitor: $what");
}
// Not opened by the scan at all is as good as clean; say which it is.
foreach (['txt', 'inc', 'stub', 'tpl'] as $e) {
    $f = "/h/public_html/wp-content/plugins/zz/vendor/q/t.$e";
    t_ok(!Heuristics::disguiseName($f) && !Heuristics::shouldInspect($f, 500), "a .$e template in a plugin is not opened");
}
$sc = new Scanner();
$kc = new ReflectionMethod(Scanner::class, 'kitCheck');
if (PHP_VERSION_ID < 80100) { $kc->setAccessible(true); }
foreach ($C as [$what, $p, $c, $n]) {
    $t = $kc->invoke($sc, $p, $job);
    t_eq($n, $t['name'] ?? null, "from disk, the ClamAV walk: $what");
    t_eq($n !== 'php_disguised', is_file($p), "$what: " . ($n === 'php_disguised' ? 'taken away' : 'left in place'));
}
$row = Database::fetchOne("SELECT * FROM threats WHERE threat_name='SG.WP.php_disguised' ORDER BY id LIMIT 1");
t_eq('quarantined', $row['status'], 'quarantined, though the policy says delete');
t_eq($bad, (string) @file_get_contents((string) $row['quarantine_path']), 'with the bytes intact');
t_contains($row['detail'], 'another file on this site probably loads this one', 'the finding says to look for the file that loads it');
t_contains($row['detail'], 'does not clean the site', 'and does not say the site is clean');
$row = Database::fetchOne("SELECT * FROM threats WHERE threat_name='SG.WP.php_disguised_review' LIMIT 1");
t_contains($row['detail'], 'Suspected', 'the harmless one is called suspected');

// ── The two PHP files a finished scan also missed ────────────────────────────
$hid = "<?php\n\$a = 'x';\nev" . 'al(gzin' . 'flate(base64' . "_decode('" . str_repeat('QUFB', 1400) . "')));\n";
$two = "<?php\n\$a = base64" . "_decode('" . str_repeat('QUFB', 60) . "');\n" . str_repeat("// pad pad pad pad\n", 3600) . "@ev" . "al(\$a);\n";
t_engines($ctx, [
    ['cache.php in a repeated folder', '/home/a/public_html/wp-content/uploads/images/images/images/cache.php', $hid, 'eval_in_repeated_dir', 'critical'],
    ['deeper in a repeated folder', '/home/a/public_html/images/images/images/x/cache.php', $hid, 'eval_in_repeated_dir', 'critical'],
    ['a 71 KB file in the web root', '/home/a/public_html/zz.php', $two, 'eval_decoded_payload', 'high'],
    ['the same cache.php in an ordinary folder', '/home/a/public_html/inc/cache.php', $hid, 'eval_decoded_payload', 'high'],
    ['a harmless file in a repeated folder', '/home/a/public_html/images/images/images/i.php', "<?php\necho 1;", null, null],
    ['only twice', '/home/a/public_html/images/images/i.php', "<?php\necho base64" . "_decode('eA==');", null, null],
    ['decoding without running', '/home/a/public_html/inc/d.php', "<?php\n\$x = base64" . "_decode(\$y); assert(\$x instanceof Z);", null, null],
]);
t_eq('eval_in_repeated_dir', Prevent::indicatorRule('SG.WP.eval_in_repeated_dir'), 'quarantined with a copy');
t_ok(in_array('eval_decoded_payload', Heuristics::reportOnlyRules(), true), 'hidden code anywhere else is reported, not moved');

// The fallback walk, without ClamAV, sees images too.
$f = $R . 'e/one.gif'; @mkdir(dirname($f), 0777, true); file_put_contents($f, $bad . "\n");
$sc->runPatternScan($R . 'e', $job);
t_ok(!is_file($f), 'a scan without ClamAV takes it away as well');

// The monitor answers media names from a list, for speed: the same list.
$src = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
preg_match("/_MEDIA_EXT = frozenset\('([^']+)'\s*'([^']+)'/", $src, $mm);
$n = 0;
foreach (explode(' ', ($mm[1] ?? '') . ($mm[2] ?? '')) as $e) { $n++; t_ok(preg_match(Heuristics::MEDIA_NAME, "a.$e") === 1, ".$e is a media name in both engines"); }
t_eq(27, $n, 'every name the pattern knows is in the list');
