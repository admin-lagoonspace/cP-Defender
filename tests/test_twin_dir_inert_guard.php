<?php
/**
 * Guard index.php files that run nothing are not flagged in twin folders (SERV-132).
 *
 * After the 4.41.2 install, SG.WP.php_in_twin_dir_review flagged 7 genuine
 * guard index.php files on 5 sites in one hour: revslider's
 * public/assets/assets/ and sr6/assets/assets/, and a theme's Redux
 * extensions/wbc_importer/wbc_importer/ (26-28 bytes, 3 hashes), plus 12
 * Redux guards of 79 and 87 bytes, 8 lines, on one site. They hold "Silence
 * is golden" and nothing that runs. Judged by content (at most 1 KB of
 * comments, and at most a header() 403/404 and one exit/die with a literal),
 * never by plugin, folder or layout; anything that runs keeps today's
 * behaviour, and the 4.41.2 dropper cases still act. Open findings for such
 * files are withdrawn by the next scan. Synthetic stand-ins of the same sizes.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
$P = '/home/a/public_html/wp-content/plugins/';
$T = '/home/a/public_html/wp-content/themes/';
$redux87 = "<?php\n/**\n * Silence is golden.\n *\n * @package ReduxCore 42\n */\n\n// Silence is golden.\n";
$redux79 = "<?php\n/**\n * Silence\n *\n * @package Redux\n */\n\n// Nothing to see here, move on\n";
$cases = [
    // The exact bytes of the 3 reported hashes (9a8b5cff, 27d727b2, cc0ef785).
    ['revslider assets/assets, 27 bytes', $P . 'revslider/public/assets/assets/index.php', "<?php // Silence is golden\n", null, null],
    ['revslider sr6 assets/assets, 28 bytes', $P . 'revslider/sr6/assets/assets/index.php', "<?php // Silence is golden\r\n", null, null],
    ['Redux wbc_importer twin, 26 bytes', $T . 'x/inc/extensions/wbc_importer/wbc_importer/index.php', "<?php\n// Silence is golden", null, null],
    ['Redux guard, ' . strlen($redux87) . ' bytes, 8 lines', $P . 'redux-framework/redux-core/inc/extensions/color_scheme/color_scheme/index.php', $redux87, null, null],
    ['Redux sample guard, ' . strlen($redux79) . ' bytes', $P . 'redux-framework/sample/extension/my_extension/my_extension/index.php', $redux79, null, null],
    ['a 403 header and exit', $P . 'p/a/a/index.php', "<?php\nheader('HTTP/1.0 403 Forbidden');\nexit('Silence is golden');\n", null, null],
    ['die; alone', $P . 'p/b/b/index.php', "<?php\n/* guard */\ndie;\n", null, null],
    ['a comment-only file of exactly 1 KB', $P . 'p/c/c/index.php', "<?php\n/*" . str_repeat('x', 1024 - 11) . "*/\n", null, null],
    ['echo 1', $P . 'p/d/d/index.php', "<?php echo 1;", 'php_in_twin_dir_review', 'medium'],
    ["exit of request input", $P . 'p/e/e/index.php', "<?php\nexit(\$_GET['x']);\n", 'php_in_twin_dir_review', 'medium'],
    ['an include', $P . 'p/f/f/index.php', "<?php\n// guard\ninclude 'x.php';\n", 'php_in_twin_dir_review', 'medium'],
    ['a comment-only file of 1.1 KB', $P . 'p/g/g/index.php', "<?php\n/*" . str_repeat('x', 1126 - 11) . "*/\n", 'php_in_twin_dir_review', 'medium'],
    ['a 200 header', $P . 'p/h/h/index.php', "<?php\nheader('HTTP/1.0 200 OK');\nexit;\n", 'php_in_twin_dir_review', 'medium'],
    ['an interpolated string', $P . 'p/i/i/index.php', "<?php\nexit(\"\$x\");\n", 'php_in_twin_dir_review', 'medium'],
    ['HTML after the tag closes', $P . 'p/j/j/index.php', "<?php // g ?>\n<script>x</script>\n", 'php_in_twin_dir_review', 'medium'],
    // Shakaal 2 #31: PHP ends a // or # comment at the closing tag, so what follows runs.
    ['a cookie include after ?> in a // comment', $P . 'shop5/shop5/index.php', "<?php // Silence is golden ?><?php include \$_COOKIE['f'];", 'php_in_twin_dir_review', 'medium'],
    ['the same after a # comment', $P . 'shop6/shop6/index.php', "<?php # Silence is golden ?><?php include \$_COOKIE['f'];", 'php_in_twin_dir_review', 'medium'],
    ['a guard that closes with ?> and nothing after', $P . 'p/k/k/index.php', "<?php // Silence is golden ?>\n", null, null],
];
foreach (['9a8b5cff0a3b3d19f4f12ad644c8725e1717af4ed34d2e8977522ee0a684076b', '27d727b2b6618f9a587f14f22fe01bffbfa46e4db87a68ea7df30950bad1eb1e',
          'cc0ef785ed57c816ceede58d43cee3a9a7e3acbdd158e3e5474537e0ed9ff2eb'] as $i => $sha) {
    t_eq($sha, hash('sha256', $cases[$i][2]), 'fixture ' . ($i + 1) . ' is byte for byte the reported file');
}
t_eq(1024, strlen($cases[7][2]), 'the 1 KB fixture is 1 KB');
t_eq(87, strlen($redux87), 'the Redux stand-in is 87 bytes, as on the site');
t_eq(79, strlen($redux79), 'and the sample one 79');
foreach ($cases as [$what, $p, $c, $want]) {
    $h = array_column(Heuristics::preventHits($p, $c), 'name');
    t_eq($want, in_array('php_in_twin_dir_review', $h, true) ? 'php_in_twin_dir_review' : null, "$what: the scan's rule");
}
// The ClamAV pass runs the same rules through evaluate().
foreach ($cases as [$what, $p, $c, $want]) {
    $h = Heuristics::evaluate($p, $c, true);
    $names = array_merge([$h['name'] ?? null], array_column($h['also'] ?? [], 'name'));
    t_eq($want, in_array('php_in_twin_dir_review', $names, true) ? 'php_in_twin_dir_review' : null, "$what: the ClamAV pass agrees");
}
// The monitor, through the same cases.
$m = t_monitor($ctx, array_map(function ($c) { return [$c[1], $c[2]]; }, $cases));
foreach ($cases as $i => [$what, , , $want]) {
    t_eq($want, ($m[$i][0] ?? null) === 'php_in_twin_dir_review' ? 'php_in_twin_dir_review' : null, "$what: the monitor agrees");
}

// Open findings from 4.41.2 are withdrawn by the next scan; one that runs code stays.
$sb = str_replace('\\', '/', $ctx['sandbox']);
$keep = [];
foreach ([$cases[0], $cases[3], $cases[8]] as [$what, $p, $c]) {
    $f = $sb . $p; @mkdir(dirname($f), 0755, true); file_put_contents($f, $c);
    $keep[$what] = (int) Database::insert('threats', ['file_path' => $f, 'threat_name' => 'SG.WP.php_in_twin_dir_review', 'severity' => 'medium',
        'status' => 'active', 'hash' => hash_file('sha256', $f), 'detected_at' => time()]);
}
t_eq(2, Scanner::withdrawInertGuards(), 'the two guards\' open findings are withdrawn');
$st = function ($id) { return Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status'] ?? null; };
t_eq('resolved', $st($keep[$cases[0][0]]), 'the revslider guard is no longer in the panel');
t_eq('active', $st($keep[$cases[8][0]]), 'a file that runs code stays open');
