<?php
/**
 * SERV-201: obfuscated PHP hidden in a JavaScript library's dist/ folder.
 *
 * Prod, 22 Dec: two PHP files inside a bundled carousel library's dist/
 * folder, which ships no PHP. A: 14,864 bytes, 11 functions with junk names of
 * 11-19 letters, 235 string pieces, 7 chr calls, 1 strrev, 7 variable-function
 * calls, 1 include. B: 44,071 bytes, one 30,988-character literal decoded with
 * ord/chr, md5 and time through 8 variable-function calls, 1 include. 0 rows in
 * threats; a full scan had already passed the account.
 *
 * Now, in scan and monitor alike: PHP in a folder (or the dist/build/min/js/
 * css folder up to 2 levels above) that otherwise holds only static files,
 * at least 3, is reported; with one more sign (variable calls fed by pieces or
 * decoding, a literal over 20,000 characters, 5+ random function names, code
 * it builds and runs) it is quarantined. Their fingerprints ship with SERV-200.
 * The folder test lists at most 200 entries and reads nothing else.
 *
 * Shapes are built here and are inert: nothing reads a request, nothing runs.
 * They are written to disk only on Linux.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

mt_srand(201);
$junk = function (int $n): string { $s = ''; $c = 'bcdfghjklmnpqrstvwxz'; while ($n-- > 0) { $s .= $c[mt_rand(0, 19)]; } return $s; };
$fns = ''; for ($i = 0; $i < 11; $i++) { $fns .= 'function ' . $junk(11 + $i % 9) . '($q){return $q;}'; }
$pieces = implode('.', array_map(function ($i) { return "'" . chr(97 + $i % 26) . "'"; }, range(1, 235)));
$A = "<?php\n$fns\$p=$pieces;\$n=chr(116).chr(114).chr(105).chr(109);\$r=strrev('mirt');"
   . "\$a=\$n;\$b=\$n;\$c=\$n;\$a(\$p);\$b(\$p);\$c(\$p);\$a(1);\$b(2);\$c(3);\$a(4);@include __DIR__.'/x.txt';\n";
$lit = ''; $abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'; for ($i = 0; $i < 31000; $i++) { $lit .= $abc[mt_rand(0, 61)]; }
$B = "<?php\n\$d='$lit';\$k=md5((string) time());\$o='';for(\$i=0;\$i<8;\$i++){\$o.=chr(ord(\$d[\$i])^1);}"
   . "\$f='trim';\$f(\$o);\$f(\$k);\$f(\$d);\$f(1);\$f(2);\$f(3);\$f(4);\$f(5);@include __DIR__.'/y.txt';\n";
$plain = "<?php\n// A small helper.\nfunction zq_sum(array \$a) { return array_sum(\$a); }\n";

t_ok(Heuristics::junkNames($A), 'eleven functions with junk names read as random names');
t_ok(!Heuristics::junkNames("<?php function get_options(){} function render_section(){} function sanitize_value(){} function enqueue_assets(){} function register_blocks(){}"),
     'ordinary function names do not');
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Heuristics.php');
t_contains(t_fn_body($src, 'staticOnly', 'php'), 'STATIC_LIST_MAX', 'the folder listing is bounded');

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (the rest runs in docker: it writes the inert shapes into library trees)\n";
    return;
}

$sb = $ctx['sandbox'];
$static = ['owl.carousel.js', 'owl.carousel.min.js', 'owl.carousel.css', 'LICENSE', 'README.md'];
$tree = function (string $d, array $files) { @mkdir($d, 0755, true); foreach ($files as $f) { file_put_contents("$d/$f", '/* static */'); } };
$theme = "$sb/home/a/public_html/wp-content/themes/t/assets/plugins";
$plug  = "$sb/home/a/public_html/wp-content/plugins/p/assets";
foreach (['OwlCarousel' => $static, 'slick' => ['slick.js', 'slick.min.js', 'slick.css', 'slick-theme.css', 'ajax-loader.gif'],
          'swiper' => ['swiper-bundle.js', 'swiper-bundle.min.js', 'swiper-bundle.css', 'swiper-bundle.min.js.map'],
          'bootstrap' => ['bootstrap.js', 'bootstrap.min.js', 'bootstrap.bundle.js', 'bootstrap.min.js.map']] as $lib => $files) {
    $tree("$theme/$lib/dist", $files);
    $tree("$plug/$lib/dist", $files);
}
$tree("$theme/OwlCarousel/dist/assets", ['owl.carousel.css', 'owl.theme.default.css', 'ajax-loader.gif', 'owl.video.play.png']);
// An ordinary plugin folder with other PHP in it.
$tree("$sb/home/a/public_html/wp-content/plugins/q/includes", ['a.php', 'b.php', 'c.php', 'style.css']);
$tree("$sb/home/a/public_html/wp-content/plugins/blocks/build", ['index.js', 'index.css', 'style-index.css']);

$cases = [
    ['shape A in OwlCarousel/dist of a theme', "$theme/OwlCarousel/dist/dist.php", $A, 'php_in_static_folder', 'critical'],
    ['shape B in OwlCarousel/dist/assets of a theme', "$theme/OwlCarousel/dist/assets/defense.php", $B, 'php_in_static_folder', 'critical'],
    ['shape A in slick/dist of a plugin', "$plug/slick/dist/x.php", $A, 'php_in_static_folder', 'critical'],
    ['shape B in swiper/dist of a plugin', "$plug/swiper/dist/x.php", $B, 'php_in_static_folder', 'critical'],
    ['shape A in bootstrap/dist of a theme', "$theme/bootstrap/dist/x.php", $A, 'php_in_static_folder', 'critical'],
    ['plain PHP in a static folder: reported', "$theme/slick/dist/helper.php", $plain, 'php_in_static_folder_review', 'medium'],
    ['a silence guard in a static folder', "$theme/swiper/dist/index.php", "<?php\n// Silence is golden.\n", null, null],
    ['a block asset file', "$sb/home/a/public_html/wp-content/plugins/blocks/build/index.asset.php", "<?php return array('dependencies' => array('wp-blocks'), 'version' => 'abc');", null, null],
    ['plain PHP among other PHP', "$sb/home/a/public_html/wp-content/plugins/q/includes/d.php", $plain, null, null],
];
foreach ($cases as [, $p, $c]) { file_put_contents($p, $c); }
t_engines($ctx, $cases);

// The same shapes beside other PHP: this rule says nothing (others judge as before).
foreach (['A' => $A, 'B' => $B] as $w => $c) {
    $h = Heuristics::evaluate("$sb/home/a/public_html/wp-content/plugins/q/includes/$w.php", $c);
    t_ok(!in_array($h['name'] ?? '', ['php_in_static_folder', 'php_in_static_folder_review'], true), "shape $w among other PHP: not this rule");
}
// An unreadable folder: the sign is not set.
$locked = "$sb/home/a/public_html/wp-content/themes/t/locked/dist";
$tree($locked, $static);
file_put_contents("$locked/z.php", $A);
chmod($locked, 0311);
$h = posix_geteuid() === 0 ? null : Heuristics::evaluate("$locked/z.php", $A);
t_ok(posix_geteuid() === 0 || !in_array($h['name'] ?? '', ['php_in_static_folder', 'php_in_static_folder_review'], true), 'a folder that cannot be listed sets no sign');
chmod($locked, 0755);

// Quarantined by a real scan, and restored byte for byte.
foreach (['auto_quarantine' => '1', 'auto_prevent' => '1', 'policy_high_action' => 'delete'] as $k => $v) { Database::setSetting($k, $v); }
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => "$sb/home"]);
$sc = new Scanner();
$sc->runPatternScan("$sb/home", $job);
foreach (["$theme/OwlCarousel/dist/dist.php" => $A, "$theme/OwlCarousel/dist/assets/defense.php" => $B] as $p => $c) {
    $r = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$p]);
    t_ok(!is_file($p) && $r, 'scan: ' . basename($p) . ' is quarantined');
    if ($r) { t_ok($sc->restoreFromQuarantine((int) $r['id']) && (string) file_get_contents($p) === $c, 'and restored byte for byte'); }
}
t_ok(is_file("$sb/home/a/public_html/wp-content/plugins/blocks/build/index.asset.php") && is_file("$theme/swiper/dist/index.php"), 'the asset file and the guard are left alone');
