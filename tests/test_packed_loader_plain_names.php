<?php
/**
 * A site's own index.php, replaced by one packed line, served spam to every
 * visitor for eleven days and neither the scan nor the monitor said a word
 * (SERV-193, prod, 21 Dec 2026). packed_loader knew the shape since 4.40.4 and
 * stood down when the functions it runs the block through have plain names, or
 * when the file has any include, require or function of its own.
 *
 * Now none of those excuses the file. It is moved only with a second sign;
 * otherwise it is reported. The shapes are from the ticket's description; the
 * real file was never here. "~" splits the names, and nothing is written out.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$x   = function (string $c): string { return str_replace('~', '', $c); };
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$W   = "$sb/home/a/public_html";
$front = "$W/shop"; @mkdir("$front/css", 0755, true);                                   // no WordPress here
$wp  = "$W/blog"; @mkdir("$wp/wp-includes", 0755, true); file_put_contents("$wp/wp-load.php", '<?php'); file_put_contents("$wp/wp-blog-header.php", '<?php');
$sub = "$W/portal"; @mkdir("$sub/cms", 0755, true); file_put_contents("$sub/cms/wp-blog-header.php", '<?php');
$else = '/home/a/public_html/app/start.php';

mt_srand(193);
$abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
$rnd = function (int $n) use ($abc): string { $s = ''; while ($n-- > 0) { $s .= $abc[mt_rand(0, 63)]; } return $s; };
$small = ''; foreach (['k1', 'q2', 'zz', 'm4', 'p5', 'r6', 't7', 'u8', 'w9'] as $v) { $small .= "\$$v='" . $rnd(9) . "';"; }
$A = $rnd(9000); $B = $rnd(8000);
$body = $small . "\$a='$A';\$b='$B';\$c=\$a.\$k1;";                                      // 11 assignments and one join, one line
$run  = 'ev~al(tr~im($c . st~rrev($b)));';
$named = "/* wp-blog-header */";

// As measured on the server: one string of 17,438 characters, no space in it, 17
// strings, 22 variables, one eval, only ini_set and define called by name, no
// function of its own; and after it, in a second block, WordPress's own tail.
$tail = "\n<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n";
$D = $rnd(17438); $vars = '';
for ($i = 0; $i < 13; $i++) { $vars .= "\$v$i=" . ($i < 11 ? "'" . $rnd(6) . "'" : "\$v" . ($i - 1) . ".\$v0") . ';'; }
$real = $x("<?php ini_set('display_errors',0);\$d='$D';$vars\$e0=\$d;\$e1=\$e0;\$e2=\$e1;\$e3=\$e2;\$e4=\$e3;\$e5=\$e4;\$e6=\$e5;\$e7=\$v1^\$e6;ev~al(\$e7); ?>") . $tail;

// ── The file as reported, in the place it was ───────────────────────────────
$cases = [
    ['the reported shape, a site\'s index.php with no WordPress', "$front/index.php", $x("<?php\n$named$body$run"), 'packed_loader', 'critical'],
    ['as measured: in front of the genuine index.php of a WordPress', "$wp/index.php", $real, 'packed_loader_review', 'critical'],
    ['the same, with the comment WordPress has there', "$wp/index.php", str_replace("?>\n<?php\n", "?>\n<?php\n/**\n * Front to the WordPress application.\n *\n * @package WordPress\n */\n", $real), 'packed_loader_review', 'critical'],
    ['the same file where there is no WordPress', "$front/index.php", $real, 'packed_loader', 'critical'],
    ['the genuine tail alone', "$wp/index.php", ltrim($tail), null, null],
    ['the same with a require of the front file', "$front/index.php", $x("<?php\nif(0){require __DIR__.'/wp-blog-header.php';}$body$run"), 'packed_loader', 'critical'],
    ['and with WordPress\'s own comment copied', "$front/index.php", $x("<?php\n/**\n * Front to the WordPress application.\n * @package WordPress\n */\n$named$body$run"), 'packed_loader', 'critical'],
    // One sign: reported, never moved.
    ['anywhere else, plain names', $else, $x("<?php\n$body$run"), 'packed_loader_review', 'critical'],
    ['with an include', $else, $x("<?php\ninclude 'x.php';$body$run"), 'packed_loader_review', 'critical'],
    ['with a function of its own that unpacks', $else, $x("<?php\nfunction un(\$s){return st~rrev(\$s);}{$body}ev~al(un(\$c.un(\$b)));"), 'packed_loader_review', 'critical'],
    ['taken apart in a loop', $else, $x("<?php\n\$a='$A$B';foreach(str~_split(\$a,4) as \$k=>\$q){\$o.=st~rrev(\$q);}ev~al(\$o);"), 'packed_loader_review', 'critical'],
    ['one block', $else, $x("<?php\n\$a='$A$B';ev~al(tr~im(\$a));"), 'packed_loader_review', 'critical'],
    ['a block over many short lines', $else, $x("<?php\n\$a='" . chunk_split($A . $B, 40, "\n") . "';ev~al(tr~im(\$a));"), 'packed_loader_review', 'critical'],
    ['a block with quotes in it', $else, $x("<?php\n\$a='" . implode("\"", str_split($A . $B, 30)) . "';ev~al(tr~im(\$a));"), 'packed_loader_review', 'critical'],
    ['pieces kept in an array', $else, $x("<?php\n\$a[0]='$A';\$a[1]='$B';ev~al(im~plode('',\$a));"), 'packed_loader_review', 'critical'],
    ['other names', $else, $x('<?php ' . str_replace(['$a', '$b', '$c'], ['$Zq', '$Zr', '$Zs'], "$body$run")), 'packed_loader_review', 'critical'],
    ['assert', $else, $x("<?php\n{$body}as~sert(tr~im(\$c.\$b));"), 'packed_loader_review', 'critical'],
    // The second sign.
    ['an include, and the name hidden in a variable', $else, $x("<?php\ninclude 'x.php';\$f='tr'.'im';\$a='" . implode('"', str_split($A . $B, 30)) . "';ev~al(\$f(\$a));"), 'packed_loader', 'critical'],
    ['the same with the block in one piece: a rule that says more', $else, $x("<?php\ninclude 'x.php';\$f='tr'.'im';{$body}ev~al(\$f(\$c.\$b));"), 'eval_by_variable_name', 'critical'],
    ['a function, among uploads', '/home/a/public_html/wp-content/uploads/2026/x.php', $x("<?php\nfunction un(\$s){return \$s;}{$body}ev~al(un(\$c.\$b));"), null, null],
    // WordPress's own index.php is the site: named, and left for its repair.
    ['added to WordPress\'s own index.php', "$wp/index.php", $x("<?php\n{$body}{$run}require __DIR__ . '/wp-blog-header.php';"), 'packed_loader_review', 'critical'],
    ['an index.php for a WordPress in a folder below', "$sub/index.php", $x("<?php\n{$body}{$run}require __DIR__ . '/cms/wp-blog-header.php';"), 'packed_loader_review', 'critical'],
];
// Which rule speaks for uploads is not this test's business, only that one acts.
$up = array_splice($cases, 19, 1)[0];
t_engines($ctx, $cases);
$h = Heuristics::evaluate($up[1], $up[2]);
t_ok($h !== null && empty($h['report_only']), $up[0] . ': acted on (' . ($h['name'] ?? 'nothing') . ')');
$h = Heuristics::evaluate($cases[0][1], $cases[0][2]);
t_contains((string) ($h['why'] ?? ''), 'there is no WordPress here', 'the finding says that the file poses as WordPress\'s');

// ── Not moved, or not named at all ───────────────────────────────────────────
$lic = "/**\n * Vendor Module 3.1\n * @license Commercial\n * @copyright 2026 Vendor\n */\n";
$html = str_repeat('<div class="row"><p>Welcome to our little shop, open every day.</p></div>', 200);
t_engines($ctx, [
    ['the front file named, and nothing packed', "$front/index.php", "<?php\n// wp-blog-header\necho 'hello';", null, null],
    ['WordPress\'s own index.php', "$wp/index.php", "<?php\n/**\n * Front to the WordPress application.\n * @package WordPress\n */\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n", null, null],
    ['sold and packed, with its licence', '/home/a/public_html/app/mod.php', $x("<?php\n$lic$body$run"), 'packed_loader_review', 'medium'],
    ['the same in a billing module', '/home/a/public_html/whmcs/modules/addons/v/v.php', $x("<?php\n$body$run"), null, null],
    ['an ionCube file', '/home/a/public_html/app/ic.php', "<?php //0046a\nif(!extension_loaded('ionCube Loader')){\$__oc=strtolower(substr(php_uname(),0,3));\$__ln='ioncube_loader_'.\$__oc.'.so';if(function_exists('dl')){@dl(\$__ln);}if(function_exists('_il_exec')){return _il_exec();}echo('Site error: the file requires the ionCube PHP Loader.');exit(199);}\n?>\nHR+c" . $A, null, null],
    ['a SourceGuardian file', '/home/a/public_html/app/sg.php', "<?php\nif(!function_exists('sg_load')){\$__v=phpversion();die('PHP script is protected by SourceGuardian');}return sg_load('$A$B');", null, null],
    ['a Zend file', '/home/a/public_html/app/z.php', "<?php @Zend;\n4147;\n/* This file was encoded by the Zend Encoder */ print <<<EOM\nZend Optimizer not installed\nEOM;\nexit(); ?>\n2002" . $A, null, null],
    ['a template cache', '/home/a/public_html/templates_c/x.tpl.php', "<?php /* Smarty version 3.1.48 */ if (\$_smarty_tpl->_decodeProperties(\$_smarty_tpl, array('x' => 1))) { function content_1(\$_smarty_tpl) { ?>$html<?php } } ?>", null, null],
    ['long text and an unrelated eval', '/home/a/public_html/app/t.php', $x("<?php\n\$t='$html';echo \$t;\$n=2;ev~al('?>'.file_get_contents(\$n));"), null, null],
    ['a picture in code and an unrelated eval', '/home/a/public_html/app/i.php', $x("<?php\n\$logo='$A';echo '<img src=\"data:image/png;base64,'.\$logo.'\">';\$tpl=\$_SERVER['x'];ev~al(\$tpl);"), null, null],
]);

// ── The fingerprint: bytes we do not have, so the list is asked ──────────────
$sha = '76f1b5984e52263e16385607a8ab8c5f5d6322fdedde9bc6d3384e764e1c6052';
$seed = array_values(array_filter((array) json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true), function ($r) use ($sha) { return $r['value'] === $sha; }));
t_eq([['exact', $sha]], array_map(function ($r) { return [$r['kind'], $r['source_sha256']]; }, $seed), 'its fingerprint is shipped, once: scan and monitor read the same list');

// ── Time: a file made to be slow ─────────────────────────────────────────────
$fill = str_repeat($abc, 2800);                                                            // two thirds data, or the rule stops at the first question
foreach (['data only' => '', 'calls' => str_repeat('un($q);', 11000), 'assignments' => str_repeat('$q=$r.$s;', 8000), 'one long statement' => '$q=' . str_repeat('$r.', 25000) . '$s;',
          'functions and calls' => str_repeat('function f($q){return $q;}f($r);', 2300), 'evals' => str_repeat('ev~al($q);', 9000)] as $what => $big) {
    $c = $x("<?php \$a='$fill';$big ev~al(tr~im(\$z));");
    $mk = PhpFlow::masks($c); $f = new ReflectionMethod('Heuristics', 'packedLoader'); if (PHP_VERSION_ID < 80100) { $f->setAccessible(true); }
    $t = microtime(true); $f->invoke(null, $else, $mk[0], $mk[1], $c); $ms = (microtime(true) - $t) * 1000;
    t_ok($ms < 50 * (PHP_OS_FAMILY === 'Windows' ? 2 : 1), "256 KB of $what is judged in bounded time (" . round($ms) . ' ms)');
}
