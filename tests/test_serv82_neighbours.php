<?php
/**
 * Two backdoors found beside the hidden file managers, which no rule saw (SERV-82).
 *
 * 1. About 5 KB, nearly all of it one 4,700-character string, unpacked by
 *    functions whose names were picked letter by letter out of another string:
 *    eval($f($g($blob))). It read no request and named no decoder.
 * 2. A readable 4 KB "wp-login.php" in wp-admin/css/colors/<scheme>/, where
 *    WordPress keeps stylesheets. It put .htaccess and index.php back from
 *    copies of its own after every clean-up.
 *
 * INERT: the same shapes, written for this test. The string is letters that
 * decode to nothing, and the second one's paths start with /nonexistent/.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
require_once $ctx['repo'] . '/backend/lib/CoreReleases.php';

$sb = str_replace('\\', '/', $ctx['sandbox']) . '/home/a/public_html/';
mt_srand(5); $blob = ''; while (strlen($blob) < 4700) { $blob .= 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[mt_rand(0, 63)]; }
$ev = 'ev' . 'al';
$names = '$qz="bas6e4_dcogzinflt";$kw=$qz[0].$qz[1].$qz[2].$qz[4].$qz[3];$mv=$qz[10].$qz[11].$qz[12];';
$C = []; $NO = [null, null];
$EV = ['eval_by_variable_name', 'critical']; $EVR = ['eval_by_variable_name_review', 'medium'];
$add = function (string $what, string $p, string $c, array $w) use (&$C, $sb) { $C[] = [$what, $sb . $p, $c, $w[0], $w[1]]; };

$add('the shape that was found', 'x/a.php', "<?php {$names}\$b='$blob';$ev(\$mv(\$kw(\$b)));", $EV);
$add('with the string inside the call', 'x/b.php', "<?php {$names}@$ev(\$mv(\$kw('$blob')));", $EV);
$add('in two steps', 'x/c.php', "<?php {$names}\$b='$blob';\$r=\$mv(\$kw(\$b));$ev(\$r);", $EV);
$add('names glued from short pieces', 'x/d.php', "<?php \$f='bas'.'e64'.'_dec';\$b=\"$blob\";$ev('?>'.\$f(\$b));", $EV);
$add('names written backwards', 'x/e.php', "<?php \$f=strrev('edoced_46esab');\$b='$blob';$ev(\$f(\$b));", $EV);
foreach (['ionCube' => "if(!extension_loaded('ionCube Loader')){die('The ionCube loader is missing');}", 'SourceGuardian' => "if(!function_exists('sg_load')){die;}",
          'Zend' => "@Zend;\n", 'a billing system' => "if (!defined('WHMCS')) { die('no'); }"] as $k => $mark) {
    $add("the same with the mark of $k", 'x/s.php', "<?php $mark {$names}\$b='$blob';$ev(\$mv(\$kw(\$b)));", $EVR);
}
$add('a template engine that runs what a callback built', 'x/t.php', "<?php \$logo='$blob'; \$compile = function (\$s) { return \$s; };\n$ev(\$compile(\$tpl));", $NO);
$add('a long picture and an ordinary callback', 'x/u.php', "<?php \$img='$blob'; \$f = \$names[3]; echo \$f(\$img); // $ev", $NO);

// ── PHP where WordPress keeps stylesheets ───────────────────────────────────
@mkdir($sb . 'wp-includes', 0777, true);
file_put_contents($sb . 'wp-includes/version.php', "<?php\n\$wp_version = '7.2';\n");
$AS = ['php_in_core_assets', 'high']; $ASR = ['php_in_core_assets_review', 'medium'];
$keep = "<?php\n\$root = '/nonexistent' . \$_SERVER['DOCUMENT_ROOT'];\nforeach (['.htaccess', 'index.php'] as \$f) {\n"
      . "    \$copy = \$root . '/wp-includes/images/smilies/' . md5(\$f);\n    if (md5_file(\"\$root/\$f\") !== md5_file(\$copy)) {\n"
      . "        chmod(\"\$root/\$f\", 0644);\n        file_put" . "_contents(\"\$root/\$f\", file_get_contents(\$copy));\n        chmod(\"\$root/\$f\", 0444);\n    }\n}\n";
foreach (['wp-admin/css/colors/ocean/wp-login.php', 'wp-admin/images/index.php', 'wp-includes/css/dist/a/b.php', 'wp-includes/fonts/x.php',
          'wp-includes/images/media/wp-load.php', 'wp-includes/js/tinymce/skins/a.php'] as $p) { $add("the keeper as $p", $p, $keep, $AS); }
$add('a page that only prints', 'wp-admin/css/note.php', "<?php\necho 'hello';\n", $ASR);
$add('an empty index.php', 'wp-admin/images/index.php', "<?php\n// Silence is golden.\n", $NO);
$add('a script list of a release newer than ours', 'wp-includes/js/dist/script-modules/zz/index.asset.php',
     "<?php return array('dependencies' => array('wp-dom', 'wp-i18n'), 'version' => '0123456789abcdef0123');", $NO);
foreach (['wp-includes/fonts/class-wp-font-face.php', 'wp-includes/js/tinymce/wp-tinymce.php', 'wp-includes/js/tinymce/plugins/spellchecker/rpc.php',
          'wp-includes/js/tinymce/langs/wp-langs.php'] as $p) { $add("a path WordPress has or had: $p", $p, "<?php\n\$h = fopen('x', 'r');\n", $NO); }
$add('the same name outside core', 'wp-content/plugins/zz/css/a.php', "<?php\n\$h = fopen('x', 'r');\n", $NO);
$C[] = ['a site whose release cannot be read', '/home/nobody-here/public_html/wp-admin/css/a.php', $keep, $ASR[0], $ASR[1]];
t_engines($ctx, $C);

file_put_contents($sb . 'wp-includes/version.php', "<?php\n\$wp_version = '9.9-beta1';\n");
t_engines($ctx, [['a release we do not know', $sb . 'wp-admin/css/a.php', $keep, $ASR[0], $ASR[1]]]);
foreach (['eval_by_variable_name', 'php_in_core_assets'] as $r) { t_ok(in_array($r, Heuristics::QUARANTINE_ONLY, true), "$r always keeps a copy"); }

// Every PHP file any release since 5.0 has in these folders is known by its path.
$n = 0; $bad = [];
foreach (json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/wp-core-releases.json'), true)['f'] as $rel => $x) {
    if (!preg_match('#^wp-(?:admin/(?:css|images)|includes/(?:css|fonts|images|js))/.*\.php$#', $rel)) { continue; }
    $n++;
    if (Heuristics::coreAssetPhp($sb . $rel, "<?php\n\$h = fopen('x', 'r');\n") !== null) { $bad[] = $rel; }
}
t_ok($n > 20 && !$bad, "none of WordPress's own $n is reported: " . implode(' ', array_slice($bad, 0, 3)));
