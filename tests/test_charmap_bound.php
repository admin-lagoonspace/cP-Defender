<?php
/**
 * charmap_obfuscation asks that its three parts belong together.
 *
 * Production, 2026-12-15: a genuine ThemeForest theme setup wizard (Emphires
 * 3.9, setup/envato_setup.php, the same file on two sites) was flagged high.
 * The rule wanted a 2,000-character literal, a substitution and a variable
 * function call anywhere in the file, and that file has all three, unrelated:
 * long serialized settings near line 2110, a str_replace(array(...)) at line
 * 3346 and a variable function call at line 397.
 *
 * The obfuscation is one chain: the substitution is applied to the long
 * literal (directly, or to the variable that holds it), its result is put in
 * a variable, and that variable is called, or handed to a variable function,
 * close by. The rule now asks for that chain.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb  = str_replace('\\', '/', $ctx['sandbox']);
$W   = "$sb/home/acct/public_html/wp-content";
$L   = str_repeat('Qx7pLm2vRt9z', 180);                       // 2,160 characters, inert
$ser = 'a:40:{' . str_repeat('s:12:"header_color";s:7:"#1e73be";', 70) . '}';   // serialized settings, 2,000+
$pad = str_repeat("\t\$this->steps[] = array('name' => 'step', 'view' => array(\$this, 'view'));\n", 40);
$HIT = ['charmap_obfuscation', 'high']; $NO = [null, null];
$cases = []; $add = function (string $what, string $rel, string $c, array $want) use (&$cases, $W) { $cases[] = [$what, "$W/$rel", $c, $want[0], $want[1]]; };

// ── Obfuscation: must still be caught ───────────────────────────────────────
$add('strtr on the literal, the result called', 'plugins/zx/a.php', "<?php\nif (false) { \$f = strtr(\"$L\", \$m); \$f(\$x); }\n", $HIT);
$add('the literal in a variable, strtr on it, the result called', 'plugins/zx/b.php', "<?php\n// INERT\n\$k = '$L';\nif (0) { \$f = strtr(\$k, 'abc', 'xyz'); \$f(\$k); }\n", $HIT);
$add('strtr on the literal, the result handed to a variable function', 'plugins/zx/c.php', "<?php\nif (0) { \$m = strtr('$L', 'abcdefghij', 'jihgfedcba'); \$q = \$n; \$r = \$q(\$m); }\n", $HIT);
$add('str_replace with a map on the variable, handed on', 'plugins/zx/d.php', "<?php\nif (0) { \$t = '$L'; \$k = array('a' => 'b'); \$v = str_replace(array_keys(\$k), array_values(\$k), \$t); \$z = \$fn(\$v); }\n", $HIT);
$add('str_replace(array) on the literal, the result called', 'plugins/zx/e.php', "<?php\nif (0) { \$g = @str_replace(array('-', '_'), array('', ''), \"$L\"); \$g(\$y); }\n", $HIT);

// ── The theme wizard's shape: three parts, nothing joining them ─────────────
$wizard = "<?php\nclass Envato_Theme_Setup_Wizard {\n\tpublic function run(\$cb) {\n\t\t\$cb(\$this);\n\t\t\$h = \$this->handler;\n\t\t\$h(\$args);\n\t}\n"
        . $pad . "\tpublic function defaults() {\n\t\t\$options = '$ser';\n\t\treturn unserialize(\$options);\n\t}\n"
        . $pad . "\tpublic function slug(\$name) {\n\t\t\$slug = str_replace(array(' ', '_'), array('-', '-'), strtolower(\$name));\n\t\treturn \$slug;\n\t}\n}\n";
$add('a theme setup wizard: settings, a slug, a callback, unrelated', 'themes/emphires/setup/envato_setup.php', $wizard, $NO);
$add('the literal\'s variable substituted, but the result never called', 'themes/t/inc/x.php', "<?php\n\$css = '$ser';\n\$css = str_replace(array('#1e73be'), array(\$c), \$css);\necho \$css;\n" . $pad . "\$cb(\$a);\n", $NO);
$add('a substitution on something else, beside a long literal and a call', 'themes/t/inc/y.php', "<?php\n\$data = '$ser';\n\$s = strtr(\$name, '_', '-');\n\$s(\$x);\n", $NO);
$add('the result called, but far from the substitution', 'themes/t/inc/z.php', "<?php\n\$k = '$L';\n\$f = strtr(\$k, 'a', 'b');\n" . $pad . $pad . "\$f(\$x);\n", $NO);
t_engines($ctx, $cases);
