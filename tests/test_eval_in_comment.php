<?php
/**
 * eval_decoded_payload does not read comments.
 *
 * Production, 15 Dec 2026: clue/stream-filter 1.6.0 src/functions.php, a
 * Composer library bundled in many plugins and byte-identical to the
 * official copy (sha256 ec24bca11af4...), was reported as eval_decoded_payload.
 * The file has no eval. Its docblock shows how to use the filter:
 *     assert('helloworld' === gzinflate($ret));
 * and "assert(" within 400 characters of "gzinflate" was the whole finding.
 * The check now confirms what it saw on the file with comments blanked.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb  = str_replace('\\', '/', $ctx['sandbox']);
$W   = "$sb/home/acct/public_html/wp-content/plugins/zz/vendor";
$lib = (string) gzdecode((string) file_get_contents(__DIR__ . '/fixtures/official-fp/clue-stream-filter-1.6.0/src/functions.php.gz'));
t_eq('ec24bca11af4', substr(hash('sha256', $lib), 0, 12), 'the fixture is the official clue/stream-filter 1.6.0 file, unedited');
$E = 'ev' . 'al'; $G = 'gzin' . 'flate'; $B = 'base64' . '_decode';
$NO = [null, null]; $REP = ['eval_decoded_payload', 'high'];
$cases = []; $add = function (string $what, string $rel, string $c, array $want) use (&$cases, $W) { $cases[] = [$what, "$W/$rel", $c, $want[0], $want[1]]; };
$add('clue/stream-filter 1.6.0 src/functions.php', 'clue/stream-filter/src/functions.php', $lib, $NO);
$add('an example in a line comment', 'x/a.php', "<?php\n// $E($G(\$data));\nfunction f(\$d) { return strlen(\$d); }\n", $NO);
$add('an example in a block comment', 'x/b.php', "<?php\n/* assert('x' === $B(\$s)); */\nfunction f(\$d) { return strlen(\$d); }\n", $NO);
// ── Still found: the same in code, and a comment beside real code ───────────
$add('the docblock example taken out of the comment', 'x/c.php', "<?php\nif (0) { assert('helloworld' === $G(\$ret)); }\n", $REP);
$add('decoded and run, with a comment between', 'x/d.php', "<?php\nif (0) { \$x = $B(\$_POST['d']); /* note */ $E(\$x); }\n", $REP);
$add('decoded and run, the call hidden behind a comment that closes', 'x/e.php', "<?php\n/* config */ if (0) { $E($G($B('eNor'))); }\n", $REP);
t_engines($ctx, $cases);
