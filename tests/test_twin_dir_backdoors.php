<?php
/**
 * Three back doors the scan missed, and what catches them now.
 *
 * Prod, 16 Dec 2026, same site as the vault kit, all mtime 2026-12-08 03:36:
 *   plugins/wpforms-lite/includes/includes/index.php and
 *   themes/twentytwentyfive/twentytwentyfive/index.php -- 3.4 KB, one line,
 *   four eval with base64_decode, hex2bin and str_rot13;
 *   plugins/one-click-demo-import/assets/assets/index.php -- 15 KB, 817 lines,
 *   one random variable name ~800 times, no readable function.
 * (a) php_in_twin_dir: PHP in a folder named like its parent inside a plugin
 *     or theme acts only when the official list of the installed version
 *     does not have it; guzzle/guzzle, phpseclib/phpseclib, Elementor's
 *     atomic-list/atomic-list are listed and stay. No list: review only.
 * (b) eval_layered_decode and one_variable_obfuscation, by shape: 0 hits on
 *     72,099 PHP files of the 63 gated plugin and core zips.
 * Fixtures are inert stand-ins, built by concatenation so no file in the
 * repository carries the pattern.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$cache = "$sb/plugin-sums"; putenv("SG_PLUGIN_SUMS_CACHE=$cache");
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
OfficialChecksums::reset();
$site = "$sb/home/acct/public_html";
$pl = "$site/wp-content/plugins/wpforms-lite";
foreach (["$pl/includes/includes", "$pl/vendor/guzzle/guzzle", "$site/wp-content/plugins/premium-x/assets/assets", "$site/wp-content/plugins/premium-x/src/Telemetry/Telemetry", "$cache/wpforms-lite"] as $d) { @mkdir($d, 0777, true); }
file_put_contents("$pl/wpforms-lite.php", "<?php\n/*\nPlugin Name: WPForms Lite\nVersion: 1.9.2\n*/\n");
file_put_contents("$cache/wpforms-lite/1.9.2.json", json_encode(['wpforms-lite.php' => [str_repeat('0', 64)],
    'includes/index.php' => [str_repeat('1', 64)], 'vendor/guzzle/guzzle/phar-stub.php' => [str_repeat('2', 64)]]));

$e = 'ev' . 'al';
$layered = '<?php ' . str_repeat('$z' . 'q = "' . str_repeat('A', 200) . '"; ', 4)
         . "$e(str_rot13('rpub 1;')); $e(hex2bin('6563686f20313b')); $e(base64_decode('ZWNobyAxOw==')); $e(base64_decode(str_rot13(hex2bin('5a57') . 'Nob3hYbz')));\n";
$v = 'qzxkvbnm';
$onevar = "<?php\n\$$v = '';\n" . str_repeat("\$$v .= 'a'; \$$v .= \$$v[0];\n", 300) . "\$$v = 'strlen'; \$$v(\$$v);\n";
$plain = "<?php\n// Silence is golden.\n";

t_eq('eval_layered_decode', Heuristics::obfuscationShape($layered)['name'] ?? null, 'four eval through base64, hex and rot13 on one long line');
t_eq('one_variable_obfuscation', Heuristics::obfuscationShape($onevar)['name'] ?? null, 'one variable, 900 times, no function, runs what it built');
t_eq(null, Heuristics::obfuscationShape(str_replace("\$$v(\$$v);", 'echo 1;', $onevar)), 'the same shape that runs nothing is not this rule');
t_eq(null, Heuristics::obfuscationShape("<?php\n" . str_repeat("\$lang['k'] = 'v';\n", 400)), 'a language file (one common name, nothing run) is not');
t_eq(null, Heuristics::obfuscationShape(str_replace('str_rot13', 'strrev', $layered)), 'without all three decoders it is not the layered rule');

$cases = [
    "$pl/includes/includes/index.php" => [$plain, 'php_in_twin_dir', 'not in wpforms-lite 1.9.2: found (SERV-133: acts only with a second sign in the code)'],
    "$pl/vendor/guzzle/guzzle/phar-stub.php" => [$plain, null, 'guzzle/guzzle is in the package: nothing'],
    // Changed on purpose, SERV-132 (18 Dec 2026): a comment-only guard is no
    // longer left for review, so this case now holds code that runs something.
    "$site/wp-content/plugins/premium-x/assets/assets/index.php" => ["<?php\ninclude __DIR__ . '/x.php';\n", 'php_in_twin_dir_review', 'no official list (premium): review only'],
    "$site/wp-content/plugins/premium-x/src/Telemetry/Telemetry/Telemetry.php" => [$plain, null, 'no list, not index.php: nothing (the gate found the-events-calendar\'s Telemetry/Telemetry and phpseclib/phpseclib reported)'],
    "$pl/includes/index.php" => [$plain, null, 'the plugin\'s own includes/index.php, not a twin: nothing'],
];
file_put_contents("$site/wp-content/plugins/premium-x/premium-x.php", "<?php\n/*\nPlugin Name: P\nVersion: 2.0\n*/\n");
foreach ($cases as $f => [$c, $want, $what]) {
    file_put_contents($f, $c);
    $hits = array_column(Heuristics::preventHits($f, $c), 'name');
    $got = array_values(array_intersect($hits, ['php_in_twin_dir', 'php_in_twin_dir_review']));
    t_eq($want, $got[0] ?? null, basename(dirname($f)) . '/' . basename($f) . ": $what");
}
$h = Heuristics::evaluate("$pl/includes/includes/index.php", $layered);
t_eq('eval_layered_decode', $h['name'] ?? null, 'the real shape in the twin folder: the critical rule names it');
t_ok(in_array('php_in_twin_dir_review', Heuristics::PREVENT_REPORT, true), 'the review variant never acts');
foreach (['php_in_twin_dir', 'eval_layered_decode', 'one_variable_obfuscation'] as $r) {
    t_ok(in_array($r, Heuristics::PREVENT_RULES, true) && in_array($r, Heuristics::QUARANTINE_ONLY, true), "$r: quarantined with a copy kept, never deleted");
}
