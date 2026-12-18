<?php
/**
 * PHP in a folder named like its own parent inside wp-admin or wp-includes is high.
 *
 * Prod, 16 Dec 2026: PHP files with OLD modification times were moved into
 * NEW folders named like their parent -- wp-admin/css/colors/ocean/ocean/,
 * wp-includes/js/jcrop/jcrop/, .../Collections/Collections/ -- under media
 * names (.wmv .mp3 .svg .fla). The monitor caught them as php_disguised
 * within a second because they ran hidden code; one that does not would have
 * been review only. No WordPress release has such a folder (7.0 and 7.2, five
 * builds: 0); plugins do (Elementor alone, 3,336 paths), so the rule never
 * reaches wp-content. Mirrored in monitor.py (tests/test_vault_kit_monitor.py).
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$code = "<?php\n\$k = 'x'; echo strrev(\$k);\n";
foreach (['wp-admin/css/colors/ocean/ocean/a.wmv', 'wp-includes/js/jcrop/jcrop/b.svg', 'wp-includes/js/jcrop/jcrop/b.mp3',
          'wp-includes/php-ai-client/src/Providers/Http/Collections/Collections/c.fla', 'wp-admin/css/colors/ocean/ocean/d.php'] as $rel) {
    $h = Heuristics::evaluate('/home/acct/public_html/' . $rel, $code);
    t_eq(['php_in_core_twin_dir', 'high'], [$h['name'] ?? null, $h['severity'] ?? null], "$rel: PHP in a twin folder of core is high, harmless-looking code or not");
}
foreach (['wp-admin/css/colors/ocean/e.wmv' => 'the real folder', 'wp-content/plugins/elementor/elementor/f.php' => 'a plugin\'s own twin folder',
          'wp-content/themes/x/wp-includes/js/js/g.php' => 'wp-content, whatever is below it'] as $rel => $what) {
    $h = Heuristics::evaluate('/home/acct/public_html/' . $rel, $code);
    t_ok(($h['name'] ?? '') !== 'php_in_core_twin_dir', "$what ($rel): not this rule");
}
t_eq(null, Heuristics::evaluate('/home/acct/public_html/wp-includes/js/jcrop/jcrop/h.svg', "<svg xmlns='http://www.w3.org/2000/svg'/>\n"),
     'a real image in a twin folder is not PHP: nothing');
t_ok(in_array('php_in_core_twin_dir', Heuristics::PREVENT_RULES, true) && in_array('php_in_core_twin_dir', Heuristics::QUARANTINE_ONLY, true),
     'it acts as a reinfection indicator: quarantined with a copy kept, never deleted');
