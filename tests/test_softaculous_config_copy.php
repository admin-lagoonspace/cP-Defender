<?php
/**
 * Softaculous's short-lived wp-config.<unix time>.php is not a typosquat.
 *
 * Production, Dec 2026: wp_root_typosquat reported wp-config.1797362788.php.
 * Softaculous's WordPress manager writes that copy while the owner uses it
 * (cPanel act=wordpress/sign_on in the same minute) and removes it a minute
 * later. A plain wp-config under that name is now passed; the same name with
 * anything else in it (request input, a call, eval, an include) is still
 * reported, and other wp*.php names are untouched. Samples are inert.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$root = $ctx['sandbox'] . '/softcfg/public_html';
@mkdir($root . '/wp-includes', 0700, true);
file_put_contents($root . '/wp-load.php', "<?php\n");
$plain = "<?php\n/** The base configuration for WordPress */\ndefine( 'DB_NAME', 'acct_wp1' );\ndefine( 'DB_USER', 'acct_wp1' );\n"
       . "define( 'DB_PASSWORD', 'Xy7-pass' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( 'AUTH_KEY', 'a(b)c;d\$e' );\n"
       . "\$table_prefix = 'wpqz_';\ndefine( 'WP_DEBUG', false );\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', dirname( __FILE__ ) . '/' );\n}\n"
       . "require_once ABSPATH . 'wp-settings.php';\n";
$py = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
$mf = $ctx['sandbox'] . '/softcfg/ask.py';
file_put_contents($mf, "import sys, os, importlib.util\nos.environ['SG_ROOT'] = sys.argv[3]\n"
    . "s = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
    . "p = sys.argv[2]; print('HITS ' + ','.join(h[0] for h in m.prevent_hits(p, open(p, 'rb').read())))\n");
$typo = function (string $base, string $c) use ($root, $py, $mf, $ctx): array {
    $p = $root . '/' . $base;
    file_put_contents($p, $c);
    $out = [];
    foreach (Heuristics::preventHits($p, $c) as $h) { $out[] = $h['name']; }
    $o = [];
    exec(escapeshellarg($py) . ' ' . escapeshellarg($mf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py') . ' '
         . escapeshellarg($p) . ' ' . escapeshellarg($ctx['sandbox']) . ' 2>&1', $o);
    $last = (string) end($o);
    t_ok(strncmp($last, 'HITS', 4) === 0, "the monitor answered for $base: " . substr($last, 0, 80));
    $mon = explode(',', trim(substr($last, 4)));
    @unlink($p);
    return [in_array('wp_root_typosquat', $out, true), in_array('wp_root_typosquat', $mon, true)];
};
t_eq([false, false], $typo('wp-config.1797362788.php', $plain), "Softaculous's copy, a plain wp-config, is not reported (scan, monitor)");
$bad = [
    'reads the request'  => str_replace("define( 'WP_DEBUG', false );", "define( 'WP_DEBUG', \$_GET['d'] ?? false );", $plain),
    'calls a function'   => str_replace("define( 'WP_DEBUG', false );", "define( 'WP_DEBUG', base64_decode( 'ZmFsc2U=' ) );", $plain),
    'evaluates code'     => str_replace("define( 'WP_DEBUG', false );", "eval( 'return 1;' );", $plain),
    'includes a file'    => str_replace("require_once ABSPATH . 'wp-settings.php';", "require_once ABSPATH . 'wp-content/x.ico';", $plain),
    'a second variable'  => str_replace("\$table_prefix = 'wpqz_';", "\$table_prefix = 'wpqz_';\n\$k = 'z';", $plain),
];
foreach ($bad as $what => $c) {
    t_eq([true, true], $typo('wp-config.1797362788.php', $c), "the same name when the content $what is still reported (scan, monitor)");
}
foreach (['wp-config.179736278.php', 'wp-config.17973627881.php', 'wp-config.bak.php', 'wp-conffg.php'] as $n) {
    t_eq([true, true], $typo($n, $plain), "$n, not the Softaculous name, is still reported (scan, monitor)");
}
