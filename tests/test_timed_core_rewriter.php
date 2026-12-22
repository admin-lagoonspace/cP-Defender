<?php
/**
 * The file that keeps rewriting index.php is found, by the scan (SERV-63).
 *
 * 12 Dec 2026: a fake must-use plugin with a WordPress job every 30 seconds
 * rewrote index.php on two sites, 94 and 62 repairs in a day. Measured on
 * 4.42.1 with four inert copies of its shape: inline, encoded and padded were
 * missed by the scan and by the monitor, only the copy that kept the content
 * in an option was found. The same list goes through the monitor in
 * test_timed_core_rewriter_monitor.py.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Heuristics.php';

$j = json_decode((string) file_get_contents($ctx['repo'] . '/tests/fixtures/timed_core_rewriter.json'), true);
$text = function (string $c): string {
    $c = str_replace(['@@FPC@@', '@@B64D@@'], ['file_put' . '_contents', 'base64' . '_decode'], $c);
    return (string) preg_replace_callback('/@@PAD:(\d+)@@/', function ($m) { return str_repeat('QUJD', intdiv((int) $m[1], 4)); }, $c);
};
t_ok(count($j['hit']) >= 17 && count($j['miss']) >= 11, 'the shared list of shapes is there');
foreach ($j['hit'] as [$name, $path, $c]) {
    $r = Heuristics::evaluate($path, $text($c));
    $names = $r ? array_merge([$r['name']], $r['also']) : [];
    t_ok(in_array('timed_core_rewriter', $names, true) && $r['severity'] === 'critical', "A CORE FILE REWRITER IS MISSED BY THE SCAN: $name");
    if (($r['name'] ?? '') === 'timed_core_rewriter') { t_ok($r['report_only'], "and it is reported, never moved: $name"); }
}
foreach ($j['miss'] as [$name, $path, $c]) {
    t_eq(null, CoreRewriter::find($path, $text($c)), "genuine code is not reported: $name");
}
t_ok(in_array('timed_core_rewriter', Heuristics::reportOnlyRules(), true), 'the rule is on the list of rules that never act');

// Hosting software and WordPress itself live outside wp-content's code folders.
$inline = $text($j['hit'][0][2]);
foreach (['/usr/local/jetapps/var/x.php', '/usr/local/cpanel/x.php', '/usr/local/cpanel/whostmgr/docroot/cgi/softaculous/x.php',
          '/home/u/public_html/wp-admin/includes/update-core.php', '/home/u/public_html/sapp-wp-signon.php'] as $p) {
    t_eq(null, CoreRewriter::find($p, $inline), "never asked about $p");
}
$said = '';
try { CoreRewriter::find('/h/wp-content/mu-plugins/a.php', $inline . str_repeat(' ', CoreRewriter::MAX)); } catch (Throwable $e) { $said = $e->getMessage(); }
t_contains($said, 'larger than', 'a file too large to judge is "not checked", never "clean"');
t_ok(CoreRewriter::find('C:\\s\\wp-content\\mu-plugins\\a.php', $inline) !== null, 'a Windows path is read the same way');

// Speed (SERV-63): the rule added 7 % to the scan rules' time, since every plugin
// that loads a core file was read in full. Such a file must now stop at the cheap
// question, and a file that could be a rewriter must not.
$maybe = new ReflectionMethod('CoreRewriter', 'maybe');
if (PHP_VERSION_ID < 80100) { $maybe->setAccessible(true); }
foreach ([
    'loads a core file'     => "<?php add_action('init', 'f'); require_once ABSPATH . 'wp-admin/includes/file.php'; \$h = fopen(\$log, 'a');",
    'writes its own log'    => "<?php add_action('init', 'f'); file_put_contents(WP_CONTENT_DIR . '/x.log', \$a);",
    'no hook at all'        => "<?php file_put_contents(ABSPATH . 'index.php', \$a);",
    'a link to a core page' => "<?php add_action('init', 'f'); \$u = admin_url('index.php'); \$p = __DIR__;",
] as $n => $c) { t_eq(false, $maybe->invoke(null, strtolower($c), false), "an ordinary plugin file is not read in full: $n"); }
foreach ($j['hit'] as [$name, $path, $c]) {
    $top = preg_match('#/(?:mu-plugins/[^/]+|functions|wp-content/[^/]+)\.php$#', $path) === 1;
    t_ok($maybe->invoke(null, strtolower($text($c)), $top), "THE CHEAP QUESTION THROWS AWAY A CORE FILE REWRITER: $name");
}
