<?php
/**
 * SERV-81 R33-R36 and SERV-133 R4 in the panel.
 *
 * The cleaning shipped in 4.41.3 with its record in prevent_actions only: a
 * file cleaned, held or struck out had no row of its own, and the text
 * removed (an attacker's) was visible only in the automatic-action log.
 * Here: one row per .htaccess with its state and strikes, its history as
 * plain text up to 64 KB, Undo / Clean now / Start again; and the files
 * 4.41.2's look-alike folder rule quarantined, listed to restore by hand.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

// One row per file, however many records.
$p = '/home/acct/public_html/.htaccess';
foreach (['queued', 'report', 'done'] as $i => $st) {
    Prevent::record(['kind' => 'htaccess_clean', 'path' => $p, 'rule' => 'lock_htaccess', 'action' => 'cleaned', 'status' => $st,
                     'detail' => $st === 'done' ? 'Removed: <script>alert(1)</script> | Deny from all' : 'x']);
}
$rows = HtaccessClean::rows();
t_eq(1, count(array_filter($rows, function ($r) use ($p) { return $r['path'] === $p; })), 'R33: three records of one file are one row');
$r = HtaccessClean::row($p);
t_eq('Cleaned', $r['state'], 'R34: its state is the latest: Cleaned');
t_ok($r['undo'] > 0, 'with the action Undo would reverse');
$h = HtaccessClean::history($p);
t_contains($h[0]['text'], '<script>alert(1)</script>', 'R35: the history holds the removed text as it was, for the panel to show as text');
Prevent::record(['kind' => 'htaccess_clean', 'path' => $p, 'rule' => 'lock_htaccess', 'action' => 'cleaned', 'status' => 'done',
                 'detail' => str_repeat('A', 2000)]);
for ($i = 0; $i < 40; $i++) { Prevent::record(['kind' => 'htaccess_clean', 'path' => $p, 'rule' => 'lock_htaccess', 'action' => 'x', 'status' => 'report', 'detail' => str_repeat('B', 1990)]); }
t_ok(array_sum(array_map(function ($x) { return strlen($x['text']); }, HtaccessClean::history($p))) <= HtaccessClean::SHOW_MAX + 20, 'R36: at most 64 KB is shown');

// The panel never renders it as HTML, and never puts a path in an event attribute.
$js = t_js($repo . '/frontend/js/app.js');
foreach (['loadHtCleanPanel', 'htCleanDetails', 'loadTwinTaken'] as $fn) {
    $b = t_fn_body($js, $fn);
    t_ok($b !== '' && strpos($b, 'innerHTML') === false, "R36: $fn builds the page with text nodes, never innerHTML");
}
t_contains(t_fn_body($js, 'htCleanDetails'), "htEl('pre', h.text", 'the removed text goes into a <pre> as text');
t_contains(t_fn_body($js, 'loadHtCleanPanel'), 'This file is clean; the site may not be.', 'R35: "Cleaned" is said of the file, not the site');
t_contains(t_fn_body($js, 'loadPreventPanel'), 'loadHtCleanPanel();', 'the rows load with the automatic-action panel');
t_contains(t_fn_body($js, 'loadTwinTaken'), 'API.restoreThreat(+r.id)', 'SERV-133: each file is restored through the ordinary restore');
$api = (string) file_get_contents($repo . '/frontend/js/api.js');
foreach (['prevent/htclean', 'prevent/htclean-history', 'prevent/htclean-now', 'prevent/htclean-start', 'prevent/twin-taken'] as $route) {
    t_contains($api, "'$route", "the panel calls $route");
}
$idx = (string) file_get_contents($repo . '/backend/api/index.php');
$rp = t_fn_body($idx, 'routePrevent', 'php');
foreach (["case 'htclean':", "case 'htclean-history':", "case 'htclean-now':", "case 'htclean-start':", "case 'twin-taken':"] as $c) {
    t_contains($rp, $c, "the API answers $c");
}
t_contains($rp, "not a .htaccess this server has handled", 'Clean now refuses a path the feature has not handled: the panel never names a file to write');
$html = (string) file_get_contents($repo . '/frontend/index.html');
t_ok(strpos($html, 'id="prevent-htclean"') !== false && strpos($html, 'id="prevent-twin-taken"') !== false, 'both lists have their place on the page');
