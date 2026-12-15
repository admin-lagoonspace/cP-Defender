<?php
/**
 * The oldest pattern moved genuine billing modules (SERV-83).
 *
 * base64_decode_exec matches a decode and an eval() on one line. Encoded
 * modules of billing systems are sold that way, and on a server without ClamAV
 * a scan with auto-quarantine on took them out of the live site. It reports
 * now. A file it matches is still moved when anything stronger matches too,
 * and that does not depend on which pattern is asked first.
 *
 * Generated shapes; real licensed modules were not tested.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$D = "$sb/home/acct/public_html/clients/modules/addons/zq";
@mkdir($D, 0777, true);
$b = implode("'.'", str_split(str_repeat('SU5FUlQgVEVTVCBGSVhUVVJF', 300), 90));
$one = '$k = base64_' . "decode('$b'); ev" . "al(zq_open(\$k));\n";
$F = [
    'lib.php'    => ["<?php\nif (!defined('WHMCS')) die('x');\n$one", 'SG.PHP.base64_decode_exec', true, 'an encoded module only this pattern sees'],
    'strong.php' => ["<?php\n$one\$_GE" . "T['a'](\$_PO" . "ST['b']);\n", 'SG.PHP.c99_shell', false, 'the same beside a request run as a function'],
    'direct.php' => ["<?php\n$one@ev" . "al(base64_" . "decode('eA=='));\n", 'SG.PHP.eval_base64', false, 'the same beside eval(base64_decode('],
    'doc.php'    => ["<?php\n// base64 and eval are explained here\necho 1;\n", null, true, 'a file that only talks about it'],
];
foreach ($F as $n => [$c]) { file_put_contents("$D/$n", $c); }
$m = t_monitor($ctx, array_map(function ($n) use ($D) { return ["$D/$n", '']; }, array_keys($F)), true);
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
Database::setSetting('auto_quarantine', '1');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $D]);
$sc = new Scanner();
$sc->runPatternScan($D, $job);
$i = 0;
foreach ($F as $n => [$c, $name, $stays, $what]) {
    $r = Database::fetchAll("SELECT * FROM threats WHERE file_path=? AND threat_name LIKE 'SG.PHP.%'", ["$D/$n"]);
    t_eq($name === null ? [] : [$name], array_column($r, 'threat_name'), "$what: " . ($name ?? 'no finding'));
    t_eq($stays, is_file("$D/$n"), "$what: " . ($stays ? 'stays where it is' : 'is quarantined'));
    if ($stays && $name) {
        t_contains((string) $r[0]['detail'], 'encoded modules of commercial software', "$what: the finding says why it was left");
        t_eq('flagged', $sc->applyThreatPolicy("$D/$n", (int) $r[0]['id'], 'critical', $name, $job)['action'], "$what: nor does anything act on the row later");
    }
    // The monitor has no such pattern. What it must not do is take the module.
    $mon = $m[$i++][0] ?? null;
    t_eq(!$stays, $mon !== null && strpos($mon, 'SG.RT.') === 0, "the monitor agrees: $what");
}
