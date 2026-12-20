<?php
// Shakaal, 7369226 / SERV-165: a renamed (kworker-titled) detached PHP process.
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/CronDaemon.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$hex = '.' . substr(str_repeat('3fa94c0d1e7b', 4), 0, 41);
function mkproc(string $root, string $cwd): void {
    $p = "$root/6161"; @mkdir($p, 0755, true);
    file_put_contents("$p/cmdline", "kworker/u8:2\0");
    file_put_contents("$p/stat", "6161 (kworker) S 1 6161 6161 0 -1");
    file_put_contents("$p/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
    symlink('/usr/local/bin/php', "$p/exe"); symlink($cwd, "$p/cwd");
}
$cases = [];
// A: hex file present (the fixture as changed)
$a = "$sb/hA/acct/.cache"; @mkdir($a, 0755, true); file_put_contents("$a/$hex", "<?php\n"); mkproc("$sb/pA", $a); $cases['A hex file present'] = "$sb/pA";
// B: script deleted after start (folder exists, no hex)
$b = "$sb/hB/acct/.cache"; @mkdir($b, 0755, true); mkproc("$sb/pB", $b); $cases['B script unlinked after start'] = "$sb/pB";
// C: folder deleted (the ORIGINAL Shakaal-27 fixture: a path that does not exist)
mkproc("$sb/pC", "$sb/hC/acct/.cache (deleted)"); $cases['C folder deleted (old fixture)'] = "$sb/pC";
// D: daemonised with chdir('/')
mkproc("$sb/pD", "/"); $cases['D chdir(/)'] = "$sb/pD";
// E: hex file named without the leading dot, or a .php name
$e = "$sb/hE/acct/.cache"; @mkdir($e, 0755, true); file_put_contents("$e/" . ltrim($hex, '.'), "<?php\n"); mkproc("$sb/pE", $e); $cases['E hex name without dot'] = "$sb/pE";
foreach ($cases as $k => $root) {
    $h = CronDaemon::processes($root)['hits'];
    echo str_pad($k, 36) . ' -> ' . (count($h) ? 'REPORTED' : 'missed') . "\n";
}
