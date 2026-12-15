<?php
/**
 * A call straight after a colon was not seen (found by Shakaal, SERV-82 and
 * SERV-74, and in every older rule written the same way).
 *
 * The rules skip Zz::unlink( because that is somebody's method. They did it by
 * refusing any one ":" in front of the name, so "case 'd':unlink($p)" and
 * "a:eval(" were refused too: a file manager, an upload page and a decoded
 * payload each went unreported for the want of one space.
 *
 * INERT: "~" splits the names, and nothing here is run.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$R = '/home/a/public_html/';
$php = function (string $c): string { return "<?php\n" . str_replace('~', '', $c); };
$S = [
    'a file manager' => ['84213/index.php', ['standalone_file_manager', 'critical'],
        '$p = $_REQUEST["p"]; switch ($_REQUEST["a"]) { case "u":@move_up~loaded_file($_FILES["f"]["tmp_name"], $p); break; case "d":@un~link($p); break;
case "r":@ren~ame($p, $_REQUEST["n"]); break; case "e":@file_put~_contents($p, $_REQUEST["c"]); break; case "c":@ch~mod($p, 0755); break; default:@print_r(scan~dir($p)); }'],
    'an upload page' => ['shop/up.php', ['open_upload_page', 'high'],
        'echo "<form method=post enctype=multipart/form-data><input type=file name=f></form>";
switch (isset($_FILES["f"])) { case true:@move_up~loaded_file($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); }'],
    'a decoded payload after a label' => ['shop/a1.php', ['eval_decoded_payload', null], 'goto a; a:@ev~al(base64~_decode($_POST["x"]));'],
    'a decoded payload after ?:' => ['shop/b1.php', ['eval_decoded_payload', null], '$x = $q ? 1 :@ev~al(gzin~flate(base64~_decode($z)));'],
];
$C = [];
foreach ($S as $what => [$path, $want, $c]) {
    $sev = $want[1];
    if ($sev === null) { $sev = Heuristics::evaluate($R . $path, $php(str_replace('@', ' ', $c)))['severity'] ?? null; }
    foreach (['with a space' => ' ', 'without one' => ''] as $w => $sp) {
        $C[] = ["$what, $w", $R . $path, $php(str_replace('@', $sp, $c)), $want[0], $sev];
    }
}
// What the look-behind is for: other people's methods of the same name.
$C[] = ['static methods of the same names', $R . 'shop/a.php', $php('$p = $_REQUEST["p"]; Zz::un~link($p); Zz::ren~ame($p, $_REQUEST["n"]); Zz::ch~mod($p); Zz::scan~dir($p);
Zz::move_up~loaded_file($_FILES["f"]["tmp_name"], $p); Zz::file_put~_contents($p, $_REQUEST["c"]); Zz::ev~al(base64~_decode($p));'), null, null];
$C[] = ['and of an object', $R . 'shop/b.php', $php('$p = $_REQUEST["p"]; $z->un~link($p); $z->ren~ame($p, $_REQUEST["n"]); $z->ch~mod($p); $z->scan~dir($p);
$z->move_up~loaded_file($_FILES["f"]["tmp_name"], $p); $z->file_put~_contents($p, $_REQUEST["c"]); $z->ev~al(base64~_decode($p));'), null, null];
t_engines($ctx, $C);
