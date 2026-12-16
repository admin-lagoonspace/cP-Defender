<?php
/**
 * Working pages of the site's owner were taken away (found by Shakaal, SERV-74
 * and SERV-82).
 *
 * A file manager behind a login was known by words such as "user" and "admin"
 * in the session, so one that asked for $_SESSION['uid'], "!$_SESSION" or a
 * session row named by a cookie counted as open to anybody. An upload form that
 * took only .pdf was known by in_array(), not by "$ext != 'pdf'". Both were
 * quarantined by default. They are reported now, and a person decides.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$R = '/home/a/public_html/'; $up = 'move_up' . 'loaded_file';
$form = '<form method="post" enctype="multipart/form-data"><input type="file" name="f"><input type="submit" value="Send"></form>';
$fm = function (string $g) use ($up, $form): string {
    return "<?php\n$g\n" . '$d = isset($_GET["d"]) ? "/nonexistent/" . $_GET["d"] : ".";
if (isset($_FILES["f"])) { ' . $up . '($_FILES["f"]["tmp_name"], $d . "/" . $_FILES["f"]["name"]); }
if (isset($_GET["del"])) { unlink($d . "/" . $_GET["del"]); }
if (isset($_POST["new"])) { rename($d . "/" . $_POST["old"], $d . "/" . $_POST["new"]); }
if (isset($_POST["txt"])) { file_put_contents($d . "/" . $_POST["file"], $_POST["txt"]); }
foreach (scandir($d) as $f) { echo "<a href=\'?del=$f\'>$f</a>"; }' . "\n?>$form"; };
$page = function (string $g, string $n = '$_FILES["f"]["name"]') use ($up, $form): string {
    return "<?php\n$g\nif (isset(\$_FILES['f'])) { $up(\$_FILES['f']['tmp_name'], 'up/' . $n); echo 'ok'; }\n?>\n$form"; };
$LOGIN = [
    'uid in the session'     => 'session_start(); if (!isset($_SESSION["uid"])) { header("Location: login.php"); exit; }',
    'a session copied first' => '$u = $_SESSION["me"] ?? null; if (!$u || $u["level"] < 3) { exit("no"); }',
    'an empty session'       => 'session_start(); if (!$_SESSION) { header("Location: index.php"); exit; }',
    'a counted session'      => 'session_start(); if (count($_SESSION) == 0) { exit; }',
    'array_key_exists'       => 'session_start(); if (!array_key_exists("uid", $_SESSION)) { exit; }',
    'a cookie looked up in the database' => '$c = $_COOKIE["sid"] ?? ""; $m = new mysqli("h", "u", "p", "d"); $r = $m->query("SELECT id FROM s WHERE sid=\'" . $m->real_escape_string($c) . "\'"); if (!$r->num_rows) { exit; }',
    'a login class'          => 'use App\Auth; Auth::check() or die("no");',
    'a secret in the address' => 'if (($_GET["k"] ?? "") != "x8dk2") exit;',
];
$TYPE = [
    'explode and compare' => ['$e = explode(".", $_FILES["f"]["name"]); $e = strtolower(end($e)); if ($e != "jpg" && $e != "png") { die("Only images"); }'],
    'the last four characters' => ['if (substr($_FILES["f"]["name"], -4) != ".pdf") die("pdf only");'],
    'pathinfo'            => ['$p = pathinfo($_FILES["f"]["name"]); if ($p["extension"] != "pdf") die("no");'],
    'a list of types'     => ['$a = array("jpg" => 1); $e = substr(strrchr($_FILES["f"]["name"], "."), 1); if (!isset($a[$e])) die("no");'],
    'array_search'        => ['$e = strrchr($_FILES["f"]["name"], "."); if (!array_search($e, array("x", ".pdf"))) { die("bad"); }'],
    'a name that ends in .pdf' => ['', '$_FILES["f"]["name"] . ".pdf"'],
    'one that ends in .txt' => ['$n = str_replace(".", "_", $_FILES["f"]["name"]) . ".txt";', '$n'],
];
$taken = function (string $p, string $c): string {
    $h = Heuristics::evaluate($p, $c);
    return $h !== null && empty($h['report_only']) && in_array($h['severity'], ['critical', 'high'], true) ? $h['name'] : 'left in place';
};
$C = []; $W = [];
foreach ($LOGIN as $w => $g) {
    $C[] = [$R . 'files/a.php', $fm($g)];  $W[] = "a file manager behind $w";
    $C[] = [$R . 'up/a.php', $page($g)];   $W[] = "an upload page behind $w";
}
foreach ($TYPE as $w => $t) { $C[] = [$R . 'up/a.php', $page($t[0], $t[1] ?? '$_FILES["f"]["name"]')]; $W[] = "an upload page limited by $w"; }
$mon = t_monitor($ctx, $C);
// Changed 2026-12-15 (user decision, 4.40.4): an upload page behind a key
// written in the file is the shape of /.Nx_l574di.php, which let an attacker
// in for 12 days, and is now taken (quarantined with a copy). A file manager
// behind the same key is still SERV-82's and left in place.
$KEYED = 'an upload page behind a secret in the address';
foreach ($C as $i => [$p, $c]) {
    if ($W[$i] === $KEYED) {
        t_eq('key_gated_uploader', $taken($p, $c), "$KEYED: taken, as the user decided for key-gated uploaders");
        t_eq(['key_gated_uploader', 'critical'], $mon[$i] ?? null, "$KEYED: the monitor agrees");
        continue;
    }
    t_eq('left in place', $taken($p, $c), $W[$i] . ': the scan does not take it');
    t_ok(!in_array($mon[$i][1] ?? null, ['critical', 'high'], true), $W[$i] . ': nor does the monitor: ' . json_encode($mon[$i] ?? null));
}
t_eq('standalone_file_manager', $taken($R . 'files/a.php', $fm('')), 'a file manager that asks nobody is still taken');
t_eq('standalone_file_manager', $taken($R . '84213/a.php', $fm($LOGIN['uid in the session'])), 'and one with a login in a folder named with numbers');
t_eq('open_upload_page', $taken($R . 'up/a.php', $page('')), 'and an upload page that takes anything from anybody');
