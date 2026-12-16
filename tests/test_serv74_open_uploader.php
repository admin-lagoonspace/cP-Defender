<?php
/**
 * An upload page with no login was left in place by a finished scan (SERV-74).
 *
 * Four copies of one small page -- save the visitor's file under its own name,
 * print the form -- sat in a site root, a theme, a plugin's languages folder
 * and an Elementor component folder, dated 2024. No rule described it:
 * kit_upload_stub wants a password in the address, file_manager_shell wants
 * command execution and skips plugins and themes.
 *
 * The other half is what must not be touched: an admin page of a billing
 * system, a WordPress page with a nonce, anything that asks who is there.
 * "mu~f" stands for move_uploaded_file so this file is not itself an uploader.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$F = '<form method="post" enctype="multipart/form-data"><input type="file" name="f"><input type="submit" name="up" value="Upload"></form>';
$S = 'if (isset($_FILES["f"])) { mu~f($_FILES["f"]["tmp_name"], "./" . $_FILES["f"]["name"]); echo "ok"; }';
$w = function (string $php, string $html) { return str_replace('mu~f', 'move_uploaded' . '_file', "<?php\n$php\n?>\n$html"); };
$R = '/home/a/public_html/';
$ACT = ['open_upload_page', 'high']; $REP = ['open_upload_page_review', 'medium']; $NO = [null, null];
$C = [];
$add = function (string $what, string $php, array $want, string $path = '', ?string $html = null) use (&$C, $w, $F, $R) {
    $C[] = [$what, $R . ($path ?: 'inc/up.php'), $w($php, $html ?? $F), $want[0], $want[1]];
};

// ── Found, wherever it is ────────────────────────────────────────────────────
foreach (['in the site root' => 'up.php', 'in a theme' => 'wp-content/themes/zz/up.php',
          'in a plugin\'s languages folder' => 'wp-content/plugins/zz/languages/up.php',
          'in an Elementor component folder' => 'wp-content/plugins/elementor/modules/components/up.php'] as $where => $p) {
    $add("the uploader $where", $S, $ACT, $p);
}
$add('the button compared with its own label', 'if ($_POST["up"] == "Upload") { if (@copy($_FILES["f"]["tmp_name"], $_FILES["f"]["name"])) { echo 1; } }', $ACT);
$add('the saving code in an else branch', 'if (empty($_FILES)) { echo "hi"; } else { mu~f($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); }', $ACT);
$add('the file taken into variables first', '$f = $_FILES["f"]; $d = "up/" . basename($f["name"]); $t = $f["tmp_name"]; mu~f($t, $d);', $ACT);
$add('a folder the visitor names', 'mu~f($_FILES["f"]["tmp_name"], $_POST["dir"] . "/x.php");', $ACT);
$add('a loop over every file', 'foreach ($_FILES as $f) { mu~f($f["tmp_name"], $f["name"]); }', $ACT);
$add('saved by writing its contents', 'file_put' . '_contents($_FILES["f"]["name"], file_get_contents($_FILES["f"]["tmp_name"]));', $ACT);
$add('the saving code in a function the page calls', 'function s() { mu~f($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); } s();', $ACT);
$add('the form printed by PHP', $S . ' echo \'' . $F . '\';', $ACT, '', '');
$add('its request method checked', 'if ($_SERVER["REQUEST_METHOD"] == "POST") { ' . $S . ' }', $ACT);
$add('its upload error checked', 'if ($_FILES["f"]["error"] == 0) { ' . $S . ' }', $ACT);

// ── A check that is not one ──────────────────────────────────────────────────
$add('ABSPATH only in a comment', '/* if (!defined("ABSPATH")) exit; */' . "\n" . $S, $ACT);
$add('ABSPATH only in a string', '$x = "if (!defined(\'ABSPATH\')) exit;"; ' . $S, $ACT);
$add('current_user_can only in a comment', '// current_user_can("upload_files")' . "\n" . $S, $ACT);
$add('current_user_can only in a string', '$x = \'current_user_can("upload_files") or die\'; ' . $S, $ACT);
$add('a constant it defines itself', 'define("ZZ_OK", 1); if (!defined("ZZ_OK")) exit; ' . $S, $ACT);
$add('a check in a function nothing calls', 'function z() { if (!current_user_can("x")) exit; } ' . $S, $ACT);

// ── A real one ───────────────────────────────────────────────────────────────
foreach (['ABSPATH' => 'if (!defined("ABSPATH")) { exit; }', 'WHMCS' => 'defined("WHMCS") or die("no");',
          'Joomla' => 'defined("_JEXEC") || die;', 'WHMCS, with a message' => 'if (!defined("WHMCS")) { die("This file cannot be accessed directly"); }',
          'a capability' => 'if (!current_user_can("upload_files")) { die; }', 'a nonce' => 'check_admin_referer("up");',
          'a session' => 'session_start(); if (empty($_SESSION["admin"])) { header("Location: login.php"); exit; }',
          'a login helper' => 'requireLogin();', 'a method that checks' => '$auth->checkLogin();',
          'HTTP authentication' => 'if ($_SERVER["PHP_AUTH_PW"] != "x9Zq") { exit; }',
          'a hashed password' => 'if (md5($_POST["pass"]) != $h) { die; }',
          'a token' => 'if (!hash_equals($t, $_GET["t"])) { exit; }', 'one address only' => 'if ($_SERVER["REMOTE_ADDR"] != "192.0.2.7") { exit; }',
         ] as $what => $chk) {
    $add("asks first: $what", "$chk\n$S", $NO);
}
// Changed 2026-12-15 (user decision, 4.40.4): a key written in the file and
// compared with the request is not "asking who is there". /.Nx_l574di.php,
// exactly this shape, let an attacker upload file managers for 12 days.
// These two were [null, null] under SERV-74; now key_gated_uploader acts,
// quarantined with a copy (QUARANTINE_ONLY) so an owner's page can come back.
foreach (['a password' => 'if ($_POST["pass"] !== "x9Zq77") { die; }',
          'a password in a variable' => '$p = $_REQUEST["p"]; if ($p != "x9Zq77") { exit; }'] as $what => $chk) {
    $add("a key written in the file: $what", "$chk\n$S", ['key_gated_uploader', 'critical']);
}

// ── Left for a person ────────────────────────────────────────────────────────
$add('it loads the application first', 'require "../config.php"; ' . $S, $REP);
$add('it checks the kind of file', '$e = pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION); if (in_array($e, ["pdf", "doc"])) { ' . $S . ' }', $REP);
$add('it needs WordPress', '$u = wp_upload_dir(); ' . $S, $REP);
$add('written so it cannot be followed', 'if (isset($_FILES["f"])): mu~f($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); endif;', $REP);

// ── Not an open upload page ──────────────────────────────────────────────────
$add('a name the page chooses', 'mu~f($_FILES["f"]["tmp_name"], "uploads/" . uniqid() . ".jpg");', $NO);
$add('no form of its own', $S, $NO, '', '');
$add('only a class', 'class Z { function s() { mu~f($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); } }', $NO);
$add('only a function', 'function z_save() { mu~f($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); }', $NO);
$add('a form that only shows the name', 'echo $_FILES["f"]["name"], $_FILES["f"]["tmp_name"];', $NO);
$C[] = ['the same bytes named .txt', $R . 'up.txt', $w($S, $F), null, null];
$m = array_pop($C);
t_ok(!Heuristics::shouldInspect($m[1], 100), 'a .txt copy is not opened');

t_engines($ctx, $C);

// ── What a scan does ─────────────────────────────────────────────────────────
t_eq('open_upload_page', Prevent::indicatorRule('SG.WP.open_upload_page'), 'it is quarantined with a copy, whatever the delete policy says');
t_ok(in_array('open_upload_page_review', Heuristics::reportOnlyRules(), true), 'the review finding never acts');
$big = $w($S, $F) . str_repeat(' ', 1048576);
Heuristics::evaluate($R . 'big.php', $big);
t_ok(strpos(implode(' ', Heuristics::unchecked()), 'open_upload_page') !== false, 'one padded past 1 MiB is counted as not checked, not as clean');
