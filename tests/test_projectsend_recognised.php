<?php
/**
 * ProjectSend's own files are not reported as file managers or upload pages.
 *
 * ProjectSend (a client file-sharing app, installable from Softaculous) keeps
 * its helpers in includes/functions.php: upload, list, rename and delete,
 * driven by the request, behind the app's own login. The scanner reported the
 * r1720 copy as standalone_file_manager_review, and the 2014 r582 branding.php
 * as open_upload_page_review, on every scan. They are now recognised by the
 * install around them (includes/sys.config.sample.php naming ProjectSend,
 * process.php, manage-files.php), and only for a report: a file that would be
 * taken away is taken away in a ProjectSend folder too, and the same file
 * outside one is still reported.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$ps = str_replace('\\', '/', $ctx['sandbox']) . '/home/a/public_html/share';
@mkdir("$ps/includes", 0777, true);
file_put_contents("$ps/includes/sys.config.sample.php", "<?php\n/**\n * ProjectSend personal configuration file\n */\n");
file_put_contents("$ps/process.php", "<?php\n");
file_put_contents("$ps/manage-files.php", "<?php\n");
$bare = str_replace('\\', '/', $ctx['sandbox']) . '/home/a/public_html/other';
@mkdir("$bare/includes", 0777, true);

$body = '$d = "/nonexistent/" . (isset($_GET["d"]) ? $_GET["d"] : "");
if (isset($_FILES["u"])) { move_up~loaded_file($_FILES["u"]["tmp_name"], $d . "/" . $_FILES["u"]["name"]); }
if (isset($_GET["del"])) { $f = $d . "/" . $_GET["del"]; is_dir($f) ? rm~dir($f) : un~link($f); }
if (isset($_POST["to"])) { ren~ame($d . "/" . $_POST["from"], $d . "/" . $_POST["to"]); }
if (isset($_POST["mode"])) { ch~mod($d . "/" . $_POST["f"], octdec($_POST["mode"])); }
if (isset($_POST["text"])) { file_put~_contents($d . "/" . $_POST["f"], $_POST["text"]); }
foreach (scan~dir($d) as $f) { echo "<a href=\'?d=$d/$f\'>$f</a><br>"; }
';
$login = 'session_start(); if (isset($_POST["pass"]) && md5($_POST["pass"]) === "0123456789abcdef0123456789abcdef") { $_SESSION["logged"] = 1; }
if (empty($_SESSION["logged"])) { echo "<form method=post><input name=pass></form>"; exit; }' . "\n";
$php = function (string $s): string { return "<?php\n" . str_replace('~', '', $s); };
$REP = ['standalone_file_manager_review', 'medium']; $NO = [null, null]; $ACT = ['standalone_file_manager', 'critical'];

t_ok(Heuristics::projectSendFile("$ps/includes/functions.php"), 'includes/functions.php of a ProjectSend install is recognised');
t_ok(Heuristics::projectSendFile("$ps/branding.php"), 'and so is the old branding.php');
t_ok(!Heuristics::projectSendFile("$ps/includes/fm.php"), 'a file ProjectSend does not ship is not');
t_ok(!Heuristics::projectSendFile("$bare/includes/functions.php"), 'nor functions.php in a folder that is not ProjectSend');
file_put_contents("$bare/includes/sys.config.sample.php", "<?php\n// some other app\n");
file_put_contents("$bare/process.php", "<?php\n"); file_put_contents("$bare/manage-files.php", "<?php\n");
t_ok(!Heuristics::projectSendFile("$bare/includes/functions.php"), 'nor where the sample config does not name ProjectSend');

t_engines($ctx, [
    ['ProjectSend functions.php with its login', "$ps/includes/functions.php", $php($login . $body), $NO[0], $NO[1]],
    ['the same file outside ProjectSend', "$bare/includes/functions.php", $php($login . $body), $REP[0], $REP[1]],
    ['an open file manager dropped as ProjectSend functions.php', "$ps/includes/functions.php", $php($body), $ACT[0], $ACT[1]],
    ['a file manager with a login beside ProjectSend', "$ps/includes/fm.php", $php($login . $body), $REP[0], $REP[1]],
]);
