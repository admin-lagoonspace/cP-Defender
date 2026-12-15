<?php
/**
 * A block list that names the ALFA shell is not the ALFA shell.
 *
 * wp-fastest-cache/inc/security.php, genuine, refuses requests for the folder
 * the shell makes: once as an escaped path in an expression, once in the
 * comment beside it. With wordpress.org out of reach it was quarantined as
 * alfa_web_shell, by 4.40.2 and by every build of 4.40.3 until this one; the
 * first correction knew only the escaped form.
 *
 * The internal markers of the family still speak for themselves. A name that
 * others can write down too needs what the shell does with it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$W = str_replace('\\', '/', $ctx['sandbox']) . '/home/acct/public_html';
$PL = "$W/wp-content/plugins/cache-x/inc/security.php";
$bad = ['alfa_web_shell', 'critical'];
$no  = [null, null];
$cases = [];
$add = function (string $what, string $body, array $want) use (&$cases, $W, $PL): void {
    $cases[] = [$what . ', in a plugin', $PL, "<?php\n// INERT\n$body\n", $want[0], $want[1]];
    $cases[] = [$what . ', in the site', "$W/x/a.php", "<?php\n// INERT\n$body\n", $want[0], $want[1]];
};
// ── Genuine: the name only ──────────────────────────────────────────────────
$add('the path in an expression, and in a comment beside it', "\$bad = array(\n  '\\/alfacgiapi\\/', // /alfacgiapi/perl.alfa , /alfacgiapi/py.alfa\n  'eval\\-stdin\\.php',\n);\nfile_put_contents(ABSPATH . '.htaccess', implode('|', \$bad));", $no);
$add('plain names in a list that is written to a file', "\$bad = array('ALFA_DATA', '/alfacgiapi/perl.alfa', 'AlfaTeam');\nfile_put_contents(ABSPATH . '.htaccess', implode('|', \$bad));", $no);
$add('a rule against the folder, written out', "file_put_contents(\$f, \"RewriteRule ^ALFA_DATA/ - [F]\\nRewriteRule alfacgiapi/ - [F]\\n\");", $no);
$add('a clean-up that looks for the folder', "if (is_dir(ABSPATH . 'ALFA_DATA')) { \$found[] = 'AlfaTeam'; unlink(ABSPATH . 'ALFA_DATA/index.php'); }", $no);
$add('all of them in comments', "/* ALFA_DATA alfacgiapi AlfaTeam */\necho 1;", $no);

// ── The shell: its markers, or what it does with the names ──────────────────
foreach (['SHELL_CODE', 'VERSION__', 'UPDATE__', 'SAFEMODE__', 'SECURE_LOGIN__'] as $m) { $add("the marker $m", "\$GLOBALS['__ALFA_$m'] = '';", $bad); }
$add('makes its folder', "if (0) { @mkdir('ALFA_DATA', 0777); }", $bad);
$add('makes its folder by a name it keeps', "if (0) { \$d = 'ALFA_DATA'; @mkdir(\$d . '/x', 0777); }", $bad);
$add('makes its folder by a constant', "if (0) { define('DF', 'ALFA_DATA'); @mkdir(DF, 0777); }", $bad);
$add('writes its script', "if (0) { file_put_contents(\$d . '/alfacgiapi/perl.alfa', \$s); }", $bad);
$add('runs its script', "if (0) { shell_exec('perl alfacgiapi/perl.alfa'); }", $bad);
t_engines($ctx, $cases);

$c = "<?php\n// INERT\n\$t = 'AlfaTeam';\nif (0) { system(\$_POST['c']); }\n";
$h = Heuristics::evaluate("$W/x/a.php", $c);
t_ok($h !== null && in_array('alfa_web_shell', array_merge([$h['name']], $h['also']), true) && $h['severity'] === 'critical', 'a file that signs with the name and runs what it is sent is the shell');

// ── Which of two rules gives the finding its name ───────────────────────────
// The owner has to look for a new administrator; that the script also removes
// itself says less. The order of the rules was changed and turned this round.
$adm = "<?php require 'wp-load.php'; \$i = wp_insert_user(['user_login' => 'x', 'role' => 'administrator']); unlink(__FILE__);";
t_engines($ctx, [
    ['makes an administrator and deletes itself', "$W/two.php", $adm, 'admin_creator', 'critical'],
    ['the same in a plugin', "$W/wp-content/plugins/zq/two.php", $adm, 'admin_creator', 'critical'],
]);
$h = Heuristics::evaluate("$W/two.php", $adm);
t_ok(in_array('self_deleting_script', $h['also'], true), 'the other rule is still listed: in a plugin it is the second sign');
@mkdir("$W/wp-content/plugins/zq", 0777, true); file_put_contents("$W/wp-content/plugins/zq/two.php", $adm);
t_eq(null, WeakPatterns::oneSign("$W/wp-content/plugins/zq/two.php", 'SG.WP.admin_creator'), 'two signs: such a file is taken in a plugin too');
