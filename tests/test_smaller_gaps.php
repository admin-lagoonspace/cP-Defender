<?php
/**
 * The smaller gaps of the second review of 2026-12-13, each one a shape that
 * got past a rule because of how it was written, or a file that was moved and
 * should not have been:
 *
 *   - a call right after ">" (an if without braces after "=>" or a template)
 *     was read as a method of some object;
 *   - base64 broken into lines, as every mail program writes it, was not "a
 *     long string"; nor was a made-up function name once it was copied;
 *   - the one-time administrator was only known when it wrote unlink(__FILE__);
 *   - an installer that loads a site's dump and then removes itself, and an
 *     encoded billing module without its seller's mark, were quarantined;
 *   - one edited line in version.php switched the check of WordPress's own
 *     files off, and nothing said so.
 *
 * Shapes only. "~" splits the names.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
require_once $ctx['repo'] . '/backend/lib/CoreIntegrity.php';

$x = function (string $c): string { return str_replace('~', '', $c); };
$W = '/home/a/public_html';
$b = base64_encode(str_repeat('inert text, nothing here runs. ', 60));
$nl = trim(chunk_split($b, 76, "\n"));
$sql = "\$m=new mysqli('localhost','u','p','d'); \$h=md5('x');\n\$m->query(\"INSERT INTO wp_users (user_login,user_pass) VALUES ('a','\$h')\");\n\$i=\$m->insert_id; \$m->query(\"INSERT INTO wp_usermeta VALUES (\$i,'wp_capabilities','a:1:{s:13:\\\"administrator\\\";b:1;}')\");\n";
$EV = 'eval_by_variable_name'; $AD = 'one_time_admin_creator';
$up = "<form method=post enctype=multipart/form-data><input type=file name=f></form><?php if (isset(\$_FILES['f'])) { move_uploa~ded_file(\$_FILES['f']['tmp_name'], \$_FILES['f']['name']); }";

t_engines($ctx, [
    // ">" before a call
    ['a call after "=>"', "$W/a1.php", $x("<?php \$r = ['x'=>ev~al(gzin~flate(base64_de~code(\$_POST['x'])))];"), 'eval_decoded_payload', 'high'],
    ['a method of that name', "$W/a2.php", $x("<?php \$r = \$o->ev~al(gzin~flate(base64_de~code(\$_POST['x'])));"), null, null],
    ['a method that may not be there', "$W/a3.php", $x("<?php \$r = \$o?->ev~al(gzin~flate(base64_de~code(\$_POST['x'])));"), null, null],
    ['a static method', "$W/a4.php", $x("<?php \$r = Tpl::ev~al(gzin~flate(base64_de~code(\$_POST['x'])));"), null, null],
    ['an upload page saved right after a comparison', "$W/a5.php", $x(str_replace("{ move", "if(1>0)\$k=1>move", str_replace('); }', ');', $up))), 'open_upload_page', 'high'],

    // Names and blocks written another way
    ['base64 in lines of 76', "$W/wp-content/plugins/p/b1.php", $x("<?php \$f=str_rot13('onfr64_qrpbqr');\$z='$nl';ev~al(\$f(\$z));"), $EV, 'critical'],
    ['the name copied', "$W/wp-content/plugins/p/b2.php", $x("<?php \$k='tsvabecd46_golirnfz';\$f=\$k[3].\$k[4].\$k[2];\$g=\$f;\$z='$b';\$y=\$g(\$z);ev~al(\$y);"), $EV, 'critical'],
    ['written to a file and included', "$W/wp-content/plugins/p/b3.php", $x("<?php \$f=chr(98).chr(97).'se64_de~code';\$h=\$f('$b');\$p=tempnam('/tmp','x');file_put_con~tents(\$p,\$h);include \$p;"), $EV, 'critical'],
    ['a comment in the call', "$W/wp-content/plugins/p/b4.php", $x("<?php \$a=array('base','64_','decode');\$f=implode('',\$a);ev~al/**/(\$f('$b'));"), $EV, 'critical'],
    ['a template cache: written and included, its name in the open', "$W/wp-content/plugins/p/b5.php", "<?php \$logo='$b'; \$h=\$this->compile(\$src); file_put_contents(\$p,\$h); include \$p;", null, null],
    ['an encoded billing module with no mark', "$W/billing/modules/addons/x/b6.php", $x("<?php \$f=strrev('edoced_46esab');\$z='$b';ev~al('?>'.\$f(\$z));"), $EV . '_review', 'medium'],
    ['an encoded billing hook', "$W/billing/includes/hooks/b7.php", $x("<?php \$f=strrev('edoced_46esab');\$z='$b';ev~al('?>'.\$f(\$z));"), $EV . '_review', 'medium'],

    // The one-time administrator
    ['its name from the server', "$W/c1.php", "<?php\n$sql unlink(\$_SERVER['SCRIPT_FILENAME']);", $AD, 'critical'],
    ['its name in a variable', "$W/c2.php", "<?php\n$sql \$f=__FILE__; @unlink(\$f);", $AD, 'critical'],
    ['realpath', "$W/c3.php", "<?php\n$sql unlink(realpath(__FILE__));", $AD, 'critical'],
    ['basename', "$W/c4.php", "<?php\n$sql unlink(basename(__FILE__));", $AD, 'critical'],
    ['it stays', "$W/c5.php", "<?php\n$sql echo 'ok';", $AD . '_review', 'medium'],
    ['it removes another file', "$W/c6.php", "<?php\n$sql \$f='cache.txt'; unlink(\$f);", $AD . '_review', 'medium'],
    ['an installer that loads the dump first', "$W/c7.php", "<?php\nforeach(explode(';',file_get_contents('wp.sql')) as \$q){ echo strlen(\$q); }\n$sql unlink('wp.sql'); unlink(__FILE__);", $AD . '_review', 'medium'],
    ['a tool that asks somebody', "$W/c8.php", "<?php\nif(\$_POST['k']!=='z') exit;\n$sql", null, null],

    // PHP beside WordPress's own scripts
    ['PHP in wp-admin/js', "$W/wp-admin/js/widgets/w.php", "<?php echo 1;", 'php_in_core_assets_review', 'medium'],
    ['what WordPress 3.5 kept there', "$W/wp-admin/js/revisions-js.php", "<?php echo 1;", null, null],

    // A login of its own outside a numbered folder (SERV-72, SERV-74)
    ['an upload page behind a login', "$W/d1.php", $x(str_replace('<?php', "<?php session_start(); if (empty(\$_SESSION['ok'])) { exit; }", $up)), null, null],
    ['with a second sign: it runs what it is sent', "$W/d2.php", $x(str_replace('<?php', "<?php session_start(); if (empty(\$_SESSION['ok'])) { exit; } \$c = trim(\$_POST['c']);\n echo shell_ex~ec(\$c);", $up)), 'open_upload_page', 'high'],
    ['a hidden payload', "$W/d3.php", $x(str_replace('<?php', "<?php session_start(); if (empty(\$_SESSION['ok'])) { exit; } \$f=strrev('edoced_46esab');ev~al(\$f('$b'));", $up)), $EV, 'critical'],
    ['a WordPress file\'s name', "$W/shop/wp-login.php", $x(str_replace('<?php', "<?php session_start(); if (empty(\$_SESSION['ok'])) { exit; }", $up)), 'open_upload_page', 'high'],
]);

// ── version.php ──────────────────────────────────────────────────────────────
$r = $ctx['sandbox'] . '/home/acct/public_html';
@mkdir("$r/wp-includes", 0777, true);
file_put_contents("$r/wp-load.php", '<?php');
$say = function () { return (int) Database::fetchOne("SELECT COUNT(*) AS n FROM prevent_actions WHERE kind='core_unverified' AND status='report'")['n']; };
file_put_contents("$r/wp-includes/version.php", "<?php\n\$wp_version = '7.2-beta1';\n");
CoreIntegrity::checkInstall($r); CoreIntegrity::checkInstall($r);
t_eq(1, $say(), 'a version that is no release: the report says the core files are not checked, once and not every day');
unlink("$r/wp-includes/version.php");
CoreIntegrity::checkInstall($r);
t_eq(2, $say(), 'the file gone: said again, because the reason is another one');
