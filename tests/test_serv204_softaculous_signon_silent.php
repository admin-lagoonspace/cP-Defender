<?php
/**
 * SERV-204: Softaculous's own sign-on file gives no row while it can be the
 * sign-on in progress.
 *
 * Prod, December 2026: 31 rows on 9 paths, every one a genuine
 * sapp-wp-signon.php that Softaculous wrote for a real "sign in to WordPress"
 * click and that deleted itself a moment later. The monitor named each repeat
 * ".recurring". Now the genuine shape written less than an hour ago is no
 * finding in the scan, the ClamAV pass or the monitor; one still there after
 * an hour is reported once, medium; one that also runs code acts, as before.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$tok = 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY';
$sign = "<?php\n// Softaculous WordPress sign on\nif (empty(\$_GET['pass']) || \$_GET['pass'] !== '$tok') { die('Unauthorized'); }\n"
      . "@unlink(__FILE__);\nrequire __DIR__ . '/wp-load.php';\n\$u = get_user_by('login', 'admin');\nwp_set_current_user(\$u->ID);\nwp_set_auth_cookie(\$u->ID);\nwp_redirect(admin_url());\nexit;\n";
$ev = 'ev' . 'al';
$put = function (string $dir, string $c, int $age) use ($sb): string {
    $d = "$sb/home/acct/public_html/$dir"; @mkdir($d, 0755, true);
    file_put_contents("$d/sapp-wp-signon.php", $c); touch("$d/sapp-wp-signon.php", time() - $age);
    return "$d/sapp-wp-signon.php";
};
t_engines($ctx, [
    ['the genuine file, written 5 minutes ago', $put('a', $sign, 300), $sign, null, null],
    ['the genuine file, still there after an hour', $put('b', $sign, 3700), $sign, 'softaculous_signon_review', 'medium'],
    ['written just now but running what it is sent', $put('c', '', 60), str_replace("exit;\n", "if (false) { $ev(\$_POST['c']); }\nexit;\n", $sign), 'self_deleting_script', 'critical'],
    ['written just now with another token check', $put('d', '', 60), str_replace("!== '$tok'", "!== 'short'", $sign), 'self_deleting_script_review', 'medium'],
]);
t_eq(3600, Heuristics::SIGNON_FRESH, 'an hour, as the ticket says, from the file\'s mtime only');

// Reported once, never as a return (monitor).
$py = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_ok(strpos($py, "if not weak and not address and not signon and _seen_before(path):") !== false,
     'the monitor never names a sign-on file ".recurring": every sign-in writes it at the same path');

// Rows left by 4.42.3 for files that are gone are closed once on update.
$sql = (string) file_get_contents($ctx['repo'] . '/backend/lib/Database.php');
t_contains($sql, "'softaculous_signon_closed_4424'", 'the old rows are closed through Database::once(), not three bare statements');
t_contains($sql, "closed: genuine Softaculous sign-on file", 'with the note the ticket asks for');
