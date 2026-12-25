<?php
/**
 * Softaculous's one-time WordPress sign-on file is named for what it is, and only reported.
 *
 * Production, Dec 2026: self_deleting_script_review reported sapp-wp-signon.php.
 * cPanel -> Softaculous -> sign on writes it into the site, opens it once with
 * ?pass=<32 characters>, and the file deletes itself. Genuine. No copy was
 * kept (they delete themselves), so the shape below is from that description:
 * that name, a one-time ?pass= token of 32 characters, unlink(__FILE__).
 *
 * It stays report only, with its own name and a low severity, so the operator
 * reads "Softaculous sign-on" instead of "suspected dropper". The same shape
 * that also runs code it is sent is a dropper and acts, as before; a near miss
 * (another name, a short token) stays self_deleting_script_review.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$W = '/home/acct/public_html';
$tok = 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY';
$sign = function (string $t) { return "<?php\n// Softaculous WordPress sign on\nif (empty(\$_GET['pass']) || \$_GET['pass'] !== '$t') { die('Unauthorized'); }\n"
    . "@unlink(__FILE__);\nrequire __DIR__ . '/wp-load.php';\n\$u = get_user_by('login', 'admin');\nwp_set_current_user(\$u->ID);\nwp_set_auth_cookie(\$u->ID);\nwp_redirect(admin_url());\nexit;\n"; };
$ev = 'ev' . 'al';
t_engines($ctx, [
    ['Softaculous\'s sign-on file', "$W/sapp-wp-signon.php", $sign($tok), 'softaculous_signon_review', 'medium'],
    ['the same in a WordPress below the account root', "$W/blog/sapp-wp-signon.php", $sign($tok), 'softaculous_signon_review', 'medium'],
    ['the same name and token that also runs what it is sent', "$W/sapp-wp-signon.php", str_replace("exit;\n", "if (false) { $ev(\$_POST['c']); }\nexit;\n", $sign($tok)), 'self_deleting_script', 'critical'],
    ['the same file under another name', "$W/signon.php", $sign($tok), 'self_deleting_script_review', 'medium'],
    ['a token of 8 characters', "$W/sapp-wp-signon.php", $sign('abcd1234'), 'self_deleting_script_review', 'medium'],
    ['no token at all', "$W/sapp-wp-signon.php", "<?php\n@unlink(__FILE__);\necho 1;\n", 'self_deleting_script_review', 'medium'],
]);
foreach ([false, true] as $clam) {
    $h = Heuristics::evaluate("$W/sapp-wp-signon.php", $sign($tok), $clam);
    t_ok(!empty($h['report_only']), 'Softaculous\'s sign-on is only reported, scan ' . ($clam ? 'with' : 'without') . ' ClamAV');
}
t_ok(in_array('softaculous_signon_review', Heuristics::reportOnlyRules(), true), 'and the policy refuses to act on it whatever engine recorded it');
