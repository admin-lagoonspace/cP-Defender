<?php
/**
 * The random-directory kit shell must be found whichever file the walk meets first.
 *
 * random_dir_chain fires on PHP in a chain of random seven-character folders
 * only when the kit's php.ini or .htaccess is in that chain, and it checked
 * by reading the disk. The kit php.ini is high severity and the default
 * policy deletes it. If the walk read the php.ini first, it was removed
 * before the shell beside it was checked, so the shell had no kit config next
 * to it and was not reported. test_kit_scan.php failed this way on an
 * AlmaLinux 8 XFS test host (php.ini listed first) and passed in Docker,
 * where the order was the other way round. 4.41.3 has the bug.
 *
 * Fix: what the scan has already found as kit config in a folder stays
 * known for the rest of the job, even after the file has been removed.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Heuristics.php';

$KIT_INI = "safe_mode = Off\ndisable_functions = NONE\nsafe_mode_gid = OFF\nopen_basedir = OFF\nexec = ON\nshell_exec = ON";
$KIT_HT  = "<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch>\nOrder Deny,Allow\n"
         . "<FilesMatch \"\\.(html|bash|sh|pl|perl|txt|htm|phtml|css|js|php|png)$\">\nAllow From All\n</FilesMatch>\n";
$names = function (?array $r): array { return array_column((array) ($r['rules'] ?? $r['hits'] ?? $r ?? []), 'name'); };

foreach (['php.ini' => $KIT_INI, '.htaccess' => $KIT_HT] as $cfg => $body) {
    Heuristics::resetKitCache();
    $dir = str_replace('\\', '/', $ctx['sandbox']) . '/kc-' . trim($cfg, '.') . '/public_html/a1b2c3d/k9m8n7p/p0q1r2s';
    @mkdir($dir, 0777, true);
    file_put_contents("$dir/$cfg", $body);
    $shell = "$dir/o.php";
    file_put_contents($shell, t_inert_payload('kit shell in its chain'));

    // The walk reads the config first, and the high policy removes it.
    $c = Heuristics::evaluate("$dir/$cfg", $body);
    t_ok($c !== null, "$cfg: the kit $cfg is found (precondition)");
    unlink("$dir/$cfg");

    $r = Heuristics::evaluate($shell, (string) file_get_contents($shell));
    t_ok(strpos(json_encode($r), 'random_dir_chain') !== false,
         "$cfg read and removed first: the shell beside it is still found by random_dir_chain, not left on the site");

    // A new job starts from the disk again: nothing carries over.
    Heuristics::resetKitCache();
    $r = Heuristics::evaluate($shell, (string) file_get_contents($shell));
    t_ok(strpos(json_encode($r), 'random_dir_chain') === false,
         "$cfg: in a later job with no kit config left, the chain alone is not called a kit");
}
