<?php
/**
 * Billing-system modules are shaped like the things SERV-73 to SERV-77 look
 * for: an admin page with an upload form, a payment callback that fetches a
 * URL and loads the application, an encoded file that is one long base64 run.
 * The live billing system on a hosting server is the last place to take a
 * working file from. These are generated in that shape; real licensed code
 * was not tested.
 *
 * Also here: whatever the new rules do take away can be put back as it was,
 * and an operator's "not malware" is final in both engines.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
require_once $ctx['repo'] . '/backend/lib/QuarantineRestore.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$M = "$sb/home/acct/public_html/clients/modules";
$up = 'move_uploaded' . '_file';
$form = '<form method="post" enctype="multipart/form-data"><input type="file" name="f"><input type="submit" name="go" value="Upload"></form>';
$enc = "<?php //0046b\nif(!extension_loaded('ionCube Loader')){\$f='ioncube_loader_lin_'.substr(phpversion(),0,3).'.so';if(function_exists('dl')){@dl(\$f);}"
     . "if(function_exists('_il_exec')){return _il_exec();}echo('The ionCube PHP Loader is required.');exit(199);}\n?>\n"
     . 'HR+c' . str_repeat("PxK7z0aQ9vT+mWs3bN/dF4hJ6yRtLqE8uCgXoI1nVpZbMk5wYiS2eUaDfGhJk\n", 400);
$files = [
    'an addon page with an upload form' => ["$M/addons/zz/zz.php", "<?php\nif (!defined(\"WHMCS\")) { die(\"This file cannot be accessed directly\"); }\n"
        . "function zz_output(\$v) {\n  if (isset(\$_POST['go'])) { $up(\$_FILES['f']['tmp_name'], __DIR__ . '/files/' . \$_FILES['f']['name']); }\n  echo '$form';\n}\n"],
    'an addon page that saves at top level' => ["$M/addons/zz/admin.php", "<?php\ndefined('WHMCS') or die('no');\n"
        . "if (isset(\$_FILES['f'])) { $up(\$_FILES['f']['tmp_name'], \$_FILES['f']['name']); }\n?>\n$form"],
    'a gateway callback' => ["$M/gateways/callback/zz.php", "<?php\nrequire_once __DIR__ . '/../../../init.php';\nApp::load_function('gateway');\n"
        . "\$g = getGatewayVariables('zz');\nif (!\$g['type']) { die('Module Not Activated'); }\n\$c = curl_init('https://pay.invalid/verify');\n"
        . "curl_setopt(\$c, CURLOPT_POSTFIELDS, http_build_query(\$_POST));\n\$r = json_decode(curl_exec(\$c), true);\n"
        . "if (\$r['ok']) { addInvoicePayment(\$_POST['invoice'], \$r['id'], \$r['amount'], 0, 'zz'); }\n"],
    'an encoded module' => ["$M/servers/zz/zz.php", $enc],
    'a module\'s logo' => ["$M/gateways/zz/logo.png", "\x89PNG\r\n\x1a\n" . str_repeat("\1\2", 900)],
    'a module\'s compiled template' => ["$sb/home/acct/public_html/clients/templates_c/a.tpl.php", "<?php\n/* Smarty version 3 */\nif (\$_smarty_tpl->tpl_vars['x']) { echo \$_smarty_tpl->tpl_vars['x']->value; }\n"],
    'a module\'s stylesheet built by PHP' => ["$M/addons/zz/css/zz.css", "<?php header('Content-Type: text/css'); ?>\n.a{}\n"],
];
$cases = [];
foreach ($files as $what => [$p, $c]) { $cases[] = [$what, $p, $c, null, null]; @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); }
t_engines($ctx, $cases);
Database::setSetting('auto_quarantine', '1');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $M]);
$s = new Scanner();
$s->runPatternScan("$sb/home/acct", $job);
foreach ($files as $what => [$p, $c]) { t_eq($c, (string) @file_get_contents($p), "$what: still there after a scan that acts, byte for byte"); }
t_eq([], Database::fetchAll('SELECT threat_name, file_path FROM threats WHERE scan_job_id=?', [$job]), 'and not a word about any of them');

// ── Put back, and left alone ─────────────────────────────────────────────────
$T = "$sb/home/acct/public_html/t";
$ev = 'ev' . 'al'; $b6 = 'base64' . '_decode';
$acted = [
    'open_upload_page' => ["$T/up.php", "<?php $up(\$_FILES['f']['tmp_name'], \$_FILES['f']['name']); ?>$form"],
    'php_disguised' => ["$T/a.gif", "<?php if (false) { \$x = $b6(\$_POST['x']); }"],
    'eval_in_repeated_dir' => ["$T/i/i/i/c.php", "<?php if (false) { $ev($b6('eA==')); }"],
    'attack_toolkit_file' => ["$T/ALFA_DATA/p.alfa", "#!/bin/sh\n# inert\n"],
    'copied_site_config' => ["$T/ALFA_DATA/c.txt", "<?php\ndefine('DB_PASSWORD', 'zz-FAKE-1');\n"],
    'goto_flattened_dropper' => ["$T/g.php", '<?php go' . 'to Xa1b2; Xa1b2: $u = "http://x.invalid/a"; goto Qz9; Qz9: $u = "";'],
];
foreach (['quarantine', 'delete'] as $act) {
    Database::setSetting('policy_high_action', $act);
    Database::query('DELETE FROM threats');
    foreach ($acted as [$p, $c]) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); @chmod($p, 0640); }
    $job = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => $T]);
    $s->runPaths([$T], $job, 'custom');
    foreach ($acted as $rule => [$p, $c]) {
        $r = Database::fetchOne('SELECT * FROM threats WHERE file_path=? AND threat_name LIKE ? ORDER BY id DESC LIMIT 1', [$p, 'SG.WP.' . $rule . '%']);
        t_eq(['quarantined', false], [$r['status'] ?? null, is_file($p)], "$rule, high and critical set to $act: quarantined");
        $ids[$rule] = (int) ($r['id'] ?? 0);
        // Put back for the next round, not judged: since 4.40.4 a restore
        // marks the bytes not malware unless asked not to.
        QuarantineRestore::run(['id' => $ids[$rule]], ['apply' => true, 'by' => 'test', 'keep_flagged' => true]);
        clearstatcache();
        t_eq($c, (string) @file_get_contents($p), "$rule: put back byte for byte");
        if (DIRECTORY_SEPARATOR === '/') { t_eq('0640', sprintf('%04o', @fileperms($p) & 07777), "$rule: with the mode it had"); }
    }
}
$m0 = t_monitor($ctx, [[$acted['php_disguised'][0], '']], true);
t_eq('SG.WP.php_disguised', $m0[0][0] ?? null, 'the monitor would find it again');
foreach ($acted as $rule => [$p, $c]) {
    t_ok(!empty(Verdicts::clearThreat($ids[$rule], 'not malware', 'test')['success']), "$rule: an operator can clear it");
    // The one table both engines ask, by path and hash.
    t_ok(Verdicts::isCleared($p, hash('sha256', $c)), "$rule: and the verdict is on record");
}
Database::query('DELETE FROM threats');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => $T]);
$s->runPaths([$T], $job, 'custom');
foreach ($acted as $rule => [$p]) { t_ok(is_file($p), "$rule: an operator's \"not malware\" is kept to"); }
