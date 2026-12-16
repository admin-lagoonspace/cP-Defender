<?php
/**
 * A small uploader behind a key in the address is acted on.
 *
 * Production, 3 Dec 2026 18:53: after an LFI in a theme and PEAR's
 * config-create, the attacker wrote /.Nx_l574di.php (1,281 bytes, sha256
 * f40f651d5eca...): it compares $_REQUEST['k'] with a key written in the file,
 * then move_uploaded_file()s whatever $_FILES brings. 4.40.3 found nothing for
 * 12 days; the file managers up4.php and .hmh.php came through it.
 *
 * Samples are inert (the call name is split, nothing runs). Genuine shapes:
 * upload handlers that check a nonce or a capability, and tiny forms that
 * compare an action word ("upload"), not a key.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$mv = 'move_uploaded' . '_file';
$W = '/home/acct/public_html';
$ACT = ['key_gated_uploader', 'critical'];
$nx = "<?php\nif (isset(\$_REQUEST['k']) && \$_REQUEST['k'] === 'Nx574di') {\n  if (!empty(\$_FILES['f']['name'])) {\n"
    . "    if (@$mv(\$_FILES['f']['tmp_name'], __DIR__ . '/' . basename(\$_FILES['f']['name']))) { echo 'ok'; } else { echo 'no'; }\n  }\n"
    . "  echo '<form method=post enctype=multipart/form-data><input type=file name=f><input type=submit></form>';\n}\n";
$var = "<?php \$k=\$_REQUEST['k']??'';if(\$k!=='x9Q2'){http_response_code(404);exit;}if(isset(\$_FILES['u'])){\$d=isset(\$_POST['d'])?\$_POST['d']:'.';$mv(\$_FILES['u']['tmp_name'],\$d.'/'.\$_FILES['u']['name']);}\n";
$hash = "<?php\nif (md5(\$_COOKIE['p'] ?? '') == '0cc175b9c0f1b6a831c399e269772661') { $mv(\$_FILES['x']['tmp_name'], \$_FILES['x']['name']); }\n";
$strcmp = "<?php\nif (strcmp(\$_GET['key'], 'Zz81k') === 0) { $mv(\$_FILES['a']['tmp_name'], './' . \$_FILES['a']['name']); }\n";

$nonce = "<?php\nif (!wp_verify_nonce(\$_POST['_wpnonce'], 'my_upload') || !current_user_can('upload_files')) { wp_die('no'); }\n"
    . "if (\$_POST['k'] === 'Ab12cd') { $mv(\$_FILES['f']['tmp_name'], wp_upload_dir()['path'] . '/' . sanitize_file_name(\$_FILES['f']['name'])); }\n";
$word = "<?php\nif (isset(\$_POST['action']) && \$_POST['action'] == 'upload') { $mv(\$_FILES['f']['tmp_name'], 'files/' . basename(\$_FILES['f']['name'])); }\n";
$big = $nx . str_repeat("// " . str_repeat('x', 76) . "\n", 60);

t_engines($ctx, [
    ['the uploader from production, in shape', "$W/.Nx_l574di.php", $nx, $ACT[0], $ACT[1]],
    ['the same in a plugin folder', "$W/wp-content/plugins/zz/up.php", $nx, $ACT[0], $ACT[1]],
    ['the key read into a variable first', "$W/wp-content/uploads/2026/12/i.php", $var, $ACT[0], $ACT[1]],
    ['the key compared as an md5', "$W/x.php", $hash, $ACT[0], $ACT[1]],
    ['the key compared with strcmp()', "$W/y.php", $strcmp, $ACT[0], $ACT[1]],
]);
foreach (['an upload handler behind a nonce and a capability' => $nonce, 'a form that compares an action word' => $word,
          'the shape inside a file over 4 KB' => $big] as $what => $c) {
    foreach ([false, true] as $clam) {
        $h = Heuristics::evaluate("$W/wp-content/plugins/p/h.php", $c, $clam);
        t_ok(($h['name'] ?? null) !== 'key_gated_uploader', "$what: not this rule, scan " . ($clam ? 'with' : 'without') . ' ClamAV');
    }
}
$h = Heuristics::evaluate("$W/.Nx_l574di.php", $nx, true);
t_ok(empty($h['report_only']), 'it acts in the ClamAV walk too: 4.40.3 missed it for 12 days');
$seed = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
$sha = 'f40f651d5eca5e0bfbfd8d616961890f0576773352f4a78eafb8b0ce4e3849e6';
t_eq(1, count(array_filter($seed, function ($r) use ($sha) { return ($r['kind'] ?? '') === 'exact' && ($r['value'] ?? '') === $sha; })),
     'the production uploader is in the seed as an exact fingerprint');

// SERV-82 owns file managers: behind their own password they may be the
// owner's and are reported. Only an uploader is this rule's.
$fm = "<?php\nif (\$_GET['k'] !== 'zq-secret1') { die; }\n$mv(\$_FILES['u']['tmp_name'], 'd/' . \$_FILES['u']['name']);\n"
    . 'un' . "link(\$_GET['x']);\nre" . "name(\$_POST['a'], \$_POST['b']);\n";
$h = Heuristics::evaluate("$W/files/z.php", $fm, false);
t_ok(($h['name'] ?? null) !== 'key_gated_uploader', 'a file manager behind a key is left to the SERV-82 rules, not taken as an uploader');
$self = $nx . "@un" . "link(__FILE__);\n";
t_eq('key_gated_uploader', Heuristics::evaluate("$W/.q.php", $self, false)['name'] ?? null, 'an uploader that also deletes itself is still an uploader');
