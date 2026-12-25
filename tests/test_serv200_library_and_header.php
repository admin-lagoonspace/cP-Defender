<?php
/**
 * SERV-200: a packed loader in a library folder was left for review, and PHP
 * files that start with picture bytes were not caught at all.
 *
 * Prod, 22 Dec: an extra type.php in a bundled PHPMailer language folder,
 * 42,588 bytes, one line, one eval. packed_loader found it and, with no second
 * sign, left it as packed_loader_review (critical, LEFT IN PLACE). A genuine
 * PHPMailer release has only phpmailer.lang-<code>.php there. The file began
 * with a JPEG header before <?php. Nine more files of the same plant (5 Sep
 * 2025) had a few bytes of something else before the tag and called functions
 * by computed names; no engine recorded them.
 *
 * Now, in scan and monitor alike: a foreign name in a fixed-name library folder
 * is the second sign packed_loader needed; a PHP file that starts with a
 * picture header and holds a PHP tag is quarantined anywhere; a few non-text
 * bytes before the tag plus obfuscation is quarantined, without obfuscation
 * reported. The ten files' fingerprints are shipped. Mode 444 and an mtime
 * equal to the neighbours' are not signs: genuine package files share both.
 * The shapes are built here; the real files were never on this PC. "~" splits names.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$x = function (string $c): string { return str_replace('~', '', $c); };
mt_srand(200);
$abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
$rnd = function (int $n) use ($abc): string { $s = ''; while ($n-- > 0) { $s .= $abc[mt_rand(0, 63)]; } return $s; };
$small = ''; foreach (['k1', 'q2', 'zz', 'm4', 'p5', 'r6', 't7', 'u8', 'w9'] as $v) { $small .= "\$$v='" . $rnd(9) . "';"; }
$body = $small . "\$a='" . $rnd(9000) . "';\$b='" . $rnd(8000) . "';\$c=\$a.\$k1;";
$packed = $x("<?php\n$body" . 'ev~al(tr~im($c . st~rrev($b)));');

$lang = '/home/a/public_html/wp-content/plugins/forms/vendor/phpmailer/phpmailer/language';
$bundled = '/home/a/public_html/wp-content/plugins/mailer/lib/PHPMailer/language';
$jpeg = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00";
$png = "\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR";
$gif = "GIF89a\x01\x00\x01\x00\x80\x00\x00";
$plain = "<?php\n/* a small helper */\nfunction zq_sum(array \$a) { return array_sum(\$a); }\n";
$obf = $x("<?php \$k=base~64_decode('eA==');\$g=\$k;\$h=\$k;\$i=\$k;\$g(\$k);\$h(\$k);\$i(\$k);\$g(\$h);\$h(\$i);\$i(\$g);\$g(1);");
$tar = "ustar\x00\x00\x07";

t_engines($ctx, [
    // Requirement 2-3: the foreign name in PHPMailer's language folder is the second sign.
    ['the reported shape as PHPMailer/language/type.php', "$bundled/type.php", $packed, 'packed_loader', 'critical'],
    ['the same in the Composer layout', "$lang/type.php", $packed, 'packed_loader', 'critical'],
    ['the same under a name PHPMailer uses: one sign, reported', "$lang/phpmailer.lang-de.php", $packed, 'packed_loader_review', 'critical'],
    ['a genuine language file', "$lang/phpmailer.lang-pt_br.php", "<?php\n\$PHPMAILER_LANG['authenticate'] = 'Erro de SMTP: Nao foi possivel autenticar.';\n", null, null],
    ['a genuine language file with a script suffix', "$lang/phpmailer.lang-sr_latn.php", "<?php\n\$PHPMAILER_LANG['connect_host'] = 'SMTP greska.';\n", null, null],
    ['an ordinary file in that folder, not packed', "$lang/index.php", "<?php\n// Silence is golden.\n", null, null],
    // Requirement 7: a picture header and a PHP tag.
    ['JPEG header then PHP, in a plugin folder', '/home/a/public_html/wp-content/plugins/p/img.php', $jpeg . $plain, 'php_behind_media_header', 'critical'],
    ['PNG header then PHP, in a library folder', "$bundled/class.php", $png . $plain, 'php_behind_media_header', 'critical'],
    ['GIF header then a short tag', '/home/a/public_html/inc/g.phtml', $gif . "<?= 1 ?>", 'php_behind_media_header', 'critical'],
    ['the reported file: JPEG header and the packed loader in PHPMailer/language', "$bundled/type.php", $jpeg . $packed, 'php_behind_media_header', 'critical'],
    ['a picture header, no PHP, a PHP name', '/home/a/public_html/inc/pic.php', $jpeg . str_repeat("\x00\x11\x22", 50), 'media_header_php_name', 'medium'],
    // Requirement 8: a few bytes before the tag.
    ['an archive-like prefix and obfuscated calls', '/home/a/public_html/dist/default.php', $tar . $obf, 'php_behind_prefix', 'critical'],
    ['the same prefix, plain code: reported', '/home/a/public_html/dist/plain.php', $tar . $plain, 'php_prefix_review', 'medium'],
    ['a command-line line and obfuscated calls', '/home/a/public_html/bin/x.php', "#!/usr/bin/env php\n" . $obf, 'php_behind_prefix', 'critical'],
    // Silent.
    ['a genuine command-line script', '/home/a/public_html/vendor/bin/tool.php', "#!/usr/bin/env php\n<?php\nrequire __DIR__ . '/../autoload.php';\n\$app = new App\\Console();\n\$app->run();\n", null, null],
    ['a file with a byte-order mark', '/home/a/public_html/inc/bom.php', "\xEF\xBB\xBF" . $plain, null, null],
    ['a template with HTML before PHP', '/home/a/public_html/inc/t.php', "<!DOCTYPE html>\n<html><?php echo 1; ?></html>", null, null],
    ['an empty placeholder', '/home/a/public_html/inc/empty.php', '', null, null],
]);

// A real picture with "<?php" in its comment keeps whatever it had: not this rule.
foreach (['/home/a/public_html/wp-content/uploads/2026/p.jpg' => $jpeg . "\xFF\xFE\x00\x10<?php echo 1; ?>", '/home/a/public_html/img/p.png' => $png . '<?php x();'] as $p => $c) {
    $h = Heuristics::shouldInspect($p, strlen($c)) || Heuristics::disguiseName($p) ? Heuristics::evaluate($p, $c) : null;
    t_ok(!in_array($h['name'] ?? '', ['php_behind_media_header', 'media_header_php_name'], true), 'a real image is never judged by the header rule: ' . basename($p));
}
// ServerScrub's own quarantine copy is never judged by it.
t_eq(null, Heuristics::evaluate('/home/.serverscrub/quarantine/2026-12-25/x.php', $jpeg . $plain)['name'] ?? null, 'a quarantined copy is not judged again');

// Encoder marks keep the file out of acting, as today, in the library folder too.
$ic = "<?php //0046a\nif(!extension_loaded('ionCube Loader')){\$__oc=strtolower(substr(php_uname(),0,3));\$__ln='ioncube_loader_'.\$__oc.'.so';if(function_exists('dl')){@dl(\$__ln);}if(function_exists('_il_exec')){return _il_exec();}echo('Site error: the file requires the ionCube PHP Loader.');exit(199);}\n?>\nHR+c" . $rnd(9000);
$sg = "<?php\nif(!function_exists('sg_load')){\$__v=phpversion();die('PHP script is protected by SourceGuardian');}return sg_load('" . $rnd(9000) . "');";
foreach (['ionCube' => $ic, 'SourceGuardian' => $sg] as $w => $c) {
    $h = Heuristics::evaluate("$bundled/enc.php", $c);
    t_ok($h === null || !empty($h['report_only']), "an $w file in a PHPMailer language folder is not moved");
}

// Requirement 4: the path decides, nothing about modes or times is read.
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Heuristics.php');
t_ok(strpos(t_fn_body($src, 'libraryMisfit', 'php'), 'stat(') === false && strpos(t_fn_body($src, 'libraryMisfit', 'php'), 'scandir(') === false,
     'the library sign uses the path only: no listing, no extra read');

// Requirement 1: all ten fingerprints are shipped, once each.
$want = ['fc97988d4c7b7443ceb46436f3e4f91a3c732dfcbf93e0667f6f36c3379958da', '1272ddaa6cf45cd97ddfc0a70a200e473d1ba7458299f03e0d3ad01ab152a66b',
         'b84e2342e95db96592ccc197274a6f106826bcbc212d7a5d6c295eddff97af19', '697f9db2f8e23812ad08eed55aecf375193515e3ced0084b16c7551eef7eaccd',
         '5859d86a4a1a8af5f1c81c09630ad0d41fc27489e3f4a2220a0db153b163d05c', '96c85ea1007a891921073e03c09dbba3c27a35e33b4f47f5ae586eaff4b11e71',
         '142fbe3e7e14a967bb491dc1340fcc9bcfa08a03e627a71bdd6bd8942582dcd7', '14e93ea9bb8af568e9b1f009892c953899731187478314478df44cec52a1e5a7',
         '7f5c6df9e6cf9e60e273e86f1957874dd8eb26200a916f6f9aa9989af1d8467b', '1a0469f7df2b65b5b88e98ca11bd1cd5ebaed9d69ef1746407b06ba7200fa91b'];
$seed = (array) json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
foreach ($want as $h) {
    $n = count(array_filter($seed, function ($r) use ($h) { return ($r['kind'] ?? '') === 'exact' && ($r['value'] ?? '') === $h; }));
    t_eq(1, $n, 'the fingerprint ' . substr($h, 0, 12) . ' is shipped once: scan and monitor read the same list');
}

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (the rest runs in docker: a real scan, restore, the monitor's handle())\n";
    return;
}

// ── On disk: quarantined, restored byte for byte, both engines ──────────────
foreach (['auto_quarantine' => '1', 'auto_prevent' => '1', 'policy_high_action' => 'delete'] as $k => $v) { Database::setSetting($k, $v); }
$sb = $ctx['sandbox'];
$home = "$sb/home";
$F = [
    'library' => ["$home/a/public_html/wp-content/plugins/mailer/lib/PHPMailer/language/type.php", $packed],
    'polyglot' => ["$home/a/public_html/wp-content/uploads/2026/12/p.php", $jpeg . $plain],
    'prefix' => ["$home/a/public_html/dist/default.php", $tar . $obf],
];
foreach ($F as [$p, $c]) { @mkdir(dirname($p), 0755, true); file_put_contents($p, $c); chmod($p, 0444); }
// Requirement 6: a review finding from before the update is acted on at the next scan.
$old = (int) Database::insert('threats', ['file_path' => $F['library'][0], 'threat_name' => 'SG.WP.packed_loader_review', 'threat_type' => 'heuristic',
    'severity' => 'critical', 'status' => 'active', 'action_taken' => Scanner::FLAGGED_ONLY, 'hash' => hash('sha256', $packed), 'detected_at' => time() - 86400]);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$sc = new Scanner();
$sc->runPatternScan($home, $job);
foreach ($F as $k => [$p, $c]) {
    $r = Database::fetchOne("SELECT id, threat_name, status FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$p]);
    t_ok(!is_file($p) && $r, "scan: $k is quarantined: " . json_encode(Database::fetchAll('SELECT threat_name, status FROM threats WHERE file_path=?', [$p])));
    if ($r) {
        t_ok($sc->restoreFromQuarantine((int) $r['id']) && is_file($p) && (string) file_get_contents($p) === $c, "scan: $k is restored byte for byte");
    }
}

// The monitor, with the real policy, on the same files.
$root = "$sb/mon200";
@mkdir("$root/database", 0700, true);
exec('cp -r ' . escapeshellarg($ctx['repo'] . '/backend') . ' ' . escapeshellarg("$root/backend"));
copy($ctx['repo'] . '/VERSION', "$root/VERSION");
$mp = [];
foreach ($F as $k => [$p, $c]) { $q = str_replace($home, "$root/home", $p); @mkdir(dirname($q), 0755, true); file_put_contents($mp[$k] = $q, $c); }
file_put_contents("$root/in.json", json_encode(['paths' => array_values($mp), 'q' => "$root/q"]));
file_put_contents("$root/d.py", 'import importlib.util, json, sys, os, time
root = sys.argv[1]
s = importlib.util.spec_from_file_location("m", root + "/backend/daemon/monitor.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
j = json.load(open(root + "/in.json")); c = m.db_connect()
for k, v in (("auto_quarantine", "1"), ("auto_prevent", "1"), ("quarantine_dir", j["q"])): m.db_set(c, k, v)
for p in j["paths"]: m.handle(c, p)
m.packages_due(c, None, time.time() + 1000); m.prevent_flush(c)
print(json.dumps({p: [(c.execute("SELECT threat_name FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone() or [None])[0], os.path.exists(p)] for p in j["paths"]}))
');
putenv("SG_ROOT=$root");
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' status >/dev/null 2>&1');
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/d.py") . ' ' . escapeshellarg($root) . ' 2>&1', $o);
putenv("SG_ROOT=$sb");
$m = json_decode((string) end($o), true) ?: [];
foreach ($mp as $k => $q) {
    t_eq(false, $m[$q][1] ?? null, "monitor: $k is moved (" . json_encode($m[$q] ?? substr(implode("\n", $o), -200)) . ')');
}
// Requirement 6: the library file had an open review finding from before the
// update, and the next scan acted on it all the same (asserted above). The old
// review row itself is not closed by this change: raised in the hand-off.
t_ok(Database::fetchOne("SELECT COUNT(*) n FROM threats WHERE file_path=? AND threat_name='SG.WP.packed_loader' AND id<>?", [$F['library'][0], $old])['n'] >= 1,
     'requirement 6: an open review finding from before the update does not stop the next scan acting on the file');
