<?php
/**
 * The random-directory web-shell kit of December 2026: the rules.
 *
 * ServerScrub 4.39.x found none of it. About 11,600 files across 64+ accounts
 * were removed by hand, over a day. The most common file in the kit, a
 * 105-byte php.ini (6,088 copies), was never even opened by the pattern
 * engine: Heuristics::shouldInspect() admitted PHP, HTML, drop-ins and stash
 * files, and php.ini and .htaccess are none of those. Nothing looked at the
 * kit's 324-byte uploader, its "well-known" (no dot) folders or its chains of
 * random seven-character directories.
 *
 * Every sample here is rebuilt from the description of the kit, not copied
 * from it. The 105-byte php.ini rebuilt that way has exactly the sha256 of the
 * real one, which is how the last test knows the shipped fingerprint matches.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$KIT_INI = "safe_mode = Off\ndisable_functions = NONE\nsafe_mode_gid = OFF\n"
         . "open_basedir = OFF\nexec = ON\nshell_exec = ON";
$KIT_HT  = "<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch>\nOrder Deny,Allow\n"
         . "<FilesMatch \"\\.(html|bash|sh|pl|perl|txt|htm|phtml|css|js|php|png|jpg|gif)$\">\n"
         . "Allow From All\n</FilesMatch>\n";
$LOCK_HT = "<FilesMatch \".(py|exe|phtml|php|PHP|Php|PHp|pHp|pHP|pHP7|PHP7|phP|PhP|php5|php8|suspected)$\">\n"
         . "Order Allow,Deny\nDeny from all\n</FilesMatch>\n"
         . "<FilesMatch \"^(index.php)$\">\nOrder Allow,Deny\nAllow from all\n</FilesMatch>\n";
// The uploader, rebuilt in memory from its description. Concatenated so the
// test file itself carries no uploader for a workstation antivirus to find.
$STUB = '<?php error_reporting(0); if(trim($_GET[' . "'f'" . ']) == ' . "'f'" . '){ $saw1 = $_FILES['
      . "'file'" . "]['tmp_name']; \$saw2 = '../'.\$_FILES['file']['name']; "
      . 'echo "<b>uploading</b>"; ' . 'move_uploaded' . '_file($saw1, $saw2); } ?>';

// Each case is its own file in its own scan job. Changed on purpose
// (2026-12-19): since 106dcbd a kit php.ini or .htaccess that is read is
// remembered for its folder for the rest of the job, so the kit php.ini
// evaluated at /home/acct/public_html/php.ini above made every later
// public_html/well-known/x.php case "beside the kit's config" -- in a
// directory no case had put it in. Gate on a9b3670: 3 FAILs here.
$ev = function (string $path, string $content): ?string {
    Heuristics::resetKitCache();
    $h = Heuristics::evaluate($path, $content);
    return $h['name'] ?? null;
};

// ── The kit's php.ini ────────────────────────────────────────────────────────
t_eq(105, strlen($KIT_INI), 'the rebuilt kit php.ini is the 105 bytes the kit wrote');
t_eq('kit_php_ini', $ev('/home/acct/public_html/php.ini', $KIT_INI),
     'the kit php.ini in a docroot is found: it switches exec on for the whole site');
$h = Heuristics::evaluate('/home/acct/public_html/a1b2c3d/k9m8n7p/p0q1r2s/php.ini', $KIT_INI);
t_eq('high', $h['severity'] ?? null, 'and it is high severity, so the high policy removes it');
t_eq('kit_php_ini', $ev('/home/acct/public_html/php.ini', str_replace("\n", "\r\n", $KIT_INI) . "\r\n"),
     'CRLF line endings do not hide it');
t_eq('kit_php_ini', $ev('/home/acct/php.ini', "  shell_exec = \"On\" ; enable\n"),
     'one quoted, commented exec line is enough: exec is not a PHP directive, only a kit writes it');
t_eq('kit_php_ini', $ev('/home/acct/php.ini', "disable_functions=none\nopen_basedir = none\n"),
     'disable_functions NONE together with open_basedir none fires without exec');
t_eq(null, $ev('/home/acct/php.ini', "disable_functions = NONE\n"),
     'disable_functions NONE alone does not: open_basedir has to be lifted too');
t_eq(null, $ev('/home/acct/php.ini', "disable_functions =\n;open_basedir = /home\nmemory_limit = 256M\n"),
     'an empty disable_functions and a commented open_basedir are the stock file, not the kit');
t_eq(null, $ev('/home/acct/php.ini', ";exec = ON\n# shell_exec = ON\n"),
     'commented kit lines do not fire');
$multiphp = "; cPanel-generated php ini directives, do not edit\n"
          . "; Manual editing of this file may result in unexpected behavior.\n"
          . "allow_url_fopen = On\ndisplay_errors = Off\nenable_dl = Off\nfile_uploads = On\n"
          . "max_execution_time = 30\nmax_input_time = 60\nmax_input_vars = 1000\nmemory_limit = 256M\n"
          . "post_max_size = 64M\nsession.gc_maxlifetime = 1440\nsession.save_path = \"/var/cpanel/php/sessions/ea-php81\"\n"
          . "upload_max_filesize = 64M\nzlib.output_compression = Off\n";
t_eq(null, $ev('/home/acct/public_html/php.ini', $multiphp),
     'a cPanel MultiPHP INI Editor php.ini does not fire (max_execution_time is not exec)');
$production = "[PHP]\n;;;;;;;;;;;;;;;;;;;\n; About php.ini   ;\n;;;;;;;;;;;;;;;;;;;\nengine = On\n"
            . "short_open_tag = Off\nprecision = 14\noutput_buffering = 4096\n"
            . "; open_basedir, if set, limits all file operations to the defined directory\n"
            . ";open_basedir =\ndisable_functions =\ndisable_classes =\nexpose_php = On\n"
            . "max_execution_time = 30\nmemory_limit = 128M\n";
t_eq(null, $ev('/home/acct/php.ini', $production),
     'the stock php.ini-production content, installed as php.ini, does not fire');
t_ok(Heuristics::kitConfigName('/home/acct/php.ini-production') === null
     && Heuristics::kitConfigName('/home/acct/php.ini-development') === null,
     'php.ini-production and php.ini-development are not php.ini, so the kit rule never reads them');

// The policy question: the kit's lines alone go; the customer's settings stay.
$tmp = $ctx['sandbox'] . '/kitini';
@mkdir($tmp, 0777, true);
file_put_contents($tmp . '/php.ini', $KIT_INI);
t_eq(null, Heuristics::kitPhpIniKeep($tmp . '/php.ini'),
     'a php.ini that is only the kit\'s six lines may be removed by policy');
file_put_contents($tmp . '/php.ini', $KIT_INI . "\nmemory_limit = 256M\n");
t_eq(Heuristics::KIT_INI_MIXED, Heuristics::kitPhpIniKeep($tmp . '/php.ini'),
     'with memory_limit added it is kept, and the reason says removing it would remove the customer\'s settings');
file_put_contents($tmp . '/php.ini', "open_basedir = /home/acct\nexec = ON\n");
t_ok(Heuristics::kitPhpIniKeep($tmp . '/php.ini') !== null,
     'a kit key with the customer\'s own value (a real open_basedir) is the customer\'s setting: kept');
t_ok(Heuristics::kitPhpIniKeep($tmp . '/missing/php.ini') !== null,
     'a file that cannot be checked is kept, never removed on a guess');

// ── The kit's .htaccess files ────────────────────────────────────────────────
t_eq('kit_htaccess', $ev('/home/acct/public_html/wp-content/mu-plugins/.htaccess', $KIT_HT),
     'the kit .htaccess written over mu-plugins/.htaccess is found');
t_eq('kit_htaccess', $ev('/home/acct/public_html/x/.HTACCESS', strtolower($KIT_HT)),
     'case does not hide it, in the name or the directives');
t_eq('lock_htaccess', $ev('/home/acct/public_html/wp-includes/.htaccess', $LOCK_HT),
     'the older lock .htaccess that protects a backdoor index.php is found');
t_eq('lock_htaccess', $ev('/home/acct/.htaccess', str_replace('"^(index.php)$"', "'^index\\.php$'", $LOCK_HT)),
     'anchors, quoting and escaping of index.php are optional');

$wpDefault = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\n"
           . "RewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\n"
           . "RewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n";
$wordfence = "<IfModule mod_php5.c>\nphp_flag engine 0\n</IfModule>\n<IfModule mod_php7.c>\nphp_flag engine 0\n</IfModule>\n"
           . "AddHandler cgi-script .php .phtml .php3 .pl .py .jsp .asp .htm .shtml .sh .cgi\nOptions -ExecCGI\n";
$ithemes   = "<FilesMatch \"\\.(?i:php)$\">\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n"
           . "</IfModule>\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n</FilesMatch>\n";
$aios      = "<Files \"*.php\">\nOrder Deny,Allow\nDeny from all\n</Files>\n"
           . "<FilesMatch \"^(xmlrpc|wp-trackback)\\.php$\">\nOrder Deny,Allow\nDeny from all\n</FilesMatch>\n";
$cache     = "<FilesMatch \"\\.(css|js|png|jpg|gif|svg|woff2)$\">\nHeader set Cache-Control \"max-age=31536000\"\n</FilesMatch>\n"
           . "<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch>\n";
foreach (['WordPress\'s default rewrite block' => $wpDefault, 'a Wordfence uploads lock' => $wordfence,
          'an iThemes/Solid deny-PHP block' => $ithemes, 'an AIOS xmlrpc block' => $aios,
          'a cache-header block beside a php grant' => $cache] as $what => $src) {
    t_eq(null, $ev('/home/acct/public_html/wp-content/uploads/.htaccess', $src), "no kit rule fires on $what");
}

// ── 2.8: on a php.ini or .htaccess, only the kit rules run ───────────────────
t_eq(null, $ev('/home/acct/public_html/.htaccess', "# eval(base64_decode('x')) in a comment\nRewriteEngine On\n"),
     'an .htaccess mentioning eval(base64_decode is not judged by the PHP rules: admitting these files adds no findings but the kit\'s');
t_ok(Heuristics::shouldInspect('/home/acct/public_html/php.ini', 105),
     'the scan now reads php.ini');
t_ok(Heuristics::shouldInspect('/home/acct/public_html/.htaccess', 239),
     'and .htaccess');
t_ok(!Heuristics::shouldInspect('/home/acct/public_html/.htaccess', Heuristics::KIT_CONFIG_MAX + 1),
     'but never one above 1 MiB');

// ── fake_well_known ──────────────────────────────────────────────────────────
$inert = t_inert_payload('a file the kit hid in well-known');
t_eq('fake_well_known', $ev('/home/acct/public_html/well-known/acme-challenge/a/b/x.php', $inert),
     'PHP under "well-known" (no dot) is found, whatever it contains');
t_eq('fake_well_known', $ev('/home/acct/tmp/well-known/pki-validation/q/w/e/r/abc1234/s.PHP', $inert),
     'under ~/tmp too, at any depth, with an upper-case extension');
t_eq(null, $ev('/home/acct/public_html/.well-known/acme-challenge/x.php', $inert),
     'the real .well-known is never this rule');
t_eq(null, $ev('/home/acct/public_html/.well-known/pki-validation/x.php', $inert),
     'nor .well-known/pki-validation');
t_eq(null, $ev('/home/acct/public_html/well-known/acme-challenge/token.txt', 'abc'),
     'and a non-PHP file under well-known is not PHP');
t_eq(null, $ev('/home/acct/public_html/Well-Known/x.php', $inert),
     'the directory name is matched exactly');

/* Round 2 (Shakaal, 2026-12-05). The rule fired on the directory name alone,
 * and Elementor 4.4.2 ships eleven PHP files in
 * modules/agents/components/discovery/well-known/. With the default
 * policy_high_action=delete, one scan removed all eleven with no quarantine
 * copy. A name is not evidence; the kit's marks beside it are. */
$elementor = '/home/acct/public_html/wp-content/plugins/elementor/modules/agents/components/discovery/well-known';
$plugin    = "<?php\nnamespace Elementor\\Modules\\Agents\\Components\\Discovery\\WellKnown;\n"
           . "if ( ! defined( 'ABSPATH' ) ) { exit; }\nclass Agent_Card { public function get_name() { return 'agent-card'; } }\n";
foreach (['agent-card.php', 'llms-txt.php', 'module.php'] as $f) {
    t_eq(null, $ev("$elementor/$f", $plugin), "Elementor's own well-known/$f is not the kit: a scan must not delete a current plugin");
}
t_eq(null, $ev('/home/acct/public_html/wp-content/plugins/x/well-known/acme-challenge/a/b/x.php', $inert),
     'under wp-content/plugins never, even in the kit\'s own layout: installed code, not a planted folder');
foreach (['wp-content/themes/t', 'vendor/acme/pkg', 'app/node_modules/pkg'] as $under) {
    t_eq(null, $ev("/home/acct/public_html/$under/well-known/acme-challenge/a/b/x.php", $inert),
         "nor under $under");
}
t_eq('fake_well_known', $ev('/home/acct/public_html/wp-content/well-known/acme-challenge/a/b/c/x.php', $inert),
     'wp-content/well-known itself is where the kit put one: still found');
t_eq(null, $ev('/home/acct/public_html/well-known/x.php', $inert),
     'a well-known with nothing of the kit about it is not enough');
// Within ONE job the memory is the point (106dcbd, XFS order): the kit
// php.ini read in the docroot, then deleted by the high policy before
// well-known/x.php is read, still counts for that folder. A new job forgets.
Heuristics::resetKitCache();
Heuristics::evaluate('/home/acct/public_html/php.ini', $KIT_INI);
t_eq('fake_well_known', (Heuristics::evaluate('/home/acct/public_html/well-known/x.php', $inert)['name'] ?? null),
     'in the same job, a kit php.ini already read in the parent makes well-known/x.php the kit\'s');
Heuristics::resetKitCache();
t_eq(null, (Heuristics::evaluate('/home/acct/public_html/well-known/x.php', $inert)['name'] ?? null),
     'the next job does not inherit it: no kit config on disk, nothing found');
t_eq(null, $ev('/home/acct/public_html/well-known/acme-challenge/q/x.php', $inert),
     'one single-letter directory is not the kit\'s chain (a/b/c/d)');
t_eq('fake_well_known', $ev('/home/acct/public_html/well-known/discovery/k3m9x2p/a8b7c6d/x.php', $inert),
     'two random seven-character directories below it are the kit\'s context');
t_eq(null, $ev('/home/acct/public_html/well-known/discovery/content/release/x.php', $inert),
     'two seven-letter words are not random names');

// Context from the kit's config files: a php.ini or .htaccess on disk.
$wk = $ctx['sandbox'] . '/wkhome/public_html';
@mkdir("$wk/well-known/api", 0777, true);
file_put_contents("$wk/well-known/api/x.php", $inert);
Heuristics::resetKitCache();
t_eq(null, $ev("$wk/well-known/api/x.php", $inert), 'no kit file near it: not fired');
file_put_contents("$wk/well-known/php.ini", $KIT_INI);
Heuristics::resetKitCache();
t_eq('fake_well_known', $ev("$wk/well-known/api/x.php", $inert),
     'the kit php.ini inside the well-known tree is the context');
unlink("$wk/well-known/php.ini");
file_put_contents("$wk/.htaccess", $KIT_HT);
Heuristics::resetKitCache();
t_eq('fake_well_known', $ev("$wk/well-known/api/x.php", $inert),
     'so is the kit .htaccess in the directory that holds well-known');
unlink("$wk/.htaccess");
Heuristics::resetKitCache();

// A well-known nested under the real .well-known is judged by the same context.
t_eq(null, $ev('/home/acct/public_html/.well-known/acme-challenge/well-known/y.php', $inert),
     'well-known under the real .well-known, with no kit context: not fired (spec 2.5)');
t_eq('fake_well_known', $ev('/home/acct/public_html/.well-known/acme-challenge/well-known/k3m9x2p/a8b7c6d/y.php', $inert),
     'with the kit\'s random chain below it: fired');

// ── kit_upload_stub ──────────────────────────────────────────────────────────
$h = Heuristics::evaluate('/home/acct/public_html/a1b2c3d/k9m8n7p/index.php', $STUB);
t_eq('kit_upload_stub', $h['name'] ?? null, 'the kit\'s uploader stub is found');
t_eq('high', $h['severity'] ?? null, 'at high severity');
$oneVar = "<?php if (\$_GET['k'] === 'go') { \$n = \$_FILES['u']['name'];\n\$d = '../' . \$n;\n"
        . "move_uploaded" . "_file(\$_FILES['u']['tmp_name'], \$d); }";
t_eq('kit_upload_stub', $ev('/home/acct/public_html/up.php', $oneVar),
     'the destination built through one variable is the same uploader');
$wpCore = "<?php\n\$uploads = wp_upload_dir(); \$filename = wp_unique_filename(\$uploads['path'], \$file['name']);\n"
        . "\$new_file = \$uploads['path'] . \"/\$filename\";\nif (isset(\$_GET['action']) && 'upload' === \$_GET['action']) {}\n"
        . "\$move_new_file = @move_uploaded" . "_file(\$file['tmp_name'], \$new_file);\n";
t_eq(null, $ev('/home/acct/public_html/wp-admin/includes/file.php', $wpCore),
     'WordPress core\'s upload handler (no ../ plus the client\'s file name) is not the stub');
$noGate = "<?php \$saw2 = '../'.\$_FILES['file']['name']; move_uploaded" . "_file(\$_FILES['file']['tmp_name'], \$saw2);";
t_ok((Heuristics::evaluate('/home/acct/public_html/u.php', $noGate)['name'] ?? '') !== 'kit_upload_stub',
     'without the query-string gate it is not this rule');

// ── random_dir_chain, on a real tree ─────────────────────────────────────────
$R = str_replace('\\', '/', $ctx['sandbox']) . '/chain/public_html';
$mk = function (string $rel, string $content = '') use ($R): string {
    @mkdir(dirname($R . '/' . $rel), 0777, true);
    file_put_contents($R . '/' . $rel, $content);
    return $R . '/' . $rel;
};
$shell = $mk('a1b2c3d/k9m8n7p/p0q1r2s/shell.php', t_inert_payload('the kit\'s main shell'));
$mk('a1b2c3d/k9m8n7p/p0q1r2s/php.ini', $KIT_INI);
Heuristics::resetKitCache();
t_eq('random_dir_chain', $ev($shell, file_get_contents($shell)),
     'PHP three levels down a random chain holding the kit php.ini is found');
$stubAt = $mk('a1b2c3d/k9m8n7p/x.php', t_inert_payload('second level'));
$mk('a1b2c3d/k9m8n7p/.htaccess', $KIT_HT);
Heuristics::resetKitCache();
t_eq('random_dir_chain', $ev($stubAt, file_get_contents($stubAt)),
     'and two levels down, beside the kit .htaccess');

$clean = $mk('b2c3d4e/m1n2o3p/q4r5s6t/shell.php', t_inert_payload('same chain, no kit config'));
Heuristics::resetKitCache();
t_eq(null, $ev($clean, file_get_contents($clean)),
     'the same chain with no kit php.ini or .htaccess is not random_dir_chain: a guess is not a deletion');

// The akismet case: a kit php.ini planted straight into wp-content/plugins.
$mk('wp-content/plugins/php.ini', $KIT_INI);
$plug = [];
foreach (['akismet/akismet.php', 'akismet/views/notice.php', 'woocommerce/woocommerce.php',
          'elementor/elementor.php', 'jetpack/jetpack.php', 'wp2fa24/wp2fa24.php'] as $rel) {
    $plug[] = $mk('wp-content/plugins/' . $rel, t_inert_payload('a real plugin file'));
}
Heuristics::resetKitCache();
t_eq('kit_php_ini', $ev($R . '/wp-content/plugins/php.ini', $KIT_INI), 'the planted php.ini itself is found');
foreach ($plug as $p) {
    t_eq(null, $ev($p, file_get_contents($p)),
         'no plugin file is random_dir_chain because of a kit php.ini in plugins/: '
       . substr($p, strlen($R) + 1) . ' ("plugins" is seven letters, so the kit file must be below the chain\'s first directory)');
}

// Bounded reads: two directories' config at most, once per job.
$src = (new ReflectionClass(Heuristics::class))->getFileName();
$body = t_fn_body(file_get_contents($src), 'dirHoldsKitConfig', 'php');
t_contains($body, 'self::$kitDirs[$dir]', 'what a directory holds is read once and remembered for the job');
t_contains($body, 'KIT_DIR_CACHE_MAX', 'and that memory is bounded');
t_contains($body, 'KIT_CONFIG_MAX', 'and a config file over 1 MiB is not read');

// ── The shipped fingerprints ─────────────────────────────────────────────────
$seed = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
$kit  = array_values(array_filter($seed, function ($r) { return ($r['from'] ?? '') === 'web-shell-kit-2026-12'; }));
t_eq(733, count($kit),
     'all 736 kit hashes seen twice or more ship, less the 3 the seed already had; none were screened out '
   . '(no empty-content hash, none in the clean corpus)');
$vals = array_column($kit, 'value');
t_eq(count($vals), count(array_unique($vals)), 'no kit hash is shipped twice');
$all = [];
foreach ($seed as $r) { $all[] = ($r['kind'] ?? '') . ':' . ($r['value'] ?? ''); }
t_eq(count($all), count(array_unique($all)), 'and no row of the seed duplicates another');
t_ok(!in_array(hash('sha256', ''), $vals, true), 'the sha256 of empty content is not shipped: it would match every empty file');
t_eq(0, count(array_filter($kit, function ($r) {
    return ($r['kind'] ?? '') !== 'exact' || !preg_match('/^[0-9a-f]{64}$/', (string) ($r['value'] ?? ''))
        || ($r['source_sha256'] ?? '') !== ($r['value'] ?? '') || trim((string) ($r['example'] ?? '')) === '';
})), 'every kit row is an exact sha256, is its own source (so a verdict tombstones it), and says where it came from');
t_ok(in_array(hash('sha256', $KIT_INI), $vals, true),
     'the kit php.ini rebuilt from its description is byte-for-byte a shipped fingerprint');
// SERV-46 adds 126 December 10 fingerprints (1,023 rows). The ceiling moved
// from 1,000 to 1,200 with them, openly: the seed is loaded into one hash
// index per process, and 200 more rows is a few KB. A further jump past this
// still fails here and has to be argued for.
// SERV-70 argues for it: 181 fingerprints confirmed on one live server make
// 1,204 rows. Measured, the last 67 cost 65 KB and about 17 ms once per process.
// 1,250, so that the next batch has to come here again.
// It did: 42 more of the same incident, 1,275 rows, 444 KB. Reading all of it
// takes 2 ms (PHP 8.5, 50 runs). 1,300, for the same reason.
t_ok(count($seed) <= 1300, 'the seed stays under 1,300 rows: every process that scans loads all of it');

define('SG_LEARNED_FILE', $ctx['sandbox'] . '/learned/learned-signatures.json');
define('SG_LEARNED_SEED', $ctx['repo'] . '/backend/data/learned-seed.json');
$m = LearnedSignatures::match($KIT_INI);
t_eq('SG.Learned.exact.web-shell-kit-2026-12', $m['name'] ?? null,
     'an exact copy is named after the kit, distinguishable from the operator-confirmed rows');
t_ok(strpos((string) ($m['why'] ?? '?'), '?') === false,
     'and the why says where it came from instead of "first seen at ?": ' . ($m['why'] ?? ''));
t_contains((string) ($m['why'] ?? ''), 'December 2026', 'in generic words');
t_eq('SG.Learned.exact.web-shell-kit-2026-12', LearnedSignatures::matchExact($KIT_INI)['name'] ?? null,
     'the exact-only lookup the ClamAV walk and config files use finds it too');
$old = array_values(array_filter($seed, function ($r) { return ($r['from'] ?? '') === 'operator-confirmed' && $r['kind'] === 'exact'; }))[0];
$ref = new ReflectionMethod(LearnedSignatures::class, 'hit');
if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
t_ok(strpos($ref->invoke(null, 'exact', $old)['why'], '?') === false,
     'the 164 rows shipped before no longer read "first seen at ?" either');

// fake_well_known: a file whose exact hash is already known is context on its own.
$wkFile = t_inert_payload('a kit file whose hash is known');
t_eq(null, $ev('/home/acct/public_html/well-known/y.php', $wkFile),
     'fake_well_known: an unknown file in a bare well-known is not fired');
@mkdir(dirname(SG_LEARNED_FILE), 0777, true);
file_put_contents(SG_LEARNED_FILE, json_encode([['kind' => 'exact', 'value' => hash('sha256', $wkFile),
    'from' => 'test', 'source_sha256' => hash('sha256', $wkFile), 'example' => 'test row']]));
touch(SG_LEARNED_FILE, time() + 5);
clearstatcache();
t_eq('fake_well_known', $ev('/home/acct/public_html/well-known/y.php', $wkFile),
     'fake_well_known: the same file, once its hash is known, is fired');
t_eq(null, $ev('/home/acct/public_html/wp-content/plugins/p/well-known/y.php', $wkFile),
     'but never under wp-content/plugins, known hash or not (the learned match reports it on its own)');
@unlink(SG_LEARNED_FILE);
