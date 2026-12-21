<?php
/**
 * Genuine Composer library files in vendor/<name>/<name>/ are never taken (SERV-133).
 *
 * Prod, 18 Dec 2026, 4.41.2: SG.WP.php_in_twin_dir QUARANTINED
 * plugins/creative-mail-by-constant-contact/vendor/phpstan/phpstan/bootstrap.php
 * (2,256 bytes, 60 lines, no eval, no base64, no request input). The plugin
 * is 1.6.9, whose official list has no vendor/phpstan; 1.6.0 shipped the
 * file. A plugin updated by copying over itself leaves such files behind,
 * and Composer names many packages vendor/x/x (phpmailer, dompdf, phpseclib):
 * taking them breaks mail, PDFs and payments.
 *
 * Now: twin folder + missing from the installed version's list is one place
 * sign and one list sign, so it is reported; it is taken only with a sign in
 * the code itself (TwoSigns). A file an earlier version listed is "left over",
 * low, never taken. A composer.json beside a dropper excuses nothing.
 * Same in the scan, the ClamAV pass and the monitor. Inert fixtures.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$cache = "$sb/plugin-sums"; putenv("SG_PLUGIN_SUMS_CACHE=$cache");
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
OfficialChecksums::reset();
Database::setSetting('auto_quarantine', '1');
Database::setSetting('auto_prevent', '1');
$site = "$sb/home/acct/public_html";
$cm = "$site/wp-content/plugins/creative-mail-by-constant-contact";
$mx = "$site/wp-content/plugins/mailer-x";
foreach (["$cm/vendor/phpstan/phpstan", "$mx/vendor/phpmailer/phpmailer", "$mx/vendor/dompdf/dompdf", "$mx/vendor/phpseclib/phpseclib",
          "$mx/includes/includes", "$mx/assets/assets", "$cache/creative-mail-by-constant-contact", "$cache/mailer-x", "$site/wp-includes"] as $d) { @mkdir($d, 0755, true); }
file_put_contents("$cm/creative-mail-plugin.php", "<?php\n/*\nPlugin Name: Creative Mail\nVersion: 1.6.9\n*/\n");
file_put_contents("$mx/mailer-x.php", "<?php\n/*\nPlugin Name: Mailer X\nVersion: 2.0\n*/\n");
$z = function ($c) { return [str_repeat($c, 64)]; };
file_put_contents("$cache/creative-mail-by-constant-contact/1.6.9.json", json_encode(['creative-mail-plugin.php' => $z('0')]));
file_put_contents("$cache/creative-mail-by-constant-contact/1.6.0.json", json_encode(['creative-mail-plugin.php' => $z('0'),
    'vendor/phpstan/phpstan/bootstrap.php' => $z('a')]));
file_put_contents("$cache/mailer-x/2.0.json", json_encode(['mailer-x.php' => $z('0')]));

// Shaped like the genuine files: autoloading, classes, mail(), base64 of data. No code markers.
$phpstan = "<?php declare(strict_types = 1);\n\nnamespace PHPStan;\n\nuse Composer\\Autoload\\ClassLoader;\n\nfinal class PharAutoloader\n{\n"
    . "\t/** @var ClassLoader */\n\tprivate static \$composerAutoloader;\n\n\tfinal public static function loadClass(string \$class): void {\n"
    . "\t\tif (!extension_loaded('phar') || defined('__PHPSTAN_RUNNING__')) {\n\t\t\treturn;\n\t\t}\n"
    . "\t\tif (strpos(\$class, '_PHPStan_') === 0) {\n\t\t\tif (!in_array('phar', stream_get_wrappers(), true)) {\n"
    . "\t\t\t\tthrow new \\Exception('Phar wrapper is not registered. Please review your php.ini settings.');\n\t\t\t}\n"
    . "\t\t\tif (self::\$composerAutoloader === null) {\n\t\t\t\tself::\$composerAutoloader = require 'phar://' . __DIR__ . '/phpstan.phar/vendor/autoload.php';\n"
    . "\t\t\t\trequire_once 'phar://' . __DIR__ . '/phpstan.phar/vendor/jetbrains/phpstorm-stubs/PhpStormStubsMap.php';\n\t\t\t}\n"
    . "\t\t\tself::\$composerAutoloader->loadClass(\$class);\n\t\t\treturn;\n\t\t}\n"
    . "\t\tif (strpos(\$class, 'PHPStan\\\\') !== 0 || strpos(\$class, 'PHPStan\\\\PhpDocParser\\\\') === 0) {\n\t\t\treturn;\n\t\t}\n"
    . "\t\t\$filename = str_replace('\\\\', DIRECTORY_SEPARATOR, \$class);\n"
    . "\t\trequire_once 'phar://' . __DIR__ . '/phpstan.phar/src/' . \$filename . '.php';\n\t}\n}\n\nspl_autoload_register([PharAutoloader::class, 'loadClass']);\n";
$phpmailer = "<?php\nnamespace PHPMailer\\PHPMailer;\n\nclass PHPMailer\n{\n    public \$Body = '';\n    public function send()\n    {\n"
    . "        \$h = 'Content-Transfer-Encoding: base64';\n        return mail(\$this->to, \$this->Subject, chunk_split(base64_encode(\$this->Body)), \$h);\n    }\n}\n";
$dompdf = "<?php\nnamespace Dompdf;\n\nclass Dompdf\n{\n    public function loadHtml(\$str, \$encoding = null)\n    {\n"
    . "        \$this->dom = new \\DOMDocument('1.0', \$encoding ?: 'UTF-8');\n        @\$this->dom->loadHTML(\$str);\n    }\n}\n";
$phpseclib = "<?php\nnamespace phpseclib3\\Crypt;\n\nabstract class Common\n{\n    public static function load(\$key)\n    {\n"
    . "        \$key = base64_decode(preg_replace('#-.+-|[\\r\\n]#', '', \$key));\n        return static::loadFormat(\$key);\n    }\n}\n";
$e = 'ev' . 'al'; $req = '$_' . 'POST';
$dropper = "<?php $e(base64_" . "decode({$req}['x']));\n";

$genuine = [
    'phpstan/phpstan (left over from 1.6.0)' => ["$cm/vendor/phpstan/phpstan/bootstrap.php", $phpstan, 'php_in_twin_dir_leftover', 'low'],
    'phpmailer/phpmailer' => ["$mx/vendor/phpmailer/phpmailer/PHPMailer.php", $phpmailer, 'php_in_twin_dir', 'high'],
    'dompdf/dompdf' => ["$mx/vendor/dompdf/dompdf/Dompdf.php", $dompdf, 'php_in_twin_dir', 'high'],
    'phpseclib/phpseclib' => ["$mx/vendor/phpseclib/phpseclib/Common.php", $phpseclib, 'php_in_twin_dir', 'high'],
];
$cases = [];
foreach ($genuine as $k => [$p, $c, $n, $s]) { file_put_contents($p, $c); $cases[] = ["$k: found the same way by all three engines", $p, $c, $n, $s]; }
t_engines($ctx, $cases);

$take = function (string $p, string $rule, string $sev) {
    $id = (int) ThreatStore::record(['file_path' => $p, 'threat_name' => "SG.WP.$rule", 'threat_type' => 'backdoor', 'severity' => $sev,
        'hash' => hash_file('sha256', $p), 'size' => filesize($p), 'status' => 'active', 'detail' => 't']);
    $r = (new Scanner())->applyThreatPolicy($p, $id, $sev, "SG.WP.$rule", 1);
    clearstatcache();
    return [$r, Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id])];
};
foreach ($genuine as $k => [$p, $c, $n, $s]) {
    $before = hash_file('sha256', $p);
    [$r, $row] = $take($p, $n, $s);
    t_ok(is_file($p) && hash_file('sha256', $p) === $before, "$k: a genuine library file is NOT taken (the prod file broke nothing until 4.41.2 took it)");
    t_ok(!empty($r['report_only']), "$k: it is reported, so a person can still look");
}
// The monitor names it php_in_twin_dir; apply-policy still says it is left over.
[$r, $row] = $take("$cm/vendor/phpstan/phpstan/bootstrap.php", 'php_in_twin_dir', 'high');
t_contains((string) $row['detail'], 'left over from an older version: version 1.6.0', 'from the monitor too it is called left over, with the version');
t_eq('low', $row['severity'], 'and lowered to low');

// Droppers still go: a sign in the code itself.
foreach (['a dropper in includes/includes' => "$mx/includes/includes/index.php",
          'a dropper in vendor/phpmailer/phpmailer' => "$mx/vendor/phpmailer/phpmailer/class.smtp-cache.php",
          'a dropper with a composer.json planted beside it' => "$mx/assets/assets/index.php"] as $k => $p) {
    // Asked BEFORE the dropper is written: asked after, it was already on the
    // Windows disk, and the antivirus took all three (18 Dec 2026).
    if (t_hostile_skip($k)) { continue; }
    file_put_contents($p, $dropper);
    if (strpos($k, 'composer') !== false) { file_put_contents(dirname($p) . '/composer.json', '{"name":"assets/assets"}'); }
    [$r] = $take($p, 'php_in_twin_dir', 'high');
    t_ok(!is_file($p), "$k: request input to eval is a second sign, so it is taken: " . json_encode($r));
}
t_ok(TwoSigns::applies('SG.WP.php_in_twin_dir'), 'php_in_twin_dir is decided by TwoSigns, in every engine');

// Requirement 4: what 4.41.2 took is listed once, nothing restored.
$db = Database::get();
$db->exec("DELETE FROM settings WHERE key='twin_dir_taken_4413'");
ThreatStore::record(['file_path' => "$cm/vendor/phpstan/phpstan/x.php", 'threat_name' => 'SG.WP.php_in_twin_dir', 'threat_type' => 'backdoor',
    'severity' => 'high', 'hash' => str_repeat('c', 64), 'size' => 1, 'status' => 'quarantined', 'detail' => 't']);
$m = new ReflectionMethod('Database', 'migrate');
$m->setAccessible(true);
$m->invoke(null, $db);
$ev = Database::fetchAll("SELECT * FROM security_events WHERE type='twin_dir_taken_review'");
t_eq(1, count($ev), 'what 4.41.2\'s twin-folder rule quarantined is listed once for the operator');
t_ok(strpos((string) ($ev[0]['raw_data'] ?? ''), 'vendor/phpstan/phpstan/x.php') !== false, 'with each path');
$m->invoke(null, $db);
t_eq(1, count(Database::fetchAll("SELECT id FROM security_events WHERE type='twin_dir_taken_review'")), 'and only once');
