<?php
/**
 * Run WordPress's own core update on a site, without a database or a network
 * (SERV-84 probe). Not a copy of the updater: the site's WordPress is loaded
 * as far as SHORTINIT goes, and then the package's update_core() does the
 * work, in the order Core_Upgrader::upgrade() does it.
 *
 *   php wp_core_update.php <site root> <package zip> [--stop-after-first]
 *                          [--unpack-only] [--keep-package]
 *
 * Run it as the account that owns the site. Last line: RESULT <code>.
 */
[$_me, $root, $zip] = $argv + [null, '', ''];
$flag = array_slice($argv, 3);
$root = rtrim($root, '/');
$wait = (float) (getenv('SLOW') ?: 0);       // seconds to rest after unpacking, as a slow host
$work = $root . '/wp-content/upgrade/' . basename($zip, '.zip');
@mkdir(dirname($work), 0755, true);
$z = new ZipArchive();
if ($z->open($zip) !== true || !$z->extractTo($work)) { echo "RESULT cannot unpack\n"; exit(1); }
$z->close();
if (in_array('--unpack-only', $flag, true)) { echo "RESULT unpacked\n"; exit(0); }

if (!is_file($root . '/wp-config.php')) {
    file_put_contents($root . '/wp-config.php', "<?php\ndefine('DB_NAME','x');define('DB_USER','x');define('DB_PASSWORD','');define('DB_HOST','x');\$table_prefix='wp_';\n");
}
define('SHORTINIT', true);
define('ABSPATH', $root . '/');
define('WP_INSTALLING', true);
define('FS_METHOD', 'direct');
define('FS_CHMOD_FILE', 0644);
define('FS_CHMOD_DIR', 0755);
define('WP_CONTENT_DIR', $root . '/wp-content');
$_SERVER += ['HTTP_HOST' => 'localhost', 'REQUEST_URI' => '/', 'SERVER_PROTOCOL' => 'HTTP/1.1', 'REQUEST_METHOD' => 'GET'];
if (!class_exists('WP_Http')) { class WP_Http { public function __call($n, $a) { return new WP_Error('http', 'no network here'); } } }
class NoDb
{
    public $is_mysql = true, $options = 'o', $prefix = 'wp_', $ready = true, $last_error = '';
    public function db_version() { return '8.0.30'; }
    public function __call($n, $a) { return null; }
    public function __get($n) { return 'x'; }
    public function tables() { return []; }
    public function get_results() { return []; }
    public function prepare($q) { return $q; }
}
$wpdb = new NoDb();
$table_prefix = 'wp_';
// What a site's wp-settings.php loads, short of what needs a database.
define('WPINC', 'wp-includes');
foreach (['version', 'compat', 'load', 'plugin', 'default-constants'] as $f) { if (is_file("$root/wp-includes/$f.php")) { require_once "$root/wp-includes/$f.php"; } }
foreach (['class-wp-error', 'functions', 'formatting', 'class-wp-list-util', 'utf8', 'compat-utf8', 'kses', 'cache', 'class-wp-object-cache', 'http'] as $f) { if (is_file("$root/wp-includes/$f.php")) { require_once "$root/wp-includes/$f.php"; } }
if (!function_exists('__')) { function __($s) { return $s; } }
if (!function_exists('_x')) { function _x($s) { return $s; } }
if (!function_exists('get_theme_root')) { function get_theme_root() { return WP_CONTENT_DIR . '/themes'; } }
if (!function_exists('admin_url')) { function admin_url($p = '') { return $p; } }
if (!function_exists('_n')) { function _n($a, $b, $n) { return $n == 1 ? $a : $b; } }
if (!function_exists('wp_cache_flush')) { function wp_cache_flush() { return true; } }
if (!function_exists('get_option')) { function get_option($n, $d = false) { return $d; } }
if (!function_exists('get_site_option')) { function get_site_option($n, $d = false) { return $d; } }
if (!function_exists('delete_site_option')) { function delete_site_option() { return true; } }
if (!function_exists('wp_get_update_php_url')) { function wp_get_update_php_url() { return ''; } }
if (!function_exists('wp_get_update_php_annotation')) { function wp_get_update_php_annotation() { return ''; } }
if (!function_exists('esc_url')) { function esc_url($u) { return $u; } }
if (!function_exists('is_main_site')) { function is_main_site() { return true; } }
// wordpress.org's answer, from the package itself: the hashes are the same.
function get_core_checksums($v, $l) {
    global $work;
    $out = [];
    $b = $work . '/wordpress/';
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($b, FilesystemIterator::SKIP_DOTS)) as $f) {
        if ($f->isFile()) { $out[substr($f->getPathname(), strlen($b))] = md5_file($f->getPathname()); }
    }
    return $out;
}
error_reporting(E_ALL & ~E_DEPRECATED & ~E_WARNING & ~E_NOTICE);
require_once "$root/wp-admin/includes/file.php";
require_once "$root/wp-admin/includes/class-wp-filesystem-base.php";
require_once "$root/wp-admin/includes/class-wp-filesystem-direct.php";
$wp_filesystem = new WP_Filesystem_Direct(null);
$wp_filesystem->method = 'direct';
if ($wait > 0) { usleep((int) ($wait * 1e6)); }
if (!$wp_filesystem->copy("$work/wordpress/wp-admin/includes/update-core.php", "$root/wp-admin/includes/update-core.php", true)) { echo "RESULT copy_failed_for_update_core_file\n"; exit(1); }
$wp_filesystem->chmod("$root/wp-admin/includes/update-core.php", FS_CHMOD_FILE);
if (in_array('--stop-after-first', $flag, true)) { echo "RESULT stopped after update-core.php\n"; exit(0); }
if (function_exists('wp_cache_init')) { wp_cache_init(); }
add_filter('update_feedback', function ($m) { fwrite(STDERR, '  ' . strip_tags(is_string($m) ? $m : '') . "\n"); return $m; });
require_once "$root/wp-admin/includes/update-core.php";
register_shutdown_function(function () { $e = error_get_last(); if ($e && $e['type'] === E_ERROR) { echo 'RESULT fatal ' . substr($e['message'], 0, 300) . "\n"; } });
$r = update_core($work, $root . '/');
echo 'RESULT ' . (is_object($r) ? $r->get_error_code() . ' ' . substr(json_encode($r->get_error_data()), 0, 200) : 'updated to ' . $r) . "\n";
