<?php
/**
 * A drop-in that decrypts code and runs it is acted on.
 *
 * Production, 15 Dec 2026: wp-content/db.php (sha256 ebd82358...), which
 * WordPress loads on every request. A class "Secure" decrypted a 4 KB base64
 * literal with AES-256-CBC, a PBKDF2 key and an HMAC check, and handed the
 * result to a closure that called eVaL. 4.40.3 recorded it as
 * eval_decoded_payload, report only, and left it running; it was quarantined
 * by hand.
 *
 * The sample below has the same shape and is inert: the literal is random
 * bytes and the code sits behind if (false). The genuine drop-ins are written
 * in the shape of W3 Total Cache, Query Monitor, HyperDB and LudicrousDB.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$W  = "$sb/home/acct/public_html/wp-content";
mt_srand(1215);
$blob = ''; for ($i = 0; $i < 3072; $i++) { $blob .= chr(mt_rand(0, 255)); }
$B64 = base64_encode($blob);                                          // 4,096 characters
$E = 'eV' . 'aL';
$secure = "<?php\n/* INERT test sample: never executed */\nif (false) {\nclass Secure {\n"
    . "\tprivate \$k = 'c2VjcmV0LXBhc3M=';\n"
    . "\tpublic function open(\$d) {\n\t\t\$raw = base64_decode(\$d); \$salt = substr(\$raw, 0, 16); \$iv = substr(\$raw, 16, 16); \$mac = substr(\$raw, 32, 32); \$ct = substr(\$raw, 64);\n"
    . "\t\t\$key = hash_pbkdf2('sha256', base64_decode(\$this->k), \$salt, 10000, 32, true);\n"
    . "\t\tif (!hash_equals(\$mac, hash_hmac('sha256', \$iv . \$ct, \$key, true))) { return ''; }\n"
    . "\t\treturn openssl_decrypt(\$ct, 'AES-256-CBC', \$key, OPENSSL_RAW_DATA, \$iv);\n\t}\n}\n"
    . "\$run = function (\$c) { return @$E(\$c); };\n"
    . "\$run((new Secure())->open('$B64'));\n}\n";
$ACT = ['dropin_decrypt_eval', 'critical']; $NO = [null, null];
$cases = []; $add = function (string $what, string $rel, string $c, array $want) use (&$cases, $W) { $cases[] = [$what, "$W/$rel", $c, $want[0], $want[1]]; };

$add('the db.php drop-in from production, in shape', 'db.php', $secure, $ACT);
$add('the same as advanced-cache.php', 'advanced-cache.php', $secure, $ACT);
$add('the same as object-cache.php', 'object-cache.php', $secure, $ACT);
$add('eval in plain lower case, called directly', 'db.php', str_replace("\$run = function (\$c) { return @$E(\$c); };\n\$run(", 'eval(', $secure), $ACT);

// ── Genuine drop-ins ────────────────────────────────────────────────────────
$add('W3 Total Cache\'s db.php', 'db.php', "<?php\n/**\n * W3 Total Cache Database module\n */\nif ( ! defined( 'ABSPATH' ) ) { die(); }\n"
    . "if ( ! defined( 'W3TC_DIR' ) ) { define( 'W3TC_DIR', ( defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins' ) . '/w3-total-cache' ); }\n"
    . "if ( ! @is_dir( W3TC_DIR ) || ! file_exists( W3TC_DIR . '/w3-total-cache-api.php' ) ) { return; }\nrequire_once W3TC_DIR . '/w3-total-cache-api.php';\n"
    . "\$GLOBALS['wpdb'] = \\W3TC\\DbCache_Wpdb::instance();\n", $NO);
$add('Query Monitor\'s db.php', 'db.php', "<?php\n/**\n * Plugin Name: Query Monitor Database Class (Drop-in)\n */\nif ( ! defined( 'ABSPATH' ) ) { exit; }\n"
    . "if ( ! defined( 'DB_USER' ) ) { return; }\nif ( defined( 'QM_DISABLED' ) && QM_DISABLED ) { return; }\n"
    . "\$qm_dir = dirname( dirname( __FILE__ ) ) . '/plugins/query-monitor';\nif ( ! is_readable( \$qm_php = \"{\$qm_dir}/classes/Plugin.php\" ) ) { return; }\nrequire_once \$qm_php;\n"
    . "class QM_DB extends wpdb { public function query( \$query ) { \$result = parent::query( \$query ); return \$result; } }\n\$wpdb = new QM_DB( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );\n", $NO);
$add('HyperDB\'s db.php', 'db.php', "<?php\n/*\nPlugin Name: HyperDB\n*/\nclass hyperdb extends wpdb {\n\tvar \$dbh2host = array();\n"
    . "\tfunction db_connect( \$query = '' ) { \$this->dbhs[ \$dbhname ] = @mysqli_connect( \$host, \$user, \$password ); return \$this->dbhs[ \$dbhname ]; }\n}\n"
    . "\$wpdb = new hyperdb();\nrequire( DB_CONFIG_FILE );\n", $NO);
$add('LudicrousDB\'s db.php', 'db.php', "<?php\n/**\n * LudicrousDB\n */\ndefined( 'ABSPATH' ) || exit;\n"
    . "if ( file_exists( WP_CONTENT_DIR . '/plugins/ludicrousdb/ludicrousdb/includes/class-ludicrousdb.php' ) ) {\n\trequire_once WP_CONTENT_DIR . '/plugins/ludicrousdb/ludicrousdb/includes/class-ludicrousdb.php';\n}\n"
    . "\$wpdb = new LudicrousDB();\n", $NO);
$add('an object cache that decrypts its values, never runs them', 'object-cache.php', "<?php\nclass WP_Object_Cache {\n"
    . "\tpublic function get(\$k) { \$v = \$this->redis->get(\$k); return \$v === false ? false : unserialize(openssl_decrypt(\$v, 'aes-256-cbc', WP_CACHE_KEY_SALT, 0, \$this->iv)); }\n}\n", $NO);
t_engines($ctx, $cases);

// ── The fingerprint of the production file ──────────────────────────────────
$seed = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
$h = 'ebd823582977714310750c99f6821fdcca9c5fbbc205152df9fd51f56c556d8f';
t_eq(1, count(array_filter($seed, function ($r) use ($h) { return ($r['kind'] ?? '') === 'exact' && ($r['value'] ?? '') === $h; })),
     'the production db.php is in the seed as an exact fingerprint, so a copy of it is deleted on sight on every server');
t_ok(in_array('dropin_decrypt_eval', Heuristics::CLAM_ACTING, true), 'the rule acts in scans that use ClamAV too');
