<?php
/**
 * self_healing_dropper fires on the loader, not on Elementor.
 *
 * The rule was written for the October 2026 "locale-cache" framework: 22
 * executor files that kept their payload in the database and rewrote
 * themselves to disk whenever one was deleted. It shipped as four separate
 * whole-file regexes -- a get_option()/get_post_meta()/get_transient() call,
 * a file_put_contents()/fwrite() call, and a decoder or a '<?php' string --
 * with nothing tying them together. Any large plugin class has all three.
 *
 * On v4.39.2, over 16,120 .php files from nine wordpress.org zips, it matched
 * 13 files in Elementor (4.4.2, 3.25.11, 3.5.6, 2.9.14), WooCommerce 11.3.1
 * and Wordfence 9.2.0, in both engines. Elementor's
 * core/files/uploads-manager.php reads a boolean setting on line 178, writes
 * an upload to a temp file on line 378 and base64-decodes upload data on
 * line 606 -- three unrelated operations -- and the real-time monitor
 * quarantines a critical match the moment the file is written. The next
 * Elementor update on a server with ~130 Elementor installs would have
 * removed that file from every one of them, and Elementor fatals without it.
 *
 * The rule now requires the stored value to be what reaches the write
 * (Heuristics::storedPayloadToFile(), monitor.stored_payload_to_file()).
 * This file checks three things:
 *
 *   1. every real plugin file that matched before no longer does, in either
 *      engine (the files are committed, gzipped, under fixtures/plugin-fp);
 *   2. the loader is still caught, in six locations, in four shapes, and with
 *      ~300 lines of plugin boilerplate between each step;
 *   3. the PHP and Python copies of the rule give the same answer on every
 *      one of those inputs, because the rule is written twice and an operator
 *      who sees a real-time quarantine that the next scan calls clean stops
 *      trusting both.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'] ?? dirname(__DIR__);
require_once $repo . '/backend/lib/Heuristics.php';

const SHD = 'self_healing_dropper';

/** Does self_healing_dropper fire, as the primary rule or in `also`? */
function shd_php(string $path, string $content): bool
{
    $h = Heuristics::evaluate($path, $content);
    return $h !== null && ($h['name'] === SHD || in_array(SHD, $h['also'], true));
}

$tmp = sys_get_temp_dir() . '/sg-shd-' . getmypid() . '-' . mt_rand(1000, 9999);
@mkdir($tmp, 0700, true);

// [label, virtual path, file on disk, expected to fire]
$cases = [];

// ── 1. Real plugin files that matched on v4.39.2 ────────────────────────────

$fpDir    = $repo . '/tests/fixtures/plugin-fp';
$manifest = @file($fpDir . '/MANIFEST.tsv', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
t_ok(is_array($manifest), 'the plugin corpus manifest exists — without it no false positive is checked');
$rows = [];
foreach ((array)$manifest as $line) {
    if ($line === '' || $line[0] === '#') continue;
    $rows[] = explode("\t", $line);
}
t_eq(24, count($rows), 'all 24 plugin files are listed in the corpus manifest: the 13 the ticket named, 7 from '
     . 'Sucuri, UpdraftPlus, WPvivid, WP File Manager and NinjaFirewall that the first fix still flagged, 2 '
     . 'from Really Simple Security that the round-2 rework flagged in a 73-package run, and Hyper Cache\'s '
     . 'main file and WP Time Capsule\'s staging init.php, which the round-3 rework flagged');

$slugs = [];
foreach ($rows as $i => $r) {
    [$slug, $ver, $rel, $sha] = $r;   // a 6th column, "unreleased", is read below
    $slugs[$slug] = true;
    $gz = "$fpDir/$slug-$ver/$rel.gz";
    $label = "$slug $ver $rel";
    if (!is_file($gz)) {
        // A missing fixture must fail, not shrink the corpus.
        t_ok(false, "$label is on disk — a missing corpus file means that false positive is no longer tested");
        continue;
    }
    $bytes = @gzdecode((string)file_get_contents($gz));
    if (!is_string($bytes) || hash('sha256', $bytes) !== $sha) {
        t_ok(false, "$label decompresses to the wordpress.org file (sha256 $sha) — an edited fixture tests something else");
        continue;
    }
    $real = "$tmp/corpus-$i.php";
    file_put_contents($real, $bytes);
    $vpath = "/home/acct/public_html/wp-content/plugins/$slug/$rel";
    t_ok(!shd_php($vpath, $bytes),
         "scanner: $label is not a self-healing loader — v4.39.2 said it was");
    $cases[] = [$label, $vpath, $real, false];
}
foreach (['elementor', 'woocommerce', 'wordfence', 'sucuri-scanner', 'updraftplus', 'wpvivid-backuprestore',
          'wp-file-manager', 'ninjafirewall', 'really-simple-ssl', 'hyper-cache', 'wp-time-capsule'] as $s) {
    t_ok(isset($slugs[$s]), "the corpus includes $s, a plugin this rule has wrongly flagged");
}

// Every committed false positive a SHIPPED version flagged is one the upgrade
// forgets: if a fingerprint was learned from it on v4.39.2, RuleWithdrawal
// removes it by this sha256. A row marked "unreleased" (Hyper Cache) was only
// ever flagged by an unreleased build, so nothing was learned from it and it
// stays off the list.
$withdrawn = json_decode((string)@file_get_contents($repo . '/backend/data/withdrawn-false-positives.json'), true);
$wsha = array_flip(array_column((array)($withdrawn['self_healing_dropper']['files'] ?? []), 'sha256'));
$missingW = [];
$unreleased = 0;
foreach ($rows as $r) {
    if (($r[5] ?? '') === 'unreleased') { $unreleased++; t_ok(!isset($wsha[$r[3]]), "$r[0] $r[2] is not on the withdrawal list: no shipped version flagged it"); continue; }
    if (!isset($wsha[$r[3]])) $missingW[] = "$r[0] $r[1] $r[2]";
}
t_eq(2, $unreleased, 'exactly two fixtures (Hyper Cache, WP Time Capsule) are marked as flagged only by an unreleased build');
t_eq([], $missingW, 'every corpus fixture is in backend/data/withdrawn-false-positives.json, so fingerprints '
     . 'v4.39.2 learned from it are forgotten on upgrade');

// Elementor's uploads-manager.php is the file the ticket was opened for.
$um = "$fpDir/elementor-4.4.2/core/files/uploads-manager.php.gz";
$umBytes = is_file($um) ? (string)gzdecode((string)file_get_contents($um)) : '';
t_ok($umBytes !== '' && preg_match('/base64_decode\s*\(/', $umBytes) && preg_match('/file_put_contents\s*\(/', $umBytes)
     && preg_match('/get_option\s*\(/', $umBytes),
     'uploads-manager.php still has a read, a decode and a write — the fix narrows the rule, the file is unchanged');
$hasFlow = method_exists('Heuristics', 'storedPayloadToFile');
t_ok($hasFlow, 'the scanner has a data-flow check for this rule — the regexes alone are what matched Elementor');
t_ok($hasFlow && $umBytes !== '' && Heuristics::storedPayloadToFile($umBytes) === false,
     'uploads-manager.php does not write a stored value: its decode and write handle an upload');

// ── 2. The loader, every shape and every location ──────────────────────────

$fxDir = $repo . '/tests/fixtures/self-healing-dropper';
$fixtures = [
    'a-db-dropin.txt'                  => 'R2a: the locale-cache executor from wp-content/db.php',
    'c-transient-gzinflate-fwrite.txt' => 'R2c: get_transient + gzinflate(base64_decode) + fopen/fwrite',
    'd-postmeta-base64-put.txt'        => 'R2d: get_post_meta + base64_decode + file_put_contents to .php',
    'e-option-raw-php-put.txt'         => 'R2e: stored value is already PHP, written to a .php file',
    'e2-option-php-prefix-put.txt'     => 'R2e: stored value written after a "<?php " prefix, to a file with no .php name',
    'f-a-padded.txt'                   => 'R2f: (a) with ~300 lines of plugin code between each step',
    'f-c-padded.txt'                   => 'R2f: (c) padded',
    'f-d-padded.txt'                   => 'R2f: (d) padded',
    'f-e-padded.txt'                   => 'R2f: (e) padded',
    'g-helper-functions.txt'           => 'read and decode hidden in helper functions, target name built at runtime',
    // Round 2: shapes v4.39.2 caught that the first narrowing missed
    // (tests/shakaal/shd-bypass, shd-parity), plus three it never caught.
    'h-b01-object-property.txt'          => 'the stored value kept in $this->blob',
    'h-b02-function-parameter.txt'       => 'the stored value passed as an argument to a writer function',
    'h-b03-foreach.txt'                  => 'payloads unpacked by foreach (get_option(..) as $name => $code)',
    'h-b04-list-destructure.txt'         => 'the stored value unpacked by list()',
    'h-b05-semicolon-in-header.txt'      => "a ';' inside the PHP header string (exit;) before the read",
    'h-b06-semicolon-in-write.txt'       => "a ';' inside the header string, inline in the write",
    'h-b07-site-option.txt'              => 'get_site_option as the store',
    'h-b08-wpdb-get-var.txt'             => 'the options table read through $wpdb->get_var',
    'h-b12-fputs.txt'                    => 'fputs instead of fwrite (missed by v4.39.2 too)',
    'h-b13-copy-tmp.txt'                 => 'decoded to a temp file, then copied into place',
    'h-b14-raw-php-via-path-var.txt'     => 'raw stored PHP to a .php path held in a variable and fopen()ed (missed by v4.39.2 too)',
    'h-b15-wrapper-get-meta.txt'         => 'get_theme_mod as the store',
    'h-b16-static-prop.txt'              => 'the stored value kept in a static property',
    'h-b17-helper-other-file-writer.txt' => 'decoded data written into mu-plugins, the read in another file',
    'h-b18-comment-semicolon.txt'        => "a '// restore; see #4411' comment inside a multi-line write",
    'h-b20-sprintf-target-raw.txt'       => 'raw stored PHP to a sprintf(...%s.php) target',
    'h-p01-utf8-varname.txt'             => 'a UTF-8 variable name',
    'h-p02-latin1-varname.txt'           => 'a Latin-1 variable name',
    // Round 3: shapes v4.39.2 caught that round 2 missed -- and that round 2's
    // upgrade step then closed as not_malware on a test server (Shakaal R2-1).
    'h-r03-var-export-eval.txt'          => 'the stored value var_export()ed into an eval() in a generated mu-plugin',
    'h-r04-json-encode-eval.txt'         => 'the same through json_encode()/json_decode()',
    'h-r05-readback-self.txt'            => 'a file read back, the stored value appended, written as .php (missed by v4.39.2 too)',
    'h-r06-wpconfig-reinject.txt'        => 'wp-config.php read, the stored loader spliced in, written back -- the October reinfection',
    'h-r11-php8-attribute-oneline.txt'   => "a PHP 8 attribute on the same line as the code ('#[' is not a comment)",
    'h-x01-quoted-eval-wpconfig.txt'     => 'a stored value quoted like a define() key, but inside eval(), spliced into wp-config.php',
    // Round 4 (Shakaal R3-1): quoted splices round 3 exempted. Only a whole
    // define('NAME', '" . $v . "'); expression written to wp-config.php is data now.
    'h-r4-c01-eval-quoted.txt'                 => 'a stored value quoted inside eval(), written to a mu-plugin',
    'h-r4-c02-hex-escaped-eval.txt'            => 'the same with eval written as hex escapes',
    'h-r4-c03-include-quote.txt'               => 'a quoted stored value include()d, with the $ escaped in the generating string',
    'h-r4-q01-breakout-assign-mu.txt'          => 'a quoted assignment the stored value can break out of, in a new mu-plugin',
    'h-r4-q02-define-template-mu.txt'          => 'Really Simple Security\'s define() template, written into a mu-plugin instead of wp-config.php',
    'h-r4-q03-varfunc.txt'                     => 'the quoted value run through a variable function',
    'h-r4-q04-split-token.txt'                 => 'an exec token split across two string literals',
    'h-r4-q05-call-user-func.txt'              => 'the quoted value as a call_user_func() callback',
    'h-r4-q06-backtick.txt'                    => 'the quoted value run with backticks',
    'h-r4-q07-assert-varfunc.txt'              => 'assert reached through a variable function',
    'h-r4-q08-unicode-escape.txt'              => 'an exec token written with a \\u{..} escape',
    'h-r4-q09-comment-gap.txt'                 => 'a comment between the exec token and its \'(\'',
    'h-r4-q10-include-dir.txt'                 => 'an include of __DIR__ . \'/\' . the stored value',
    'h-r4-q11-decoder-in-splice.txt'           => 'base64_decode(get_option()) spliced between quotes, in the write',
    'h-r4-q12-decoder-in-splice-assign.txt'    => 'the same through an assignment',
    // Round 6 (Shakaal round 5): in-place rewrites that are not.
    'h-r6-i02-inplace-decode-step.txt'         => 'a file read from a stored path, decoded in a separate statement, written back (v4.39.2 caught it)',
    'h-r6-i06-path-reassigned.txt'             => 'the path variable reassigned to a mu-plugin path between the read and the write: a copy',
    // Round 5 (Shakaal R4-2): template fills the own-template exemption let through.
    'h-r5-t01-tpl-stored-fill-mu.txt'          => 'own template filled with a raw stored value, written into a mu-plugin',
    'h-r5-t02-tpl-strtr-map.txt'               => 'own template filled through strtr() with a stored map',
    'h-r5-t03-tpl-array-key-fill.txt'          => 'own template filled with array_keys()/array_values() of a stored map',
    'h-r5-t04-tpl-helper-decoded-fill.txt'     => 'own template filled with a value decoded in a helper',
    'h-r5-t05-tpl-path-traversal.txt'          => 'a "template" path climbing out of the plugin with \'..\'',
    'h-r5-t06-tpl-constant-path.txt'           => 'a template read through a plugin constant, not __DIR__',
    'h-r5-t07-tpl-inline-decoded-fill.txt'     => 'own template filled with an inline-decoded stored value',
    'h-r5-t08-tpl-wpdb-fill.txt'               => 'own template filled from $wpdb->get_var()',
    'h-r5-t09-tpl-fill-var.txt'                => 'own template filled through an intermediate variable',
    'h-r5-t10-tpl-fopen-fwrite.txt'            => 'own template filled and written with fopen()/fwrite()',
    'h-r5-t11-tpl-subject-array.txt'           => 'search and replace both taken from a stored array',
    'h-r4-q13-wpconfig-breakout.txt'           => 'a define() line built inside str_replace() into wp-config.php',
];
$locations = [
    'wp-content/db.php',
    'wp-content/mu-plugins/locale-cache.php',
    'wp-content/object-cache.php',
    'wp-content/advanced-cache.php',
    'wp-content/plugins/locale-cache/locale-cache.php',
    'wp-content/themes/twentyx/functions.php',
];

foreach ($fixtures as $file => $what) {
    $real = "$fxDir/$file";
    if (!is_file($real)) {
        t_ok(false, "$what: fixture $file is on disk — without it this shape of loader is untested");
        continue;
    }
    $src = (string)file_get_contents($real);
    foreach ($locations as $loc) {
        $vpath = "/home/acct/public_html/$loc";
        $h = Heuristics::evaluate($vpath, $src);
        t_eq([SHD, 'critical'], [$h['name'] ?? null, $h['severity'] ?? null],
             "scanner: $what, at $loc, is a critical self-healing loader");
        $cases[] = ["$file at $loc", $vpath, $real, true];
    }
}

// The fixture in tests/test_heuristics.php is the same executor. If the two
// drift, R2(a) is no longer the case the original test asserts.
$th = (string)file_get_contents($repo . '/tests/test_heuristics.php');
t_contains(str_replace("\r\n", "\n", $th),
           rtrim(str_replace("\r\n", "\n", (string)@file_get_contents("$fxDir/a-db-dropin.txt"))),
           'fixture a is byte-for-byte the $selfHealing sample in test_heuristics.php');

// Outside wp-content's executable paths the rule still does not apply.
t_ok(!shd_php('/home/acct/public_html/wp-content/uploads/2026/x.txt',
              (string)@file_get_contents("$fxDir/a-db-dropin.txt")),
     'the path gate is unchanged: a loader-shaped file outside the executable paths is not this rule');

// ── What does not make a file a loader ─────────────────────────────────────

// Legitimate shapes (tests/shakaal/shd-fp): a settings read and an upload
// decode in different methods sharing $data; a config file written with
// var_export(); a licence blob decoded into a .json file.
$cleanDir = $repo . '/tests/fixtures/self-healing-dropper-clean';
foreach (['fp01-shared-data-name.txt' => 'the same variable name in two unrelated methods',
          'fp02-config-writer.txt'    => 'settings written as a PHP config through var_export()',
          'fp03-license-cache.txt'    => 'a stored blob decoded into a .json file',
          'fp04-quoted-config-key.txt' => 'a stored key written into wp-config.php inside a define() string, as Really Simple Security does'] as $file => $what) {
    if (!is_file("$cleanDir/$file")) { t_ok(false, "clean fixture $file is on disk"); continue; }
    $vpath = '/home/acct/public_html/wp-content/plugins/acme/acme.php';
    t_ok(!shd_php($vpath, (string)file_get_contents("$cleanDir/$file")), "scanner: $what is not a loader");
    $cases[] = ["clean $file", $vpath, "$cleanDir/$file", false];
}

// Round 4: the one exempt quoted shape, and the own-template exemption with
// what does NOT get through it (Shakaal R3-1, R3-2).
$P = '/home/acct/public_html/wp-content/plugins/acme/acme.php';
t_eq(false, shd_php($P, '<?php function k(){ $key = get_site_option(\'k\'); $p = ABSPATH . \'wp-config.php\'; $rule = "define(\'K_KEY\', \'" . $key . "\');\\n"; $c = file_get_contents($p); $c = substr_replace($c, $rule, 6, 0); file_put_contents($p, $c, LOCK_EX); }'),
     'a stored key in a define() line written into wp-config.php is data (the one exempt quoted shape: Really Simple Security)');
t_eq(true, shd_php($P, '<?php function k(){ $key = get_site_option(\'k\'); $rule = "define(\'K_KEY\', \'" . $key . "\');\\n"; file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/k.php\', "<?php\\n" . $rule); }'),
     'the same define() line written into a mu-plugin is a loader: the exemption is wp-config.php only');
t_eq(true, shd_php($P, '<?php function k(){ $key = get_site_option(\'k\'); $p = ABSPATH . \'wp-config.php\'; $rule = "define(\'K_KEY\', \'" . $key . "\'); $k = \'" . $key . "\';\\n"; $c = file_get_contents($p); $c = substr_replace($c, $rule, 6, 0); file_put_contents($p, $c); }'),
     'a define() line plus a second quoted splice into wp-config.php is not the exempt shape');
t_eq(false, shd_php($P, '<?php function b(){ $t = file_get_contents(dirname(__FILE__) . \'/advanced-cache.php\'); $t = str_replace(\'X_TTL\', get_option(\'x_ttl\'), $t); return file_put_contents(WP_CONTENT_DIR . \'/advanced-cache.php\', $t); }'),
     'a plugin\'s own template with a setting str_replace()d in, written as a drop-in, is not a loader (Hyper Cache)');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/advanced-cache.php\'); $t = str_replace(\'X_TTL\', base64_decode(get_option(\'x_ttl\')), $t); return file_put_contents(WP_CONTENT_DIR . \'/advanced-cache.php\', $t); }'),
     'the same template filled with a DECODED stored value is a loader');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/stub.txt\'); $t = get_option(\'x_p\'); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $t); }'),
     'a template variable then overwritten by a stored value is not the template any more');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/stub.txt\'); $t .= get_option(\'x_p\'); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $t); }'),
     'a stored value appended to a template (.=) is not a settings fill');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/stub.txt\'); $t = str_replace(\'X\', \'y\', $t); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $t . get_option(\'x_p\')); }'),
     'a stored value concatenated onto the template at the write is not the template');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__FILE__); $t = str_replace(\'X\', get_option(\'x_p\'), $t); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $t); }'),
     'the file\'s own source (__FILE__) is not a template: that is r05, re-writing itself');

// Round 5: in-place rewrites (WP Time Capsule, R4-1) and the narrowed template
// exemption (R4-2).
$P = '/home/acct/public_html/wp-content/plugins/acme/acme.php';
t_eq(false, shd_php($P, '<?php class S { function r(){ $this->dir = get_option(\'st_dir\'); $path = $this->dir . \'index.php\'; $c = file_get_contents($path); $c = preg_replace(\'/x/\', \'y\', $c); file_put_contents($path, $c); } }'),
     'a file read from a stored path and rewritten in place is that file\'s content, not the stored value (WP Time Capsule)');
t_eq(true, shd_php($P, '<?php function d(){ $u = get_option(\'dl_url\'); $c = file_get_contents($u); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $c); }'),
     'content fetched from a stored address and written to a DIFFERENT .php file is still a loader');
t_eq(true, shd_php($P, '<?php function r(){ $path = get_option(\'st_dir\') . \'index.php\'; $c = file_get_contents($path); $c .= get_option(\'st_code\'); file_put_contents($path, $c); }'),
     'an in-place rewrite that splices a stored value into the file is still a loader (r06\'s shape)');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/advanced-cache.php\'); $t = str_replace(\'X_TTL\', get_option(\'x_ttl\'), $t); file_put_contents(WP_CONTENT_DIR . \'/mu-plugins/x.php\', $t); }'),
     'the Hyper Cache fill aimed anywhere but advanced-cache.php is a loader');
t_eq(true, shd_php($P, '<?php function b(){ $t = file_get_contents(__DIR__ . \'/../../uploads/a.txt\'); $t = str_replace(\'X\', get_option(\'x_p\'), $t); file_put_contents(WP_CONTENT_DIR . \'/advanced-cache.php\', $t); }'),
     'a \'template\' reached with \'..\' out of the plugin is not the plugin\'s own');
t_eq(true, shd_php($P, '<?php function b(){ $m = get_option(\'x_map\'); $t = file_get_contents(__DIR__ . \'/advanced-cache.php\'); $t = str_replace(array_keys($m), array_values($m), $t); file_put_contents(WP_CONTENT_DIR . \'/advanced-cache.php\', $t); }'),
     'a fill whose search argument comes from a stored map is not a settings fill');

$P = '/home/acct/public_html/wp-content/plugins/acme/acme.php';
t_ok(!shd_php($P, '<?php $on = get_option("acme_on"); $x = base64_decode($_POST["f"]); file_put_contents("/tmp/u", $x);'),
     'an upload decoded and written, next to an unrelated setting read, is not a loader (the Elementor shape)');
t_ok(!shd_php($P, '<?php $t = get_option("acme_t"); ?><input value="<?php echo esc_attr($t); ?>"><?php fwrite($fh, "log line\n");'),
     "a template full of value=\"<?php is not a loader (the WooCommerce settings shape)");
t_ok(!shd_php($P, '<?php $content .= get_option("admin_email"); $content = acme_tmpl("mail.php"); file_put_contents($htaccess, $content);'),
     'a stored value written to .htaccess is not a PHP loader: ".php" in the data is not a .php target (the Wordfence shape)');
t_ok(!shd_php($P, '<?php $path = get_option("acme_dir") . "/out.php"; file_put_contents($path, base64_decode($_POST["d"]));'),
     'a configured TARGET path is not a stored payload: only the data argument carries one');
t_ok(shd_php($P, '<?php $c = get_option("acme"); file_put_contents($p, "<?php " . $c);'),
     'but a stored value written after a "<?php" prefix is one');
t_ok(shd_php($P, '<?php $c["k"] = get_transient("acme"); file_put_contents($p, base64_decode($c["k"]));'),
     'and an array element carries the stored value as well as a plain variable does');

// ── Failure behaviour ──────────────────────────────────────────────────────

$weird = [
    'binary'        => substr(str_repeat(hash('sha256', 'binary', true), 2048), 0, 65536),
    'no semicolons' => '<?php get_option(1) file_put_contents(' . str_repeat('$a=$b', 40000),
    'truncated'     => '<?php $x = get_option("a"); file_put_contents(',
    'not utf-8'     => "<?php \$x = get_option(\"\xff\xfe\"); fwrite(\$h, \xc3\x28 \$x);",
];
foreach ($weird as $k => $c) {
    $r = null;
    t_no_throw(function () use ($c, &$r) { $r = Heuristics::evaluate('/home/acct/public_html/wp-content/db.php', $c); },
               "a $k file does not throw out of the scanner");
    if ($hasFlow) {
        $f = Heuristics::storedPayloadToFile($c);
        t_eq(PREG_NO_ERROR, preg_last_error(), "a $k file does not hit a PCRE limit in the flow check");
        t_ok($f === false, "a $k file is not a loader");
    }
}

$rule = ['name' => 'x', 'severity' => 'critical', 'all' => ['/a/'], 'flow' => 'no_such_flow'];
t_ok(!Heuristics::matches($rule, '/x.php', 'a'),
     'a rule naming an unknown flow check does not fire — a check that never ran is not a match');

// ── 3. Both engines, same answer ───────────────────────────────────────────

$python = null;
foreach ([$repo . '/python/python.exe', $repo . '/python/python', 'python3', 'python'] as $cand) {
    if (strpos($cand, '/') !== false) {
        if (is_file($cand)) { $python = $cand; break; }
    } else {
        $o = []; $rc = 1;
        @exec(escapeshellarg($cand) . ' --version 2>&1', $o, $rc);
        if ($rc === 0) { $python = $cand; break; }
    }
}
t_ok($python !== null, 'a Python interpreter is available to run the monitor — without it parity is unchecked');

if ($python !== null) {
    $list = "$tmp/cases.json";
    file_put_contents($list, json_encode(array_map(fn($c) => [$c[1], $c[2]], $cases)));
    $o = []; $rc = 1;
    exec(escapeshellarg($python) . ' ' . escapeshellarg($repo . '/tests/tools/monitor_heuristic_verdicts.py')
         . ' ' . escapeshellarg($list) . ' ' . SHD . ' 2>&1', $o, $rc);
    $verdicts = json_decode(implode("\n", $o), true);
    t_ok($rc === 0 && is_array($verdicts) && count($verdicts) === count($cases),
         'the monitor gave a verdict on every case (' . count($cases) . ') — ' . ($rc === 0 ? 'ok' : implode(' ', array_slice($o, -3))));

    if (is_array($verdicts) && count($verdicts) === count($cases)) {
        $disagree = [];
        foreach ($cases as $i => [$label, $vpath, $real, $expect]) {
            $py  = ($verdicts[$i]['rule'] ?? null) !== null;
            $php = shd_php($vpath, (string)file_get_contents($real));
            if ($py !== $php) $disagree[] = "$label (php=" . (int)$php . ' py=' . (int)$py . ')';
            if ($expect) {
                t_eq([SHD, 'critical'], $verdicts[$i]['best'] ?? null,
                     "monitor: $label is quarantined as a critical self-healing loader");
            } else {
                t_ok(!$py, "monitor: $label is not quarantined as a self-healing loader");
            }
        }
        t_eq([], $disagree, 'scanner and monitor agree on self_healing_dropper for every fixture and corpus file');
    }
}

// Cleanup.
foreach ((array)glob("$tmp/*") as $f) @unlink($f);
@rmdir($tmp);
