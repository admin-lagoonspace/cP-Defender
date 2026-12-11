<?php
/**
 * The December 10 reinfection rules (SERV-45 R1), one fixture each, through
 * Heuristics::evaluate() as the scanner calls it and through the ClamAV walk's
 * rule set ($kitOnly), with the near-misses that must NOT fire.
 *
 * The day after a December 2026 compromise was cleaned by hand the attacker
 * came back through files the clean-up had missed: an ALFA shell under
 * .well-known, a fake "WP Super Cache" plugin (connects.php), hidden
 * fifteen-digit PHP mailers in site roots, droppers in br<hex>/x<hex> folders
 * under wp-content and wp-includes, a link injector in mu-plugins
 * (pbn-oto.php, 937 bytes), wp-conffg.php beside wp-config.php, and 1,511
 * copies of a lock .htaccess denying `php|suspected|php7|php8` and allowing
 * `.*`. ServerScrub found the lock .htaccess nowhere, because SERV-39's rule
 * also required an allow of ^(index.php)$, and none of the rest at all.
 *
 * The attacker also used edit.php, my-sites.php, link-parse-opml.php and
 * admin.php as names. Those are real WordPress file names, so no rule here is
 * a name rule on its own; the last block pins that.
 *
 * Fixtures are inert: they carry the identifiers and call shapes the rules
 * look for and do nothing (no request value flows anywhere).
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Prevent.php';

$R = str_replace('\\', '/', $ctx['sandbox']) . '/prules/home/acct/public_html';
$put = function (string $rel, string $content) use ($R): string {
    @mkdir(dirname($R . '/' . $rel), 0777, true);
    file_put_contents($R . '/' . $rel, $content);
    return $R . '/' . $rel;
};
$ev = function (string $path, bool $kitOnly = false): ?array {
    Heuristics::resetKitCache();
    return Heuristics::evaluate($path, (string) file_get_contents($path), $kitOnly);
};
// A WordPress root, for 1.10.
$put('wp-load.php', "<?php\n// wp-load\n");
@mkdir($R . '/wp-includes', 0777, true);

$INERT_SHELL_CALLS = "<?php\n// INERT TEST FIXTURE: call shapes only, nothing reaches them\nif (0) {\n"
    . "  \$a = \$_POST['a']; shell_exec(''); move_uploaded_file('', ''); scandir('.');\n"
    . "  php_uname(); unlink('');\n}\n";

$auto = [
    'alfa_web_shell'        => ['.well-known/ioxi-o.php', "<?php\n// INERT\n\$GLOBALS['__ALFA_SHELL_CODE'] = '';\n"],
    'file_manager_shell'    => ['link-parse-opml.php', $INERT_SHELL_CALLS],
    'fake_plugin_dropper'   => ['wp-content/plugins/supercache-x/connects.php',
                                "<?php\n/*\nPlugin Name: WP Super Cache\nPlugin URI: https://github.com/m3fd/c332d\n*/\n"],
    'hidden_numeric_mailer' => ['.664672294637998.php', "<?php\n// INERT\nif (0) { mail(\$_GET['to'], 's', 'b'); }\n"],
    'hex_dropper_dir'       => ['wp-content/brcb8e0a/index.php', t_inert_payload('br<hex> dropper')],
    'mu_link_injector'      => ['wp-content/mu-plugins/pbn-oto.php',
                                "<?php\n// INERT\nadd_action('wp_footer', function () { echo '<a href=\"https://example.invalid/\" "
                                . "style=\"display:none\">x</a>'; });\n"],
];
foreach ($auto as $rule => [$rel, $c]) {
    $p = $put($rel, $c);
    $h = $ev($p);
    t_eq($rule, $h['name'] ?? null, "$rule fires on its December shape ($rel)");
    t_ok(empty($h['report_only']), "$rule acts: it is not report-only");
    t_eq($rule, $ev($p, true)['name'] ?? null, "$rule also fires in the ClamAV walk's rule set (R1.9)");
    t_ok(Prevent::isIndicator('SG.WP.' . $rule), "$rule is a SERV-45 indicator, so auto_prevent contains it");
}
// The other places they were found.
t_eq('hex_dropper_dir', $ev($put('wp-includes/br99dd1b/index.php', t_inert_payload('in wp-includes')))['name'] ?? null,
     'br<hex> under wp-includes is the same dropper (the IR log has wp-includes/br99dd1b)');
t_eq('hex_dropper_dir', $ev($put('wp-content/x3cba73/a.php', t_inert_payload('x<hex>')))['name'] ?? null,
     'x<hex> is the same dropper (the IR log has wp-content/x3cba73)');
t_eq('fake_plugin_dropper', $ev($put('wp-content/plugins/connects/connects.php',
     "<?php\n/*\nPlugin Name: WP Super Cache\n*/\n"))['name'] ?? null,
     'connects.php calling itself WP Super Cache outside wp-super-cache/ is the fake plugin');

$report = [
    'hidden_numeric_php' => ['.376742535802814.php', t_inert_payload('numeric name, no mail')],
    'hex_dir_php'        => ['wp-content/fa8d21/index.php', t_inert_payload('bare hex folder')],
    'wp_root_typosquat'  => ['wp-conffg.php', t_inert_payload('typosquat beside wp-config')],
];
foreach ($report as $rule => [$rel, $c]) {
    $h = $ev($put($rel, $c));
    t_eq($rule, $h['name'] ?? null, "$rule is found ($rel)");
    t_ok(!empty($h['report_only']), "$rule is report-only: the name or folder alone is not proof (R1.4, 1.5b, 1.10)");
    t_ok(!Prevent::isIndicator('SG.WP.' . $rule), "and $rule is never contained automatically");
}
t_eq('wp_root_typosquat', $ev($put('wper.php', t_inert_payload('wper')))['name'] ?? null,
     'wper.php, the other name from the IR log, is reported too');

// ── Must NOT fire ────────────────────────────────────────────────────────────
$none = [
    'wp-content/plugins/wp-super-cache/connects.php' => "<?php\n/*\nPlugin Name: WP Super Cache\n*/\n",
    'wp-content/facade/index.php'                     => t_inert_payload('a real word made of hex letters'),
    'wp-content/plugins/brabcde/x.php'                => t_inert_payload('br<hex> as a plugin slug is not wp-content/br<hex>/'),
    'wp-content/mu-plugins/host-cache.php'            => "<?php\nadd_action('init', function () { wp_cache_flush(); });\n",
    'wp-login.php'                                    => t_inert_payload('a real core root file'),
    'wp-content/plugins/wp-file-manager/lib/php/connector.php' => $INERT_SHELL_CALLS,
    'edit.php'                                        => t_inert_payload('a real WordPress name'),
    'my-sites.php'                                    => t_inert_payload('a real WordPress name'),
    'admin.php'                                       => t_inert_payload('a real WordPress name'),
    '.12345.php'                                      => t_inert_payload('too few digits for the mailer name'),
];
foreach ($none as $rel => $c) {
    $h = $ev($put($rel, $c));
    $n = $h['name'] ?? '';
    t_ok(!in_array($n, array_merge(Heuristics::PREVENT_RULES, Heuristics::PREVENT_REPORT), true),
         "no SERV-45 rule fires on $rel (got " . ($n === '' ? 'nothing' : $n) . ')');
}

// ── 1.7 the lock .htaccess ──────────────────────────────────────────────────
$LOCK = "<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
      . "<FilesMatch \".*\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n"
      . "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n</IfModule>\nOptions -Indexes\n";
t_eq('lock_htaccess', Heuristics::kitHtaccess($LOCK),
     'the December 10 lock (allow .* rather than index.php only) is now lock_htaccess: SERV-39 missed all 1,511 copies');
t_ok(Heuristics::lockHtaccessWhole($LOCK), 'and it is the lock and nothing else, so it may be moved (R1.7a)');
t_ok(Heuristics::lockHtaccessWhole("# lock\n" . str_replace('php7|php8|', '', $LOCK)),
     'without php7/php8 and with a comment: still the whole lock');
$SERV39 = "<FilesMatch \".(py|exe|php|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
        . "<FilesMatch \"^(index.php)$\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n";
t_eq('lock_htaccess', Heuristics::kitHtaccess($SERV39), 'the October form SERV-39 was written for still matches');
foreach ([
    'WordPress rules'     => $LOCK . "# BEGIN WordPress\nRewriteRule . /index.php [L]\n# END WordPress\n",
    'Directory Privacy'   => $LOCK . "AuthType Basic\nAuthName \"x\"\nAuthUserFile \"/home/a/.htpasswds/x\"\nRequire valid-user\n",
    'a cache plugin'      => $LOCK . "<IfModule mod_expires.c>\nExpiresActive On\n</IfModule>\n",
    'a PHP handler'       => $LOCK . "AddHandler application/x-httpd-ea-php81 .php\n",
] as $what => $mixed) {
    t_eq('lock_htaccess', Heuristics::kitHtaccess($mixed), "a lock inside a file that also holds $what is still found");
    t_ok(!Heuristics::lockHtaccessWhole($mixed), "but with $what in it the file is not the whole lock: it stays, flagged");
}
t_eq(null, Heuristics::kitHtaccess("<FilesMatch \"\\.(?i:php)$\">\nRequire all denied\n</FilesMatch>\n"),
     'a security plugin\'s "no PHP in uploads" is not a lock: it has no "suspected"');
t_eq(null, Heuristics::kitHtaccess("AuthType Basic\nAuthName \"Restricted\"\nRequire valid-user\n"),
     'cPanel Directory Privacy\'s wp-admin/.htaccess is not found at all');

// ── 1.1 extensionless files: exact hash only ───────────────────────────────
t_ok(Heuristics::exactOnlyName('/home/a/public_html/wp-content/uploads/payload', 120),
     'an extensionless file up to 1 MiB is read for the exact hash (the December list has some)');
t_ok(!Heuristics::exactOnlyName('/home/a/public_html/wp-content/uploads/payload', 2 * 1048576),
     'but never above 1 MiB');
t_ok(!Heuristics::exactOnlyName('/home/a/public_html/README.md', 120), 'a name with an extension is not');
t_ok(!Heuristics::shouldInspect('/home/a/public_html/wp-content/uploads/payload', 120),
     'but the rules never read it: an ordinary extensionless file is still skipped by the pattern engine');
t_ok(strpos(t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php'), 'getPhpFiles', 'php'),
            'Heuristics::shouldInspect($p, $sz) || Heuristics::exactOnlyName($p, $sz)') !== false,
     'the scanner\'s walk admits it for the exact hash, so a December fingerprint without an extension is found');

// ── indicators: names as the engines write them ──────────────────────────────
t_eq('exact_hash', Prevent::indicatorRule('SG.Learned.exact.web-shell-kit-2026-12b'), 'a December 10 fingerprint is an indicator');
t_eq('exact_hash', Prevent::indicatorRule('SG.Learned.exact.web-shell-kit-2026-12'), 'so is a SERV-39 kit fingerprint (16 of the 142 are SERV-39\'s; the spec said 11)');
t_eq(null, Prevent::indicatorRule('SG.Learned.exact.operator-confirmed'), 'a fingerprint this server learned is not: it was never screened');
t_eq('lock_htaccess', Prevent::indicatorRule('SG.WP.lock_htaccess.recurring'), 'the monitor\'s ".recurring" name is the same indicator');
t_eq(null, Prevent::indicatorRule('SG.WP.kit_htaccess'), 'the kit\'s grant .htaccess stays with HtaccessGuard, as SERV-39 left it');
t_ok(Prevent::massExempt('SG.Learned.exact.web-shell-kit-2026-12b') && Prevent::massExempt('SG.WP.lock_htaccess'),
     'screened exact hashes and the lock .htaccess are outside the 499 bound (R1.12)');
t_ok(!Prevent::massExempt('SG.WP.hex_dropper_dir'), 'every other SERV-45 rule stays under it');
