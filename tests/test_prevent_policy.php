<?php
/**
 * "Stop reinfection automatically" contains the December indicators (SERV-45
 * R0, R1.7a, R1.12), through a real scan.
 *
 * The production server runs auto_quarantine = 0 and policy_high_action =
 * delete, the shipped defaults. With those, nothing the December 10
 * reinfection dropped would have been contained automatically; and had
 * auto-quarantine been switched on, every critical and high finding would
 * have been DELETED with no copy. So the defaults here are exactly those, and
 * every Auto fixture must end up quarantined (a restorable copy, kept 30
 * days), never deleted, with one prevent_actions row each. Report-only cases
 * stay on disk with a finding. The lock .htaccess, 1,511 copies on the day,
 * is moved only when it is the lock and nothing else and never from a
 * document root. 600 copies of a screened fingerprint are all contained (the
 * 499 bound held two-thirds of the lock files back otherwise); 600 of a shape
 * rule are held from the 500th, as SERV-39 decided.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/Prevent.php';

// It took 3 minutes, and looked hung: its plugin fixtures are written a moment
// before the scan, so the scan took them for plugins being unpacked and waited
// the full 120 seconds for each to settle (SERV-77, 4.40.3). That wait has
// its own test (test_serv77_unpacked_late); here a fixture is judged at once.
OfficialChecksums::$wait = ['quiet' => 0, 'max' => 0, 'plugin' => 0];
// A hang fails instead of stalling the gate. pcntl_alarm also counts sleep() on
// Linux, where set_time_limit() does not.
set_time_limit(120);
if (function_exists('pcntl_alarm')) {
    pcntl_async_signals(true);
    pcntl_signal(SIGALRM, function () { fwrite(STDERR, "FAIL test_prevent_policy took over 120 s: something waits or hangs\n"); exit(1); });
    pcntl_alarm(120);
}

$SHELL = t_inert_payload('a December 10 file, represented by its hash in a test seed') . str_repeat("// pad\n", 500);
define('SG_LEARNED_FILE', $ctx['sandbox'] . '/learned/learned-signatures.json');
define('SG_LEARNED_SEED', $ctx['sandbox'] . '/learned/seed.json');
@mkdir($ctx['sandbox'] . '/learned', 0777, true);
$seed   = json_decode((string) file_get_contents($repo . '/backend/data/learned-seed.json'), true);
$seed[] = ['kind' => 'exact', 'value' => hash('sha256', $SHELL), 'from' => 'web-shell-kit-2026-12b',
           'source_sha256' => hash('sha256', $SHELL),
           'example' => 'a web shell or dropper removed from a production cPanel server, December 2026',
           'learned_at' => '2026-12-10'];
$EXTLESS = "INERT extensionless payload stand-in\n" . str_repeat('x', 300);
$seed[] = ['kind' => 'exact', 'value' => hash('sha256', $EXTLESS), 'from' => 'web-shell-kit-2026-12b',
           'source_sha256' => hash('sha256', $EXTLESS), 'example' => 'test', 'learned_at' => '2026-12-10'];
file_put_contents(SG_LEARNED_SEED, json_encode($seed));

$R = str_replace('\\', '/', $ctx['sandbox']) . '/pphome';
$put = function (string $rel, string $content) use ($R): string {
    @mkdir(dirname($R . '/' . $rel), 0777, true);
    file_put_contents($R . '/' . $rel, $content);
    return $R . '/' . $rel;
};
$job = function (string $path): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running',
                                                'started_at' => time(), 'scan_path' => $path]);
};
$row = function (int $job, string $path): array {
    return Database::fetchOne('SELECT * FROM threats WHERE scan_job_id=? AND file_path=? ORDER BY id DESC LIMIT 1',
                              [$job, $path]) ?: [];
};
$acts = function (string $path): array {
    return Database::fetchAll('SELECT * FROM prevent_actions WHERE path=? ORDER BY id', [$path]);
};

t_eq('1', Database::setting('auto_prevent'), 'auto_prevent is on after install AND upgrade: no earlier version had the row (Open question 1)');
Database::setSetting('auto_quarantine', '0');
Database::setSetting('policy_high_action', 'delete');
Database::setSetting('quarantine_retention_days', '7');
$sc = new Scanner();

$LOCK = "<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
      . "<FilesMatch \".*\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\nOptions -Indexes\n";
$W = 'acct/public_html';
$put("$W/wp-load.php", "<?php\n");
@mkdir("$R/$W/wp-includes", 0777, true);

// ── 1. Auto fixtures, auto_quarantine OFF, policy_high_action = delete ──────
$auto = [
    'alfa'    => $put("$W/.well-known/ioxi-o.php", "<?php\n// INERT\n\$GLOBALS['__ALFA_SHELL_CODE'] = '';\n"),
    'plugin'  => $put("$W/wp-content/plugins/connects/connects.php", "<?php\n/*\nPlugin Name: WP Super Cache\nPlugin URI: https://github.com/m3fd/c332d\n*/\n"),
    'mailer'  => $put("$W/.664672294637998.php", "<?php\n// INERT\nif (0) { mail(\$_GET['to'], 's', 'b'); }\n"),
    'hexdir'  => $put("$W/wp-content/brcb8e0a/index.php", t_inert_payload('dropper')),
    'mu'      => $put("$W/wp-content/mu-plugins/pbn-oto.php", "<?php\n// INERT\nadd_action('wp_footer', function () { echo '<a href=\"https://example.invalid/\" style=\"display:none\">x</a>'; });\n"),
    'hash'    => $put("$W/wp-conffg.php", $SHELL),
    'extless' => $put("$W/wp-content/uploads/2026/12/blob", $EXTLESS),
    'lock_wc' => $put("$W/wp-content/.htaccess", $LOCK),
    'lock_im' => $put("$W/images/.htaccess", $LOCK),
    'lock_i1' => $put("$W/wp-includes/js/.htaccess", $LOCK),
    'lock_i2' => $put("$W/wp-includes/css/.htaccess", $LOCK),
    'lock_i3' => $put("$W/wp-includes/fonts/.htaccess", $LOCK),
    // A fingerprinted shell saved under the name .htaccess, below the docroot.
    // SERV-39 left this in place (a learned match is not a whole-file {MD5});
    // with auto_prevent on, an exact kit hash is the whole file, so it goes.
    'hash_ht' => $put("$W/assets/y/.htaccess", $SHELL),
    // SERV-46 .htaccess handling REVERSED R1.7a here: a site root runs PHP, so
    // a lock there that is the lock and nothing else is the attack and goes.
    // It used to be left in place; see test_htaccess_handling.php.
    'docroot' => $put("$W/.htaccess", $LOCK),
];
$bytes = [];
foreach ($auto as $k => $p) { $bytes[$k] = file_get_contents($p); @chmod($p, 0640); }
$report = [
    'numname' => $put("$W/.376742535802814.php", t_inert_payload('numeric name, no mail')),
    'bare'    => $put("$W/wp-content/fa8d21/index.php", t_inert_payload('bare hex')),
    'typo'    => $put("$W/wper.php", t_inert_payload('typosquat, content clean')),
    'mixed'   => $put("$W/wp-content/uploads/.htaccess", $LOCK . "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n"),
];
$priv = $put("$W/wp-admin/.htaccess", "AuthType Basic\nAuthName \"Restricted\"\nAuthUserFile \"/home/acct/.htpasswds/public_html/wp-admin/passwd\"\nRequire valid-user\n");
$privHash = hash_file('sha256', $priv);

$j = $job("$R/acct");
$sc->runPaths(["$R/acct"], $j, 'full');

foreach ($auto as $k => $p) {
    $r = $row($j, $p);
    t_ok(!file_exists($p), "$k: the file is gone from the site with auto_quarantine OFF (R0.2)");
    t_eq('quarantined', $r['status'] ?? null, "$k: it was QUARANTINED, not deleted, with policy_high_action = delete (R0.3)");
    t_ok(is_file((string) ($r['quarantine_path'] ?? '')), "$k: the quarantined copy is on disk");
    $exp = (int) ($r['quarantine_expires_at'] ?? 0);
    t_ok($exp === 0 || $exp - (int) $r['quarantined_at'] >= 30 * 86400,
         "$k: kept at least 30 days although retention is 7 (R0.4)");
    $a = $acts($p);
    t_eq(1, count(array_filter($a, function ($x) { return $x['status'] === 'done' && $x['action'] === 'quarantined'; })),
         "$k: exactly one prevent_actions row says it was quarantined (R0.6)");
}

// Restore puts back the original bytes and mode (Acceptance 3).
$r = $row($j, $auto['hexdir']);
$a = $acts($auto['hexdir']);
$u = Prevent::undo((int) end($a)['id'], 'test');
t_ok(!empty($u['success']), 'the panel\'s Undo restores a quarantined file: ' . ($u['error'] ?? ''));
t_eq($bytes['hexdir'], @file_get_contents($auto['hexdir']), 'with the original bytes');
if (DIRECTORY_SEPARATOR === '/') {
    t_eq(0640, @fileperms($auto['hexdir']) & 0777, 'and the original mode');
}
t_ok(!empty(Database::fetchOne('SELECT reverted_at FROM prevent_actions WHERE id=?', [(int) end($a)['id']])['reverted_at']),
     'and the action is marked undone, so it cannot be undone twice');

foreach ($report as $k => $p) {
    t_ok(is_file($p), "$k: a report-only case is left in place (Acceptance 4)");
    t_ok(!empty($row($j, $p)), "$k: with a finding");
}
t_ok(strpos((string) ($row($j, $report['mixed'])['action_taken'] ?? ''), 'not the lock') !== false,
     'the lock inside a WordPress .htaccess says why it stayed: it also holds rules that are not the lock\'s');
t_eq([], $row($j, $priv), 'wp-admin/.htaccess with AuthType Basic produces no finding at all');
t_eq($privHash, hash_file('sha256', $priv), 'and is untouched');

// ── 2. Switch off: findings, and nothing changed (Acceptance 8) ──────────────
Database::setSetting('auto_prevent', '0');
$off = $put('acct2/public_html/wp-content/br00aa11/index.php', t_inert_payload('dropper, prevent off'));
$offLock = $put('acct2/public_html/wp-content/.htaccess', $LOCK);
$j2 = $job("$R/acct2");
$sc->runPaths(["$R/acct2"], $j2, 'full');
t_ok(is_file($off) && is_file($offLock), 'with auto_prevent off and auto_quarantine off, nothing moves');
t_eq('SG.WP.hex_dropper_dir', $row($j2, $off)['threat_name'] ?? null, 'but the finding is recorded');
t_eq('report', $acts($off)[0]['status'] ?? null, 'and the report row says reported, not done');

// Off does not do LESS than before SERV-45: auto_quarantine on still acts.
Database::setSetting('auto_quarantine', '1');
Database::setSetting('policy_high_action', 'quarantine');
$j2b = $job("$R/acct2");
$sc->runPaths(["$R/acct2"], $j2b, 'full');
t_ok(!file_exists($off), 'off + auto_quarantine on: the ordinary policy still contains it, as it did before SERV-45');
Database::setSetting('auto_quarantine', '0');
Database::setSetting('policy_high_action', 'delete');

// ── 3. Settings that cannot be confirmed: no action ─────────────────────────
Database::query("DELETE FROM settings WHERE key='auto_prevent'");
$unk = $put('acct3/public_html/wp-content/br00bb22/index.php', t_inert_payload('dropper, setting unreadable'));
$j3 = $job("$R/acct3");
$sc->runPaths(["$R/acct3"], $j3, 'full');
t_ok(is_file($unk), 'with no auto_prevent value to confirm, nothing is changed (failure behaviour: never act on an unconfirmed default)');
t_eq('skipped', $acts($unk)[0]['status'] ?? null, 'and that is recorded as skipped, with the reason');
Database::setSetting('auto_prevent', '1');

// ── 4. The store is short of space: refused, recorded as failed ─────────────
putenv('SG_PREVENT_MIN_FREE=' . PHP_INT_MAX);
$full = $put('acct4/public_html/wp-content/br00cc33/index.php', t_inert_payload('dropper, disk full'));
$j4 = $job("$R/acct4");
$sc->runPaths(["$R/acct4"], $j4, 'full');
putenv('SG_PREVENT_MIN_FREE');
t_ok(is_file($full), 'below the free-space floor nothing is written to quarantine, so the file stays');
$fa = $acts($full)[0] ?? [];
t_eq('failed', $fa['status'] ?? null, 'and the row says FAILED, never done');
t_contains((string) ($fa['detail'] ?? ''), 'GB', 'with the free-space reason');

// ── 5. The mass bound (R1.12) ────────────────────────────────────────────────
for ($i = 0; $i < 600; $i++) {
    $put(sprintf('acct5/public_html/s%03d/wp-content/.htaccess', $i), $LOCK);
    $put(sprintf('acct5/public_html/s%03d/ws.php', $i), $SHELL);
    $put(sprintf('acct6/public_html/s%03d/wp-content/br00dd%02x/index.php', $i, $i % 256), t_inert_payload('shape ' . $i));
}
$j5 = $job("$R/acct5");
$sc->runPaths(["$R/acct5"], $j5, 'full');
$c = function (int $job, string $name, string $status): int {
    return (int) Database::fetchOne('SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND threat_name=? AND status=?',
                                    [$job, $name, $status])['c'];
};
t_eq(600, $c($j5, 'SG.WP.lock_htaccess', 'quarantined'), 'all 600 whole-file lock .htaccess are quarantined: none held by the 499 bound');
t_eq(600, $c($j5, 'SG.Learned.exact.web-shell-kit-2026-12b', 'quarantined'), 'all 600 copies of a screened fingerprint are quarantined');
$j6 = $job("$R/acct6");
$sc->runPaths(["$R/acct6"], $j6, 'full');
$q6 = $c($j6, 'SG.WP.hex_dropper_dir', 'quarantined');
t_ok($q6 >= 499 && $q6 < 600, "a 600-file burst of a shape rule is held from the 500th, as SERV-39 decided (quarantined $q6)");
t_ok((int) Database::fetchOne("SELECT COUNT(*) AS c FROM prevent_actions WHERE rule='hex_dropper_dir' AND status='skipped' AND detail LIKE 'mass detection bound%'")['c'] > 0,
     'and the held ones are listed as skipped by the bound, for the morning report');

// ── 6. The ClamAV walk finds them too (R1.9) ────────────────────────────────
$kc = new ReflectionMethod(Scanner::class, 'kitCheck');
if (PHP_VERSION_ID < 80100) { $kc->setAccessible(true); }
Database::setSetting('auto_prevent', '0');
$j7 = $job("$R/acct7");
foreach ([
    'alfa_web_shell'  => $put('acct7/public_html/.well-known/a.php', "<?php\n\$GLOBALS['__ALFA_SHELL_CODE'] = '';\n"),
    'hex_dropper_dir' => $put('acct7/public_html/wp-content/br0123ab/a.php', t_inert_payload('clam path')),
    'lock_htaccess'   => $put('acct7/public_html/wp-content/.htaccess', $LOCK),
    'SG.Learned.exact.web-shell-kit-2026-12b' => $put('acct7/public_html/wp-content/uploads/blob2', $EXTLESS),
    'hidden_numeric_php' => $put('acct7/public_html/.123456789012345.php', t_inert_payload('clam path report')),
] as $want => $p) {
    t_eq($want, $kc->invoke($sc, $p, $j7)['name'] ?? null, "the ClamAV walk's kitCheck finds $want, with no second walk");
}
Database::setSetting('auto_prevent', '1');

// Structural: the policy branch is before the bound, and never deletes.
$body = t_fn_body((string) file_get_contents($repo . '/backend/lib/Scanner.php'), 'applyPreventPolicy', 'php');
t_ok(strpos($body, 'deleteInfected') === false, 'applyPreventPolicy has no path to deleteInfected: a SERV-45 indicator is never deleted');
