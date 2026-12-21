<?php
/**
 * A product's own file is known by its exact bytes, never by its folder or shape.
 *
 * 4.40.3 quarantined two genuine files on production: WP Toolkit's mu-plugin
 * wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php (6 sites,
 * auth_cookie_in_dropin) and WPForms' uploads/wpforms/cache/index.php (4 sites,
 * php_in_uploads). The first hot-fix (0ce964b) excused them by folder and by
 * shape. Shakaal (findings/2026-12-15-hotfix-4.40.4-shakaal.md) showed:
 *   - BLOCKER: 4.40.3 had learned an exact and a variant fingerprint of the
 *     WP Toolkit file. After the upgrade SG.Learned.exact.SG.WP.auth_cookie_in_dropin
 *     still quarantined it, with and without ClamAV, on a site never acted on
 *     and on the copy the operator had just restored; restore, scan, gone again.
 *   - the "404 stub" shape let three upload shells through that 4.40.3 took
 *     (`header(`...`)`, `http_response_code(include(...))`, `header(assert(...))`);
 *   - the folder let a login back door under mu-plugins/wp-toolkit/ be only
 *     reported, where 4.40.3 quarantined it.
 *
 * Now: the shipped list (backend/data/withdrawn-false-positives.json) pins each
 * file by sha256 and place. The bytes, at that place, are excused for that
 * rule; learned fingerprints never match them and are never taken from them;
 * the upgrade forgets what was learned from them; and anything else in those
 * folders is judged as 4.40.3 judged it.
 *
 * The WPForms fixture is byte for byte what wpforms_create_index_php_file()
 * writes (wpforms-lite 1.9.7.3 and 2.0.5.3); its sha256 is the 76e7cd67... seen
 * on production. The WP Toolkit file is not public and no copy is here: a
 * stand-in of its shape is pinned in a test list, so this tests the mechanism,
 * and the real hash must be added to the shipped list before it covers prod.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
define('SG_LEARNED_FILE', $ctx['sandbox'] . '/learned/learned-signatures.json');
define('SG_LEARNED_SEED', $ctx['sandbox'] . '/learned/no-seed.json');
define('SG_WITHDRAWN_FP_FILE', $ctx['sandbox'] . '/learned/withdrawn.json');
require_once $ctx['repo'] . '/backend/lib/RuleWithdrawal.php';
require_once $ctx['repo'] . '/backend/lib/QuarantineRestore.php';
@mkdir(dirname(SG_LEARNED_FILE), 0777, true);
$sb = str_replace('\\', '/', $ctx['sandbox']);

$wpforms = "<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n";
$wptk = "<?php\nnamespace WpToolkit\\Login;\n\nclass LoginProcessor\n{\n    public function process(\$token)\n    {\n"
      . "        \$userId = \$this->validateToken(\$token);\n        if (!\$userId) { return false; }\n"
      . "        wp_set_current_user(\$userId);\n        wp_set_auth_cookie(\$userId);\n        wp_safe_redirect(admin_url());\n        return true;\n    }\n}\n";
$WPF_SHA = '76e7cd6781911a19d14c02f36b30ef35ebf891c9bcff7bdce70b366f66d06c6f';

// ── The shipped list ────────────────────────────────────────────────────────
$shipped = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/withdrawn-false-positives.json'), true);
t_eq($WPF_SHA, hash('sha256', $wpforms), 'the fixture is the stub WPForms writes, the sha256 seen on four production sites');
$pin = null;
foreach ((array) ($shipped['php_in_uploads']['files'] ?? []) as $e) { if (($e['sha256'] ?? '') === $WPF_SHA) { $pin = $e; } }
t_ok($pin !== null, 'the shipped list pins the WPForms stub by sha256, so a real server recognises it');
t_eq('none', $pin['exempt'] ?? null, 'and says it is not a finding at all');
t_ok(($pin['place'] ?? '') !== '' && preg_match($pin['place'], '/home/a/public_html/wp-content/uploads/wpforms/cache/index.php') === 1,
     'and pins it to the place WPForms writes it');

$TK_SHA = 'fe1c3cf80701fc1d5ff341d3325a36e1717307ecd90ae01fb7dff45b213425ca';   // production, the same on six sites
$tk = null;
foreach ((array) ($shipped['auth_cookie_in_dropin']['files'] ?? []) as $e) { if (($e['sha256'] ?? '') === $TK_SHA) { $tk = $e; } }
t_ok($tk !== null, "the shipped list pins WP Toolkit's LoginProcessor.php by the sha256 found on production");
t_eq('report', $tk['exempt'] ?? null, 'and says it is reported and left, not hidden: it signs people in');
t_ok(($tk['place'] ?? '') !== '' && preg_match($tk['place'], '/home/a/public_html/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php') === 1
     && preg_match($tk['place'], '/home/a/public_html/wp-content/mu-plugins/wp-toolkit/Login/Auth.php') !== 1,
     'and pins it to its own file name in its own folder, nothing beside it');
require_once $ctx['repo'] . '/backend/lib/GenuineFiles.php';
file_put_contents(SG_WITHDRAWN_FP_FILE, json_encode($shipped)); clearstatcache();
t_ok(GenuineFiles::forRule('SG.Learned.exact.SG.WP.auth_cookie_in_dropin', '/home/a/public_html/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php', $TK_SHA) !== null,
     "4.40.3's learned name on those bytes at that place is excused");
t_ok(GenuineFiles::known($TK_SHA), 'and learned fingerprints never match those bytes, wherever they lie');

// The test list: the shipped one plus the WP Toolkit stand-in.
$list = $shipped;
$list['auth_cookie_in_dropin']['files'][] = [
    'product' => 'WP Toolkit (stand-in)', 'path' => 'mu-plugins/wp-toolkit/Login/LoginProcessor.php',
    'sha256' => hash('sha256', $wptk), 'exempt' => 'report', 'place' => '#/wp-content/mu-plugins/wp-toolkit/#',
    'why' => "WP Toolkit's own one-click sign-in"];
$writeList = function (array $l) { file_put_contents(SG_WITHDRAWN_FP_FILE, json_encode($l, JSON_PRETTY_PRINT)); clearstatcache(); };

$sites = [];
$mk = function (string $acct) use ($sb, &$sites): string {
    $s = "$sb/home/$acct/public_html";
    @mkdir("$s/wp-includes", 0777, true);
    file_put_contents("$s/wp-includes/version.php", "<?php\n\$wp_version = '6.4.3';\n");
    return $sites[] = $s;
};
$put = function (string $f, string $c) { @mkdir(dirname($f), 0777, true); file_put_contents($f, $c); clearstatcache(); };
Database::setSetting('auto_quarantine', '1');
Database::setSetting('auto_prevent', '1');
Database::setSetting('policy_high_action', 'quarantine');
Database::setSetting('policy_critical_action', 'quarantine');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');
$job = function (string $site): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(),
                                                'scan_path' => $site, 'requested_by' => '@cli']);
};
$scans = [
    'the CLI folder scan' => function (string $s) use ($job) { (new Scanner())->runPaths([$s], $job($s), 'full'); },
    'the scan without ClamAV' => function (string $s) use ($job) { (new Scanner())->runPatternScan($s, $job($s)); },
];
$learnedFrom = function (string $c): int {
    $n = 0;
    foreach (LearnedSignatures::all() as $r) { if (empty($r['seed']) && ($r['source_sha256'] ?? '') === hash('sha256', $c)) { $n++; } }
    return $n;
};

// ── 1. The blocker: what 4.40.3 learned from the WP Toolkit file ───────────
// 4.40.3 had no list entry for it: learn as it did, then ship the list.
$writeList($shipped);
$seedAt = "$sb/home/old/public_html/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php";
$put($seedAt, $wptk);
LearnedSignatures::learn($seedAt, 'SG.WP.auth_cookie_in_dropin');
t_ok($learnedFrom($wptk) >= 2, 'set-up: 4.40.3 learned an exact and a variant fingerprint of the WP Toolkit file');
$writeList($list);
t_eq(null, LearnedSignatures::match($wptk), 'a learned fingerprint never matches a listed product file, so no engine reports it as learned');
t_eq(null, LearnedSignatures::matchExact($wptk), 'nor as an exact learned match (php.ini, .htaccess and official paths use this one)');

foreach ($scans as $how => $scan) {
    $s = $mk('tk' . count($sites));
    $f = "$s/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php";
    $put($f, $wptk);
    foreach ([1, 2] as $round) {
        $scan($s); clearstatcache();
        t_eq($wptk, (string) @file_get_contents($f), "$how, run $round, after upgrading from 4.40.3: the genuine WP Toolkit file is where it was");
    }
    $acted = Database::fetchAll("SELECT threat_name, status FROM threats WHERE file_path=? AND status<>'active'", [$f]);
    t_eq([], $acted, "$how: no finding on it, learned or not, was acted on");
    $r = Database::fetchOne("SELECT COUNT(*) c FROM threats WHERE file_path=? AND threat_name='SG.WP.auth_cookie_in_dropin'", [$f]);
    t_ok((int) $r['c'] > 0, "$how: it is still reported, for a person to read");
}
// Rows 4.40.3 wrote, as contain-active and apply-policy see them.
$s = $mk('tkrow');
$f = "$s/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php";
$put($f, $wptk);
foreach (['SG.Learned.exact.SG.WP.auth_cookie_in_dropin', 'SG.Learned.variant.SG.WP.auth_cookie_in_dropin', 'SG.WP.auth_cookie_in_dropin.recurring'] as $n) {
    $id = (int) Database::insert('threats', ['file_path' => $f, 'threat_name' => $n, 'threat_type' => 'backdoor', 'severity' => 'critical',
                                             'status' => 'active', 'hash' => hash('sha256', $wptk)]);
    $r = (new Scanner())->applyThreatPolicy($f, $id, 'critical', $n);
    clearstatcache();
    t_eq($wptk, (string) @file_get_contents($f), "a $n row from 4.40.3 does not take the genuine file (got " . ($r['action'] ?? '?') . ')');
}

// The upgrade forgets what was learned from listed files.
$w = RuleWithdrawal::run('auth_cookie_in_dropin');
t_ok((int) $w['learned']['forgotten_rows'] >= 2, 'the upgrade step forgets the fingerprints 4.40.3 learned from the WP Toolkit file');
t_eq(0, $learnedFrom($wptk), 'none of them is left');
t_eq([], LearnedSignatures::learn($seedAt, 'SG.WP.auth_cookie_in_dropin'), 'and a listed file is never learned from again, whatever acts on it');
$inst = (string) file_get_contents($ctx['repo'] . '/install.sh');
$at = strpos($inst, "_sg_withdraw_learned() {");
$body = $at === false ? '' : substr($inst, $at, strpos($inst, "\n}\n", $at) - $at);
foreach (['php_in_uploads', 'auth_cookie_in_dropin'] as $rule) {
    t_ok(strpos($body, $rule) !== false, "install.sh runs the withdrawal for $rule at every install and upgrade, before contain-active");
}

// ── 2. The bytes are excused only for that rule, only at that place ───────
$elsewhere = "$sb/home/x/public_html/wp-content/mu-plugins/evil-login.php";
$put($elsewhere, $wptk);
$h = Heuristics::evaluate($elsewhere, $wptk);
t_ok(($h['name'] ?? null) === 'auth_cookie_in_dropin' && empty($h['report_only']), 'the same bytes as a mu-plugin anywhere else still act');
$tweak = str_replace('wp_safe_redirect(admin_url());', 'wp_safe_redirect(admin_url()); // x', $wptk);
$h = Heuristics::evaluate("$sb/home/x/public_html/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php", $tweak);
t_ok(($h['name'] ?? null) === 'auth_cookie_in_dropin' && empty($h['report_only']), 'one changed byte in its own folder: not the product file, it acts');

// ── 3. Shakaal's login back door in the WP Toolkit folder ─────────────────
$door = "<?php if (isset(\$_GET['wptk']) && \$_GET['wptk']==='s3cr3t') { wp_set_current_user(1); wp_set_auth_cookie(1); wp_redirect(admin_url()); exit; }\n";
foreach ($scans as $how => $scan) {
    $s = $mk('door' . count($sites));
    $f = "$s/wp-content/mu-plugins/wp-toolkit/Login/Auth.php";
    $put($f, $door);
    $scan($s); clearstatcache();
    $r = Database::fetchOne("SELECT COUNT(*) c FROM threats WHERE file_path=? AND threat_name LIKE 'SG.WP.auth_cookie_in_dropin%'", [$f]);
    t_ok((int) $r['c'] > 0, "$how: a login back door under mu-plugins/wp-toolkit/ is found");
    // As 4.40.3: taken wherever the rule acts. The ClamAV walk reports every
    // rule outside CLAM_ACTING, this one included, at any path (4.40.3 too).
    if ($how === 'the scan without ClamAV' || Scanner::clamscanBin() === null) {
        t_ok(!is_file($f), "$how: and it is taken, as 4.40.3 took it (the folder excuses nothing)");
    }
}
$h = Heuristics::evaluate("$sb/home/y/public_html/wp-content/mu-plugins/wp-toolkit/Login/Auth.php", $door, true);
t_ok($h !== null && in_array($h['name'], Heuristics::CLAM_ACTING, true) ? empty($h['report_only']) : $h !== null,
     'with ClamAV it is still found (acting as far as the ClamAV walk lets any rule act)');

// ── 4. WPForms: the stub, and Shakaal's shells in its place ───────────────
foreach ($scans as $how => $scan) {
    $s = $mk('wpf' . count($sites));
    $f = "$s/wp-content/uploads/wpforms/cache/index.php";
    $put($f, $wpforms);
    $scan($s); clearstatcache();
    t_eq($wpforms, (string) @file_get_contents($f), "$how: WPForms' stub is where it was");
    $r = Database::fetchOne('SELECT COUNT(*) c FROM threats WHERE file_path=?', [$f]);
    t_eq(0, (int) $r['c'], "$how: and it is not a finding at all");
}
$shells = [
    'header() of a backtick command' => "<?php header(`{\$_GET['c']}`); exit;\n",
    'http_response_code() of an include' => "<?php http_response_code(include(\$_FILES['f']['tmp_name']));\n",
    'header() of assert()' => "<?php header(assert(\$_REQUEST['c']));\n",
    'header() of system()' => "<?php header(system(\$_GET['c']));\n",
    'header() of a variable function' => "<?php header(\$_GET['a'](\$_GET['b']));\n",
    'the stub with a line added' => $wpforms . "eval(\$_POST['c']);\n",
];
// Web-shell stand-ins are written to disk only on Linux. Windows keeps the
// stub check below, which needs no shell.
if (t_hostile_skip('web shells at WPForms\' cache index.php')) { $shells = []; }
$mcases = [];
foreach ($shells as $what => $c) {
    $s = $mk('sh' . count($sites));
    $f = "$s/wp-content/uploads/wpforms/cache/index.php";
    $put($f, $c);
    $h = Heuristics::evaluate($f, $c);
    t_ok($h !== null && empty($h['report_only']), "$what at WPForms' index.php: found and acting (got " . ($h['name'] ?? 'nothing') . (!empty($h['report_only']) ? ', report only' : '') . ')');
    (new Scanner())->runPatternScan($s, $job($s)); clearstatcache();
    t_ok(!is_file($f), "$what: the scan without ClamAV takes it, as 4.40.3 did");
    $mcases[] = [$f, $c];
}
$mcases[] = ["$sb/home/m/public_html/wp-content/uploads/wpforms/cache/index.php", $wpforms];
require_once __DIR__ . '/engines.php';
$m = t_monitor($ctx, $mcases);
if (($m[0][0] ?? null) !== 'not opened') {
    $i = 0;
    foreach ($shells as $what => $c) {
        t_ok(($m[$i][0] ?? null) !== null, "$what: the monitor finds it too (4.40.3: php_in_uploads)");
        $i++;
    }
    t_eq([null, null], $m[$i] ?? null, "the monitor finds nothing in WPForms' stub");
}

// ── 5. An operator restore: not malware, never re-learned, never re-taken ─
$s = $mk('rest');
$f = "$s/wp-content/mu-plugins/sso-login.php";   // a genuine file the list does not know
$own = "<?php\n// Site sign-on\nadd_action('init', function () {\n    if (!empty(\$_GET['sso']) && (\$u = my_sso_check(\$_GET['sso']))) {\n"
     . "        wp_set_current_user(\$u); wp_set_auth_cookie(\$u); wp_safe_redirect(admin_url()); exit;\n    }\n});\n";
$put($f, $own);
(new Scanner())->runPatternScan($s, $job($s)); clearstatcache();
t_ok(!is_file($f), 'set-up: the scan takes the unlisted file');
t_ok($learnedFrom($own) > 0, 'set-up: and learns from it');
$q = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$f]);
$r = QuarantineRestore::run(['id' => (string) $q['id']], ['apply' => true, 'by' => 'cli:root']);
clearstatcache();
t_eq($own, (string) @file_get_contents($f), 'set-up: the restore puts it back');
t_eq(1, (int) ($r['verdicts'] ?? 0), 'an operator restore records the bytes as not malware, without being asked to');
t_eq(0, $learnedFrom($own), 'and forgets what was learned from them');
foreach ([1, 2] as $round) {
    (new Scanner())->runPatternScan($s, $job($s)); clearstatcache();
    t_eq($own, (string) @file_get_contents($f), "scan $round after the restore: the file stays");
}
t_eq(0, $learnedFrom($own), 'and nothing is learned from those bytes again');
$copy = "$sb/home/rest2/public_html/wp-content/mu-plugins/sso-login.php";
$put($copy, $own);
t_eq([], LearnedSignatures::learn($copy, 'SG.WP.auth_cookie_in_dropin'), 'not even from a copy at another path: the operator cleared these bytes');
$s2 = $mk('rest3');
$f2 = "$s2/wp-content/mu-plugins/sso-login.php";
$put($f2, $own);
$q = null;
(new Scanner())->runPatternScan($s2, $job($s2)); clearstatcache();
$q = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$f2]);
if ($q) {
    $r = QuarantineRestore::run(['id' => (string) $q['id']], ['apply' => true, 'by' => 'cli:root', 'keep_flagged' => true]);
    t_eq(0, (int) ($r['verdicts'] ?? 0), '--keep-flagged restores without a verdict, for an operator who has not decided');
} else {
    t_ok(true, 'the copy at a third path was not taken (the verdict elsewhere does not excuse it; the rule decides there)');
}
$cli = (string) file_get_contents($ctx['repo'] . '/backend/cli/serverscrub.php');
t_ok(strpos($cli, "'keep_flagged'") !== false && strpos($cli, "keep-flagged") !== false, 'the CLI restore offers --keep-flagged');

