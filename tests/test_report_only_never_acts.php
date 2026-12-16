<?php
/**
 * A rule that only reports never takes a file, in any scan.
 *
 * Production, 4.40.3, auto_quarantine on: a CLI full scan of each site folder,
 * with ClamAV, quarantined two genuine files that the offline check of all
 * sites had recorded as report only:
 *   - cPanel WP Toolkit's own mu-plugin, wp-content/mu-plugins/wp-toolkit/
 *     Login/LoginProcessor.php (WP Toolkit 6.11.8, same sha256 on 6 sites):
 *     SG.WP.auth_cookie_in_dropin, 6 quarantined, 1 reported;
 *   - WPForms' wp-content/uploads/wpforms/cache/index.php (same sha256 on 4
 *     sites): SG.WP.php_in_uploads, 4 quarantined.
 * The finding's own text said "Scans that use ClamAV only report this rule".
 *
 * The fixtures are written in the shape of those two files (the real files are
 * on customer sites and are not copied here). The scan is the one the CLI
 * starts: Scanner::runPaths() for one folder, scan type full, as
 * backend/cron/scan.php calls it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);

$site = "$sb/home/acct/public_html";
$files = [
    'wp-toolkit' => ["$site/wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php",
        "<?php\nnamespace WpToolkit\\Login;\n\nclass LoginProcessor\n{\n    public function process(\$token)\n    {\n"
        . "        \$userId = \$this->validateToken(\$token);\n        if (!\$userId) { return false; }\n"
        . "        wp_set_current_user(\$userId);\n        wp_set_auth_cookie(\$userId);\n        wp_safe_redirect(admin_url());\n        return true;\n    }\n}\n",
        'SG.WP.auth_cookie_in_dropin'],
    'wpforms' => ["$site/wp-content/uploads/wpforms/cache/index.php",
        "<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n",
        'SG.WP.php_in_uploads'],
];
foreach ($files as [$f, $c]) { @mkdir(dirname($f), 0777, true); file_put_contents($f, $c); }
// The WP Toolkit file is known by its sha256 (GenuineFiles), and the real one
// is not public: the stand-in above is pinned in a copy of the shipped list,
// as the real hash is in the shipped one. WPForms' stub is the real bytes and
// is pinned in the shipped list itself.
define('SG_WITHDRAWN_FP_FILE', $ctx['sandbox'] . '/withdrawn.json');
$list = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/withdrawn-false-positives.json'), true);
$list['auth_cookie_in_dropin'] = ['files' => [['sha256' => hash('sha256', $files['wp-toolkit'][1]), 'exempt' => 'report',
    'place' => '#/wp-content/mu-plugins/wp-toolkit/#', 'why' => "WP Toolkit's own one-click sign-in (stand-in)"]]];
file_put_contents(SG_WITHDRAWN_FP_FILE, json_encode($list));
@mkdir("$site/wp-includes", 0777, true);
file_put_contents("$site/wp-includes/version.php", "<?php\n\$wp_version = '6.4.3';\n");

Database::setSetting('auto_quarantine', '1');
Database::setSetting('auto_prevent', '1');
Database::setSetting('policy_high_action', 'delete');
Database::setSetting('policy_critical_action', 'delete');
putenv('SG_WPORG_DL=file:///nonexistent-sg'); putenv('SG_WPORG_API=file:///nonexistent-sg');

$job = function () use ($site): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(),
                                                'scan_path' => $site, 'requested_by' => '@cli']);
};
// The CLI folder scan (ClamAV where the machine has it), and the scan without
// ClamAV, which is also what the CLI scan falls back to when ClamAV or its
// signatures are missing: that is the path that took the files.
$runs = [
    'the CLI folder scan' . (Scanner::clamscanBin() !== null ? ' (ClamAV)' : ' (no ClamAV here)') => function (int $j) use ($site) { (new Scanner())->runPaths([$site], $j, 'full'); },
    'the scan without ClamAV' => function (int $j) use ($site) { (new Scanner())->runPatternScan($site, $j); },
];
foreach ($runs as $how => $run) {
    foreach ([1, 2] as $round) {
        $j = $job(); $run($j); clearstatcache();
        foreach ($files as $what => [$f, $c, $name]) {
            t_eq($c, (string) @file_get_contents($f), "$what, $how, run $round: the genuine file is where it was");
            foreach (Database::fetchAll('SELECT threat_name, status FROM threats WHERE file_path=? AND scan_job_id=?', [$f, $j]) as $r) {
                t_eq('active', $r['status'], "$what, $how, run $round: {$r['threat_name']} is left for a person, not acted on");
            }
        }
    }
}
$n = Database::fetchOne("SELECT COUNT(*) c FROM threats WHERE file_path=?", [$files['wpforms'][0]]);
t_eq(0, (int) $n['c'], 'the WPForms 404 stub is not a finding at all: its exact bytes are on the shipped list');
$n = Database::fetchOne("SELECT COUNT(*) c FROM threats WHERE file_path=? AND threat_name='SG.WP.auth_cookie_in_dropin'", [$files['wp-toolkit'][0]]);
t_ok((int) $n['c'] > 0, 'WP Toolkit\'s sign-in is still reported: a person can see it');

// What the monitor hands to the policy, and contain-active on rows from 4.40.3.
foreach ($files as $what => [$f, $c, $name]) {
    $id = (int) Database::insert('threats', ['file_path' => $f, 'threat_name' => $name, 'threat_type' => 'backdoor', 'severity' => 'critical',
                                             'status' => 'active', 'hash' => hash('sha256', $c)]);
    $r = (new Scanner())->applyThreatPolicy($f, $id, 'critical', $name);
    clearstatcache();
    t_eq($c, (string) @file_get_contents($f), "$what: a $name row from the monitor or from 4.40.3 is not acted on by the policy (got " . ($r['action'] ?? '?') . ')');
}

// The near misses: the same places with something else in them still act.
$bad = "$site/wp-content/uploads/wpforms/cache/x.php";
file_put_contents($bad, "<?php\nheader('X: 1');\n@eval(\$_POST['c']);\n");
// A web shell sample: Windows Defender blocks reading it the moment it is
// written ("Invalid argument"), 16 Dec. Not a pass here; the Docker step runs it.
if (@file_get_contents($bad) === false) { echo "NEEDS-LINUX this host's antivirus blocks the web shell sample: run in the Docker step\n"; exit(0); }
$h = Heuristics::evaluate($bad, (string) file_get_contents($bad));
t_eq('php_in_uploads', $h['name'] ?? null, 'a file in the same folder that runs what it is sent is still php_in_uploads');
t_ok(empty($h['report_only']), 'and it still acts');
$mu = "$site/wp-content/mu-plugins/evil-login.php";
file_put_contents($mu, $files['wp-toolkit'][1]);
$h = Heuristics::evaluate($mu, $files['wp-toolkit'][1]);
t_ok(($h['name'] ?? null) === 'auth_cookie_in_dropin' && empty($h['report_only']), 'the same code as a mu-plugin elsewhere still acts');

require_once __DIR__ . '/engines.php';
$m = t_monitor($ctx, [[$files['wpforms'][0], $files['wpforms'][1]], [$bad, (string) file_get_contents($bad)]]);
if (($m[0][0] ?? null) !== 'not opened') {
    t_eq([null, null], $m[0] ?? null, 'the monitor finds nothing in the WPForms stub');
    t_eq('php_in_uploads', $m[1][0] ?? null, 'and still finds the file beside it that runs what it is sent');
}

// ── Every rule marked report only, through the policy every path uses ──────
// The scan, contain-active, apply-policy and the monitor (through
// apply-policy) all end in Scanner::applyThreatPolicy(). A report-only name
// must stop there whatever engine recorded it, also as '.recurring'.
$probe = "$site/wp-content/plugins/probe/p.php";
@mkdir(dirname($probe), 0777, true);
$names = array_values(array_unique(Heuristics::reportOnlyRules()));
$moved = [];
foreach ($names as $n) {
    foreach (['', '.recurring'] as $suf) {
        file_put_contents($probe, "<?php\n// probe $n\n");
        $id = (int) Database::insert('threats', ['file_path' => $probe, 'threat_name' => "SG.WP.$n$suf", 'threat_type' => 'backdoor',
                                                 'severity' => 'critical', 'status' => 'active', 'hash' => hash_file('sha256', $probe)]);
        (new Scanner())->applyThreatPolicy($probe, $id, 'critical', "SG.WP.$n$suf");
        clearstatcache();
        if (!is_file($probe)) { $moved[] = "$n$suf"; }
    }
}
t_eq([], $moved, 'no rule of the ' . count($names) . ' marked report only is acted on by the policy, as found or as .recurring');
$mon = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
$py = null;
foreach ([$ctx['repo'] . '/python/python.exe', 'python3'] as $cand) { $o = []; $rc = 1; @exec(escapeshellarg($cand) . ' -c "import sys" 2>&1', $o, $rc); if ($rc === 0) { $py = $cand; break; } }
if ($py !== null) {
    $pf = $ctx['sandbox'] . '/sets.py';
    file_put_contents($pf, "import re, sys\ns = open(sys.argv[1], encoding='utf-8').read()\nn = set()\n"
        . "for m in re.findall(r'^(?:REPORT_ONLY|REVIEW_ONLY|PREVENT_REPORT) = \\{([^}]*)\\}', s, re.M):\n    n.update(re.findall(r\"'(\\w+)'\", m))\n"
        . "print(','.join(sorted(n)))\n");
    $o = []; @exec(escapeshellarg($py) . ' ' . escapeshellarg($pf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py') . ' 2>&1', $o);
    $have = array_filter(explode(',', (string) ($o[0] ?? '')));
    t_eq([], array_values(array_diff($names, $have)), 'the monitor holds back every rule the scanner marks report only');
}
