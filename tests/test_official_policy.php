<?php
/**
 * SERV-46 retest R1: a finding on wordpress.org's own file is never acted on
 * and never learned from, whichever engine made it.
 *
 * In docker, 12 official plugin zips were copied into 3 accounts with
 * auto_quarantine on. The live monitor, which could not yet check
 * wordpress.org's checksums, raised 8 findings per copy. 5 official files
 * were deleted and 3 quarantined: CF7 stripe/api.php, copy-delete-posts
 * handler.php, kivicare AuthController.php, two in wp-travel-engine, and
 * long_b64 in AIOSEO, cookie-law-info and WooCommerce. Each critical one was
 * also fingerprinted, so the next scan of another copy reported
 * SG.Learned.exact.SG.WP.* on files the checksum list clears.
 *
 * The policy the monitor hands its findings to now checks the file against
 * the list itself. Shipped incident hashes still act on any file.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/OfficialChecksums.php';
require_once $repo . '/backend/lib/Scanner.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
define('SG_LEARNED_FILE', $sb . '/op-learned.json');
putenv('SG_WPORG_DL=file://' . $sb . '/op-dl');
putenv('SG_PLUGIN_SUMS_CACHE=' . $sb . '/op-sums');

$BODY = t_inert_payload('an official plugin file a heuristic misreads');
$plug = $sb . '/ophome/acct/public_html/wp-content/plugins/demo-off';
@mkdir($plug . '/post', 0777, true);
file_put_contents($plug . '/demo-off.php', "<?php\n/*\nPlugin Name: Demo Off\nVersion: 1.6.0\n*/\n");
$file = $plug . '/post/handler.php';
file_put_contents($file, $BODY);
@mkdir($sb . '/op-dl/plugin-checksums/demo-off', 0777, true);
file_put_contents($sb . '/op-dl/plugin-checksums/demo-off/1.6.0.json', json_encode(['plugin' => 'demo-off', 'version' => '1.6.0',
    'files' => ['post/handler.php' => ['md5' => md5($BODY), 'sha256' => hash('sha256', $BODY)]]]));

Database::setSetting('auto_quarantine', '1');
Database::setSetting('policy_high_action', 'delete');
OfficialChecksums::reset();

// As the monitor records it: a critical heuristic finding, then apply-policy.
$tid = (int) ThreatStore::record(['scan_job_id' => null, 'file_path' => $file, 'threat_name' => 'SG.WP.self_healing_dropper',
    'threat_type' => 'backdoor', 'severity' => 'critical', 'hash' => hash('sha256', $BODY), 'size' => strlen($BODY),
    'status' => 'active', 'cpanel_user' => 'acct']);
t_ok($tid > 0, 'the monitor-shaped finding was recorded');
$r = (new Scanner())->applyThreatPolicy($file, $tid, 'critical', 'SG.WP.self_healing_dropper', 0);
t_eq('none', $r['action'] ?? null, 'the policy does nothing to a file byte-identical to wordpress.org, with policy_high_action = delete');
t_eq($BODY, @file_get_contents($file), 'the official file is still there, unchanged');
t_eq([], Database::fetchOne('SELECT * FROM threats WHERE id=?', [$tid]) ?: [],
     'and the finding is withdrawn: the scan would never have written it');
$learned = is_file(SG_LEARNED_FILE) ? (string) file_get_contents(SG_LEARNED_FILE) : '';
t_ok(strpos($learned, hash('sha256', $BODY)) === false,
     'nothing was learned from it, so the next copy is not reported as SG.Learned.exact.SG.WP.*');

// One byte different: no longer official, the ordinary policy acts.
file_put_contents($file, $BODY . ' ');
$tid2 = (int) ThreatStore::record(['scan_job_id' => null, 'file_path' => $file, 'threat_name' => 'SG.WP.self_healing_dropper',
    'threat_type' => 'backdoor', 'severity' => 'critical', 'hash' => hash('sha256', $BODY . ' '), 'size' => strlen($BODY) + 1,
    'status' => 'active', 'cpanel_user' => 'acct']);
$r2 = (new Scanner())->applyThreatPolicy($file, $tid2, 'critical', 'SG.WP.self_healing_dropper', 0);
t_ok(($r2['action'] ?? '') !== 'none', 'a modified copy of the official file is still acted on (got ' . ($r2['action'] ?? '?') . ')');

// Which fingerprints may stand against an official file.
t_eq(null, Scanner::officialFingerprint(['name' => 'SG.Learned.exact.SG.WP.self_healing_dropper']),
     'a fingerprint learned from this server\'s own heuristic finding does not');
t_eq('SG.Learned.exact.web-shell-kit-2026-12b',
     Scanner::officialFingerprint(['name' => 'SG.Learned.exact.web-shell-kit-2026-12b'])['name'] ?? null,
     'a shipped incident hash does');
