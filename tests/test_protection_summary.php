<?php
/**
 * Never green while a layer is unverified; counters count outcomes (panel review 19 Dec 2026).
 *
 * H1: the dashboard said "Protected" in green while the live monitor was
 * stopped, the WAF had no engine, no firewall was found and the virus
 * definitions had never been updated: "Protected" meant only that the last
 * scan left nothing open. protection/summary now gives one row per layer and
 * protected = true only when every layer is verified ok.
 *
 * H3: "Threats stopped" was COUNT(*) of every threat (open and not-malware
 * included: 4 "stopped" where 3 were quarantined), "Web attacks blocked" every
 * WAF event (400 "blocked" on a server with no WAF engine, new installs log
 * only), "Connections blocked" every saved block with no firewall to enforce
 * it, and a count that failed was a clean 0.
 *
 * H4/H5: the firewall page said "10 active rules" under "CSF not found";
 * scanner blocking said On with no WAF engine.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/ProtectionSummary.php';
require_once $repo . '/backend/lib/Auth.php';
// routeOverview() counts outdated sites through WPComponents (SERV-123, 4.43.0); api/index.php requires it at the top.
require_once $repo . '/backend/lib/WPComponents.php';
$now = 1766160000;

$good = [
    'monitor'     => ['running' => true, 'last_activity_age' => 120],
    'waf'         => ['not_available' => '', 'modsecurity_installed' => true, 'rules_loaded' => true, 'include_present' => true, 'mode' => 'on'],
    'firewall'    => ['backend' => 'csf', 'csf' => ['installed' => true, 'running' => true], 'enforcement' => ['state' => 'live', 'qualified' => false], 'rule_count' => 12],
    'definitions' => ['found' => true, 'updated_at' => $now - 7200],
    'scan'        => ['protection' => ['state' => 'clean', 'title' => 'The last scan finished and nothing is open.']],
    'mail'        => ['exim' => true, 'enabled' => true, 'log_readable' => true, 'last_read_at' => $now - 300],
];
$s = ProtectionSummary::judge($good, $now);
t_ok($s['protected'], 'every layer verified: protected');
t_eq(6, count($s['layers']), 'one row per layer: monitor, WAF, firewall, definitions, scanner, mail');
t_eq(['monitor', 'waf', 'firewall', 'scanner', 'scanner', 'mailguard'], array_column($s['layers'], 'page'), 'each row names the page that explains it');
t_contains($s['layers'][2]['reason'], '12 addresses', 'the firewall row gives the rule count');

// ── THE RULE: any one layer unverified, never green ─────────────────────────
foreach (array_keys(ProtectionSummary::LAYERS) as $k) {
    $f = $good; $f[$k] = ['error' => 'database is locked'];
    $s = ProtectionSummary::judge($f, $now);
    $row = array_values(array_filter($s['layers'], function ($l) use ($k) { return $l['key'] === $k; }))[0];
    t_ok(!$s['protected'] && $row['state'] === 'unknown', "$k could not be checked: unknown, and never protected");
    $f = $good; unset($f[$k]);
    t_ok(!ProtectionSummary::judge($f, $now)['protected'], "$k not reported at all: never protected");
}

// ── The server of 19 Dec ────────────────────────────────────────────────────
$review = [
    'monitor'     => ['running' => false],
    'waf'         => ['not_available' => 'Apache is not installed', 'modsecurity_installed' => false],
    'firewall'    => ['backend' => 'none'],
    'definitions' => ['found' => false, 'updated_at' => null],
    'scan'        => ['protection' => ['state' => 'clean', 'title' => 'nothing open']],
    'mail'        => ['exim' => true, 'enabled' => true, 'log_readable' => false, 'last_read_at' => null],
];
$s = ProtectionSummary::judge($review, $now);
t_ok(!$s['protected'], 'THE REVIEWED SERVER: the scan left nothing open, and it is not "protected"');
t_eq(['off', 'off', 'off', 'off', 'ok', 'off'], array_column($s['layers'], 'state'), 'monitor, WAF, firewall, definitions and mail (no readable Exim log) are off, each named');
t_contains($s['layers'][1]['reason'], 'Apache is not installed', 'the WAF row says why it is not running');
t_eq('off', $s['state'], 'and the overall state is the worst layer');

// ── Each partial state is amber, not green ──────────────────────────────────
$cases = [
    'WAF watching only'      => ['waf', ['mode' => 'detectiononly'] + $good['waf'], 'warn'],
    'WAF config not loaded'  => ['waf', ['include_present' => false] + $good['waf'], 'off'],
    'WAF mode unreadable'    => ['waf', ['mode' => 'unknown'] + $good['waf'], 'unknown'],
    'CSF TESTING'            => ['firewall', ['enforcement' => ['state' => 'testing', 'qualified' => true, 'label' => 'not enforced: CSF is in TESTING mode']] + $good['firewall'], 'warn'],
    'lfd never probed'       => ['firewall', ['csf' => ['installed' => true, 'running' => null]] + $good['firewall'], 'unknown'],
    'nftables not set up'    => ['firewall', ['backend' => 'nftables', 'initialised' => false], 'warn'],
    'monitor silent 2 h'     => ['monitor', ['running' => true, 'last_activity_age' => 7200], 'warn'],
    'monitor never reported' => ['monitor', ['running' => true, 'last_activity_age' => null], 'warn'],
    'definitions 5 days old' => ['definitions', ['found' => true, 'updated_at' => $now - 5 * 86400], 'warn'],
    'open threats'           => ['scan', ['protection' => ['state' => 'threat', 'text' => '2 threats open']], 'warn'],
    'scan incomplete'        => ['scan', ['protection' => ['state' => 'partial', 'text' => 'Last scan incomplete']], 'warn'],
    'never scanned'          => ['scan', ['protection' => ['state' => 'never']], 'off'],
    'mail watch off'         => ['mail', ['enabled' => false] + ['exim' => true, 'log_readable' => true, 'last_read_at' => $now], 'off'],
    'Exim log never read'    => ['mail', ['exim' => true, 'enabled' => true, 'log_readable' => true, 'last_read_at' => null], 'warn'],
    'Exim log read 5 h ago'  => ['mail', ['exim' => true, 'enabled' => true, 'log_readable' => true, 'last_read_at' => $now - 18000], 'warn'],
];
foreach ($cases as $what => [$k, $v, $want]) {
    $f = $good; $f[$k] = $v;
    $s = ProtectionSummary::judge($f, $now);
    $row = array_values(array_filter($s['layers'], function ($l) use ($k) { return $l['key'] === $k; }))[0];
    t_ok(!$s['protected'] && $row['state'] === $want, "$what: $want, not protected (" . $row['reason'] . ')');
}

// A server with no Exim: the mail row is shown and does not count either way.
$f = $good; $f['mail'] = ['exim' => false];
$s = ProtectionSummary::judge($f, $now);
t_ok($s['protected'] && $s['layers'][5]['applies'] === false, 'no Exim at all: mail does not apply, and does not hold "protected" back');
$f['monitor'] = ['running' => false];
t_ok(!ProtectionSummary::judge($f, $now)['protected'], 'but every other layer still must be verified');

// facts() on a machine with nothing installed still answers, and is not green.
$live = ProtectionSummary::get();
t_ok(!$live['protected'], 'on a bare test machine the live summary is not "protected": ' . json_encode(array_column($live['layers'], 'state')));

// ── Counters: outcomes only, null on error (H3) ─────────────────────────────
$api = (string) file_get_contents($repo . '/backend/api/index.php');
eval('?>' . "<?php\n" . t_fn_body($api, 'routeOverview', 'php'));
$db = Database::get();
foreach (['threats', 'waf_events', 'blocked_ips'] as $t) { $db->exec("DELETE FROM $t"); }
$t0 = time() - 3600;
foreach (['active', 'not_malware', 'quarantined', 'quarantined', 'quarantined', 'deleted', 'restored'] as $i => $st) {
    Database::query("INSERT INTO threats (file_path, threat_name, status, detected_at) VALUES (?, 'SG.test', ?, ?)", ["/home/a/f$i.php", $st, $t0]);
}
foreach (['block', 'log', 'log', 'unknown'] as $i => $a) {
    Database::query("INSERT INTO waf_events (ip_address, action, timestamp) VALUES ('198.51.100.1', ?, ?)", [$a, $t0]);
}
Database::query("INSERT INTO blocked_ips (ip_address, blocked_at) VALUES ('198.51.100.2', ?)", [$t0]);
$r = routeOverview('stats', 'GET', ['days' => 30], ['role' => 'admin', 'username' => 'admin']);
$card = array_column($r['data']['cards'], null, 'key');
t_eq(4, $card['threats']['value'], 'threats stopped: 3 quarantined + 1 deleted, not the open, not-malware or restored ones');
t_eq(1, $card['waf']['value'], 'web attacks blocked: the one block, not the logged or unknown events');
t_eq(3, $card['waf']['logged'], 'and the rest are given as logged');
$enf = Firewall::enforcing();
if ($enf['enforced']) {
    echo "NOTE this machine has an enforcing firewall; the not-enforced case needs a host without one\n";
} else {
    t_eq(null, $card['blocked']['value'], 'no firewall enforcing: "connections blocked" is not a count of saved blocks (' . $enf['reason'] . ')');
    t_eq(1, $card['blocked']['saved'], 'the saved block is given as saved');
    t_ok($card['blocked']['enforced'] === false && $card['blocked']['qualifier'] !== '', 'with the reason it is not enforced');
}
$db->exec('ALTER TABLE waf_events RENAME TO waf_events_gone');
$r = routeOverview('stats', 'GET', ['days' => 30], ['role' => 'admin', 'username' => 'admin']);
$db->exec('ALTER TABLE waf_events_gone RENAME TO waf_events');
t_eq(null, array_column($r['data']['cards'], null, 'key')['waf']['value'], 'a count that cannot be taken is null, not a clean 0');

$js = (string) file_get_contents($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'fmtNum'), "'\\u2014'", 'and the panel shows it as a dash, not 0');
// "N of N OK" counts what the server counts: a layer that does not apply
// (mail, no Exim) is shown as such and not counted, or "6 of 6 OK" would sit
// beside a row reading "Not protecting".
$rp = t_fn_body($js, 'renderProtection');
t_contains($rp, 'const counted = protCounted(layers);', 'the dashboard badge counts only layers that apply');
t_contains($rp, "bad.length + ' of ' + counted.length", 'in both the all-OK and the needs-attention text');
t_contains(t_fn_body($js, 'protCounted'), 'l.applies !== false', 'as the server does');
t_contains($js, "na: 'Does not apply'", 'and the row says it does not apply');

// ── Never-ran modules, updates, mail status, threat order (panel review) ─────
$db->exec("DELETE FROM settings WHERE key IN ('cms_last_scan_at','mg_last_read_at')");
$db->exec('DELETE FROM file_integrity');
$r = routeOverview('stats', 'GET', ['days' => 30], ['role' => 'admin', 'username' => 'admin']);
// The row was renamed by SERV-123 (4.43.0): it counts sites with outdated core, plugins or themes.
$OA = 'Outdated applications (sites: core, plugins or themes)';
$rows = array_column($r['data']['summary'], null, 'label');
t_ok($rows[$OA]['checked'] === false && $rows[$OA]['value'] === null, 'application discovery never ran: not checked, no 0');
t_ok($rows['Changed system files']['checked'] === false && $rows['Changed system files']['value'] === null, 'no integrity baseline: not checked, no 0');
t_ok($rows['Files in quarantine']['checked'] === true && $rows['Files in quarantine']['value'] === 3, 'quarantine is always a reading');
Database::setSetting('cms_last_scan_at', (string) time());
$r = routeOverview('stats', 'GET', ['days' => 30], ['role' => 'admin', 'username' => 'admin']);
t_ok(array_column($r['data']['summary'], null, 'label')[$OA]['checked'] === true, 'once discovery ran, it is a reading');
require_once $repo . '/backend/lib/Updater.php';
$db->exec("DELETE FROM settings WHERE key LIKE 'update_%'");
$u = Updater::status();
t_ok($u['checked_at'] > 0 || $u['next_action'] === null, 'updates never checked: next_action is null, not a promise (' . json_encode($u['next_action']) . ')');
$mg = MailGuard::status();
t_ok(array_key_exists('log_readable', $mg) && array_key_exists('last_read_at', $mg) && $mg['last_read_at'] === null, 'mailguard/status says whether the log is readable and that it was never read');
$api2 = t_fn_body($api, 'routeScanner', 'php');
t_contains($api2, "(\$q['order'] ?? '') === 'severity'", 'threat paging can order by severity on the server');
foreach (['low', 'critical', 'medium', 'high'] as $i => $sev) {
    Database::query("INSERT INTO threats (file_path, threat_name, status, severity, detected_at) VALUES (?, 'SG.sev', 'active', ?, ?)", ["/home/a/s$i.php", $sev, time() - $i]);
}
$order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, detected_at DESC, id DESC";
t_contains($api2, $order, 'worst first');
t_eq(['critical', 'high', 'medium', 'low'], array_column(Database::fetchAll("SELECT severity FROM threats WHERE threat_name='SG.sev' ORDER BY $order"), 'severity'), 'and that order is critical, high, medium, low');
require_once $repo . '/backend/lib/WAF.php';
t_ok(!in_array('', WAF::auditLogCandidates(), true) && count(WAF::auditLogCandidates()) > 0, 'the WAF banner never lists an empty path ("Looked in: .")');
Database::setSetting('waf_audit_log_override', '   ');
t_ok(!in_array('', array_map('trim', WAF::auditLogCandidates()), true), 'not even with a blank override');
$db->exec("DELETE FROM settings WHERE key='waf_audit_log_override'");

// ── Firewall and WAF data agree (H4/H5) ─────────────────────────────────────
$fw = (new Firewall())->getStats();
t_ok(array_key_exists('saved_only', $fw) && $fw['saved_only'] === !$fw['enforced']['enforced'], 'firewall stats say whether the rules are saved only or enforced');
$e = WAFInstaller::engineState(['not_available' => '', 'modsecurity_installed' => false]);
t_ok(!$e['running'], 'with no engine, WAF features that need it are not running');
t_contains(t_fn_body($api, 'routeWAF', 'php'), "'effective' => \$e['running']", 'scanner blocking says whether it is in effect');
