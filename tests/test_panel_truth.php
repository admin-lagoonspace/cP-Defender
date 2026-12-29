<?php
/**
 * The panel states only what was measured (SERV-167, 168, 169, 170).
 *
 * After 4.42.1 "Web attacks blocked" counted waf_events.action = 'block'. The
 * log reader writes blocked / dropped / redirected / detected / unknown and
 * nothing has written 'block' since 4.33.0, so the card said 0 whatever the
 * WAF refused, and gave each refusal as "logged, not blocked". The test of
 * that card seeded 'block' by hand, a value the product cannot produce. Here
 * the actions come from the product's own reader.
 *
 * PHP hardening read d.critical; the API sends recommendations_by_severity,
 * so the page said 0 beside a list of open settings. Settings had four module
 * switches no code obeyed. File integrity said "system is clean" with no
 * baseline. A list that failed to load said there was nothing in it.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
foreach (['Auth', 'WAF', 'WAFInstaller', 'Scanner', 'Firewall', 'BruteForce', 'BotShield', 'HttpFlood', 'PHPHardening', 'DbRepair'] as $c) {
    require_once $repo . "/backend/lib/$c.php";
}
$api = (string) file_get_contents($repo . '/backend/api/index.php');
eval("?><?php\n" . t_fn_body($api, 'routeOverview', 'php') . "\n" . t_fn_body($api, 'routeDashboard', 'php'));
$db = Database::get();
foreach (['threats', 'waf_events', 'blocked_ips', 'security_events'] as $t) { $db->exec("DELETE FROM $t"); }
$admin = ['role' => 'admin', 'username' => 'admin', 'sub' => 'admin'];

// ── SERV-168: the words the reader writes, counted for what they mean ───────
$lines = [
    'Message: Access denied with code 403 (phase 2). Pattern match "x" at ARGS:a.'   => 1,
    'Message: Access dropped using close connection (phase 1).'                      => 1,
    'Message: Warning. Pattern match "x" at ARGS:a.'                                 => 0,
    'Message: Audit log: something with no outcome in it'                            => 0,
];
$stopped = 0; $unknown = 0;
foreach ($lines as $line => $is) {
    $a = WAF::actionFromMessage($line);
    $stopped += $is; $unknown += $a === 'unknown' ? 1 : 0;
    Database::query('INSERT INTO waf_events (ip_address, action, timestamp) VALUES (?, ?, ?)', ['198.51.100.1', $a, time() - 60]);
}
t_eq(1, $unknown, 'the seeded set holds one event with no outcome');
$r = routeOverview('stats', 'GET', ['days' => 7], $admin);
$waf = array_column($r['data']['cards'], null, 'key')['waf'];
t_eq($stopped, $waf['value'], 'requests the WAF refused are counted as blocked (it was 0 for every real refusal)');
t_eq(2, $waf['logged'], 'and only the others are given as not blocked');
t_eq(1, $waf['unknown'], 'with those of no recorded outcome given apart: not known to have been served');
t_eq($stopped, array_sum($r['data']['series']['waf']), 'the per-day bars count the same events as the card');

for ($i = 0; $i < 13; $i++) {
    Database::query("INSERT INTO security_events (type, severity, description, resolved, timestamp) VALUES ('t', 'low', 'x', 0, ?)", [time() - $i]);
}
$d = routeDashboard('stats', 'GET', [], $admin);
t_eq($stopped, array_sum(array_column($d['timeline'], 'waf_blocks')), '"WAF Blocks" in the timeline are blocks, not every logged event');
t_eq(13, $d['events_unresolved'], 'the unresolved badge counts every open event, not those among the ten newest');

$js = t_js($repo . '/frontend/js/app.js');
$charts = (string) file_get_contents($repo . '/frontend/js/charts.js');
$card = t_fn_body($js, 'ovCardNote');
t_contains($card, 'no outcome recorded', 'events with no outcome are not called "not blocked"');

// ── A failed read is not an empty list ──────────────────────────────────────
foreach (['loadThreats', 'loadWAFEvents', 'loadFirewallStages', 'loadBruteForce', 'loadBotBlocked', 'loadBotEvents', 'loadEvents',
          'loadFlaggedAttachments', 'loadTopAttackers', 'loadCMSGuard', 'loadIntegrityChanges', 'loadPHPHardening', 'loadWPScan', 'loadMailGuard'] as $fn) {
    t_contains(t_fn_body($js, $fn), 'readFailure(', "$fn(): a list that could not be read says so instead of \"none\"");
}
$mq = t_fn_body($js, 'loadMailQueue');
t_contains($mq, "mqRead ? fmtNum(d.total)", 'a mail queue that could not be read is "unknown", not 0 messages');

// ── SERV-169: nothing shown as on or blocking that is not ───────────────────
foreach (['BruteForce' => BruteForce::stats(), 'BotShield' => (new BotShield())->getStats(), 'HttpFlood' => HttpFlood::status()] as $n => $st) {
    t_eq(Firewall::enforcing()['enforced'], $st['enforced']['enforced'] ?? null, "$n says whether any firewall enforces the blocks it counts");
}
$enfOf = t_fn_body($js, 'enfOf');
t_contains($enfOf, 'e.enforced === false', 'with no firewall enforcing, the count carries the reason');
foreach (['loadBruteForce', 'loadBotShield', 'refreshDashboard'] as $fn) {
    t_contains(t_fn_body($js, $fn), 'enfOf(', "$fn() marks its blocked counts with it");
}
foreach (['firewall_enabled', 'waf_enabled', 'ip_rep_enabled'] as $k) {
    t_ok(strpos($js, "chk('set-") === false || !preg_match("/chk\\('set-[a-z]+-enabled',\\s*d\\.$k/", $js), "no switch is drawn from $k, which no module obeys");
    t_ok(strpos(t_fn_body($js, 'saveSettings'), $k) === false, "and saving settings does not write $k");
}
// Bot Shield obeys its switch since 4.42.2 (tests/test_botshield_evidence.php), so it keeps it.
t_contains($js, "botSwitch.checked = String(d.bot_shield_enabled ?? '1') !== '0'", 'the Bot Shield switch shows the stored setting: drawn on when it is off, the next save would turn it on');
t_contains(t_fn_body($js, 'renderModuleStates'), 'sw.before(slot)', 'and stays on the page, with the measured state beside it');
t_contains(t_fn_body($js, 'renderModuleStates'), "b.enabled === false ? ['badge-gray', 'Off'", 'which says Off when it is off, never Watching');
t_contains(t_fn_body($js, 'renderModuleStates'), 'loadProtection()', 'module status is the measured state, from protection/summary');
t_ok(substr_count($js, 'pr.layers.filter(') === 0, 'a layer that does not apply is not counted as needing attention');

// ── SERV-170: not checked is not zero ───────────────────────────────────────
$ph = (new PHPHardening())->getStats();
t_ok(isset($ph['recommendations_by_severity']['critical'], $ph['hardened_settings']), 'the names the PHP hardening API sends');
$pj = t_fn_body($js, 'loadPHPHardening');
t_ok(strpos($pj, 'recommendations_by_severity') !== false && strpos($pj, 'hardened_settings') !== false,
    'are the names its page reads (it read others and showed four zeros)');
t_ok(strpos($js, 'system is clean') === false, 'file integrity does not declare the system clean');
t_contains(t_fn_body($js, 'loadIntegrityChanges'), 'no baseline has been created', 'and says when there is no baseline to compare with');
t_contains(t_fn_body($js, 'loadCMSGuard'), 'd?.ever_scanned === false', 'applications: no figures before the first discovery');
t_contains(t_fn_body($js, 'refreshDashboard'), "if (neverScanned) { setText('stat-threats', '\u{2014}'); }", 'open threats: no 0 before the first finished scan');

// ── SERV-167: the axis says the value drawn at each line; unknown is a gap ──
t_eq(2, substr_count($charts, 'chartTop(Math.max('), 'timeline and bars share one axis rule of four whole steps');
t_ok(strpos($charts, 'Number(sr.values[i]) || 0') === false, 'a day that could not be counted is not drawn as 0');
t_ok(strpos($js, 'Charts.sparkline(') === false, 'no sparkline is drawn: there is no measured series behind one');
