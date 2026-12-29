<?php
/**
 * SERV-248: Blocking on the card, "only watching" in the banner.
 *
 * On a production server (4.43.1) the operator switched the WAF to Blocking
 * with Apply Mode. The engine card said "Blocking" at once, because it reads
 * the config file. The amber banner above it still said "WAF warning: The WAF
 * is only watching, not blocking", because it reads the stored result of the
 * hourly health check, and that check had last run at 11:01, before the
 * switch. Two parts of one page describing two different firewalls.
 *
 * Now every applied mode change re-runs the check and stores it, so the
 * banner and the card both come from the engine as it is now. A failed
 * change leaves the old check alone, because nothing changed. A check that
 * throws is stored as a problem, never as the previous answer.
 *
 * SERV248_DUMP=<dir> writes the real backend payloads the UI test
 * (tests/ui/waf_mode_banner.js, run by docker/tiers/waf-mode-banner.sh)
 * replays through the real app.js code.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/WAFHealth.php';

$cdir = $sandbox . '/wafconf248';
$idir = $sandbox . '/wafinc248';
@mkdir($cdir, 0700, true);
@mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });
WAFHealth::setProbe(function (string $url, string $host) { return 403; });   // the self-test is refused, as it should be

$codes = function ($h): array { return array_column((array) ($h['problems'] ?? []), 'code'); };
$dump = (string) getenv('SERV248_DUMP');
$put = function (string $name, $v) use ($dump) {
    if ($dump !== '') { @mkdir($dump, 0777, true); file_put_contents($dump . '/' . $name . '.json', json_encode($v)); }
};

// ── Before: DetectionOnly, and the hourly check ran (the 11:01 one) ──────
$r = WAFInstaller::setMode('detectiononly');
t_ok(!empty($r['success']), 'the harness can put the WAF in DetectionOnly');
Database::setSetting('waf_health', (string) json_encode(WAFHealth::check() + ['checked_at' => time() - 3600]));
$waf = new WAF();
$pre = $waf->getStats();
t_eq('detectiononly', strtolower((string) $pre['mode']), 'the card reads DetectionOnly');
t_ok(in_array('detection_only', $codes($pre['health']), true), 'and the stored check says "only watching": the state the operator saw');
$put('pre_stats', ['success' => true, 'data' => $pre]);

// ── Switch to Blocking, the way Apply Mode does ───────────────────────────
$r = WAFInstaller::setMode('on');
t_ok(!empty($r['success']), 'the switch to Blocking applies');
$put('post_resp', ['success' => (bool) $r['success'], 'data' => $r, 'error' => $r['error'] ?? null]);
$post = (new WAF())->getStats();
$put('post_stats', ['success' => true, 'data' => $post]);
t_eq('on', strtolower((string) $post['mode']), 'the card reads Blocking');
t_ok(!in_array('detection_only', $codes($post['health']), true),
     'THE BANNER NO LONGER SAYS "ONLY WATCHING": the check was re-run by the switch, not left from the hourly run before it');
t_eq('on', (string) ($post['health']['mode'] ?? ''), 'the check and the card describe the same engine');
t_ok((int) ($post['health']['checked_at'] ?? 0) >= time() - 5, 'and the check is from now, not from an hour ago');
t_ok(isset($r['health']) && !in_array('detection_only', $codes($r['health']), true),
     'the mode change returns the new check, so the page can show it at once');

// ── Back to DetectionOnly: the warning comes back just as fast ────────────
WAFInstaller::setMode('detectiononly');
t_ok(in_array('detection_only', $codes((new WAF())->getStats()['health']), true),
     'switching back to watching brings the warning back at once: the fix refreshes, it does not just clear');

// ── A change that fails leaves the check as it was ────────────────────────
$before = Database::setting('waf_health');
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax error on line 1', 'code' => 1]; });
$bad = WAFInstaller::setMode('on');
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });
t_ok(empty($bad['success']), 'a config Apache refuses is not applied');
t_eq($before, Database::setting('waf_health'), 'and the check is untouched: the engine did not change, so neither does the banner');

// ── A check that throws is stored as a problem, not as the old answer ─────
WAFHealth::setProbe(function () { throw new RuntimeException('probe exploded'); });
$h = WAFHealth::refresh();
t_contains(implode(' ', array_column($h['problems'], 'text')), 'could not run', 'a failed check says so on the banner');
t_eq(['check_failed'], $codes(json_decode((string) Database::setting('waf_health'), true)),
     'and the stored result is the failure, never the previous "only watching" answer');
WAFHealth::setProbe(null);

// ── Wiring ────────────────────────────────────────────────────────────────
$inst = (string) file_get_contents($repo . '/backend/lib/WAFInstaller.php');
t_contains(t_fn_body($inst, 'setMode', 'php'), 'WAFHealth::refresh()', 'every applied mode change (panel, header, CLI, re-apply) goes through setMode, which refreshes');
$sched = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_contains($sched, 'WAFHealth::refresh()', 'the hourly task stores the check the same way');
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'setWafEngineMode', 'js'), 'renderWafHealth(', 'the page renders the new check from the mode change response');
