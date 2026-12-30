<?php
/**
 * SERV-262: the WAF banner after a full httpd restart, and after a mode change
 * the panel did not make.
 *
 * SERV-248 made Apply Mode re-run the WAF health check. On a cPanel server the
 * reload is /scripts/restartsrv_httpd, a full `systemctl restart`, and in 1 of
 * 3 switches (Shakaal, 4.43.1 finding #11) the self-test was sent while Apache
 * was still starting: no answer, "The WAF self-test request could not be sent",
 * stored, and the amber banner kept saying it until the hourly check, up to an
 * hour after the switch. The banner also kept any stored answer when the mode
 * was changed some other way than Apply Mode, because the page only ever read
 * what was stored.
 *
 * Now the self-test waits for Apache, once a second, 10 s at most; and the
 * page re-checks a stored answer whose mode is not the engine's, or whose
 * "could not be sent" is 30 s old. Anything still unanswered is said, never
 * turned into a pass.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/WAFHealth.php';

$cdir = $sandbox . '/wafconf262';
$idir = $sandbox . '/wafinc262';
@mkdir($cdir, 0700, true);
@mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });

$codes = function ($h): array { return array_column((array) ($h['problems'] ?? []), 'code'); };
// A virtual clock: each sleep moves it on, so the 10 s wait costs nothing here.
$now = 1000.0; $slept = 0;
if (method_exists('WAFHealth', 'setClock')) {
    WAFHealth::setClock(function () use (&$now) { return $now; });
    WAFHealth::setSleeper(function (int $s) use (&$now, &$slept) { $now += $s; $slept += $s; });
}
// Apache after a full restart: nothing answers for $down seconds of the clock.
$calls = 0; $down = 0.0; $from = 0.0;
$apache = function () use (&$calls, &$now, &$down, &$from) { $calls++; return ($now - $from) < $down ? null : 403; };
WAFHealth::setProbe($apache);

t_ok(!empty(WAFInstaller::setMode('detectiononly')['success']), 'the harness can put the WAF in DetectionOnly');

// ── 1. The full restart: Apache answers 4 s after the switch ──────────────
$from = $now; $down = 4.0; $slept = 0;
$r = WAFInstaller::setMode('on');
$h = $r['health'] ?? [];
t_ok(!empty($r['success']), 'the switch to Blocking applies');
t_eq('blocked', (string) ($h['self_test'] ?? ''),
     'THE SELF-TEST WAITED FOR APACHE: sent while it restarted it is retried, and the refusal is what is stored');
t_ok(!in_array('self_test_unknown', $codes($h), true), 'so the banner does not say "could not be sent" for the next hour');
t_ok($slept >= 4 && $slept <= 10, 'it waited as long as Apache took (4 s), within the 10 s cap; slept ' . $slept);
t_ok($now - $from <= 15, 'the banner is right within 15 s of the switch (ticket acceptance)');

// ── 2. Apache does not come back: bounded, and said ──────────────────────
WAFInstaller::setMode('detectiononly');
$from = $now; $down = 3600.0; $slept = 0; $calls = 0;
$h = WAFInstaller::setMode('on')['health'] ?? [];
t_ok($slept <= 10, 'with Apache down the wait stops at 10 s, it does not hang Apply Mode; slept ' . $slept);
t_eq('unknown', (string) ($h['self_test'] ?? ''), 'and the result is "not known", never a pass');
t_ok(in_array('self_test_unknown', $codes($h), true), 'which the banner says');

// ── 3. Apache comes back: the page re-checks, once the answer is 30 s old ─
$down = 0.0; $calls = 0;
$h = (new WAF())->getStats()['health'];
t_eq(0, $calls, 'a reload seconds later reads the stored answer: no self-test request per page load');
$st = json_decode((string) Database::setting('waf_health'), true);
$st['checked_at'] = time() - 31;
Database::setSetting('waf_health', (string) json_encode($st));
$h = (new WAF())->getStats()['health'];
t_eq(1, $calls, 'a stored "could not be sent" 31 s old is checked again on the next page load, once');
t_eq('blocked', (string) ($h['self_test'] ?? ''), 'BANNER CORRECT ON RELOAD: not left until the hourly check');
t_eq('blocked', (string) (json_decode((string) Database::setting('waf_health'), true)['self_test'] ?? ''),
     'and the new answer is stored, so the next reload does not check again');

// ── 4. Mode changed by another path: the stored "only watching" is stale ──
WAFInstaller::setMode('detectiononly');
$stale = json_decode((string) Database::setting('waf_health'), true);
t_ok(in_array('detection_only', $codes($stale), true), 'the stored check says only watching');
WAFInstaller::setMode('on');
Database::setSetting('waf_health', (string) json_encode($stale));   // as an hourly check from before the change left it
$calls = 0;
$st = (new WAF())->getStats();
t_eq('on', (string) ($st['health']['mode'] ?? ''), 'THE BANNER FOLLOWS THE LIVE MODE: a stored check of another mode is re-run');
t_ok(!in_array('detection_only', $codes($st['health']), true), 'so "only watching" is gone under a Blocking card');
t_ok(!in_array('detection_only', $codes((new WAF())->getStatus()['health']), true), 'the status page reads it the same way');
t_eq(1, $calls, 'one re-check for the stale answer, none for the reads after it');

// ── 5. A check that threw is not re-run on every page load ───────────────
WAFHealth::setProbe(function () { throw new RuntimeException('probe exploded'); });
WAFHealth::refresh();
WAFHealth::setProbe($apache); $calls = 0;
(new WAF())->getStats();
t_eq(0, $calls, 'a stored failed check (mode unknown) is not re-run on each load; it waits the same 30 s');
