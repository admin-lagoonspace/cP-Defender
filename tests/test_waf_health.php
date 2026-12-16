<?php
/**
 * The WAF says when it is not protecting anything.
 *
 * Production, December 2026: no request was refused on any account from 1 to
 * 10 Dec (the take-over walked in on 3 Dec) and again after 4.40.4, because the
 * WAF sat in DetectionOnly. Nothing in ServerScrub said so: the status read
 * "logging matches", the events page was empty. WAFHealth::check() now names
 * each way the WAF can be silently useless (engine off, DetectionOnly, our
 * rules missing from the config or the include, nothing blocked in 24 h while
 * attack-shaped requests keep arriving) and runs a self-test request that our
 * own rule must refuse. The scheduler logs it hourly and the panel shows it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WAFHealth.php';

$sb = $ctx['sandbox'] . '/wafh';
@mkdir("$sb/conf", 0700, true); @mkdir("$sb/inc", 0700, true);
WAFInstaller::setConfDir("$sb/conf");
WAFInstaller::setIncludeDir("$sb/inc");
WAFInstaller::setRunner(function (string $c) { return ['out' => 'Syntax OK', 'code' => 0]; });
$codes = function (array $r): array { return array_column($r['problems'], 'code'); };
$http = function (int $code) { return function (string $url, string $host) use ($code) { return $code; }; };

WAFInstaller::setMode('on');
WAFHealth::setProbe($http(403));
$r = WAFHealth::check();
t_eq([], $codes($r), 'Blocking, our rules in place, the self-test refused: no problem');
t_eq('blocked', $r['self_test'], 'the self-test result is recorded as blocked');
t_ok($r['ok'], 'and the check is ok');

WAFInstaller::setMode('detectiononly');
t_eq(['detection_only'], $codes(WAFHealth::check()), 'DetectionOnly is a problem: the WAF only watches');

WAFInstaller::setMode('off');
WAFHealth::setProbe($http(200));
$c = $codes(WAFHealth::check());
t_ok(in_array('engine_off', $c, true), 'the engine off is a problem');
t_ok(in_array('self_test_passed_through', $c, true), 'and a self-test that came back 200 says the attack walked in');

WAFInstaller::setMode('on');
WAFHealth::setProbe($http(403));
$cf = "$sb/conf/serverscrub-waf.conf";
file_put_contents($cf, preg_replace('/^.*id:30111.*$/m', '', (string) file_get_contents($cf)));
t_ok(in_array('own_rules_missing', $codes(WAFHealth::check()), true), "a config without all of ServerScrub's own rules is a problem");
WAFInstaller::setMode('on');
foreach (glob("$sb/inc/*") as $f) { unlink($f); }
t_ok(in_array('not_included', $codes(WAFHealth::check()), true), 'a config Apache does not include protects nothing: a problem');
WAFInstaller::setMode('on');

// 24 h silence while attacks arrive.
$now = time();
for ($i = 0; $i < 30; $i++) {
    Database::query("INSERT INTO waf_events (rule_id, rule_msg, severity, ip_address, uri, action, timestamp) VALUES ('942100','sqli','critical','192.0.2.9','/?id=1',?,?)",
                      ['detected', $now - 600 - $i]);
}
t_ok(in_array('nothing_blocked_24h', $codes(WAFHealth::check()), true), '30 attack-shaped requests in 24 h and none refused: a problem');
Database::query("INSERT INTO waf_events (rule_id, rule_msg, severity, ip_address, uri, action, timestamp) VALUES ('30111','pear','critical','127.0.0.1',?,?,?)", [WAFHealth::SELF_TEST_PATH, 'blocked', $now - 30]);
t_ok(in_array('nothing_blocked_24h', $codes(WAFHealth::check()), true), "our own self-test being refused is not the WAF blocking an attack");
Database::query("INSERT INTO waf_events (rule_id, rule_msg, severity, ip_address, uri, action, timestamp) VALUES ('30111','pear','critical','192.0.2.9','/?+config-create',?,?)", ['blocked', $now - 60]);
t_ok(!in_array('nothing_blocked_24h', $codes(WAFHealth::check()), true), 'one refusal in the same 24 h clears it');

// The self-test could not be sent: not a pass.
WAFHealth::setProbe(function (string $u, string $h) { return null; });
$r = WAFHealth::check();
t_eq('unknown', $r['self_test'], 'a self-test that could not be sent is unknown, never blocked');
t_ok(in_array('self_test_unknown', $codes($r), true), 'and it is listed, not passed over');

// Wiring.
$sch = (string) file_get_contents($ctx['repo'] . '/backend/cron/scheduler.php');
t_ok(preg_match("#^require_once SG_ROOT \\. '/backend/lib/WAFHealth\\.php';#m", $sch) === 1, 'the scheduler loads WAFHealth at the top');
t_contains($sch, "'wafhealth' => [", 'the scheduler runs the health check');
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains($js, 'waf-health-banner', 'the panel shows the problems on the WAF page');
$st = (new WAF())->getStatus();
t_ok(array_key_exists('health', $st), 'the WAF status carries the last health check');
