<?php
/**
 * In DetectionOnly the WAF still blocks ServerScrub's own critical rules, says
 * loudly that it is only watching, and an update never resets the mode.
 *
 * Production, after installing 4.40.4: waf_mode was detectiononly, and the log
 * said "WAF mode set to DetectionOnly" at every install and update since
 * 11 Dec. Rules 30110-30113 matched the PEAR probe "?+config-create+/test+/tmp/x.php"
 * and only warned: 200, "ModSecurity: Warning. Pattern match ...". No request
 * was refused server-wide from 1 to 10 Dec, the window in which the 3 Dec
 * take-over walked in. The panel's word for that state was "Detection only".
 *
 * Now: rules 30110-30113 switch the engine on for the matching request
 * (ctl:ruleEngine=On) and deny, whatever the mode; the OWASP CRS stays in the
 * chosen mode. The status says "only watching, not blocking". The mode the
 * operator chose is recorded apart from the config file, and install() and
 * the update-time reapplyConfig() keep it. docker/waf-pear.sh checks the
 * blocking on the real module in both modes.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$cdir = $ctx['sandbox'] . '/wafconf-do'; $idir = $ctx['sandbox'] . '/wafinc-do';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });
$conf = function () use ($cdir): string { return (string) @file_get_contents($cdir . '/serverscrub-waf.conf'); };

// 1. Our own critical rules deny in DetectionOnly.
t_ok(!empty(WAFInstaller::setMode('detectiononly')['success']), 'the mode is set to DetectionOnly in the sandbox');
$c = $conf();
t_ok(preg_match('/^\s*SecRuleEngine DetectionOnly\s*$/m', $c) === 1, 'the engine, and so the CRS, stays in DetectionOnly');
foreach ([30110, 30111, 30112, 30113] as $id) {
    t_ok(preg_match('/"id:' . $id . ',[^"]*ctl:ruleEngine=On[^"]*,deny,/', $c) === 1,
         "rule $id turns the engine on for its request before it denies: in DetectionOnly a bare deny only warned (the 200 on prod)");
}
// 4.41.1 changed this on purpose: the four scanner refusals (WAFScanBlock,
// 30123-30126) also force blocking, on the last link of their chains. Nothing
// else may: the count stays exact.
// 30103 (SERV-148) joined them in 4.42.1 and left again with Shakaal 4.42.1
// #71: forced on, it refused ordinary multipart saves in Watching mode.
t_eq(9, preg_match_all('/ctl:ruleEngine=On/', $c), 'only our four critical rules and the five scanner refusals (30132 added in 4.41.2) force blocking; 30103 follows the mode (Shakaal 4.42.1 #71); nothing else in our config does');
t_eq(5, substr_count(WAFScanBlock::render(), 'ctl:ruleEngine=On'), 'and five of them are the scanner refusals, from WAFScanBlock');

// 2. Loud when only watching.
$claim = WAFInstaller::engineClaim(true, '/etc/x/crs', 30, 'detectiononly', true, true);
t_contains($claim, 'ONLY WATCHING, NOT BLOCKING', 'the status says in capitals that the WAF is only watching');
t_contains($claim, 'PEAR', "and names what still blocks: ServerScrub's own critical rules");
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
$fn = t_fn_body($js, 'wafModeLabel');
t_contains($fn, "'Watching only, not blocking'", 'the panel tile and selector say "Watching only, not blocking", not "Detection only"');

// 3. The operator's mode survives updates.
t_ok(!empty(WAFInstaller::setMode('on')['success']), 'the operator turns blocking on');
t_eq('on', (string) Database::setting('waf_mode_operator', ''), "the operator's choice is recorded apart from the config file");
file_put_contents($cdir . '/serverscrub-waf.conf', str_replace('SecRuleEngine On', 'SecRuleEngine DetectionOnly', $conf()));
$r = WAFInstaller::reapplyConfig();
t_eq('on', $r['mode'] ?? null, 'the update-time re-apply restores the mode the operator chose, not whatever the file says');
t_ok(preg_match('/^\s*SecRuleEngine On\s*$/m', $conf()) === 1, 'and the config written says On');
t_eq('on', WAFInstaller::modeToKeep(), 'install() and re-apply both ask modeToKeep()');
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/WAFInstaller.php');
$inst = t_fn_body($src, 'install', 'php');
t_ok(strpos($inst, "writeConfig('DetectionOnly'") === false && strpos($inst, 'modeToKeep()') !== false,
     'install() no longer writes DetectionOnly over the chosen mode');
$re = t_fn_body($src, 'reapplyConfig', 'php');
t_ok(strpos($re, 'modeToKeep()') !== false, 'reapplyConfig() keeps the chosen mode');
// A re-apply is not a choice: it must not record one, nor log "set to".
Database::setSetting('waf_mode_operator', 'off');
WAFInstaller::reapplyConfig();
t_eq('off', (string) Database::setting('waf_mode_operator', ''), 'a re-apply does not overwrite the recorded choice');
// Nothing recorded (an install before 4.40.5): the file's mode is kept; DetectionOnly only for a first install.
Database::setSetting('waf_mode_operator', '');
WAFInstaller::setMode('on', false);
t_eq('on', WAFInstaller::modeToKeep(), 'with no recorded choice, the mode in the config file is kept');
@unlink($cdir . '/serverscrub-waf.conf');
t_eq('detectiononly', WAFInstaller::modeToKeep(), 'DetectionOnly only on a server that never had a config');
