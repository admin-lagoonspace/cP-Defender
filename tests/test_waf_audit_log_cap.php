<?php
/**
 * SERV-178: the WAF audit log stored whole request bodies. A request with a
 * numeric Host header trips an OWASP rule, and with SecAuditLogParts
 * ABIJDEFHZ every refused request wrote its body (part I, up to the 10 MB
 * form limit): about 1 GB after about 100 test requests, on a server whose
 * 70 GB / has filled before. Nothing capped the file.
 *
 * Now: parts A B F H Z only (no request or response body), the log kept
 * under 4 x 100 MB by the scheduler, and
 * the WAF health check warns when its filesystem is over 90 % full.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/WAFHealth.php';

$cdir = $ctx['sandbox'] . '/wafconf-al'; $idir = $ctx['sandbox'] . '/wafinc-al'; 
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });

foreach (['on', 'detectiononly'] as $mode) {
    t_ok(!empty(WAFInstaller::setMode($mode)['success']), "the mode is set to $mode in the sandbox");
    $c = (string) file_get_contents($cdir . '/serverscrub-waf.conf');
    t_ok(preg_match('/^\s*SecAuditLogParts\s+ABFHZ\s*$/m', $c) === 1,
         "$mode: the audit log keeps headers, rule matches and the verdict (A B F H Z) -- what the events page reads");
    t_ok(preg_match('/^\s*SecAuditLogParts\s+\S*[CIJE]/m', $c) === 0,
         "$mode: and no request or response body (C, I, J, E): part I wrote ~10 MB per refused request, ~1 GB per 100");
}

// Where: unchanged, so the events page and every existing server read the same file.
$c = (string) file_get_contents($cdir . '/serverscrub-waf.conf');
t_ok(strpos($c, 'SecAuditLog ' . MODSEC_AUDIT . "\n") !== false || strpos($c, 'SecAuditLog ' . MODSEC_AUDIT . "\r\n") !== false,
     'the audit log stays where it was: moving it would leave old servers reading a file nothing writes');
t_eq(MODSEC_AUDIT, WAF::ourAuditLog(), 'and the events page reads the file the config names');

// The cap: newest entries copied aside past the limit, emptied in place, 3 copies at most.
// The disk is a stand-in here: the real one may be fuller than these need.
$roomy = function () { return [1 << 40, 1 << 41]; };
WAF::$auditDisk = $roomy;
$entry = function (string $tag, int $pad = 100): string {
    $id = substr(str_pad(preg_replace('/[^a-z0-9]/', '', $tag), 8, '0', STR_PAD_LEFT), -8);
    return "--$id-A--\n[21/Dec/2026:10:00:00 +0000] $tag 203.0.113.9 1 198.51.100.1 80\n--$id-H--\n" . str_repeat('m', $pad) . "\n--$id-Z--\n\n";
};
$f = $ctx['sandbox'] . '/al/modsec_audit.log'; @mkdir(dirname($f), 0700, true);
$max = 1000;
for ($round = 1; $round <= 5; $round++) {
    file_put_contents($f, $entry("old$round", 900) . $entry("new$round", 400));
    $done = WAF::rotateAuditLog($max, [$f]);
    t_eq(1, count($done), "round $round: a log over the limit is rotated, and that is reported");
}
clearstatcache();
t_eq(0, filesize($f), 'the live log is emptied in place (Apache keeps it open; a rename would leave it writing to the copy)');
t_eq(rtrim($entry('new5', 400)), rtrim((string) file_get_contents("$f.1")), 'the newest copy is the last round: its newest whole entry, not the part that does not fit');
t_eq(rtrim($entry('new3', 400)), rtrim((string) file_get_contents("$f.3")), 'the oldest kept is three rounds back');
t_ok(!file_exists("$f.4") && !file_exists("$f.1.tmp"), 'nothing past .3 and no temporary copy is left: at most 4 x the limit on disk');
file_put_contents($f, 'small');
t_eq([], WAF::rotateAuditLog($max, [$f]), 'a log under the limit is left alone');
t_eq(104857600, WAF::AUDIT_ROTATE_BYTES, 'the limit is 100 MB');
t_eq(3, WAF::AUDIT_KEEP, 'and 3 copies: 400 MB at most');
t_eq([], WAF::rotateAuditLog($max, [$ctx['sandbox'] . '/al/missing.log']), 'a missing log is not an error');

WAF::$auditDisk = null;

$src = (string) file_get_contents(__DIR__ . '/../backend/lib/WAF.php');
$body = t_fn_body($src, 'rotateAuditLog', 'php');
t_ok(strpos($body, 'self::ourAuditLog()') !== false && strpos($body, 'MODSEC_AUDIT') !== false,
     'by default it caps our own log and the pre-4.42.2 /var/log one, never a log another config writes');
$sched = (string) file_get_contents(__DIR__ . '/../backend/cron/scheduler.php');
t_ok(preg_match("/'wafauditlog' => \[\s*'schedule' => setting\('waf_audit_rotate_schedule', 'every'\)/", $sched) === 1
     && strpos($sched, 'WAF::rotateAuditLog()') !== false,
     'the scheduler checks it every tick, so the cap holds within a minute, not a day');
$h = t_fn_body((string) file_get_contents(__DIR__ . '/../backend/lib/WAFHealth.php'), 'check', 'php');
t_ok(strpos($h, "'audit_disk_full'") !== false && strpos($h, 'self::DISK_WARN_PCT') !== false && WAFHealth::DISK_WARN_PCT === 90,
     'the WAF health check warns when the audit log\'s filesystem is over 90 % full');
t_ok(strpos($h, "'audit_disk_unknown'") !== false, 'and says so when it cannot tell, rather than staying quiet');
