<?php
/**
 * The WAF events page reads the log the WAF writes, and the MODE tile says
 * the mode.
 *
 * Shakaal, 4.40.5 run: auditLogPath() stored the first readable candidate, an
 * empty /var/log/httpd/modsec_audit.log, while ServerScrub's own config writes
 * /var/log/modsec_audit.log. The events page stayed empty while the WAF was
 * denying; `waf-reingest` read 0 events; and once a path was stored the
 * operator's override was ignored. The page's MODE tile read "Unknown" on
 * every server because waf/stats returned no mode.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = $ctx['sandbox'] . '/wafev';
@mkdir("$sb/conf", 0700, true); @mkdir("$sb/inc", 0700, true);
$ours = "$sb/ours_audit.log"; $other = "$sb/other_audit.log"; $over = "$sb/override_audit.log";
file_put_contents($ours, "--a1-A--\n[16/Dec/2026:01:00:00 +0000] x 192.0.2.1 1 10.0.0.1 80\n");
file_put_contents($other, '');                                   // readable, empty
file_put_contents($over, "--b2-A--\n");
WAFInstaller::setConfDir("$sb/conf");
WAFInstaller::setIncludeDir("$sb/inc");
WAFInstaller::setRunner(function (string $c) { return ['out' => 'Syntax OK', 'code' => 0]; });
WAFInstaller::setMode('detectiononly');
$cf = "$sb/conf/serverscrub-waf.conf";
file_put_contents($cf, preg_replace('#SecAuditLog \S+#', 'SecAuditLog ' . $ours, (string) file_get_contents($cf)));

// The stale pin from production: an empty file stored as the log.
Database::setSetting('waf_audit_log', $other);
Database::setSetting('waf_audit_log_override', '');
t_eq($ours, WAF::auditLogPath(), 'the log our own config writes wins over an empty file stored earlier (the empty events page)');
Database::setSetting('waf_audit_log_override', $over);
t_eq($over, WAF::auditLogPath(), "the operator's override wins even after a path was stored");
Database::setSetting('waf_audit_log_override', '');
@unlink($cf);
Database::setSetting('waf_audit_log', $other);
t_ok(WAF::auditLogPath() !== null, 'without our config a readable candidate is still found');

// MODE tile.
WAFInstaller::setMode('detectiononly');
$st = (new WAF())->getStats();
t_eq('detectiononly', $st['mode'] ?? null, 'waf/stats returns the mode, so the tile does not read "Unknown"');
