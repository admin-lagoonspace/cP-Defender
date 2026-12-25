<?php
/**
 * SERV-207: Mail Shield switched off is an expected state, not an alarm.
 *
 * The status card said "live config: does not contain it" in red and warned
 * about a hand-written Exim block in amber on a server where Mail Shield was
 * off on purpose and the host's own block did the scanning. Now the card says
 * Mail Shield is off; it says the block calls ClamAV only where the block has
 * an av_scanner or a malware condition; and empty counts say how to get them.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/MailShield.php';

t_ok(MailShield::callsAv("warn\n  malware = *\n  message = x\n"), 'a block with a malware condition calls ClamAV');
t_ok(MailShield::callsAv("av_scanner = clamd:/var/run/clamd.scan/clamd.sock\n"), 'and one that sets av_scanner');
t_ok(!MailShield::callsAv("deny\n  condition = \${if >{\$message_size}{50M}}\n  # malware = *\n"), 'a comment does not count: the card must not claim a scan that is not there');
t_ok(!MailShield::callsAv("warn\n  log_message = no malware check here\n"), 'nor the word in a message');

$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
$f = t_fn_body($js, 'loadMailShield');
t_contains($f, "Mail Shield is off: its Exim block is not installed.", 'off says off, plainly');
t_contains($f, "(d.foreign_av ? '; it calls ClamAV itself' : '')", 'ClamAV is named only when the block calls it');
t_ok(strpos($f, "lines.push('<span style=\"color:var(--warn)\">A hand-written Exim block") === false, 'the hand-written block is no longer shown as a warning');
t_contains($f, "(d.enabled ? '<strong style=\"color:var(--bad)\">does not contain it</strong>' : 'does not contain it')", 'red only when Mail Shield is on and missing from Exim');
t_contains($f, "Mail Shield is off; turn it on to count", 'empty cards say how to get counts');
