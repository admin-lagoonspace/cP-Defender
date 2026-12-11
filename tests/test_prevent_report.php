<?php
/**
 * The morning report (SERV-45 R5): what was done automatically, what was
 * left in place, and what is not protected, in one email a day.
 *
 * Auto-prevent changes customer files with nobody watching. The only thing
 * that makes that acceptable is that the operator is told, every morning,
 * exactly what changed and how to undo it -- including on a day when
 * nothing happened (silence and "the report broke" must not look the same),
 * and including the day after a report failed to send.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Prevent.php';
require_once $ctx['repo'] . '/backend/lib/PreventReport.php';

$now = time();
Database::setSetting('auto_prevent', '1');
Database::setSetting('alert_email', '');
putenv('SG_WWWACCT=' . $ctx['sandbox'] . '/no-wwwacct.conf');

// ── A day with nothing in it still produces a report ──────────────────────
$r = PreventReport::build($now);
t_ok(strpos($r['subject'], 'nothing handled automatically') !== false,
     'a quiet day says so in the subject, so silence and a broken report are told apart');
t_ok(strpos($r['body'], 'Nothing was handled automatically in the last 24 hours. Coverage:') !== false,
     'and the body carries the coverage line even then');
t_ok(strpos($r['body'], 'Live monitor was not running') !== false,
     'a monitor that is not running is the first line, not buried in NOT PROTECTED');

// ── A day with actions ──────────────────────────────────────────────────────
$add = function (string $kind, string $path, string $rule, string $action, string $status, string $detail = '') use ($now) {
    Database::insert('prevent_actions', ['at' => $now - 60, 'kind' => $kind, 'path' => $path,
        'cpanel_user' => 'acct', 'rule' => $rule, 'action' => $action, 'status' => $status, 'detail' => $detail]);
};
$add('quarantine', '/home/acct/public_html/.well-known/a.php', 'alfa_web_shell', 'quarantined', 'done');
$add('quarantine', '/home/acct/public_html/.664672294637998.php', 'hidden_numeric_mailer', 'quarantined', 'done');
$add('quarantine', '/home/acct/public_html/wp-conffg.php', 'wp_root_typosquat', 'left in place', 'report', 'name only');
$add('quarantine', '/home/acct/public_html/wp-content/x/.htaccess', 'lock_htaccess', 'left in place', 'flag', 'mixed content');
Database::insert('prevent_actions', ['at' => $now - 90000, 'kind' => 'quarantine', 'path' => '/home/acct/old.php',
    'cpanel_user' => 'acct', 'rule' => 'alfa_web_shell', 'action' => 'quarantined', 'status' => 'done', 'detail' => '']);
$r = PreventReport::build($now);
t_ok(strpos($r['subject'], '2 handled, 2 left for review') !== false,
     'the subject counts the last 24 hours only, not yesterday\'s row: ' . $r['subject']);
t_ok(strpos($r['body'], '.well-known/a.php') !== false && strpos($r['body'], '[alfa_web_shell]') !== false,
     'every quarantined file is listed by path and rule');
t_ok(strpos($r['body'], 'LEFT IN PLACE FOR REVIEW (2)') !== false,
     'files the rules would not touch are listed separately, so a human looks at them');
t_ok(strpos($r['body'], 'old.php') === false, 'a row older than 24 hours is not repeated');
t_ok(strpos($r['body'], 'Undo button') !== false && strpos($r['body'], (string) Prevent::RETAIN_DAYS . ' days') !== false,
     'the email says how to undo and how long the copies are kept');
t_ok(strpos($r['body'], 'NOT PROTECTED') !== false, 'coverage gaps have their own section');

// ── Nowhere to send it ──────────────────────────────────────────────────────
$s = PreventReport::send($now);
t_eq(false, $s['sent'], 'with no alert_email and no CONTACTEMAIL the report is not sent');
t_ok(strpos((string) Database::setting('prevent_report_failed', ''), 'no address configured') !== false,
     'the failure is kept, so the next report (or the panel) can say it');
$r = PreventReport::build($now);
t_ok(strpos($r['body'], "Yesterday's report was NOT sent: ") !== false,
     'the next report opens with the failure: a missing email is otherwise invisible');

// ── A broken mail transfer agent ──────────────────────────────────────────
Database::setSetting('alert_email', 'ops@example.invalid');
putenv('SG_SENDMAIL=' . $ctx['sandbox'] . '/no-such-sendmail');
$s = PreventReport::send($now);
t_eq(false, $s['sent'], 'a missing sendmail is a failure, not a quiet success');
t_ok(strpos($s['error'], 'no mail transfer agent') !== false, 'and the reason names the cause: ' . $s['error']);

// ── Header injection ────────────────────────────────────────────────────────
Database::setSetting('alert_email', "ops@example.invalid\nBcc: x@example.invalid");
t_eq('ops@example.invalid', PreventReport::recipient()['to'], 'only the first address is used: no header can be added');
Database::setSetting('alert_email', 'not an address');
t_eq(null, PreventReport::recipient()['to'], 'an invalid address is refused rather than handed to sendmail');

// ── A working sendmail (Linux: a stub script) ─────────────────────────────
if (DIRECTORY_SEPARATOR === '/') {
    $out = $ctx['sandbox'] . '/mail.out';
    $stub = $ctx['sandbox'] . '/sendmail';
    file_put_contents($stub, "#!/bin/sh\ncat > " . escapeshellarg($out) . "\n");
    chmod($stub, 0755);
    putenv('SG_SENDMAIL=' . $stub);
    Database::setSetting('alert_email', 'ops@example.invalid');
    $s = PreventReport::send($now);
    t_eq(true, $s['sent'], 'with a working sendmail the report is sent');
    $m = (string) @file_get_contents($out);
    t_ok(strpos($m, "To: ops@example.invalid\n") === 0, 'to the configured address');
    t_ok(strpos($m, 'LEFT IN PLACE FOR REVIEW') !== false, 'with the body');
    t_eq('', (string) Database::setting('prevent_report_failed', 'x'), 'and a success clears yesterday\'s failure');
} else {
    echo "  (the sendmail stub runs in docker)\n";
}
putenv('SG_SENDMAIL');
putenv('SG_WWWACCT');
