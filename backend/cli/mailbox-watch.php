#!/usr/bin/env php
<?php
/**
 * ServerScrub — planted mailboxes, the operator's commands (SERV-194).
 *
 *   mailbox-watch.php list [open|all|locked] [text]
 *   mailbox-watch.php status
 *   mailbox-watch.php run                           one pass now (as the 5-minute cron does)
 *   mailbox-watch.php review-past                   one-time look back by folder date
 *   mailbox-watch.php lock    <mailbox>... --yes     stop sign-in and sending
 *   mailbox-watch.php unlock  <mailbox>... --yes     undo exactly what lock did
 *   mailbox-watch.php not-suspicious <mailbox>...
 *   mailbox-watch.php accept-batch <id>              "these were mine"
 *
 * Lock and unlock need --yes: it is the command line's confirmation. Each
 * action is logged with who ran it and when. Also reachable as
 * `serverscrub mailboxes ...`.
 */

if (PHP_SAPI !== 'cli') { fwrite(STDERR, "mailbox-watch: CLI only\n"); exit(2); }

require_once __DIR__ . '/../config/config.php';
require_once SG_ROOT . '/backend/lib/Database.php';
require_once SG_ROOT . '/backend/lib/Logger.php';
require_once SG_ROOT . '/backend/lib/MailboxWatch.php';

$a = array_slice($argv, 1);
$yes = in_array('--yes', $a, true);
$a = array_values(array_filter($a, function ($x) { return $x !== '--yes'; }));
$cmd = $a[0] ?? 'status';
$by = 'cli:' . (function_exists('posix_getpwuid') && function_exists('posix_geteuid')
        ? ((posix_getpwuid(posix_geteuid())['name'] ?? 'root')) : (getenv('USER') ?: 'root'))
    . (getenv('SUDO_USER') ? ' (sudo ' . getenv('SUDO_USER') . ')' : '');
$out = function ($v) { echo json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n"; };

switch ($cmd) {
    case 'list':
        $r = MailboxWatch::listRows($a[1] ?? 'open', $a[2] ?? '');
        foreach ($r['rows'] as $x) {
            printf("%-40s %-14s created %s (%s)  last sign-in %s %s %s  sent %d%s\n    %s\n",
                   $x['mailbox'], $x['account'], $x['created'] ? date('Y-m-d H:i', $x['created']) : 'unknown', $x['created_how'],
                   $x['last_signin'] ? date('Y-m-d H:i', $x['last_signin']) : 'never', $x['address'], $x['via'], $x['sent'],
                   $x['locked'] ? '  LOCKED' : '', implode('; ', $x['why']));
        }
        echo $r['total'], " listed\n";
        exit(0);
    case 'run':
        $out(MailboxWatch::run());
        exit(0);
    case 'status':
        $out(MailboxWatch::status());
        exit(0);
    case 'review-past':
        $out(MailboxWatch::reviewPast());
        exit(0);
    case 'lock':
    case 'unlock':
        if (count($a) < 2) { fwrite(STDERR, "usage: $cmd <mailbox>... --yes\n"); exit(2); }
        if (!$yes) { fwrite(STDERR, "$cmd needs --yes: it stops (or restores) sign-in and sending for real mailboxes\n"); exit(2); }
        $bad = 0;
        foreach (array_slice($a, 1) as $mb) {
            $r = $cmd === 'lock' ? MailboxWatch::lock($mb, $by, true) : MailboxWatch::unlock($mb, $by, true);
            echo "$mb: {$r['reason']}\n";
            if (!$r['ok']) { $bad++; }
        }
        exit($bad ? 1 : 0);
    case 'not-suspicious':
        foreach (array_slice($a, 1) as $mb) { echo "$mb: ", MailboxWatch::clear($mb, $by)['reason'], "\n"; }
        exit(0);
    case 'accept-batch':
        $r = MailboxWatch::acceptBurst((int) ($a[1] ?? 0), $by);
        echo $r['reason'], "\n";
        exit($r['ok'] ? 0 : 1);
}
fwrite(STDERR, "unknown command: $cmd\n");
exit(2);
