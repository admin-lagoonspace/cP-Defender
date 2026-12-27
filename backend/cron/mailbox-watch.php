#!/usr/bin/env php
<?php
/**
 * ServerScrub — planted mailbox watch (SERV-194), every 5 minutes.
 *
 * Reads mailbox lists, folder dates and sign-in log lines; reports mass
 * creation and suspicious new mailboxes. Never locks anything: see
 * backend/cli/mailbox-watch.php for the operator's commands.
 *
 * Bounded: 30 s, 5,000 accounts, 50,000 mailboxes, 50,000 log lines a run
 * (settings mbw_*), niced, one run at a time.
 *
 * Scheduled by install.sh (and --register-only on update) as:
 *   0-59/5 * * * * root /usr/bin/php /opt/serverscrub/backend/cron/mailbox-watch.php >/dev/null 2>&1
 *
 * Usage: php backend/cron/mailbox-watch.php [--json]
 */

if (PHP_SAPI !== 'cli') { fwrite(STDERR, "mailbox-watch: CLI only\n"); exit(2); }

require_once __DIR__ . '/../config/config.php';
require_once SG_ROOT . '/backend/lib/Database.php';
require_once SG_ROOT . '/backend/lib/Logger.php';
require_once SG_ROOT . '/backend/lib/AccountRead.php';
require_once SG_ROOT . '/backend/lib/MailboxNames.php';
require_once SG_ROOT . '/backend/lib/MailboxInventory.php';
require_once SG_ROOT . '/backend/lib/MailboxSignins.php';
require_once SG_ROOT . '/backend/lib/MailboxLock.php';
require_once SG_ROOT . '/backend/lib/MailboxWatch.php';

if (function_exists('proc_nice')) { @proc_nice(19); }

try {
    $s = MailboxWatch::run();
} catch (Throwable $e) {
    fwrite(STDERR, 'mailbox-watch: ' . $e->getMessage() . "\n");
    exit(1);
}
if (in_array('--json', array_slice($argv, 1), true)) {
    echo json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
} else {
    printf("mailbox-watch: %d accounts, %d mailboxes, %d new, %d open burst(s), %d listed, %ss\n",
           $s['accounts_checked'] ?? 0, $s['mailboxes'] ?? 0, $s['new'] ?? 0, $s['bursts'] ?? 0, $s['listed'] ?? 0, $s['secs'] ?? '?');
    foreach (array_merge($s['unchecked'] ?? [], array_map(function ($x) { return $x['name'] . ': ' . $x['reason']; },
             array_filter($s['sources'] ?? [], function ($x) { return $x['reason'] !== ''; }))) as $u) {
        echo "  $u\n";
    }
    if (!empty($s['learning'])) { echo '  ', $s['learning'], "\n"; }
}
exit(!empty($s['ok']) || isset($s['ts']) ? 0 : 1);
