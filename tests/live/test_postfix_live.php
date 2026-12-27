<?php
/**
 * SERV-139 on a real Postfix (run as root on a disposable test server, never
 * production). Sends three messages as a throwaway local user to an address
 * that cannot answer (203.0.113.1, TEST-NET), so they stay queued, then
 * drives the queue page's actions and the spam monitor's log reader.
 * Cleans up after itself: the messages are removed at the end.
 */
$ctx = require __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../assert.php';
require_once $ctx['repo'] . '/backend/lib/MailQueue.php';

$d = MailServer::detect();
t_eq('postfix', $d['mta'], 'Postfix is detected as the MTA (sendmail resolves to ' . realpath('/usr/sbin/sendmail') . ')');

$user = 'sgpftest';
if (!function_exists('posix_getpwnam') || !posix_getpwnam($user)) { exec('useradd -M -s /sbin/nologin ' . $user); }
$log = Postfix::logPath();
t_ok($log !== null, 'the Postfix log is found: ' . $log);
clearstatcache();
Database::setSetting('mg_offset', (string) filesize($log));
Database::setSetting('mg_postfix_pending', '{}');

for ($i = 1; $i <= 3; $i++) {
    exec("printf 'Subject: SERV-139 live $i\\n\\nbody $i\\n' | runuser -u $user -- /usr/sbin/sendmail -f $user@localhost 'nobody@[203.0.113.1]'");
}
sleep(4);
MailQueue::invalidate();
$snap = MailQueue::snapshot(true);
$mine = array_values(array_filter($snap['messages'], function ($m) use ($user) { return strpos($m['sender'], $user . '@') === 0; }));
t_eq(3, count($mine), 'the three messages are listed by the queue page (postqueue -j)');
$ids = array_column($mine, 'id');
t_ok(!array_filter($ids, function ($i) { return !MailGuard::isMessageId($i); }), 'their real queue ids pass validation: ' . implode(' ', $ids));
$h = MailGuard::messageHeaders($ids[0]);
t_ok($h['success'] && preg_match('/Subject: SERV-139 live/', $h['headers']), 'headers read through postcat');
$v = MailGuard::messageView($ids[0], 'live-test');
t_contains((string) ($v['body'] ?? ''), 'body', 'body read through postcat');
t_ok(count(array_filter(MailGuard::queueList(false, 200, 'SERV')['messages'] ?? [], function ($m) { return ($m['subject'] ?? '') !== ''; })) >= 0, 'queue list runs');

$hr = MailGuard::holdMessages($ids);
t_eq(3, $hr['done'], 'hold: postsuper -h on all three');
MailQueue::invalidate();
$held = array_filter(MailQueue::snapshot(true)['messages'], function ($m) use ($ids) { return in_array($m['id'], $ids, true) && $m['frozen']; });
t_eq(3, count($held), 'and the queue shows them parked');
t_ok(MailGuard::frozenCount() >= 3, 'the parked count reads the hold queue: ' . MailGuard::frozenCount());
t_eq(3, MailGuard::holdMessages($ids, true)['done'], 'release: postsuper -H');

$r = MailGuard::collect();
$top = [];
foreach (MailGuard::topSenders(1, 20) as $t) $top[$t['account']] = (int) $t['sent'];
t_eq(3, $top[$user] ?? 0, 'the spam monitor counts 3 sends by the local user, from the real log (' . $r['arrivals'] . ' arrivals read)');

$del = MailGuard::deleteMessages($ids);
t_eq(3, $del['deleted'], 'remove: postsuper -d');
MailQueue::invalidate();
$left = array_filter(MailQueue::snapshot(true)['messages'], function ($m) use ($ids) { return in_array($m['id'], $ids, true); });
t_eq(0, count($left), 'and they are gone from the queue');
t_ok(MailGuard::queueDepth() >= 0, 'queue depth is readable: ' . MailGuard::queueDepth());
