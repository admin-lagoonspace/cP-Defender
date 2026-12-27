<?php
/**
 * The mail monitor and the mail queue on Postfix (SERV-139).
 *
 * The user's rule for plain Linux, 18 Dec 2026: "there should be absolutely
 * no difference in both installations". MailGuard and MailQueue spoke only
 * Exim. On a Postfix server the queue page said "exim not found" for every
 * action and the spam monitor read no log and raised nothing -- a server
 * relaying spam looked like a quiet one. Here the Postfix half is driven
 * through the same entry points the panel uses, with the commands replaced
 * by a recorder and real Postfix log lines. On the old code there is no
 * Postfix class to load.
 *
 * Real Postfix (AlmaLinux) is exercised on the test server; see the spec.
 */

$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once $ctx['repo'] . '/backend/lib/MailQueue.php';

MailServer::$probe = function () { return ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix']; };
$cmds = []; $answers = [];
Postfix::$run = function (string $cmd) use (&$cmds, &$answers) {
    $cmd = str_replace(['"', "'"], '', $cmd);   // escapeshellarg quotes differ on Windows
    $cmds[] = $cmd;
    foreach ($answers as $needle => $a) { if (strpos($cmd, $needle) !== false) return is_callable($a) ? $a($cmd) : $a; }
    return ['out' => '', 'rc' => 0];
};
// The fixture's lines are written with date(), so read them in PHP's zone.
SystemTime::$zone = date_default_timezone_get();
Postfix::$userOf = function (int $uid) { return [1001 => 'acctone', 1002 => 'accttwo'][$uid] ?? 'uid ' . $uid; };

// ── The log: who sent what ──────────────────────────────────────────────────
$now = time();
$ts = date('M j H:i:s', $now - 120);
$ts = preg_replace('/^(\w{3}) (\d) /', '$1  $2 ', $ts);   // syslog pads the day with a space
$log = [];
for ($i = 0; $i < 60; $i++) {
    $q = sprintf('4F%08X', $i);
    $log[] = "$ts host postfix/pickup[1201]: $q: uid=1001 from=<acctone>";
    $log[] = "$ts host postfix/cleanup[1202]: $q: message-id=<x$i@host>";
    $log[] = "$ts host postfix/qmgr[1203]: $q: from=<acctone@host.test>, size=2048, nrcpt=2 (queue active)";
    $log[] = "$ts host postfix/smtp[1204]: $q: to=<a$i@remote.test>, relay=mx.remote.test[203.0.113.5]:25, delay=1, dsn=4.7.0, status=deferred (host mx.remote.test[203.0.113.5] said: 421 4.7.0 Try again later (in reply to end of DATA command))";
    // The same message retried: enters the active queue again, must not count twice.
    $log[] = "$ts host postfix/qmgr[1203]: $q: from=<acctone@host.test>, size=2048, nrcpt=2 (queue active)";
}
$log[] = "$ts host postfix/smtpd[1301]: 5A00000001: client=unknown[198.51.100.9], sasl_method=LOGIN, sasl_username=info@shop.test";
$log[] = "$ts host postfix/qmgr[1203]: 5A00000001: from=<info@shop.test>, size=900, nrcpt=40 (queue active)";
$log[] = "$ts host postfix/smtp[1204]: 5A00000001: to=<x@remote.test>, relay=none, delay=0, dsn=5.1.1, status=bounced (host mx.remote.test[203.0.113.5] said: 550 5.1.1 <x@remote.test>: User unknown (in reply to RCPT TO command))";
// Inbound: no sasl, no uid. Not a customer sending.
$log[] = "$ts host postfix/smtpd[1301]: 6B00000002: client=mail.other.test[192.0.2.7]";
$log[] = "$ts host postfix/qmgr[1203]: 6B00000002: from=<someone@other.test>, size=500, nrcpt=1 (queue active)";
// Systemd-journal style timestamp.
$iso = date('Y-m-d\TH:i:s.000000P', $now - 60);
$log[] = "$iso host postfix/pickup[1201]: 7C00000003: uid=1002 from=<accttwo>";
$log[] = "$iso host postfix/qmgr[1203]: 7C00000003: from=<accttwo@host.test>, size=100, nrcpt=1 (queue active)";

$pending = [];
$kinds = [];
foreach ($log as $l) { $p = Postfix::parseLine($l, $pending); if ($p) $kinds[] = $p['kind'] . ':' . ($p['account'] ?? '-') . ':' . $p['source']; }
$c = array_count_values($kinds);
t_eq(60, $c['arrival:acctone:script'] ?? 0, 'local sends are counted once per message by the sending user (uid via pickup), retries not again');
t_eq(1, $c['arrival:info@shop.test:smtp_auth'] ?? 0, 'an authenticated send is counted against its login, as stolen credentials');
t_eq(1, $c['arrival:-:unknown'] ?? 0, 'inbound mail is not counted against any account');
t_eq(1, $c['arrival:accttwo:script'] ?? 0, 'RFC 3339 (journal-style) timestamps are read too');
t_eq(60, $c['deferred:-:unknown'] ?? 0, 'deferrals are counted');
t_eq(1, $c['failed:-:unknown'] ?? 0, 'bounces are counted as failures');
$d = Postfix::parseLine("$ts host postfix/smtp[1]: 4F00000001: to=<a@b.test>, relay=x, status=deferred (host x[1.2.3.4] said: 421 4.7.0 Try again later)", $pending);
t_eq('421', $d['code'], 'the SMTP code of a deferral is kept, for the delivery table');
t_eq(0, count($pending), 'nothing is left waiting once every message was listed');
t_ok(abs(Postfix::lineTime("$ts host x") - ($now - 120)) < 2, 'a syslog timestamp (no year) is read as this year');
t_eq(null, Postfix::lineTime('garbage'), 'a line with no time is not guessed');
// Syslog is the server's local time; PHP may run in UTC (seen on the test server: EST vs UTC).
SystemTime::$zone = 'America/New_York';
t_eq(gmmktime(15, 0, 0, 12, 18, 2026), Postfix::lineTime('Dec 18 10:00:00 host x', gmmktime(16, 0, 0, 12, 18, 2026)),
     'a syslog time is read in the system zone (10:00 EST is 15:00 UTC), not PHP\'s');
t_eq(gmmktime(5, 0, 0, 12, 31, 2025), Postfix::lineTime('Dec 31 00:00:00 host x', gmmktime(12, 0, 0, 1, 1, 2026)),
     'and a December line read in January is last year\'s');
SystemTime::$zone = date_default_timezone_get();

// Through MailGuard::collect, with the Exim thresholds and findings unchanged.
$logFile = str_replace('\\', '/', $ctx['sandbox']) . '/maillog';
file_put_contents($logFile, implode("\n", $log) . "\n");
Postfix::$logs = [$logFile];
Database::setSetting('mg_offset', '0');
Database::setSetting('mg_hourly', '50');
$r = MailGuard::collect();
t_eq(63, $r['arrivals'], 'MailGuard reads the Postfix log: 63 arrivals (60 local, 1 authenticated, 1 more local, 1 inbound unattributed, as on Exim)');
$top = MailGuard::topSenders(24, 10);
$by = [];
foreach ($top as $t) $by[$t['account'] ?? ''] = (int) ($t['sent'] ?? 0);
t_eq(60, $by['acctone'] ?? null, 'the top-senders table names the local user');
$f = MailGuard::evaluate();
t_ok((bool) array_filter($f, function ($x) { return strpos(json_encode($x), 'acctone') !== false; }),
     'the same hourly-volume finding fires for a Postfix sender as for an Exim one');
$r2 = MailGuard::collect();
t_eq(0, $r2['arrivals'], 'the next run reads only new lines');

// ── The queue ───────────────────────────────────────────────────────────────
$q1 = json_encode(['queue_name' => 'deferred', 'queue_id' => '4F00000001', 'arrival_time' => $now - 80 * 3600, 'message_size' => 2048,
                   'sender' => 'acctone@host.test', 'recipients' => [['address' => 'a1@remote.test', 'delay_reason' => 'host said: 421 4.7.0 Try again later']]]);
$q2 = json_encode(['queue_name' => 'hold', 'queue_id' => '4F00000002', 'arrival_time' => $now - 600, 'message_size' => 900,
                   'sender' => '', 'recipients' => [['address' => 'b@host.test']]]);
$q3 = json_encode(['queue_name' => 'active', 'queue_id' => 'ABCDEFGHJKLMN', 'arrival_time' => $now - 30, 'message_size' => 10,
                   'sender' => 'x@y.test', 'recipients' => [['address' => 'c@remote.test']]]);
$answers['postqueue -j'] = ['out' => "$q1\n$q2\n$q3\n", 'rc' => 0];
$answers['-x -h mydestination'] = ['out' => "host.test, localhost.localdomain, localhost\n", 'rc' => 0];
MailQueue::invalidate();
$snap = MailQueue::snapshot(true);
t_eq(3, $snap['total'], 'the queue page lists Postfix messages (postqueue -j)');
$byId = [];
foreach ($snap['messages'] as $m) $byId[$m['id']] = $m;
t_eq(4800, $byId['4F00000001']['age_mins'], 'with their age');
t_ok($byId['4F00000002']['frozen'] && $byId['4F00000002']['bounce'], 'a held message shows as parked (Exim\'s "frozen"), an empty sender as a bounce');
t_eq('inbound', $byId['4F00000002']['direction'], 'direction from Postfix\'s own destinations');
t_ok(strpos(implode("\n", $cmds), 'postqueue -j | head -n ' . (Postfix::MAX_LIST + 1)) !== false, 'listing is capped at 10,000 messages per load');
$capped = Postfix::parseQueue(str_repeat("$q3\n", 5), 3);
t_ok($capped['truncated'] && $capped['total'] === 3, 'and says when it stopped');
$bad = Postfix::parseQueue("postqueue: fatal: Queue report unavailable - mail system is down\n");
t_ok(isset($bad['error']), 'a postqueue failure is an error on the page, not an empty queue');

// Actions: validated ids only, as on Exim.
$cmds = [];
$r = MailGuard::deleteMessages(['4F00000001', "x'; rm -rf / #", '4F0000000Z']);
t_eq(1, count(array_filter($r['failed'], function ($f) { return strpos($f['id'], 'rm -rf') !== false; })), 'a hostile id is refused before any command');
$answers['postsuper'] = function ($cmd) { return ['out' => 'postsuper: Deleted: 1 message', 'rc' => 0]; };
$cmds = [];
$r = MailGuard::deleteMessages(['4F00000001']);
t_eq(1, $r['deleted'], 'remove runs postsuper -d');
t_contains(implode("\n", $cmds), '-d 4F00000001', 'by its id');

$answers['postsuper'] = function ($cmd) { return ['out' => strpos($cmd, ' -H ') !== false ? 'postsuper: Released from hold: 1 message' : 'postsuper: Placed on hold: 1 message', 'rc' => 0]; };
t_eq(1, MailGuard::holdMessages(['4F00000002'])['done'], 'hold runs postsuper -h');
t_eq(1, MailGuard::holdMessages(['4F00000002'], true)['done'], 'release runs postsuper -H');

// Deliver now: released first, then postqueue -i; success is "left the queue".
$cmds = [];
$answers['postqueue -j'] = ['out' => "$q2\n", 'rc' => 0];   // 4F00000001 has gone, 4F00000002 is still there
$r = MailGuard::deliverMessages(['4F00000001', '4F00000002']);
t_eq([1, 1], [$r['delivered'], $r['deferred']], 'deliver now: one left the queue, one is still queued, as on Exim');
$all = implode("\n", $cmds);
t_ok(strpos($all, '-H 4F00000001') !== false && strpos($all, '-i 4F00000001') !== false, 'a held message is released, then delivery is asked for');

// Headers and body through postcat, framing stripped.
$answers['-hq'] = ['out' => "*** MESSAGE CONTENTS 4F00000001 ***\nFrom: a@host.test\nTo: b@remote.test\nSubject: Invoice 42\n*** HEADER EXTRACTED 4F00000001 ***\n", 'rc' => 0];
$answers['-bq'] = ['out' => "*** MESSAGE CONTENTS 4F00000001 ***\nHello there.\n", 'rc' => 0];
$h = MailGuard::messageHeaders('4F00000001');
t_ok($h['success'] && strpos($h['headers'], '***') === false, 'headers come from postcat -hq, without its framing');
$v = MailGuard::messageView('4F00000001', 'test');
t_eq(['Invoice 42', 'Hello there.'], [$v['subject'] ?? null, trim((string) ($v['body'] ?? ''))], 'the message view shows subject and body');

// Stale clean-up: same switch, same floor, through postsuper.
Database::setSetting('mq_autodelete', '1');
$answers['postqueue -j'] = ['out' => "$q1\n$q3\n", 'rc' => 0];
$answers['postsuper'] = ['out' => 'postsuper: Deleted: 1 message', 'rc' => 0];
$cmds = [];
$p = MailQueue::pruneStale(72);
t_eq([1, 1], [$p['candidates'], $p['deleted']], 'the 72-hour clean-up removes only the 80-hour-old message');
Database::setSetting('mq_autodelete', '0');
t_eq(0, MailQueue::pruneStale(72)['deleted'], 'and does nothing when switched off');

// Exim ids are untouched; Postfix ids are accepted only where Postfix runs.
t_ok(MailGuard::isMessageId('1abcDe-0001AB-XY'), 'Exim ids still valid');
MailServer::$probe = function () { return ['mta' => 'exim', 'flavour' => 'cpanel', 'label' => 'Exim (cPanel)']; };
t_ok(!MailGuard::isMessageId('4F00000001'), 'a Postfix id is not accepted on an Exim server');
MailServer::$probe = function () { return ['mta' => 'other', 'flavour' => '', 'label' => 'sendmail.opensmtpd']; };
t_contains((string) (MailGuard::collect()['skipped'] ?? ''), 'not available: sendmail.opensmtpd', 'an MTA this cannot read is named, never shown as no problems');
t_contains((string) (MailGuard::queueList()['error'] ?? ''), 'not available', 'on the queue page too');

MailServer::$probe = null; Postfix::$run = null; Postfix::$userOf = null; Postfix::$logs = null; SystemTime::$zone = null;

// ── Accounts on plain Linux through the site inventory (SERV-137) ───────────
// A sender at a site's domain, or a script under a document root outside
// /home, belongs to the site's owner. Stubbed until SERV-137 is merged; with
// the real class present this part is left to its own tests.
if (!is_file($ctx['repo'] . '/backend/lib/SiteInventory.php')) {
    eval('final class SiteInventory {
        public static function source(): string { return "vhosts"; }
        public static function siteForDomain(string $d): ?array { return in_array($d, ["shop.test", "www.shop.test"], true) ? ["owner" => "shopacct", "docroot" => "/var/www/shop"] : null; }
        public static function siteForPath(string $p): ?array { return strpos($p, "/var/www/shop/") === 0 ? ["owner" => "shopacct", "docroot" => "/var/www/shop"] : null; }
        public static function isAccount(string $u): bool { return $u === "shopacct"; }
    }');
    t_eq('shopacct', MailGuard::accountForDomain('shop.test'), 'an authenticated sender at a site\'s domain is its owner\'s');
    t_eq('shopacct', MailGuard::accountForDomain('mail.shop.test'), 'and a subdomain of it');
    t_eq('shopacct', MailGuard::accountForPath('/var/www/shop/wp-content/x.php'), 'a script under /var/www belongs to the site\'s owner');
    t_eq(null, MailGuard::accountForDomain('nobody.test'), 'an unknown domain is not guessed');
    $pending = [];
    Postfix::parseLine("$ts host postfix/smtpd[1]: 9D00000009: client=x[198.51.100.1], sasl_method=LOGIN, sasl_username=info@shop.test", $pending);
    $a = Postfix::parseLine("$ts host postfix/qmgr[1]: 9D00000009: from=<info@shop.test>, size=1, nrcpt=1 (queue active)", $pending);
    t_eq('shopacct', $a['account'] ?? null, 'so Postfix\'s authenticated sends are counted against the account, not the login');
} else {
    echo "SKIP inventory stub: the real SiteInventory is present\n";
}

// -- The sending limit on Postfix (SERV-139 requirement 3) -------------------
// The panel must say "NOT enforced" whenever any link is missing: milter not
// in both milter lists, not answering, or silent for 3 minutes.
MailServer::$probe = function () { return ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix']; };
$sf = $ctx['sandbox'] . '/postfix-sendlimit.json';
$both = function ($what) { return $what === 'conf' ? ['out' => "{ inet:127.0.0.1:10039, default_action=accept }\n{ inet:127.0.0.1:10039, default_action=accept }"] : true; };
file_put_contents($sf, json_encode(['heartbeat' => time(), 'held' => ['Q1' => [], 'Q2' => []], 'shared' => ['user:www-data' => time()]]));
$st = MailGuard::sendLimitStatus($sf, $both);
t_ok($st['applies'] && $st['enforced'], 'milter in both lists, answering, reporting: the limit is enforced');
t_eq(2, $st['held'], 'and the held count is shown');
t_eq(['user:www-data'], $st['shared'], 'and a shared PHP pool is named');
$st = MailGuard::sendLimitStatus($sf, function ($w) { return $w === 'conf' ? ['out' => "{ inet:127.0.0.1:10039, default_action=accept }\n"] : true; });
t_ok(!$st['enforced'] && strpos($st['reason'], 'non_smtpd_milters') !== false,
     'missing from non_smtpd_milters: NOT enforced, because PHP mail() would bypass it');
$st = MailGuard::sendLimitStatus($sf, function ($w) use ($both) { return $w === 'conf' ? $both('conf') : false; });
t_ok(!$st['enforced'] && strpos($st['reason'], 'not answering') !== false, 'milter down: NOT enforced (mail still flows)');
file_put_contents($sf, json_encode(['heartbeat' => time() - 600]));
t_ok(!MailGuard::sendLimitStatus($sf, $both)['enforced'], 'milter silent 10 minutes: NOT enforced');
MailServer::$probe = function () { return ['mta' => 'exim', 'flavour' => 'cpanel', 'label' => 'Exim (cPanel)']; };
t_ok(!MailGuard::sendLimitStatus($sf, $both)['applies'], 'on cPanel Exim the Postfix limit does not apply and the panel shows nothing new');
MailServer::$probe = function () { return ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix']; };
$r = MailGuard::throttle('shopacct', 120);
t_eq('120', Database::setting('mg_send_limit_shopacct', ''), 'a per-account limit on Postfix is saved where the milter reads it');
t_ok(!$r['success'] && strpos($r['error'] ?? '', 'NOT enforced') !== false,
     'and with no milter running here, the panel is told it is saved but NOT enforced, not "done"');
MailServer::$probe = null;
