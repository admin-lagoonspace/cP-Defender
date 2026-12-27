<?php
/**
 * Planted mailboxes are reported; nothing is locked unless the operator asks
 * (SERV-194).
 *
 * On 2 Dec 2026, in about 8 minutes, 160 mailboxes appeared on 105 accounts
 * of a production server, all named <word>-<four random letters>. Nobody used
 * them as people do. 27 of them later signed in through webmail and SMTP and
 * sent 167 messages until 19 Dec. ServerScrub said nothing for 17 days: no
 * part of it looked at which mailboxes exist.
 *
 * What is held here:
 *   - 160 on 105 accounts in 8 minutes, seen over three runs, is ONE critical
 *     report listing all 160 (acceptance 1);
 *   - 9 on 4 accounts, or 50 on one, is not a mass report (acceptance 2);
 *   - a random-looking new mailbox signing in from a new address is listed,
 *     by webmail and by SMTP; the same from a colleague's address, or a
 *     normal name from a new address, is not (acceptance 3);
 *   - lock is "locked" only once read back, unlock restores exactly, and the
 *     detector itself never locks (acceptance 4, req 4);
 *   - 5,000 existing mailboxes are a silent baseline; an accepted batch goes
 *     quiet (acceptance 5);
 *   - a missing source says "not checked"; a restore and cPanel's system
 *     mailboxes are silent for the new-mailbox rule (acceptance 6);
 *   - plain Linux (Dovecot passwd-file, Postfix SASL, Roundcube) the same,
 *     and the hash in a passwd-file never reaches storage or a log (req 7).
 *
 * Domains are .test, addresses are documentation ranges; nothing here is
 * from the real server.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/MailboxWatch.php';
MailboxLock::$settle = 0;

const HASH_SENTINEL = '$6$rounds=5000$NEVERSTOREME$';

function mb_reset(string $root): void
{
    MailboxWatch::ensureSchema();
    foreach (['mbw_mailbox', 'mbw_account', 'mbw_addr', 'mbw_burst', 'mbw_action', 'security_events'] as $t) {
        Database::query("DELETE FROM $t");
    }
    Database::query("DELETE FROM settings WHERE key LIKE 'mbw_%'");
    @mkdir($root, 0700, true);
    MailboxInventory::$root = $root;
    MailboxSignins::$root = $root;
    MailboxInventory::$run = null;
}

function mb_cpanel(string $root): void
{
    foreach (['usr/local/cpanel/logs', 'var/cpanel/users', 'etc', 'home', 'var/log'] as $d) { @mkdir("$root/$d", 0755, true); }
}

function mb_acct(string $root, string $acct, string $dom): void
{
    file_put_contents("$root/var/cpanel/users/$acct", "DNS=$dom\nUSER=$acct\n");
    file_put_contents("$root/etc/passwd", "$acct:x:1000:1000::/home/$acct:/bin/bash\n", FILE_APPEND);
    @mkdir("$root/home/$acct/etc/$dom", 0755, true);
}

/** A cPanel mailbox: a passwd line, a shadow line (never to be read), and optionally its folders. */
function mb_box(string $root, string $acct, string $dom, string $local, bool $folder = false, ?int $mtime = null): void
{
    file_put_contents("$root/home/$acct/etc/$dom/passwd", "$local:x:1000:1000::/home/$acct/mail/$dom/$local:/home/$acct\n", FILE_APPEND);
    file_put_contents("$root/home/$acct/etc/$dom/shadow", "$local:" . HASH_SENTINEL . ":20000::::::\n", FILE_APPEND);
    if ($folder) {
        foreach (['', '/cur', '/new', '/tmp'] as $s) {
            $d = "$root/home/$acct/mail/$dom/$local$s";
            @mkdir($d, 0755, true);
            if ($mtime !== null) { touch($d, $mtime); }
        }
    }
}

function mb_events(string $type): array
{
    return Database::fetchAll("SELECT severity, target, description, source_ip FROM security_events WHERE type = ? ORDER BY id", [$type]);
}

function mb_syslog(int $ts): string
{
    return date('M', $ts) . ' ' . str_pad(date('j', $ts), 2, ' ', STR_PAD_LEFT) . ' ' . date('H:i:s', $ts);
}

function mb_rand4(int $i): string
{
    // Index i in base 20 over consonants: unique below 160,000, and with no vowel never a real word.
    $c = 'bcdfghjklmnpqrstvwxz';
    $s = '';
    for ($k = 0; $k < 4; $k++) { $s .= $c[$i % 20]; $i = intdiv($i, 20); }
    return $s;
}

$T = time();

// ── Names ───────────────────────────────────────────────────────────────────
foreach (['office-qzvk', 'office-xjrb', 'office-mfro', 'contact-tjue', 'x7k2m9'] as $n) {
    t_ok(MailboxNames::looksRandom($n), "$n looks generated: it is the shape the attacker used, and must count as one of the two signs");
}
foreach (['john.smith', 'priya.sharma', 'accounts', 'sales-team', 'info-shop', 'mark.taylor', 'suresh.bhatia',
          'contact-priya', 'admin-ravi', 'newsletter', 'deepak.verma', 'bookings'] as $n) {
    t_eq('', MailboxNames::randomReason($n), "$n is a person's or a role's name; reporting it would teach the operator to ignore the list");
}
t_eq('office-[a-z]{4}', MailboxNames::shape('office-qzvk'), 'the shape keeps the word and reduces the tag to its class and length');
t_eq(['pattern' => 'office-[a-z]{4}', 'count' => 3],
     MailboxNames::sharedPattern(['office-qzvk', 'office-xjrb', 'office-mfro', 'jane']),
     'a burst names the pattern most of it shares, with how many share it');
t_eq(null, MailboxNames::sharedPattern(['sales', 'sales', 'sales']), 'the same name repeated is not a pattern');

// ── Acceptance 5: 5,000 existing mailboxes are a silent baseline ───────────
$r1 = "$sandbox/mb-base";
mb_reset($r1);
mb_cpanel($r1);
for ($a = 0; $a < 50; $a++) {
    $acct = sprintf('base%02d', $a);
    mb_acct($r1, $acct, "$acct.test");
    $lines = '';
    for ($m = 0; $m < 100; $m++) { $lines .= 'office-' . mb_rand4($a * 100 + $m) . ":x:1000:1000::/x:/x\n"; }
    file_put_contents("$r1/home/$acct/etc/$acct.test/passwd", $lines);
}
$t0 = microtime(true);
$s = MailboxWatch::run(['now' => $T]);
$secs = microtime(true) - $t0;
t_eq(5000, (int) $s['mailboxes'], 'every one of the 5,000 mailboxes was read on the first run');
t_eq(0, (int) $s['new'], 'and none of them is "new": the first run is the baseline');
t_eq(0, count(mb_events('mailbox_mass_created')) + count(mb_events('mailbox_suspicious')),
     'FIRST RUN RAISES NOTHING: 5,000 random-looking names created together would otherwise be one enormous false alarm on install');
t_ok($secs < 30, sprintf('the baseline of 5,000 mailboxes fits the 30 s budget (%.1f s)', $secs));
$s = MailboxWatch::run(['now' => $T + 300]);
t_eq(0, (int) $s['new'], 'a second run over the same mailboxes finds nothing new');

// ── Acceptance 1: 160 on 105 accounts in 8 minutes, seen over three runs ───
$r2 = "$sandbox/mb-mass";
mb_reset($r2);
mb_cpanel($r2);
for ($a = 0; $a < 110; $a++) { $acct = sprintf('cust%03d', $a); mb_acct($r2, $acct, "$acct.test"); mb_box($r2, $acct, "$acct.test", 'jane'); }
// System mailboxes cPanel keeps: never part of the inventory.
mb_box($r2, 'cust000', 'cust000.test', '_archive');
MailboxWatch::run(['now' => $T - 3600]);
$made = 0;
foreach ([[$T, 60], [$T + 240, 60], [$T + 480, 40]] as [$when, $n]) {
    for ($k = 0; $k < $n; $k++, $made++) {
        $acct = sprintf('cust%03d', $made % 105);
        mb_box($r2, $acct, "$acct.test", 'office-' . mb_rand4($made));
    }
    MailboxWatch::run(['now' => $when]);
}
$ev = mb_events('mailbox_mass_created');
t_eq(1, count($ev), 'ONE REPORT for one burst, although it was seen growing over three runs');
t_eq('critical', $ev[0]['severity'] ?? '', 'and it is critical: 160 mailboxes nobody asked for is a compromise until shown otherwise');
t_contains($ev[0]['description'] ?? '', 'Many mailboxes created: 60 on', 'the report is worded "many mailboxes created" with its counts');
t_contains($ev[0]['description'] ?? '', 'share the name pattern office-[a-z]{4}', 'and names the pattern they share');
$b = Database::fetchOne("SELECT * FROM mbw_burst WHERE kind = 'live'");
t_eq(160, (int) $b['n'], 'the burst holds all 160 once the later runs have joined it');
t_eq(105, (int) $b['accounts'], 'on 105 accounts');
t_eq(8, (int) round(((int) $b['end_ts'] - (int) $b['start_ts']) / 60), 'over the 8 minutes it took');
$l = MailboxWatch::listRows('open');
t_eq(160, $l['total'], 'ALL 160 ARE LISTED for the operator, not just the first run\'s 60');
t_eq(0, count(array_filter($l['rows'], function ($r) { return strpos($r['mailbox'], '_') === 0; })),
     'cPanel\'s own "_" system mailboxes are never listed');
t_eq('first seen by ServerScrub (within one run)', $l['rows'][0]['created_how'],
     'a creation time with no folder date says it is when ServerScrub first saw it');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) c FROM mbw_mailbox WHERE locked = 1")['c'],
     'NOTHING WAS LOCKED: the detector reports, the operator decides');

// Acceptance 5, second half: an accepted batch goes quiet.
$acc = MailboxWatch::acceptBurst((int) $b['id'], 'test-operator');
t_ok($acc['ok'], 'the operator can accept the whole batch in one action');
t_eq(0, MailboxWatch::listRows('open')['total'], 'an accepted batch leaves the open list');
MailboxWatch::run(['now' => $T + 900]);
t_eq(1, count(mb_events('mailbox_mass_created')), 'and raises nothing again on the next run');
t_eq('accept_batch', Database::fetchOne("SELECT action FROM mbw_action ORDER BY id DESC")['action'] ?? '',
     'the acceptance is logged, with who did it');

// A mailbox whose folder was made since the last look carries its own creation time.
$r9 = "$sandbox/mb-folder";
mb_reset($r9);
mb_cpanel($r9);
mb_acct($r9, "fold", "fold.test");
MailboxWatch::run(["now" => time() - 100]);
mb_box($r9, "fold", "fold.test", "office-qqqq", true);
MailboxWatch::run(["now" => time()]);
$m = Database::fetchOne("SELECT created, created_src FROM mbw_mailbox WHERE mailbox = 'office-qqqq@fold.test'");
t_eq("folder", $m["created_src"] ?? "", "a folder made since the last run gives the creation time from its date");
t_eq((int) filectime("$r9/home/fold/mail/fold.test/office-qqqq"), (int) ($m["created"] ?? 0),
     "and that time is the folder's, not the run's");

// ── Acceptance 2: under the thresholds is not a mass report ────────────────
$r3 = "$sandbox/mb-few";
mb_reset($r3);
mb_cpanel($r3);
for ($a = 0; $a < 10; $a++) { $acct = "few$a"; mb_acct($r3, $acct, "$acct.test"); }
MailboxWatch::run(['now' => $T - 3600]);
for ($k = 0; $k < 9; $k++) { $acct = 'few' . ($k % 4); mb_box($r3, $acct, "$acct.test", 'office-' . mb_rand4($k)); }
MailboxWatch::run(['now' => $T]);
t_eq(0, count(mb_events('mailbox_mass_created')), '9 mailboxes on 4 accounts is under both thresholds: no mass report');
for ($k = 0; $k < 50; $k++) { mb_box($r3, 'few9', 'few9.test', 'list' . $k); }
MailboxWatch::run(['now' => $T + 7200]);
t_eq(0, count(mb_events('mailbox_mass_created')), '50 on one account is one customer setting up mail: no mass report');

// ── Acceptance 3: random name AND new address, by webmail and by SMTP ──────
$r4 = "$sandbox/mb-new";
mb_reset($r4);
mb_cpanel($r4);
mb_acct($r4, 'acme', 'acme.test');
mb_box($r4, 'acme', 'acme.test', 'jane');
MailboxWatch::run(['now' => $T - 7200]);
foreach (['office-qzvk', 'office-xjrb', 'mark.taylor', 'office-pwla'] as $n) { mb_box($r4, 'acme', 'acme.test', $n); }
MailboxWatch::run(['now' => $T - 3600]);
$ml = [mb_syslog($T - 40 * 86400) . ' h dovecot: imap-login: Login: user=<jane@acme.test>, method=PLAIN, rip=198.51.100.7, lip=192.0.2.1, mpid=1, TLS',
       mb_syslog($T - 2 * 86400) . ' h dovecot: imap-login: Login: user=<jane@acme.test>, method=PLAIN, rip=198.51.100.7, lip=192.0.2.1, mpid=2, TLS',
       mb_syslog($T - 60) . ' h dovecot: imap-login: Login: user=<office-qzvk@acme.test>, method=PLAIN, rip=127.0.0.1, lip=127.0.0.1, mpid=3',
       mb_syslog($T - 50) . ' h dovecot: imap-login: Login: user=<mark.taylor@acme.test>, method=PLAIN, rip=203.0.113.51, lip=192.0.2.1, mpid=4, TLS'];
file_put_contents("$r4/var/log/maillog", implode("\n", $ml) . "\n");
file_put_contents("$r4/usr/local/cpanel/logs/session_log",
    '[' . date('Y-m-d H:i:s O', $T - 60) . '] info [webmaild] 203.0.113.50 NEW office-qzvk@acme.test:AbCdEf address=203.0.113.50,app=webmaild,creator=office-qzvk@acme.test,method=handle_form_login,path=form,possessed=0' . "\n"
  . '[' . date('Y-m-d H:i:s O', $T - 90) . '] info [cpaneld] 198.51.100.9 NEW acme:GhIjKl address=198.51.100.9,app=cpaneld,creator=acme,method=handle_form_login,path=form,possessed=0' . "\n");
file_put_contents("$r4/var/log/exim_mainlog",
    date('Y-m-d H:i:s', $T - 40) . ' 1aBcDe-000001-AB <= office-xjrb@acme.test H=(client) [198.51.100.7]:52344 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=no A=dovecot_login:office-xjrb@acme.test S=1234 id=a@b' . "\n"
  . date('Y-m-d H:i:s', $T - 30) . ' 1aBcDe-000002-AB <= office-pwla@acme.test H=(client) [203.0.113.52]:52345 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=no A=dovecot_login:office-pwla@acme.test S=1234 id=c@d' . "\n");
$s = MailboxWatch::run(['now' => $T]);
$listed = [];
foreach (MailboxWatch::listRows('open')['rows'] as $r) { $listed[$r['mailbox']] = $r; }
t_ok(isset($listed['office-qzvk@acme.test']), 'WEBMAIL: a random-named new mailbox signing in from an address nobody on the account uses is listed');
t_eq('203.0.113.50', $listed['office-qzvk@acme.test']['address'] ?? '',
     'with the webmail address from session_log, not the 127.0.0.1 Dovecot sees behind webmail');
t_ok(isset($listed['office-pwla@acme.test']), 'SMTP: the same through an authenticated send is listed');
t_eq(1, $listed['office-pwla@acme.test']['sent'] ?? 0, 'and the message it sent is counted');
t_ok(!isset($listed['office-xjrb@acme.test']), 'a random name from the address a colleague uses is not listed: an address alone or a name alone is never enough');
t_ok(!isset($listed['mark.taylor@acme.test']), 'a normal name from a new address is not listed');
$sus = mb_events('mailbox_suspicious');
t_eq(2, count($sus), 'two reports, one per listed mailbox');
t_eq('high', $sus[0]['severity'] ?? '', 'high, with 40 days of sign-in history behind the judgment');
t_eq('', $s['learning'], 'with more than 30 days of history the rule is no longer "still learning"');
MailboxWatch::run(['now' => $T + 300]);
t_eq(2, count(mb_events('mailbox_suspicious')), 'reported once per mailbox, not once per run');
t_ok((bool) Database::fetchOne("SELECT 1 x FROM mbw_addr WHERE account = 'acme' AND mailbox = '' AND ip = '198.51.100.9'"),
     'the account owner\'s cPanel sign-in is part of "other users of the account"');

// ── Req 4: lock is read back; unlock restores exactly; run() never locks ────
$state = [];
$calls = [];
$working = true;
MailboxInventory::$run = function (array $argv) use (&$state, &$calls, &$working) {
    $calls[] = implode(' ', $argv);
    if (strpos($argv[0], 'uapi') !== false) {
        $fn = $argv[4] ?? '';
        if ($fn === 'list_pops_with_disk') {
            $rows = [];
            foreach ($state as $mb => $s) { $rows[] = ['email' => $mb, 'suspended_login' => (int) $s['login'], 'suspended_outgoing' => (int) $s['outgoing']]; }
            return ['rc' => 0, 'out' => json_encode(['result' => ['data' => $rows, 'status' => 1]])];
        }
        $mb = substr((string) ($argv[5] ?? ''), 6);
        if ($working && isset($state[$mb])) {
            $map = ['suspend_login' => ['login', true], 'unsuspend_login' => ['login', false],
                    'suspend_outgoing' => ['outgoing', true], 'unsuspend_outgoing' => ['outgoing', false]];
            if (isset($map[$fn])) { $state[$mb][$map[$fn][0]] = $map[$fn][1]; }
        }
        return ['rc' => 0, 'out' => '{"result":{"status":1}}'];
    }
    return ['rc' => 0, 'out' => ''];
};
$state = ['office-qzvk@acme.test' => ['login' => false, 'outgoing' => false],
          'office-pwla@acme.test' => ['login' => false, 'outgoing' => true]];
MailboxWatch::run(['now' => $T + 600]);
t_eq(0, count(array_filter($calls, function ($c) { return strpos($c, 'suspend') !== false; })),
     'THE DETECTOR NEVER LOCKS: a run made no suspend call at all');
$body = t_code($repo . '/backend/lib/MailboxWatch.php');
$inLockFns = substr_count(t_fn_body($body, 'lock', 'php') . t_fn_body($body, 'unlock', 'php'), 'MailboxLock::');
t_eq(substr_count($body, 'MailboxLock::'), $inLockFns,
     'and MailboxLock is reached only from lock() and unlock(), the operator\'s actions');

t_eq(false, MailboxWatch::lock('office-qzvk@acme.test', 'op', false)['ok'], 'lock without the confirmation does nothing');
$r = MailboxWatch::lock('office-qzvk@acme.test', 'op', true);
t_ok($r['ok'], 'lock suspends sign-in and sending');
t_contains($r['reason'], 'read back', 'and calls it locked only because the state was read back');
t_ok(in_array('doveadm kick office-qzvk@acme.test', $calls, true), 'open IMAP/POP (and so webmail) sessions are ended');
t_eq(0, count(array_filter($calls, function ($c) { return preg_match('/passwd|password|shadow/i', $c); })),
     'no command touched a password');
t_eq('op', Database::fetchOne("SELECT locked_by FROM mbw_mailbox WHERE mailbox = 'office-qzvk@acme.test'")['locked_by'] ?? '',
     'who locked it is recorded');
$r = MailboxWatch::unlock('office-qzvk@acme.test', 'op', true);
t_ok($r['ok'] && $state['office-qzvk@acme.test'] === ['login' => false, 'outgoing' => false], 'unlock restores sign-in and sending');

MailboxWatch::lock('office-pwla@acme.test', 'op', true);
MailboxWatch::unlock('office-pwla@acme.test', 'op', true);
t_eq(['login' => false, 'outgoing' => true], $state['office-pwla@acme.test'],
     'UNLOCK RESTORES EXACTLY: a mailbox already barred from sending before the lock is still barred after unlock');

$working = false;
$r = MailboxWatch::lock('office-qzvk@acme.test', 'op', true);
t_eq(false, $r['ok'], 'when cPanel accepts the call but the state does not change, it is NOT called locked');
t_contains($r['reason'], 'not locked: read back sign-in allowed', 'and the reason says what was read back');
t_eq(0, (int) Database::fetchOne("SELECT locked FROM mbw_mailbox WHERE mailbox = 'office-qzvk@acme.test'")['locked'],
     'and the list does not show it locked');
$working = true;
t_eq(2, count(mb_events('mailbox_unlock')), 'every unlock is logged');

MailboxInventory::$run = null;

// Still learning: the same judgment, said plainly, at lower severity.
$r4b = "$sandbox/mb-learn";
mb_reset($r4b);
mb_cpanel($r4b);
mb_acct($r4b, 'beta', 'beta.test');
MailboxWatch::run(['now' => $T - 7200]);
mb_box($r4b, 'beta', 'beta.test', 'office-kzrv');
MailboxWatch::run(['now' => $T - 3600]);
file_put_contents("$r4b/var/log/exim_mainlog",
    date('Y-m-d H:i:s', $T - 30) . ' 1aBcDe-000003-AB <= office-kzrv@beta.test H=(c) [203.0.113.60]:1 P=esmtpsa A=dovecot_login:office-kzrv@beta.test S=1 id=e@f' . "\n");
$s = MailboxWatch::run(['now' => $T]);
$sus = mb_events('mailbox_suspicious');
t_contains($s['learning'], 'still learning', 'with under 30 days of sign-ins the status says "still learning"');
t_eq('medium', $sus[0]['severity'] ?? '', 'and a listing made on short history is medium, not high');
t_contains($sus[0]['description'] ?? '', 'still learning', 'and says why');

// ── Acceptance 6: a restore is silent for rule 2; a missing log is "not checked" ──
$r5 = "$sandbox/mb-restore";
mb_reset($r5);
mb_cpanel($r5);
for ($a = 0; $a < 8; $a++) { mb_acct($r5, "rs$a", "rs$a.test"); }
MailboxWatch::run(['now' => $T - 3600]);
$old = $T - 400 * 86400;
for ($k = 0; $k < 12; $k++) { $acct = 'rs' . ($k % 6); mb_box($r5, $acct, "$acct.test", 'office-' . mb_rand4(500 + $k), true, $old); }
file_put_contents("$r5/var/log/exim_mainlog",
    date('Y-m-d H:i:s', $T - 30) . ' 1aBcDe-000004-AB <= office-' . mb_rand4(500) . '@rs0.test H=(c) [203.0.113.70]:1 P=esmtpsa A=dovecot_login:office-' . mb_rand4(500) . '@rs0.test S=1 id=g@h' . "\n");
$s = MailboxWatch::run(['now' => $T]);
t_eq(0, count(mb_events('mailbox_suspicious')),
     'RESTORE: mailboxes whose folders are a year older than the mailboxes came back with their mail; they are not "new" for rule 2');
$ev = mb_events('mailbox_mass_created');
t_eq(1, count($ev), 'the batch is still listed as many mailboxes created (req 6)');
t_eq('medium', $ev[0]['severity'] ?? '', 'but not critical: most folders older than the mailboxes is what a restore looks like');
t_contains($ev[0]['description'] ?? '', 'restore or migration', 'and the report says so');
$nc = array_values(array_filter($s['sources'], function ($x) { return !$x['ok']; }));
t_ok((bool) array_filter($nc, function ($x) { return strpos($x['reason'], 'not checked: log not found') === 0 && strpos($x['name'], 'session_log') !== false; }),
     'a missing session_log is reported as "not checked: log not found", never as "no webmail sign-ins"');

// ── Plain Linux: Dovecot passwd-file, Postfix SASL, Roundcube ──────────────
$r6 = "$sandbox/mb-linux";
mb_reset($r6);
foreach (['etc/dovecot', 'var/log/roundcubemail', 'var/vmail/lin.test/alice'] as $d) { @mkdir("$r6/$d", 0755, true); }
$u = "alice@lin.test:{SHA512-CRYPT}" . HASH_SENTINEL . ":5000:5000::/var/vmail/lin.test/alice::\n"
   . "bob@lin.test:{SHA512-CRYPT}" . HASH_SENTINEL . ":5000:5000::/var/vmail/lin.test/bob::\n"
   . "localonly:{PLAIN}x:5000:5000::/tmp::\n";
file_put_contents("$r6/etc/dovecot/users", $u);
MailboxInventory::$run = function (array $argv) { return ['rc' => 1, 'out' => '']; };
$s = MailboxWatch::run(['now' => $T - 3600]);
t_eq('linux', $s['platform'], 'no cPanel: the plain Linux path is taken');
t_eq(2, (int) $s['mailboxes'], 'both virtual mailboxes are read from the Dovecot passwd-file');
file_put_contents("$r6/etc/dovecot/users",
    "office-qzvk@lin.test:{SHA512-CRYPT}" . HASH_SENTINEL . ":5000:5000::/var/vmail/lin.test/office-qzvk::\n"
  . "office-xjrb@lin.test:{SHA512-CRYPT}" . HASH_SENTINEL . ":5000:5000::/var/vmail/lin.test/office-xjrb::\n", FILE_APPEND);
MailboxWatch::run(['now' => $T - 1800]);
file_put_contents("$r6/var/log/maillog",
    mb_syslog($T - 35 * 86400) . " h dovecot: imap-login: Login: user=<alice@lin.test>, method=PLAIN, rip=198.51.100.20, lip=192.0.2.2, mpid=9, TLS\n"
  . mb_syslog($T - 86400) . " h dovecot: imap-login: Login: user=<alice@lin.test>, method=PLAIN, rip=198.51.100.20, lip=192.0.2.2, mpid=9, TLS\n"
  . mb_syslog($T - 40) . " h postfix/submission/smtpd[812]: 4AbC1D2: client=unknown[203.0.113.80], sasl_method=PLAIN, sasl_username=office-qzvk@lin.test\n");
file_put_contents("$r6/var/log/roundcubemail/userlogins.log",
    '[' . date('d-M-Y H:i:s O', $T - 20) . ']: <a1b2c3> Successful login for office-xjrb@lin.test (ID: 4) from 203.0.113.81 in session a1b2c3' . "\n");
MailboxWatch::run(['now' => $T]);
$listed = array_column(MailboxWatch::listRows('open')['rows'], 'via', 'mailbox');
t_eq('smtp', $listed['office-qzvk@lin.test'] ?? '', 'Linux SMTP: a Postfix SASL send from a new address is listed');
t_eq('webmail', $listed['office-xjrb@lin.test'] ?? '', 'Linux webmail: a Roundcube sign-in from a new address is listed');

$dump = '';
foreach (['mbw_mailbox', 'mbw_account', 'mbw_addr', 'mbw_burst', 'mbw_action', 'security_events', 'settings'] as $t) {
    $dump .= json_encode(Database::fetchAll("SELECT * FROM $t"));
}
foreach (glob(SG_LOGS . '/*') ?: [] as $f) { $dump .= (string) @file_get_contents($f); }
t_ok(strpos($dump, 'NEVERSTOREME') === false,
     'REQ 7: the hash on the same line of the Dovecot passwd-file reached no table, setting or log');

// Linux lock: refused unless Dovecot reads the deny list.
MailboxInventory::$run = function (array $argv) { return ['rc' => 0, 'out' => 'passdb {\n driver = pam\n}']; };
$r = MailboxWatch::lock('office-qzvk@lin.test', 'op', true);
t_eq(false, $r['ok'], 'Linux: with no deny passdb configured, lock refuses instead of claiming a lock that does not hold');
t_contains($r['reason'], 'not available', 'and says it is not available');
MailboxInventory::$run = function (array $argv) {
    if ($argv[0] === 'doveconf') { return ['rc' => 0, 'out' => "passdb {\n  args = " . MailboxLock::DENY_FILE . "\n  deny = yes\n  driver = passwd-file\n}"]; }
    if ($argv[0] === 'postconf') { return ['rc' => 0, 'out' => 'dovecot']; }
    return ['rc' => 0, 'out' => ''];
};
$r = MailboxWatch::lock('office-qzvk@lin.test', 'op', true);
t_ok($r['ok'], 'Linux: with the deny passdb in place, lock adds the mailbox to the list and reads it back');
t_eq(['office-qzvk@lin.test'], MailboxLock::denyList(), 'the deny list holds the mailbox name and nothing else');
t_ok(strpos((string) file_get_contents($r6 . MailboxLock::DENY_FILE), 'NEVERSTOREME') === false, 'and no hash');
t_ok(MailboxWatch::unlock('office-qzvk@lin.test', 'op', true)['ok'] && MailboxLock::denyList() === [],
     'Linux unlock removes it again');

// Linux with no mailbox list at all.
$r7 = "$sandbox/mb-none";
mb_reset($r7);
MailboxInventory::$run = function (array $argv) { return ['rc' => 1, 'out' => '']; };
$s = MailboxWatch::run(['now' => $T]);
$reasons = implode(' | ', array_column($s['sources'], 'reason'));
t_contains($reasons, 'not checked: no Dovecot passwd-file or Postfix virtual mailbox map found',
           'no mailbox list is "not checked", not "no mailboxes"');
t_contains($reasons, 'not checked: log not found', 'and no mail log is "not checked" too');

// ── Log positions ──────────────────────────────────────────────────────────
$r8 = "$sandbox/mb-pos";
mb_reset($r8);
@mkdir("$r8/var/log", 0755, true);
file_put_contents("$r8/var/log/exim_mainlog", date('Y-m-d H:i:s', $T) . ' x <= a@b.test H=(c) [203.0.113.9]:1 A=dovecot_login:a@b.test S=1' . "\n");
t_eq(1, count(MailboxSignins::readOne('/var/log/exim_mainlog', 'exim', 100, $T)['events']), 'a new line is read');
t_eq(0, count(MailboxSignins::readOne('/var/log/exim_mainlog', 'exim', 100, $T)['events']),
     'and not again: reading resumes from where the last run stopped');
file_put_contents("$r8/var/log/exim_mainlog", "\n");
t_contains(MailboxSignins::readOne('/var/log/exim_mainlog', 'exim', 100, $T)['reason'], 'rotated',
           'a log shorter than the saved position was rotated, and the status says the old end was not read');
$lines = '';
for ($i = 0; $i < 30; $i++) { $lines .= "noise $i\n"; }
file_put_contents("$r8/var/log/maillog", $lines);
t_contains(MailboxSignins::readOne('/var/log/maillog', 'dovecot', 10, $T)['reason'], '10 lines read',
           'the line budget holds, and what is left over is said, not dropped');

t_eq(null, MailboxSignins::parse(mb_syslog($T) . ' h dovecot: imap-login: Login: user=<a@b.test>, rip=::1, lip=::1', 'dovecot', (int) date('Y'), $T),
     'loopback is the webmail proxy, never recorded as a sign-in address');

// ── 4.43.0 wiring: lock details ────────────────────────────────────────────
$r10 = "$sandbox/mb-wire";
mb_reset($r10);
$seen = [];
MailboxInventory::$run = function (array $argv) use (&$seen) {
    $seen[] = $argv;
    if (($argv[4] ?? '') === 'list_pops_with_disk') {
        // cPanel's documented shape: the account's own row is "Main Account".
        return ['rc' => 0, 'out' => json_encode(['apiversion' => 3, 'result' => ['status' => 1, 'data' => [
            ['email' => 'Main Account', 'login' => 'acme', 'suspended_login' => 1, 'suspended_outgoing' => 1],
            ['email' => 'office-qzvk@acme.test', 'login' => 'office-qzvk@acme.test', 'suspended_login' => 0, 'suspended_outgoing' => 0]]]])];
    }
    return ['rc' => 0, 'out' => ''];
};
$st = MailboxLock::state('office-qzvk@acme.test', 'acme', true);
t_eq([true, false, false], [$st['ok'], $st['login'], $st['outgoing']],
     'the mailbox\'s own row is read, never the "Main Account" row beside it (which here is suspended)');
t_ok(in_array('email=office-qzvk', $seen[0], true) && in_array('no_disk=1', $seen[0], true),
     'the read-back asks cPanel for this one mailbox without disk usage, not the whole domain with sizes');

// Linux: a deny list after the real passdb is never reached.
MailboxInventory::$run = function (array $argv) {
    if ($argv[0] === 'doveconf') {
        return ['rc' => 0, 'out' => "passdb {\n  args = /etc/dovecot/users\n  driver = passwd-file\n}\npassdb {\n  args = "
                                    . MailboxLock::DENY_FILE . "\n  deny = yes\n  driver = passwd-file\n}"];
    }
    return ['rc' => 0, 'out' => 'dovecot'];
};
t_contains(MailboxLock::linuxDenyActive(), 'not the first passdb',
           'a deny passdb after the real one would let the right password in; Lock refuses rather than claim it');

// Linux: an SMTP session that already sent is ended, found from the mail log.
@mkdir("$r10/var/log", 0755, true);
@mkdir("$r10/proc/4242", 0755, true);
@mkdir("$r10/proc/4343", 0755, true);
file_put_contents("$r10/proc/4242/comm", "smtpd\n");
file_put_contents("$r10/proc/4343/comm", "bash\n");
file_put_contents("$r10/var/log/maillog",
    mb_syslog($T) . " h postfix/submission/smtpd[4242]: 4AbC1: client=unknown[203.0.113.80], sasl_method=PLAIN, sasl_username=office-qzvk@lin.test\n"
  . mb_syslog($T) . " h postfix/smtpd[4343]: 4AbC2: client=unknown[203.0.113.80], sasl_method=PLAIN, sasl_username=office-qzvk@lin.test\n"
  . mb_syslog($T) . " h postfix/smtpd[4444]: 4AbC3: client=unknown[198.51.100.1], sasl_method=PLAIN, sasl_username=colleague@lin.test\n");
$kills = [];
MailboxInventory::$run = function (array $argv) use (&$kills) { if ($argv[0] === 'kill') { $kills[] = $argv[2]; } return ['rc' => 0, 'out' => '']; };
t_eq(1, MailboxLock::endSmtpSessions('office-qzvk@lin.test'), 'the Postfix process that signed this mailbox in is ended');
t_eq(['4242'], $kills, 'and only one still running as smtpd: a reused number now running something else, and colleagues\' sessions, are left alone');

// ── 4.43.0 wiring: where it is reached from ────────────────────────────────
$api = t_code($repo . '/backend/api/index.php');
$route = t_fn_body($api, 'routeMailboxes', 'php');
t_contains($route, "Auth::requireRole('admin', \$user);", 'the mailbox list and its actions are admin only: they hold customers\' mailbox names and addresses');
t_contains($route, "empty(\$body['confirm'])", 'the API refuses Lock and Unlock without the panel\'s confirmation');
t_contains($api, "case 'mailboxes':  \$response = routeMailboxes(", 'and the route is dispatched');
$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'mbwAct'), 'uiConfirm(', 'the panel asks before Lock and Unlock');
t_contains(t_fn_body($js, 'loadMailGuard'), 'mbwEnsureTab()', 'the Mailboxes tab is put on Spam Monitor when the page loads');
$inst = t_shell($repo . '/install.sh');
t_eq(2, substr_count($inst, 'backend/cron/mailbox-watch.php >>'),
     'the 5-minute watch is scheduled on install AND by --register-only, since update.sh runs the old copy of itself');
t_contains($inst, 'wp-login-guard.php mailbox-watch.php; do', 'and the installer checks the line is really there afterwards');
t_contains($inst, 'backend/install/mailbox-lock-setup.sh" "${INSTALL_DIR}"', 'the Linux Dovecot deny list is set up by install and update');
t_contains(t_shell($repo . '/uninstall.sh'), 'mailbox-lock-setup.sh" --remove', 'and taken out by uninstall');
t_contains(t_code($repo . '/backend/cli/serverscrub.php'), "case 'mailboxes':", 'the commands are reachable as serverscrub mailboxes');
MailboxInventory::$root = '';
MailboxSignins::$root = '';
MailboxInventory::$run = null;
