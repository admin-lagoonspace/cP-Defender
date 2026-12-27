<?php
/**
 * Mail Shield on Postfix (SERV-144): the panel side.
 *
 * On a plain Linux server with Postfix, Mail Shield answered "not available:
 * Exim is not installed" and did nothing. The user: "there should be
 * absolutely no difference in both installations". The milter now runs the
 * same inspector (tests/test_mailshield_postfix.py); this checks what the
 * product says and keeps about it:
 *
 *  - turning it on and off writes only the policy file the milter re-reads;
 *    main.cf is never touched here;
 *  - the panel says "NOT scanning" whenever the milter is not in force,
 *    because Postfix is set to accept mail when the milter is down;
 *  - quarantined mail stays on Postfix's hold queue and is listed, released
 *    (postsuper -H, delivered once, not scanned again) and deleted
 *    (postsuper -d, logged first) like Exim's;
 *  - it is not counted as held-up mail nor pruned as stale queue (req 22);
 *  - a refusal is counted only when Postfix's own log line confirms it (req 25).
 */
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/MailShield.php';
require_once dirname(__DIR__) . '/backend/lib/MailShieldStore.php';
require_once dirname(__DIR__) . '/backend/lib/MailQueue.php';

$repo = dirname(__DIR__);
$box = sys_get_temp_dir() . '/sg-mspf-' . getmypid() . '-' . bin2hex(random_bytes(4));
register_shutdown_function(function () use ($box) {
    if (!is_dir($box)) { return; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($box);
});
foreach (['etc', 'pending', 'store', 'hold', 'daemon'] as $d) { @mkdir("$box/$d", 0700, true); }
file_put_contents("$box/daemon/sendlimit_milter.py", "# stand-in\n");
MailShield::overrideForTests([
    'acls' => "$box/acls", 'etc' => "$box/etc", 'libexec' => "$box/libexec", 'pending' => "$box/pending",
    'store' => "$box/store", 'backup' => "$box/backup", 'inspector' => "$repo/backend/daemon/mailshield_inspect.py",
    'milter' => "$box/daemon/sendlimit_milter.py",
], ['exim' => null, 'build' => null, 'restart' => null, 'python' => null]);
$rp = new ReflectionProperty('MailShield', 'python');
if (PHP_VERSION_ID < 80100) { $rp->setAccessible(true); }
$rp->setValue(null, '/usr/bin/python3');        // the check that it is 3.6+ is not what is tested here
MailShield::$mta = 'postfix';
MailServer::$probe = function () { return ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix']; };
MailShieldStore::$postfixHoldDir = "$box/hold";
MailShield::ensureSchema();
$milterUp = ['enforced' => true, 'reason' => ''];
$milterDown = ['enforced' => false, 'reason' => 'the milter is not answering (systemctl status serverscrub-sendlimit)'];

// -- available, and what turning it on writes ----------------------------------
$av = MailShield::availability();
t_ok($av['available'] && $av['mta'] === 'postfix', 'on Postfix with the ServerScrub milter, Mail Shield is available (it said "Exim is not installed")');
MailShield::$milterProbe = $milterUp;
$en = MailShield::enable('test');
t_ok(!empty($en['success']) && empty($en['warning']), 'turning it on succeeds');
$pol = json_decode((string) @file_get_contents("$box/etc/policy.json"), true);
t_ok(is_array($pol) && $pol['enabled'] === true, 'and writes the policy file the milter re-reads per message');
t_eq("$box/pending", $pol['pending_dir'] ?? '', 'with the pending folder the store reads quarantine notes from');
t_eq('1', Database::setting('ms_enabled', '0'), 'recorded as on');
$st = MailShield::status();
t_ok($st['scanning'] && $st['live'], 'status: scanning, because the milter is in force');
t_contains($st['script_mail'], 'scanned too', 'and says script mail is scanned on Postfix (on Exim it is not)');
if ($av['clamd'] === null) {
    t_contains($st['script_mail'], 'Missing on this server: virus scan', 'and with no clamd the missing virus scan is named, not implied');
}

// -- NOT scanning, said ------------------------------------------------------------
MailShield::$milterProbe = $milterDown;
$st = MailShield::status();
t_ok($st['enabled'] && !$st['scanning'] && !$st['live'], 'milter down: on, but NOT scanning');
t_contains($st['live_reason'], 'not answering', 'with why');
t_ok($st['script_mail_scanned'] === false && strpos($st['script_mail'], 'NOT scanned') !== false, 'and script mail is not claimed as scanned while the milter is down');
$js = (string) file_get_contents("$repo/frontend/js/app.js");
t_contains(t_fn_body($js, 'loadMailShield'), 'Mail Shield NOT scanning:</strong>', 'the panel words it "Mail Shield NOT scanning"');
t_contains(t_fn_body($js, 'loadMailShield'), "'ON BUT NOT SCANNING'", 'and the badge says so');
$pc = MailShield::presenceCheck(true);
t_ok($pc['checked'] && !$pc['present'], 'the hourly check notices');
$ev = Database::fetchOne("SELECT description FROM security_events WHERE type = 'mailshield' ORDER BY id DESC LIMIT 1");
t_contains((string) ($ev['description'] ?? ''), 'NOT scanning', 'and raises an event saying mail flows unscanned');
$en = MailShield::enable('test');
t_contains((string) ($en['warning'] ?? ''), 'NOT scanning', 'turning it on while the milter is down says it is NOT scanning');
MailShield::$milterProbe = $milterUp;

// -- counting from Postfix's log (req 25) --------------------------------------------
MailShield::beginPass();
$b = 1797624000;
MailShield::noteLine('Dec 18 15:00:01 host serverscrub-mailshield: 4F1A2B3C4D: ServerScrub-MailShield: v=1 id=4F1A2B3C4D a=refuse dir=out scan=ok rule=malware rules=malware sig=Eicar mbox=box@shop.test tx=0 size=900 att=1 ms=4 cms=2', $b);
t_ok(MailShield::noteLine('Dec 18 15:00:01 host postfix/cleanup[42]: 4F1A2B3C4D: milter-reject: END-OF-MESSAGE from x[192.0.2.1]: 5.7.1 Message refused by content policy; from=<a@b> to=<c@d>', $b),
     'Postfix\'s milter-reject line is recognised');
MailShield::flushPass();
$n = Database::fetchOne("SELECT SUM(n) AS n FROM mail_shield_counts WHERE outcome = 'refused' AND dir = 'out' AND rule = 'malware'");
t_eq(1, (int) ($n['n'] ?? 0), 'and counts as refused (outbound, malware) only because Postfix confirmed it');
MailShield::noteLine('Dec 18 15:00:02 host serverscrub-mailshield: 5A6B7C8D9E: ServerScrub-MailShield: v=1 id=5A6B7C8D9E a=quarantine dir=in scan=ok rule=exec rules=exec sig=- mbox=- tx=0 size=900 att=1 ms=4 cms=2', $b);
// Postfix's own words, as logged on testlinux: the reason is not in them.
t_ok(MailShield::noteLine('Dec 18 15:00:02 host postfix/cleanup[42]: 5A6B7C8D9E: milter-hold: END-OF-MESSAGE from localhost[127.0.0.1]: milter triggers HOLD action; from=<a@b> to=<c@d>', $b),
     'Postfix\'s hold line for a message we quarantined is ours: not read as a failing relay');
t_ok(!MailShield::noteLine('Dec 18 15:00:03 host postfix/cleanup[42]: 5A6B7C8DFF: milter-hold: END-OF-MESSAGE from localhost[127.0.0.1]: milter triggers HOLD action; from=<a@b> to=<c@d>', $b),
     'a hold that was not ours (the sending limit) is left to the normal reading');

$collect = t_fn_body((string) file_get_contents("$repo/backend/lib/MailGuard.php"), 'collect', 'php');
t_contains($collect, "strpos(\$line, 'milter-') !== false", 'and Spam Monitor\'s log read hands Postfix\'s milter-reject/milter-hold lines to Mail Shield (they do not say "MailShield")');

// -- the store on Postfix --------------------------------------------------------------
$runs = [];
Postfix::$run = function (string $cmd) use (&$runs, $box) {
    $runs[] = $cmd;
    if (strpos($cmd, 'postcat') !== false) {
        return ['out' => "*** HEADER EXTRACTED 5A6B7C8D9E ***\nFrom: a@b\nSubject: Invoice\n  attached\nTo: c@d\n", 'rc' => 0];
    }
    // Quotes are ' on Linux and " on Windows (escapeshellarg).
    if (preg_match('/postsuper[\'"]?((?: -[dH] [\'"]?\w+[\'"]?)+)/', $cmd, $m)) {
        preg_match_all('/-([dH]) [\'"]?(\w+)[\'"]?/', $m[1], $mm, PREG_SET_ORDER);
        foreach ($mm as $x) { @unlink("$box/hold/" . $x[2]); }
        return ['out' => 'postsuper: ' . ($mm[0][1] === 'd' ? 'Deleted' : 'Released from hold') . ': ' . count($mm) . ' messages', 'rc' => 0];
    }
    return ['out' => '', 'rc' => 0];
};
foreach (['5A6B7C8D9E', '5A6B7C8D9F', '5A6B7C8DA0'] as $i => $id) {
    file_put_contents("$box/hold/$id", 'queue file');
    file_put_contents("$box/pending/$id.json", json_encode(['id' => $id, 'ts' => time() - $i, 'dir' => 'in', 'rule' => 'exec',
        'reason' => 'executable attachment', 'sender' => "s$i@remote.test", 'rcpts' => 'c@d', 'auth' => '', 'size' => 1200,
        'atts' => [['name' => 'setup.exe', 'type' => 'application/octet-stream', 'size' => 66, 'sha256' => str_repeat('a', 64)]]]));
}
file_put_contents("$box/pending/AAAAAAAAAAAA.json", json_encode(['id' => 'AAAAAAAAAAAA', 'ts' => time()]));
$m = MailShieldStore::moveFrozen();
t_eq(3, $m['moved'], 'three held messages are recorded in the quarantine');
t_eq(1, $m['waiting'], 'one whose message is not on the hold queue yet waits, as on Exim');
t_ok(is_file("$box/hold/5A6B7C8D9E"), 'the message itself stays on Postfix\'s hold queue (re-injecting it would be scanned again)');
$l = MailShieldStore::listing();
t_eq(3, $l['total'], 'the quarantine page lists them');
t_eq('Invoice attached', MailShieldStore::detail('5A6B7C8D9E')['data']['subject'] ?? '', 'with the subject from the headers, folded line joined');
t_ok(in_array('Subject: Invoice', array_map(function ($h) { return substr($h, 0, 16); }, MailShieldStore::detail('5A6B7C8D9E')['data']['headers'] ?? []), true),
     'and the headers as text (no body)');

// Not held-up mail, not stale queue (req 22).
t_eq(['5A6B7C8D9E', '5A6B7C8D9F', '5A6B7C8DA0'], (function ($a) { sort($a); return $a; })(MailShieldStore::keptOnPostfix()),
     'the quarantined ids are known as kept on the hold queue');
t_ok(in_array('5A6B7C8D9E', MailShieldStore::parkedIds(), true), 'so MailGuard\'s held count leaves them out');
$prune = t_fn_body((string) file_get_contents("$repo/backend/lib/MailQueue.php"), 'pruneStale', 'php');
t_contains($prune, 'MailShieldStore::keptOnPostfix()', 'and pruneStale skips them');

// Release: postsuper -H, delivered once.
$runs = [];
$r = MailShieldStore::release(['5A6B7C8D9E'], 'test');
t_ok($r['success'] && $r['released'] === 1, 'release takes it off hold');
t_ok((bool) preg_grep('/postsuper[\'"]? -H [\'"]?5A6B7C8D9E/', $runs), 'with postsuper -H (delivered to the original recipients, not scanned again)');
t_ok(!preg_grep('/postsuper[\'"]? -d/', $runs), 'and nothing deleted');
$r2 = MailShieldStore::release(['5A6B7C8D9E'], 'test');
t_eq(0, $r2['released'], 'a second release does nothing: delivered once');

// Delete: logged first, postsuper -d.
$runs = [];
$d = MailShieldStore::delete(['5A6B7C8D9F'], 'test');
t_ok($d['success'] && $d['deleted'] === 1 && (bool) preg_grep('/postsuper[\'"]? -d [\'"]?5A6B7C8D9F/', $runs), 'delete removes it with postsuper -d');
t_ok(!is_file("$box/hold/5A6B7C8D9F"), 'from the hold queue');

// Released on the queue page instead: not left "held".
@unlink("$box/hold/5A6B7C8DA0");
$m = MailShieldStore::moveFrozen();
t_eq(1, $m['gone'], 'a message that left the hold queue outside Mail Shield is noticed');
t_eq(0, MailShieldStore::listing()['total'], 'and is no longer listed as held');

// -- off ---------------------------------------------------------------------------------
$dis = MailShield::disable('test');
$pol = json_decode((string) @file_get_contents("$box/etc/policy.json"), true);
t_ok(!empty($dis['success']) && $pol['enabled'] === false, 'turning it off writes enabled=false; the milter stops inspecting with the next message');

// -- cPanel unchanged ------------------------------------------------------------------
MailShield::$mta = 'exim';
MailServer::$probe = function () { return ['mta' => 'exim', 'flavour' => 'cpanel', 'label' => 'Exim (cPanel)']; };
t_eq('exim', MailShield::availability()['mta'], 'on Exim the Exim path is used, as before');
t_ok(MailShieldStore::isId('1xJFfR-00000008NE-2f') && !MailShieldStore::isId('5A6B7C8D9E'), 'and only Exim ids are quarantine ids there');
t_eq([], MailShieldStore::keptOnPostfix(), 'and nothing is treated as kept on a Postfix hold queue');
Postfix::$run = null;
MailServer::$probe = null;
MailShield::$mta = null;
MailShield::$milterProbe = null;
