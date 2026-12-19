<?php
/**
 * Quick reads every file in an account home, says so, and only reports
 * what it finds in trash, logs/stats and mail (SERV-129).
 *
 * The user, 18 Dec 2026: "check every single file within each cpanel account
 * and not just public html". Quick already walked whole homes (4.37.11), but
 * ~/.trash was pruned by name, programs in ~/logs, ~/access-logs and
 * ~/tmp/{awstats,analog,webalizer} were excluded with the logs themselves
 * (16 Dec), and a mail-heavy account could spend the 1,000,000-file bound on
 * messages before reaching ~/ root folders. Now: public_html first, the rest
 * of ~ next, mail last; quick reads only mail carrying code; trash, programs
 * in logs/stats and quick's mail hits are left in place and labelled; a
 * finished scan lists what it did not read. Inert fixtures only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$H  = "$sb/home/acct";
$mk = function (string $rel, string $body) use ($H) { @mkdir(dirname("$H/$rel"), 0755, true); file_put_contents("$H/$rel", $body); };
$mk('public_html/index.php', "<?php echo 1;\n");
$mk('zzz-top.php', "<?php echo 2;\n");
$mk('.trash/shell.php', "<?php echo 3;\n");
$mk('public_html/.trash/x.php', "<?php echo 4;\n");
$mk('tmp/awstats/awstats122026.example.com.txt', 'attack strings ' . str_repeat('x', 10));
$mk('tmp/awstats/up.php', "<?php echo 5;\n");
$mk('tmp/analog/3/cache', 'text cache');
$mk('tmp/webalizer/elfbin', "\x7fELF\x02\x01\x01" . str_repeat("\0", 20));
$mk('logs/run', "#!/bin/sh\necho inert\n");
$mk('logs/modsec2.gz', 'gz-ish');
$mk('mail/example.com/bob/cur/1.M1,S=1:2,S', "Subject: hi\r\n\r\nplain text only\r\n");
$mk('mail/example.com/bob/new/2.M2,S=1', "Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nTVqQ\r\n");
$mk('mail/example.com/bob/cur/3.M3,S=1:2,S', "Content-Disposition: attachment; filename=report.docx\r\n\r\nUEsD\r\n");
$mk('mail/x.php', "<?php echo 6;\n");
$mk('mail/example.com/bob/dovecot.index', 'index');

t_eq('invoice.pdf.exe', Scanner::mailCodeAttachment((string) file_get_contents("$H/mail/example.com/bob/new/2.M2,S=1")), 'the last extension after a double one decides');
t_eq(null, Scanner::mailCodeAttachment("filename=\"report.docx\"\r\nname=photo.jpg"), 'documents and pictures are not code');
t_eq('macro.xlsm', Scanner::mailCodeAttachment("Content-Type: x; name*=utf-8''macro.xlsm"), 'an RFC 2231 name is read too');

$sc  = new Scanner();
$ref = new ReflectionClass(Scanner::class);
$set = function (string $prop, $v) use ($sc, $ref) { $p = $ref->getProperty($prop); $p->setAccessible(true); $p->setValue($sc, $v); };
$get = function (string $prop) use ($sc, $ref) { $p = $ref->getProperty($prop); $p->setAccessible(true); return $p->getValue($sc); };
$walk = function (string $fn) use ($sc, $ref, $H): array {
    $m = $ref->getMethod($fn); $m->setAccessible(true);
    $o = [];
    foreach ($m->invoke($sc, $H) as $f) { $o[] = substr(str_replace('\\', '/', $f), strlen($H) + 1); }
    return $o;
};
$quick = ['root' => $H, 'files' => 1000000, 'depth' => 25, 'account_seconds' => 3600, 'sweep_seconds' => 72000,
          'sweep_end' => microtime(true) + 600, 'deadline' => microtime(true) + 600];

foreach (['quick' => $quick, 'full' => null] as $type => $bound) {
    $set('walkRoot', $H); $set('walkRootIsHome', true); $set('walkBound', $bound); $set('jobType', $type);
    $set('notScanned', ['stats' => 0, 'mail_skipped' => 0, 'mail_big' => 0, 'mail_code' => 0]);
    $w = $walk('walkFiles');
    t_eq('public_html/index.php', $w[0] ?? null, "$type: public_html is read first, before a mail-heavy account uses the bound");
    $firstMail = min(array_keys(array_filter($w, function ($p) { return strpos($p, 'mail/') === 0; })) ?: [PHP_INT_MAX]);
    $lastOther = max(array_keys(array_filter($w, function ($p) { return strpos($p, 'mail/') !== 0; })));
    t_ok($firstMail > $lastOther, "$type: mail is read last");
    foreach (['.trash/shell.php', 'tmp/awstats/up.php', 'tmp/webalizer/elfbin', 'logs/run', 'zzz-top.php'] as $r) {
        t_ok(in_array($r, $w, true), "$type: ~/$r is read: a program in trash or a stats folder was invisible to every scan");
    }
    foreach (['public_html/.trash/x.php', 'tmp/awstats/awstats122026.example.com.txt', 'tmp/analog/3/cache', 'logs/modsec2.gz'] as $r) {
        t_ok(!in_array($r, $w, true), "$type: ~/$r is not: log data, and .trash below the top of a home, stay out");
    }
    t_eq(3, $get('notScanned')['stats'], "$type: the skipped log and stats files are counted for the Not scanned list");
    $mail = array_values(array_filter($w, function ($p) { return strpos($p, 'mail/') === 0; }));
    sort($mail);
    if ($type === 'quick') {
        t_eq(['mail/example.com/bob/new/2.M2,S=1', 'mail/x.php'], $mail, 'quick reads only mail that can run code: the .exe attachment and a PHP file under ~/mail');
        t_eq(3, $get('notScanned')['mail_skipped'], 'and counts the rest');
    } else {
        t_eq(5, count($mail), 'full reads mail as before');
    }
    t_ok(in_array('.trash/shell.php', $walk('getPhpFiles'), true), "$type: the pattern-engine walk reads ~/.trash too");
}

// Hits there are left in place and labelled; the same file elsewhere is acted on.
$set('jobType', 'quick');
Database::setSetting('auto_quarantine', '1');
$act = function (string $rel) use ($sc, $H) {
    $f = "$H/$rel";
    $id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'SG.Test.inert', 'threat_type' => 'backdoor',
        'severity' => 'critical', 'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'status' => 'active', 'detail' => 'inert']);
    return [$sc->applyThreatPolicy($f, $id, 'critical', 'SG.Test.inert'), $id];
};
foreach (['.trash/shell.php' => "the account's trash", 'tmp/awstats/up.php' => 'logs/stats folder',
          'mail/example.com/bob/new/2.M2,S=1' => 'mailbox bob@example.com'] as $rel => $label) {
    [$r, $id] = $act($rel);
    t_ok(!empty($r['report_only']) && is_file("$H/$rel"), "~/$rel: reported and left in place, never moved");
    t_contains((string) Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$id])['detail'], $label, "~/$rel: labelled where it was found");
    t_ok(Scanner::flaggedOnly($id) !== null, "~/$rel: and no later policy run takes it");
}
$set('jobType', 'full');
t_eq(null, $sc->placeLeftInPlace("$H/mail/example.com/bob/new/2.M2,S=1"), 'full scan mail keeps its old handling');

// The panel's Not scanned list.
$l = Scanner::notScannedList(json_encode(['stats' => 4, 'mail_skipped' => 3, 'mail_big' => 1]));
t_ok((bool) preg_grep('/^4 log or stats/', $l) && (bool) preg_grep('/^1 mail message\(s\) over 25 MB/', $l), 'a finished scan names what it counted and did not read');
t_ok((bool) preg_grep('/virtfs/', $l), 'and the built-in exclusions');
t_ok(!preg_grep('/named cache or \.cache/', $l), 'and no longer claims .cache is a blind spot: it has been walked since 4.37.11');
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains($js, 'not_scanned_list', 'the scan log shows the list');
t_contains((string) file_get_contents($ctx['repo'] . '/frontend/index.html'), 'Every file in every account home (not only public_html)', 'the Scanner page says what quick covers');

// Shakaal 30 (18 Dec 2026): three ways a code attachment slipped past the quick scan.
t_eq('inv.php', Scanner::mailCodeAttachment("Content-Disposition: attachment; filename=\"=?UTF-8?B?aW52LnBocA==?=\"\r\n"),
     'an RFC 2047 encoded file name is decoded before its extension is judged');
t_eq('a b.exe', Scanner::mailCodeAttachment("Content-Type: application/octet-stream; name=\"=?UTF-8?Q?a_b.exe?=\"\r\n"), 'Q-encoded too');
t_eq('x.php', Scanner::mailCodeAttachment("Content-Disposition: attachment; filename*=UTF-8''x%2Ephp\r\n"), 'and RFC 2231 percent-encoding');
$late = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n" . str_repeat('<p>inert</p>', 6000)
      . "\r\n--b\r\nContent-Disposition: attachment; filename=\"late.php\"\r\n\r\nx\r\n--b--\r\n";
t_ok(strlen($late) > 65536 && strlen($late) < Scanner::MAIL_HEAD, 'a 70 KB part first puts the attachment header past the old 64 KB');
t_eq('late.php', Scanner::mailCodeAttachment(substr($late, 0, Scanner::MAIL_HEAD)), 'and it is still found');
foreach (['zip', 'iso', 'img', 'html', 'svg'] as $x) {
    t_ok(Scanner::mailCodeAttachment("Content-Disposition: attachment; filename=\"a.$x\"\r\n") !== null, ".$x attachments go to the engine");
}
