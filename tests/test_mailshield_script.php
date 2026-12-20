<?php
/**
 * Mail Shield scans script mail on Exim (SERV-146).
 *
 * PHP mail() and sendmail never pass Exim's DATA ACL, where the Mail Shield
 * block sat; they pass acl_not_smtp. So a hacked site mailing malware through
 * PHP went out unscanned, and the panel said "not scanned, only counted".
 * PHP mail() is also every shop's order mail (WooCommerce, WHMCS), so the
 * user decided on 18 Dec: HOLD only confirmed malware, label and alert
 * everything else, never refuse or re-subject a shop's mail.
 *
 * What these tests guard against:
 *   - the panel claiming script mail is scanned on a cPanel whose exim.conf
 *     has no non-SMTP insertion point (the file is written, buildeximconf
 *     drops it, nothing scans) -- the "Read 0 of 0 installs" pattern;
 *   - an operator's own hand-written custom_begin_outgoing_notsmtp_checkall
 *     (anti-spoofing rules are a common one) being overwritten or deleted;
 *   - a broken non-SMTP ACL going live without a test message through it:
 *     that fails EVERY PHP mail() on the server, and -bh only tests SMTP;
 *   - one alert per order mail instead of one per user, script and rule;
 *   - a released message carrying the header twice, or not at all.
 *
 * The inspector's hold decision is tested in tests/test_mailshield_script.py.
 * Exim itself (does cPanel's Exim accept regex/freeze in acl_not_smtp) is
 * NOT exercised here: that needs docker/mail, not run for this change.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/MailShield.php';
require_once dirname(__DIR__) . '/backend/lib/MailShieldStore.php';

$repo = dirname(__DIR__);
$box = sys_get_temp_dir() . '/sg-mss-' . getmypid() . '-' . bin2hex(random_bytes(4));
register_shutdown_function(function () use ($box) {
    if (!is_dir($box)) { return; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($box);
});
foreach (['acls', 'etc', 'libexec', 'pending', 'store', 'backup'] as $d) { @mkdir("$box/$d", 0700, true); }
MailShield::overrideForTests([
    'acls' => "$box/acls", 'etc' => "$box/etc", 'libexec' => "$box/libexec", 'pending' => "$box/pending",
    'store' => "$box/store", 'backup' => "$box/backup", 'inspector' => "$repo/backend/daemon/mailshield_inspect.py",
], ['exim' => null, 'build' => null, 'restart' => null, 'python' => null]);
MailShield::ensureSchema();
$src = (string) file_get_contents("$repo/backend/lib/MailShield.php");

// ── The non-SMTP block ──────────────────────────────────────────────────────
$ns = MailShield::renderNotSmtpAcl('/usr/bin/python3', '/usr/local/libexec/serverscrub-mailshield/inspect.py', '/etc/serverscrub-mailshield/policy.json');
// Changed on purpose (4.42.0 merge): was '--script 1'. SERV-147 marks
// script mail with --origin script; one flag now, and the inspector still
// accepts --script 1.
t_contains($ns, '--origin script --uid $originator_uid', 'the inspector is told it is script mail (--origin script) and which uid sent it');
t_contains($ns, 'control = freeze/no_tell', 'confirmed malware is frozen for the quarantine, as on SMTP');
t_ok(strpos($ns, 'remove_header = Subject') === false, 'a shop\'s order mail never gets its subject changed');
t_eq(1, substr_count($ns, 'add_header = X-ServerScrub-MailShield:'), 'the header is added once, so a released message is labelled once');
t_eq(1, substr_count($ns, "deny\n"), 'one deny only');
t_contains($ns, "{refuse}}\n  message", 'and it is the store-full refusal, never a content verdict on its own');
t_contains($ns, 'scan=error rule=inspector-failed src=script', 'a failed inspector still delivers, and is logged as unscanned script mail');
t_ok(strpos($ns, MailShield::MARKER) === false, 'the DATA marker is not in it, so isOurs() does not confuse the two files');
t_ok(MailShield::isOursNotSmtp($ns), 'it carries its own marker');
t_eq("$box/acls/ACL_OUTGOING_NOTSMTP_CHECKALL_BLOCK/custom_begin_outgoing_notsmtp_checkall", MailShield::notSmtpFile(),
     'it goes in cPanel\'s acl_not_smtp insertion point');

// The released message: Exim's ACL added the header at arrival; release is
// "exim -M" on the restored spool files and must not add another.
$store = (string) file_get_contents("$repo/backend/lib/MailShieldStore.php");
t_ok(strpos(t_fn_body($store, 'release', 'php'), 'X-ServerScrub-MailShield') === false,
     'release adds no second header: the one written at arrival is the label');

// ── An operator's own rules in that slot are kept ───────────────────────────
$theirs = "deny\n  condition = \${if eq{\$originator_uid}{0}{no}{no}}\n  message = local anti-spoof rule\n";
$merged = MailShield::mergeNotSmtp($ns, $theirs);
t_ok(strpos($merged, $ns) === 0, 'our block goes first, so their accept/deny cannot skip the scan');
t_contains($merged, 'local anti-spoof rule', 'their rules are still there');
t_eq($theirs, MailShield::stripNotSmtp($merged), 'disable gives back their file byte for byte');
t_eq($merged, MailShield::mergeNotSmtp($ns, $merged), 'the hourly repair does not stack a second copy of our block');
t_eq('', trim(MailShield::stripNotSmtp(MailShield::mergeNotSmtp($ns, null))), 'with nothing of theirs, disable leaves nothing (the file is removed)');

// ── In force, or only written? ──────────────────────────────────────────────
$conf = "begin acl\nacl_smtp_data:\n  accept\n\nacl_not_smtp:\n#BEGIN ACL_OUTGOING_NOTSMTP_CHECKALL_BLOCK\n" . $ns
      . "  accept\n#END ACL_OUTGOING_NOTSMTP_CHECKALL_BLOCK\n\nacl_not_smtp_mime:\n  accept\n\nbegin routers\n";
t_ok(MailShield::notSmtpLive($conf), 'the block inside acl_not_smtp counts as in force');
$elsewhere = "begin acl\nacl_not_smtp:\n  accept\n\nacl_smtp_data:\n" . $ns . "  accept\nbegin routers\n";
t_ok(!MailShield::notSmtpLive($elsewhere), 'the same text in another ACL does not: it would never see script mail');
t_ok(!MailShield::notSmtpLive("begin acl\nacl_smtp_data:\n  accept\n"), 'a config with no acl_not_smtp at all: not in force');

$av = ['available' => true, 'reason' => '', 'conf' => "$box/exim.conf", 'clamd' => '/run/clamd.scan/clamd.sock'];
Database::setSetting('ms_enabled', '0');
$c = MailShield::scriptMailCoverage($av);
t_ok(!$c['scanned'], 'Mail Shield off: script mail is not scanned');
Database::setSetting('ms_enabled', '1');
$c = MailShield::scriptMailCoverage($av);
t_ok(!$c['scanned'] && strpos($c['why'], 'not installed') !== false, 'no file: not scanned, and the panel says the block is not installed');
@mkdir(dirname(MailShield::notSmtpFile()), 0700, true);
file_put_contents(MailShield::notSmtpFile(), $ns);
file_put_contents("$box/exim.conf", "begin acl\nacl_smtp_data:\n  accept\nbegin routers\n");
$c = MailShield::scriptMailCoverage($av);
t_ok(!$c['scanned'], 'file written but this cPanel has no insertion point: NOT scanned (the green-on-nothing case)');
t_contains(MailShield::scriptMailText($c), 'NOT scanned: this Exim config has no ACL_OUTGOING_NOTSMTP_CHECKALL_BLOCK insertion point',
           'and the panel names exactly what is missing');
file_put_contents("$box/exim.conf", $conf);
$c = MailShield::scriptMailCoverage($av);
t_ok($c['scanned'] && $c['missing'] === [], 'in force with ClamAV: scanned, nothing missing');
t_contains(MailShield::scriptMailText($c), 'scanned; held only for confirmed malware', 'the panel text is the decided wording');
t_ok(strpos(MailShield::scriptMailText($c), 'not scanned, only counted') === false, 'the old "not scanned, only counted" line is gone');
$c = MailShield::scriptMailCoverage(['clamd' => null] + $av);
t_ok($c['scanned'] && count($c['missing']) === 1, 'in force without clamd: scanned, with one check missing');
t_contains(MailShield::scriptMailText($c), 'Missing on this server: virus scan', 'the missing virus scan is named, not implied');
t_contains(t_fn_body($src, 'status', 'php'), 'scriptMailCoverage(', 'status() reports the measured coverage, not a fixed sentence');

// ── A broken non-SMTP ACL must not go live ──────────────────────────────────
$smoke = t_fn_body($src, 'smokeNotSmtp', 'php');
t_contains($smoke, "'-N'", 'the script-mail test message is received through the ACL and then discarded, not delivered');
t_ok(strpos($smoke, "'-C'") === false, 'no -C, which can make Exim drop root and fail for the wrong reason');
t_contains($smoke, '$rc !== 0', 'any non-zero exit fails validation, which rolls the change back');
t_contains(t_fn_body($src, 'validate', 'php'), 'smokeNotSmtp(', 'validate() runs it whenever the block is live');
t_contains(t_fn_body($src, 'applyConfig', 'php'), 'putNotSmtp($previousNs)', 'and the rollback restores the script-mail file too');

// ── Counted and alerted with the user and the script ────────────────────────
Database::query("DELETE FROM security_events WHERE type = 'mailshield_script'");
MailShield::beginPass();
$b = (int) (floor(time() / 3600) * 3600);
$line = function (string $id, string $a, string $rule, string $sig, string $script) {
    return "2026-12-18 10:00:00 1xJFfR-0000AB-12 ServerScrub-MailShield: v=1 id=$id a=$a dir=out scan=ok rule=$rule rules=$rule sig=$sig "
         . "mbox=- tx=0 size=900 att=1 ms=12 cms=5 src=script uid=1001 script=$script";
};
for ($i = 1; $i <= 3; $i++) {
    t_ok(MailShield::noteLine($line("1xJFfR-0000A$i-12", 'report', 'exec', '-', 'wp-content/plugins/shop/mailer.php'), $b), 'a script-mail line is Mail Shield\'s');
}
MailShield::noteLine($line('1xJFfR-0000B1-12', 'quarantine', 'malware', 'Win.Trojan.Agent-123456', 'wp-content/uploads/x.php'), $b);
MailShield::noteLine($line('1xJFfR-0000C1-12', 'deliver', '-', '-', 'wp-content/plugins/shop/mailer.php'), $b);
MailShield::flushPass();
$r = MailShield::afterCollect();
$ev = Database::fetchAll("SELECT severity, target, description FROM security_events WHERE type = 'mailshield_script' ORDER BY id");
t_eq(2, count($ev), 'three labelled order mails from one script are one alert, the held one is another; clean mail none');
$byTarget = [];
foreach ($ev as $e) { $byTarget[$e['target']] = $e; }
$d = $byTarget['wp-content/plugins/shop/mailer.php']['description'] ?? '';
t_contains($d, 'uid 1001', 'the alert names the sending user');
t_contains($d, 'script wp-content/plugins/shop/mailer.php', 'and the script');
t_contains($d, '3 message(s) delivered with an X-ServerScrub-MailShield header', 'and says the mail was delivered, labelled, not held');
$h = $byTarget['wp-content/uploads/x.php'] ?? ['severity' => '', 'description' => ''];
t_eq('high', $h['severity'], 'a held confirmed-malware message is a high alert');
t_contains($h['description'], 'HELD in quarantine as confirmed malware', 'that says it was held and where to release it');
t_contains($h['description'], 'Win.Trojan.Agent-123456', 'with the signature');
$cn = MailShield::counts();
t_eq(5, $cn['24h']['script_mail'], 'all five script messages are counted as script mail, clean ones included');
t_contains(t_fn_body($store, 'moveFrozen', 'php'), "script mail from ' . MailShield::uidName(", 'a held script message shows its user and script in the quarantine list');

// Flood: one group per user/script/rule, capped per pass.
Database::query("DELETE FROM security_events WHERE type = 'mailshield_script'");
MailShield::beginPass();
for ($i = 0; $i < MailShield::SCRIPT_ALERTS_PER_PASS + 7; $i++) {
    MailShield::noteLine($line(sprintf('1xJFfR-%06d-12', $i), 'report', 'exec', '-', "site$i/mailer.php"), $b);
}
MailShield::afterCollect();
$n = (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type = 'mailshield_script'")['n'];
t_eq(MailShield::SCRIPT_ALERTS_PER_PASS + 1, $n, 'a hacked server with many scripts gets the capped list plus one "more not listed" line');

// The non-SMTP refusal (store full) is counted only from Exim's own line.
MailShield::beginPass();
t_ok(MailShield::noteLine('2026-12-18 10:00:00 F=<shop@example.test> rejected by non-SMTP ACL: ServerScrub-MailShield refused', $b), 'Exim\'s non-SMTP refusal line is Mail Shield\'s');


