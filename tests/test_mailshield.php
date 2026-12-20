<?php
/**
 * Mail Shield: the panel side (SERV-115).
 *
 * Mail Shield is the first thing in ServerScrub that changes how a live
 * server's mail flows. In December a hand-written Exim block refused malware
 * for a month and nothing in the product knew it existed; these tests are about
 * the ways a product-managed version could be WORSE than that block:
 *
 *   - writing into Exim on a server where it cannot work, instead of saying
 *     "not available here: <reason>" and writing nothing;
 *   - an ACL that does not fail open. While building this, one bad ${run}
 *     argument made Exim answer "451 Temporary local problem" to EVERY message
 *     in the docker box: all mail deferred by a security feature;
 *   - counting a message as refused because Mail Shield decided to refuse it,
 *     rather than because Exim's log says it did (req 25);
 *   - a quarantine freeze showing up as MailGuard frozen mail, or being pruned
 *     by MailQueue::pruneStale() before its 30 days are up (req 22);
 *   - a hold that is silent, duplicated per message, or applied to a shop's
 *     transactional mailbox without saying so at the highest severity (18a/b);
 *   - a web-shell feed set to "report" for files being allowed to refuse mail.
 *
 * Exim itself is exercised in docker/mail/e2e.php (real Exim, real clamd).
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/MailShield.php';
require_once dirname(__DIR__) . '/backend/lib/MailShieldStore.php';

$repo = dirname(__DIR__);
// The sandbox name is unique per run and removed even when the run fails.
// It was named by PID alone and removed only at the end, so a run that was
// killed left its box behind (four were found), and a later run that was
// handed the same PID by Windows started with that box's policy.json and
// failed "writes NOTHING". 1 in 80 parallel runs here.
$box = sys_get_temp_dir() . '/sg-ms-' . getmypid() . '-' . bin2hex(random_bytes(4));
t_ok(!file_exists($box), 'the sandbox starts empty, so "writes nothing" below is about this run');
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

// ── Not available: say why, write nothing ───────────────────────────────────
$av = MailShield::availability();
t_ok(!$av['available'] && $av['reason'] === 'Exim is not installed',
     'FAILURE: on a server without Exim, Mail Shield is "not available" with the reason');
$en = MailShield::enable('test');
t_ok(empty($en['success']) && strpos((string) $en['error'], 'not available on this server: Exim is not installed') !== false,
     'and enable() refuses with that reason');
t_eq(0, count(glob("$box/acls/*") ?: []) + count(glob("$box/etc/*") ?: []),
     'and writes NOTHING -- no ACL file, no policy (spec: "writes nothing")');
t_eq('0', Database::setting('ms_enabled', '0'), 'and is not recorded as enabled');
$dis = MailShield::disable('test');
t_ok(!empty($dis['success']) && ($dis['note'] ?? '') === 'Mail Shield was not in Exim',
     'uninstall.sh runs disable on every server: where Mail Shield was never on it succeeds without touching Exim');
@mkdir("$box/acls/ACL_EXISCAN_BLOCK", 0700, true);
file_put_contents("$box/acls/ACL_EXISCAN_BLOCK/custom_begin_exiscan", "# hand-written\nwarn\n");
$dis = MailShield::disable('test');
t_eq("# hand-written\nwarn\n", (string) file_get_contents("$box/acls/ACL_EXISCAN_BLOCK/custom_begin_exiscan"),
     'req 5: a hand-written block that is not Mail Shield\'s is never removed by disable');
@unlink("$box/acls/ACL_EXISCAN_BLOCK/custom_begin_exiscan");
@rmdir("$box/acls/ACL_EXISCAN_BLOCK");

// ── The ACL fails open and carries no settings ──────────────────────────────
$acl = MailShield::renderAcl('/usr/libexec/platform-python', '/usr/local/libexec/serverscrub-mailshield/inspect.py',
                             '/etc/serverscrub-mailshield/policy.json');
t_contains($acl, '{$value}{a="deliver" log="v=1 id=$message_exim_id a=deliver scan=error rule=inspector-failed"}}',
           'FAIL OPEN: when the inspector cannot answer, the ${run} fail branch DELIVERS');
t_contains($acl, 'set acl_m_ssms_s = ${if eq{$sender_address}{}{-}{$sender_address}}',
           'empty sender/auth are passed as "-": an empty word shifted every argument and 451-ed all mail in docker');
t_ok(strpos($acl, '${if def:') === false || strpos($acl, '--sender ${') === false,
     'no expansion inside the ${run} argument list -- ${if def:...} there failed to expand on Exim 4.100');
t_contains($acl, 'message = 550 5.7.1 Message refused by content policy',
           'req 16: the refusal text is non-revealing (no signature name)');
t_ok(strpos($acl, 'clamd') === false && strpos($acl, 'malware =') === false,
     'Exim does not call clamd itself: the inspector does, so an outage can be told from "clean"');
foreach (['double_ext', 'zip_exec', 'macro', 'bulk', 'quarantine_days', 'Possible phishing', 'Warning:'] as $setting) {
    t_ok(strpos($acl, $setting) === false, "settings live in policy.json, not the ACL: \"$setting\" is not in it");
}
t_ok(MailShield::isOurs($acl) && substr_count($acl, MailShield::MARKER_END) === 1, 'the block is marked begin and end');
$threw = false;
try { MailShield::renderAcl('/usr/bin/python3; rm -rf /', '/x', '/y'); } catch (InvalidArgumentException $e) { $threw = true; }
t_ok($threw, 'a path with shell or Exim metacharacters is refused, never written into the ACL');

// ── Settings: clamp and say so ──────────────────────────────────────────────
$s = MailShield::saveSettings(['bulk_min' => 5, 'bulk_factor' => 'x', 'retain_days' => 30,
                               'rules' => ['exec' => 'report', 'macro' => 'delete', 'nonsense' => 'flag'],
                               'feeds' => ['lmd' => 'refuse'], 'allow_senders' => 'ok@shop.example, not an address',
                               'flag_prefix' => '[Warn "$x"]']);
t_eq('20', $s['saved']['bulk_min'], 'req 11: a bulk minimum below range is saved as the clamped value');
t_contains($s['rejected']['bulk_min'], 'adjusted from 5 to 20', 'and the panel is told it was adjusted');
t_eq('not a number', $s['rejected']['bulk_factor'], 'a non-number is refused, not stored');
t_eq('flag', MailShield::ruleAction('exec'), '"report" means nothing for an attachment rule: saved as flag, and said');
t_eq('quarantine', MailShield::ruleAction('macro') === 'flag' ? 'quarantine' : 'x', 'an invalid action leaves the default (flag) in force');
t_ok(isset($s['rejected']['rules.nonsense']), 'an unknown rule is refused');
t_eq('ok@shop.example', MailShield::settings()['allow_senders'], 'req 12: only valid addresses reach the allow-list');
t_eq('[Warn x]', MailShield::flagPrefix(), 'a prefix cannot carry quotes or $ into an Exim header');
MailShield::saveSettings(['rules' => ['exec' => 'quarantine'], 'feeds' => ['lmd' => 'report'], 'bulk_min' => 200]);

// ── Req 15: feeds are report-only in mail, whatever they do to files ────────
SignatureFeeds::setAction('lmd', 'quarantine');
$p = MailShield::policy();
t_eq('report', $p['feeds']['lmd']['mail_action'],
     'req 15: a web-shell feed set to QUARANTINE for files is still report-only for mail');
t_ok(in_array('rfxn', $p['feeds']['lmd']['prefixes'], true) && in_array('{hex}', $p['feeds']['lmd']['prefixes'], true),
     'and the inspector is told its signature names, so Exim can tell its hits apart');
// A feed matching first hid ClamAV's own EICAR match on the test server, and
// EICAR was delivered. The inspector re-asks clamd for every match on a copy
// in this directory; without it the message is held, never passed.
t_eq(MailShield::scanDir(), $p['scan_dir'] ?? null, 'the inspector is told where clamd can read its all-match copy');
t_eq(dirname(MailShield::path('pending')), dirname((string) ($p['scan_dir'] ?? '')),
     'next to the pending notes, not under /tmp, which clamd\'s PrivateTmp would hide');
t_contains(t_fn_body(file_get_contents(dirname(__DIR__) . '/backend/lib/MailShield.php'), 'ensurePendingDir', 'php'), '01733',
     'created so anyone may write a copy but no one but root may list them');
t_contains(t_fn_body(file_get_contents(dirname(__DIR__) . '/backend/lib/MailShield.php'), 'presenceCheck', 'php'), 'self::ensurePendingDir()',
     'and the hourly check creates it on installs that predate it');
SignatureFeeds::setAction('lmd', 'report');
foreach (MailShield::RULES as $r => $def) { $ok[] = $p['rules'][$r] === $def; }
t_ok(!in_array(false, $ok, true), 'defaults: D4 quarantine, D1/D3 flag, malware refuse, phish flag, learned report');

// ── Counting from Exim's log, only what Exim confirms (req 25) ──────────────
MailShield::beginPass();
$b = (int) (floor(time() / 3600) * 3600);
$line = function (string $id, string $rest) { return "2026-12-18 10:00:00 $id ServerScrub-MailShield: v=1 id=$id $rest\n"; };
t_ok(MailShield::noteLine($line('1aaaaa-000000000a-0AAA', 'a=refuse dir=in scan=ok rule=malware rules=malware sig=Eicar mbox=- tx=0'), $b),
     'Mail Shield\'s own line is recognised');
MailShield::noteLine("2026-12-18 10:00:00 1aaaaa-000000000a-0AAA H=(x) [1.2.3.4] F=<a@b> rejected after DATA: ServerScrub-MailShield refused\n", $b);
MailShield::noteLine($line('1bbbbb-000000000b-0BBB', 'a=refuse dir=in scan=ok rule=malware rules=malware sig=Eicar mbox=- tx=0'), $b);
MailShield::noteLine($line('1ccccc-000000000c-0CCC', 'a=quarantine dir=in scan=down rule=exec rules=exec sig=- mbox=- tx=0'), $b);
t_ok(MailShield::noteLine("2026-12-18 10:00:00 1ccccc-000000000c-0CCC frozen by ACL\n", $b),
     'req 22: the freeze Mail Shield caused is consumed here, so MailGuard does not count it as frozen mail');
t_ok(!MailShield::noteLine("2026-12-18 10:00:00 1ddddd-000000000d-0DDD frozen by ACL\n", $b),
     'but a freeze Mail Shield did not cause still reaches MailGuard');
MailShield::noteLine($line('1eeeee-000000000e-0EEE', 'a=flag dir=out scan=ok rule=macro rules=macro sig=- mbox=box@shop.example tx=1'), $b);
MailShield::flushPass();
$c = MailShield::counts()['24h'];
t_eq(1, $c['refused'], 'REFUSED ONLY WHEN EXIM SAYS SO: two refuse decisions, one Exim refusal line, count 1');
t_eq(1, $c['not_scanned_engine'], 'req 6: a clamd-down message is counted "not scanned (engine down)"');
t_eq(3, $c['scanned'], 'and is not counted as scanned');
t_eq(1, $c['flagged'], 'flagged is counted');
t_ok(MailShield::isTransactional('box@shop.example'), '18b: a mailbox seen sending shop mail is transactional for 7 days');

// ── Bulk baseline: own 7-day hourly median (17b) ────────────────────────────
$now = time();
$h = (int) (floor($now / 3600) * 3600);
$ins = Database::get()->prepare("INSERT INTO mail_mailbox_activity (bucket, mailbox, sent) VALUES (?,?,?)");
for ($i = 2; $i < 170; $i++) { $ins->execute([$h - $i * 3600, 'steady@x.example', 100]); }
$ins->execute([$h, 'steady@x.example', 300]);
$ins->execute([$h, 'quiet@x.example', 250]);
$ins->execute([$h, 'small@x.example', 150]);
$cand = array_column(MailShield::bulkCandidates($now), 'threshold', 'mailbox');
t_ok(!isset($cand['steady@x.example']), '17b: 300/h from a mailbox whose median is 100/h is under 5x -- not bulk');
t_eq(200, $cand['quiet@x.example'] ?? null, '17b: a mailbox with no history is judged against the 200/h minimum');
t_ok(!isset($cand['small@x.example']), '17b: below the minimum count is never bulk');

// ── Detect, alert once, hold (D2, 18a, 18b, 18c) ────────────────────────────
$evs = function (string $t) { return Database::fetchAll("SELECT * FROM security_events WHERE type = ? ORDER BY id", [$t]); };
$r = MailShield::detect('quiet@x.example', 'bulk', 250, 'sent 250');
t_eq(['detected' => 1, 'held' => 1], $r, 'D2: hold is automatic and on by default');
t_eq(1, count($evs('mailshield_hold')), '18a: the hold raises one alert, in the same run');
t_contains((string) $evs('mailshield_hold')[0]['description'], 'quiet@x.example', '18a: naming the mailbox');
t_eq(['detected' => 0, 'held' => 0], MailShield::detect('quiet@x.example', 'bulk', 260, 'again'),
     '6b: one notification per event, not one per message or per run');
t_ok(in_array('quiet@x.example', MailShield::policy()['held'], true), 'the held mailbox reaches the inspector\'s policy');
MailShield::saveSettings(['tx_mailboxes' => 'orders@shop.example', 'hold_exempt' => 'news@x.example']);
MailShield::detect('orders@shop.example', 'bulk', 900, 'sent 900');
$last = $evs('mailshield_hold');
$last = $last[count($last) - 1];
t_eq('critical', $last['severity'], '18b: a transactional mailbox held is at the highest severity');
t_contains($last['description'], 'TRANSACTIONAL SENDER HELD', '18b: and says so');
$r = MailShield::detect('news@x.example', 'bulk', 900, 'sent 900');
t_eq(0, $r['held'], '18c: a mailbox on the hold exemption list is alerted, not held');
MailShield::saveSettings(['hold_enabled' => 0]);
$r = MailShield::detect('other@x.example', 'malware', 1, 'sent malware');
t_eq(0, $r['held'], '18c: hold switched off globally holds nothing');
$ob = Database::fetchAll("SELECT * FROM security_events WHERE type = 'mailshield_outbound' ORDER BY id");
t_contains((string) $ob[count($ob) - 1]['description'], 'automatic hold is switched off', 'and the alert says why it was not held');
MailShield::saveSettings(['hold_enabled' => 1]);
$rows = MailShield::outboundRows();
// Changed on purpose (2026-12-18): this read isset($rows[0]['hold_state']).
// The newest detection is other@x.example, held by nothing because hold was
// off, so its hold_state is NULL and isset() is false. Rows with the same
// second came back in insert order, so the check passed only when all four
// detections fell in one second: 2 of 80 parallel runs failed. The query now
// breaks ties by id, and the assertion says what the page needs.
$byBox = array_column($rows, 'hold_state', 'mailbox');
t_ok(count($rows) >= 4 && $rows[0]['mailbox'] === 'other@x.example',
     '18d: detections are listed newest first, also within the same second');
t_eq('active', $byBox['quiet@x.example'] ?? null, '18d: a held mailbox\'s row carries its hold state');
t_ok(array_key_exists('other@x.example', $byBox) && $byBox['other@x.example'] === null,
     '18d: a detection that held nothing is listed with no hold, not left out');
t_eq(false, MailShield::releaseMailbox('nobody@x.example', false, 't')['success'], 'releasing a mailbox that is not held says so');

// ── The store: pages, caps, delete logs first ───────────────────────────────
for ($i = 0; $i < 60; $i++) {
    Database::insert('mail_quarantine', ['id' => sprintf('1q%04d-0000000000-%04d', $i, $i), 'ts' => time() - $i,
        'direction' => $i % 2 ? 'out' : 'in', 'sender' => 's@x.example', 'rcpts' => 'r@y.example', 'auth' => $i % 2 ? 'quiet@x.example' : '',
        'rule' => $i % 3 ? 'exec' : 'hold', 'reason' => 'r', 'size' => 1000, 'atts' => '[]', 'state' => 'held']);
}
$l = MailShieldStore::listing([], 1);
t_eq(50, count($l['messages']), 'req 20: paged, 50 per page');
t_eq(60, $l['total'], 'with the total');
t_eq(30, MailShieldStore::listing(['direction' => 'out'])['total'], 'req 20: filter by direction');
t_eq(20, MailShieldStore::listing(['reason' => 'hold'])['total'], 'req 20: filter by reason');
t_eq(30, MailShieldStore::listing(['mailbox' => 'quiet@x.example'])['total'], '18d: a mailbox\'s held messages are reachable by mailbox');
$many = array_map(function ($i) { return sprintf('1q%04d-0000000000-%04d', $i, $i); }, range(0, 200));
t_eq(false, MailShieldStore::delete($many, 't')['success'], 'req 23: bulk delete is capped at 200 per action');
t_eq(false, MailShieldStore::release($many, 't')['success'], 'req 23: so is bulk release');
$d = MailShieldStore::delete(['1q0000-0000000000-0000', 'not-an-id; rm -rf /'], 't');
t_eq(1, $d['deleted'], 'a delete acts on valid ids only');
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_contains($log, 'deleting quarantined message 1q0000-0000000000-0000', 'req 21: the id is logged before deletion');
$u = MailShieldStore::usage();
t_eq(59, $u['messages'], 'the store counts what it holds');
MailShield::saveSettings(['store_max' => 100]);
t_eq(false, MailShieldStore::usage()['full'], 'under the cap is not full');
Database::query("UPDATE mail_quarantine SET size = 120000000 WHERE id = '1q0001-0000000000-0001'");
MailShield::saveSettings(['store_mb' => 100]);
t_ok(MailShieldStore::usage()['full'] && MailShield::policy()['store_full'] === true,
     'FAILURE: over the byte cap the store is full and the inspector is told (it then refuses, never delivers)');
Database::query("UPDATE mail_quarantine SET ts = ? WHERE id = '1q0002-0000000000-0002'", [time() - 31 * 86400]);
t_eq(1, MailShieldStore::expire(), 'req 23: a message past the 30-day retention is deleted');
t_contains((string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log'), 'past the 30-day retention',
           'req 23: with a log line naming why');

// ── Learned export follows forget (req 13) ──────────────────────────────────
$e = MailShield::exportLearned(true);
t_ok(!empty($e['exported']) && is_file("$box/etc/learned-sha256.txt"), 'req 13: learned fingerprints are exported for the mail path');
t_eq(false, MailShield::exportLearned()['exported'], 'bound: not again within 15 minutes unless forced');

// ── Wiring that matters (structural) ────────────────────────────────────────
$mq = t_fn_body((string) file_get_contents("$repo/backend/lib/MailQueue.php"), 'pruneStale', 'php');
t_contains($mq, 'MailShieldStore::pendingIds()', 'req 22: pruneStale skips messages Mail Shield froze');
$fc = t_fn_body((string) file_get_contents("$repo/backend/lib/MailGuard.php"), 'frozenCount', 'php');
t_contains($fc, 'MailShieldStore::pendingIds()', 'req 22: MailGuard\'s frozen count leaves out Mail Shield\'s freezes');
$col = t_fn_body((string) file_get_contents("$repo/backend/lib/MailGuard.php"), 'collect', 'php');
t_contains($col, 'MailShield::noteLine(', 'Mail Shield reads exim_mainlog through MailGuard\'s pass: one reader, not two');
$run = t_fn_body((string) file_get_contents("$repo/backend/lib/MailGuard.php"), 'run', 'php');
t_contains($run, 'MailShield::afterCollect()', '17: anomaly evaluation rides the existing MailGuard run, no new per-message hook');
t_contains((string) file_get_contents("$repo/backend/daemon/panel_helper.py"), "'mailshield'",
           'the standalone panel helper opens the mailshield module (a closed module is a dead page)');
$sched = (string) file_get_contents("$repo/backend/cron/scheduler.php");
t_ok(strpos($sched, "require_once SG_ROOT . '/backend/lib/MailShieldStore.php';") < strpos($sched, "'mailshield' => ["),
     'the scheduler requires MailShieldStore at the top, before its task uses it');

// ── Inspector install: precompiled module behind a fail-open launcher ───────
// The docker run on 2026-12-18 measured 837 ms added p95 at SMTP DATA against
// a 500 ms bound. Exim starts Python for every message, and the Exim user
// cannot write __pycache__, so the 600-line inspector was compiled from
// source each time. It is now installed as a module, compiled once at
// install, and the ACL's inspect.py only imports it.
t_ok(MailShield::installInspector(), 'the inspector installs into libexec');
t_ok(is_file("$box/libexec/mailshield_inspect.py") && is_file("$box/libexec/inspect.py"),
    'the module and the launcher the ACL runs are both there');
$launcher = (string) file_get_contents("$box/libexec/inspect.py");
t_eq(MailShield::launcher("$box/libexec"), $launcher, 'the launcher is the generated one');
t_ok(strpos($launcher, 'from mailshield_inspect import main') !== false, 'the launcher imports the installed module rather than carrying a copy');
$py = null;
foreach (["$repo/python/python.exe", '/usr/bin/python3', '/usr/libexec/platform-python'] as $c) { if (is_file($c)) { $py = $c; break; } }
if ($py !== null) {
    $pol = "$box/etc/launch-policy.json";
    file_put_contents($pol, json_encode(['enabled' => false]));
    $run = function (array $argv) {
        $p = proc_open($argv, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[1]); fclose($pipes[2]);
        if ($out === '') { $out = trim(substr((string) $err, -300)); }
        return [proc_close($p), $out];
    };
    list($rc, $out) = $run([$py, '-I', '-S', "$box/libexec/inspect.py", '--policy', $pol, '--eml', "$box/none.eml",
                            '--id', '1abcde-000000000a-0AAA', '--sender', '-', '--auth', '-']);
    // Only the module writes the message id into its log; the launcher's own
    // fail-open line has none. (scan=off on Linux; Windows has no SIGALRM, so
    // there the module itself reports scan=error, still deliver.)
    t_ok($rc === 0 && strpos($out, 'a="deliver"') === 0 && strpos($out, 'id=1abcde-000000000a-0AAA') !== false,
        "through the launcher the real inspector answers, not the launcher's fallback: $out");
    @rename("$box/libexec/mailshield_inspect.py", "$box/libexec/mailshield_inspect.py.gone");
    foreach ((array) glob("$box/libexec/__pycache__/*") as $f) { @unlink($f); }
    list($rc, $out) = $run([$py, '-I', '-S', "$box/libexec/inspect.py", '--policy', $pol]);
    t_ok($rc === 0 && strpos($out, 'a="deliver"') === 0 && strpos($out, 'scan=error') !== false,
        "FAIL OPEN: a module that will not import still answers deliver, so mail keeps flowing: $out");
    @rename("$box/libexec/mailshield_inspect.py.gone", "$box/libexec/mailshield_inspect.py");
} else {
    t_ok(true, 'no Python here to run the launcher; the docker e2e runs it on every message');
}

// Clean the sandbox paths this file made outside SG_ROOT (also on shutdown, above).
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($box);
