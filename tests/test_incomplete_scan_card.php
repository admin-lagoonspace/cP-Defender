<?php
/**
 * An incomplete scan reads amber, "Incomplete: N files not checked", with why (SERV-55).
 *
 * SERV-52 retest: abandoned ClamAV batches now end a scan 'incomplete'
 * (4.40.0 counted them scanned). The card only said "Last scan incomplete"
 * and "a per-account limit", whatever the cause, so it could be read as
 * clean or as failed. Decided 18 Dec 2026: an amber card,
 * "Incomplete: N files not checked", with the reason; never green or red.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$now = time();
$job = function (string $why) use ($now): array {
    return ['id' => 9, 'status' => 'incomplete', 'started_at' => $now - 900, 'finished_at' => $now - 600, 'stop_reason' => $why];
};
$s = Scanner::protectionStatus(0, null, $job('2 of 3 home dir(s) incomplete: alice: 40 file(s) not fully checked by the rules (timeout); bob: 3 file(s) of a plugin being unpacked were not judged'), null, $now);
t_eq('partial', $s['state'], 'incomplete is amber: neither the clean nor the threat state');
t_eq('Incomplete: 43 files not checked', $s['card'], 'the card says how many files were not checked');
t_contains($s['title'], 'alice: 40 file(s) not fully checked', 'and why, account by account');
t_contains($s['title'], 'neither clean nor a failure', 'and that it is neither');
$s = Scanner::protectionStatus(0, null, $job('1 of 1 home dir(s) incomplete: carol: not reached, whole-run time limit 0s'), null, $now);
t_eq('Incomplete: not every file checked', $s['card'], 'with no count, it never invents one');
t_contains($s['title'], 'carol: not reached', 'and still says why');
$s = Scanner::protectionStatus(0, null, $job('1 of 1 home dir(s) incomplete: dan: 1 file(s) not fully checked by the rules (x)'), null, $now);
t_eq('Incomplete: 1 file not checked', $s['card'], 'one file is singular');
t_eq('Last scan incomplete', $s['text'], 'the top bar keeps its words');
$s = Scanner::protectionStatus(2, null, $job('1 of 1 home dir(s) incomplete: x: 5 file(s) y'), null, $now);
t_eq('threat', $s['state'], 'open threats still win: red is for threats only');

// ── Finding 34 (Shakaal 2): a capped account has no count, so the number is a floor ──
// Seeded "alpha: file limit 50000 reached; beta: 3 file(s) not fully checked"
// read "Incomplete: 3 files not checked" while alpha's unread files were
// counted nowhere -- the code comment called the number a floor, the card did not.
$s = Scanner::protectionStatus(0, null, $job('2 of 2 home dir(s) incomplete: alpha: file limit 50000 reached; beta: 3 file(s) not fully checked'), null, $now);
t_eq('Incomplete: at least 3 files not checked', $s['card'],
     'A CAP BESIDE A COUNT IS "AT LEAST": the capped account\'s unread files are in no number');
t_eq('partial', $s['state'], 'still amber');
[$n, , $floor] = Scanner::incompleteSummary('1 of 1 home dir(s) incomplete: x: 2 file(s) a; y: 5 file(s) b');
t_eq([7, false], [$n, $floor], 'when every account has a count, the total is exact and not a floor');
foreach (['time limit', 'depth limit 40 reached', 'link loop'] as $kind) {
    [, , $floor] = Scanner::incompleteSummary("1 of 2 home dir(s) incomplete: a: 1 file(s) x; b: {$kind}");
    t_eq(true, $floor, "a {$kind} has no count, so the number is a floor");
}

// The sweep summary: one incomplete scan no longer reads "stopped: 1 2 of 2 home dir(s) ...".
t_eq('with files not checked', ServerSweep::reason(['status' => 'incomplete',
     'stop_reason' => '2 of 2 home dir(s) incomplete: alpha: file limit 50000 reached']),
     'an incomplete server scan is named by what it means, not by its raw reason with its own count');
$sweep = (string) file_get_contents($repo . '/backend/lib/ServerSweep.php');
t_contains(t_fn_body($sweep, 'card', 'php'), "count(\$stopped) === 1 ? \$why",
           'and one scan with one reason gets no count in front of it');

// The Clean tile after an incomplete scan.
$st = (new Scanner())->getStats($now);
t_ok(array_key_exists('incomplete', $st['last_scan_stats'] ?? ['incomplete' => 1]),
     'the last-scan figures say whether that scan was incomplete');
$js = t_js($repo . '/frontend/js/app.js');
t_contains($js, "ls && ls.incomplete ? 'var(--amber)'",
           'and the Clean tile turns amber then, titled as files read, not files on the server');
