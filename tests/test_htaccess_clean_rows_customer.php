<?php
/**
 * SERV-81 R33 in the threats list, and R37: the customer's own view.
 *
 * Each scan and each monitor event that found the lock in a .htaccess wrote
 * its own open threat row, so one file showed in the threats list once per
 * detection and counted in "outstanding" as many times. The spec: one row
 * per file, with first seen, last seen and times seen; open duplicates
 * already on record show as one; no history is deleted.
 *
 * R37: a customer's own panel shows the state of their own cleaned files and
 * nothing else: not the removed text (an attacker's), not the reason, not
 * another account's file. The account is matched by its home as a string:
 * with LIKE, "_" in a user name (a_b) also matched /home/aXb/.
 *
 * Inert text, example.test only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/UserReport.php';
$repo = $ctx['repo'];

$lock = function (string $path, int $at, string $status = 'active'): int {
    return (int) Database::insert('threats', ['file_path' => $path, 'threat_name' => 'SG.WP.lock_htaccess', 'threat_type' => 'backdoor',
        'severity' => 'high', 'hash' => hash('sha256', $path . $at), 'size' => 10, 'status' => $status, 'detected_at' => $at, 'detail' => 't']);
};
$p1 = '/home/a_b/public_html/.htaccess';
$p2 = '/home/aXb/public_html/.htaccess';
$now = time();
$ids = [$lock($p1, $now - 300), $lock($p1, $now - 200), $lock($p1, $now - 100)];
$lock($p2, $now - 50);
$lock($p1, $now - 900, 'resolved');
Database::insert('threats', ['file_path' => '/home/a_b/public_html/x.php', 'threat_name' => 'SG.WP.other', 'threat_type' => 'backdoor',
    'severity' => 'high', 'hash' => 'h1', 'size' => 1, 'status' => 'active', 'detected_at' => $now - 10, 'detail' => 't']);
Database::insert('threats', ['file_path' => '/home/a_b/public_html/x.php', 'threat_name' => 'SG.WP.other', 'threat_type' => 'backdoor',
    'severity' => 'high', 'hash' => 'h2', 'size' => 1, 'status' => 'active', 'detected_at' => $now - 5, 'detail' => 't']);

// ── R33: one row per .htaccess in the list and in the count ─────────────────
$shown = Database::fetchAll("SELECT id, file_path FROM threats WHERE status = 'active' AND " . HtaccessClean::DUP_HIDE);
$forP1 = array_values(array_filter($shown, function ($r) use ($p1) { return $r['file_path'] === $p1; }));
t_eq(1, count($forP1), 'R33: three open lock rows for one .htaccess are listed once');
t_eq(max($ids), (int) $forP1[0]['id'], 'the newest of them');
t_eq(4, count($shown), 'other files are untouched: the second .htaccess and both rows of a PHP finding stay');
t_eq(4, (int) Database::fetchOne("SELECT COUNT(*) c FROM threats WHERE file_path = ?", [$p1])['c'], 'R33: no history is deleted (three open, one resolved)');
$seen = HtaccessClean::seen([$p1, $p2]);
t_eq(4, $seen[$p1]['times'], 'R33: times seen counts every detection of the file, resolved ones too');
t_eq($now - 900, $seen[$p1]['first'], 'with first seen');
t_eq($now - 100, $seen[$p1]['last'], 'and last seen');

$idx = (string) file_get_contents("$repo/backend/api/index.php");
$tc = substr($idx, strpos($idx, "case 'threats':"), 6000);
t_ok(substr_count($tc, 'HtaccessClean::DUP_HIDE') === 2, 'R33: the API applies it to the list (with its total) and to the outstanding count');
t_ok(strpos($tc, "\$sqlWhere = 'WHERE scan_job_id = ?';") < strpos($tc, 'HtaccessClean::DUP_HIDE')
     && strpos($tc, '} else {', strpos($tc, "\$sqlWhere = 'WHERE scan_job_id = ?';")) < strpos($tc, 'HtaccessClean::DUP_HIDE'),
     'but not to one scan\'s drill-down, which is about what that scan found');
t_contains($tc, 'HtaccessClean::seen(', 'and adds times seen to the rows it lists');
$js = t_fn_body((string) file_get_contents("$repo/frontend/js/app.js"), 'loadThreats');
t_contains($js, 'seen ${Number(t.seen.times)} times', 'the threats table says how often the file was found, as a number');

// ── R37: the customer's own files, state only ───────────────────────────────
Prevent::record(['kind' => 'htaccess_clean', 'path' => $p1, 'rule' => 'lock_htaccess', 'action' => 'cleaned', 'status' => 'done',
                 'detail' => 'Removed: <script>alert(1)</script> | Deny from all']);
Prevent::record(['kind' => 'htaccess_clean', 'path' => $p2, 'rule' => 'lock_htaccess', 'action' => 'cleaned', 'status' => 'done',
                 'detail' => 'Removed: Deny from all']);
$rep = UserReport::build('a_b', '/home/a_b');
t_eq(1, count($rep['htaccess'] ?? []), 'R37: the customer sees their own cleaned .htaccess, and not /home/aXb/\'s');
t_eq(['relative_path', 'state', 'last'], array_keys($rep['htaccess'][0]), 'R37: state only: the file, its state, when');
t_eq('public_html/.htaccess', $rep['htaccess'][0]['relative_path'], 'as a path inside their home');
t_eq('Cleaned', $rep['htaccess'][0]['state'], 'with the same state the administrator sees');
t_ok(strpos(json_encode($rep), 'alert(1)') === false && strpos(json_encode($rep), 'Deny from all') === false,
     'R36/R37: the removed text never reaches the customer\'s report');
$own = array_values(array_filter($rep['threats'], function ($t) use ($p1) { return $t['file_path'] === $p1 && $t['status'] === 'active'; }));
t_eq(1, count($own), 'R33: the customer\'s threats list shows the file once too');
t_eq([], UserReport::build('nobody', '/home/nobody')['htaccess'], 'an account with no cleaned file gets an empty list');

$live = (string) file_get_contents("$repo/cpanel/serverscrub/index.live.php");
$body = substr($live, strpos($live, '$renderHtaccess = function'), 1600);
t_ok(strpos($body, "<?= e(\$h['relative_path']") !== false && strpos($body, "<?= e(\$h['state']") !== false,
     'R36: the customer page escapes every value it prints');
t_contains($body, 'it does not mean the site is clean', 'R35: "Cleaned" is said of the file, not the site');
t_contains($live, "\$renderHtaccess(\$report['htaccess'] ?? []);", 'and the virus scanner page shows it');
