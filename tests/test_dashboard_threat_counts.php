<?php
/**
 * The dashboard tile and the sidebar badge count threats the way the threats
 * list does (SERV-81 R33 follow-up, 18 Dec 2026).
 *
 * R33 shows the open lock rows of one .htaccess as one threat in the list, in
 * its total and in its "outstanding" badge. The dashboard's "N active" and the
 * sidebar badge come from Scanner::getStats(), which still counted every row:
 * with one .htaccess found three times the dashboard said 6 active while the
 * list said 4. Same numbers everywhere now. History is not deleted.
 *
 * Inert text, example.test only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';
$repo = $ctx['repo'];

$lock = function (string $path, int $at, string $status = 'active'): int {
    return (int) Database::insert('threats', ['file_path' => $path, 'threat_name' => 'SG.WP.lock_htaccess', 'threat_type' => 'backdoor',
        'severity' => 'high', 'hash' => hash('sha256', $path . $at), 'size' => 10, 'status' => $status, 'detected_at' => $at, 'detail' => 't']);
};
$p1 = '/home/acct/public_html/.htaccess';
$p2 = '/home/acct/public_html/blog/.htaccess';
$now = time();
$lock($p1, $now - 300); $lock($p1, $now - 200); $lock($p1, $now - 100);
$lock($p2, $now - 50);
$lock($p1, $now - 900, 'resolved');
foreach (['h1', 'h2'] as $i => $h) {
    Database::insert('threats', ['file_path' => '/home/acct/public_html/x.php', 'threat_name' => 'SG.WP.other', 'threat_type' => 'backdoor',
        'severity' => 'high', 'hash' => $h, 'size' => 1, 'status' => 'active', 'detected_at' => $now - 10 + $i, 'detail' => 't']);
}

// What the threats list and its outstanding badge count (the API's query).
$listed = (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE status = 'active' AND " . HtaccessClean::DUP_HIDE)['c'];
t_eq(4, $listed, 'the list shows 4: one row for the .htaccess found three times, one for the other, both PHP rows');

$st = (new Scanner())->getStats($now);
t_eq($listed, $st['active'], 'THE DASHBOARD AND SIDEBAR SAY WHAT THE LIST SAYS: ' . $st['active'] . ' active, list ' . $listed);
t_eq(5, (int) $st['total_threats'], 'the total counts the .htaccess once too, and keeps its resolved row');
$bt = array_sum(array_map('intval', array_column($st['by_type'], 'count')));
t_eq($listed, $bt, 'and the per-type breakdown adds up to the same');
t_eq(7, (int) Database::fetchOne("SELECT COUNT(*) c FROM threats")['c'], 'no row is deleted');

// The tile and the badge read `active` from these stats.
$js = t_fn_body((string) file_get_contents("$repo/frontend/js/app.js"), 'refreshDashboard');
t_contains($js, "sbT.textContent = sc?.active || 0", 'the sidebar badge on the dashboard reads the merged count');
// CHANGED 2026-12-19 (panel review D3): the open count is the tile's headline
// now, with the all-time total as the sub-line; a missing count shows "—".
t_contains($js, "getElementById('stat-threats').textContent  = num(sc?.active)", 'and so does the tile');
