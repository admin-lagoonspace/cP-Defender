<?php
/**
 * SERV-8: the panel's Restore, the gaps left after 4.40.3.
 *
 * 4.40.3 put the panel and the CLI on one restore (QuarantineRestore) with the
 * hash, owner/mode and no-overwrite checks. Still open at 4.41.2:
 *  - R2: a row with no quarantine_path was looked for only on the day of
 *    resolved_at and one day either side. The sweep rewrites resolved_at, so
 *    a copy quarantined ten days before its last sweep was "not on disk any
 *    more" while it sat in the quarantine. Two copies of the same name were
 *    never considered.
 *  - R5-R7: the reply was a bare success even when the owner or mode could
 *    not be set, were inferred, or no hash existed to check the copy.
 *  - R10: restoring kept the old quarantine path, time and deadline, so a
 *    second quarantine of the finding inherited the old clock.
 *  - R9: the panel showed no deadline beside a quarantined finding.
 *  - Bound: the panel hashed any size; above 512 MB it now hands over to the CLI.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/QuarantineRestore.php';

$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'restoreThreat'), 'res.warning', 'the panel shows a restore\'s warning instead of a plain "File restored"');
t_contains($js, 'quarDeadlineText(t)', 'each quarantined finding shows its deadline, or that it has none');
t_contains(t_fn_body($js, 'quarDeadlineText'), 'No deadline', 'and says so when there is none');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || !is_writable('/home')) {
    echo "  (restoring with owner and mode needs root on Linux; this part runs in docker)\n";
    return;
}

umask(0022);
$s = new Scanner();
$pid = getmypid();
$home = "/home/s8a$pid";
register_shutdown_function(function () use ($home) { exec('rm -rf ' . escapeshellarg($home)); });
@mkdir("$home/public_html", 0755, true);
chown($home, 2201); chown("$home/public_html", 2201); chgrp("$home/public_html", 2201);
$store = "$sandbox/q8";
@mkdir($store, 0700, true);
Database::setSetting('quarantine_dir', $store);
$row = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
$find = function (string $f) {
    file_put_contents($f, t_inert_payload('serv8 ' . $f));
    chown($f, 2201); chgrp($f, 2201); chmod($f, 0644);
    return (int) Database::insert('threats', ['file_path' => $f, 'threat_name' => 'T.Serv8', 'severity' => 'medium',
        'status' => 'active', 'hash' => hash_file('sha256', $f), 'detected_at' => time() - 40 * 86400]);
};
// Move the copy into a dated folder ten days before the recorded day, and
// forget the recorded path: what an old row, swept since, looks like.
$age = function (int $id) use ($row, $store): string {
    $r = $row($id);
    $d = $store . '/' . date('Y-m-d', time() - 20 * 86400);
    @mkdir($d, 0700, true);
    $to = $d . '/' . basename((string) $r['quarantine_path']);
    rename((string) $r['quarantine_path'], $to);
    Database::query('UPDATE threats SET quarantine_path=NULL, resolved_at=? WHERE id=?', [time() - 10 * 86400, $id]);
    return $to;
};

// ── R2: found in any dated folder ───────────────────────────────────────────
$f = "$home/public_html/old.css";
$id = $find($f);
t_ok(!empty($s->quarantine($f, $id)['success']), 'a file is quarantined');
$copy = $age($id);
$r = QuarantineRestore::byId($id);
t_ok(!empty($r['success']), 'a copy ten days away from resolved_at, with no recorded path, is found and restored: ' . ($r['error'] ?? ''));
t_ok(is_file($f) && !is_file($copy), 'the file is back and the copy is gone from quarantine');

// ── R10: the old clock is cleared ───────────────────────────────────────────
$after = $row($id);
t_eq([null, null, null], [$after['quarantine_path'], $after['quarantined_at'], $after['quarantine_expires_at']],
     'restoring clears the old copy\'s path, time and deadline, so a second quarantine starts a new clock');
t_eq('restored', $after['status'], 'and the row says restored');

// ── R2: two candidates are refused, not guessed between ────────────────────
$f2 = "$home/public_html/twice.css";
$id2 = $find($f2);
$s->quarantine($f2, $id2);
$c1 = $age($id2);
$d2 = $store . '/' . date('Y-m-d', time() - 30 * 86400);
@mkdir($d2, 0700, true);
copy($c1, $d2 . '/' . basename($c1));
$r = QuarantineRestore::byId($id2);
t_ok(empty($r['success']), 'two matching copies in different dated folders: refused');
t_contains((string) ($r['error'] ?? ''), 'more than one quarantined copy', 'saying why, so the operator can choose');
t_ok(!file_exists($f2), 'and nothing was written to the original path');

// ── R7: no hash to check against ────────────────────────────────────────────
$f3 = "$home/public_html/nohash.css";
$id3 = $find($f3);
$s->quarantine($f3, $id3);
Database::query('UPDATE threats SET hash=NULL, quarantine_hash=NULL WHERE id=?', [$id3]);
$r = QuarantineRestore::byId($id3);
t_ok(!empty($r['success']), 'with no recorded hash the file is still restored');
t_contains((string) ($r['warning'] ?? ''), 'could not be checked', 'and the reply says the copy could not be checked');

// ── Bound: above 512 MB the panel hands over to the CLI ─────────────────────
$f4 = "$home/public_html/huge.bin";
$id4 = $find($f4);
$s->quarantine($f4, $id4);
$q4 = (string) $row($id4)['quarantine_path'];
$h = fopen($q4, 'r+'); ftruncate($h, QuarantineRestore::PANEL_MAX_BYTES + 1); fclose($h);   // sparse
$r = QuarantineRestore::byId($id4, 'panel');
t_ok(empty($r['success']) && strpos((string) ($r['error'] ?? ''), "quarantine restore --id=$id4 --apply") !== false,
     'a copy over 512 MB is not hashed in a panel request; the reply gives the CLI command');
t_ok(is_file($q4) && !file_exists($f4), 'and the copy stays where it is');
