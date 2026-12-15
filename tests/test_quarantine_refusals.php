<?php
/**
 * What the quarantine must refuse to do.
 *
 * Shakaal, 2026-11-30, on 5a1d52e:
 * a reinstall restarts ids at 1, and deleting a new finding 1 for some index.php
 * destroyed another customer's kept index.php_1.quarantine, which 4.37.12 kept.
 * A file quarantined while the clock said 2020 was deleted the minute NTP
 * corrected it. One sweep 60 days ahead emptied the quarantine. Panel deletes
 * said "already gone" about files on an unmounted volume.
 *
 * Every case is real files, a real database and only calls 5a1d52e also has, so
 * this file runs there, and fails.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = $ctx['sandbox'];
$DAY  = 86400;
Database::setSetting('auto_quarantine', '1');
Database::setSetting('quarantine_retention_days', '7');
Database::setSetting('threat_retention_days', '365');
$scanner = new Scanner();

$row  = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
$stat = function (int $id) use ($row) { $r = $row($id); return $r === null ? 'NO ROW' : (string) $r['status']; };
$there = function (string $f): bool { clearstatcache(); return is_file($f); };
$n = 0;
$mk = function (string $name = '', array $more = []) use ($sb, &$n): array {
    $f = $sb . '/site' . (++$n) . '/' . ($name !== '' ? $name : "f$n.php");
    @mkdir(dirname($f), 0777, true);
    file_put_contents($f, 'live ' . $n);
    $id = Database::insert('threats', array_merge(['file_path' => $f, 'threat_name' => 'T', 'severity' => 'low',
        'status' => 'active', 'detected_at' => time(), 'hash' => hash_file('sha256', $f)], $more));
    return [$f, $id];
};
// A fresh quarantine directory, as a server that has been running for a while.
$dir = '';
$fresh = function () use ($sb, &$dir, &$n) {
    Quarantine::$clock = null;
    Database::query('DELETE FROM threats');
    foreach (['quarantine_dir_id', 'quarantine_clock', 'quarantine_totals', 'quarantine_last_sweep'] as $k) {
        Database::setSetting($k, '');
    }
    Database::setSetting('quarantine_known_dirs', '[]');
    Database::setSetting('quarantine_upgrade_at', (string) time());
    Database::setSetting('quarantine_reconciled_at', '0');
    $dir = $sb . '/v' . (++$n) . '/quarantine';
    @mkdir($dir, 0700, true);
    Database::setSetting('quarantine_dir', $dir);
    Database::setSetting('quarantine_known_dirs', '[]');
    Scanner::sweepQuarantine();
};
$goto = function (float $days, bool $trusted = false) use ($DAY) {
    $t = time() + (int) ($days * $DAY);
    Quarantine::$clock = function () use ($t) { return $t; };
    if ($trusted) { Database::setSetting('quarantine_clock', json_encode(['at' => $t])); }
};

// ════ 1. A copy is a finding's only if the row recorded it or the bytes match ═
$fresh();
$other = function (string $day, int $id, string $bytes = 'another customer') use (&$dir): string {
    @mkdir($dir . '/' . $day, 0700, true);
    $p = $dir . '/' . $day . '/index.php_' . $id . '.quarantine';
    file_put_contents($p, $bytes);
    return $p;
};
[$f, $id] = $mk('index.php');
$p = $other(date('Y-m-d', time() - 40 * $DAY), $id);
unlink($f);
$d = $scanner->deleteThreat($id);
t_ok($there($p), 'reinstall: deleting a new finding whose file has gone does not destroy another customer\'s quarantined file');
t_eq([true, 'deleted'], [!empty($d['success']), $stat($id)], 'and that finding, never quarantined and of other bytes, is closed');
[$f, $id] = $mk('index.php', ['hash' => null]);
$p = $other(date('Y-m-d', time() - 40 * $DAY), $id);
unlink($f);
$b = $scanner->bulkAction([$id], 'delete');
t_ok($there($p), 'the same with no stored hash, by bulk delete: kept');
t_ok($b['failed'] === 1 && strpos((string) ($b['results'][0]['error'] ?? ''), basename($p)) !== false && $stat($id) === 'active',
     'and as nothing can tell them apart, the finding stays and the copy is named');
[$f, $id] = $mk('index.php');
$p = $other(date('Y-m-d', time() - 40 * $DAY), $id, 'live ' . $n);
unlink($f);
$d = $scanner->deleteThreat($id);
t_ok($there($p) && empty($d['success']), 'a never-quarantined finding deletes nothing in quarantine even when the bytes match');

[$f, $id] = $mk('index.php', ['severity' => 'high']);
$p = $other(date('Y-m-d', time() - 40 * $DAY), $id);
Database::setSetting('policy_high_action', 'delete');
$scanner->applyThreatPolicy($f, $id, 'high');
t_eq([false, 'quarantined', true], [$there($f), $stat($id), $there($p)],
     'the delete policy takes the file away with a copy, although an unrelated copy has its name');

[$f, $id] = $mk('index.php');
$p = $other(date('Y-m-d', time() - 40 * $DAY), $id);
Database::query("UPDATE threats SET status='quarantined', quarantined_at=?, quarantine_state=NULL, quarantine_path=? WHERE id=?",
    [time(), $dir . '/' . date('Y-m-d') . '/index.php_' . $id . '.quarantine', $id]);
Quarantine::reconcile();
t_ok($row($id)['quarantine_path'] !== $p && $row($id)['quarantine_state'] !== 'known',
     'a finding whose own copy is missing is not given a same-named file from another day');
[$f, $id] = $mk('index.php');
$r = $scanner->quarantine($f, $id);
$d = $scanner->deleteThreat($id);
t_ok(!empty($d['success']) && !$there($r['dest']), 'and a copy the row did record is still deleted by the panel');

// ════ 2. Times that cannot be true ═══════════════════════════════════════════
foreach (['after detection' => 0, 'detected under the same wrong clock' => -2400] as $w => $det) {
    $fresh();
    [$f, $id] = $mk('', ['detected_at' => time() + $det * $DAY - 60]);
    $goto(-2400);
    $r = $scanner->quarantine($f, $id);
    Quarantine::$clock = null;
    Scanner::sweepQuarantine(); Scanner::sweepQuarantine();
    t_eq([true, 'quarantined', 'unknown'], [$there($r['dest']), $stat($id), $row($id)['quarantine_state']],
         "quarantined while the clock said 2020 ($w), then corrected: kept, as unknown");
    t_ok($row($id)['quarantine_expires_at'] === null, 'with no deadline');
}
$monitor = function (int $at, int $det) use ($mk, &$dir, $sb): array {
    [$f, $id] = $mk('', ['detected_at' => $det]);
    $p = $dir . '/' . date('Y-m-d', $at) . '/' . basename($f) . '_' . $id . '.quarantine';
    @mkdir(dirname($p), 0700, true);
    rename($f, $p);
    Database::query("UPDATE threats SET status='quarantined', action_taken='quarantine', resolved_at=?, quarantined_at=?,
        quarantine_path=?, quarantine_state=NULL WHERE id=?", [$at, $at, $p, $id]);
    return [$id, $p];
};
foreach (['after detection' => time() - 60, 'detected under the same wrong clock' => time() - 2400 * $DAY] as $w => $det) {
    $fresh();
    [$id, $p] = $monitor(time() - 2400 * $DAY, $det);
    Scanner::sweepQuarantine(); Scanner::sweepQuarantine();
    t_eq([true, 'unknown'], [$there($p), $row($id)['quarantine_state']], "a row the monitor wrote in 2020 ($w): not dated 2020 by reconcile, and kept");
}
// Upgraded 60 days ago, swept daily, and the clock 30 days behind for a moment.
$fresh();
Database::setSetting('quarantine_upgrade_at', (string) (time() - 60 * $DAY));
Database::setSetting('quarantine_clock', json_encode(['at' => time()]));
Scanner::sweepQuarantine();
[$id, $p] = $monitor(time() - 30 * $DAY, time() - 30 * $DAY);
Scanner::sweepQuarantine(); Scanner::sweepQuarantine();
t_ok($there($p), 'a monitor row dated before the last complete pass is not due tonight');
[$f, $id] = $mk('', ['detected_at' => time() - 30 * $DAY]);
$goto(-30);
$r = $scanner->quarantine($f, $id);
Quarantine::$clock = null;
Scanner::sweepQuarantine();
t_ok($there($r['dest']), 'nor a file quarantined at a time before the last clean-up');

$fresh();
[$f, $id] = $mk();
$r = $scanner->quarantine($f, $id);
Database::query('UPDATE threats SET quarantined_at=?, quarantine_expires_at=? WHERE id=?', [time() - 20 * $DAY, time() - 13 * $DAY, $id]);
Scanner::sweepQuarantine(); Scanner::pruneQuarantine(1);
t_ok($there($r['dest']), 'recorded as quarantined before it was detected: neither the sweep nor prune deletes it');
$u = Scanner::quarantineUsage(true);
t_ok($u['with_deadline']['files'] === 0 && $u['unknown']['files'] === 1, 'and the panel counts it as unknown');

// ════ 7. A deadline before the quarantine ════════════════════════════════════
$fresh();
[$f, $id] = $mk('', ['detected_at' => time() - 30 * $DAY]);
$r = $scanner->quarantine($f, $id);
Database::query('UPDATE threats SET quarantine_expires_at=? WHERE id=?', [time() - 19 * $DAY, $id]);
Scanner::sweepQuarantine(); Scanner::sweepQuarantine();
t_eq([true, 'quarantined'], [$there($r['dest']), $stat($id)], 'a deadline earlier than the quarantine (old code after a downgrade) is not acted on');
t_ok(isset(Scanner::quarantineUsage(true)['unknown']['reasons']['its deadline is before it was quarantined']), 'and the panel says why');

// ════ 3. The clock ═══════════════════════════════════════════════════════════
$fresh();
[$f, $id] = $mk();
$r = $scanner->quarantine($f, $id);
$goto(60);
$s = Scanner::sweepQuarantine();
t_ok($there($r['dest']), 'one sweep under a clock 60 days ahead deletes nothing');
t_ok(strpos($s['error'], 'clock') !== false && strpos((string) (Quarantine::lastSweep()['error'] ?? ''), 'clock') !== false,
     'it says why, and the panel can show it');
Scanner::sweepQuarantine(); Scanner::sweepQuarantine(); Scanner::sweepQuarantine(); Scanner::pruneQuarantine(1);
t_ok($there($r['dest']), 'nor does pressing the button again and again, nor prune');
Quarantine::$clock = null;
$s = Scanner::sweepQuarantine();
t_eq(['', true], [$s['error'], $there($r['dest'])], 'clock put back: clean-up works again at once');
$done = Database::insert('threats', ['file_path' => '/x', 'threat_name' => 'T', 'severity' => 'low', 'status' => 'resolved',
    'detected_at' => time() - 10, 'resolved_at' => time() - 10]);
Database::setSetting('threat_retention_days', '7');
$goto(60); Scanner::sweepQuarantine();
t_ok($row($done) !== null, 'and no record is retired under a doubted clock');
Database::setSetting('threat_retention_days', '365');
Quarantine::$clock = null; Scanner::sweepQuarantine();

// Really off for three months.
$seen = [];
foreach ([90, 91, 92] as $day) { $goto($day + ($day - 90) * 0.001); Scanner::sweepQuarantine(); $seen[] = $there($r['dest']); }
t_eq([true, true, false], $seen, 'a server really off for 90 days resumes at its third daily clean-up, and not before');
$goto(93); t_eq('', Scanner::sweepQuarantine()['error'], 'and is not stuck after that');
// A clock that was believed, then found to be ahead, recovers the same way.
Quarantine::$clock = null;
t_ok(Scanner::sweepQuarantine()['error'] !== '', 'back from 93 days ahead: refused');
foreach ([1, 2.1] as $day) { $goto($day); $s = Scanner::sweepQuarantine(); }
t_eq('', $s['error'], 'and accepted after three runs over two days');
// Two weeks of weekly sweeps is not a jump.
$fresh();
Database::setSetting('quarantine_clean_schedule', 'weekly');
$errs = [];
foreach ([7, 14] as $day) { $goto($day); $errs[] = Scanner::sweepQuarantine()['error']; }
t_eq(['', ''], $errs, 'a weekly schedule is not mistaken for a jump');
Database::setSetting('quarantine_clean_schedule', 'daily');
// Daily sweeps still delete on time.
$fresh();
[$f, $id] = $mk();
$r = $scanner->quarantine($f, $id);
$held = [];
foreach ([1, 2, 3, 4, 5, 6, 6.9, 7.1] as $day) { $goto($day); Scanner::sweepQuarantine(); $held[] = $there($r['dest']); }
t_eq([true, true, true, true, true, true, true, false], $held, 'swept daily, a file goes at its seven days');

// ════ 4. Where the file is cannot be established ═════════════════════════════
// The volume is unmounted and something is quarantined into the mount point.
$fresh();
[$f1, $a] = $mk(); $ra = $scanner->quarantine($f1, $a);
[$f2, $b] = $mk(); $rb = $scanner->quarantine($f2, $b);
Scanner::sweepQuarantine();
Database::query("UPDATE threats SET status='archived', resolved_at=? WHERE id=?", [time() - 400 * $DAY, $b]);
Database::setSetting('quarantine_reconciled_once', '1');
$goto(0.01); Scanner::sweepQuarantine();
rename($dir, $dir . '-away');
$goto(0.02);
[$f3, $c] = $mk(); $rc = $scanner->quarantine($f3, $c);
$d = $scanner->deleteThreat($a);
t_eq([false, 'quarantined'], [!empty($d['success']), $stat($a)], 'mount-point gap: panel delete of a file on the volume does not claim it is gone');
t_ok(strpos((string) ($d['error'] ?? ''), 'mounted') !== false, 'and says to look at the mount');
$d = $scanner->deleteThreat($b);
t_eq([false, 'archived'], [!empty($d['success']), $stat($b)], 'nor for an archived finding');
Scanner::sweepQuarantine();
t_eq('archived', $stat($b), 'and its row is not removed');
exec('rm -rf ' . escapeshellarg($dir));
rename($dir . '-away', $dir);
t_ok($there($ra['dest']) && $there($rb['dest']), 'remounted, both files are there');
t_eq('', Scanner::sweepQuarantine()['error'], 'and clean-up carries on');

// A marker somebody deleted, with the files plainly there, is not a gap.
unlink($dir . '/' . Quarantine::MARKER);
t_eq('', Scanner::sweepQuarantine()['error'], 'a deleted marker does not stop clean-up while a file recorded earlier is there');

// Quarantined after the marker was last seen, and then unmounted.
$fresh();
Database::setSetting('quarantine_dir_id', preg_replace('/"seen":\d+/', '"seen":' . (time() - $DAY), (string) Database::setting('quarantine_dir_id', '')));
[$f, $a] = $mk(); $ra = $scanner->quarantine($f, $a);
rename($dir, $dir . '-away');
[$f, $c] = $mk(); $scanner->quarantine($f, $c);
$d = $scanner->deleteThreat($a);
t_eq([false, 'quarantined'], [!empty($d['success']), $stat($a)], 'the same when nothing had been recorded before the marker was last seen');
exec('rm -rf ' . escapeshellarg($dir));
rename($dir . '-away', $dir);

// The previous directory, unmounted after quarantine_dir was changed.
$fresh();
[$f, $a] = $mk(); $ra = $scanner->quarantine($f, $a);
[$f, $b] = $mk(); $rb = $scanner->quarantine($f, $b);
Scanner::sweepQuarantine();
Database::query("UPDATE threats SET status='archived', resolved_at=? WHERE id=?", [time() - 400 * $DAY, $b]);
$old = $dir;
Database::setSetting('quarantine_dir', $sb . '/new/quarantine');
@mkdir($sb . '/new/quarantine', 0700, true);
[$f, $c] = $mk(); $scanner->quarantine($f, $c);
Scanner::sweepQuarantine();
foreach (['gone' => false, 'an empty mount point' => true] as $w => $mk2) {
    rename($old, $old . '-away');
    if ($mk2) { mkdir($old, 0700, true); }
    $d = $scanner->deleteThreat($a);
    Scanner::sweepQuarantine();
    t_eq([false, 'quarantined', 'archived'], [!empty($d['success']), $stat($a), $stat($b)],
         "old directory $w: panel delete does not succeed, and no row is removed");
    if ($mk2) { rmdir($old); }
    rename($old . '-away', $old);
}
$d = $scanner->deleteThreat($a);
t_ok(!empty($d['success']) && !$there($ra['dest']), 'mounted again: deleted');

// After `quarantine move`, the emptied directory may be removed.
$fresh();
[$f, $a] = $mk(); $scanner->quarantine($f, $a);
Scanner::sweepQuarantine();
$old = $dir;
Scanner::moveQuarantine($sb . '/mv' . $n . '/quarantine');
exec('rm -rf ' . escapeshellarg($old));
$d = $scanner->deleteThreat($a);
t_ok(!empty($d['success']), 'a directory emptied by a move and then removed does not block anything');

// The same finding, quarantined twice in a day.
$fresh();
[$f, $id] = $mk();
$scanner->quarantine($f, $id);
file_put_contents($f, 'came back');
$scanner->quarantine($f, $id);
$copies = glob($dir . '/*/*.quarantine');
$d = $scanner->deleteThreat($id);
t_ok(empty($d['success']) && strpos((string) ($d['error'] ?? ''), '.earlier-') !== false, 'two copies in one day: panel delete refuses and names the earlier one');
t_eq('quarantined', $stat($id), 'and the finding stays');
$goto(7.1, true);
Database::setSetting('threat_retention_days', '1');
Scanner::sweepQuarantine();
$goto(30, true); Scanner::sweepQuarantine();
Database::setSetting('threat_retention_days', '365');
clearstatcache();
t_eq([2, 'quarantined'], [count(array_filter($copies, 'is_file')), $stat($id)],
     'past the deadline: both copies are kept and the finding still accounts for them');
t_ok(strpos((string) $row($id)['quarantine_note'], 'more than one') !== false, 'and it says why');

// A held copy, and the file back at its path, on a finding that says active.
$fresh();
[$f, $id] = $mk();
$r = $scanner->quarantine($f, $id);
file_put_contents($f, 'came back');
Database::query("UPDATE threats SET status='active' WHERE id=?", [$id]);
$d = $scanner->deleteThreat($id);
t_eq([false, 'active', true], [!empty($d['success']), $stat($id), $there($r['dest'])],
     'held copy and a live file: panel delete does not close the finding over the held copy');
t_ok(strpos((string) ($d['error'] ?? ''), basename($r['dest'])) !== false, 'and names it');

// ════ 5. Numbers ═════════════════════════════════════════════════════════════
$fresh();
[$f, $a] = $mk('', ['detected_at' => time() - 20 * $DAY]); $scanner->quarantine($f, $a);
[$f, $b] = $mk(); $scanner->quarantine($f, $b);
Scanner::quarantineUsage(true);
Database::query('UPDATE threats SET quarantined_at=?, quarantine_expires_at=? WHERE id=?', [time() - 9 * $DAY, time() - 2 * $DAY, $a]);
Scanner::sweepQuarantine();
t_eq([1, 1], [Scanner::quarantineUsage()['files'], Scanner::quarantineUsage()['with_deadline']['files']], 'after a clean-up the totals are new');
$scanner->bulkAction([$b], 'delete');
t_eq(0, Scanner::quarantineUsage()['files'], 'after a panel delete too');
[$f, $b] = $mk('', ['detected_at' => time() - 20 * $DAY]); $scanner->quarantine($f, $b);
Scanner::quarantineUsage(true);
Database::query('UPDATE threats SET quarantined_at=? WHERE id=?', [time() - 9 * $DAY, $b]);
Scanner::pruneQuarantine(8);
t_eq(0, Scanner::quarantineUsage()['files'], 'and after prune');
$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'renderQuarantineHeld'), 'u.counted_at', 'and the Storage page prints when they were counted');
t_contains(t_fn_body($js, 'deleteThreat'), 'res?.error', 'a refused delete shows its reason');

// ════ 6, 8. The installer and the updater ════════════════════════════════════
$cli = t_code($repo . '/backend/cli/serverscrub.php');
t_ok(preg_match("/if \(!\\\$r\['complete'\]\) \{ exit\(3\); \}/", $cli) === 1, 'quarantine reconcile exits non-zero when it did not finish');
$up = file_get_contents($repo . '/update.sh');
t_ok(preg_match('/echo\s+"\s*serverscrub quarantine (prune|sweep)/', $up) === 0, 'the low-disk hint suggests nothing that deletes quarantined files');

// ════ 9. Reinstalled within a day ════════════════════════════════════════════
// Shakaal, round 2, on d8b17b4: the finding's own copy had been put back by
// hand, and a same-named copy from the day before was deleted as its own.
$today = date('Y-m-d');
$yday  = date('Y-m-d', time() - $DAY);
$own = function (string $how, ?string $hash = 'keep') use ($mk, $scanner, $other, $today, $yday, $DAY, &$dir): array {
    [$f, $id] = $mk('index.php', $hash === 'keep' ? [] : ['hash' => $hash]);
    if ($how === 'same day') { $p = $other($today, $id); }        // the old install's, at the same path
    $r = $scanner->quarantine($f, $id);
    if ($how === 'same day') { $p = (glob($dir . '/' . $today . '/index.php_' . $id . '.earlier-*') ?: [''])[0]; }
    if ($how === 'day before') { $p = $other($yday, $id); }
    if ($how === 'day after') { $p = $other(date('Y-m-d', time() + $DAY), $id); }
    return [$f, $id, $p, $r['dest']];
};
foreach (['day before', 'day after', 'same day'] as $how) {
    foreach (['hash' => 'keep', 'no hash' => null] as $w => $h) {
        $fresh();
        [$f, $id, $p, $dest] = $own($how, $h);
        rename($dest, $f);
        $d = $scanner->deleteThreat($id);
        t_eq([true, false, 'quarantined'], [$there($p), !empty($d['success']), $stat($id)],
             "reinstall, old copy $how, $w: panel delete keeps the old install's file and the finding");
        t_ok(strpos((string) ($d['error'] ?? ''), basename($p)) !== false, 'and names it');
        $b = $scanner->bulkAction([$id], 'delete');
        t_ok($b['failed'] === 1 && $there($p), 'bulk delete too');
        Database::query("UPDATE threats SET status='active' WHERE id=?", [$id]);
        unlink($f);
        $scanner->deleteThreat($id);
        t_ok($there($p), 'and when the finding says active');

        $fresh();
        [$f, $id, $p, $dest] = $own($how, $h);
        rename($dest, $f);
        foreach ([2, 4, 6, 8, 10] as $day) { $goto($day); Scanner::sweepQuarantine(); }
        Scanner::pruneQuarantine(1);
        t_eq([true, 'quarantined'], [$there($p), $stat($id)], "reinstall, old copy $how, $w: nor do unattended sweeps or prune");
        t_ok((string) $row($id)['quarantine_note'] !== '', 'and the finding says why');
    }
}
// Matching bytes do not make a set-aside copy deletable on its own.
$fresh();
[$f, $id] = $mk('index.php');
$bytes = (string) file_get_contents($f);
$r = $scanner->quarantine($f, $id);
$e = preg_replace('/\.quarantine$/', '.earlier-0a1b2c3d.quarantine', $r['dest']);
file_put_contents($e, $bytes);
unlink($r['dest']);
$d = $scanner->deleteThreat($id);
foreach ([2, 4, 6, 8] as $day) { $goto($day); Scanner::sweepQuarantine(); }
t_ok(empty($d['success']) && $there($e), 'an .earlier copy alone is never deleted, even with matching bytes');

// Dated by the old version, with no path: the day before is not its file.
$legacy = function (string $day, int $at, ?string $hash, string $bytes) use ($mk, $other): array {
    [$f, $id] = $mk('index.php', ['detected_at' => $at - 60, 'hash' => $hash]);
    Database::query("UPDATE threats SET status='quarantined', action_taken='quarantine', resolved_at=? WHERE id=?", [$at, $id]);
    return [$id, $other($day, $id, $bytes)];
};
foreach (['other bytes' => hash('sha256', 'its own'), 'no hash' => null] as $w => $h) {
    $fresh();
    [$id, $p] = $legacy($yday, time() - 60, $h, 'another customer');
    Scanner::sweepQuarantine();
    $d = $scanner->deleteThreat($id);
    foreach ([2, 4, 6, 8, 10] as $day) { $goto($day); Scanner::sweepQuarantine(); }
    t_ok($there($p) && empty($d['success']) && $row($id)['quarantine_state'] === 'unknown',
         "a row with no path ($w) does not take the day before's file: neither panel nor sweep deletes it");
}

// Still cleaned up: moved, moved without the rows being told, and dated across midnight.
$clean = function (int $id, string $p) use ($goto, $there, $row): array {
    foreach ([2, 4, 6] as $day) { $goto($day); Scanner::sweepQuarantine(); }
    $six = $there($p);
    $goto(8); Scanner::sweepQuarantine();
    $r = [$six, $there($p), (string) $row($id)['action_taken']];
    Quarantine::$clock = null;
    return $r;
};
$fresh();
[$f, $id] = $mk('index.php', ['hash' => null]);
$scanner->quarantine($f, $id);
// A directory walk on Windows gives the separator of that platform below the
// directory it started in, and the move matches rows by that name. Servers use
// one separator, so there this is the name already recorded.
if (DIRECTORY_SEPARATOR !== '/') {
    $qp = (string) $row($id)['quarantine_path'];
    Database::query('UPDATE threats SET quarantine_path=? WHERE id=?',
        [dirname($qp) . DIRECTORY_SEPARATOR . basename($qp), $id]);
}
Scanner::moveQuarantine($sb . '/mv9a/quarantine');
t_eq([true, false, 'expired'], $clean($id, $row($id)['quarantine_path']), 'after `quarantine move`, even with no hash, the file goes on time');
// Certain, when it has the bytes recorded as they were taken (from 4.40.3 on) or
// those of the detection. With neither, or with other bytes, it is kept.
foreach (['hash' => [true, false, 'expired'], 'only the hash of what was taken' => [true, false, 'expired'],
          'no hash' => [true, true, 'quarantine'], 'other bytes' => [true, true, 'quarantine']] as $w => $expect) {
    $fresh();
    [$f, $id] = $mk('index.php', $w === 'hash' ? [] : ['hash' => null]);
    $r = $scanner->quarantine($f, $id);
    if ($w === 'no hash') { Database::query('UPDATE threats SET quarantine_hash=NULL WHERE id=?', [$id]); }
    if ($w === 'other bytes') { file_put_contents($r['dest'], 'not what was taken'); }
    $to = $sb . '/mv9-' . md5($w) . '/quarantine';
    @mkdir($to, 0700, true);
    rename(dirname($r['dest']), $to . '/' . $today);
    Database::setSetting('quarantine_dir', $to);
    t_eq($expect, $clean($id, $to . '/' . $today . '/' . basename($r['dest'])),
         "moved without the rows being told ($w): " . ($expect[1] ? 'kept' : 'goes on time'));
}
foreach ([$yday, date('Y-m-d', time() + $DAY)] as $day) {
    $fresh();
    [$f, $id] = $mk('index.php', ['hash' => null]);
    $r = $scanner->quarantine($f, $id);
    $q = $dir . '/' . $day . '/' . basename($r['dest']);
    @mkdir(dirname($q), 0700, true);
    rename($r['dest'], $q);
    Database::query('UPDATE threats SET quarantine_path=? WHERE id=?', [$q, $id]);
    t_eq([true, false, 'expired'], $clean($id, $q), "recorded under $day, quarantined_at on the next or previous day (midnight, time zone): goes on time");
}
$fresh();
[$id, $p] = $legacy($yday, time() - 60, hash('sha256', 'b'), 'b');
Scanner::sweepQuarantine();
t_eq([true, false, 'expired'], $clean($id, $p), 'an old row with no path, a day out, and matching bytes: dated, and goes on time');
