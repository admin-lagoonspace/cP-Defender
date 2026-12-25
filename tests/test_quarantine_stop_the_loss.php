<?php
/**
 * Quarantined files are kept for the time stated, and never forgotten.
 *
 * Found by Shakaal while checking website copy (2026-11-29) and reproduced here
 * against v4.37.12: quarantine() moves with rename(), which keeps mtime, and
 * pruneQuarantine() deleted by mtime. A file last changed 30 days ago was
 * quarantined and deleted by the first sweep, the same night, while the panel
 * said seven days. On another filesystem copy() made a new mtime and the same
 * file survived. The account's owner sets mtime.
 *
 * Beside it: findings quarantined by the button recorded no path and no time,
 * got a deadline counted from DETECTION (high/critical one day), and were
 * retired with the file still on disk. "Run Cleanup Now" with retention 0
 * deleted everything. An unmounted volume looked like "all files gone".
 *
 * Everything here uses real files with real mtimes and a real database, and
 * says what it proves about a customer's file. Part 1 uses only calls that
 * exist in v4.37.12, so it runs against that code and FAILS there; part 2
 * needs the new class.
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

$n = 0;
$mk = function (string $sev, int $mtimeDays, int $detDays = 0, string $dir = '') use ($sb, &$n, $DAY): array {
    $dir = $dir !== '' ? $dir : $sb . '/site';
    @mkdir($dir, 0777, true);
    $f = $dir . '/f' . (++$n) . '.php';
    file_put_contents($f, t_inert_payload('finding ' . $n));
    touch($f, time() - $mtimeDays * $DAY);
    $id = Database::insert('threats', ['file_path' => $f, 'threat_name' => 'T' . $n, 'severity' => $sev,
        'status' => 'active', 'detected_at' => time() - $detDays * $DAY, 'hash' => hash_file('sha256', $f)]);
    return [$f, $id];
};
$row = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
$stat = function (int $id) use ($row) { $r = $row($id); return $r === null ? 'NO ROW' : (string) $r['status']; };
$held = function (string $name) use ($sb): bool {
    clearstatcache();
    foreach (array_merge(glob($sb . '/*/*/' . $name) ?: [], glob($sb . '/*/*/*/' . $name) ?: [],
                         glob('/dev/shm/sgq-' . getmypid() . '*/*/' . $name) ?: []) as $f) {
        if (is_file($f)) { return true; }
    }
    return false;
};
$name = function (string $f, int $id): string { return basename($f) . '_' . $id . '.quarantine'; };

// ════ PART 1: calls that exist in v4.37.12 ═══════════════════════════════════

$volumes = ['same filesystem' => $sb . '/quar-same'];
$shm = '/dev/shm/sgq-' . getmypid();
if (is_dir('/dev/shm') && is_writable('/dev/shm') && stat('/dev/shm')['dev'] !== stat($sb)['dev']) {
    $volumes['another filesystem'] = $shm;
    register_shutdown_function(function () use ($shm) {
        foreach (glob($shm . '*') ?: [] as $d) { @exec('rm -rf ' . escapeshellarg($d)); }
    });
} else {
    echo "  (no second filesystem here; the cross-filesystem cases ran only where there is one)\n";
}

foreach ($volumes as $vol => $qdir) {
    @mkdir($qdir, 0700, true);
    Database::setSetting('quarantine_dir', $qdir);
    @mkdir($sb . '/site', 0777, true);
    t_eq($vol === 'same filesystem', stat($qdir)['dev'] === stat($sb . '/site')['dev'],
         "$vol: the fixture really is on the " . $vol);

    foreach ([30, -30] as $age) {
        [$f, $id] = $mk('low', $age);
        $scanner->quarantine($f, $id);
        Scanner::sweepQuarantine();
        Scanner::sweepQuarantine();
        t_ok($held($name($f, $id)),
             "$vol: a file last changed " . ($age > 0 ? "$age days ago" : 'in the future')
           . ', quarantined by the button now, survives tonight\'s sweep');
        t_eq('quarantined', $stat($id), "$vol: and is still listed");
    }
    foreach (['medium', 'low'] as $sev) {
        [$f, $id] = $mk($sev, 30);
        $scanner->applyThreatPolicy($f, $id, $sev);
        Scanner::sweepQuarantine();
        t_ok($held($name($f, $id)), "$vol: an automatic $sev quarantine keeps its days whatever its mtime");
    }
    foreach (['critical', 'high', 'medium', 'low'] as $sev) {
        [$f, $id] = $mk($sev, 0, 20);
        $scanner->quarantine($f, $id);
        Scanner::sweepQuarantine();
        Scanner::sweepQuarantine();
        t_eq('quarantined', $stat($id),
             "$vol: a $sev finding detected 20 days ago and quarantined today is not retired tonight");
        t_ok($held($name($f, $id)), "$vol: and its file is there");
    }
}
Database::setSetting('quarantine_dir', $sb . '/quar-same');

// ── Retention 0, blank and nonsense, on every path ───────────────────────────
$brace = function (string $src, string $fn): string {
    $i = strpos($src, 'function ' . $fn . '(');
    if ($i === false) { return ''; }
    $d = 0; $toks = token_get_all('<?php ' . substr($src, $i)); $out = '';
    foreach ($toks as $k => $t) {
        if ($k === 0) { continue; }
        $s = is_array($t) ? $t[1] : $t;
        $out .= $s;
        if ($s === '{' || (is_array($t) && in_array($t[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) { $d++; }
        if ($s === '}' && --$d === 0) { break; }
    }
    return $out;
};
// routeStorage() reports log sizes against their caps (SERV-197); index.php
// loads LogRotate at the top, which the functions taken out of it here need.
require_once $repo . '/backend/lib/LogRotate.php';
$api = file_get_contents($repo . '/backend/api/index.php');
foreach (['sg_retention_problem', 'routeStorage', 'routeSettings'] as $fn) {
    $code = $brace($api, $fn);
    if ($code !== '') { eval($code); }
}
$admin = ['role' => 'admin', 'username' => 't'];
foreach (['0', '', 'abc', '-1'] as $ret) {
    Database::setSetting('quarantine_retention_days', '7');
    [$f, $id] = $mk('low', 0);
    $scanner->quarantine($f, $id);
    [$f2, $id2] = $mk('low', 40);
    $scanner->quarantine($f2, $id2);
    Database::setSetting('quarantine_retention_days', $ret);
    Scanner::sweepQuarantine();
    Scanner::pruneQuarantine();
    routeStorage('prune', 'POST', [], $admin);
    $q = $ret === '' ? 'blank' : $ret;
    t_ok($held($name($f, $id)) && $held($name($f2, $id2)),
         "retention $q: the sweep, quarantine prune and Run Cleanup Now delete nothing, old mtime or new");
    t_eq('quarantined', $stat($id), "retention $q: and Run Cleanup Now archives nothing");
}
Database::setSetting('quarantine_retention_days', '7');

// Blank policy days cast to 0, and 0 is "delete at once, keep no copy".
foreach (['', 'abc', '-3'] as $bad) {
    Database::setSetting('policy_medium_days', $bad);
    [$f, $id] = $mk('medium', 0);
    $scanner->applyThreatPolicy($f, $id, 'medium');
    t_ok($held($name($f, $id)),
         'policy_medium_days ' . ($bad === '' ? 'blank' : $bad) . ': a customer\'s file is not deleted outright on a typo');
}
Database::setSetting('policy_medium_days', '5');
Database::setSetting('quarantine_retention_days', '0');
t_eq(7, Scanner::policyDaysFor('low'), 'retention 0 no longer clamps the low policy to one day');
Database::setSetting('quarantine_retention_days', '7');

// ── An old directory, and files nothing accounts for ────────────────────────
$leg = SG_ROOT . '/quarantine/2026-01-01';
@mkdir($leg, 0777, true);
foreach (['orphan_999001.quarantine', 'notes.txt'] as $x) {
    file_put_contents($leg . '/' . $x, 'x');
    touch($leg . '/' . $x, time() - 300 * $DAY);
}
Scanner::sweepQuarantine();
routeStorage('prune', 'POST', [], $admin);
t_ok(is_file($leg . '/orphan_999001.quarantine'), 'an old .quarantine file no finding refers to is kept');
t_ok(is_file($leg . '/notes.txt'), 'and a file that is not ours is untouched');

// ── A finding is not retired while its file is held ─────────────────────────
Database::setSetting('quarantine_retention_days', '30');
Database::setSetting('threat_retention_days', '1');
[$f, $id] = $mk('low', 0);
$scanner->quarantine($f, $id);
Database::query('UPDATE threats SET resolved_at=?, detected_at=? WHERE id=?', [time() - 10 * $DAY, time() - 10 * $DAY, $id]);
Scanner::sweepQuarantine();
Scanner::sweepQuarantine();
t_eq('quarantined', $stat($id), 'threat_retention_days 1: the row of a file still in quarantine is not removed');
Database::setSetting('threat_retention_days', '365');
Database::setSetting('quarantine_retention_days', '7');

// ── The volume is not there tonight ─────────────────────────────────────────
$ids = [];
foreach (['low', 'critical'] as $s) { [$f, $id] = $mk($s, 0); $scanner->quarantine($f, $id); $ids[$id] = 1;
    [$f, $id] = $mk('medium', 0); $scanner->applyThreatPolicy($f, $id, 'medium'); $ids[$id] = 1; }
Scanner::sweepQuarantine();
rename($sb . '/quar-same', $sb . '/away');
Database::setSetting('threat_retention_days', '1');
Scanner::sweepQuarantine();
Scanner::sweepQuarantine();
$changed = array_filter(array_keys($ids), function ($i) use ($stat) { return $stat($i) !== 'quarantined'; });
t_eq([], array_values($changed), 'quarantine volume gone: no finding changes status, however often the sweep runs');
@exec('rm -rf ' . escapeshellarg($sb . '/quar-same'));
rename($sb . '/away', $sb . '/quar-same');
Database::setSetting('threat_retention_days', '365');

// ── Moving the quarantine ───────────────────────────────────────────────────
if (isset($volumes['another filesystem'])) {
    @mkdir($shm . '-m', 0700, true);
    Database::setSetting('quarantine_dir', $shm . '-m');       // moved across filesystems
}
[$f1, $btn] = $mk('low', 30);    $scanner->quarantine($f1, $btn);
[$f2, $aut] = $mk('medium', 30); $scanner->applyThreatPolicy($f2, $aut, 'medium');
$before = [$row($btn)['quarantine_expires_at'] ?? null, $row($aut)['quarantine_expires_at'] ?? null];
$dest = $sb . '/moved/quarantine';
$m = Scanner::moveQuarantine($dest);
t_ok(($m['moved'] ?? 0) >= 2, 'the quarantine moved');
Scanner::sweepQuarantine();
Scanner::sweepQuarantine();
t_eq(['quarantined', 'quarantined'], [$stat($btn), $stat($aut)], 'after a move, two sweeps call nothing deleted');
t_ok($held($name($f1, $btn)) && $held($name($f2, $aut)), 'and both files are at the new place');
t_eq($before, [$row($btn)['quarantine_expires_at'] ?? null, $row($aut)['quarantine_expires_at'] ?? null],
     'with their deadlines unchanged');
t_ok($before[0] !== null, 'the button recorded a deadline at all');

// A file already at the destination is evidence too.
$x = $dest . '/' . date('Y-m-d') . '/clash_1.quarantine';
$y = $sb . '/third/q/' . date('Y-m-d') . '/clash_1.quarantine';
@mkdir(dirname($y), 0777, true);
file_put_contents($x, 'mine');
file_put_contents($y, 'theirs');
Scanner::moveQuarantine($sb . '/third/q');
t_eq('theirs', (string) @file_get_contents($y), 'moving does not overwrite a file already at the destination');
t_eq('mine', (string) @file_get_contents($x), 'and leaves the one it could not move');
$dest = $sb . '/third/q';

// ── The same finding twice in one day ───────────────────────────────────────
[$f, $id] = $mk('low', 0);
file_put_contents($f, 'first');
$r1 = $scanner->quarantine($f, $id);
file_put_contents($f, 'second');
$scanner->quarantine($f, $id);
$all = array_map('file_get_contents', glob(dirname($r1['dest']) . '/' . basename($f) . '_*') ?: []);
sort($all);
t_eq(['first', 'second'], $all, 'a file that comes back the same day does not overwrite the copy already held');

// ── Deleting a quarantined finding from the panel ───────────────────────────
[$f, $id] = $mk('low', 0);
$r = $scanner->quarantine($f, $id);
file_put_contents($f, 'the customer put a clean file here since');
$d = $scanner->deleteThreat($id);
t_ok(!empty($d['success']) && !is_file($r['dest']), 'panel delete of a quarantined finding deletes the quarantined copy');
t_ok(is_file($f), 'and not whatever is at the original path now');
[$f, $id] = $mk('low', 0);
$r = $scanner->quarantine($f, $id);
$b = $scanner->bulkAction([$id], 'delete');
t_ok($b['ok'] === 1 && !is_file($r['dest']), 'bulk delete too');

[$f, $id] = $mk('high', 0);
$scanner->quarantine($f, $id);
Database::setSetting('policy_high_action', 'delete');
$scanner->applyThreatPolicy($f, $id, 'high');
t_eq('quarantined', $stat($id), 'applying the policy to a finding whose file is already held does not call it deleted');

// ════ PART 2: needs the new class ════════════════════════════════════════════
if (!class_exists('Quarantine')) {
    t_ok(false, 'there is no Quarantine class: dates, deadlines, upgrade and bounds cannot be tested');
    return;
}
Database::setSetting('quarantine_dir', $sb . '/q2');
Database::query('DELETE FROM threats');
// As if clean-ups had been running daily until then: the clock has not jumped.
$at = function (float $days) use ($DAY) {
    $t = time() + (int) ($days * $DAY);
    Quarantine::$clock = function () use ($t) { return $t; };
    Database::setSetting('quarantine_clock', json_encode(['at' => $t]));
};
$real = function () {
    Quarantine::$clock = null;
    Database::setSetting('quarantine_clock', '');
    Database::setSetting('quarantine_reconciled_at', '0');
};

// ── The stated time, then gone ───────────────────────────────────────────────
foreach ($volumes as $vol => $q) {
    Database::setSetting('quarantine_dir', $q . '-p2');
    @mkdir($q . '-p2', 0700, true);
    // 4.42.4: an automatic medium quarantine is kept the retention (7 here),
    // not policy_medium_days, unless policy_medium_action is 'delete'.
    foreach ([['button', 'critical', 7], ['button', 'low', 7], ['auto', 'medium', 7], ['auto', 'low', 7]] as [$via, $sev, $days]) {
        foreach ([30, -30] as $age) {
            $real();
            [$f, $id] = $mk($sev, $age, 20);
            $via === 'button' ? $scanner->quarantine($f, $id) : $scanner->applyThreatPolicy($f, $id, $sev);
            $p = $row($id)['quarantine_path'];
            $at($days - 1); Scanner::sweepQuarantine();
            $kept = is_file($p);
            $at($days + 0.1); Scanner::sweepQuarantine(); clearstatcache();
            t_ok($kept && !is_file($p) && $row($id)['action_taken'] === 'expired',
                 "$vol, $via $sev, mtime $age: kept on day " . ($days - 1) . ", deleted after day $days, and the row says so");
        }
    }
}
$real();
Database::setSetting('quarantine_dir', $sb . '/q2');
@mkdir($sb . '/q2', 0700, true);

[$f, $id] = $mk('low', 0);
$scanner->quarantine($f, $id);
Database::setSetting('quarantine_retention_days', '1');
$at(3); Scanner::sweepQuarantine();
t_ok(is_file($row($id)['quarantine_path']), 'shortening retention does not shorten a deadline already recorded');
$real();

// 40 days on with retention set to 0 since: kept.
Database::setSetting('quarantine_retention_days', '0');
$at(40); Scanner::sweepQuarantine(); routeStorage('prune', 'POST', [], $admin);
t_ok(is_file($row($id)['quarantine_path']), 'retention 0: a file 40 days in quarantine with a passed deadline is kept');
$real();
[$f0, $id0] = $mk('medium', 0);
$scanner->applyThreatPolicy($f0, $id0, 'medium');
t_eq(null, $row($id0)['quarantine_expires_at'], 'and an automatic quarantine made while it is 0 gets no deadline');
Database::setSetting('quarantine_retention_days', 'abc');
t_eq(true, Scanner::sweepQuarantine()['retention_invalid'], 'nonsense is reported, not obeyed');

// ── The save APIs ───────────────────────────────────────────────────────────
Database::setSetting('quarantine_retention_days', '7');
foreach (['-1', 'abc', '', '3651', '1.5', '7 days'] as $bad) {
    foreach ([['routeStorage', 'save-settings'], ['routeSettings', 'set']] as [$fn, $act]) {
        $r = $fn($act, 'POST', ['quarantine_retention_days' => $bad, 'log_retention_days' => '12'], $admin);
        t_ok(empty($r['success']) && !empty($r['error'])
             && Database::setting('quarantine_retention_days') === '7'
             && Database::setting('log_retention_days') !== '12',
             "$fn refuses retention \"$bad\" with a reason, and saves nothing else from that request");
    }
}
foreach (['0', '3650'] as $good) {
    routeStorage('save-settings', 'POST', ['quarantine_retention_days' => $good], $admin);
    t_eq($good, Database::setting('quarantine_retention_days'), "and stores $good");
}
Database::setSetting('quarantine_retention_days', '0');
$s = routeStorage('stats', 'GET', [], $admin);
t_eq('0', $s['data']['settings']['quarantine_retention_days'], 'the panel is given the stored 0, not a fallback');
Database::setSetting('quarantine_retention_days', '7');
t_eq(1, substr_count(file_get_contents($repo . '/backend/lib/Database.php'), "('quarantine_retention_days'"), 'there is one seed');
$js = t_js($repo . '/frontend/js/app.js');
t_ok(strpos($js, 'quarantine_retention_days || 90') === false && strpos(t_fn_body($js, 'saveStorageSettings'),
    'qd.value.trim() !== qd.dataset.loaded') !== false, 'the Storage page sends retention only if it was changed');

// ── Unlink fails; the database is locked; a link; a path outside; a future time ──
$due = function () use ($mk, $scanner, $row, $DAY): int {
    [$f, $id] = $mk('low', 0);
    $scanner->quarantine($f, $id);
    Database::query('UPDATE threats SET detected_at=?, quarantined_at=?, quarantine_expires_at=? WHERE id=?',
        [time() - 9 * $DAY, time() - 9 * $DAY, time() - 2 * $DAY, $id]);
    return $id;
};
$id = $due();
Quarantine::$unlinker = function () { return false; };
$r = Scanner::sweepQuarantine();
$d = $scanner->deleteThreat($id);
Quarantine::$unlinker = null;
t_ok($r['failed'] >= 1 && $stat($id) === 'quarantined' && is_file($row($id)['quarantine_path']),
     'when the filesystem refuses, the row stays quarantined and the failure is counted');
t_ok(empty($d['success']) && $stat($id) === 'quarantined', 'and panel delete says it failed, leaving the row');

$dbl = new PDO('sqlite:' . SG_DB);
$dbl->exec('BEGIN IMMEDIATE');
Database::get()->exec('PRAGMA busy_timeout=100');
$r = Scanner::sweepQuarantine();
$dbl->exec('ROLLBACK');
$dbl = null;
Database::get()->exec('PRAGMA busy_timeout=10000');
t_ok($r['error'] !== '' && is_file($row($id)['quarantine_path']), 'a locked database stops the sweep with nothing deleted');
Scanner::sweepQuarantine();
t_eq('deleted', $stat($id), 'and the next run finishes');

$id = $due();
$out = $sb . '/outside/' . basename($row($id)['quarantine_path']);
@mkdir(dirname($out));
rename($row($id)['quarantine_path'], $out);
Database::query('UPDATE threats SET quarantine_path=? WHERE id=?', [$out, $id]);
Scanner::sweepQuarantine();
t_ok(is_file($out) && $stat($id) === 'quarantined', 'a recorded path outside every quarantine directory is not deleted through');
$id = $due();
$p = $row($id)['quarantine_path'];
$target = $sb . '/customer-file.php';
file_put_contents($target, 'live');
unlink($p);
if (@symlink($target, $p)) {
    Scanner::sweepQuarantine();
    t_ok(is_link($p) && is_file($target) && $stat($id) === 'quarantined', 'a symlink in quarantine is neither followed nor deleted');
    unlink($p);
}
$id = $due();
Database::query('UPDATE threats SET quarantined_at=? WHERE id=?', [time() + 5 * $DAY, $id]);
Scanner::sweepQuarantine();
t_ok(is_file($row($id)['quarantine_path']), 'a quarantine time in the future is not trusted');
Database::query('DELETE FROM threats');

// ── A sweep killed partway ──────────────────────────────────────────────────
$ids = [];
for ($i = 0; $i < 9; $i++) { $ids[] = $due(); }
Quarantine::$limits = ['page' => 4];
$k = 0;
Quarantine::$unlinker = function (string $f) use (&$k) {
    if (++$k === 7) { throw new RuntimeException('killed'); }
    return @unlink($f);
};
$r = Scanner::sweepQuarantine();
Quarantine::$unlinker = null;
$lie = array_filter($ids, function ($i) use ($row) {
    $x = $row($i); return $x['status'] === 'deleted' && is_file((string) $x['quarantine_path']); });
t_ok($r['error'] !== '' && $lie === [], 'killed partway, no row says deleted while its file is there');
$left = count(array_filter($ids, function ($i) use ($row) { return is_file((string) $row($i)['quarantine_path']); }));
t_eq(3, $left, 'and exactly the files not yet reached remain');
Scanner::sweepQuarantine();
Scanner::sweepQuarantine();
t_eq(9, count(array_filter($ids, function ($i) use ($row) { return $row($i)['action_taken'] === 'expired'; })),
     'the next run finishes, including the ones unlinked but not yet recorded');

// ── Bounds ──────────────────────────────────────────────────────────────────
$ids = [];
for ($i = 0; $i < 25; $i++) { $ids[] = $due(); }
Quarantine::$limits = ['page' => 4, 'rows' => 10];
$r = Scanner::sweepQuarantine();
t_eq([10, 'row', 15], [$r['expired'], $r['stopped'], $r['left']], 'a sweep stops at its row limit and says what is left');
t_eq('row', Quarantine::lastSweep()['stopped'], 'and the panel can show it');
Scanner::sweepQuarantine(); Scanner::sweepQuarantine(); Scanner::sweepQuarantine();
t_eq(25, count(array_filter($ids, function ($i) use ($stat) { return $stat($i) === 'deleted'; })), 'later runs finish');
Quarantine::$limits = [];
$id = $due();
t_ok(Quarantine::lock(), 'lock');
$php = escapeshellarg(PHP_BINARY);
Quarantine::unlock();
$fh = fopen(dirname(SG_DB) . '/quarantine.lock', 'c');
flock($fh, LOCK_EX);
$r = Scanner::sweepQuarantine();
t_ok($r['error'] !== '' && $stat($id) === 'quarantined', 'two clean-ups cannot run at once');
flock($fh, LOCK_UN); fclose($fh);

// ── Upgrade: rows exactly as v4.37.12 wrote them ────────────────────────────
Database::query('DELETE FROM threats');
@exec('rm -rf ' . escapeshellarg($sb . '/q2'));
Database::setSetting('quarantine_dir_id', '');
Database::setSetting('quarantine_reconciled_once', '');
$q = $sb . '/q2';
$old = function (string $status, string $action, int $daysAgo, array $more = [], string $bytes = 'b') use (&$n, $q, $DAY): array {
    $n++;
    $fp = '/home/cust/public_html/o' . $n . '.php';
    $id = Database::insert('threats', array_merge(['file_path' => $fp, 'threat_name' => 'O', 'severity' => 'critical',
        'status' => $status, 'action_taken' => $action, 'detected_at' => time() - 40 * $DAY,
        'resolved_at' => time() - $daysAgo * $DAY, 'hash' => hash('sha256', $bytes)], $more));
    $dir = $q . '/' . date('Y-m-d', time() - $daysAgo * $DAY);
    @mkdir($dir, 0700, true);
    $p = $dir . '/' . basename($fp) . '_' . $id . '.quarantine';
    file_put_contents($p, $bytes);
    touch($p, time() - 300 * $DAY);
    return [$id, $p];
};
[$kb, $kbp] = $old('quarantined', 'quarantine', 3);
[$ka, $kap] = $old('quarantined', 'quarantine', 20, ['severity' => 'medium']);
Database::query('UPDATE threats SET quarantine_path=?, quarantine_expires_at=? WHERE id=?', [$kap, time() - 15 * $DAY, $ka]);
[$s2, $s2p] = $old('quarantined', 'quarantine', 1);
Database::query('UPDATE threats SET quarantine_expires_at=? WHERE id=?', [time() - 39 * $DAY, $s2]);
[$ex, $exp] = $old('deleted', 'expired', 5);
[$ar, $arp] = $old('archived', 'quarantine', 5);
[$hm, $hmp] = $old('deleted', 'expired', 5, ['hash' => hash('sha256', 'other bytes')]);
[$dl, $dlp] = $old('deleted', 'delete', 5);
[$un, $unp] = $old('quarantined', 'quarantine', 9);
Database::query('UPDATE threats SET resolved_at=? WHERE id=?', [time() - 2 * $DAY, $un]);   // dated dir disagrees
$orph = dirname($kbp) . '/nobody_888777.quarantine';
file_put_contents($orph, 'x'); touch($orph, time() - 300 * $DAY);
$wrong = dirname($kbp) . '/somethingelse_' . $kb . '.quarantine';
file_put_contents($wrong, 'x');
Database::setSetting('threat_retention_days', '1');
$files = [$kbp, $kap, $s2p, $exp, $arp, $hmp, $dlp, $unp, $orph, $wrong];

$u0 = time();
$r = Quarantine::reconcile();
t_eq(true, $r['complete'], 'reconciliation finishes');
$gone = function () use ($files) { clearstatcache(); return array_values(array_filter($files, function ($f) { return !is_file($f); })); };
t_eq([], $gone(), 'the upgrade deletes no file');
t_eq(['known', time() - 3 * $DAY, true],
     [$row($kb)['quarantine_state'], (int) $row($kb)['quarantined_at'] + (time() - $u0) >= time() - 3 * $DAY - 5 ? time() - 3 * $DAY : 0,
      abs((int) $row($kb)['quarantine_expires_at'] - ($u0 + 7 * $DAY)) < 60],
     'a button row: dated from resolved_at, and given seven days from the upgrade');
t_ok($row($ka)['quarantine_state'] === 'known' && abs((int) $row($ka)['quarantine_expires_at'] - ($u0 + 7 * $DAY)) < 60,
     'an automatic row long past its deadline: seven days from the upgrade, not tonight');
t_ok($row($s2)['quarantine_state'] === 'known' && (int) $row($s2)['quarantine_expires_at'] > $u0 + 6 * $DAY,
     'a deadline counted from detection is discarded');
foreach ([[$ex, 'expired'], [$ar, 'archived']] as [$i, $w]) {
    t_eq(['quarantined', 'unknown', null], [$stat($i), $row($i)['quarantine_state'], $row($i)['quarantine_expires_at']],
         "a row marked $w whose file is still held is listed as quarantined again, with no deadline");
}
t_eq('deleted', $stat($hm), 'a file whose bytes do not match the record is not adopted by it');
t_eq('deleted', $stat($dl), 'a finding an operator deleted is not brought back');
t_eq(['quarantined', 'unknown'], [$stat($un), $row($un)['quarantine_state']],
     'a row whose dated directory disagrees with its record is unknown');
$snap = Database::fetchAll('SELECT * FROM threats ORDER BY id');
Scanner::sweepQuarantine();
Scanner::sweepQuarantine();
t_eq([], $gone(), 'the first two sweeps after an upgrade delete nothing');
foreach ([$kb, $ka, $s2, $ex, $ar, $hm, $dl, $un] as $i) {
    t_ok($row($i) !== null, 'and retire no row whose file is held (' . $i . ')');
}
Quarantine::reconcile();
t_eq($snap, Database::fetchAll('SELECT * FROM threats ORDER BY id'), 'a second upgrade changes nothing');
$at(8); Scanner::sweepQuarantine(); clearstatcache();
t_eq([false, false, false], [is_file($kbp), is_file($kap), is_file($s2p)], 'after the grace, the dated ones go');
t_eq([true, true, true, true, true, true, true], array_map('is_file', [$exp, $arp, $hmp, $dlp, $unp, $orph, $wrong]),
     'and everything of unknown date stays');
$at(400); Scanner::sweepQuarantine(); clearstatcache();
t_ok(is_file($exp) && is_file($unp) && is_file($orph), 'a year later too: unknown is never deleted automatically');
$rp = Scanner::pruneQuarantine(1);
t_ok(is_file($exp) && is_file($orph), 'and an operator\'s `prune 1` skips it');
$real();

// New code sweeping before any reconcile: nothing has a time, nothing can go.
Database::query('DELETE FROM threats');
[$i1, $p1] = $old('quarantined', 'quarantine', 20);
Database::query('UPDATE threats SET quarantine_path=?, quarantine_expires_at=1 WHERE id=?', [$p1, $i1]);
$m = new ReflectionMethod('Quarantine', 'deleteDue');
$m->setAccessible(true);
$eo = new ReflectionMethod('Quarantine', 'emptyResult');
$eo->setAccessible(true);
$m->invoke(null, null, $eo->invoke(null));
t_ok(is_file($p1) && $stat($i1) === 'quarantined', 'a row from an older version cannot be deleted before it has been dated');

// Stopped at the hash limit and at the time limit, then resumed.
Database::query('DELETE FROM threats');
$made = [];
for ($i = 0; $i < 7; $i++) { $made[] = $old('deleted', 'expired', 2 + $i % 3)[0]; }
Quarantine::$limits = ['hash_files' => 3];
$r = Quarantine::reconcile();
t_eq('hash', $r['stopped'], 'the upgrade stops at its hashing limit');
for ($i = 0; $i < 5; $i++) { Quarantine::reconcile(); }
t_eq(7, count(array_filter($made, function ($i) use ($stat) { return $stat($i) === 'quarantined'; })), 'and later runs finish it');
Quarantine::$limits = [];
Database::setSetting('quarantine_reconcile_pos', $q . '|1999-01-01');
Database::setSetting('quarantine_reconciled_once', '');
[$i1, $p1] = $old('quarantined', 'quarantine', 3);
Quarantine::reconcile();
t_eq('known', $row($i1)['quarantine_state'], 'a remembered position that has gone restarts, rather than skipping everything and calling it done');

// ── What the operator is told ───────────────────────────────────────────────
$u = Scanner::quarantineUsage(true);
t_ok($u['unknown']['files'] >= 1 && $u['unknown']['reasons'] !== [], 'usage counts unknown files and says why');
t_ok($u['with_deadline']['files'] >= 1 && $u['next_cleanup'] !== '', 'and those with a deadline, and the next clean-up');
$c1 = $u['counted_at'];
file_put_contents(dirname($p1) . '/late_5.quarantine', 'x');
t_eq($c1, Scanner::quarantineUsage()['counted_at'], 'the totals are not recounted on every page load');
Database::setSetting('quarantine_dir', $sb . '/elsewhere/q');
t_ok(in_array(str_replace('\\', '/', realpath($q)), array_map(function ($d) { return str_replace('\\', '/', $d); },
    Scanner::legacyQuarantineDirs()), true), 'a directory quarantine_dir used to name is remembered');
