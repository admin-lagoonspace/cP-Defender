<?php
/**
 * A file restored from quarantine came back with mode 600.
 *
 * Quarantine gives its copies 0600. The Restore button in the panel was a bare
 * rename() of that copy, so the mode it had was recorded and never put back:
 * the web server, which runs as another user, answered 403 for every restored
 * picture and style sheet. `serverscrub quarantine restore` did set the mode,
 * but after the move, followed links, and would have handed back a setuid or
 * world-writable bit that the finding had recorded.
 *
 * Every way back is exercised here on real files: the panel's button, the
 * scanner's method behind it, the command line's bulk restore and the undo of
 * an automatic action. Needs root on a POSIX system; that is the container.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

require_once $repo . '/backend/lib/QuarantineRestore.php';
require_once $repo . '/backend/lib/Prevent.php';

// The panel's route: the method it calls has to be the one exercised below.
$api = t_code($repo . '/backend/api/index.php');
t_contains($api, 'QuarantineRestore::byId((int) $id', 'the panel restores through the same code as everything else, and gets the reason when it fails');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    echo "owners and modes need root on POSIX; not exercised here\n";
    return;
}

umask(0022);
$web = $sandbox . '/acct/public_html';
$priv = $sandbox . '/acct/private';
foreach ([$web, $priv] as $d) { mkdir($d, 0755, true); chown($d, 2001); chgrp($d, 2002); }
$s = new Scanner();
$n = 0;

/** A file with this mode and owner, and an active finding for it. */
$make = function (string $path, int $mode, int $uid = 1501, int $gid = 1502, string $body = '') use (&$n): int {
    @mkdir(dirname($path), 0755, true);
    file_put_contents($path, $body !== '' ? $body : t_inert_payload('restore ' . ++$n));
    chown($path, $uid);
    chgrp($path, $gid);
    chmod($path, $mode);
    return (int) Database::insert('threats', ['file_path' => $path, 'threat_name' => 'T.Restore', 'severity' => 'medium',
        'status' => 'active', 'hash' => hash_file('sha256', $path), 'detected_at' => time()]);
};
/** "mode uid:gid" at a path, all bits. */
$is = function (string $p): string {
    clearstatcache();
    $st = @lstat($p);
    return $st ? sprintf('%04o %d:%d', $st['mode'] & 07777, $st['uid'], $st['gid']) : 'absent';
};
$col = function (int $id, string $c) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id])[$c]; };
/** As an older version left it: nothing recorded. */
$old = function (int $id): void {
    Database::query('UPDATE threats SET prev_mode=NULL, orig_uid=NULL, orig_gid=NULL WHERE id=?', [$id]);
};

// Both stores: the same filesystem, where the file is linked into place, and
// another one, where it has to be copied. A hosting server has the second.
$stores = ['same filesystem' => $sandbox . '/store'];
$shm = '/dev/shm/restore-mode-' . getmypid();
if (@mkdir($shm, 0700) && stat($shm)['dev'] !== stat($sandbox)['dev']) { $stores['another filesystem'] = $shm; }
t_eq(2, count($stores), 'a second filesystem is there to test the copy with');

foreach ($stores as $what => $store) {
    Database::setSetting('quarantine_dir', $store);

    // ── Every way back ──────────────────────────────────────────────────────
    $ways = [
        'the panel button' => function (int $id): bool { return !empty(QuarantineRestore::byId($id)['success']); },
        'restoreFromQuarantine()' => function (int $id) use ($s): bool { return $s->restoreFromQuarantine($id); },
        'the command line, by id' => function (int $id): bool {
            return QuarantineRestore::run(['id' => (string) $id], ['apply' => true])['restored'] === 1;
        },
        'the undo of an automatic action' => function (int $id): bool {
            $a = Database::insert('prevent_actions', ['kind' => 'quarantine', 'path' => 'x', 'rule' => 'r', 'action' => 'quarantined',
                                                      'status' => 'done', 'threat_id' => $id, 'at' => time()]);
            return !empty(Prevent::undo((int) $a)['success']);
        },
    ];
    foreach ($ways as $way => $go) {
        foreach ([0644, 0640, 0444, 0755] as $mode) {
            $f = $web . '/logo.png';
            $id = $make($f, $mode);
            $sum = hash_file('sha256', $f);
            t_ok(!empty($s->quarantine($f, $id)['success']) && $is($f) === 'absent', "$what: it is quarantined");
            t_ok($go($id), "$what, $way: it is restored");
            t_eq(sprintf('%04o 1501:1502', $mode), $is($f), "$what, $way: with the mode, owner and group it had");
            t_eq($sum, @hash_file('sha256', $f), 'and the same bytes');
            t_eq('restored', $col($id, 'status'), 'and the finding says so');
            t_ok(!file_exists((string) $col($id, 'quarantine_path')), 'and no copy is left in quarantine');
            @unlink($f);
        }
    }

    // ── Bulk: each file gets its own ────────────────────────────────────────
    $job = (int) Database::insert('scan_jobs', ['scan_type' => 'quick', 'status' => 'completed', 'started_at' => time()]);
    $bulk = [];
    foreach (['a.css' => [0644, 1501], 'b.php' => [0600, 1503], 'c.sh' => [0750, 1501], 'd.jpg' => [0664, 1504]] as $name => [$mode, $uid]) {
        $f = $web . '/bulk/' . $name;
        $id = $make($f, $mode, $uid);
        Database::query('UPDATE threats SET scan_job_id=? WHERE id=?', [$job, $id]);
        $s->quarantine($f, $id);
        $bulk[$f] = sprintf('%04o %d:1502', $mode, $uid);
    }
    $r = QuarantineRestore::run(['job' => $job], ['apply' => true, 'batch' => 3]);
    t_eq(4, $r['restored'], "$what: a bulk restore puts all four back, over two batches");
    foreach ($bulk as $f => $want) { t_eq($want, $is($f), 'and ' . basename($f) . ' has its own mode and owner'); }
    t_eq(4, $r['ownership']['from_record'], 'all from the record');

    // ── Bits that never come back ───────────────────────────────────────────
    foreach ([04755 => '0755', 02755 => '0755', 01644 => '0644', 0666 => '0664', 0777 => '0775', 07777 => '0775'] as $mode => $want) {
        $f = $web . '/bits.php';
        $id = $make($f, $mode);
        $s->quarantine($f, $id);
        t_eq($mode, (int) $col($id, 'prev_mode'), sprintf('%s: %04o is recorded as it was', $what, $mode));
        QuarantineRestore::byId($id);
        t_eq("$want 1501:1502", $is($f), 'and comes back without setuid, setgid, sticky or world-writable');
        @unlink($f);
    }
    $f = $web . '/forced.php';
    $id = $make($f, 0644);
    $s->quarantine($f, $id);
    QuarantineRestore::run(['id' => (string) $id], ['apply' => true, 'mode' => 06777]);
    t_eq('0775 1501:1502', $is($f), "$what: nor when the operator gives them with --mode");

    // ── Nothing was recorded ────────────────────────────────────────────────
    foreach ([
        "$web/wp-content/uploads/photo.jpg" => '0644', "$web/style.css" => '0644', "$web/page.php" => '0644',
        "$web/wp-config.php" => '0600', "$web/wp-config.php.bak" => '0600', "$web/old-wp-config.txt" => '0600',
        "$web/.env" => '0600', "$web/.env.production" => '0600', "$web/configuration.php" => '0600',
        "$web/configuration_old.php" => '0600', "$web/sites/default/settings.php" => '0600',
        "$web/settings.local.php" => '0600', "$web/settings.php~" => '0600', "$web/wp-config-help.png" => '0644',
        "$web/settings-page.css" => '0644', "$priv/backup.tar" => '0600',
    ] as $f => $want) {
        $id = $make($f, 0604);
        $s->quarantine($f, $id);
        $old($id);
        QuarantineRestore::byId($id);
        // public_html belongs to 2001:2002, folders made above to root.
        $dir = stat(dirname($f));
        t_eq("$want {$dir['uid']}:{$dir['gid']}", $is($f), "$what, an old record: " . basename($f) . ' gets ' . $want . ' and the owner of its folder');
        @unlink($f);
    }
    // A mode of 0 was never the customer's: the product sets it.
    $f = $web . '/zero.css';
    $id = $make($f, 0644);
    $s->quarantine($f, $id);
    Database::query('UPDATE threats SET prev_mode=0 WHERE id=?', [$id]);
    QuarantineRestore::byId($id);
    t_eq('0644 1501:1502', $is($f), "$what: a recorded 0000 counts as no record");

    // ── Something is there ──────────────────────────────────────────────────
    $victim = $sandbox . '/victim';
    file_put_contents($victim, 'not yours');
    chmod($victim, 0600);
    $f = $web . '/taken.php';
    $id = $make($f, 0644);
    $s->quarantine($f, $id);
    $copy = (string) $col($id, 'quarantine_path');
    foreach (['a link' => $victim, 'a link to nothing' => $sandbox . '/nothing'] as $kind => $to) {
        symlink($to, $f);
        $r = QuarantineRestore::byId($id);
        t_ok(empty($r['success']) && strpos((string) $r['error'], 'already exists') !== false, "$what: $kind at the path stops it, and the answer says why");
        t_ok(is_link($f) && readlink($f) === $to && !file_exists($sandbox . '/nothing'), 'the link is as it was and leads to nothing new');
        t_eq('not yours|0600 0:0', file_get_contents($victim) . '|' . $is($victim), 'and what it leads to was not touched');
        unlink($f);
    }
    file_put_contents($f, 'the customer put this here');
    $r = QuarantineRestore::run(['id' => (string) $id], ['apply' => true]);
    t_eq(1, $r['skipped']['a file already exists at the original path'] ?? 0, "$what: another file at the path is reported");
    t_eq('the customer put this here', file_get_contents($f), 'and not replaced');
    unlink($f);
    t_eq('0600 0:0', preg_replace('/ .*/', ' 0:0', $is($copy)), 'the copy stays in quarantine, private');
    t_ok(is_file($copy) && $col($id, 'status') === 'quarantined', 'and the finding still says quarantined');

    // ── A folder swapped for a link ─────────────────────────────────────────
    $f = $web . '/deep/er/x.php';
    $id = $make($f, 0644);
    $s->quarantine($f, $id);
    $else = $sandbox . '/elsewhere';
    @mkdir($else . '/er', 0755, true);
    rename($web . '/deep', $web . '/deep-was');
    symlink($else, $web . '/deep');
    $r = QuarantineRestore::byId($id);
    t_ok(empty($r['success']) && strpos((string) $r['error'], 'is a link') !== false, "$what: a parent folder that is a link is refused");
    t_eq([], glob($else . '/er/*'), 'and nothing was written behind it');
    // The helper refuses by itself: the folder can be swapped after PHP looked.
    $m = new ReflectionMethod('QuarantineRestore', 'move');
    $m->setAccessible(true);
    $copy = (string) $col($id, 'quarantine_path');
    $r = $m->invoke(null, $copy, $f, ['uid' => 0, 'gid' => 0, 'mode' => 0644], '');
    t_ok(empty($r['ok']) && $r['code'] === 'link' && glob($else . '/er/*') === [], 'nor when the swap comes after the check');
    symlink($victim, $web . '/late');
    $r = $m->invoke(null, $copy, $web . '/late', ['uid' => 0, 'gid' => 0, 'mode' => 0644], '');
    t_ok(empty($r['ok']) && $r['code'] === 'exists' && file_get_contents($victim) === 'not yours', 'and the same for the file itself');
    unlink($web . '/late');
    unlink($web . '/deep');
    rename($web . '/deep-was', $web . '/deep');
    t_ok(!empty(QuarantineRestore::byId($id)['success']), 'with the real folder back, it restores');
    unlink($f);

    // A link in quarantine is not the customer's file.
    $f = $web . '/l.php';
    $id = $make($f, 0644, 1501, 1502, 'not yours');
    $s->quarantine($f, $id);
    $copy = (string) $col($id, 'quarantine_path');
    unlink($copy);
    symlink($victim, $copy);
    t_ok(empty(QuarantineRestore::byId($id)['success']) && $is($f) === 'absent' && is_file($victim), "$what: a link in place of the quarantined copy is not restored");

    // ── The same finding, a second time ─────────────────────────────────────
    $f = $web . '/again.php';
    $id = $make($f, 0600);
    $s->quarantine($f, $id);
    QuarantineRestore::byId($id);
    chmod($f, 0644);
    chown($f, 1505);
    $s->quarantine($f, $id);
    QuarantineRestore::byId($id);
    t_eq('0644 1505:1502', $is($f), "$what: quarantined again, it is the latest mode and owner that count");
    unlink($f);

    // ── Disabled first, as the automatic policy does ────────────────────────
    $f = $web . '/policy.php';
    $id = $make($f, 0640);
    $s->disableInfected($f, $id, 'test');
    $s->quarantine($f, $id);
    QuarantineRestore::byId($id);
    t_eq('0640 1501:1502', $is($f), "$what: a file that was disabled first comes back with the mode from before that");
    unlink($f);
    $id = $make($f, 0640);
    Database::setSetting('policy_medium_days', '5');
    Database::setSetting('auto_quarantine', '1');
    $r = $s->applyThreatPolicy($f, $id, 'medium');
    t_eq('absent', $is($f), "$what: the automatic policy quarantines it (" . ($r['action'] ?? '?') . ($r['reason'] ?? '') . ')');
    QuarantineRestore::byId($id);
    t_eq('0640 1501:1502', $is($f), 'and it comes back as it was');
    unlink($f);
}

// ── Never readable by more than in the end ─────────────────────────────────
// Watched from outside while a large file is copied in.
$f = $web . '/wp-config.php';
$id = $make($f, 0640, 1501, 1502, str_repeat('0123456789abcdef', 3 << 19));
$s->quarantine($f, $id);
$watch = proc_open(['python3', '-c', 'import os,sys,time
p,seen,end=sys.argv[1],set(),time.time()+20
print("up",flush=True)
while time.time()<end:
    try:
        s=os.lstat(p); seen.add((s.st_mode&0o7777,s.st_uid,s.st_gid))
        if s.st_mode&0o777==0o640: break
    except OSError: pass
print(";".join("%04o %d:%d"%x for x in sorted(seen)))', $f], [1 => ['pipe', 'w']], $pipes);
fgets($pipes[1]);
t_ok(!empty(QuarantineRestore::byId($id)['success']), 'a 24 MB file is restored while its path is watched');
$seen = explode(';', trim((string) fgets($pipes[1])));
proc_close($watch);
t_ok(count($seen) > 1, 'the watcher saw it being written (' . implode(', ', $seen) . ')');
t_eq([], array_values(array_diff($seen, ['0000 0:0', '0000 1501:1502', '0640 1501:1502'])),
     'and never with more rights than in the end, nor with the final rights for the wrong owner');
t_eq('0640 1501:1502', $is($f), 'which are the ones it had');

// ── No helper, no restore ──────────────────────────────────────────────────
$f = $web . '/nohelper.css';
$id = $make($f, 0644);
$s->quarantine($f, $id);
QuarantineRestore::$interpreters = ['/nonexistent'];
$r = QuarantineRestore::byId($id);
t_ok(empty($r['success']) && strpos((string) $r['error'], 'python3 was not found') !== false, 'without python3 it says so');
t_ok($is($f) === 'absent' && is_file((string) $col($id, 'quarantine_path')), 'and the file is still in quarantine');
QuarantineRestore::$interpreters = null;
t_ok(!empty(QuarantineRestore::byId($id)['success']), 'and can be restored later');

// ── A link is not quarantined ──────────────────────────────────────────────
// chmod 0600 went to what it led to, and the copy was taken of that too.
chmod($victim, 0644);
symlink($victim, $web . '/link.php');
$id = (int) Database::insert('threats', ['file_path' => $web . '/link.php', 'threat_name' => 'T.Restore', 'severity' => 'medium', 'status' => 'active']);
t_ok(empty($s->quarantine($web . '/link.php', $id)['success']), 'a symbolic link is not quarantined');
t_eq('0644 0:0', $is($victim), 'and the file it leads to keeps its mode');

foreach (array_merge(glob($shm . '/*/*') ?: [], glob($shm . '/*') ?: []) as $x) { is_dir($x) ? @rmdir($x) : @unlink($x); }
@rmdir($shm);
