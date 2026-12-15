<?php
/**
 * Two restores that worked on 4.40.2 were refused for ever, and the copy was
 * then deleted at its deadline (second tester, 2026-12-14).
 *
 *   - A file edited between detection and quarantine. The copy was compared
 *     with the hash from the detection, not with one taken when it was moved.
 *   - A site whose document root, or a folder above it, is a symbolic link.
 *     Every link was refused, also one that was there all along.
 *
 * And a copy whose restore was refused has no deadline any more: it was the
 * only one, and nobody was told.
 *
 * Real accounts under /home, real links, real files. Root in a container.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/QuarantineRestore.php';

$api = t_code($repo . '/backend/api/index.php');
t_contains($api, "!empty(\$body['confirm_changed'])", 'the panel can pass on the operator\'s confirmation');
$cli = t_code($repo . '/backend/cli/serverscrub.php');
t_contains($cli, "'accept_changed' => \$has('accept-changed')", 'and so can the command line');
$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'restoreThreat', 'js'), "confirm === 'changed'", 'the panel asks before it restores a changed copy');
t_contains($js, 't.restore_refused', 'and shows on the finding why a restore was refused');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || !is_writable('/home')) {
    echo "accounts and links need root on POSIX; not exercised here\n";
    return;
}

umask(0022);
Database::setSetting('quarantine_retention_days', '7');
Database::setSetting('threat_retention_days', '365');
$s = new Scanner();
$pid = getmypid();
$home = "/home/rta$pid";
$other = "/home/rtb$pid";
$admin = "/srv/rt$pid";
register_shutdown_function(function () use ($home, $other, $admin, $pid) {
    exec('rm -rf ' . implode(' ', array_map('escapeshellarg', [$home, $other, $admin, "/home$pid"])));
});
$dir = function (string $d, int $uid): string { @mkdir($d, 0755, true); chown($d, $uid); chgrp($d, $uid); return $d; };
$link = function (string $to, string $at, int $uid): void { symlink($to, $at); lchown($at, $uid); lchgrp($at, $uid); };
foreach ([$home => 2101, $other => 2102, $admin => 0] as $d => $u) { $dir($d, $u); }

$find = function (string $f, int $mode = 0640, int $uid = 2101, array $more = []): int {
    file_put_contents($f, t_inert_payload('refused ' . $f));
    chown($f, $uid); chgrp($f, $uid); chmod($f, $mode);
    return (int) Database::insert('threats', $more + ['file_path' => $f, 'threat_name' => 'T.Refused', 'severity' => 'medium',
        'status' => 'active', 'hash' => hash_file('sha256', $f), 'detected_at' => time() - 30 * 86400]);
};
$row = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
$set = function (int $id, array $c): void {
    foreach ($c as $k => $v) { Database::query("UPDATE threats SET $k=? WHERE id=?", [$v, $id]); }
};
$is = function (string $f): string {
    clearstatcache();
    $st = @lstat($f);
    return $st ? sprintf('%04o %d', $st['mode'] & 07777, $st['uid']) : 'absent';
};

foreach (['same' => "$sandbox/q", 'other' => "/dev/shm/rt$pid"] as $fs => $store) {
    @mkdir($store, 0700, true);
    Database::setSetting('quarantine_dir', $store);
    $web = $dir("$home/$fs/public_html", 2101);

    // ── 1. Edited after it was detected ─────────────────────────────────────
    $f = "$web/edited.css";
    $id = $find($f);
    file_put_contents($f, 'body { color: red } /* edited by its owner */');
    t_ok(!empty($s->quarantine($f, $id)['success']), "$fs: an edited file is quarantined");
    $r = $row($id);
    t_eq(hash_file('sha256', $r['quarantine_path']), $r['quarantine_hash'], 'with the hash of the bytes that were taken');
    t_ok($r['hash'] !== $r['quarantine_hash'], 'and the one from the detection stays what it was');
    t_ok(!empty(QuarantineRestore::byId($id)['success']), "$fs: and it is restored without a question");
    t_eq('0640 2101|body { color: red } /* edited by its owner */', $is($f) . '|' . @file_get_contents($f), 'as its owner left it');

    // The copy itself was changed while we held it: never, whoever confirms.
    $id = $find("$web/tampered.css");
    $s->quarantine("$web/tampered.css", $id);
    file_put_contents($row($id)['quarantine_path'], 'something else');
    foreach ([false, true] as $yes) {
        $r = QuarantineRestore::byId($id, 'panel', $yes);
        t_ok(empty($r['success']) && empty($r['confirm']) && $is("$web/tampered.css") === 'absent', "$fs: a copy changed in quarantine is refused" . ($yes ? ', confirmed or not' : ''));
    }

    // A record from before: there is only the hash from the detection.
    foreach (['panel', 'command line'] as $way) {
        $f = "$web/old.css";
        $id = $find($f);
        file_put_contents($f, 'edited, and taken by an older version');
        $s->quarantine($f, $id);
        $set($id, ['quarantine_hash' => null, 'orig_real' => null]);
        $go = $way === 'panel'
            ? function (bool $yes) use ($id) { return QuarantineRestore::byId($id, 'panel', $yes); }
            : function (bool $yes) use ($id) { $r = QuarantineRestore::run(['id' => (string) $id], ['apply' => true, 'accept_changed' => $yes]);
                                               return ['success' => $r['restored'] === 1, 'confirm' => $r['confirm'] ? 'changed' : null, 'error' => 'changed']; };
        $r = $go(false);
        t_ok(empty($r['success']) && $r['confirm'] === 'changed' && strpos($r['error'], 'changed') !== false, "$fs, $way: an older record asks first, and says why");
        t_eq('absent', $is($f), 'and nothing is written before the answer');
        t_eq(QuarantineRestore::CHANGED, $row($id)['restore_refused'], 'and the finding says the same');
        t_ok(!empty($go(true)['success']) && $is($f) === '0640 2101', 'confirmed, it is restored');
        unlink($f);
    }

    // ── 2. Links that were there ────────────────────────────────────────────
    $real = $dir("$home/$fs/app/public", 2101);
    $srv  = $dir("$admin/$fs/site", 2101);
    $link('app/public', "$home/$fs/docroot", 2101);                 // the account's, relative, in its home
    $link("$home/$fs/app", "$home/$fs/above", 2101);                // a folder above the document root
    $link($srv, "$home/$fs/moved", 0);                              // the administrator's, to another disk
    foreach (['docroot' => $real, 'above/public' => $real, 'moved' => $srv] as $via => $where) {
        foreach (['new', 'old'] as $age) {
            $f = "$home/$fs/$via/pic.jpg";
            $id = $find($f, 0644);
            $s->quarantine($f, $id);
            t_eq("$where/pic.jpg", $row($id)['orig_real'], "$fs, $via: where the file really was is recorded");
            if ($age === 'old') { $set($id, ['orig_real' => null]); }
            $r = QuarantineRestore::byId($id);
            t_ok(!empty($r['success']), "$fs, $via, $age record: it is restored through the link" . (isset($r['error']) ? ' - ' . $r['error'] : ''));
            t_eq('0644 2101', $is("$where/pic.jpg"), 'to the real folder, with its mode and owner');
            t_ok(is_link("$home/$fs/" . strtok($via, '/')), 'and the link is still a link');
            @unlink("$where/pic.jpg");
        }
    }
    // No mode recorded, and only the path with the link says it is a web folder.
    $link("$home/$fs/app", "$home/$fs/www", 2101);
    $id = $find("$home/$fs/www/x.css", 0604);
    $s->quarantine("$home/$fs/www/x.css", $id);
    $set($id, ['prev_mode' => null]);
    QuarantineRestore::byId($id);
    t_eq('0644 2101', $is("$home/$fs/app/x.css"), "$fs: a web folder is one under either of its names");

    // ── Links that came later, and links out of the home ────────────────────
    $refused = function (int $id, string $what, array $not) use ($row, $is): void {
        $r = QuarantineRestore::byId($id);
        t_ok(empty($r['success']) && strpos($r['error'], 'link') !== false, $what . ': refused, and the reason names the link');
        foreach ($not as $n) { t_eq('absent', $is($n), 'nothing was written to ' . basename(dirname($n))); }
        $x = $row($id);
        t_ok(is_file($x['quarantine_path']) && $x['status'] === 'quarantined' && strpos((string) $x['restore_refused'], 'link') !== false, 'the copy is kept, and the finding says why');
    };
    $a = $dir("$home/$fs/swap", 2101);
    $id = $find("$a/x.php");
    $s->quarantine("$a/x.php", $id);
    rename($a, "$a-was");
    $link('app/public', $a, 2101);
    $refused($id, "$fs: a folder swapped for a link afterwards, even into the same home", ["$real/x.php"]);
    unlink($a);
    rename("$a-was", $a);
    t_ok(!empty(QuarantineRestore::byId($id)['success']) && $row($id)['restore_refused'] === null, 'with the folder back it restores, and the note is gone');

    $link('app/public', "$home/$fs/turn", 2101);
    $id = $find("$home/$fs/turn/y.php");
    $s->quarantine("$home/$fs/turn/y.php", $id);
    unlink("$home/$fs/turn");
    $link('public_html', "$home/$fs/turn", 2101);
    $refused($id, "$fs: a link that leads somewhere else now", ["$real/y.php", "$web/y.php"]);

    foreach (['another account' => $dir("$other/$fs", 2102), 'the system' => $dir("$admin/$fs/cron.d", 0)] as $who => $to) {
        // Since the path guard (14 Dec) nothing is even taken through such a link.
        $l = "$home/$fs/via" . strlen($who);
        $link($to, $l, 2101);
        $id = $find("$to/z0.php");
        $was = $is("$to/z0.php");
        $q = $s->quarantine("$l/z0.php", $id);
        t_ok(empty($q['success']) && !empty($q['refused']), "$fs: quarantine through the account's own link to $who is refused");
        t_eq([$was, 'active'], [$is("$to/z0.php"), $row($id)['status']], 'and the file there and its finding stay as they were');
        // A link put there after the file was taken is refused when it comes back.
        foreach (['new', 'old'] as $age) {
            $l = "$home/$fs/out" . strlen($who) . $age;
            $dir($l, 2101);
            $id = $find("$l/z.php");
            $s->quarantine("$l/z.php", $id);
            rename($l, "$l-was");
            $link($to, $l, 2101);
            if ($age === 'old') { $set($id, ['orig_real' => null]); }
            $refused($id, "$fs: the account's own link to $who, $age record", ["$to/z.php"]);
        }
    }

    // ── 3. A refused copy has no deadline ───────────────────────────────────
    $keep = $find("$web/keep.css");
    $drop = $find("$web/drop.css");
    $s->quarantine("$web/keep.css", $keep);
    $s->quarantine("$web/drop.css", $drop);
    file_put_contents("$web/keep.css", 'something new');
    t_ok(empty(QuarantineRestore::run(['id' => (string) $keep], [])['restored']) && $row($keep)['restore_refused'] === null, "$fs: a dry run notes nothing");
    QuarantineRestore::run(['id' => (string) $keep], ['apply' => true]);
    $was = time() - 20 * 86400;
    foreach ([$keep, $drop] as $i) { $set($i, ['quarantined_at' => $was, 'quarantine_expires_at' => $was + 7 * 86400, 'quarantine_state' => 'known']); }
    $sweep = Quarantine::sweep();
    t_eq('', $sweep['error'], 'the clean-up ran');
    t_ok(!is_file($row($drop)['quarantine_path']) && $row($drop)['status'] === 'deleted', "$fs: a copy past its deadline goes");
    t_ok(is_file($row($keep)['quarantine_path']) && $row($keep)['status'] === 'quarantined', 'one whose restore was refused does not');
    t_ok($sweep['refused'] >= 1, 'and the clean-up says how many it kept for that');
    t_contains((string) $row($keep)['restore_refused'], 'already exists', 'with the reason on the finding');
    Quarantine::prune(1);
    t_ok(is_file($row($keep)['quarantine_path']), 'nor does clearing out by age take it');
    unlink("$web/keep.css");
    t_ok(!empty(QuarantineRestore::byId($keep)['success']), 'it can still be restored');
    $set($keep, ['status' => 'active']);
    $s->quarantine("$web/keep.css", $keep);
    t_ok($row($keep)['restore_refused'] === null && $row($keep)['quarantine_expires_at'] !== '' , 'quarantined again, it starts afresh');

    // ── Minors ──────────────────────────────────────────────────────────────
    $f = "$web/twice.php";
    $one = $find($f, 0600);
    $s->disableInfected($f, $one, 'test');
    $two = (int) Database::insert('threats', ['file_path' => $f, 'threat_name' => 'T.Second', 'severity' => 'medium', 'status' => 'active', 'detected_at' => time()]);
    $s->quarantine($f, $two);
    QuarantineRestore::byId($two);
    t_eq('0600 2101', $is($f), "$fs: a file another finding had disabled comes back with the mode from before that");

    foreach (['LocalSettings.php', 'configure.php', 'dbconfig.php', 'conn.php', 'local.xml', 'appsettings.json', 'dump.sql', 'dump.sql.gz'] as $n) {
        $id = $find("$web/$n", 0644);
        $s->quarantine("$web/$n", $id);
        $set($id, ['prev_mode' => null]);
        QuarantineRestore::byId($id);
        t_eq('0600 2101', $is("$web/$n"), "$fs: $n with no recorded mode is private");
    }
    foreach ([-1, 999999999, 'abc'] as $bad) {
        $id = $find("$web/odd.css", 0644);
        $s->quarantine("$web/odd.css", $id);
        $set($id, ['prev_mode' => $bad, 'orig_uid' => $bad === 999999999 ? 99999999999 : $bad, 'orig_gid' => $bad]);
        QuarantineRestore::byId($id);
        t_eq('0644 2101', $is("$web/odd.css"), "$fs: a recorded value of $bad counts as no record");
        @unlink("$web/odd.css");
    }
}

// /home2 on another disk, as an administrator does it: a link in /.
$dir("$admin/homes/rtc", 2101);
$dir("$admin/homes/rtc/public_html", 2101);
symlink("$admin/homes", "/home$pid");
$f = "/home$pid/rtc/public_html/h.css";
$id = $find($f, 0644);
$s->quarantine($f, $id);
t_ok(!empty(QuarantineRestore::byId($id)['success']) && $is($f) === '0644 2101', 'homes on another disk, behind a link, restore');
exec('rm -rf ' . escapeshellarg("/dev/shm/rt$pid"));
