<?php
/**
 * Nothing done for a finding reaches outside the account it is in.
 *
 * Found in testing 4.40.3, and true of 4.40.2. An account owned
 * /home/attacker/wp2 and made vlink in it a link to /home/victim/live2. A
 * finding for /home/attacker/wp2/vlink/wp-content/important.php was
 * quarantined: the victim's file was moved away. The same way a file of root
 * was quarantined, Delete removed a victim's file for good, "make writable
 * again" chmodded the victim's wp-content 0555 -> 0755, and a repair wrote a
 * new file into the victim's home. Every one of them named the file by its
 * path, as root, and followed the link.
 *
 * Now each goes through daemon/pathguard.py, which opens the path part by part
 * without following a link and acts on what it opened. Asserted here as root,
 * with real accounts, because whose file is touched is the point.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = $ctx['sandbox'];

// ── Nothing acts beside the guard ───────────────────────────────────────────
// Raw file calls in these functions are allowed only on our own store.
$raw = '/(?<![\w>:$])@?(unlink|rename|chmod|chown|chgrp|lchown|lchgrp|copy|file_put_contents|touch|symlink|link)\s*\(\s*(?!\$dest\b|\$aside\b|\$qDir\b)/';
foreach (['Scanner' => ['disableFile', 'restoreMode', 'reEnable', 'deleteInfected', 'deleteThreat', 'quarantine', 'applyThreatPolicy', 'disableInfected'],
          'Prevent' => ['unlockParents', 'backup', 'atomicWrite', 'undo'],
          'CoreIntegrity' => ['unlockMode'], 'LinkWatch' => ['remove', 'restore'], 'WpConfigRepair' => ['check']] as $class => $fns) {
    $src = t_code("$repo/backend/lib/$class.php");
    foreach ($fns as $fn) {
        $body = t_fn_body($src, $fn, 'php');
        t_ok($body !== '', "$class::$fn is there to be checked");
        preg_match_all($raw, $body, $m);
        t_eq([], $m[0], "$class::$fn changes no file by its path; it asks PathGuard");
    }
}
$py = (string) file_get_contents("$repo/backend/daemon/monitor.py");
foreach (['quarantine', 'perm_event'] as $fn) {
    $i = strpos($py, "\ndef $fn(");
    $body = $i === false ? '' : substr($py, $i, (strpos($py, "\ndef ", $i + 5) ?: strlen($py)) - $i);
    t_ok($body !== '', "monitor.$fn is there to be checked");
    preg_match_all('/\b(?:shutil\.move|shutil\.copy\w*|os\.(?:chmod|chown|lchown|unlink|remove|replace|symlink|link))\s*\(|os\.rename\((?!dest\b)/', $body, $m);
    t_eq([], $m[0], "monitor.$fn changes no file by its path; it asks pathguard");
}

// What quarantine_inert, quarantine_storage and threat_actions asserted on
// the raw calls, now that the helper makes them on the opened file.
$pg = (string) file_get_contents("$repo/backend/daemon/pathguard.py");
$i = strpos($pg, "\ndef do_move("); $mv = substr($pg, $i, strpos($pg, "\ndef ", $i + 5) - $i);
$at = function (string $n) use ($mv) { $k = strpos($mv, $n); return $k === false ? PHP_INT_MAX : $k; };
t_ok($at('os.fchmod(pl.fd, 0)') < $at('os.rename(') && $at('os.rename(') < $at('copy_out('), 'inert first, then rename, and a copy only when rename cannot cross the disk');
t_ok($at('n != pl.st.st_size') < $at('os.unlink(pl.name'), 'the copy is size-checked before the original is removed');
t_ok(strpos($mv, 'os.fchmod(pl.fd, old)') !== false, 'any failure after the chmod puts the mode back');
$q = t_fn_body(t_code("$repo/backend/lib/Scanner.php"), 'quarantine', 'php');
t_ok(strpos($q, 'disk_free_space(') !== false && strpos($q, 'disk_free_space(') < strpos($q, 'PathGuard::move('), 'the space check happens before the file is moved');
t_ok(strpos($q, 'orig_uid') < strpos($q, 'PathGuard::move('), 'the owner and mode are recorded before the file is disabled');
$dt = t_fn_body(t_code("$repo/backend/lib/Scanner.php"), 'deleteThreat', 'php');
t_ok(strpos($dt, 'PathGuard::unlink($path)') < strrpos($dt, "status='deleted'"), 'a finding is marked deleted only after the file is');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  (needs root and useradd; the behavioural part runs in docker)\n";
    return;
}
require __DIR__ . '/account_fixture.php';
require_once "$repo/backend/lib/Scanner.php";
require_once "$repo/backend/lib/Prevent.php";
putenv('SG_PREVENT_MIN_FREE=1');

$A = sg_test_account();   // makes the links
$V = sg_test_account();   // another account
$mk = function (string $path, string $bytes, array $who, int $mode = 0644) {
    @mkdir(dirname($path), 0755, true);
    file_put_contents($path, $bytes);
    chmod($path, $mode);
    exec('chown -R ' . $who['uid'] . ':' . $who['gid'] . ' ' . escapeshellarg($who['home']));
};
$link = function (string $at, string $to, array $who) { @mkdir(dirname($at), 0755, true); symlink($to, $at); lchown($at, $who['uid']); };
// Every name, owner, mode, time and content below a folder.
$tree = function (string $d): string {
    return (string) shell_exec('cd ' . escapeshellarg($d) . ' 2>/dev/null && find . -printf "%p %U %G %m %T@ %C@ %l\n" | sort; find '
                               . escapeshellarg($d) . ' -type f -exec sha256sum {} + 2>/dev/null | sort');
};
$find = function (string $path, string $user = '') {
    return (int) Database::insert('threats', ['file_path' => $path, 'threat_name' => 'SG.Test.webshell', 'threat_type' => 'backdoor',
        'severity' => 'critical', 'status' => 'active', 'hash' => str_repeat('0', 64), 'size' => 1, 'detected_at' => time(), 'cpanel_user' => $user]);
};
$status = function (int $id): string { return (string) Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status']; };
Database::setSetting('auto_quarantine', '1');
Database::setSetting('auto_prevent', '1');

// The victims: another account's site, and root's own files.
$mk($V['home'] . '/live2/wp-content/important.php', "<?php // the victim's own\n", $V);
$mk($V['home'] . '/live2/wp-load.php', "<?php\n", $V);
@mkdir($V['home'] . '/live2/wp-includes', 0755); chown($V['home'] . '/live2/wp-includes', $V['uid']);
chmod($V['home'] . '/live2/wp-content', 0555);
$R = '/root/sg-guard-' . getmypid();
mkdir("$R/wp-content", 0755, true); file_put_contents("$R/wp-content/important.php", "root's own\n"); file_put_contents("$R/wp-load.php", "<?php\n"); mkdir("$R/wp-includes");
register_shutdown_function(function () use ($R) { exec('rm -rf ' . escapeshellarg($R)); });
$H = $A['home'];

$s = new Scanner();
$cases = [
    'a link in the middle, into another account' => [$V['home'] . '/live2', "$H/wp2/vlink", 'wp-content/important.php'],
    'a link in the middle, into root'            => [$R, "$H/wp3/rlink", 'wp-content/important.php'],
    'a link at the end, to another account\'s file' => [$V['home'] . '/live2/wp-content/important.php', "$H/end/x.php", ''],
    'a link at the end, to root\'s file'         => ["$R/wp-content/important.php", "$H/end2/x.php", ''],
];
$acts = [
    'the automatic policy' => function ($p, $id) use ($s) { return $s->applyThreatPolicy($p, $id, 'critical', 'SG.Test.webshell'); },
    'Quarantine'           => function ($p, $id) use ($s) { return $s->quarantine($p, $id); },
    'Delete'               => function ($p, $id) use ($s) { return $s->deleteThreat($id); },
    'delete by policy'     => function ($p, $id) use ($s) { return $s->deleteInfected($p, $id, 'test'); },
    'disable in place'     => function ($p, $id) use ($s) { return $s->disableInfected($p, $id, 'test'); },
    'make writable again'  => function ($p, $id) { return ['n' => Prevent::unlockParents($p, 'a test')]; },
    'a repair\'s write'    => function ($p, $id) { return ['ok' => Prevent::atomicWrite($p, "<?php // planted\n", 0644)]; },
    'a new file'           => function ($p, $id) { return ['ok' => Prevent::atomicWrite(dirname($p) . '/planted.php', "<?php // planted\n", 0644)]; },
    'a backup first'       => function ($p, $id) { return Prevent::backup($p, 'test', 'a test'); },
];
foreach ($cases as $what => [$target, $at, $rel]) {
    $link($at, $target, $A);
    $p = $rel === '' ? $at : "$at/$rel";
    foreach ($acts as $act => $fn) {
        $before = [$tree($V['home']), $tree($R)];
        $id = $find($p, $A['user']);
        $fn($p, $id);
        clearstatcache();
        t_eq($before, [$tree($V['home']), $tree($R)], "$act, $what: nothing of the other account or of root changed");
        if (!in_array($act, ['make writable again', 'a repair\'s write', 'a new file', 'a backup first'], true)) {
            t_eq('active', $status($id), "$act, $what: the finding is kept");
        }
    }
    t_ok(is_link($at), "$what: the link itself is left for a person to look at");
}
t_eq(0555, fileperms($V['home'] . '/live2/wp-content') & 0777, 'the other account\'s folder is still 0555');
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_contains($log, 'Refused to', 'and every refusal is in the log');

// ── A swap while it acts ────────────────────────────────────────────────────
// The helper opened the folder; the account then swaps it for a link. What
// the helper does lands in the folder it opened, never behind the link.
$swap = $ctx['sandbox'] . '/swap.py';
file_put_contents($swap, <<<'PY'
import importlib.util, os, sys, json
spec = importlib.util.spec_from_file_location('g', sys.argv[1]); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
op, path, folder, victim, dest = sys.argv[2:7]
pl = g.open_path(path, want='file' if op in ('move', 'copy') else None)
os.rename(folder, folder + '.was')
os.symlink(victim, folder)
try:
    out = g.OPS[op](pl, {'mode': 0o600, 'dest': dest, 'disable': True, 'data': 'eA=='})
    print(json.dumps({'ok': True}))
except g.Refused as e:
    print(json.dumps({'ok': False, 'refused': str(e)}))
except OSError as e:
    print(json.dumps({'ok': False, 'error': str(e)}))
PY
);
foreach (['unlink', 'move', 'chmod', 'write'] as $op) {
    $mk("$H/sw/wp-content/important.php", "<?php // the account's own malware\n", $A);
    $before = [$tree($V['home']), $tree($R)];
    exec('python3 ' . escapeshellarg($swap) . ' ' . escapeshellarg("$repo/backend/daemon/pathguard.py") . " $op "
         . escapeshellarg("$H/sw/wp-content/important.php") . ' ' . escapeshellarg("$H/sw/wp-content") . ' '
         . escapeshellarg($V['home'] . '/live2/wp-content') . ' ' . escapeshellarg("$sb/swapped-$op") . ' 2>&1', $o);
    clearstatcache();
    t_eq($before, [$tree($V['home']), $tree($R)], "a swap during $op changes nothing behind the link: " . end($o));
    exec('rm -rf ' . escapeshellarg("$H/sw"));
}

// ── What has to keep working ────────────────────────────────────────────────
$mk("$H/site/wp-content/uploads/shell.php", "<?php // malware\n", $A);
$id = $find("$H/site/wp-content/uploads/shell.php", $A['user']);
$r = $s->quarantine("$H/site/wp-content/uploads/shell.php", $id);
t_ok(!empty($r['success']) && !file_exists("$H/site/wp-content/uploads/shell.php"), 'a file of the account itself is quarantined: ' . ($r['error'] ?? ''));
t_eq([$A['uid'], $A['gid']], [(int) Database::fetchOne('SELECT orig_uid FROM threats WHERE id=?', [$id])['orig_uid'],
                              (int) Database::fetchOne('SELECT orig_gid FROM threats WHERE id=?', [$id])['orig_gid']], 'with its owner recorded for the restore');
$mk("$H/site/wp-content/uploads/n.php", "<?php // dropped by the web server\n", $A);
chown("$H/site/wp-content/uploads/n.php", 99);
$id = $find("$H/site/wp-content/uploads/n.php", $A['user']);
t_ok(!empty($s->deleteThreat($id)['success']) && !file_exists("$H/site/wp-content/uploads/n.php"), 'a file the web server wrote into the account is deleted');
$mk("$H/site/wp-content/uploads/v.php", "<?php\n", $A);
chown("$H/site/wp-content/uploads/v.php", $V['uid']);
$id = $find("$H/site/wp-content/uploads/v.php", $A['user']);
t_ok(empty($s->deleteThreat($id)['success']) && file_exists("$H/site/wp-content/uploads/v.php"), 'a file of another account is not, wherever it is');
t_eq('active', $status($id), 'and its finding is kept');
$mk("$H/site/wp-content/w.php", "<?php\n", $A);
$mk("$H/site/wp-load.php", "<?php\n", $A); @mkdir("$H/site/wp-includes"); chown("$H/site/wp-includes", $A['uid']);
chmod("$H/site/wp-content", 0555);
t_eq(1, Prevent::unlockParents("$H/site/wp-content/w.php", 'a test'), 'the account\'s own locked folder is made writable again');
t_ok(Prevent::atomicWrite("$H/site/wp-content/w.php", "<?php // clean\n", 0644) && file_get_contents("$H/site/wp-content/w.php") === "<?php // clean\n",
     'and its file is written');
t_eq($A['uid'], fileowner("$H/site/wp-content/w.php"), 'keeping its owner');

// A home reached through a link that root made, as a second disk is mounted.
$far = '/sg-guard-far' . getmypid(); mkdir($far, 0755); symlink($far, "$far-link");
register_shutdown_function(function () use ($far) { @unlink("$far-link"); exec('rm -rf ' . escapeshellarg($far)); });
$C = sg_test_account("$far/c");
$mk($C['home'] . '/public_html/bad.php', "<?php // malware\n", $C);
$id = $find("$far-link/c/public_html/bad.php");
$r = $s->quarantine("$far-link/c/public_html/bad.php", $id);
t_ok(!empty($r['success']) && !file_exists($C['home'] . '/public_html/bad.php'), 'a home behind a link of root is handled as before: ' . ($r['error'] ?? ''));
t_eq("$far/c/public_html/bad.php", (string) Database::fetchOne('SELECT orig_real FROM threats WHERE id=?', [$id])['orig_real'], 'and where it really was is recorded');

// Outside every home, a file is handled as before; a link there that root did
// not make is not followed.
mkdir("$sb/tmpdir", 0755); file_put_contents("$sb/tmpdir/x.php", "<?php // malware\n");
$id = $find("$sb/tmpdir/x.php");
t_ok(!empty($s->deleteThreat($id)['success']) && !file_exists("$sb/tmpdir/x.php"), 'a file in no home is deleted');
$link("$sb/tmpdir/l", $V['home'] . '/live2/wp-content', $A);
$before = $tree($V['home']);
$s->deleteThreat($find("$sb/tmpdir/l/important.php"));
t_eq($before, $tree($V['home']), 'not through a link an account made, there either');

// The monitor asks the same helper.
$mk("$H/mon/vlinkdir/.keep", '', $A);
$link("$H/mon/v", $V['home'] . '/live2', $A);
$before = $tree($V['home']);
$out = (string) shell_exec('cd ' . escapeshellarg("$repo/backend/daemon") . ' && SG_ROOT=' . escapeshellarg($sb) . ' python3 -c '
    . escapeshellarg("import importlib.util,sys; s=importlib.util.spec_from_file_location('m','monitor.py'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                   . "print(m.guard().run('move', sys.argv[1], dest=sys.argv[2], disable=False))")
    . ' ' . escapeshellarg("$H/mon/v/wp-content/important.php") . ' ' . escapeshellarg("$sb/mon-dest") . ' 2>&1');
t_contains($out, "'refused': True", 'the monitor\'s move is refused through the link');
t_eq($before, $tree($V['home']), 'and nothing of the other account changed');

// The account's own link that stays in its home is followed: a document root
// that is a link to a folder beside it is where most sites keep their files.
$mk("$H/app/public/own.php", "<?php // malware\n", $A);
$link("$H/docroot", 'app/public', $A);
$link("$H/above", "$H/app", $A);
$id = $find("$H/docroot/own.php", $A['user']);
$r = $s->quarantine("$H/docroot/own.php", $id);
t_ok(!empty($r['success']) && !file_exists("$H/app/public/own.php"), 'through the account\'s own link inside its home: quarantined: ' . ($r['error'] ?? ''));
t_eq("$H/app/public/own.php", (string) Database::fetchOne('SELECT orig_real FROM threats WHERE id=?', [$id])['orig_real'], 'recorded where it really was');
$mk("$H/app/public/own2.php", "<?php // malware\n", $A);
t_ok(!empty($s->deleteThreat($find("$H/above/public/own2.php", $A['user']))['success']) && !file_exists("$H/app/public/own2.php"),
     'and by its full name back into the same home: deleted');

// A link root made inside the home, to the account's folder on another disk:
// followed. The same link to a folder of root's is not.
$disk = '/sg-guard-disk' . getmypid();
mkdir("$disk/site", 0755, true); chown("$disk/site", $A['uid']);
mkdir("$disk/sys", 0755);
register_shutdown_function(function () use ($disk) { exec('rm -rf ' . escapeshellarg($disk)); });
symlink("$disk/site", "$H/moved"); symlink("$disk/sys", "$H/sysl");
file_put_contents("$disk/site/m.php", "<?php // malware\n"); chown("$disk/site/m.php", $A['uid']);
file_put_contents("$disk/sys/m.php", "root's\n");
t_ok(!empty($s->deleteThreat($find("$H/moved/m.php", $A['user']))['success']) && !file_exists("$disk/site/m.php"),
     'through root\'s link in the home, the account\'s own folder elsewhere: deleted');
$id = $find("$H/sysl/m.php", $A['user']);
t_ok(empty($s->deleteThreat($id)['success']) && file_exists("$disk/sys/m.php"), 'through root\'s link to a folder of root\'s: refused');
t_eq('active', $status($id), 'and its finding is kept');
