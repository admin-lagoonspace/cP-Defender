<?php
/**
 * Four changes of 4.40.3 were written apart and meet in one file's story.
 *
 * A sign-in page that steals passwords is taken away by one, its loss is told
 * in the panel by another, the copy is put back by a third with the hash, the
 * place and the mode recorded when it was taken. Each had its own tests and all
 * passed; the backup taken before an official file is put back still recorded
 * neither the hash nor the place. So: the whole way, scanner and monitor, on
 * real files, on a site that is reached through a link.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = $ctx['sandbox'];

// ── One version, one key ────────────────────────────────────────────────────
$v = trim((string) file_get_contents("$repo/VERSION"));
t_eq($v, SG_VERSION, 'config.php says the version of the package');
preg_match_all('/(?:\?v=|SG_ASSET_V = "|>v)(\d+\.\d+\.\d+)/', (string) file_get_contents("$repo/frontend/index.html"), $m);
t_eq([$v], array_values(array_unique($m[1])), 'and so does every place in the panel');
$old = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$repo/backend", FilesystemIterator::SKIP_DOTS)) as $f) {
    if ($f->getExtension() === 'php' && preg_match('/\bJWT_SECRET\b|SG_DEMO/', t_code($f->getPathname()))) { $old[] = $f->getFilename(); }
}
t_eq([], $old, 'nothing signs or reads a session with the old shared key');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    echo "  (owners, modes and links need root on Linux; not exercised here)\n";
    return;
}
require_once "$repo/backend/lib/CoreFiles.php";
require_once "$repo/backend/lib/QuarantineRestore.php";

// ── A small wordpress.org, and sites behind a link ──────────────────────────
umask(0022);
$O = "$sb/wporg";
foreach (['SG_WPORG_API' => "file://$O/api", 'SG_WPORG_DL' => "file://$O/dl", 'SG_CORE_CACHE' => "$sb/core-cache", 'SG_CORE_MIN_FREE' => '1',
          'SG_PLUGIN_SUMS_CACHE' => "$sb/sums"] as $k => $x) { putenv("$k=$x"); }
$core = ['index.php' => "<?php\n// front\n", 'wp-load.php' => "<?php\n// load\n", 'wp-login.php' => "<?php\n// sign in\n",
         'wp-settings.php' => "<?php\n// settings\n", 'wp-admin/menu.php' => "<?php\n// menu\n", 'wp-includes/user.php' => "<?php\n// user\n",
         'wp-includes/version.php' => "<?php\n\$wp_version = '6.4.3';\n"];
foreach (['api/core/checksums/1.0', 'api/core/stable-check/1.0', 'dl/release'] as $d) { mkdir("$O/$d", 0755, true); }
file_put_contents("$O/api/core/checksums/1.0/6.4.3-en_US.json", json_encode(['checksums' => array_map('md5', $core)]));
file_put_contents("$O/api/core/stable-check/1.0/index.json", json_encode(['6.4.3' => 'latest']));
$z = new ZipArchive(); $z->open("$O/dl/release/wordpress-6.4.3.zip", ZipArchive::CREATE);
foreach ($core as $rel => $c) { $z->addFromString("wordpress/$rel", $c); }
$z->close();
mkdir("$sb/disk2", 0755); symlink("$sb/disk2", "$sb/home");

// INERT: never run; the address does not exist.
$bad = "<?php\nif (isset(\$_POST['pwd'])) { file_put_contents('/tmp/.zq', \$_POST['log'] . ':' . \$_POST['pwd'], FILE_APPEND); }\n// sign in\n";
$site = function (string $name) use ($sb, $core, $bad): string {
    $r = "$sb/home/$name/public_html";
    foreach ($core as $rel => $c) {
        @mkdir(dirname("$r/$rel"), 0755, true);
        file_put_contents("$r/$rel", $rel === 'wp-login.php' ? $bad : $c);
        chown("$r/$rel", 1501); chgrp("$r/$rel", 1502);
    }
    chmod("$r/wp-login.php", 0640);
    return $r;
};
$is  = function (string $p): string { clearstatcache(); $s = @lstat($p); return $s ? sprintf('%04o %d:%d', $s['mode'] & 07777, $s['uid'], $s['gid']) : 'absent'; };
$row = function (int $id): array { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };
$SET = ['auto_quarantine' => '1', 'policy_high_action' => 'delete', 'plugin_sums_http' => gmdate('Y-m-d') . ':99999'];
foreach ($SET as $k => $x) { Database::setSetting($k, $x); }
$s = new Scanner();
$take = function (string $p, string $name) use ($s, $row): array {
    $id = (int) Database::insert('threats', ['file_path' => $p, 'threat_name' => $name, 'threat_type' => 'backdoor', 'severity' => 'critical',
        'status' => 'active', 'hash' => hash_file('sha256', $p), 'detected_at' => time()]);
    $r = $s->applyThreatPolicy($p, $id, 'critical', $name);
    return [$id, $r['action'] ?? '', $row($id)];
};
$kept = function (array $t, string $p, string $bytes, string $who) use ($sb): void {
    t_eq(hash('sha256', $bytes), $t['quarantine_hash'], "$who: the hash of the copy is recorded");
    t_eq(str_replace("$sb/home/", "$sb/disk2/", $p), $t['orig_real'], "$who: and where the file really was");
    t_eq([0640, 1501, 1502], [(int) $t['prev_mode'], (int) $t['orig_uid'], (int) $t['orig_gid']], "$who: and its mode and owner, not the 0000 it was disabled with");
};
$back = function (int $id, string $p, string $bytes, string $who) use ($is): void {
    $r = QuarantineRestore::byId($id);
    t_ok(!empty($r['success']), "$who: the restore succeeds: " . json_encode($r));
    t_eq([$bytes, '0640 1501:1502'], [(string) @file_get_contents($p), $is($p)], "$who: the file is back as it was");
};

// ── The scanner takes the sign-in page away; nothing is put back ────────────
Database::setSetting('auto_prevent', '0');
$p = $site('one') . '/wp-login.php';
[$id, $did, $t] = $take($p, 'SG.WP.login_password_stealer');
t_eq(['quarantined', 'absent'], [$did, $is($p)], 'the stealer is taken away, with a copy, although the setting says delete');
$kept($t, $p, $bad, 'the scanner');
t_contains((string) $t['detail'], 'Nobody can sign in', 'the finding says what that means');
$n = CoreFiles::note($t);
t_eq(['missing', true, true], [$n['state'], $n['fix'], $n['passwords']], 'and the panel: it is gone, it can be put back, passwords are lost');
$back($id, $p, $bad, 'the scanner');
t_eq('changed', CoreFiles::describe($p)['state'], 'the panel does not call the restored stealer official');

// Taken again, and this time the official file is put back from the panel.
// The restore above marked these bytes not malware, and since 4.41.2 a
// verdict holds wherever something acts (applyThreatPolicy), so the operator
// withdraws it first, as they would after restoring the wrong file. Changed on
// purpose: before, the policy took cleared bytes when handed a row directly.
$v = Verdicts::covering($p, hash_file('sha256', $p));
t_ok($v !== null, 'the panel restore recorded the operator\'s verdict');
Verdicts::revoke((int) $v['id']);
[$id] = $take($p, 'SG.WP.login_password_stealer');
$r = CoreFiles::putBack($id);
t_eq([true, $core['wp-login.php'], '0644 1501:1502'], [$r['success'], (string) @file_get_contents($p), $is($p)], 'the official file is back, as the customer\'s');
t_eq('official', CoreFiles::note($row($id))['state'], 'and the panel says so');
$r = QuarantineRestore::byId($id);
t_eq([false, $core['wp-login.php']], [$r['success'], file_get_contents($p)], 'a restore does not write the stealer over the official file');
t_ok(is_file((string) $row($id)['quarantine_path']), 'and its copy is kept');

// ── The official file is put back by itself ─────────────────────────────────
Database::setSetting('auto_prevent', '1');
$p = $site('two') . '/wp-login.php';
[$id, $did, $t] = $take($p, 'SG.WP.login_password_stealer');
t_eq(['restored', $core['wp-login.php']], [$did, (string) @file_get_contents($p)], 'with "Stop reinfection automatically" the official file is put back at once');
$b = Database::fetchOne("SELECT * FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC", [$p]);
$kept((array) $b, $p, $bad, 'the backup before a repair');
unlink($p);
$back((int) $b['id'], $p, $bad, 'the backup before a repair');

// ── A rule that used to delete for good ─────────────────────────────────────
$p = $site('three') . '/wp-content/uploads/zq.php';
mkdir(dirname($p), 0755, true);
$shell = t_inert_payload('a finding that used to be deleted');
$put = function () use ($p, $shell): void { file_put_contents($p, $shell); chown($p, 1501); chgrp($p, 1502); chmod($p, 0640); };
$put();
[$id, $did, $t] = $take($p, 'SG.WP.session_cookie_harvest.recurring');
t_eq('quarantined', $did, 'a critical finding that came back is kept, not deleted');
$kept($t, $p, $shell, 'the former delete');
$back($id, $p, $shell, 'the former delete');

// ── The monitor, when it has to act without PHP, and through PHP ────────────
$root = "$sb/mon";
mkdir("$root/database", 0700, true);
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$root/backend"));
copy("$repo/VERSION", "$root/VERSION");
$a = $site('four') . '/wp-login.php';
$u = $site('five') . '/wp-content/uploads/zq.php';
mkdir(dirname($u), 0755, true); file_put_contents($u, $shell); chown($u, 1501); chgrp($u, 1502); chmod($u, 0640);
file_put_contents("$root/drive.py", <<<'PY'
import importlib.util, json, sys
root, q, a, u, *kv = sys.argv[1:]
s = importlib.util.spec_from_file_location('m', root + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
c = m.db_connect()
for x in kv + ['auto_prevent=0', 'quarantine_dir=' + q]:
    m.db_set(c, *x.split('=', 1))
m.handle(c, a)
m.prevent_flush(c)      # as the main loop does
i = c.execute("INSERT INTO threats (file_path, threat_name, severity, status, detected_at) VALUES (?, 'T', 'high', 'active', 1)", (u,)).lastrowid
c.commit()
m.quarantine(c, u, i)
print(json.dumps([dict(c.execute("SELECT * FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone()) for p in (a, u)]))
PY
);
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' contain-active --dry-run 2>&1', $o, $made);
$args = array_merge([$root, "$root/quarantine", $a, $u], array_map(function ($k) use ($SET) { return "$k={$SET[$k]}"; }, array_keys($SET)));
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/drive.py") . ' ' . implode(' ', array_map('escapeshellarg', $args))
   . ' 2>' . escapeshellarg("$root/err"), $lines, $rc);
$got = json_decode((string) end($lines), true);
t_ok(is_array($got), 'the monitor ran' . (is_array($got) ? '' : ': ' . substr((string) @file_get_contents("$root/err"), -600)));
foreach ([[$a, $bad, 'the monitor'], [$u, $shell, 'the monitor without PHP']] as $i => [$f, $bytes, $who]) {
    $t = $got[$i] ?? [];
    t_eq(['quarantined', 'absent'], [$t['status'] ?? null, $is($f)], "$who takes it away" . ($is($f) === 'absent' ? '' : ': ' . json_encode($t) . substr((string) @file_get_contents("$root/err"), -900)));
    if (($t['status'] ?? '') !== 'quarantined') { continue; }
    $kept($t, $f, $bytes, $who);
    unset($t['id']);
    $back((int) Database::insert('threats', $t), $f, $bytes, $who);
}
