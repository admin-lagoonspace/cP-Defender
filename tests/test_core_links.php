<?php
/**
 * Putting an official file back never goes through a link.
 *
 * Found while testing 4.40.3. An account can make wp-admin of its site a link
 * to the wp-admin of somebody else's. "Put the official file back" followed it
 * as root and wrote into the other account. The daily check of WordPress's own
 * files uses the same code, so it did the same with nobody pressing anything,
 * and took "extra" PHP files of the other site away as well.
 *
 * As root against real accounts, because whose file was written, and by whom,
 * is the property under test.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = $ctx['sandbox'];

$ci = t_code($repo . '/backend/lib/CoreIntegrity.php');
t_eq(1, substr_count($ci, 'Prevent::atomicWrite('), 'only a development machine without the helper writes by path');
t_contains(t_fn_body($ci, 'write', 'php'), 'AccountFiles::place(', 'everywhere else the helper writes');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  (needs root and useradd; the behavioural part runs in docker)\n";
    return;
}
require __DIR__ . '/account_fixture.php';

// ── A small wordpress.org ───────────────────────────────────────────────────
$O = "$sb/wporg";
foreach (['SG_WPORG_API' => "file://$O/api", 'SG_WPORG_DL' => "file://$O/dl", 'SG_CORE_CACHE' => "$sb/core-cache",
          'SG_CORE_MIN_FREE' => '1', 'SG_PREVENT_MIN_FREE' => '1', 'SG_CORE_RELEASES' => "$sb/releases.json"] as $k => $v) { putenv("$k=$v"); }
$core = ['index.php' => "<?php\n// front\n", 'wp-load.php' => "<?php\n// load\n", 'wp-login.php' => "<?php\n// sign in\n",
         'wp-settings.php' => "<?php\n// settings\n", 'wp-admin/index.php' => "<?php\n// admin\n", 'wp-admin/menu.php' => "<?php\n// menu\n",
         'wp-admin/js/a.js' => "// a\n", 'wp-includes/user.php' => "<?php\n// user\n",
         'wp-includes/blocks/b.php' => "<?php\n// block\n", 'wp-includes/version.php' => "<?php\n\$wp_version = '6.4.3';\n"];
$list = ['v' => ['6.4.3'], 's' => [[0, 0]], 'f' => []];
foreach ($core as $rel => $c) { $list['f'][$rel] = md5($c) . ':0'; }
file_put_contents("$sb/releases.json", json_encode($list));
foreach (['api/core/checksums/1.0', 'api/core/stable-check/1.0', 'dl/release'] as $d) { @mkdir("$O/$d", 0777, true); }
file_put_contents("$O/api/core/checksums/1.0/6.4.3-en_US.json", json_encode(['checksums' => array_map('md5', $core)]));
file_put_contents("$O/api/core/stable-check/1.0/index.json", json_encode(['6.4.3' => 'latest']));
$z = new ZipArchive(); $z->open("$O/dl/release/wordpress-6.4.3.zip", ZipArchive::CREATE);
foreach ($core as $rel => $c) { $z->addFromString("wordpress/$rel", $c); }
$z->close();

require_once $repo . '/backend/lib/CoreIntegrity.php';
require_once $repo . '/backend/lib/CoreFiles.php';
Database::setSetting('auto_prevent', '1');

$own  = function (string $path, array $a) { exec('chown -hR ' . $a['uid'] . ':' . $a['gid'] . ' ' . escapeshellarg($path)); };
$site = function (string $r, array $a) use ($core, $own): string {
    foreach ($core as $rel => $c) { @mkdir(dirname("$r/$rel"), 0755, true); file_put_contents("$r/$rel", $c); }
    $own($r, $a);
    return $r;
};
$link = function (string $path, string $to, array $a) { exec('rm -rf ' . escapeshellarg($path)); symlink($to, $path); lchown($path, $a['uid']); };
$find = function (string $path): int {
    return Database::insert('threats', ['file_path' => $path, 'threat_name' => 'SG.X', 'threat_type' => 'backdoor', 'severity' => 'critical',
        'status' => 'active', 'hash' => (string) @hash_file('sha256', $path), 'size' => 1, 'detected_at' => time()]);
};
// Every name, owner, mode, time and content below a folder.
$all = function (string $d): string {
    return (string) shell_exec('cd ' . escapeshellarg($d) . ' && find . -printf "%p %U %G %m %T@ %C@ %l\n" | sort; find ' . escapeshellarg($d) . ' -type f -exec sha256sum {} + | sort');
};
$st = function (string $p): array { clearstatcache(); $s = lstat($p); return [$s['uid'], $s['gid'], $s['mode'] & 0777]; };
$old = function (string $d) { exec('find ' . escapeshellarg($d) . ' -exec touch -h -d "3 days ago" {} +'); };

$a = sg_test_account();        // the one who plays with links
$v = sg_test_account();        // the other account

// ── What has to keep working, as the account ────────────────────────────────
$A = $site($a['home'] . '/public_html', $a);
unlink("$A/wp-admin/menu.php");
$r = CoreFiles::putBack($find("$A/wp-admin/menu.php"));
t_ok(!empty($r['success']), 'a missing file is put back: ' . ($r['error'] ?? ''));
t_eq($core['wp-admin/menu.php'], (string) @file_get_contents("$A/wp-admin/menu.php"), 'with the official bytes');
t_eq([$a['uid'], $a['gid'], 0644], $st("$A/wp-admin/menu.php"), 'and it belongs to the account');
file_put_contents("$A/wp-includes/user.php", "<?php\n// changed\n"); chmod("$A/wp-includes/user.php", 0444); chmod("$A/wp-includes", 0555);
$r = CoreFiles::putBack($find("$A/wp-includes/user.php"));
t_ok(!empty($r['success']), 'a changed, locked file in a locked folder is replaced: ' . ($r['error'] ?? ''));
t_eq([$core['wp-includes/user.php'], [$a['uid'], $a['gid'], 0644], 0755],
     [file_get_contents("$A/wp-includes/user.php"), $st("$A/wp-includes/user.php"), $st("$A/wp-includes")[2]], 'official again, and writable');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM prevent_actions WHERE rule='parent_unlock' AND path=?", ["$A/wp-includes"])['c'],
     'and what was done to the folder is on record');
t_eq('', trim((string) shell_exec('find ' . escapeshellarg($A) . ' -name ".*.*" -type f')), 'nothing is left behind');

// ── By hand, through a link ─────────────────────────────────────────────────
$V = $site($v['home'] . '/public_html', $v);
mkdir('/root/sg-links'); register_shutdown_function(function () { exec('rm -rf /root/sg-links'); });
$root0 = ['uid' => 0, 'gid' => 0];
$site('/root/sg-links/site', $root0);
foreach (['another account' => $V, 'root' => '/root/sg-links/site'] as $whose => $T) {
    foreach (['missing' => null, 'changed' => "<?php\n// the other's own change\n"] as $state => $bytes) {
        if ($bytes === null) { @unlink("$T/wp-admin/menu.php"); } else { file_put_contents("$T/wp-admin/menu.php", $bytes); $own("$T/wp-admin/menu.php", $T === $V ? $v : $root0); }
        foreach (['the folder' => ["$A/wp-admin", "$T/wp-admin", "$A/wp-admin/menu.php"],
                  'the site' => [$a['home'] . '/linked', $T, $a['home'] . '/linked/wp-admin/menu.php']] as $what => [$from, $to, $file]) {
            $link($from, $to, $a);
            $was = $all($T);
            $id = $find($file);
            $r = CoreFiles::putBack($id);
            t_ok(empty($r['success']), "a $state file is not put back where $what is a link into $whose");
            t_contains((string) ($r['error'] ?? ''), 'link', 'and the answer says why');
            t_eq($was, $all($T), "nothing of $whose changed, not even a date ($what, $state)");
            t_eq('active', Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status'], 'the finding is still open');
        }
        unlink($a['home'] . '/linked'); unlink("$A/wp-admin"); $site($A, $a);
    }
}

// The file itself as a link, and a folder deeper down.
file_put_contents("$V/wp-login.php", "<?php\n// v\n"); $own("$V/wp-login.php", $v);
$link("$A/wp-login.php", "$V/wp-login.php", $a);
$link("$A/wp-includes/blocks", "$V/wp-includes/blocks", $a);
unlink("$V/wp-includes/blocks/b.php");
$was = $all($V);
t_ok(empty(CoreFiles::putBack($find("$A/wp-login.php"))['success']), 'a file that is a link is refused');
t_ok(empty(CoreFiles::putBack($find("$A/wp-includes/blocks/b.php"))['success']), 'and a file in a linked folder deeper down');
t_eq($was, $all($V), 'nothing of the other account changed');

// ── The helper itself, asked directly: the last word if PHP was too early ───
foreach ([['public_html', 'wp-includes/blocks/b.php', ''], ['public_html', 'wp-login.php', hash_file('sha256', "$V/wp-login.php")],
          ['public_html', '../../' . $v['user'] . '/public_html/x.php', ''], ['public_html', 'wp-includes/nodir/x.php', '']] as [$s, $rel, $sha]) {
    t_eq(null, AccountFiles::place($a['user'], $a['home'], $s, $rel, $sha, 'x'), "the helper refuses $rel: " . AccountFiles::lastError());
}
t_eq(null, AccountFiles::place($a['user'], $a['home'], 'public_html', 'index.php', str_repeat('0', 64), 'x'), 'and a file that is not what was judged');
t_eq(null, AccountFiles::place($a['user'], $a['home'], 'public_html', 'index.php', '', 'x'), 'and one that should not be there');
t_eq(null, AccountFiles::place('', $a['home'] . '/no', '', 'index.php', '', 'x'), 'and a site that is none');
mkdir("$A/wp-includes/rooted"); 
t_eq(null, AccountFiles::place($a['user'], $a['home'], 'public_html', 'wp-includes/rooted/x.php', '', 'x'), 'and a folder of somebody else');
rmdir("$A/wp-includes/rooted");
t_eq($was, $all($V), 'and still nothing of the other account changed');

// ── By itself, every day ────────────────────────────────────────────────────
$later = time() + 7200;
foreach (['wp-admin', 'wp-includes', 'wp-includes/blocks'] as $dir) {
    foreach ([null, ['wp-admin/menu.php', 'wp-includes/user.php', 'wp-includes/blocks/b.php', "$dir/evil.php"]] as $only) {
        $how = $dir . ($only ? ', files named by the monitor' : ', whole site');
        exec('rm -rf ' . escapeshellarg($A)); $site($A, $a);
        exec('rm -rf ' . escapeshellarg($V)); $site($V, $v);
        foreach (['wp-admin/menu.php', 'wp-includes/user.php', 'wp-includes/blocks/b.php'] as $rel) { file_put_contents("$V/$rel", "<?php\n// own\n"); }
        file_put_contents("$V/$dir/evil.php", "<?php\n// mine\n"); chmod("$V/$dir", 0555);
        $own($V, $v);
        $link("$A/$dir", "$V/$dir", $a);
        file_put_contents("$A/wp-login.php", "<?php\n// changed\n"); $own("$A/wp-login.php", $a);
        $old($A); $old($V);
        $was = $all($V);
        $r = CoreIntegrity::checkInstall($A, $only, $later);
        $r = CoreIntegrity::checkInstall($A, $only, $later + 120);
        t_eq($was, $all($V), "the automatic repair changes nothing of another account through a link ($how)");
        t_ok($r['state'] !== 'verified', "such a site is not called verified ($how): {$r['state']}");
        t_contains($r['detail'], 'link', "and the reason is the link ($how)");
        t_eq(0, $r['quarantined'], "nothing is quarantined through it ($how)");
    }
}
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM prevent_actions WHERE rule='core_link' AND path=?", ["$A/wp-admin"])['c'], 'the link is reported once, not at every check');
$r = CoreIntegrity::checkInstall($A, null, $later + 240);
t_eq($core['wp-login.php'], file_get_contents("$A/wp-login.php"), 'the rest of the site is repaired all the same');
t_eq([$a['uid'], $a['gid'], 0644], $st("$A/wp-login.php"), 'as the account');

// ── A site outside every home ───────────────────────────────────────────────
$S = $site(realpath($sb) . '/www/site', $root0);
file_put_contents("$S/wp-login.php", "<?php\n// changed\n");
$r = CoreFiles::putBack($find("$S/wp-login.php"));
t_ok(!empty($r['success']) && file_get_contents("$S/wp-login.php") === $core['wp-login.php'], 'a site in no home is repaired too: ' . ($r['error'] ?? ''));
symlink($S, "$sb/www/other"); lchown("$sb/www/other", $a['uid']);
unlink("$S/wp-login.php");
t_ok(empty(CoreFiles::putBack($find("$sb/www/other/wp-login.php"))['success']) && !file_exists("$S/wp-login.php"), 'and not through a link');
lchown("$sb/www/other", 0); chmod("$sb/www", 0777);
t_ok(empty(CoreFiles::putBack($find("$sb/www/other/wp-login.php"))['success']) && !file_exists("$S/wp-login.php"), 'nor through one in a folder anybody can write');
chmod("$sb/www", 0755);
$r = CoreFiles::putBack($find("$sb/www/other/wp-login.php"));
t_ok(!empty($r['success']) && file_exists("$S/wp-login.php"), 'a link only root can have made, like a /home on another disk, is the administrator\'s: ' . ($r['error'] ?? ''));

// The same with an account: its home is reached through such a link.
$far = '/sg-far' . getmypid(); mkdir($far, 0755); symlink($far, "$far-link");
register_shutdown_function(function () use ($far) { unlink("$far-link"); exec('rm -rf ' . escapeshellarg($far)); });
$c = sg_test_account("$far/far");
$C = $site($c['home'] . '/public_html', $c);
unlink("$C/wp-login.php");
$r = CoreFiles::putBack($find("$far-link/far/public_html/wp-login.php"));
t_ok(!empty($r['success']), 'the official file is put back there as well: ' . ($r['error'] ?? ''));
t_eq([$c['uid'], $c['gid'], 0644], file_exists("$C/wp-login.php") ? $st("$C/wp-login.php") : null, 'as the account');
