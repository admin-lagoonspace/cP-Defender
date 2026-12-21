<?php
/**
 * SERV-90: one hacked site could read another customer's database password,
 * and the product said nothing.
 *
 * Two things make it possible together: Apache following a link one account
 * makes into another account's files (SymlinkProtect off, cPanel's default),
 * and a wp-config.php the other account can reach. Neither was reported;
 * SymlinkProtect appeared nowhere in the product and nothing looked at
 * wp-config.php permissions.
 *
 * What this pins:
 *  1. link protection is read from the configuration Apache loads, following
 *     Include, last value wins; missing is "off" (Apache's default), an
 *     unreadable include is "could not be determined" and never a colour;
 *     CloudLinux/kernel protection is "protected another way"; LiteSpeed is
 *     "does not apply"; nginx is judged from disable_symlinks (SERV-163);
 *     never "off" by guess;
 *  2. the wp-config.php list matches what a second REAL account can read
 *     (runuser ... cat), for 600/640/644 and an access list, behind an open
 *     and a closed folder; a closed folder is "protected by its folder", not
 *     a fault;
 *  3. where PHP runs as a shared user, that user counts as another account
 *     (every site's code runs as it), and 600 is never advised;
 *  4. both open = one high warning, either = medium; a fixed file is gone at
 *     the next check; an accepted file returns when its mode opens further;
 *  5. bounded: 5,000 sites, a deadline, the cut stated; /home/virtfs never
 *     looked at; nothing on disk is changed and no file is read.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/CMSGuard.php';
require_once $repo . '/backend/lib/CrossAccount.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$SYS = $sb . '/xsys';
putenv('SG_SYS_ROOT=' . $SYS);
$w = function (string $rel, string $c) use ($SYS): void {
    @mkdir(dirname("$SYS/$rel"), 0777, true);
    file_put_contents("$SYS/$rel", $c);
};
$rmrf = function (string $d) use (&$rmrf): void {
    foreach (glob($d . '/{,.}[!.]*', GLOB_BRACE) ?: [] as $f) { is_dir($f) && !is_link($f) ? $rmrf($f) : @unlink($f); }
    @rmdir($d);
};
$state = function (): string { CrossAccount::reset(); return CrossAccount::linkProtection()['state']; };

// ── 1. Link protection ──────────────────────────────────────────────────────
t_eq('unknown', $state(), 'no Apache configuration found is "could not be determined", never off and never on');
$w('etc/apache2/conf/httpd.conf', "ServerRoot \"/etc/apache2\"\nInclude \"/etc/apache2/conf.d/*.conf\"\nIncludeOptional conf.d/userdata/*.conf\n");
$w('etc/apache2/conf.d/a.conf', "# SymlinkProtect On\nOptions FollowSymLinks\n");
t_eq('off', $state(), 'not set anywhere Apache reads (a commented line does not count) is off: Apache\'s default');
$w('etc/apache2/conf.d/b.conf', "SymlinkProtect On\n");
t_eq('on', $state(), 'set On in an included file is on');
$w('etc/apache2/conf.d/c.conf', "  symlinkprotect off\n");
t_eq('off', $state(), 'set twice, On then Off, is what Apache does with it: the last one read');
CrossAccount::reset();
t_contains(CrossAccount::linkProtection()['detail'], 'different values', 'and the page says it is set more than once');
@unlink("$SYS/etc/apache2/conf.d/c.conf");
$w('etc/apache2/conf/httpd.conf', "Include \"/etc/apache2/conf.d/*.conf\"\nInclude /etc/apache2/conf/missing-piece.conf\n");
t_eq('unknown', $state(), 'a plain Include that cannot be read means the configuration is not known: "could not be determined", not green');
$w('etc/apache2/conf/httpd.conf', "Include \"/etc/apache2/conf.d/*.conf\"\n");
t_eq('on', $state(), 'and readable again, the state comes back');

$w('proc/sys/fs/enforce_symlinksifowner', "1\n");
$w('etc/apache2/conf.d/c.conf', "SymlinkProtect Off\n");
t_eq('other', $state(), 'CloudLinux SecureLinks on with SymlinkProtect off is "protected another way", never off');
CrossAccount::reset();
t_contains(CrossAccount::linkProtection()['detail'], 'CloudLinux', 'naming what protects it');
$w('proc/sys/fs/enforce_symlinksifowner', "0\n");
t_eq('off', $state(), 'SecureLinks present but switched off protects nothing');
$w('proc/sys/kernel/grsecurity/enforce_symlinksifowner', "1\n");
t_eq('other', $state(), 'a kernel patch enforcing it is protection another way too');
@unlink("$SYS/proc/sys/kernel/grsecurity/enforce_symlinksifowner");
$w('usr/local/lsws/bin/litespeed', 'x');
t_eq('na', $state(), 'LiteSpeed: Apache\'s setting does not apply; never reported "off" from a file it does not read');
@unlink("$SYS/usr/local/lsws/bin/litespeed");
$rmrf("$SYS/etc/apache2");
@mkdir("$SYS/etc/nginx", 0777, true);
// Changed by SERV-163: nginx is judged from its own disable_symlinks now
// (test_link_protection_plain.php); a folder with no nginx.conf is unknown.
t_eq('unknown', $state(), 'nginx without Apache and no nginx.conf: could not be determined, never "off" by guess');
$w('etc/apache2/conf/httpd.conf', "SymlinkProtect Off\n");

// ── 5a. Bounds and the site list (no root needed) ───────────────────────────
new CMSGuard();
Database::get()->exec('DELETE FROM cms_installs');
$ins = function (string $path, string $user, string $domain): void {
    Database::insert('cms_installs', ['cms_type' => 'wordpress', 'install_path' => $path, 'cpanel_user' => $user, 'domain' => $domain]);
};
$ins('/home/virtfs/u/home/u/public_html', 'u', 'virtfs.test');
$r = CrossAccount::wpConfigs();
t_eq(0, $r['sites'], '/home/virtfs copies are never looked at: on a cPanel server each is another view of a real home');
Database::get()->beginTransaction();
for ($i = 0; $i <= CrossAccount::MAX_SITES; $i++) { $ins("$sb/none/s$i", 'u', "s$i.test"); }
Database::get()->commit();
$r = CrossAccount::wpConfigs();
t_eq(CrossAccount::MAX_SITES, $r['checked'], 'at most 5,000 sites are checked in one run');
t_eq(1, $r['cut'], 'and the one beyond the limit is counted as not checked, so the page can say so');
$r = CrossAccount::wpConfigs(microtime(true) - 1);
t_eq([0, CrossAccount::MAX_SITES + 1], [$r['checked'], $r['cut']], 'past the deadline nothing more is checked and every site left is reported as not checked');
Database::get()->exec('DELETE FROM cms_installs');

$src = t_code($repo . '/backend/lib/CrossAccount.php');
t_ok(!preg_match('/file_get_contents\(\s*\$f\b|fopen\(\s*\$f\b|file\(\s*\$f\b/', $src),
     'a wp-config.php is never opened: only its mode, owner and path are used, so no password can reach a log');
t_ok(!preg_match('/\b(chmod|chown|chgrp|setfacl|apachectl|restartsrv|httpd\s+-k)\b/', $src),
     'the check changes nothing: no permission, no Apache setting, no restart');

// ── 2-4. Real accounts: the list must match what they can really read ───────
if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '' || trim((string) shell_exec('command -v runuser')) === '') {
    echo "  (needs root, useradd and runuser; the account part runs in docker)\n";
    return;
}
$sh = function (string $cmd): int { $o = []; $rc = 0; exec($cmd . ' 2>/dev/null', $o, $rc); return $rc; };
$tag = substr(md5((string) getmypid()), 0, 5);
$A = "xa$tag"; $B = "xb$tag";
$base = "/tmp/sgx-$tag";
@mkdir($base, 0755, true); chmod($base, 0755);
foreach ([$A, $B] as $u) { $sh("useradd -M -d $base/$u -s /sbin/nologin $u"); }
$hasNobody = $sh('id nobody') === 0;
$uid = function (string $u): int { return (int) trim((string) shell_exec('id -u ' . escapeshellarg($u))); };
t_ok($uid($A) > 0 && $uid($B) > 0, 'two real test accounts exist');
$sync = function () use ($SYS): void {
    @mkdir("$SYS/etc", 0777, true);
    copy('/etc/passwd', "$SYS/etc/passwd");
    copy('/etc/group', "$SYS/etc/group");
};
$sync();
$hasAcl = trim((string) shell_exec('command -v setfacl')) !== '' && trim((string) shell_exec('command -v getfacl')) !== '';
$cases = [];
$n = 0;
// $A's home 711 (cPanel's), each site under it with its own parent folder.
@mkdir("$base/$A", 0711, true); chown("$base/$A", $A); chmod("$base/$A", 0711);
foreach (['0600', '0640', '0644', 'acl'] as $mode) {
    foreach (['open' => 0755, 'closed' => 0750] as $pk => $pm) {
        if ($mode === 'acl' && !$hasAcl) { continue; }
        $site = "$base/$A/site" . (++$n);
        @mkdir($site, 0755);
        chown($site, $A); chgrp($site, $A); chmod($site, $pm);
        file_put_contents("$site/wp-config.php", "<?php // test\n");
        chown("$site/wp-config.php", $A); chgrp("$site/wp-config.php", $A);
        chmod("$site/wp-config.php", $mode === 'acl' ? 0600 : octdec($mode));
        if ($mode === 'acl') { $sh('setfacl -m u:' . $B . ':r ' . escapeshellarg("$site/wp-config.php")); }
        $ins($site, $A, "site$n.test");
        $cases[$site . '/wp-config.php'] = "$mode behind a $pk folder";
    }
}
if (!$hasAcl) { echo "  (no setfacl/getfacl in this image: the access-list case was not run)\n"; }
// PHP as the account (PHP-FPM default): only real accounts are "others".
$w('etc/cpanel/ea4/php.conf', "---\ndefault: ea-php82\nea-php82: fpm\n");
$canB = function (string $f) use ($sh, $B): bool { return $sh('runuser -u ' . $B . ' -- cat ' . escapeshellarg($f) . ' >/dev/null') === 0; };
$before = [];
foreach ($cases as $f => $_) { clearstatcache(); $before[$f] = fileperms($f) . '/' . fileowner($f); }

$res = CrossAccount::check();
$listed = array_column($res['wp']['readable'], null, 'path');
$folder = array_column($res['wp']['folder'], null, 'path');
foreach ($cases as $f => $what) {
    t_eq($canB($f), isset($listed[$f]), "$what: listed as readable exactly when a second real account can read it");
    $modeOpen = strpos($what, '0644') === 0 || strpos($what, 'acl') === 0;
    if ($modeOpen && !$canB($f)) {
        t_ok(isset($folder[$f]), "$what: open by mode but unreachable is shown as protected by its folder, not as a fault");
    }
}
$open644 = array_search('0644 behind a open folder', $cases, true);
t_eq('0600', $listed[$open644]['advise'] ?? null, 'with PHP running as the account, 600 is advised: it keeps the site working and shuts others out');
t_eq('high', $res['severity'], 'link protection off and a readable wp-config.php together are one HIGH warning');

// Shared PHP user: every site's code runs as it, so it is another account.
if ($hasNobody) {
    $w('etc/cpanel/ea4/php.conf', "---\ndefault: ea-php82\nea-php82: dso\n");
    // cPanel's public_html: 750 owner:nobody.
    $closed = array_search('0644 behind a closed folder', $cases, true);
    chgrp(dirname($closed), 'nobody');
    $res = CrossAccount::check();
    $listed = array_column($res['wp']['readable'], null, 'path');
    $nobodyCan = $sh('runuser -u nobody -- cat ' . escapeshellarg($closed) . ' >/dev/null') === 0;
    t_ok($nobodyCan, 'the shared user really can read a 644 file behind a 750 owner:nobody folder');
    t_ok(isset($listed[$closed]), 'so with PHP as a shared user it is listed: every site\'s code runs as that user');
    t_ok(isset($listed[$closed]) && array_key_exists('advise', $listed[$closed]) && $listed[$closed]['advise'] === null, 'and no mode is advised: 600 would break a site whose PHP runs as the shared user');
    t_contains((string) ($listed[$closed]['advice'] ?? ''), 'would break', 'saying why');
    chgrp(dirname($closed), $A);
    $w('etc/cpanel/ea4/php.conf', "---\ndefault: ea-php82\nea-php82: fpm\n");
}
// Findings 40/41 (Shakaal 2, 2026-12-18): access lists on the folders above,
// and the web server's user under PHP-FPM. cPanel's public_html: 0750 group
// nobody. Every case is judged against what bob and nobody really read.
if ($hasAcl && $hasNobody) {
    $mk = function (string $name, int $fmode) use ($base, $A, $ins, &$n): string {
        $site = "$base/$A/f40-$name";
        @mkdir($site, 0750);
        chown($site, $A); chgrp($site, 'nobody'); chmod($site, 0750);
        file_put_contents("$site/wp-config.php", "<?php // test\n");
        chown("$site/wp-config.php", $A); chgrp("$site/wp-config.php", $A); chmod("$site/wp-config.php", $fmode);
        $ins($site, $A, "f40-$name.test");
        return "$site/wp-config.php";
    };
    $c5 = $mk('c5', 0644); $sh('setfacl -m u:' . $B . ':x ' . escapeshellarg(dirname($c5)));
    $c7 = $mk('c7', 0600); $sh('setfacl -m u:' . $B . ':x ' . escapeshellarg(dirname($c7)) . ' && setfacl -m u:' . $B . ':r ' . escapeshellarg($c7));
    $c1 = $mk('c1', 0644);
    $w('etc/cpanel/ea4/php.conf', "---\ndefault: ea-php82\nea-php82: fpm\n");
    $res = CrossAccount::check();
    $listed = array_column($res['wp']['readable'], null, 'path');
    $folder = array_column($res['wp']['folder'], null, 'path');
    foreach (['c5: 644, public_html u:bob:x' => $c5, 'c7: 600 + u:bob:r, public_html u:bob:x' => $c7] as $what => $f) {
        t_ok($canB($f), "$what: bob really reads it");
        t_ok(isset($listed[$f]) && !isset($folder[$f]), "$what: listed as readable, never \"protected by its folder\" (finding 40)");
    }
    $nobodyReads = $sh('runuser -u nobody -- cat ' . escapeshellarg($c1) . ' >/dev/null') === 0;
    t_ok($nobodyReads, 'c1: the web server user really reads a 644 file behind 0750:nobody');
    t_ok(isset($listed[$c1]), 'c1: under PHP-FPM it is listed: Apache follows a link to it as that user (finding 41)');
    t_contains((string) ($listed[$c1]['who'] ?? ''), "web server's user", 'and the page names the web server user');
    t_eq('0600', $listed[$c1]['advise'] ?? null, 'with PHP as the account, 600 is still advised: it shuts the web server user out and the site keeps working');

    // PHP-FPM + public_html 0750:nobody + link protection on: no other account
    // has a way in, so a 644 wp-config.php is not listed (it was, on nearly
    // every site of a real server). bob's own access-list way in still is.
    $w('etc/apache2/conf/httpd.conf', "SymlinkProtect On\n");
    $res = CrossAccount::check();
    $listed = array_column($res['wp']['readable'], null, 'path');
    $bobReads = $canB($c1);
    t_ok(!$bobReads, 'c1: another account really cannot read it');
    t_ok(!isset($listed[$c1]), 'c1 with link protection on: not listed, because no other account can reach it');
    t_ok(isset($listed[$c5]), 'c5 with link protection on: still listed, because bob reads it through the folder\'s access list (finding 40)');
    $w('etc/apache2/conf/httpd.conf', "SymlinkProtect Off\n");
}

// Unknown handler: no advice, with the reason.
@unlink("$SYS/etc/cpanel/ea4/php.conf");
$res = CrossAccount::check();
$listed = array_column($res['wp']['readable'], null, 'path');
t_ok(isset($listed[$open644]) && array_key_exists('advise', $listed[$open644]) && $listed[$open644]['advise'] === null, 'how PHP runs is unknown: no mode is advised rather than a guess that could break the site');
$w('etc/cpanel/ea4/php.conf', "---\ndefault: ea-php82\nea-php82: fpm\n");

// Severity, fixing and accepting.
$w('etc/apache2/conf/httpd.conf', "SymlinkProtect On\n");
$res = CrossAccount::check();
t_eq('medium', $res['severity'], 'readable wp-config.php with link protection on is medium');
foreach ($listed as $f => $_) { chmod($f, 0600); if ($hasAcl) { $sh('setfacl -b ' . escapeshellarg($f)); } }
$res = CrossAccount::check();
t_eq(0, count($res['wp']['readable']), 'after following the advice and checking again, nothing is listed');
t_eq(null, $res['severity'], 'and with link protection on there is no warning at all');
$w('etc/apache2/conf/httpd.conf', "SymlinkProtect Off\n");
t_eq('medium', CrossAccount::check()['severity'], 'link protection off alone is medium');

chmod($open644, 0640);
chgrp($open644, $B);
CrossAccount::check();
t_ok(CrossAccount::accept($open644), 'an entry in the list can be accepted');
$res = CrossAccount::check();
t_eq(0, count($res['wp']['readable']), 'an accepted entry is hidden at the next check');
t_eq(1, $res['wp']['accepted'], 'and counted as accepted, not lost');
chmod($open644, 0644);
$res = CrossAccount::check();
t_eq([$open644], array_column($res['wp']['readable'], 'path'), 'it comes back when its mode lets more in than when it was accepted');
t_eq(false, CrossAccount::accept('/etc/passwd'), 'a path not in the last check cannot be accepted');

// Nothing on disk was changed by the product (the test's own chmods aside).
chmod($open644, 0644); chgrp($open644, $A);
clearstatcache();
$after = fileperms($open644) . '/' . fileowner($open644);
t_eq(explode('/', $before[$open644])[1], explode('/', $after)[1], 'the owner of a checked file is never changed');
t_ok(CrossAccount::last() !== null && (int) CrossAccount::last()['checked_at'] > 0, 'the result is kept with the time of the check, for the page');

foreach ([$A, $B] as $u) { $sh("userdel $u"); }
$rmrf($base);
