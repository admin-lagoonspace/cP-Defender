<?php
/**
 * SERV-203: a full scan never walked part of one site, every night.
 *
 * Prod, full scans 12704 and 12709: both "incomplete", each naming the same
 * 133 folders of one WordPress tree (wp-admin/, wp-content/uploads/...) as
 * "not walked: the folder was swapped for a link", with doubled slashes in the
 * logged paths. No folder was swapped. GuardedDirIterator compares the folder
 * it meant to open with what /proc/self/fd says it opened: /proc gives
 * "/a/b", the walk had "/a//b", and every folder below such a root failed the
 * comparison 25 times and was named. A walk root ending in "//", or holding
 * "/./", is enough.
 *
 * Now a path has one form (GuardedDirIterator::norm), from the scan path
 * through every folder opened. The swap protection (Shakaal 28/29) is
 * unchanged: tests/test_walk_swap_race.php.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/GuardedDirIterator.php';

// ── One form ────────────────────────────────────────────────────────────────
foreach (['/home/u/public_html/site/' => '/home/u/public_html/site', '/home/u//public_html/site' => '/home/u/public_html/site',
          '/home/u/./public_html/site' => '/home/u/public_html/site', '/home/u/public_html/site//' => '/home/u/public_html/site',
          '/home/u/public_html/site/.' => '/home/u/public_html/site', '/' => '/', '//' => '/',
          '/home/u/.well-known/./x' => '/home/u/.well-known/x', '/home/u/../v' => '/home/u/../v'] as $in => $out) {
    t_eq($out, GuardedDirIterator::norm($in), "'$in' has one form; '..' and dot-names are left alone");
}

// What the walk compares with /proc: the same folder, however the root was written.
$real = new ReflectionMethod('GuardedDirIterator', 'real');
if (PHP_VERSION_ID < 80100) { $real->setAccessible(true); }
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/forms';
@mkdir("$sb/site/wp-admin/css", 0755, true);
$rp = str_replace('\\', '/', (string) realpath("$sb/site"));
foreach (["$sb/site//", "$sb//site", "$sb/./site/"] as $root) {
    GuardedDirIterator::begin($root);
    // A child as RecursiveDirectoryIterator names it under that root.
    $child = (substr($root, -1) === '/' ? substr($root, 0, -1) : $root) . '/wp-admin';
    t_eq("$rp/wp-admin", $real->invoke(null, $child),
         "under the root '$root' a folder resolves as /proc/self/fd gives it, or it is named \"not walked\" though nothing changed");
}

// Every folder opened carries the one form.
$it = new RecursiveIteratorIterator(new GuardedDirIterator("$sb/site//", FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
$seen = [];
foreach ($it as $f) { $seen[] = str_replace('\\', '/', $f->getPathname()); }
t_ok($seen !== [] && !array_filter($seen, function ($p) { return strpos(substr($p, 2), '//') !== false; }),
     'no path under a root ending in "//" holds "//", so none is logged or stored that way: ' . implode(', ', $seen));

// The scanner puts each scan path in that form before anything is logged.
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
foreach (['walkFiles', 'getPhpFiles'] as $fn) {
    t_contains(t_fn_body($src, $fn, 'php'), '$path = GuardedDirIterator::norm($path);', "$fn() walks the normal form of its root");
}
t_ok((bool) preg_match('/foreach \(\$paths as \$i => \$one\) \{\s*\/\/[^\n]*\n\s*\$one = GuardedDirIterator::norm\(/', $src),
     'each scan path is normalised first, so its log lines and records have one form');

// ── Linux: real walks, with the /proc check on ──────────────────────────────
if (PHP_OS_FAMILY !== 'Linux' || !is_dir('/proc/self/fd')) {
    echo "  (the walks with /proc/self/fd run on Linux only: docker or testlinux)\n";
    return;
}
$t = $sb . '/lx';
shell_exec('rm -rf ' . escapeshellarg($t));
$n = 0;
foreach (['wp-admin/css', 'wp-admin/js', 'wp-content/uploads/2025/12/demo-1/a', 'wp-content/plugins/p/inc'] as $d) {
    @mkdir("$t/home/u/public_html/site/$d", 0755, true);
    file_put_contents("$t/home/u/public_html/site/$d/f.php", '<?php echo 1;'); $n++;
}
@symlink("$t/home/u", "$t/home/linked");
foreach (["$t/home/u/public_html/site/", "$t/home/u//public_html/site", "$t/home/u/./public_html/site",
          "$t/home/u/public_html/site//", "$t/home/linked/public_html/site", "$t/home/linked/public_html/site/"] as $root) {
    GuardedDirIterator::reset();
    GuardedDirIterator::useProcFd(true);
    GuardedDirIterator::begin($root);
    $files = 0;
    $walk = new RecursiveIteratorIterator(new GuardedDirIterator($root, FilesystemIterator::SKIP_DOTS),
                                          RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
    foreach ($walk as $f) { if ($f->isFile()) { $files++; } }
    $fail = GuardedDirIterator::failures();
    t_eq(0, $fail['count'], "root '$root': no folder is named \"not walked\" when none changed: " . json_encode($fail['named']));
    t_eq($n, $files, "root '$root': every file is reached");
}

// Still honest: a folder that cannot be opened is named.
chmod("$t/home/u/public_html/site/wp-admin/js", 0);
clearstatcache();
if (!is_readable("$t/home/u/public_html/site/wp-admin/js")) {
    GuardedDirIterator::reset();
    GuardedDirIterator::begin("$t/home/u/public_html/site/");
    foreach (new RecursiveIteratorIterator(new GuardedDirIterator("$t/home/u/public_html/site/", FilesystemIterator::SKIP_DOTS),
                 RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD) as $f) { }
    t_ok(isset(GuardedDirIterator::failures()['named']["$t/home/u/public_html/site/wp-admin/js"]),
         'an unreadable folder is still named, by its one form, so the job reads incomplete');
} else {
    echo "  (as root every folder opens; the unreadable case runs as a user)\n";
}
chmod("$t/home/u/public_html/site/wp-admin/js", 0755);
GuardedDirIterator::useProcFd(null);
GuardedDirIterator::reset();
shell_exec('rm -rf ' . escapeshellarg($t));
