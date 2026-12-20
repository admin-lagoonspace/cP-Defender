<?php
/**
 * Cleaning up a test sandbox must never change anything outside it.
 *
 * tests/run.php ended every full run with chmod 0600 on every entry left in
 * its temp folder, links included. chmod follows links. test_serv88 leaves a
 * link to /var on purpose, so each full run on a real host made /var 0600.
 * sshd's unprivileged child could not reach /var/empty/sshd, and every new
 * SSH connection closed after KEXINIT. testlinux was lost twice, 19 Dec 2026.
 * bootstrap.php's own clean-up kept such links: isDir() followed them, and
 * rmdir on a link fails.
 *
 * This runs the REAL run.php and bootstrap.php, in a copy of the test tree, on
 * a stub test that leaves links to a folder and a file outside, plus a hard
 * link. Then it checks that the outside folder and file kept their modes.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

if (DIRECTORY_SEPARATOR !== '/') {
    echo "NOTE needs Linux (symlinks and modes): run on testlinux or in docker\n";
    // The helper alone, which Windows can still exercise for plain files.
    $d = $ctx['sandbox'] . '/w'; @mkdir("$d/x", 0777, true); file_put_contents("$d/x/f", 'x');
    sg_sandbox_clean($d);
    t_ok(!file_exists($d), 'the helper removes a plain sandbox');
    return;
}

$base = dirname($ctx['sandbox']) . '/sg-cleanguard-' . getmypid();
$out  = "$base-outside";                     // NOT inside any sandbox
@mkdir("$out/dir", 0755, true);
chmod("$out/dir", 0755);
file_put_contents("$out/file", 'keep');
chmod("$out/file", 0644);

// A copy of the test tree: the real runner and bootstrap, a link to the real backend.
$fake = "$base-repo";
@mkdir("$fake/tests", 0755, true);
foreach (['run.php', 'bootstrap.php', 'assert.php', 'sandbox_clean.php'] as $f) { copy("$repo/tests/$f", "$fake/tests/$f"); }
symlink("$repo/backend", "$fake/backend");
file_put_contents("$fake/tests/test_zz_leaves_links.php", '<?php
require_once __DIR__ . "/assert.php";
$ctx = require __DIR__ . "/bootstrap.php";
$sb = $ctx["sandbox"];
symlink(' . var_export("$out/dir", true) . ', "$sb/to-dir");
symlink(' . var_export("$out/file", true) . ', "$sb/to-file");
@mkdir("$sb/deep/er", 0755, true);
symlink(' . var_export("$out/dir", true) . ', "$sb/deep/er/again");
@link(' . var_export("$out/file", true) . ', "$sb/hard");
// and one in the run folder itself, which only run.php cleans
symlink(' . var_export("$out/dir", true) . ', sys_get_temp_dir() . "/run-level-link");
t_ok(true, "stub");
');
$rc = 0; $o = [];
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$fake/tests/run.php") . ' zz_leaves_links 2>&1', $o, $rc);
clearstatcache();
t_ok(strpos(implode("\n", $o), 'stub') !== false, 'precondition: the real runner ran the stub test (' . substr(implode(' ', $o), -120) . ')');
t_eq('0755', sprintf('%04o', fileperms("$out/dir") & 07777),
     'A FOLDER OUTSIDE THE SANDBOX KEEPS ITS MODE through a link left in it (was 0600: /var, and sshd died)');
t_eq('0644', sprintf('%04o', fileperms("$out/file") & 07777),
     'so does a file outside, through a symlink or a hard link');
t_ok(is_dir("$out/dir") && is_file("$out/file"), 'and nothing outside is removed');

sg_sandbox_clean($fake);
t_ok(is_dir("$repo/backend/lib"), 'removing the copy unlinks its link to the real backend and never follows it');
sg_sandbox_clean($out);
