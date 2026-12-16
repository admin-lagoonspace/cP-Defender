<?php
/**
 * File integrity reads a file only through PathGuard: walked one folder at a
 * time without following an account's link, then hashed from the descriptor
 * that walk opened.
 *
 * Found by Shakaal 4 on f0f6d66 (2026-12-15): the helper checked
 * /home/u1/public_html/race, then the router hashed it by name. u1 swapped the
 * folder for a link to /root/secret while 60 s of integrity/baseline calls ran;
 * 31 were refused, and at least one recorded the hash of the root-only
 * /root/secret/s.txt as /home/u1/public_html/race/s.txt. Without any race,
 * hash_file() also followed an account's link to a file: a link
 * /home/u1/x.php -> /root/secret/s.txt was baselined as u1's file.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);

$src = t_code("$repo/backend/lib/FileIntegrity.php");
foreach (['createBaseline', 'runCheck', 'acknowledgeChange'] as $fn) {
    $body = t_fn_body($src, $fn, 'php');
    t_ok($body !== '' && strpos($body, 'hash_file(') === false,
        "$fn() no longer hashes by name, where a link swapped in after the check is followed");
    t_ok(strpos($body, 'self::hashOf(') !== false, "$fn() hashes through PathGuard");
}
t_contains(t_fn_body($src, 'hashOf', 'php'), 'PathGuard::hash(', 'hashOf() is the PathGuard read');
t_ok(strpos($src, "require_once __DIR__ . '/PathGuard.php';") !== false,
    'FileIntegrity loads PathGuard at the top of the file, as cron needs');

// Behaviour, on any machine: an ordinary file is still hashed right.
require_once "$repo/backend/lib/FileIntegrity.php";
$f = $ctx['sandbox'] . '/plain.txt';
file_put_contents($f, 'integrity');
$r = PathGuard::hash($f);
t_eq(hash('sha256', 'integrity'), (string) ($r['sha256'] ?? ''), 'PathGuard::hash gives the sha256 of the file it opened');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  (needs root and useradd; the behavioural part runs in docker)\n";
    return;
}
require __DIR__ . '/account_fixture.php';
$A = sg_test_account();
$secret = '/root/sg-fi-secret-' . getmypid();
@mkdir($secret, 0700);
file_put_contents("$secret/s.txt", 'root only');
chmod("$secret/s.txt", 0600);
register_shutdown_function(function () use ($secret) { @unlink("$secret/s.txt"); @rmdir($secret); });

$site = $A['home'] . '/public_html';
mkdir($site, 0755);
file_put_contents("$site/index.php", '<?php // own file');
symlink("$secret/s.txt", "$site/x.php");
@mkdir("$site/race");
foreach ([$site, "$site/index.php", "$site/race"] as $p) { chown($p, $A['uid']); }
@lchown("$site/x.php", $A['uid']);

$r = PathGuard::hash("$site/x.php");
t_ok(empty($r['ok']), "an account's link to a root-only file is not hashed: " . ($r['error'] ?? 'HASHED'));
$r = PathGuard::hash("$site/index.php");
t_ok(!empty($r['ok']), "the account's own file is: " . ($r['error'] ?? ''));

// The swap Shakaal raced, made at the worst moment: after the walk saw a
// folder, the name now leads to /root.
rmdir("$site/race");
symlink($secret, "$site/race");
@lchown("$site/race", $A['uid']);
$r = PathGuard::hash("$site/race/s.txt");
t_ok(empty($r['ok']), 'a folder swapped for a link to /root is not read through: ' . ($r['error'] ?? 'HASHED'));

$fi = new FileIntegrity();
$fi->createBaseline($site);
$paths = array_column(Database::fetchAll('SELECT file_path FROM file_integrity'), 'file_path');
t_ok(in_array("$site/index.php", $paths, true), 'the baseline has the account\'s own file');
t_ok(!in_array("$site/x.php", $paths, true), 'and not the root-only file behind its link');
$hashes = array_column(Database::fetchAll('SELECT hash_sha256 FROM file_integrity'), 'hash_sha256');
t_ok(!in_array(hash('sha256', 'root only'), $hashes, true), 'no hash of the root-only file is recorded anywhere');
