<?php
/**
 * The scanner, the core and official-copy checks and the monitor read an
 * account's files only in a way a swapped link cannot redirect.
 *
 * Found by Shakaal 4 on 4.41.0 work (2026-12-15): u1 swapped
 * /home/u1/public_html/race between a folder and a link to /root/secret while
 * root read it by name, and the root-only /root/secret/s.txt was hashed and
 * recorded as u1's file. The scanner read the same way in 22 places: rule
 * content, the hash of every finding, the official-copy and core checks. An
 * engine (clamdscan) that named a file it had read through such a link had
 * its finding recorded against the account's name.
 *
 * AccountRead opens, then checks that what is open is what the name leads
 * to now, inside the same home, and not a second name for another's file.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);

// ── Structure: no account content is read by name any more ───────────────────
$sc = t_code("$repo/backend/lib/Scanner.php");
t_eq(0, preg_match_all('/hash_file\(\'sha256\', \$(?:file|filePath|path)\)/', $sc), 'Scanner hashes no finding by name');
foreach (['readForRules', 'reportForeignOwner', 'officialStop', 'confirmedMalware'] as $fn) {
    $b = t_fn_body($sc, $fn, 'php');
    t_ok($b !== '' && strpos($b, 'file_get_contents(') === false && strpos($b, 'AccountRead::contents(') !== false,
        "Scanner::$fn() reads the account's file through AccountRead");
}
t_ok(strpos(t_fn_body($sc, 'recordThreat', 'php'), 'self::notTheirs(') !== false,
    "an engine's finding is not recorded when the name no longer leads to that tree's file");
foreach (['CoreIntegrity', 'Heuristics', 'HtaccessGuard', 'CMSGuard', 'WPDatabaseScanner'] as $lib) {
    $c = t_code("$repo/backend/lib/$lib.php");
    t_eq(0, preg_match_all('/\b(?:md5_file|hash_file)\(/', $c), "$lib computes no hash of an account file by name");
    t_ok(strpos($c, "require_once __DIR__ . '/AccountRead.php';") !== false, "$lib loads AccountRead at the top, as cron needs");
}
$mon = (string) file_get_contents("$repo/backend/daemon/monitor.py");
t_eq(0, preg_match_all("/open\(path, ?'rb'\)/", $mon), 'the monitor opens no file under scan by name alone');
t_ok(substr_count($mon, 'account_open(') >= 8, 'the monitor reads through account_open() (' . substr_count($mon, 'account_open(') . ')');

// Behaviour, on any machine: an ordinary file reads and hashes as before.
require_once "$repo/backend/lib/AccountRead.php";
$f = $ctx['sandbox'] . '/plain.txt';
file_put_contents($f, 'content');
t_eq('content', AccountRead::contents($f), 'an ordinary file reads as before');
t_eq(hash('sha256', 'content'), AccountRead::sha256($f), 'and hashes as before');
t_eq(md5('content'), AccountRead::md5($f), 'md5 too, for the core lists');
t_eq('con', AccountRead::contents($f, 3), 'and a capped read is capped');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  (needs root and useradd; the behavioural part runs in docker)\n";
    return;
}
require __DIR__ . '/account_fixture.php';
require_once "$repo/backend/lib/Scanner.php";
$A = sg_test_account();
$B = sg_test_account();
$secret = '/root/sg-ar-secret-' . getmypid();
@mkdir($secret, 0700);
file_put_contents("$secret/s.txt", 'root only');
chmod("$secret/s.txt", 0600);
register_shutdown_function(function () use ($secret) { @unlink("$secret/s.txt"); @rmdir($secret); });
$site = $A['home'] . '/public_html';
mkdir($site, 0755);
file_put_contents("$site/own.php", 'own');
symlink('own.php', "$site/alias.php");
symlink("$secret/s.txt", "$site/root.php");
file_put_contents($B['home'] . '/b.php', 'b');
chown($B['home'] . '/b.php', $B['uid']);
symlink($B['home'] . '/b.php', "$site/other.php");
symlink($secret, "$site/race");
foreach ([$site, "$site/own.php"] as $p) { chown($p, $A['uid']); }
foreach (['alias.php', 'root.php', 'other.php', 'race'] as $l) { lchown("$site/$l", $A['uid']); }

t_eq('own', AccountRead::contents("$site/own.php"), "the account's own file is read");
t_eq('own', AccountRead::contents("$site/alias.php"), 'and through its own link inside its home');
t_ok(AccountRead::contents("$site/root.php") === false, "an account's link to a root-only file is not read");
t_ok(AccountRead::sha256("$site/root.php") === false, 'nor hashed');
t_ok(AccountRead::contents("$site/other.php") === false, "nor a link into another account's home");
t_ok(AccountRead::contents("$site/race/s.txt") === false, 'nor a folder swapped for a link to /root');
link("$secret/s.txt", "$site/hard.php");
t_ok(AccountRead::contents("$site/hard.php") === false, "nor a second name for root's file in the account's home");
@unlink("$site/hard.php");

$sc = new Scanner();
$rf = new ReflectionMethod(Scanner::class, 'readForRules');
$rf->setAccessible(true);
t_ok($rf->invoke($sc, "$site/race/s.txt") === null, 'the rules never see the root file through the swapped folder');
$nt = new ReflectionMethod(Scanner::class, 'notTheirs');
$nt->setAccessible(true);
t_ok($nt->invoke(null, "$site/race/s.txt") === true, "clamdscan's finding for the swapped name is not recorded as the account's");
t_ok($nt->invoke(null, "$site/own.php") === false, "and one for the account's own file still is");

// ── The walk: never out of the account's tree, in either mode ───────────────
// Shakaal 4, retest 2: in cPanel mode (no helper) scanner/start on
// /home/acct3/public_html/to-etc -> /etc scanned 263 files of /etc; in the
// standalone race, job 5 walked /root/secret through the swapped folder.
symlink('/etc', "$site/to-etc");
lchown("$site/to-etc", $A['uid']);
$walk = new ReflectionMethod(Scanner::class, 'walkFiles');
$walk->setAccessible(true);
$php = new ReflectionMethod(Scanner::class, 'getPhpFiles');
$php->setAccessible(true);
foreach (["$site/to-etc", "$site/race"] as $root) {
    $sc = new Scanner();
    t_eq(0, count(iterator_to_array($walk->invoke($sc, $root), false)), "walkFiles() hands on nothing from $root");
    t_eq(0, count(iterator_to_array($php->invoke($sc, $root), false)), "getPhpFiles() neither");
}
$sc = new Scanner();
$got = iterator_to_array($walk->invoke($sc, $site), false);
t_ok(in_array("$site/own.php", $got, true), "the account's own tree is still walked");
t_ok(!array_filter($got, function ($f) { return strpos($f, '/race/') !== false || strpos($f, '/to-etc/') !== false; }),
    'and nothing through its links out of the tree');
t_ok(AccountRead::inTree("$site/own.php") && !AccountRead::inTree("$site/race/s.txt") && !AccountRead::inTree("$site/to-etc/passwd"),
    'inTree() judges each name afresh');
$aa = t_fn_body(t_code("$repo/backend/lib/Scanner.php"), 'answerAll', 'php');
t_ok(strpos($aa, 'AccountRead::inTree($f)') !== false && strpos($aa, 'file_exists($f)') !== false,
    'a file the engine could not read is asked about again alone only while it is still in its tree (7+ min for 200 files)');

// wp-config behind an account's link to root's file: no credentials are read.
mkdir("$site/blog", 0755);
file_put_contents("$secret/wp-config.php", "<?php define('DB_NAME','rootdb'); define('DB_USER','root'); define('DB_PASSWORD','pw'); define('DB_HOST','localhost'); \$table_prefix='wp_';");
symlink("$secret/wp-config.php", "$site/blog/wp-config.php");
chown("$site/blog", $A['uid']); lchown("$site/blog/wp-config.php", $A['uid']);
require_once "$repo/backend/lib/WPDatabaseScanner.php";
$cfg = WPDatabaseScanner::parseConfig("$site/blog");
t_ok(($cfg['name'] ?? $cfg['db_name'] ?? $cfg['DB_NAME'] ?? null) !== 'rootdb', 'the WP scan reads no wp-config through a link to a root file');

// integrity/check: the names of root's files are not recorded either.
require_once "$repo/backend/lib/FileIntegrity.php";
(new FileIntegrity())->runCheck("$site/race");
$n = (int) (Database::fetchOne("SELECT COUNT(*) AS n FROM file_integrity WHERE file_path LIKE ?", ["$site/race/%"])['n'] ?? -1);
t_eq(0, $n, "integrity/check records no row named after a file behind the swapped folder");

// ── Retest 3 (Shakaal 4, 3849b4d) ────────────────────────────────────────────
// 13: /var/www/html/race, owned by apache, swapped for a link to /root/secret:
// the scan read 202 root-only files. Every tree another user can change is
// held, not only /home.
@mkdir('/var/www', 0755, true);
$web = '/var/www/sgt' . getmypid();
mkdir($web, 0755);
chown($web, $B['uid']);
register_shutdown_function(function () use ($web) { exec('rm -rf ' . escapeshellarg($web)); });
file_put_contents("$web/index.php", 'web');
chown("$web/index.php", $B['uid']);
symlink($secret, "$web/race");
lchown("$web/race", $B['uid']);
symlink("$secret/s.txt", "$web/root.php");
lchown("$web/root.php", $B['uid']);
t_eq('web', AccountRead::contents("$web/index.php"), "a web user's own file is read");
t_ok(AccountRead::contents("$web/root.php") === false, "a web user's link to a root-only file is not");
t_ok(AccountRead::contents("$web/race/s.txt") === false, "nor a web folder swapped for a link to /root");
t_ok(!AccountRead::inTree("$web/race"), 'and a scan root there is not walked');
$sc = new Scanner();
t_eq(0, count(iterator_to_array($walk->invoke($sc, "$web/race"), false)), 'walkFiles() hands on nothing from it');
// Root's own trees are not held back: a root-made link between root's folders is followed.
$rt = '/opt/sgt-root-' . getmypid();
mkdir("$rt/a", 0755, true);
file_put_contents("$rt/a/f.txt", 'root tree');
symlink("$rt/a", "$rt/b");
register_shutdown_function(function () use ($rt) { exec('rm -rf ' . escapeshellarg($rt)); });
t_eq('root tree', AccountRead::contents("$rt/b/f.txt"), "root's own link in root's own folders is followed");

// A name swapped for a FIFO: open() would wait for a writer for ever.
if (function_exists('pcntl_alarm')) {
    posix_mkfifo("$site/pipe.php", 0644);
    chown("$site/pipe.php", $A['uid']);
    // In a child under timeout(1): the old code hangs here for ever.
    $t0 = microtime(true);
    $code = 'require ' . var_export("$repo/backend/lib/AccountRead.php", true) . '; var_export(AccountRead::contents(' . var_export("$site/pipe.php", true) . '));';
    $got = (string) shell_exec('timeout 20 ' . escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' 2>&1');
    t_ok(trim($got) === 'false' && microtime(true) - $t0 < 15, 'a FIFO is not read, and the read does not hang (' . round(microtime(true) - $t0, 1) . ' s, ' . trim($got) . ')');
} else {
    echo "  (no pcntl: the FIFO case is not exercised here)\n";
}

// 14: ClamAV is given descriptors the scanner opened and checked, never names.
// A stand-in engine that prints what it read (the EICAR test file each run
// carries is found, as ClamAV finds it).
$fake = '/var/tmp/sg-fake-clam-' . getmypid();
file_put_contents($fake, "#!/usr/bin/python3\nimport sys\nfor a in sys.argv[1:]:\n    if a.startswith('--file-list='):\n        for n in open(a.split('=',1)[1]).read().split():\n            try:\n                c = open(n,'rb').read(200)\n            except OSError:\n                print(n + ': No such file or directory'); continue\n            print(n + (': Eicar-Test-Signature FOUND' if b'EICAR-STANDARD' in c else ': Sg.Fake FOUND' if b'root only' in c or b'MALWARE' in c else ': OK'))\n");
chmod($fake, 0755);
register_shutdown_function(function () use ($fake) { @unlink($fake); });
file_put_contents("$site/bad.php", '<?php // MALWARE');
chown("$site/bad.php", $A['uid']);
$ask = new ReflectionMethod(Scanner::class, 'ask');
$ask->setAccessible(true);
$sc = new Scanner();
$r = $ask->invoke($sc, $fake, ["$site/bad.php", "$site/own.php", "$site/race/s.txt", "$site/root.php"], 1, 60);
t_ok(isset($r['found']["$site/bad.php"]), "the engine's finding comes back under the file's own name: " . json_encode($r['found']));
t_ok(!isset($r['found']["$site/race/s.txt"]) && !isset($r['found']["$site/root.php"]),
    "and root's file was never given to it, through the swapped folder or the link");
t_ok(!in_array("$site/race/s.txt", $r['left'], true) && !in_array("$site/root.php", $r['left'], true),
    'and they are not queued to be asked again one by one');
$src = t_code("$repo/backend/lib/Scanner.php");
t_ok(strpos(t_fn_body($src, 'ask', 'php'), 'self::fdWrapper()') !== false, 'ask() always goes through engine_fds.py on Linux');

// 15: every branch of answerAll() asks only about files still there and in their tree,
// and single-file runs are bounded.
$aa = t_fn_body($src, 'answerAll', 'php');
t_ok(strpos($aa, '$this->stillAskable($g)') !== false && strpos($aa, 'self::singleRunsMax()') !== false,
    'answerAll() checks each group when it is asked, and caps the runs spent on single files');

// 16: learn() fingerprints only what it read through the guard.
$lsrc = t_code("$repo/backend/lib/LearnedSignatures.php");
t_ok(strpos(t_fn_body($lsrc, 'learn', 'php'), 'AccountRead::contents($path)') !== false
    && strpos(t_fn_body($lsrc, 'learn', 'php'), 'file_get_contents($path)') === false,
    'learn() teaches no fingerprint of a file reached through a swapped link');
// QuarantineRestore hashes the copy in root's own 0700 quarantine, not an
// account's file, and restore_file.py checks that hash again on the opened
// descriptor before anything moves; it stays a plain hash_file().
foreach (['Quarantine', 'WpConfigRepair'] as $lib) {
    t_eq(0, preg_match_all('/@hash_file\(|@file_get_contents\(\$path\)/', t_code("$repo/backend/lib/$lib.php")), "$lib reads no file by name for a decision");
}
