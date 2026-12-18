<?php
/**
 * A .serverscrub-noscan file dropped by an account never stops a scan.
 *
 * Gabbar, 18 Dec 2026, stopped 4.41.2 for this: the marker added the day
 * before was honoured wherever it was found, so anybody with write access to
 * a site (a web shell is enough) could put it in public_html and hide the
 * site, its back doors included, from every scan by every engine. Now it is
 * honoured only when root owns the marker and every folder up to /, nobody
 * else can write to any of them, and the folder is neither inside nor above
 * an account home (/etc/passwd) or a cPanel web root (userdata documentroot).
 * The operator's evidence folder (/home/ir-evidence on prod) still works.
 * Runs as root on Linux (the Docker step); synthetic, inert files.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

if (PHP_OS_FAMILY === 'Windows' || !function_exists('posix_getuid') || posix_getuid() !== 0) {
    t_eq(false, Heuristics::markedNoScan(str_replace('\\', '/', $ctx['sandbox'])), 'without owners to check, the marker is never honoured');
    echo "NEEDS-LINUX root-owned and account-owned markers: run in the Docker step\n";
    exit(0);
}

$M = Heuristics::NOSCAN_MARKER;
$t = '/sg-noscan-' . getmypid();                    // outside /tmp: /tmp is world-writable
$home = "$t/home/acct"; $pub = "$home/public_html"; $wpc = "$pub/wp-content"; $ev = "$t/ir-evidence"; $addon = "$t/addon.example";
foreach ([$wpc, "$ev/case1", "$t/open/ev", "$t/userown/ev", "$t/ud/acct", $addon] as $d) { @mkdir($d, 0755, true); }
chmod($ev, 0700);
file_put_contents("$t/passwd", "root:x:0:0::/root:/bin/bash\nacct:x:1000:1000::$home:/bin/bash\n");
file_put_contents("$t/ud/acct/addon.example", "documentroot: $addon\nserveralias: x\n");
putenv("SG_NOSCAN_PASSWD=$t/passwd"); putenv("SG_NOSCAN_USERDATA=$t/ud");
chown($home, 1000); chown($pub, 1000); chown($wpc, 1000);
chown("$t/userown", 1000); chmod("$t/open", 0777);
register_shutdown_function(function () use ($t) { shell_exec('rm -rf ' . escapeshellarg($t)); });

$mark = function (string $dir, int $uid = 0, int $mode = 0644) use ($M) { file_put_contents("$dir/$M", ''); chown("$dir/$M", $uid); chmod("$dir/$M", $mode); };
$asks = function (string $dir): bool { Heuristics::resetNoScan(); return Heuristics::markedNoScan($dir); };

// The attack: an account (or a web shell running as it) drops the marker.
foreach (['public_html' => $pub, 'wp-content' => $wpc, 'the home folder' => $home] as $where => $d) {
    $mark($d, 1000);
    t_eq(false, $asks($d), "a marker the account wrote in $where never stops a scan");
    $mark($d, 0);
    t_eq(false, $asks($d), "nor one root owns there: $where is inside an account");
    unlink("$d/$M");
}
symlink("$ev/case1/real-marker", "$pub/$M"); file_put_contents("$ev/case1/real-marker", '');
t_eq(false, $asks($pub), 'a link named as the marker, pointing at a root-owned file, never counts');
unlink("$pub/$M");

// The operator's evidence folder: root's, outside every account.
$mark($ev);
t_eq(true, $asks($ev), 'a root-owned marker in a root-only evidence folder is honoured');
$mark($ev, 0, 0666);
t_eq(false, $asks($ev), 'not if anybody may rewrite the marker');
$mark($ev);
$mark("$t/open/ev");
t_eq(false, $asks("$t/open/ev"), 'not under a folder anybody may write to (it could be swapped)');
$mark("$t/userown/ev");
t_eq(false, $asks("$t/userown/ev"), 'not under a folder an account owns');
$mark($t);
t_eq(false, $asks($t), 'not above an account home: it would hide every account below it');
unlink("$t/$M");
$mark($addon);
t_eq(false, $asks($addon), 'not in a web root cPanel knows, even outside the home');

// Behaviour: both walks.
file_put_contents("$pub/shell.php", "<?php /* inert stand-in */\n"); chown("$pub/shell.php", 1000);
file_put_contents("$ev/case1/copy.php", "<?php /* inert evidence copy */\n");
$mark($pub, 1000);
Heuristics::resetNoScan();
foreach (['walkFiles' => 'the walk that feeds ClamAV', 'getPhpFiles' => 'the rules\' walk'] as $m => $what) {
    $r = new ReflectionMethod(Scanner::class, $m); $r->setAccessible(true);
    $got = array_map('strval', iterator_to_array($r->invoke(new Scanner(), $home), false));
    t_ok(in_array("$pub/shell.php", $got, true), "$what: the site is read although the account put a marker in it");
    $got = array_map('strval', iterator_to_array($r->invoke(new Scanner(), $t), false));
    t_eq([], preg_grep('#/ir-evidence/#', $got), "$what: the root-owned evidence folder below it is not read");
    t_ok(in_array("$pub/shell.php", $got, true), "$what: and the account beside it is");
}
