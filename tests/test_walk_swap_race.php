<?php
/**
 * An account that swaps a folder for a link cannot hide it from the walk.
 *
 * Shakaal, findings 22 and 23 (18 Dec 2026): an account loops
 * renameat2(RENAME_EXCHANGE) between a folder holding shell.php and a
 * symlink. walkFiles() decided on "a folder", then opened it by name after
 * the swap and listed the link's target: shell.php was missed in 327 of 400
 * walks (375 of 400 with a link into the trusted evidence folder, 23 walks
 * threw UnexpectedValueException). markedNoScan() also answered for the
 * resolved path, so the link into the evidence folder was "marked", and
 * markedNoScan('/') was true because '/' . '/' is '//'.
 *
 * Now each folder opened is checked through /proc/self/fd and opened again
 * when it is not the folder meant; one it never gets is named and the
 * account reads incomplete. Linux and root only (renameat2, chown).
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

// Everywhere: a walk error is named, never silent.
$ref = new ReflectionMethod(Scanner::class, 'walkFiles'); $ref->setAccessible(true);
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
foreach (['walkFiles' => 'the ClamAV walk', 'getPhpFiles' => 'the pattern-engine walk'] as $fn => $what) {
    $b = t_fn_body($src, $fn, 'php');
    t_ok($b !== '' && strpos($b, 'new GuardedDirIterator(') !== false && strpos($b, 'new RecursiveDirectoryIterator(') === false,
         "$what opens folders only through GuardedDirIterator, which checks what it opened");
}

if (PHP_OS_FAMILY !== 'Linux' || !function_exists('posix_getuid') || posix_getuid() !== 0 || trim((string) shell_exec('command -v python3')) === '') {
    echo "NEEDS-LINUX renameat2 swap race as root: run in the Docker step\n";
    exit(0);
}

$t = '/sg-race-' . getmypid();
$home = "$t/home/acct"; $site = "$home/public_html/site"; $ev = "$t/ir-evidence";
foreach (["$site/a", "$t/plain", $ev] as $d) { @mkdir($d, 0755, true); }
chmod($ev, 0700);
file_put_contents("$t/passwd", "root:x:0:0::/root:/bin/bash\nacct:x:1000:1000::$home:/bin/bash\n");
putenv("SG_NOSCAN_PASSWD=$t/passwd"); putenv("SG_NOSCAN_USERDATA=$t/none");
file_put_contents("$ev/" . Heuristics::NOSCAN_MARKER, '');
register_shutdown_function(function () use ($t) { shell_exec('pkill -f ' . escapeshellarg('sg-race-swap') . ' 2>/dev/null; rm -rf ' . escapeshellarg($t)); });

Heuristics::resetNoScan();
t_eq(true, Heuristics::markedNoScan($ev), 'set-up: the root evidence folder is honoured');
symlink($ev, "$t/link-to-ev");
Heuristics::resetNoScan();
t_eq(false, Heuristics::markedNoScan("$t/link-to-ev"), 'asked through a link into it, the answer is no (finding 22)');
file_put_contents('/' . Heuristics::NOSCAN_MARKER, '');
Heuristics::resetNoScan();
t_eq(false, Heuristics::markedNoScan('/'), 'a marker at / is refused: / contains every home (finding 23)');
@unlink('/' . Heuristics::NOSCAN_MARKER);

$n = (int) (getenv('RACE_N') ?: 400);
foreach (['an unmarked folder' => "$t/plain", 'the evidence folder' => $ev] as $what => $target) {
    shell_exec('rm -rf ' . escapeshellarg("$site/a") . ' ' . escapeshellarg("$site/b"));
    mkdir("$site/a"); file_put_contents("$site/a/shell.php", "<?php /* inert */\n");
    symlink($target, "$site/b");
    $py = "import ctypes,os,sys\nl=ctypes.CDLL(None,use_errno=True)\nos.chdir(sys.argv[1])\nwhile 1: l.renameat2(-100,b'a',-100,b'b',2)\n";
    file_put_contents("$t/swap.py", $py);
    $pid = (int) shell_exec('nohup python3 ' . escapeshellarg("$t/swap.py") . ' ' . escapeshellarg($site) . ' sg-race-swap >/dev/null 2>&1 & echo $!');
    usleep(200000);
    $miss = 0; $named = 0; $threw = 0;
    for ($i = 0; $i < $n; $i++) {
        GuardedDirIterator::reset();
        Heuristics::resetNoScan();
        try { $got = implode("\n", iterator_to_array($ref->invoke(new Scanner(), $site), false)); }
        catch (\Throwable $e) { $threw++; continue; }
        if (strpos($got, 'shell.php') !== false) { continue; }
        if (GuardedDirIterator::failures()['count'] > 0) { $named++; } else { $miss++; }
    }
    posix_kill($pid, 9);
    t_eq(0, $miss, "link to $what: no walk of $n misses the folder without saying so (was 327 and 375 of 400)");
    t_eq(0, $threw, "link to $what: no walk throws (23 of 400 did)");
    t_ok($named <= $n / 100, "link to $what: and almost every walk reads the folder itself ($named of $n named it instead)");
}

// Shakaal 28 (18 Dec 2026): every folder listed and read every open handle,
// twice: 20,000 folders took 7.4 s against 4.2 s, and 237 s with 1,000 more
// handles open. Now one listing and the new handles only.
shell_exec('rm -rf ' . escapeshellarg("$t/cost"));
for ($i = 0; $i < 2000; $i++) { @mkdir("$t/cost/d" . ($i % 40) . "/e$i", 0755, true); }
$held = [];
for ($i = 0; $i < 500; $i++) { $held[] = fopen('php://memory', 'r'); $held[] = fopen(__FILE__, 'r'); }
$walk = function (bool $on) use ($t): float {
    GuardedDirIterator::useProcFd($on);
    GuardedDirIterator::begin("$t/cost");
    $s = microtime(true);
    $it = new RecursiveIteratorIterator(new GuardedDirIterator("$t/cost", FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
    foreach ($it as $x) { }
    return microtime(true) - $s;
};
GuardedDirIterator::reset();
$off = $walk(false); $on = $walk(true);
GuardedDirIterator::useProcFd(null);
t_ok($on < max(0.5, $off * 8), sprintf('with 1,000 handles open the check costs %.2f s against %.2f s without it (was 56 times)', $on, $off));
t_eq(0, GuardedDirIterator::failures()['count'], 'and no folder of an unchanging tree is reported as not walked');
