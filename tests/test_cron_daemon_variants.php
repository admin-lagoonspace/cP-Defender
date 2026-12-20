<?php
/**
 * Every renamed variant of the hidden PHP daemon is still reported (Shakaal 59).
 *
 * 7369226 (SERV-165) reported a renamed, detached PHP process only when the
 * hidden hex file was still in its working folder. That let 4 of 5 variants
 * through that 4.41.3 caught: script unlinked after start, folder deleted
 * (the original Shakaal 27 shape), chdir('/'), and a hex name without the dot.
 * The changed fixture in test_cron_php_daemon.php had hidden it. Now the
 * decision rests on what the attacker cannot fake (runs as an account, folder
 * gone, home/tmp location, hex file). Variants from tests/shk_cron_daemon_evasion.php.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$hex = '.' . substr(str_repeat('3fa94c0d1e7b', 4), 0, 41);

$mk = function (string $root, string $cwd): bool {
    $p = "$root/6161"; @mkdir($p, 0755, true);
    file_put_contents("$p/cmdline", "kworker/u8:2\0");
    file_put_contents("$p/stat", "6161 (kworker) S 1 6161 6161 0 -1");
    file_put_contents("$p/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
    return @symlink('/usr/local/bin/php', "$p/exe") && @symlink($cwd, "$p/cwd");
};
$a = "$sb/hA/acct/.cache"; @mkdir($a, 0755, true); file_put_contents("$a/$hex", "<?php /* inert */\n");
$b = "$sb/hB/acct/.cache"; @mkdir($b, 0755, true);
$e = "$sb/hE/acct/.cache"; @mkdir($e, 0755, true); file_put_contents("$e/" . ltrim($hex, '.'), "<?php /* inert */\n");
$cases = [
    'hex file present'                           => [$mk("$sb/pA", $a), "$sb/pA"],
    'script unlinked after start'                => [$mk("$sb/pB", $b), "$sb/pB"],
    'working folder deleted (the Shakaal 27 shape)' => [$mk("$sb/pC", "$sb/hC/acct/.cache (deleted)"), "$sb/pC"],
    'chdir to /'                                 => [$mk("$sb/pD", '/'), "$sb/pD"],
    'hex name without the dot'                   => [$mk("$sb/pE", $e), "$sb/pE"],
];
if (in_array(false, array_column($cases, 0), true)) {
    echo "NEEDS-LINUX symlinks for /proc fixtures\n";
    return;
}
foreach ($cases as $k => [, $root]) {
    CronDaemon::reset();
    t_eq(1, count(CronDaemon::processes($root)['hits']), "RENAMED PHP DAEMON REPORTED: $k");
}
