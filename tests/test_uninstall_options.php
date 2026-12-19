<?php
/**
 * uninstall.sh does nothing but print its usage when it is given an option.
 *
 * 4.40.3: uninstall.sh read no arguments at all, so `uninstall.sh --help`, or
 * any mistyped option, ran the whole uninstall: services, the database, the
 * quarantine and the install directory gone. Now -h/--help prints the usage
 * and exits 0; anything else prints it to stderr and exits 2. Both before the
 * root check and before the first thing it touches.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sh = $ctx['repo'] . '/uninstall.sh';
$bash = PHP_OS_FAMILY === 'Windows' ? 'C:/Program Files/Git/bin/bash.exe' : 'bash';
$run = function (string $arg) use ($bash, $sh): array {
    $o = []; $rc = 1;
    exec(escapeshellarg($bash) . ' ' . escapeshellarg(str_replace('\\', '/', $sh)) . ' ' . escapeshellarg($arg) . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
foreach (['--help', '-h'] as $a) {
    [$rc, $out] = $run($a);
    t_eq(0, $rc, "uninstall.sh $a exits 0");
    t_contains($out, 'Usage: sudo bash uninstall.sh', "uninstall.sh $a prints the usage");
    t_ok(strpos($out, 'Uninstaller') === false && strpos($out, 'Must be run as root') === false, "uninstall.sh $a stops before the uninstall starts");
}
foreach (['--bogus', '--purge', 'yes'] as $a) {
    [$rc, $out] = $run($a);
    t_eq(2, $rc, "uninstall.sh $a is an unknown option: exit 2");
    t_contains($out, 'nothing was removed', "uninstall.sh $a says nothing was removed");
    t_ok(strpos($out, 'Uninstaller') === false, "uninstall.sh $a stops before the uninstall starts");
}
// Finding 38: the documented quarantine flags were refused as unknown (exit 2)
// since 4.40.4. With --help after them nothing runs, so this is safe as root.
foreach (['--keep-quarantine', '--delete-quarantine'] as $a) {
    $o = []; $rc = 0;
    exec(escapeshellarg($bash) . ' ' . escapeshellarg(str_replace('\\', '/', $sh)) . ' ' . escapeshellarg($a) . ' --help 2>&1', $o, $rc);
    $out = implode("\n", $o);
    t_eq(0, $rc, "uninstall.sh $a is accepted, not refused as an unknown option");
    t_contains($out, $a, "and the usage lists $a");
}
// Where the check sits: before the root check and the first removal.
$src = str_replace("\r\n", "\n", (string) file_get_contents($sh));
$loop = strpos($src, 'for _sg_arg in "$@"');
t_ok($loop !== false && $loop < (int) strpos($src, '[[ $EUID -ne 0 ]]') && $loop < (int) strpos($src, 'rm -'),
     'the options are read before the root check and before anything is removed');
