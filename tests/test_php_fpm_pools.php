<?php
/**
 * SERV-140: PHP settings per PHP-FPM pool on plain Linux.
 *
 * The user (18 Dec 2026): "there should be absolutely no difference in both
 * installations". On cPanel, PHP hardening works per account from
 * /var/cpanel/users. A plain Debian or AlmaLinux server has no such file,
 * only FPM pools, and nothing in the product read or changed them. The risk
 * is on the failure side: a pool file with a bad line stops php-fpm at its
 * next restart and takes every site on that pool with it. So every change is
 * tested with `php-fpm -t` before anything is reloaded, a refused change
 * leaves the file byte-identical, and a pool shared by many sites needs a
 * confirmation.
 *
 * php-fpm and systemctl are a scripted runner here; the real ones run on the
 * Debian 12 and AlmaLinux 9 images (spec acceptance).
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/PhpFpmPools.php';
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/fpmsys';
putenv('SG_SYS_ROOT=' . $sb);
$w = function (string $rel, string $c) use ($sb): string { @mkdir(dirname("$sb/$rel"), 0755, true); file_put_contents("$sb/$rel", $c); return "$sb/$rel"; };

$deb = $w('etc/php/8.2/fpm/pool.d/www.conf', "[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php8.2-fpm.sock\n; php_admin_value[disable_functions] = commented\nphp_admin_flag[expose_php] = on\n");
$alice = $w('etc/php/8.2/fpm/pool.d/alice.conf', "[alice]\nuser = alice\nlisten = /run/php/alice.sock\nphp_value[memory_limit] = 256M\nphp_admin_value[memory_limit] = 128M\n");
$remi = $w('etc/opt/remi/php74/php-fpm.d/bob.conf', "[global]\npid = x\n[bob]\nuser = bob\nphp_admin_value[open_basedir] = \"/home/bob:/tmp\"\n");
$bad = $w('etc/php-fpm.d/broken.conf', "[x]\nthis is not a pool line\n");

// -- R1: pools found and read --
$d = PhpFpmPools::discover();
$by = [];
foreach ($d['pools'] as $p) { $by[$p['pool']] = $p; }
t_eq(['alice', 'bob', 'www'], (function ($a) { sort($a); return $a; })(array_keys($by)), 'Debian and remi pools are all found; [global] is not a pool');
t_eq('8.2', $by['www']['version'] ?? '', 'the Debian pool knows its PHP version from its path');
t_eq('php74-php-fpm', $by['bob']['service'] ?? '', 'the remi pool knows the service to reload');
t_eq('alice', $by['alice']['user'] ?? '', 'each pool has its system user');
t_eq('128M', $by['alice']['settings']['memory_limit']['value'] ?? '', 'php_admin_value wins over php_value, as in PHP-FPM');
t_eq('/home/bob:/tmp', $by['bob']['settings']['open_basedir']['value'] ?? '', 'quoted values are read without their quotes');
t_ok(!isset($by['www']['settings']['disable_functions']), 'a commented line is not a setting');
t_eq('could not be understood', $d['unreadable'][$bad] ?? '', 'a pool file that cannot be understood is shown as such');
t_ok($by['www']['shared'] && !$by['alice']['shared'], 'a pool run as www-data is shared; a pool run as one user is not');

// -- R3: apply, tested first --
$cmds = []; $testRc = 0; $reloadRc = 0;
PhpFpmPools::setRunner(function (string $c) use (&$cmds, &$testRc, &$reloadRc) {
    $cmds[] = $c;
    if (strpos($c, ' -t') !== false) { return ['out' => $testRc ? 'ERROR: [pool alice] invalid value' : 'test is successful', 'code' => $testRc]; }
    if (strpos($c, 'systemctl reload') === 0) { return ['out' => '', 'code' => $reloadRc]; }
    return ['out' => '', 'code' => 0];
});
$before = file_get_contents($alice);
$r = PhpFpmPools::apply($alice, 'alice', 'disable_functions', 'exec,system,passthru');
t_ok($r['success'], 'a setting is applied to a single-user pool: ' . $r['message']);
t_contains(file_get_contents($alice), 'php_admin_value[disable_functions] = exec,system,passthru', 'as php_admin_value in that pool');
t_ok(preg_match('/php-fpm8\.2[\'"]? -t/', $cmds[0] ?? '') === 1, 'tested with that version\'s php-fpm -t first');
t_ok(preg_match('/systemctl reload [\'"]?php8\.2-fpm/', $cmds[1] ?? '') === 1, 'then that FPM service alone is reloaded');
t_eq($before, file_get_contents($r['backup'] ?? ''), 'the backup holds the file as it was');
$r = PhpFpmPools::apply($alice, 'alice', 'memory_limit', '64M');
t_eq(1, substr_count(file_get_contents($alice), 'memory_limit]'), 'changing a set key replaces its lines rather than adding another');

$cmds = [];
$r = PhpFpmPools::revert($alice);
t_ok($r['success'] && file_get_contents($alice) !== $before, 'revert puts back the last backup, through the same test and reload');

// failed test: byte-identical, nothing reloaded
$testRc = 1; $cmds = [];
$now = file_get_contents($alice);
$r = PhpFpmPools::apply($alice, 'alice', 'expose_php', 'off');
t_ok(!$r['success'], 'a change php-fpm -t refuses is not applied');
t_eq($now, file_get_contents($alice), 'and the pool file is byte-identical to before');
t_eq(0, count(array_filter($cmds, function ($c) { return strpos($c, 'reload') !== false; })), 'and nothing is reloaded');
t_contains($r['message'], 'invalid value', 'with php-fpm\'s own words');
$testRc = 0;

// failed reload: backup back, reload tried once more
$reloadRc = 1; $cmds = [];
$now = file_get_contents($alice);
$r = PhpFpmPools::apply($alice, 'alice', 'expose_php', 'off');
t_ok(!$r['success'], 'a reload that fails is not reported as applied');
t_eq($now, file_get_contents($alice), 'the previous file is put back');
t_eq(2, count(array_filter($cmds, function ($c) { return strpos($c, 'reload') !== false; })), 'and the reload is tried once more');
$reloadRc = 0;

// -- R4: shared pool needs confirmation --
$now = file_get_contents($deb);
$r = PhpFpmPools::apply($deb, 'www', 'expose_php', 'off');
t_ok(!$r['success'] && !empty($r['shared']), 'a change to a www-data pool is refused without confirmation');
t_contains($r['message'], 'every site using it', 'saying it applies to every site on that pool');
t_eq($now, file_get_contents($deb), 'and the file is untouched');
$r = PhpFpmPools::apply($deb, 'www', 'expose_php', 'off', true);
t_ok($r['success'] && strpos(file_get_contents($deb), 'php_admin_flag[expose_php] = off') !== false, 'confirmed, it is applied');

// -- refusals --
t_ok(!PhpFpmPools::apply($bad, 'x', 'expose_php', 'off', true)['success'], 'a file that cannot be understood is never changed');
t_eq("[x]\nthis is not a pool line\n", file_get_contents($bad), 'not one byte');
t_ok(!PhpFpmPools::apply($alice, 'alice', 'disable_functions', "x\n[evil]\nuser=root", true)['success'], 'a value with a newline cannot add a pool');
t_ok(!PhpFpmPools::apply($alice, 'alice', 'user', 'root', true)['success'], 'only the hardening settings can be changed, never the pool user');
$outside = $w('tmp/other.conf', "[o]\nuser = o\n");
t_ok(!PhpFpmPools::apply($outside, 'o', 'expose_php', 'off', true)['success'], 'a file outside the pool directories is not managed');

// -- R5: remi PEAR is locked too --
$pl = (string) file_get_contents($repo . '/backend/lib/PearLock.php');
t_contains($pl, '/opt/remi/php*/root/usr/share/pear', 'PEAR under remi PHP is kept out of reach of websites too');
PhpFpmPools::setRunner(null);
