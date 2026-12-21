<?php
/**
 * No back-door stand-in is written to a Windows disk.
 *
 * Standing rule: never write malware-looking samples to the Windows disk, and
 * never touch the antivirus. On 18 Dec 2026 Defender still removed:
 *   - three mailer-x droppers from test_twin_dir_composer_vendor.php, which
 *     asked t_hostile_skip() only AFTER file_put_contents() had written them;
 *   - nothing yet from test_genuine_by_hash.php (six web shells at WPForms'
 *     cache index.php) or test_entry_registry_and_stash.php (three copies of
 *     eval(str_rot13(base64_decode($_POST)))), which wrote them all the same.
 * On Windows those cases now say NEEDS-LINUX; the Docker step runs them.
 */

require_once __DIR__ . '/assert.php';

$twin = (string) file_get_contents(__DIR__ . '/test_twin_dir_composer_vendor.php');
$skip = strpos($twin, 'if (t_hostile_skip($k)) { continue; }');
$put  = strpos($twin, 'file_put_contents($p, $dropper);');
t_ok($skip !== false && $put !== false && $skip < $put,
    'twin_dir_composer_vendor asks before it writes a dropper, not after the antivirus has seen it');

$gbh = (string) file_get_contents(__DIR__ . '/test_genuine_by_hash.php');
$skip = strpos($gbh, "t_hostile_skip('web shells");
$loop = strpos($gbh, 'foreach ($shells as $what => $c) {');
t_ok($skip !== false && $loop !== false && $skip < $loop, 'genuine_by_hash writes its web shells only on Linux');

$erg = (string) file_get_contents(__DIR__ . '/test_entry_registry_and_stash.php');
$skip = strpos($erg, "t_hostile_skip('the entry registry");
$put  = strpos($erg, 'file_put_contents(');
t_ok($skip !== false && $put !== false && $skip < $put, 'entry_registry_and_stash writes nothing on Windows before it asks');
