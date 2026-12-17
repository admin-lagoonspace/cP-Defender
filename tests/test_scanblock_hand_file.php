<?php
/**
 * install.sh flags hand-written scanner rules that 4.41.1 replaces.
 *
 * Prod, 16 Dec 2026: a spread-out scan was stopped by a hand file,
 * /etc/apache2/conf.d/zzz-sg-scanblock.conf, ModSecurity ids 39000-39011.
 * 4.41.1 ships the same blocking as rules 30120-30131 with the limits in the
 * panel. Left in place, the hand file keeps refusing at its own limits
 * whatever the panel says. The ids do not collide (asserted in
 * test_waf_scanblock), so Apache keeps loading; install.sh, which the update
 * runs as --register-only, names the file and the command to retire it. It
 * never moves it: the file is the operator's.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$ins  = str_replace("\r", '', (string) file_get_contents($ctx['repo'] . '/install.sh'));

t_ok(preg_match('/^_sg_scanblock_hand_files\(\) \{\n.*?\n\}\n/ms', $ins, $m) === 1, 'install.sh has the check');
$fn = $m[0] ?? '';
t_ok(strpos($fn, 'rm ') === false && strpos($fn, 'mv ') === false, 'the check only reads; the operator decides');
$pos = strpos($ins, '_SG_HAND="$(_sg_scanblock_hand_files /etc/apache2/conf.d /etc/httpd/conf.d)"');
t_ok($pos !== false, 'it reads both conf.d folders');
t_ok($pos !== false && $pos < strpos($ins, '# ═══ INSTALL-ONLY SECTIONS'), 'and runs before the install-only sections, so an update (--register-only) runs it too');

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash')) {
    echo "NEEDS-LINUX the hand-file check under bash: run in the Docker step\n";
    exit(0);
}
$d = sys_get_temp_dir() . '/sg-handfile-' . getmypid();
@mkdir("$d/a", 0755, true); @mkdir("$d/b", 0755, true);
file_put_contents("$d/a/zzz-sg-scanblock.conf", "SecRule REQUEST_HEADERS:User-Agent \"@streq x\" \"id:39004,phase:1,deny\"\n");
file_put_contents("$d/a/other.conf", "SecRule ARGS \"@rx y\" \"id:390120,phase:2,deny\"\n");          // a longer id: not ours
file_put_contents("$d/b/modsec2.user.conf", "SecRule ARGS \"@rx z\" \"id:30123,phase:1,deny\"\n");     // the product's own range
file_put_contents("$d/b/old.conf.bak", "\"id:39001,phase:1\"\n");                                        // not a .conf
$out = (string) shell_exec('bash -c ' . escapeshellarg($fn . "\n_sg_scanblock_hand_files " . escapeshellarg("$d/a") . ' ' . escapeshellarg("$d/b") . ' /nonexistent') . ' 2>&1');
t_eq(["$d/a/zzz-sg-scanblock.conf"], array_values(array_filter(explode("\n", trim($out)))), 'only the file with ids 39000-39011 is named; a longer id, our own range and a .bak are not');
shell_exec('rm -rf ' . escapeshellarg($d));
