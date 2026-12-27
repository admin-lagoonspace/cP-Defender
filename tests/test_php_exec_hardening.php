<?php
/**
 * SERV-47 R9: PHP does not run where WordPress never puts it.
 *
 * The December 2026 reinfections ran PHP from wp-content/uploads/ and from
 * image folders inside sites, where WordPress never needs it. One Apache
 * include now denies it there. The risks are all on the failure side: a
 * broken include takes every site on the server down at the next restart, a
 * rule over a folder that does hold PHP breaks a site, and an untested file
 * left in conf.d is loaded by the next unrelated restart. So the file is
 * tested by Apache before it is used, folders with PHP are left alone and
 * listed, and an upgrade does not switch it on.
 *
 * Apache is not run here: its config test and restart are a scripted runner.
 * The 403s and the gate pages are docker's (spec AC26, R6.3).
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = str_replace('\\', '/', $ctx['sandbox']);
require_once $repo . '/backend/lib/PhpExecHardening.php';
Database::get();

// -- defaults: on for a new install, off on upgrade --
t_eq('1', Database::setting('harden_php_exec', ''), 'a new install has the PHP-exec rules on');
t_eq('on', Database::setting('webshell_block', ''), 'and web-shell blocking on');
Database::query("DELETE FROM settings WHERE key IN ('harden_php_exec','webshell_block')");
Database::close();
Database::get();                                   // the same database opened by the new version: an upgrade
t_eq('0', Database::setting('harden_php_exec', ''), 'an upgrade leaves the PHP-exec rules off until the operator turns them on');
t_eq('report', Database::setting('webshell_block', ''), 'and web-shell blocking at report-only (spec open question 2)');

// -- a site --
$wp = $sb . '/home/acct/public_html';
foreach (['/wp-includes', '/wp-admin', '/wp-content/plugins/p', '/wp-content/themes/t', '/wp-content/uploads/2026',
          '/wp-content/cache', '/images/gallery', '/legacy', '/blog/wp-includes', '/wp-content/uploads/sub'] as $d) {
    @mkdir($wp . $d, 0700, true);
}
$inert = "<?php echo 1;\n";
file_put_contents($wp . '/wp-load.php', $inert);
file_put_contents($wp . '/images/gallery/a.jpg', 'x');
file_put_contents($wp . '/legacy/legacy.php', $inert);
file_put_contents($wp . '/blog/wp-config.php', $inert);
file_put_contents($wp . '/wp-content/plugins/p/p.php', $inert);
$other = $sb . '/home/acct/excluded_site';
@mkdir($other . '/wp-content/uploads', 0700, true);
PhpExecHardening::setInstalls([$wp, $other]);
Database::setSetting('harden_php_exclude', $other);

$plan = PhpExecHardening::plan();
$cov = $plan['covered'];
t_ok(isset($cov[$wp . '/wp-content/uploads']), 'wp-content/uploads is covered');
t_ok(isset($cov[$wp . '/images']), 'an images folder with no PHP is covered');
t_ok(isset($cov[$wp . '/wp-content/cache']), 'a wp-content folder other than plugins/themes with no PHP is covered');
t_eq('holds PHP files today', $plan['skipped'][$wp . '/legacy'] ?? '', 'a folder holding PHP today is left alone, with the reason');
t_eq('another WordPress install', $plan['skipped'][$wp . '/blog'] ?? '', 'a WordPress install in a sub-folder is not denied PHP');
foreach (['/wp-content/plugins', '/wp-content/themes', '/wp-admin', '/wp-includes'] as $d) {
    t_ok(!isset($cov[$wp . $d]), "$d is never covered");
}
t_eq('excluded in settings', $plan['skipped'][$other] ?? '', 'an excluded site gets no rules');
t_ok(!isset($cov[$other . '/wp-content/uploads']), 'not even for its uploads');

$body = PhpExecHardening::render($plan);
t_contains($body, '<Directory "' . $wp . '/wp-content/uploads">', 'one Directory block per covered folder');
t_contains($body, 'Require all denied', 'denying');
t_contains($body, '(?:php[0-9]?|phtml|phar)$', 'the PHP extensions of the spec');
t_ok(strpos($body, date('Y')) === false, 'no date in the file, so an unchanged plan is an unchanged file');
t_ok(!PhpExecHardening::safePath('/home/a/public_html/x"y'), 'a folder name with a quote is never written into Apache config');

// -- preview writes nothing --
$conf = $sb . '/conf.d';
@mkdir($conf, 0700, true);
PhpExecHardening::setConfDir($conf);
PhpExecHardening::setServer('apache');
$out = PhpExecHardening::preview();
t_contains($out, $wp . '/legacy  [holds PHP files today]', 'the preview lists what is left out and why');
t_eq(0, count(glob($conf . '/*') ?: []) + count(glob($conf . '/.*.tmp') ?: []), 'and writes nothing');

// -- apply: tested first, then moved into place --
$cmds = [];
$testOk = 0;   // 0 ok, 1 rejected, 127 absent
PhpExecHardening::setRunner(function (string $c) use (&$cmds, &$testOk, $conf) {
    $cmds[] = $c;
    if (strpos($c, ' -t -C ') !== false) {
        $tmp = glob($conf . '/.*.tmp') ?: [];
        if ($testOk === 0 && !$tmp) { return ['out' => 'temp file missing', 'code' => 1]; }
        return $testOk === 127 ? ['out' => 'command not found', 'code' => 127]
             : ($testOk ? ['out' => 'Syntax error on line 2', 'code' => 1] : ['out' => 'Syntax OK', 'code' => 0]);
    }
    return ['out' => '', 'code' => 0];
});
$file = $conf . '/' . PhpExecHardening::FILE;
Database::setSetting('harden_php_exec', '1');

$testOk = 1;
$r = PhpExecHardening::apply(null, true);
t_eq('error', $r['state'], 'a config Apache rejects is not applied');
t_ok(!is_file($file) && !(glob($conf . '/.*.tmp') ?: []), 'and nothing is left in conf.d for the next restart to load');
t_eq(0, count(array_filter($cmds, function ($c) { return strpos($c, 'restart') !== false || strpos($c, 'graceful') !== false; })),
     'Apache is not restarted');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) n FROM security_events WHERE type='harden_php_exec' AND severity='critical'")['n'],
     'a critical event says so');

$testOk = 127; $cmds = [];
$r = PhpExecHardening::apply(null, true);
t_ok($r['state'] === 'error' && !is_file($file), 'when no config test can run, the untested file is never used');

$testOk = 0; $cmds = [];
$r = PhpExecHardening::apply(null, true);
t_eq('applied', $r['state'], 'a config Apache accepts is applied');
t_eq($body, (string) @file_get_contents($file), 'the file in place is the one that was tested and previewed');
t_eq(1, count(array_filter($cmds, function ($c) { return strpos($c, 'graceful') !== false; })), 'with one graceful restart');

$cmds = [];
$r = PhpExecHardening::apply(null, true);
t_eq('unchanged', $r['state'], 'run again with nothing new: unchanged');
t_eq(0, count($cmds), 'no config test and no restart when the content did not change');

file_put_contents($wp . '/images/gallery/new.php', $inert);
$cmds = [];
$r = PhpExecHardening::apply(null, true);
t_eq('applied', $r['state'], 'a folder that gained PHP changes the file');
t_ok(strpos((string) file_get_contents($file), $wp . '/images"') === false, 'and that folder is no longer denied');
t_eq(0, count(array_filter($cmds, function ($c) { return strpos($c, 'graceful') !== false; })),
     'but the automatic restart waits: at most one a day');

$cmds = [];
t_eq('waiting', PhpExecHardening::apply()['state'], 'the scheduler regenerates at most once a day');

// -- off removes the file, and restarts --
Database::setSetting('harden_php_exec', '0');
$cmds = [];
$r = PhpExecHardening::apply();
t_ok($r['state'] === 'removed' && !is_file($file), 'turning it off removes the file');
t_eq(1, count(array_filter($cmds, function ($c) { return strpos($c, 'graceful') !== false; })), 'and restarts Apache gracefully');

// -- not Apache --
Database::setSetting('harden_php_exec', '1');
PhpExecHardening::setServer('LiteSpeed');
$r = PhpExecHardening::apply(null, true);
t_eq('PHP-exec hardening not applied: web server is LiteSpeed', $r['message'], 'on another web server it does nothing and says which');
t_ok(!is_file($file), 'and writes nothing');

// -- structure --
$sch = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_ok((bool) preg_match('#^require_once SG_ROOT \. \'/backend/lib/PhpExecHardening\.php\';#m', $sch), 'the scheduler requires PhpExecHardening at the top of the file');
$cli = (string) file_get_contents($repo . '/backend/cli/serverscrub.php');
t_contains($cli, "case 'harden-php':", 'serverscrub harden-php preview exists');
