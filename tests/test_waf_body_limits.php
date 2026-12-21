<?php
/*
 * The WAF's request-body limits, and getting a change to them onto servers.
 *
 * 4.37.0 wrote SecRequestBodyNoFilesLimit 131072 with LimitAction Reject.
 * Elementor and Gutenberg save a page as one form/JSON body, so on
 * usefulblogs.com every save of a page past 128 KB came back as
 * "Server Error 413" -- and raising ModSecurity's limits in cPanel's own
 * modsec2.user.conf changed nothing, because our include is loaded later
 * and wins.
 */
require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

$cdir = $sandbox . '/wafconf-limits';
$idir = $sandbox . '/wafinc-limits';
@mkdir($cdir, 0700, true);
@mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(fn(string $cmd) => ['out' => 'Syntax OK', 'code' => 0]);

$set = WAFInstaller::setMode('on');
t_ok(!empty($set['success']), 'the config is written against the sandbox');
$conf = (string) @file_get_contents($cdir . '/serverscrub-waf.conf');

$limit = function (string $directive) use ($conf): ?int {
    return preg_match('/^\s*' . $directive . '\s+(\d+)\s*$/m', $conf, $m) ? (int) $m[1] : null;
};

$nofiles = $limit('SecRequestBodyNoFilesLimit');
/* SERV-148 changed HOW a large save gets through, not whether: form/JSON
 * bodies are no longer inspected to 10 MB (a 455 KB one held a CPU 15-26 s
 * without PCRE JIT). They are inspected to the 30101 cap and delivered
 * whole (ProcessPartial), so the no-files limit only bounds multipart text
 * and is no longer the thing that keeps a save from a 413. The assertion
 * checks that guarantee rather than the old number. */
$partial = (bool) preg_match('/^\s*SecRequestBodyLimitAction\s+ProcessPartial\s*$/m', $conf);
$bodyCap = preg_match('/id:30101,phase:1,pass,nolog,ctl:requestBodyLimit=(\d+)/', $conf, $bm) ? (int) $bm[1] : null;
t_ok(($nofiles !== null && $nofiles >= 10 * 1024 * 1024)
     || ($partial && $bodyCap !== null && $nofiles !== null && $bodyCap <= $nofiles),
     'a page-builder save of up to 10 MB is not rejected -- 128 KB was the 413 on '
   . 'usefulblogs.com (no-files ' . var_export($nofiles, true) . ', partial cap '
   . var_export($bodyCap, true) . ')');

$total = $limit('SecRequestBodyLimit');
t_ok($total !== null && $total >= 128 * 1024 * 1024,
     'uploads are allowed up to ea-nginx\'s own 128 MB default, so the WAF is never '
   . 'the tighter layer (got ' . var_export($total, true) . ')');
t_ok($total !== null && $nofiles !== null && $nofiles <= $total,
     'and the no-files limit does not exceed the total -- ModSecurity refuses to start '
   . 'when it does');

$mem = $limit('SecRequestBodyInMemoryLimit');
t_ok($mem !== null && $mem <= 1024 * 1024,
     'memory stays bounded: bodies past the in-memory limit spool to disk');

/* The config is generated, not shipped, so a limit change in a release
 * reaches no server unless the update re-renders it. And it must be the NEW
 * code that does so: an update runs the installed (old) update.sh, which only
 * re-execs a copy of itself, but calls the freshly installed
 * install.sh --register-only. 4.37.1 put the step in update.sh, where it
 * would only have run one release later. */
$inst = t_shell($repo . '/install.sh');
$upd  = t_shell($repo . '/update.sh');
t_contains($inst, 'WAFInstaller::reapplyConfig()',
           'install.sh re-renders the WAF config, so new limits reach servers that '
         . 'already have the WAF set up on the update that ships them');
t_ok((bool) preg_match('/if \$REGISTER_ONLY && \[\[ -f \/etc\/serverscrub\/waf\/serverscrub-waf\.conf \]\]/', $inst),
     'only on --register-only (the update path) and only where a WAF config exists -- '
   . 'a fresh install has no database or WAF yet');
t_ok(strpos($inst, "<<'WAFEOF'") !== false,
     'the PHP is in a QUOTED heredoc, so bash cannot expand its $variables to nothing');
t_ok(strpos($upd, 'reapplyConfig') === false,
     'and update.sh does not do it as well -- that would reload Apache twice per update');
t_ok(strpos($inst . $upd, 'setMode(WAFInstaller::currentMode())') === false,
     'through reapplyConfig(), not currentMode() fed back into setMode()');
t_ok(strpos($upd, 'install.sh" --register-only') !== false,
     'update.sh still calls install.sh --register-only, which is what makes this run');

/* Shakaal 4.42.1 #75 (blocker): rule 30100 switched body inspection off for
 * any non-multipart body over 64 KB to admin-ajax.php, post.php or
 * /wp-json/wp/v2/ that carried a cookie NAMED wordpress_logged_in_*. Anyone
 * can send that name: a 70 KB padded SQL injection got 403 without it and
 * 200 with "Cookie: wordpress_logged_in_x=1", from 4.37.2 to 4.42.0. Its
 * reason -- the CRS is quadratic on large editor bodies -- went with #73/#74
 * (past 16 KB the CRS attack rules stand down). The assertions that pinned
 * the exact 30100 chain here were reversed with that finding. */
$c = str_replace("\r\n", "\n", $conf);
t_ok(strpos($c, 'id:30100') === false, 'rule 30100, the cookie-name bypass, is gone');
t_ok(strpos($c, 'requestBodyAccess=Off') === false,
     'NO rule switches body inspection off -- whatever the request claims about itself');
t_ok(!preg_match('/REQUEST_COOKIES(?:_NAMES)?[^\n]*"@rx \^?wordpress_logged_in/', $c),
     'and no rule decides anything from a WordPress login cookie, which ModSecurity cannot verify');
