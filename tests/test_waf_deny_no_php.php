<?php
/**
 * A request the WAF refuses never reaches PHP through the error page.
 *
 * Production, 4.40.5: rules 30110-30113 refused PEAR's installer ("Access
 * denied with code 403", Engine-Mode ENABLED), yet 40 of 52 WordPress sites
 * answered "301 X-Redirect-By: WordPress" with the attack echoed in Location.
 * cPanel's "ErrorDocument 403 /cpanel-error-pages/403.shtml" is not a file in
 * the site, so WordPress's .htaccess (!-f, !-d -> /index.php) ran index.php as
 * the error page, with the attacker's REQUEST_URI. docker/waf-errordoc.sh
 * reproduced it with real httpd + mod_security2 + php-fpm: 10 of 10 refused
 * requests (our rules and the CRS) ran PHP in On, 8 of 8 in DetectionOnly.
 *
 * The config now (1) turns mod_rewrite off for /cpanel-error-pages/, so no
 * .htaccess can turn cPanel's error page into WordPress, for the CRS's
 * denies as well; (2) marks each of our four denies (setenv) and refuses the
 * error-page request that follows one, so a site's own "ErrorDocument 403
 * /index.php" cannot run PHP for it either.
 *
 * Shakaal on 4.40.6: in Blocking mode the CRS refuses first (949110), our
 * rules never run, nothing is marked, and a site's own "ErrorDocument 403
 * /index.php" still ran PHP: 4 of 8 attack probes and every CRS-only refusal.
 * ModSecurity leaves no trace in the error-page request (only REDIRECT_STATUS,
 * _URL, _QUERY_STRING, _UNIQUE_ID). So (3): an error page for a 403 may only
 * be a static page. Any other error-page request for a 403, directly or after
 * a rewrite, is refused: a refused request has no business running the
 * site's code, whoever refused it. Static 403 pages and cPanel's .shtml show.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$cdir = $ctx['sandbox'] . '/wafconf-ed'; $idir = $ctx['sandbox'] . '/wafinc-ed';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });

foreach (['on', 'detectiononly'] as $mode) {
    t_ok(!empty(WAFInstaller::setMode($mode)['success']), "the mode is set to $mode in the sandbox");
    $c = (string) file_get_contents($cdir . '/serverscrub-waf.conf');
    foreach ([30110, 30111, 30112, 30113] as $id) {
        t_ok(preg_match('/"id:' . $id . ',[^"]*setenv:SG_WAF_DENIED=1[^"]*"/', $c) === 1,
             "$mode: rule $id marks its deny, so the error page that follows can be refused");
    }
    t_ok(preg_match('#<If "-n reqenv\(\'REDIRECT_SG_WAF_DENIED\'\)">\s*Require all denied\s*</If>#', $c) === 1,
         "$mode: the error-page request after one of our denies is refused before any handler, PHP included");
    t_ok(preg_match('#<Location "/cpanel-error-pages/">\s*<IfModule rewrite_module>\s*RewriteEngine Off\s*</IfModule>\s*</Location>#', $c) === 1,
         "$mode: no .htaccess can rewrite cPanel's error page into WordPress, for the CRS's denies too");
    // Outside the security2 block: the guard holds even when the module is absent from a reload.
    $sec = strpos($c, '<IfModule security2_module>'); $end = strpos($c, "\n</IfModule>", (int) $sec);   // the block's own end, at column 0
    $loc = strpos($c, '<Location "/cpanel-error-pages/">');
    t_ok($loc !== false && ($loc < $sec || $loc > $end), "$mode: the error-page guard is not inside the ModSecurity block");
    $ifx = "<If \"(reqenv('REDIRECT_STATUS') == '403' || reqenv('REDIRECT_REDIRECT_STATUS') == '403') && %{REQUEST_URI} !~ m#\\.(?:s?html?|txt)\$#\">";
    t_ok((bool) preg_match('#' . preg_quote($ifx, '#') . '\s*Require all denied\s*</If>#', $c),
         "$mode: an error page for any 403, including one the CRS refused first, may only be a static page");
    t_ok(strpos($c, 'SecRuleUpdateActionById') === false,
         "$mode: no CRS rule is edited by id; where the CRS is not loaded Apache would not start");
}

$sh = (string) file_get_contents($ctx['repo'] . '/docker/waf-errordoc.sh');
t_contains($sh, 'ErrorDocument 403 /missing-403.html', 'the real-module check covers a static error page rewritten into WordPress');
t_contains($sh, 'CRS refuses first', 'and the CRS refusing before our rules on a site with its own error page');
t_contains($sh, 'set -euo pipefail', 'the real-module check cannot abort silently');
t_contains($sh, 'ErrorDocument 403 /cpanel-error-pages/403.shtml', "it reproduces cPanel's error document");
t_contains($sh, 'RewriteRule . /index.php [L]', "and WordPress's own .htaccess");
t_contains($sh, 'PHP ran', 'and fails on PHP running, not only on the status');
