<?php
/**
 * Shakaal 4.42.1 #84 (blocker): every POST to a WordPress pretty-permalink URL
 * got 403 in Blocking AND Watching mode -- contact forms posting to their own
 * page, WooCommerce add-to-cart on /product/x/, Gutenberg saves to
 * /wp-json/... -- while 4.42.0 passed them.
 *
 * 4.42.1 added fourteen deny rules whose FIRST chain link carried
 * setenv:SG_WAF_DENIED=1, and whose first link matches ordinary traffic:
 * "REQBODY_PROCESSOR is URLENCODED" (30140), "TX:SG_OWN is 1" (30105...),
 * a multipart body (30103). ModSecurity 2 runs a link's setenv as soon as
 * that link matches, chain complete or not. WordPress's .htaccess then
 * rewrote the request to index.php, the internal redirect saw
 * REDIRECT_SG_WAF_DENIED, and the error-page guard
 * (<If "-n reqenv('REDIRECT_SG_WAF_DENIED')"> Require all denied) refused it.
 * That guard is plain Apache, so the WAF mode did not matter.
 *
 * The rule now: the mark goes on the LAST link only (it is set only when the
 * whole chain matched), and only in Blocking -- in Watching nothing is
 * refused, so nothing may mark a request as refused. The rules that force
 * blocking in every mode (PEAR, ctl:ruleEngine=On) keep their mark.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$cdir = $ctx['sandbox'] . '/wafconf-mk'; $idir = $ctx['sandbox'] . '/wafinc-mk';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });

/** Every rule of the config as its list of links (one link = its SecRule/SecAction line plus a continuation). */
function mk_rules(string $c): array {
    $links = []; $cur = '';
    foreach (explode("\n", $c) as $l) {
        if (preg_match('/^\s*Sec(?:Rule|Action)\b/', $l)) { if ($cur !== '') { $links[] = $cur; } $cur = $l; continue; }
        if ($cur !== '' && substr(rtrim($cur), -1) === '\\') { $cur .= "\n" . $l; continue; }
        if ($cur !== '') { $links[] = $cur; $cur = ''; }
    }
    if ($cur !== '') { $links[] = $cur; }
    $rules = []; $open = false;
    foreach ($links as $k) {
        if ($open) { $rules[count($rules) - 1][] = $k; } else { $rules[] = [$k]; }
        $open = (bool) preg_match('/[",]chain[",]/', $k);
    }
    return $rules;
}

foreach (['on' => true, 'detectiononly' => false] as $mode => $blocking) {
    t_ok(!empty(WAFInstaller::setMode($mode)['success']), "the mode is set to $mode in the sandbox");
    $c = (string) file_get_contents($cdir . '/serverscrub-waf.conf');
    $chains = 0; $marked = 0;
    foreach (mk_rules($c) as $r) {
        $all = implode("\n", $r);
        if (strpos($all, 'SG_WAF_DENIED=1') === false && !preg_match('/\bdeny\b/', $r[0])) { continue; }
        preg_match('/id:(\d+)/', $r[0], $m); $id = $m[1] ?? '?';
        $forced = strpos($all, 'ctl:ruleEngine=On') !== false;
        if (count($r) > 1) {
            $chains++;
            t_ok(strpos($r[0], 'SG_WAF_DENIED') === false && (count($r) < 3 || strpos(implode('', array_slice($r, 1, -1)), 'SG_WAF_DENIED') === false),
                 "$mode: rule $id does not mark the request before its last link -- a first link like 'the body is a form' marked every form post, and WordPress's rewrite turned that into a 403");
        }
        $last = $r[count($r) - 1];
        if ($forced) {
            t_ok(strpos($all, 'setenv:SG_WAF_DENIED=1') !== false, "$mode: rule $id refuses in every mode, so it still marks its deny for the error-page guard");
        } elseif ($blocking && preg_match('/\bdeny\b/', $r[0])) {
            $marked++;
            t_ok(substr_count($all, 'setenv:SG_WAF_DENIED=1') === 1 && strpos($last, 'setenv:SG_WAF_DENIED=1') !== false,
                 "on: rule $id marks its deny once, in the link that completes it, so the error page after a real refusal still cannot run PHP");
        } else {
            t_ok(strpos($all, 'SG_WAF_DENIED') === false,
                 "detectiononly: rule $id leaves no mark -- in Watching a match is logged, and a mark would have Apache refuse the rewritten request anyway");
        }
    }
    t_ok($chains >= 14, "$mode: the check saw the chained deny rules ($chains), not an empty parse");
    if ($blocking) { t_ok($marked >= 15, "on: the check saw the marking deny rules ($marked)"); }
}
