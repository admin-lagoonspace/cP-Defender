<?php
/**
 * 4.42.2, Shakaal's 4.42.1 minors on rule 30155 (a form body over 2 MB is
 * refused before ModSecurity splits it, outside the three WordPress editor
 * screens):
 *
 * (a) Genuine posts that large exist elsewhere -- an ACF options page
 *     (3.2 MB), options.php custom CSS (3.6 MB), a WHMCS-style admin
 *     template (3.7 MB), a Beaver Builder save to ?fl_builder (6 MB) -- and
 *     got 413 with no way out: a site-and-path exclusion is a phase-1 ctl
 *     rule written after every rule, so it came after 30155 had refused.
 *     Now a narrowed exclusion of 30155 is written before it.
 * (b) The same body sent chunked has no Content-Length: 10 MB of "a=&" cost
 *     2.2 s of CPU in Watching. Now such a body is read only to 2 MB (30157)
 *     and one that reached it is refused (30156); the exclusion covers both.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$cdir = $ctx['sandbox'] . '/wafconf-lf'; $idir = $ctx['sandbox'] . '/wafinc-lf';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir);
WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });
foreach (WAFExclusions::all() as $r) { WAFExclusions::remove((int) $r['id']); }
$read = function () use ($cdir): string { return str_replace("\r\n", "\n", (string) file_get_contents($cdir . '/serverscrub-waf.conf')); };
$blockOf = function (string $c, string $id): string {
    $b = substr($c, (int) strpos($c, "id:$id,")); return substr($b, 0, (int) strpos($b, "\n    SecRule"));
};

t_ok(!empty(WAFExclusions::add('30155', 'acf.example', '/wp-admin/admin.php?page=acf-options', 'ACF options')['success']), 'a site-and-path exclusion of 30155 is accepted');
t_ok(!empty(WAFExclusions::add('30155', '', '/?fl_builder', 'Beaver Builder')['success']), 'and a path-only one');
t_ok(!empty(WAFInstaller::setMode('on')['success']), 'the config is written with them');
$c = $read();
$p155 = (int) strpos($c, 'id:30155,');
foreach (['acf.example', '/?fl_builder'] as $what) {
    $at = strpos($c, $what);
    t_ok($at !== false && $at < $p155, "the exclusion for $what is written BEFORE 30155 -- after it, it came too late and the post was refused anyway");
}
$early = substr($c, 0, $p155);
t_ok(substr_count($early, 'ctl:ruleRemoveById=30155,ctl:ruleRemoveById=30156,ctl:ruleRemoveById=30157') === 2,
     'each removes 30155 and its chunked twins 30156/30157, nothing else');
t_ok(preg_match('/"id:\d+,phase:1,pass,nolog,chain"\n\s+SecRule REQUEST_URI "@beginsWith \/wp-admin\/admin\.php\?page=acf-options"/', $early) === 1,
     'narrowed to that site and path, in phase 1');
t_eq(2, substr_count($c, 'ctl:ruleRemoveById=30155'), 'and is written once, not again among the other exclusions');

foreach (WAFExclusions::all() as $r) { WAFExclusions::remove((int) $r['id']); }
WAFExclusions::add('30155', '', '', 'server-wide');
WAFInstaller::setMode('on');
$c = $read();
$rm = strpos($c, 'SecRuleRemoveById 30155');
t_ok($rm !== false && $rm > (int) strpos($c, 'id:30155,') && strpos($c, 'SecRuleRemoveById 30157') !== false && strpos($c, 'SecRuleRemoveById 30156') !== false,
     'a server-wide exclusion stays after the rule (SecRuleRemoveById removes what is already defined) and takes the twins along');
foreach (WAFExclusions::all() as $r) { WAFExclusions::remove((int) $r['id']); }
WAFExclusions::add('941100', 'x.example', '/a', 'unrelated');
WAFInstaller::setMode('on');
$c = $read();
t_ok(strpos($c, 'x.example') > strpos($c, 'id:30155,'), 'other narrowed exclusions are written where they always were');
foreach (WAFExclusions::all() as $r) { WAFExclusions::remove((int) $r['id']); }

// (b) chunked
WAFInstaller::setMode('on');
$c = $read();
$b157 = $blockOf($c, '30157');
t_ok(strpos($b157, 'id:30157,phase:1,') !== false && strpos($b157, 'SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "chain"') !== false
     && strpos($b157, 'ctl:requestBodyLimit=2097152') !== false && strpos($b157, 'setvar:tx.sg_chunk_cap=1') !== false,
     'a chunked form body (no Content-Length) outside the editors is read only to 2 MB');
t_ok(preg_match('/SecRule REQUEST_HEADERS:Transfer-Encoding "@contains chunked" \\\\\n\s+"id:30157,phase:1,pass,nolog,t:none,t:lowercase,chain"/', $c) === 1, 'whatever case Transfer-Encoding is sent in');
$ed155 = preg_match('/SecRule REQUEST_URI_RAW "!@rx ([^"]+)"/', $blockOf($c, '30155'), $m1) ? $m1[1] : 'a';
$ed157 = preg_match('/SecRule REQUEST_URI_RAW "!@rx ([^"]+)"/', $b157, $m2) ? $m2[1] : 'b';
t_eq($ed155, $ed157, 'the editor screens it spares are exactly 30155\'s');
$b156 = $blockOf($c, '30156');
t_ok(strpos($b156, 'id:30156,phase:2,deny,status:413,') !== false && strpos($b156, 'SecRule REQUEST_BODY_LENGTH "@ge 2097152" "t:none,setenv:SG_WAF_DENIED=1"') !== false,
     'one that reached 2 MB is refused, marked on the completing link (#84)');
t_ok((int) strpos($c, 'id:30156,') < (int) strpos($c, 'id:30140,'), 'before the flood rules, so nothing else reads the cut body first');
WAFInstaller::setMode('detectiononly');
$d = $read();
t_ok(strpos($blockOf($d, '30156'), 'SG_WAF_DENIED') === false, 'in Watching it is logged, never marked as refused');

// The panel's override (WAF > Large form posts).
t_ok(empty(WAFExclusions::addLargeFormSite('', '/wp-admin/options.php')['success']),
     'the panel cannot excuse every site at once: a site is required');
t_ok(!empty(WAFExclusions::addLargeFormSite('Shop.Example.com', '/wp-admin/options.php', 'custom CSS')['success']), 'a site and path are accepted');
t_ok(empty(WAFExclusions::addLargeFormSite('shop.example.com', '/x" "id:1,phase:1,allow')['success']), 'a path that would write a directive is refused');
$sites = WAFExclusions::largeFormSites();
t_eq(1, count($sites), 'one override listed');
t_eq('shop.example.com', $sites[0]['domain'] ?? '', 'the site, lower-cased as Host is matched');
WAFExclusions::add('941100', 'shop.example.com', '', 'unrelated');
$other = 0; foreach (WAFExclusions::all() as $r) { if ($r['rule_id'] === '941100') { $other = (int) $r['id']; } }
t_ok(empty(WAFExclusions::removeLargeFormSite($other)['success']), 'the panel\'s remove cannot delete an unrelated exclusion by id');
t_eq(1, count(WAFExclusions::largeFormSites()), 'only 30155 site overrides are listed');
t_ok(!empty(WAFExclusions::removeLargeFormSite($sites[0]['id'])['success']), 'and its own is removed');
foreach (WAFExclusions::all() as $r) { WAFExclusions::remove((int) $r['id']); }

$api = (string) file_get_contents(__DIR__ . '/../backend/api/index.php');
$i = strpos($api, "if (\$action === 'large-forms')");
$route = $i === false ? '' : substr($api, $i, (int) strpos($api, "\n    // Scanner blocking", $i) - $i);
t_ok(strpos($route, "Auth::requireRole('admin', \$user)") !== false && strpos($route, 'WAFInstaller::reapplyConfig()') !== false,
     'the API change needs an admin and rewrites the WAF config, so the override is in force, not just saved');
$js = (string) file_get_contents(__DIR__ . '/../frontend/js/app.js');
$fill = t_fn_body($js, 'fillLargeForms', 'js');
t_ok(strpos($fill, "esc(x.domain)") !== false && strpos($fill, 'removeLargeFormSite(\' + Number(x.id) + \')') !== false,
     'the panel escapes what it lists and puts only a number into onclick');
t_ok(strpos(t_fn_body($js, 'loadWAF', 'js'), 'loadLargeForms()') !== false, 'the card loads with the WAF page');
