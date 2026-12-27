<?php
/**
 * SERV-137 req. 1 and 3: on cPanel nothing changes.
 *
 * Nine callers read /var/cpanel/users and /var/cpanel/userdata themselves.
 * Moving them onto SiteInventory must not change one answer on a cPanel
 * server, the only kind in production. tests/golden/site_inventory_callers.json
 * holds what each caller returned before (4.41.3, bafeaaa) for the fixture in
 * tests/golden/site_inventory_callers.php; this asks the same callers now.
 *
 * One intentional difference: the noscan marker's account roots used to
 * include the documentroot of cPanel's *.cache copies of userdata files
 * (here "/nowhere"). Those are cPanel's stale caches, not sites; on a real
 * server they name the same document root as the domain file, so the set is
 * the same there.
 *
 * And req. 3: no code outside SiteInventory names cPanel's files.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once __DIR__ . '/golden/site_inventory_callers.php';

if (DIRECTORY_SEPARATOR === '/') {
    $sb = $ctx['sandbox'] . '/g137';
    sg137_fixture($sb);
    $now = sg137_answers($repo, $sb);
    $was = json_decode((string) file_get_contents(__DIR__ . '/golden/site_inventory_callers.json'), true);
    $was['noscan_roots'] = array_values(array_diff($was['noscan_roots'], ['/nowhere']));
    foreach ($was as $k => $v) {
        t_eq($v, array_key_exists($k, $now) ? $now[$k] : 'missing', "cPanel: $k is what it was before SERV-137");
    }
} else {
    echo "NOTE the golden comparison needs Linux paths: run on testlinux or in docker\n";
}

// req. 3: one place knows where cPanel keeps these files.
$hits = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($repo . '/backend', FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    $p = str_replace('\\', '/', (string) $f);
    if (!preg_match('/\.(?:php|py|sh)$/', $p) || substr($p, -18) === '/SiteInventory.php') { continue; }
    $src = (string) file_get_contents($p);
    if (preg_match('#/var/cpanel/user(?:data|s)\b#', $src)) { $hits[] = substr($p, strlen(str_replace('\\', '/', $repo)) + 1); }
}
t_eq([], $hits, 'no file but SiteInventory names /var/cpanel/users or /var/cpanel/userdata');

// req. 4: the panel lists the sites and what could not be resolved.
$js = t_js($repo . '/frontend/js/app.js');
$fn = t_fn_body($js, 'loadSiteInventory');
t_contains($fn, "API.sites()", 'the settings page asks for the site list');
t_contains($fn, "unresolved: '", 'and shows each unresolved entry with its reason');
t_contains($fn, 'Sites unknown', 'and says "sites unknown" when there is no web server configuration');
t_ok(substr_count($fn, 'esc(') >= 8, 'every name and path from a config file is escaped');
$api = (string) file_get_contents($repo . '/backend/api/index.php');
t_contains(t_fn_body($api, 'routeSites', 'php'), "Auth::requireRole('admin'", 'the list is for the administrator only');
