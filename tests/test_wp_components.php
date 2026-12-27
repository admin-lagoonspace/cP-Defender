<?php
/**
 * Outdated WordPress plugins and themes (SERV-123).
 *
 * WHAT WENT WRONG. "Outdated applications" compared WordPress core with a
 * minimum version and nothing else, so the panel could show 0 while every
 * plugin on a site was years old. Old plugins are how attackers get in; on
 * 13 December it was wp2shell on an old WordPress, and the server's plugin
 * list was never looked at.
 *
 * wordpress.org is replaced by a stub transport here; the budget counter
 * (CoreIntegrity::spend) and the one-request-a-second pace are the real ones,
 * which is why this file takes about a minute.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPComponents.php';

$tmp = SG_ROOT . '/sites';
@mkdir($tmp, 0700, true);

// ── Stub wordpress.org ──────────────────────────────────────────────────────
// slug => latest version | 'closed' | 'missing'
$org = ['plugin' => [], 'theme' => []];
$down = false; $garbageFor = null;
$calls = ['batch' => 0, 'info' => 0, 'asked' => []];
WPComponents::setTransport(function (string $url, ?array $post) use (&$org, &$down, &$garbageFor, &$calls) {
    if ($down) return ['body' => null, 'code' => 0, 'error' => 'not reachable'];
    if ($post !== null) {
        $calls['batch']++;
        $kind = strpos($url, '/plugins/') !== false ? 'plugin' : 'theme';
        if ($garbageFor === $kind) return ['body' => '<html>502 Bad Gateway</html>', 'code' => 200, 'error' => ''];
        $out = ['no_update' => []];
        $out[$kind . 's'] = [];
        if ($kind === 'plugin') {
            $req = json_decode($post['plugins'], true)['plugins'];
            foreach ($req as $file => $v) {
                $slug = preg_replace('/\.php$/', '', explode('/', $file)[0]);
                $calls['asked'][] = $slug;
                $l = $org['plugin'][$slug] ?? 'missing';
                if ($l === 'missing' || $l === 'closed') continue;
                $sec = version_compare($v['Version'], $l, '<') ? 'plugins' : 'no_update';
                $out[$sec][$file] = ['slug' => $slug, 'new_version' => $l];
            }
        } else {
            foreach (json_decode($post['themes'], true)['themes'] as $slug => $v) {
                $calls['asked'][] = $slug;
                $l = $org['theme'][$slug] ?? 'missing';
                if ($l === 'missing' || $l === 'closed') continue;
                $sec = version_compare($v['Version'], $l, '<') ? 'themes' : 'no_update';
                $out[$sec][$slug] = ['theme' => $slug, 'new_version' => $l];
            }
        }
        return ['body' => json_encode($out), 'code' => 200, 'error' => ''];
    }
    $calls['info']++;
    $kind = strpos($url, '/plugins/') !== false ? 'plugin' : 'theme';
    $slug = urldecode(preg_replace('/.*request%5Bslug%5D=/', '', $url));
    $l = $org[$kind][$slug] ?? 'missing';
    if ($l === 'closed') return ['body' => json_encode(['error' => 'closed', 'slug' => $slug, 'closed' => true]), 'code' => 404, 'error' => 'HTTP 404'];
    if ($l === 'missing') return ['body' => json_encode(['error' => 'Plugin not found.']), 'code' => 404, 'error' => 'HTTP 404'];
    return ['body' => json_encode(['slug' => $slug, 'version' => $l]), 'code' => 200, 'error' => ''];
});

$plugin = function (string $root, string $slug, ?string $version, bool $header = true) {
    @mkdir("$root/wp-content/plugins/$slug", 0755, true);
    file_put_contents("$root/wp-content/plugins/$slug/$slug.php",
        $header ? "<?php\n/*\n * Plugin Name: " . ucfirst($slug) . "\n" . ($version ? " * Version: $version\n" : '') . " */\n" : "<?php\n// helper\n");
};
$theme = function (string $root, string $slug, string $version) {
    @mkdir("$root/wp-content/themes/$slug", 0755, true);
    file_put_contents("$root/wp-content/themes/$slug/style.css", "/*\nTheme Name: " . ucfirst($slug) . "\nVersion: $version\n*/\n");
};
$site = function (string $name) use ($tmp) {
    $r = "$tmp/$name";
    @mkdir("$r/wp-content/plugins", 0755, true);
    @mkdir("$r/wp-content/themes", 0755, true);
    return $r;
};
$state = function (string $root, string $slug, string $kind = 'plugin') {
    $r = Database::fetchOne('SELECT * FROM wp_components WHERE install_path = ? AND slug = ? AND kind = ?', [$root, $slug, $kind]);
    return $r ? $r['state'] : null;
};
$hashTree = function (string $dir) {
    $h = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) $h[(string) $f] = md5_file((string) $f) . filemtime((string) $f);
    ksort($h);
    return $h;
};

// ── AC1: the five states ────────────────────────────────────────────────────
$A = $site('alpha');
$plugin($A, 'elementor', '3.0.0');
$plugin($A, 'woocommerce', '11.3.2');
$plugin($A, 'acme-pro', '2.1');            // premium: not on wordpress.org
$plugin($A, 'old-closed', '1.0');          // closed on wordpress.org
$plugin($A, 'helpers', null, false);       // no header
$plugin($A, 'noversion', null);            // header, no Version:
file_put_contents("$A/wp-content/plugins/hello.php", "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.6\n*/\n");
$theme($A, 'twentytwentyfour', '1.2');
@mkdir("$A/wp-content/mu-plugins", 0755, true);
file_put_contents("$A/wp-content/mu-plugins/host-cache.php", "<?php\n");
file_put_contents("$A/wp-content/object-cache.php", "<?php\n");
$org['plugin'] = ['elementor' => '3.34.0', 'woocommerce' => '11.3.2', 'old-closed' => 'closed', 'hello' => '1.7.2', 'noversion' => '2.0'];
$org['theme'] = ['twentytwentyfour' => '1.3'];
$before = $hashTree("$A/wp-content");

$now = 1767000000;
$r = WPComponents::run([['install_path' => $A, 'cpanel_user' => 'acct1']], $now);
t_eq(1, $r['read'], 'the install is read');
t_eq('outdated', $state($A, 'elementor'), 'AC1: an old Elementor is outdated');
$row = Database::fetchOne("SELECT * FROM wp_components WHERE install_path = ? AND slug = 'elementor'", [$A]);
t_eq(['3.0.0', '3.34.0'], [$row['version'], $row['latest']], 'AC1: with the installed and the latest version shown');
t_eq('current', $state($A, 'woocommerce'), 'AC1: a current WooCommerce is current');
t_eq('not_listed', $state($A, 'acme-pro'), 'AC1: a premium plugin is "not on wordpress.org", never "current"');
t_eq('closed', $state($A, 'old-closed'), 'AC1: a closed slug is closed on wordpress.org');
t_eq('outdated', $state($A, 'twentytwentyfour', 'theme'), 'AC1: a theme one version behind is outdated');
t_eq('outdated', $state($A, 'hello'), 'a single-file plugin is read and checked too');
t_eq('unknown', $state($A, 'helpers'), 'a plugin folder with no header is unknown');
t_eq('unknown', $state($A, 'noversion'), 'a plugin with no Version header is unknown, not outdated');
t_eq('not_checked', $state($A, 'host-cache.php', 'mu-plugin'), 'must-use plugins are listed as not checked');
t_eq('not_checked', $state($A, 'object-cache.php', 'dropin'), 'drop-ins are listed as not checked');
t_eq(2, $calls['batch'], 'one batched request per kind');
t_eq(2, $calls['info'], 'the two slugs absent from the answer are looked up once each');

// ── AC7: nothing changed on disk ────────────────────────────────────────────
t_eq($before, $hashTree("$A/wp-content"), 'AC7: report only: no file in wp-content changed');

// ── AC2: dashboard ──────────────────────────────────────────────────────────
new CMSGuard();
Database::query("DELETE FROM cms_installs");
Database::insert('cms_installs', ['cms_type' => 'wordpress', 'version' => '6.9', 'install_path' => $A, 'outdated' => 0]);
Database::insert('cms_installs', ['cms_type' => 'wordpress', 'version' => '5.0', 'install_path' => "$tmp/oldcore", 'outdated' => 1]);
Database::insert('cms_installs', ['cms_type' => 'wordpress', 'version' => '6.9', 'install_path' => "$tmp/clean", 'outdated' => 0]);
t_eq(2, WPComponents::sitesOutdated(), 'AC2: a site with current core but an outdated plugin is counted, beside the outdated-core site');
$api = (string) file_get_contents($repo . '/backend/api/index.php');
// 4.42.1 (H3): a count never checked is null ("Not checked yet"), not 0 -- so the value is guarded.
t_contains($api, 'try { $outdated = WPComponents::sitesOutdated(); }', 'AC2: the dashboard counts sites through WPComponents');
t_contains($api, '\'Outdated applications (sites: core, plugins or themes)\', \'value\' => $outdated', 'AC2: the dashboard label names both');
t_contains($api, "'checked_at' => (int) Database::setting('components_last_run'", 'the dashboard count says when it was checked');

// ── AC3: wordpress.org down ─────────────────────────────────────────────────
$B = $site('bravo');
$plugin($B, 'brand-new', '1.0');
$down = true;
$now += 2 * 86400;
$r = WPComponents::run([['install_path' => $A], ['install_path' => $B]], $now);
t_eq('outdated', $state($A, 'elementor'), 'AC3: wordpress.org down: the previous result stays');
$row = Database::fetchOne("SELECT checked_at FROM wp_components WHERE install_path = ? AND slug = 'elementor'", [$A]);
t_eq($now - 2 * 86400, (int) $row['checked_at'], 'AC3: with the date it was last checked');
t_eq('unknown', $state($B, 'brand-new'), 'AC3: a new site is unknown, never current');
t_ok($r['net_error'] !== '', 'AC3: the run says wordpress.org gave no answer');
t_eq(1, $r['requests'], 'AC3: an unreachable wordpress.org is asked once, not once per batch (the 60 s bound)');
$down = false;

// ── AC4: garbage for one batch ──────────────────────────────────────────────
$C = $site('charlie');
$plugin($C, 'contact-form-7', '5.0');
$theme($C, 'astra', '4.0');
$org['plugin']['contact-form-7'] = '6.1'; $org['theme']['astra'] = '4.9';
$garbageFor = 'theme';
$now += 2 * 86400;
WPComponents::run([['install_path' => $C]], $now);
t_eq('outdated', $state($C, 'contact-form-7'), 'AC4: the plugin batch still answers');
t_eq('unknown', $state($C, 'astra', 'theme'), 'AC4: only the slugs of the garbled batch are unknown');
$garbageFor = null;

// ── Removed installs and components ─────────────────────────────────────────
WPComponents::run([['install_path' => $C]], $now + 10);
t_eq(0, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM wp_components WHERE install_path IN (?, ?)', [$A, $B])['n'],
     'rows of installs no longer on record are deleted on the next run');

// ── AC8: N installs found, 0 read ───────────────────────────────────────────
$r = WPComponents::run([['install_path' => "$tmp/gone1"], ['install_path' => "$tmp/gone2"], ['install_path' => "$tmp/gone3"]], $now + 20);
t_contains((string) $r['error'], 'found 3 WordPress install(s) and none could be read', 'AC8: 3 found and 0 read is an error');
t_contains((string) (WPComponents::summary()['last']['error'] ?? ''), 'none could be read', 'AC8: and the panel is given the error, not "all current"');
$js = t_fn_body((string) file_get_contents($repo . '/frontend/js/app.js'), 'loadComponents');
t_contains($js, 'last.error', 'AC8: the panel shows it');

// ── AC6: an unreadable plugin folder ────────────────────────────────────────
if (DIRECTORY_SEPARATOR === '/' && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    $D = $site('delta');
    $plugin($D, 'locked', '1.0');
    $plugin($D, 'fine', '1.0');
    $org['plugin']['fine'] = '1.0';
    chmod("$D/wp-content/plugins/locked", 0000);
    WPComponents::run([['install_path' => $D]], $now + 30);
    chmod("$D/wp-content/plugins/locked", 0755);
    $row = Database::fetchOne("SELECT * FROM wp_components WHERE install_path = ? AND slug = 'locked'", [$D]);
    t_eq(['unknown', 'folder not readable'], [$row['state'] ?? null, $row['reason'] ?? null], 'AC6: an unreadable plugin folder is unknown, with the reason');
    t_eq('current', $state($D, 'fine'), 'AC6: and the run continues');
} else {
    echo "SKIP AC6: needs a non-root POSIX run (Docker)\n";
}

// ── Single lookups capped at 20 ─────────────────────────────────────────────
$E = $site('echo');
for ($i = 1; $i <= 25; $i++) $plugin($E, "custom-$i", '1.0');
$calls['info'] = 0;
$r = WPComponents::run([['install_path' => $E]], $now + 40);
t_eq(20, $calls['info'], 'at most 20 single lookups a run');
t_eq(5, $r['waiting'], 'the rest wait, and the run says how many');

// ── AC5: 2,500 unique slugs ─────────────────────────────────────────────────
$roots = [];
for ($s = 0; $s < 5; $s++) {
    $root = $site("bulk$s");
    for ($i = 0; $i < 500; $i++) {
        $slug = sprintf('bulk-%04d', $s * 500 + $i);
        $plugin($root, $slug, '1.0');
        $org['plugin'][$slug] = '1.0';
    }
    $roots[] = ['install_path' => $root];
}
Database::query("DELETE FROM wp_component_latest WHERE slug LIKE 'bulk-%'");
$day0 = (int) Database::setting('core_http_count', '0');
$calls['batch'] = 0; $calls['info'] = 0; $calls['asked'] = [];
$t = microtime(true);
$r = WPComponents::run($roots, $now + 86400 * 10);
$el = microtime(true) - $t;
t_eq(10, $calls['batch'], 'AC5: exactly 10 batched requests on day 1');
t_eq(0, $calls['info'], 'AC5: no single lookups when every slug is known');
t_eq(1500, $r['waiting'], 'AC5: 1,500 slugs wait for later days');
t_eq($day0 + 10, (int) Database::setting('core_http_count', '0'), 'AC5: the shared wordpress.org budget counter is spent');
t_ok($el >= 9.0, 'AC5: one request a second (10 requests took ' . round($el, 1) . 's)');
$day1 = $calls['asked'];
$calls['asked'] = [];
WPComponents::run($roots, $now + 86400 * 10 + 3600);
t_eq(0, count(array_intersect($day1, $calls['asked'])), 'AC5: the next run asks for the slugs never checked, not the fresh ones');
$calls['asked'] = [];
WPComponents::run($roots, $now + 86400 * 11 + 7200);
$never = array_diff(array_map(function ($i) { return sprintf('bulk-%04d', $i); }, range(0, 2499)), $day1, $calls['asked']);
t_ok(count($calls['asked']) === 1000, 'AC5: a later run asks for 1,000 again');
$third = array_slice($calls['asked'], 0, 500);
t_eq(0, count(array_intersect($third, $day1)), 'AC5: oldest-checked first: the never-checked 500 before any re-check');

// ── Morning report ──────────────────────────────────────────────────────────
$L = implode("\n", WPComponents::reportLines());
t_contains($L, 'OUTDATED PLUGINS AND THEMES', 'the morning report has the section');
t_contains($L, 'could not be checked', 'and says how many components could not be checked');
t_contains((string) file_get_contents($repo . '/backend/lib/PreventReport.php'), 'WPComponents::reportLines(10)', 'the report lists the top 10');

// Scheduled with CMS discovery, and the class is loaded at the top of the cron script.
$sch = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_contains($sch, "require_once SG_ROOT . '/backend/lib/WPComponents.php';", 'the scheduler loads WPComponents, or it fatals silently in cron');
t_contains($sch, 'WPComponents::run()', 'the check runs with the daily CMS task');
WPComponents::setTransport(null);
