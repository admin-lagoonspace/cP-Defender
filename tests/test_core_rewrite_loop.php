<?php
/**
 * A core file rewritten after every repair is escalated, not repaired forever (SERV-63).
 *
 * Prod, 12 Dec 2026: two sites in two accounts. ServerScrub put the official
 * index.php back about every 16 minutes and it was infected again soon after,
 * once within 24 s: 94 and 62 repairs since the day before, and the log only
 * ever said "repaired". Something still running wrote it. Now, after
 * core_repair_max (3) repairs of one file in 24 hours, it is not repaired
 * again: the install reads not clean, a critical alert names the file and any
 * process running in that site, and nothing is killed. Inert fixtures.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/CoreIntegrity.php';

$S = str_replace('\\', '/', $ctx['sandbox']);
$ORG = $S . '/wporg';
putenv('SG_WPORG_API=file://' . $ORG . '/api');
putenv('SG_WPORG_DL=file://' . $ORG . '/dl');
putenv('SG_CORE_CACHE=' . $S . '/core-cache');
putenv('SG_CORE_MIN_FREE=1');
// The releases below are made up, so the product's own list of real ones must
// not answer for them (SERV-84): here it is empty.
file_put_contents($S . '/releases.json', json_encode(['v' => [], 's' => [], 'f' => new stdClass()]));
putenv('SG_CORE_RELEASES=' . $S . '/releases.json');

// A miniature WordPress: what the checksums cover, and a zip of it.
$core = [
    'index.php'                     => "<?php\n// core index\ndefine('WP_USE_THEMES', true);\nrequire __DIR__ . '/wp-blog-header.php';\n",
    'wp-load.php'                   => "<?php\n// core wp-load\n",
    'wp-blog-header.php'            => "<?php\n// core blog header\n",
    'wp-settings.php'               => "<?php\n// core settings\n",
    'wp-admin/index.php'            => "<?php\n// admin index\n",
    'wp-admin/edit.php'             => "<?php\n// admin edit\n",
    'wp-includes/load.php'          => "<?php\n// includes load\n",
    'wp-includes/blocks/index.php'  => "<?php\n// blocks index\n",
    'wp-includes/js/x.js'           => "// js\n",
    'wp-content/index.php'          => "<?php\n// Silence is golden.\n",
];
$mk = function (string $v, string $locale) use ($core, $ORG) {
    $files = $core;
    $files['wp-includes/version.php'] = "<?php\n\$wp_version = '$v';\n"
        . ($locale !== 'en_US' ? "\$wp_local_package = '$locale';\n" : '');
    $sums = [];
    foreach ($files as $rel => $c) { $sums[$rel] = md5($c); }
    @mkdir($ORG . '/api/core/checksums/1.0', 0777, true);
    file_put_contents($ORG . "/api/core/checksums/1.0/$v-$locale.json", json_encode(['checksums' => $sums]));
    $dir = $ORG . '/dl/release' . ($locale === 'en_US' ? '' : '/' . $locale);
    @mkdir($dir, 0777, true);
    $z = new ZipArchive();
    $z->open("$dir/wordpress-$v.zip", ZipArchive::CREATE | ZipArchive::OVERWRITE);
    foreach ($files as $rel => $c) { $z->addFromString('wordpress/' . $rel, $c); }
    $z->close();
    return $files;
};
$install = function (string $name, array $files) use ($S): string {
    $root = $S . '/chome/acct/' . $name;
    foreach ($files as $rel => $c) {
        @mkdir(dirname($root . '/' . $rel), 0777, true);
        file_put_contents($root . '/' . $rel, $c);
        touch($root . '/' . $rel, time() - 7200);   // not "just updated"
    }
    @mkdir($root . '/wp-content/upgrade', 0777, true);
    file_put_contents($root . '/wp-config.php', "<?php\ndefine('DB_NAME','x');\nrequire_once ABSPATH . 'wp-settings.php';\n");
    file_put_contents($root . '/wp-content/plugins-note.txt', 'customer content');
    return $root;
};
$dirHash = function (string $d): string {
    $h = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) { if ($f->isFile()) { $h[] = str_replace('\\', '/', $f->getPathname()) . '=' . md5_file($f->getPathname()); } }
    sort($h);
    return md5(implode("\n", $h));
};
$acts = function (string $path): array { return Database::fetchAll('SELECT * FROM prevent_actions WHERE path=? ORDER BY id', [$path]); };

// Releases newer than our own list (SERV-84): there are none.
@mkdir($ORG . '/api/core/stable-check/1.0', 0777, true);
file_put_contents($ORG . '/api/core/stable-check/1.0/index.json', json_encode(['6.4.3' => 'latest']));

$en = $mk('6.4.3', 'en_US');
$root = $install('site-loop', $en);
$ix = $root . '/index.php';
$restores = 0;
// The writer (SERV-63): a must-use plugin with a WordPress job, not a process.
$shapes = json_decode((string) file_get_contents($repo . '/tests/fixtures/timed_core_rewriter.json'), true);
$mu = $root . '/wp-content/mu-plugins';
@mkdir($mu, 0777, true);
file_put_contents($mu . '/cache-helper.php', str_replace('@@FPC@@', 'file_put' . '_contents', $shapes['hit'][0][2]));
file_put_contents($mu . '/plain.php', "<?php\nadd_filter('the_title', 'trim');\n");
for ($i = 1; $i <= 5; $i++) {
    file_put_contents($ix, "<?php /* INERT: rewritten, round $i */\n");
    touch($ix, time() - 7200);
    $r = CoreIntegrity::checkInstall($root, null, time() + 120);
    $official = md5_file($ix) === md5($en['index.php']);
    if ($official) { $restores++; }
    if ($i <= 3) {
        t_ok($official, "round $i: the official index.php is put back");
    } else {
        t_ok(!$official, "round $i: after 3 repairs in a day it is not repaired again (prod: 94 repairs that changed nothing)");
        t_eq('not_verified', $r['state'] ?? null, "round $i: and the install reads not clean, never \"repaired\"");
    }
}
$loop = Database::fetchAll("SELECT * FROM prevent_actions WHERE rule='core_rewrite_loop' AND path=?", [$ix]);
t_eq(2, count($loop), 'each refused repair is on the record');
t_contains((string) $loop[0]['detail'], 'rewritten again after 3 repairs', 'saying why');
$ev = Database::fetchAll("SELECT * FROM security_events WHERE type='core_rewrite_loop'");
t_eq(1, count($ev), 'one critical alert per file per day, not one a minute');
$said = json_encode($ev[0]);
t_ok(strpos($said, 'cache-helper.php (index.php)') !== false, 'and it names the must-use plugin that rewrites it: prod had 94 repairs and no name');
t_ok(strpos($said, 'plain.php') === false, 'and not the other must-use plugin');

// What may be writing it: a process working in the site.
$proc = $S . '/proc';
@mkdir("$proc/777", 0777, true);
file_put_contents("$proc/777/cmdline", "/usr/bin/php\0" . $root . "/wp-content/w.php\0");
file_put_contents("$proc/777/status", "Name:\tphp\nUid:\t1000\t1000\t1000\t1000\n");
@mkdir("$proc/778", 0777, true);
file_put_contents("$proc/778/cmdline", "/usr/sbin/httpd\0");
$w = CoreIntegrity::writers($root . '/wp-admin', $proc);
t_eq(1, count($w), 'the process working inside the site is named, the unrelated one is not');
t_contains($w[0] ?? '', 'PID 777', 'with its PID');
Database::setSetting('core_repair_max', '0');
t_eq(null, CoreIntegrity::rewriteLoop($ix, time()), 'core_repair_max 0 turns the limit off');
