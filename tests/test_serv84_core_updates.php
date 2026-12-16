<?php
/**
 * The core check undid WordPress updates (SERV-84).
 *
 * An automatic update from 7.0 to 7.2 copied the new update-core.php first and
 * stopped. The product compared it with the installed release only, called it
 * tampering and put the 7.0 copy back: on two sites, on one of them four
 * times, about every 12 hours. And its guard against exactly that, "an update
 * is in progress", could be held up for ever with an empty .maintenance file
 * or a touched folder, which switched repair off.
 *
 * Now the content decides. What WordPress published for a path, in any
 * release, is never touched and is reported when the update has had an hour.
 * What it never published is repaired within minutes, update or not.
 *
 * Here with miniature releases; tests/probes/probe_core_update.sh runs
 * WordPress's own updater on the official packages under the live monitor.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$S = str_replace('\\', '/', $ctx['sandbox']);
$ORG = $S . '/wporg';
putenv('SG_WPORG_API=file://' . $ORG . '/api');
putenv('SG_WPORG_DL=file://' . $ORG . '/dl');
putenv('SG_CORE_CACHE=' . $S . '/core-cache');
putenv('SG_CORE_MIN_FREE=1');
putenv('SG_CORE_RELEASES=' . $S . '/releases.json');
require_once $repo . '/backend/lib/CoreIntegrity.php';
require_once $repo . '/backend/lib/CoreReleases.php';
require_once $repo . '/backend/lib/OfficialChecksums.php';

// ── Four releases. 7.3 came out after "our build" and is only at wordpress.org ─
$UC = 'wp-admin/includes/update-core.php';
$files = function (string $v, string $loc = 'en_US') use ($UC): array {
    $f = ['index.php' => "<?php // index\n", 'wp-load.php' => "<?php // load\n", $UC => "<?php // updater of $v\n",
          'wp-admin/about.php' => "<?php // about $v\n", 'wp-admin/same.php' => "<?php // never changes\n",
          'wp-includes/version.php' => "<?php\n\$wp_version = '$v';\n", 'wp-includes/load.php' => "<?php // includes $v\n",
          'wp-includes/old.css' => "/* $v */\n", 'readme.html' => "<html>$v\n"];
    for ($i = 0; $i < 60; $i++) { $f["wp-includes/n$i.php"] = "<?php // n$i of $v\n"; }
    if (version_compare($v, '7.2', '>=')) { $f['wp-admin/new.php'] = "<?php // new in 7.2\n"; }
    if ($loc !== 'en_US') {
        $f['wp-includes/version.php'] .= "\n\$wp_local_package = '$loc';\n";
        $f['readme.html'] = "<html lang=$loc>$v\n";
    }
    return $f;
};
$bundle = ['v' => ['6.9', '7.0', '7.2'], 's' => [], 'f' => []];
$in = [];
foreach ($bundle['v'] as $i => $v) { foreach ($files($v) as $rel => $c) { $in[$rel][md5($c)][] = $i; } }
foreach ($in as $rel => $h) {
    $l = [];
    foreach ($h as $md5 => $ix) { $bundle['s'][] = [min($ix), max($ix)]; $l[] = $md5 . ':' . (count($bundle['s']) - 1); }
    $bundle['f'][$rel] = implode(' ', $l);
}
file_put_contents("$S/releases.json", json_encode($bundle));
@mkdir("$ORG/api/core/checksums/1.0", 0777, true); @mkdir("$ORG/api/core/stable-check/1.0", 0777, true);
file_put_contents("$ORG/api/core/stable-check/1.0/index.json", json_encode(['4.9' => 'insecure', '6.9' => 'outdated', '7.0' => 'outdated', '7.2' => 'outdated', '7.3' => 'latest']));
foreach ([['6.9', 'en_US'], ['7.0', 'en_US'], ['7.2', 'en_US'], ['7.3', 'en_US'], ['7.0', 'de_DE'], ['7.2', 'de_DE']] as [$v, $l]) {
    $d = "$ORG/dl/release" . ($l === 'en_US' ? '' : "/$l");
    @mkdir($d, 0777, true);
    $z = new ZipArchive(); $z->open("$d/wordpress-$v.zip", ZipArchive::CREATE | ZipArchive::OVERWRITE);
    foreach ($files($v, $l) as $rel => $c) { $z->addFromString("wordpress/$rel", $c); }
    $z->close();
    file_put_contents("$ORG/api/core/checksums/1.0/$v-$l.json", json_encode(['checksums' => array_map('md5', $files($v, $l))]));
}

$T = time() + 300;                    // everything below was written five minutes "ago"
$n = 0;
$put = function (string $root, array $fs) { foreach ($fs as $rel => $c) { @mkdir(dirname("$root/$rel"), 0777, true); file_put_contents("$root/$rel", $c); } };
$site = function (array $fs) use ($S, $put, &$n): string { $r = "$S/h/acct/s" . ++$n; $put($r, $fs); @mkdir("$r/wp-content/upgrade", 0777, true); return $r; };
$acts = function (string $root, string $kind = '%', string $status = '%'): array {
    return Database::fetchAll('SELECT * FROM prevent_actions WHERE path LIKE ? AND kind LIKE ? AND status LIKE ? ORDER BY id', [$root . '%', $kind, $status]);
};
$moved = function (string $root): int { return (int) Database::fetchOne('SELECT COUNT(*) AS c FROM threats WHERE file_path LIKE ?', [$root . '/%'])['c']; };
$evil = "<?php /* INERT: not WordPress's */\n";

// ── Content ──────────────────────────────────────────────────────────────────
t_eq(['7.2'], CoreReleases::of($UC, md5($files('7.2')[$UC])), 'the new updater is 7.2\'s own');
t_eq(['6.9', '7.0', '7.2'], CoreReleases::of('wp-admin/same.php', md5($files('7.0')['wp-admin/same.php'])), 'a file that never changed belongs to all of them');
t_eq([], CoreReleases::of('wp-admin/about.php', md5($files('7.2')[$UC])), 'official content at another path is not official');
t_eq(['7.2'], CoreReleases::ofContent('wp-includes/version.php', $files('7.2', 'fr_FR')['wp-includes/version.php']), 'version.php of any language, without asking');
t_eq([], CoreReleases::ofContent('wp-includes/version.php', $files('7.2')['wp-includes/version.php'] . "eval(1);\n"), 'with anything else added, no');
t_eq(array_map('md5', $files('7.0')), CoreReleases::sums('7.0'), 'a whole release can be rebuilt from the data');

// ── AC19: only the first file was copied, then the update stopped ────────────
$r = $site($files('7.0'));
$put($r, [$UC => $files('7.2')[$UC]]);
$put("$r/wp-content/upgrade/wordpress-7.2-new-bundled/wordpress", $files('7.2'));
foreach ([300, 1200, 3500] as $later) {
    $x = CoreIntegrity::checkInstall($r, [$UC], time() + $later);
    t_eq($files('7.2')[$UC], file_get_contents("$r/$UC"), "after $later seconds the new update-core.php is still there");
    t_eq('skipped', $x['state'], 'and the site reads as updating');
}
t_eq([], $acts($r), 'nothing said in the first hour');
CoreIntegrity::runDue(300, time() + 3660);
$m = $acts($r, 'core_mixed');
t_eq(1, count($m), 'after an hour, one report, without anything new being written');
t_contains($m[0]['detail'], '68 from 7.0, 1 from 7.2', 'which releases, and how many files');
t_contains($m[0]['detail'], 'did not finish; run it again', 'what to do');
t_contains($m[0]['detail'], 'wp-content/upgrade/wordpress-7.2-new-bundled', 'the folder left behind is named');
t_eq('mixed', Database::fetchOne('SELECT state FROM core_verify WHERE install_path=?', [$r])['state'], 'and the site is on the list of sites that are not verified');
foreach ([7200, 40000, 80000] as $later) { CoreIntegrity::checkInstall($r, null, time() + $later); CoreIntegrity::runDue(300, time() + $later); }
t_eq(1, count($acts($r, 'core_mixed')), 'not again the same day');
CoreIntegrity::checkInstall($r, null, time() + 3660 + 86400);
t_eq(2, count($acts($r, 'core_mixed')), 'once more a day later');
t_eq([$files('7.2')[$UC], 0], [file_get_contents("$r/$UC"), $moved($r)], 'and nothing was ever restored or moved');
t_ok(is_dir("$r/wp-content/upgrade/wordpress-7.2-new-bundled/wordpress"), 'the leftover folder is not deleted');

// Run again, it completes; the site is whole, and the next update gets its own hour.
$put($r, $files('7.2'));
t_eq('verified', CoreIntegrity::checkInstall($r, null, $T + 200000)['state'], 'the update run again: verified');
t_eq(null, Database::fetchOne('SELECT * FROM core_update WHERE install_path=?', [$r]), 'and forgotten');

// ── AC20: a downgrade, another language, files only the other release has ────
$r = $site($files('7.2'));
$put($r, [$UC => $files('7.0')[$UC], 'wp-admin/about.php' => $files('7.0')['wp-admin/about.php']]);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq([0, 0, 0], [$x['restored'], $x['quarantined'], count($acts($r))], 'a stopped downgrade is left alone');
$r = $site($files('7.0'));
$put($r, ['wp-admin/new.php' => $files('7.2')['wp-admin/new.php']]);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_ok(is_file("$r/wp-admin/new.php") && $x['quarantined'] === 0, 'PHP that only the next release has is not "extra"');
t_eq('verified', $x['state'], 'left over beside a complete release, it is no half-finished update either');
$r = $site($files('7.0', 'de_DE'));
$de = $files('7.2', 'de_DE');
$put($r, [$UC => $de[$UC], 'readme.html' => $de['readme.html'], 'wp-includes/version.php' => $de['wp-includes/version.php']]);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq([0, []], [$x['restored'], $x['modified']], 'a German update, its translated readme included, is left alone');

// ── AC21: tampering is repaired whatever signs of an update there are ────────
$fake = [
    'a fake package folder' => function ($r) use ($put) { $put("$r/wp-content/upgrade/wordpress-9.9/wordpress", ['wp-includes/version.php' => "<?php \$wp_version = '9.9';", 'wp-load.php' => '<?php']); },
    'a .maintenance file' => function ($r) { file_put_contents("$r/.maintenance", '<?php $upgrading = ' . (time() + 9999) . ';'); },
    'a folder touched all the time' => function ($r) { @mkdir("$r/wp-content/upgrade/x/wordpress", 0777, true); touch("$r/wp-content/upgrade/x"); },
    'a version.php just written' => function ($r) { touch("$r/wp-includes/version.php"); },
];
foreach ($fake as $what => $sign) {
    $r = $site($files('7.0'));
    $sign($r);
    $put($r, ['wp-admin/about.php' => $evil]);
    Database::query('INSERT INTO core_queue(install_path,last_write,paths) VALUES(?,?,?)', [$r, $T - 301, json_encode(['wp-admin/about.php'])]);
    CoreIntegrity::runDue(300, $T);
    t_eq($files('7.0')['wp-admin/about.php'], file_get_contents("$r/wp-admin/about.php"), "$what: the changed file is repaired");
    t_eq(1, $moved($r), "$what: with a copy of what was there");
}
// Core writes every five minutes: the check counts from the first.
$mon = (string) file_get_contents($repo . '/backend/daemon/monitor.py');
t_ok(strpos($mon, "q[0] = now\n") === false, 'the monitor does not push the check back at every write');
t_contains($mon, 'min(int(t), row[1])', 'nor when it saves');
// 200 files of the next release: they do not count, and they choose the copy.
$r = $site($files('7.0'));
$next = $files('7.2');
$put($r, array_filter($next, function ($k) { return strpos($k, 'wp-includes/n') === 0; }, ARRAY_FILTER_USE_KEY) + ['wp-includes/load.php' => $evil, 'wp-admin/about.php' => $evil]);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq([2, 60], [$x['restored'], count($x['mixed'])], 'two tampered files among 60 of the next release: both repaired');
t_eq($next['wp-includes/load.php'], file_get_contents("$r/wp-includes/load.php"), 'from the release most of its folder is');
t_eq($files('7.0')['wp-admin/about.php'], file_get_contents("$r/wp-admin/about.php"), 'and the other folder from its own');

// ── AC22: near misses are tampering ──────────────────────────────────────────
$r = $site($files('7.0'));
$put($r, [$UC => $files('7.2')[$UC] . ' ', 'wp-admin/about.php' => $files('7.2')[$UC], 'wp-admin/new.php' => $next['wp-admin/new.php'] . ' ']);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq([2, 1], [$x['restored'], $x['quarantined']], 'one byte more, or official content at another path: repaired; the changed new file quarantined');
$pk = "$r/wp-content/upgrade/wordpress-7.2/wordpress";
$put($pk, ['wp-admin/about.php' => $next['wp-admin/about.php'], 'wp-admin/door.php' => $evil]);
t_eq('core 7.2', OfficialChecksums::verify("$pk/wp-admin/about.php", $next['wp-admin/about.php']), 'a package\'s own file is WordPress\'s');
t_eq(null, OfficialChecksums::verify("$pk/wp-admin/door.php", $evil), 'anything else in it is judged like any file');
t_eq('core 7.2', OfficialChecksums::verify("$r/$UC", $next[$UC]), 'so is the first file an update copies, for the rules of a scan');
t_eq(null, OfficialChecksums::verify("$r/wp-admin/about.php", $next[$UC]), 'not at another path');

// ── 60 seconds, and the file that will not hold still ────────────────────────
$r = $site($files('7.0'));
$put($r, ['index.php' => $evil]);
$x = CoreIntegrity::checkInstall($r, ['index.php'], time());
t_eq([0, ['index.php']], [$x['restored'], $x['waiting']], 'a file written this second may be half a file: not yet');
CoreIntegrity::runDue(300, time() + 70);
t_eq($files('7.0')['index.php'], file_get_contents("$r/index.php"), 'a minute later it is repaired, without another write');
$r = $site($files('7.0'));
for ($m = 0; $m <= 61; $m += 10) {
    file_put_contents("$r/index.php", $evil . $m);
    touch("$r/index.php", time() + $m * 60);                  // still being written then
    CoreIntegrity::checkInstall($r, ['index.php'], time() + $m * 60);
}
$a = $acts($r, 'core_restore', 'report');
t_eq(1, count($a), 'a file that keeps changing is reported after an hour, once');
t_contains($a[0]['detail'] ?? '', 'keeps rewriting it', 'and why');

// ── AC23: wordpress.org does not answer ──────────────────────────────────────
putenv('SG_WPORG_API=file://' . $S . '/nowhere');
array_map('unlink', glob("$S/core-cache/*.json") ?: []);
$r = $site($files('7.0'));
$put($r, [$UC => $next[$UC], 'wp-admin/about.php' => $files('7.3')['wp-admin/about.php']]);
// What a rule that acts knows. "~" keeps the shape out of this file.
$door = str_replace('~', '', '<?php goto Xa1b2; Xa1b2: $u = "http://x.invalid/a"; goto Qz9; Qz9: $u = "";');
$put($r, ['wp-includes/load.php' => $door]);
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq($next[$UC], file_get_contents("$r/$UC"), 'a file of a release we know is recognised');
t_eq(['wp-admin/about.php'], $x['unchecked'], 'one of a release we do not know could not be checked');
t_eq($files('7.3')['wp-admin/about.php'], file_get_contents("$r/wp-admin/about.php"), 'and stays');
t_contains($acts("$r/wp-admin/about.php")[0]['detail'] ?? '', 'could not be checked', 'the report says so, and does not call it tampering');
t_eq($files('7.0')['wp-includes/load.php'], file_get_contents("$r/wp-includes/load.php"), 'one a malware rule knows is repaired, the official copy being cached');
$k = count($acts("$r/wp-admin/about.php"));
for ($h = 1; $h <= 5; $h++) { CoreIntegrity::runDue(300, $T + 3700 * $h); }
t_eq($k, count($acts("$r/wp-admin/about.php")), 'looked up again every hour, reported once a day');
putenv('SG_WPORG_API=file://' . $ORG . '/api');
Database::setSetting('core_http_count', '0');
$x = CoreIntegrity::checkInstall($r, null, $T);
t_ok(!$x['unchecked'] && in_array('wp-admin/about.php', $x['mixed'], true), 'wordpress.org answers again: it is 7.3\'s');
$r = $site($files('7.0'));
$put($r, ['wp-admin/about.php' => $evil]);
foreach (glob("$S/core-cache/*.zip") ?: [] as $z) { unlink($z); }
putenv('SG_WPORG_DL=file://' . $S . '/nowhere');
$x = CoreIntegrity::checkInstall($r, null, $T);
t_eq([0, $evil], [$x['restored'], file_get_contents("$r/wp-admin/about.php")], 'no official copy to be had: not repaired');
t_eq('failed', $acts("$r/wp-admin/about.php")[0]['status'] ?? null, 'and said so');
putenv('SG_WPORG_DL=file://' . $ORG . '/dl');

// The last look is taken after the copy is made, before the write.
$src = (string) file_get_contents($repo . '/backend/lib/CoreIntegrity.php');
$b = t_fn_body($src, 'checkInstall', 'php');
$i = strpos($b, 'Prevent::backup($p'); $w = strpos($b, 'self::write($root, $rel, $bytes');
// 2026-12-15: the re-read is AccountRead::md5() (md5 of the checked open).
$last = $i !== false && $w !== false ? substr($b, $i, $w - $i) : '';
t_ok(strpos($last, 'md5_file($p)') !== false || strpos($last, 'AccountRead::md5($p)') !== false, 'the file is read again immediately before it is overwritten');

// ── The monitor gives the same answers ───────────────────────────────────────
$q = [];
foreach ([["$r/$UC", $next[$UC], 'core 7.2'], ["$r/$UC", $next[$UC] . ' ', null], ["$pk/wp-admin/about.php", $next['wp-admin/about.php'], 'core 7.2'],
          ["$pk/wp-admin/door.php", $evil, null], ["$r/wp-includes/version.php", $files('7.2', 'fr_FR')['wp-includes/version.php'], 'core 7.2']] as $c) { $q[] = $c; }
file_put_contents("$S/q.json", json_encode($q));
file_put_contents("$S/q.py", "import importlib.util,json,sys\ns=importlib.util.spec_from_file_location('m',sys.argv[1])\nm=importlib.util.module_from_spec(s)\ns.loader.exec_module(m)\n"
    . "print(json.dumps([m.official_file(p,c.encode()) for p,c,w in json.load(open(sys.argv[2]))]))\n");
$win = DIRECTORY_SEPARATOR === '\\';
$out = @shell_exec(escapeshellarg(getenv('PYTHON_BIN') ?: ($win ? 'python' : 'python3')) . ' ' . escapeshellarg("$S/q.py") . ' '
     . escapeshellarg($repo . '/backend/daemon/monitor.py') . ' ' . escapeshellarg("$S/q.json") . ' 2>' . ($win ? 'NUL' : '/dev/null'));
$got = json_decode(trim((string) $out), true);
if ($got === null && $win) { echo "  (no Python here: the monitor is compared in docker)\n"; }
else { t_eq(array_column($q, 2), $got, 'the monitor and the scan agree on whose file it is'); }

// The shipped data itself.
putenv('SG_CORE_RELEASES'); CoreReleases::reset();
t_ok(CoreReleases::bundled('5.0') && CoreReleases::bundled('7.2'), 'the shipped list reaches from 5.0 to 7.2');
t_ok(filesize($repo . '/backend/data/wp-core-releases.json') < 5 << 20, 'and is under 5 MB');
t_ok(count(CoreReleases::sums('7.0')) > 3000, 'with every file of a release');
