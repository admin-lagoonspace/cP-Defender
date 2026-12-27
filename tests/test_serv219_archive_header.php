<?php
/**
 * SERV-219: PHP behind a gzip header was only reviewed.
 *
 * Prod, 26 Dec: scan 12714 raised php_prefix_review (medium, report only)
 * on a 78,699-byte type.php in a site's web root. Bytes 0-2 were gzip magic
 * (1f 8b 08) and <?php began at offset 3. Inside was one 1,437-line class
 * with innocent method names: 1 chr, 1 ord, 1 include, nothing decoded or run
 * in plain sight. SERV-200 made an image header before PHP critical on its
 * own, but knew image formats only; gzip counted as "a few binary bytes",
 * which needs visible obfuscation before it acts. So it stayed.
 *
 * Now gzip, zip, bzip2, xz, 7z and rar magic with a PHP open tag inside the
 * first 64 bytes is critical and quarantined on its own, in scan and monitor
 * alike. No real archive has an open tag there, and the file's PHP name is
 * what makes PHP run it. Real archives under archive names, and archives
 * whose bytes hold "<?php" further in, are left as before. The file's
 * sha256 ships as a fingerprint.
 *
 * Every sample is built here, in memory or in the docker sandbox. They are inert.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$cls = '<?php class X{function nginx(){}}';
$magic = [
    'gzip'  => "\x1F\x8B\x08",
    'zip'   => "PK\x03\x04",
    'zip (empty archive record)' => "PK\x05\x06",
    'bzip2' => 'BZh9',
    'xz'    => "\xFD7zXZ\x00",
    '7z'    => "7z\xBC\xAF\x27\x1C",
    'rar'   => "Rar!\x1A\x07\x00",
];
$web = '/home/a/public_html';
$cases = [];
foreach ($magic as $w => $m) {
    $cases[] = ["$w magic then PHP, type.php in a web root", "$web/type.php", $m . $cls, 'php_behind_media_header', 'critical'];
}
$cases[] = ['gzip magic then a short tag, .phtml', "$web/inc/a.phtml", "\x1F\x8B\x08<?= 1 ?>", 'php_behind_media_header', 'critical'];
$cases[] = ['gzip magic, tag at byte 64 exactly', "$web/b.php", "\x1F\x8B\x08" . str_repeat("\x00", 61) . $cls, 'php_behind_media_header', 'critical'];
// Requirement 2-3: past byte 64, or under an archive name: not this rule.
$late = "\x1F\x8B\x08\x00" . str_repeat("\x11", 80) . $cls;
$cases[] = ['gzip magic, tag past byte 64, PHP name: unchanged (no prefix rule)', "$web/late.php", $late, null, null];
$cases[] = ['a .gz with "<?php" past byte 64', "$web/backup.gz", $late, null, null];
$cases[] = ['a .zip with "<?php" past byte 64', "$web/site.zip", "PK\x03\x04" . str_repeat("\x14", 80) . $cls, null, null];
// Requirement 4: a genuine phar starts with its PHP stub, no magic before it.
$cases[] = ['a genuine phar stub', "$web/vendor/bin/tool.phar", "<?php\nPhar::mapPhar('tool.phar');\nrequire 'phar://tool.phar/index.php';\n__HALT_COMPILER(); ?>\r\n\x00\x00\x00\x01", null, null];
// Prefixes that are not archives keep SERV-200's behaviour.
$cases[] = ['a non-archive binary prefix, plain code: still review', "$web/dist/plain.php", "ustar\x00\x00\x07<?php\nfunction zq(){return 1;}\n", 'php_prefix_review', 'medium'];
t_engines($ctx, $cases);

t_eq(null, Heuristics::archiveMagic("BZh<?php"), 'bzip2 needs its block-size digit, so "BZh" before a tag is no archive header');
t_eq(null, Heuristics::evaluate('/home/.serverscrub/quarantine/2026-12-26/type.php', "\x1F\x8B\x08" . $cls)['name'] ?? null, 'a quarantined copy is not judged again');

// Requirement 4 (fingerprint): shipped once.
$h = '54d74eb2d7b6ae56e2ac0c4964f02f2608c0288c2fcfc1d218a947e0604ea1e3';
$seed = (array) json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
t_eq(1, count(array_filter($seed, function ($r) use ($h) { return ($r['kind'] ?? '') === 'exact' && ($r['value'] ?? '') === $h; })),
     'the reported file\'s fingerprint is shipped once: scan and monitor read the same list');

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (the rest runs in docker: a real scan, restore, the monitor's handle())\n";
    return;
}

// ── On disk: quarantined, restored byte for byte, both engines ──────────────
foreach (['auto_quarantine' => '1', 'auto_prevent' => '1', 'policy_high_action' => 'delete'] as $k => $v) { Database::setSetting($k, $v); }
$sb = $ctx['sandbox'];
$home = "$sb/home";
$F = ['gzip' => ["$home/a/public_html/type.php", "\x1F\x8B\x08" . $cls], 'rar' => ["$home/a/public_html/inc/r.php", "Rar!\x1A\x07\x00" . $cls]];
foreach ($F as [$p, $c]) { @mkdir(dirname($p), 0755, true); file_put_contents($p, $c); }
// Requirement 5: an open review row from before the update.
$old = (int) Database::insert('threats', ['file_path' => $F['gzip'][0], 'threat_name' => 'SG.WP.php_prefix_review', 'threat_type' => 'heuristic',
    'severity' => 'medium', 'status' => 'active', 'action_taken' => Scanner::FLAGGED_ONLY, 'hash' => hash('sha256', $F['gzip'][1]), 'detected_at' => time() - 86400]);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$sc = new Scanner();
$sc->runPatternScan($home, $job);
foreach ($F as $k => [$p, $c]) {
    $r = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$p]);
    t_ok(!is_file($p) && $r, "scan: $k is quarantined: " . json_encode(Database::fetchAll('SELECT threat_name, status FROM threats WHERE file_path=?', [$p])));
    if ($r) {
        t_ok($sc->restoreFromQuarantine((int) $r['id']) && is_file($p) && (string) file_get_contents($p) === $c, "scan: $k is restored byte for byte");
    }
}
t_ok(Database::fetchOne("SELECT COUNT(*) n FROM threats WHERE file_path=? AND threat_name='SG.WP.php_behind_media_header' AND id<>?", [$F['gzip'][0], $old])['n'] >= 1,
     'requirement 5: an open review finding from before the update does not stop the next scan acting on the file');

// The monitor, with the real policy, on the same files.
$root = "$sb/mon219";
@mkdir("$root/database", 0700, true);
exec('cp -r ' . escapeshellarg($ctx['repo'] . '/backend') . ' ' . escapeshellarg("$root/backend"));
copy($ctx['repo'] . '/VERSION', "$root/VERSION");
$mp = [];
foreach ($F as $k => [$p, $c]) { $q = str_replace($home, "$root/home", $p); @mkdir(dirname($q), 0755, true); file_put_contents($mp[$k] = $q, $c); }
file_put_contents("$root/in.json", json_encode(['paths' => array_values($mp), 'q' => "$root/q"]));
file_put_contents("$root/d.py", 'import importlib.util, json, sys, os, time
root = sys.argv[1]
s = importlib.util.spec_from_file_location("m", root + "/backend/daemon/monitor.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
j = json.load(open(root + "/in.json")); c = m.db_connect()
for k, v in (("auto_quarantine", "1"), ("auto_prevent", "1"), ("quarantine_dir", j["q"])): m.db_set(c, k, v)
for p in j["paths"]: m.handle(c, p)
m.packages_due(c, None, time.time() + 1000); m.prevent_flush(c)
print(json.dumps({p: [(c.execute("SELECT threat_name FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone() or [None])[0], os.path.exists(p)] for p in j["paths"]}))
');
putenv("SG_ROOT=$root");
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' status >/dev/null 2>&1');
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/d.py") . ' ' . escapeshellarg($root) . ' 2>&1', $o);
putenv("SG_ROOT=$sb");
$m = json_decode((string) end($o), true) ?: [];
foreach ($mp as $k => $q) {
    t_eq(false, $m[$q][1] ?? null, "monitor: $k is moved (" . json_encode($m[$q] ?? substr(implode("\n", $o), -200)) . ')');
}
