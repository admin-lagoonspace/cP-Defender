<?php
/**
 * SERV-46: a malicious .htaccess is handled automatically and a legitimate
 * one is never touched.
 *
 * What production showed (December 2026): 13,185 lock .htaccess files, 12,907
 * of them one 237-byte file written on December 8-9 into plugin, theme and
 * wp-includes folders. Each denies PHP (spelt several ways), py, exe and
 * "suspected" -- the name other scanners give a shell -- so the shell beside
 * it can be neither cleaned nor replaced. One of those folders was akismet
 * 5.7.2, which ships its own .htaccess: the attacker wrote over it.
 *
 * So:
 *  1. a lock in a folder whose PHP the site runs (plugin, theme, core, a site
 *     root) is quarantined -- including a site root, which until now was
 *     always left in place;
 *  2. a lock written over a file a plugin ships is replaced with
 *     wordpress.org's file for the installed version, verified against the
 *     published sha256, the lock kept as a backup that Undo puts back; with no
 *     verified official copy it is quarantined like any other lock;
 *  3. the shapes a customer's own .htaccess takes -- WordPress's block,
 *     Wordfence, AIOS, iThemes, LiteSpeed, W3TC, a deny-all in a data, log,
 *     cache or backup folder, akismet's own file -- produce no finding and
 *     are byte-for-byte unchanged;
 *  4. the live monitor reaches the same verdict on each of them.
 *
 * SERV-49: 4.40.0 shipped with 13 of 14 legitimate fixtures untouched. The
 * 14th -- php|PHP|Php|pHp|phtml denied, nothing allowed -- was quarantined
 * by both the scan and the monitor once it sat in a plugin folder, because
 * "php spelt three ways in a code folder" was read as the lock without
 * "suspected". It locks nothing in: no PHP there can run. The lock's own
 * list carries py and exe, so that is now required beside the spellings.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/OfficialChecksums.php';
require_once $repo . '/backend/lib/Prevent.php';
require_once $repo . '/backend/lib/Scanner.php';

$sb  = str_replace('\\', '/', $ctx['sandbox']);
$FX  = $repo . '/tests/fixtures/htaccess';
putenv('SG_WPORG_DL=file://' . $sb . '/ht-dl');
putenv('SG_WPORG_SVN=file://' . $sb . '/ht-svn');
putenv('SG_PLUGIN_SUMS_CACHE=' . $sb . '/ht-sums');
putenv('SG_CORE_CACHE=' . $sb . '/ht-core');
putenv('SG_WPORG_API=file://' . $sb . '/ht-api');

$AKISMET = (string) file_get_contents($FX . '/akismet-5.7.2.htaccess');
t_eq('63553e7f320285fe2417cdb00664a136958d70baa07d7325e86f0847f11dd17c', hash('sha256', $AKISMET),
     'the akismet fixture is byte-for-byte the file wordpress.org publishes for 5.7.2 (a checkout that rewrote its line endings breaks every result below)');

// The lock's shape, written for this test (not a copy of the production file).
$LOCK = "<FilesMatch \".(py|exe|php|PHP|Php|PHp|pHp|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
      . "<FilesMatch \"^(index.php|wp-login.php)$\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n";
// The same lock without "suspected": php spelt four ways.
$CASE = "<FilesMatch \".(py|exe|php|PHP|Php|pHp)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n";

$R = $sb . '/hthome';
$put = function (string $rel, string $c) use ($R): string {
    @mkdir(dirname($R . '/' . $rel), 0777, true);
    file_put_contents($R . '/' . $rel, $c);
    return $R . '/' . $rel;
};
$wp = function (string $root) use ($put): void {
    $put("$root/wp-load.php", "<?php\n");
    $put("$root/wp-includes/index.php", "<?php\n");
};
$akismet = function (string $root, string $ver) use ($put): void {
    $put("$root/wp-content/plugins/akismet/akismet.php", "<?php\n/*\nPlugin Name: Akismet Anti-spam: Spam Protection\nVersion: $ver\n*/\n");
};
// wordpress.org, as files: the 5.7.2 list holds the real .htaccess hash; the
// SVN tag holds the real file. 5.7.3's list exists, its file does not.
foreach (['5.7.2', '5.7.3'] as $v) {
    @mkdir("$sb/ht-dl/plugin-checksums/akismet", 0777, true);
    file_put_contents("$sb/ht-dl/plugin-checksums/akismet/$v.json", json_encode(['plugin' => 'akismet', 'version' => $v, 'files' => [
        '.htaccess'   => ['md5' => md5($AKISMET), 'sha256' => hash('sha256', $AKISMET)],
        'akismet.php' => ['md5' => 'x', 'sha256' => str_repeat('b', 64)],
    ]]));
}
@mkdir("$sb/ht-svn/akismet/tags/5.7.2", 0777, true);
file_put_contents("$sb/ht-svn/akismet/tags/5.7.2/.htaccess", $AKISMET);

$job = function (string $path): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running',
                                                'started_at' => time(), 'scan_path' => $path]);
};
$row = function (int $job, string $path): array {
    return Database::fetchOne('SELECT * FROM threats WHERE scan_job_id=? AND file_path=? ORDER BY id DESC LIMIT 1',
                              [$job, $path]) ?: [];
};
Database::setSetting('auto_quarantine', '0');
Database::setSetting('policy_high_action', 'delete');
t_eq('1', Database::setting('auto_prevent'), 'auto_prevent is on, as after any upgrade');
$sc = new Scanner();

// ── 3. Legitimate .htaccess: no finding, not a byte changed ─────────────────
$fx = function (string $n) use ($FX): string { return (string) file_get_contents("$FX/$n.htaccess"); };
$legit = [];
$i = 0;
foreach (['wp-rewrite', 'wordfence-waf', 'aios', 'ithemes', 'litespeed', 'w3tc'] as $n) {
    $root = 'gacct/site' . (++$i);
    $wp($root);
    // In a site root -- a folder whose PHP the site runs -- so the code-folder
    // rules are live for every one of them.
    $legit["docroot $n"] = $put("$root/.htaccess", $n === 'wp-rewrite' ? $fx($n) : $fx($n) . "\n" . $fx('wp-rewrite'));
}
$G = 'gacct/site1';
$akismet($G, '5.7.2');
$legit += [
    'akismet 5.7.2 own file'         => $put("$G/wp-content/plugins/akismet/.htaccess", $AKISMET),
    'wflogs deny-all'                => $put("$G/wp-content/wflogs/.htaccess", $fx('wflogs')),
    'wc-logs deny-all'               => $put("$G/wp-content/uploads/wc-logs/.htaccess", $fx('wc-logs')),
    'uploads no-PHP hardening'       => $put("$G/wp-content/uploads/.htaccess", $fx('uploads-nophp')),
    'uploads php|PHP|Php|pHp deny'   => $put("$G/wp-content/uploads/2026/12/.htaccess", $fx('data-casevariant-deny')),
    'W3TC cache deny-all'            => $put("$G/wp-content/cache/.htaccess", $fx('cache-deny')),
    'UpdraftPlus backup deny-all'    => $put("$G/wp-content/updraft/.htaccess", $fx('wc-logs')),
    'WPvivid backup rewrite deny'    => $put("$G/wp-content/wpvividbackups/.htaccess", $fx('backup-wpvivid')),
    'plugin php|PHP hardening'       => $put("$G/wp-content/plugins/demo-hard/.htaccess", $fx('plugin-hardening')),
    'W3TC block in a theme'          => $put("$G/wp-content/themes/demo-theme/.htaccess", $fx('w3tc')),
    // SERV-49: the same deny-only file where a plugin or theme ships it.
    'plugin deny-only php spellings' => $put("$G/wp-content/plugins/demo-deny/.htaccess", $fx('data-casevariant-deny')),
    'plugin subfolder deny-only'     => $put("$G/wp-content/plugins/demo-deny/includes/.htaccess", $fx('data-casevariant-deny')),
    'theme deny-only php spellings'  => $put("$G/wp-content/themes/demo-deny/.htaccess", $fx('data-casevariant-deny')),
    'wp-includes deny-only'          => $put("$G/wp-includes/demo-deny/.htaccess", $fx('data-casevariant-deny')),
];
$before = array_map(function ($p) { return hash_file('sha256', $p); }, $legit);
$jg = $job("$R/gacct");
$sc->runPaths(["$R/gacct"], $jg, 'full');
foreach ($legit as $k => $p) {
    t_eq([], $row($jg, $p), "$k: no finding -- this is the customer's own configuration");
    t_eq($before[$k], @hash_file('sha256', $p), "$k: and not one byte of it changed");
}
t_eq(0, (int) (Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE path LIKE ?", ["$R/gacct/%"])['n'] ?? -1),
     'not one automatic action was recorded against the legitimate set');

// ── 1 and 2. Locks: restored, quarantined, or left because they share a file ─
$L = 'lacct/public_html';
$wp($L);
$akismet($L, '5.7.2');
$lockOverAkismet = $put("$L/wp-content/plugins/akismet/.htaccess", $LOCK);
$quar = [
    'plugin lock'              => $put("$L/wp-content/plugins/demo-plugin/.htaccess", $LOCK),
    'theme lock'               => $put("$L/wp-content/themes/demo-theme/.htaccess", $LOCK),
    'wp-includes lock'         => $put("$L/wp-includes/js/.htaccess", $LOCK),
    'lock without "suspected"' => $put("$L/wp-content/plugins/demo-two/.htaccess", $CASE),
    'site-root lock'           => $put("$L/.htaccess", $LOCK),
];
$M = 'lacct/addon';
$wp($M);
$mixed = $put("$M/.htaccess", $LOCK . $fx('wp-rewrite'));
$N = 'lacct/third';
$wp($N);
$akismet($N, '5.7.3');
$noOfficial = $put("$N/wp-content/plugins/akismet/.htaccess", $LOCK);

$jl = $job("$R/lacct");
$sc->runPaths(["$R/lacct"], $jl, 'full');

$r = $row($jl, $lockOverAkismet);
t_eq('SG.WP.lock_htaccess', $r['threat_name'] ?? null, 'the lock written over akismet\'s .htaccess is found');
t_eq($AKISMET, @file_get_contents($lockOverAkismet),
     'and akismet\'s own file is back, byte for byte -- the plugin is not left with no .htaccess at all');
t_eq('resolved', $r['status'] ?? null, 'the finding is closed by the restore');
$ra = Database::fetchOne("SELECT * FROM prevent_actions WHERE path=? AND kind='official_restore' AND status='done'", [$lockOverAkismet]);
t_ok(!empty($ra), 'one prevent_actions row says it was restored from wordpress.org');
t_ok(strpos((string) ($ra['action'] ?? ''), 'akismet 5.7.2') !== false, 'naming the plugin and version it came from');
$bk = Database::fetchOne('SELECT * FROM threats WHERE id=?', [(int) ($ra['threat_id'] ?? 0)]);
t_eq(hash('sha256', $LOCK), $bk['hash'] ?? null, 'the lock itself is kept as a backup finding, not destroyed');
$u = Prevent::undo((int) ($ra['id'] ?? 0), 'test');
t_ok(!empty($u['success']), 'Undo works on a restore: ' . ($u['error'] ?? ''));
t_eq($LOCK, @file_get_contents($lockOverAkismet), 'and puts back exactly what was there');

foreach ($quar as $k => $p) {
    $q = $row($jl, $p);
    t_eq('SG.WP.lock_htaccess', $q['threat_name'] ?? null, "$k: found");
    t_ok(!file_exists($p), "$k: gone from the folder, with auto_quarantine off");
    t_eq('quarantined', $q['status'] ?? null, "$k: quarantined (kept, restorable), not deleted");
}
$q = $row($jl, $noOfficial);
t_ok(!file_exists($noOfficial) && ($q['status'] ?? null) === 'quarantined',
     'a lock over a shipped file whose official copy cannot be fetched and verified is still contained');
t_ok(is_file($mixed), 'a lock sharing its file with WordPress\'s block is left in place');
t_ok(strpos((string) ($row($jl, $mixed)['action_taken'] ?? ''), 'not the lock') !== false,
     'and says why: removing it would remove the customer\'s rules too');

// Bounded: the official file was fetched once and is cached by hash.
t_ok(is_file("$sb/ht-sums/akismet/5.7.2.files/" . hash('sha256', $AKISMET)), 'the official copy is cached by its hash');

// ── 4. The live monitor agrees, file by file ────────────────────────────────
$cases = [];
foreach ($legit as $k => $p) { if (is_file($p)) { $cases[] = [$p, '', $k]; } }
foreach (['plugin' => "$R/$L/wp-content/plugins/demo-plugin/.htaccess", 'case' => "$R/$L/wp-content/plugins/demo-two/.htaccess",
          'root' => "$R/$L/.htaccess"] as $k => $p) {
    $put(substr($p, strlen($R) + 1), $k === 'case' ? $CASE : $LOCK);
    $cases[] = [$p, 'lock_htaccess', "$k lock"];
}
$py  = getenv('PYTHON_BIN') ?: (DIRECTORY_SEPARATOR === '\\' ? 'python' : 'python3');
$lst = $sb . '/ht-cases.json';
file_put_contents($lst, json_encode(array_map(function ($c) { return $c[0]; }, $cases)));
$pyf = $sb . '/ht_mon.py';
file_put_contents($pyf, "import importlib.util,json,sys\ns=importlib.util.spec_from_file_location('m',sys.argv[1])\n"
    . "m=importlib.util.module_from_spec(s)\ns.loader.exec_module(m)\n"
    . "print(json.dumps([m.kit_config(p,open(p,'rb').read()) or '' for p in json.load(open(sys.argv[2]))]))\n");
$out = @shell_exec(escapeshellarg($py) . ' ' . escapeshellarg($pyf) . ' ' . escapeshellarg($repo . '/backend/daemon/monitor.py')
                   . ' ' . escapeshellarg($lst) . ' 2>' . (DIRECTORY_SEPARATOR === '\\' ? 'NUL' : '/dev/null'));
$lines = array_values(array_filter(explode("\n", trim((string) $out))));
$mon = $lines ? json_decode(end($lines), true) : null;
if (!is_array($mon)) {
    echo "  (no Python to compare the monitor with: it runs in docker)\n";
} else {
    foreach ($cases as $i => [$p, $want, $k]) {
        t_eq($want, (string) ($mon[$i] ?? 'missing'), "the monitor reaches the same verdict on: $k");
    }
}
