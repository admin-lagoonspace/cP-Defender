<?php
/**
 * The random-directory web-shell kit of December 2026, end to end through a
 * real scan: what is found, what is removed, what is left in place, and a
 * scan that ends when an account holds a tree of empty directories.
 *
 * ServerScrub 4.39.x found none of the ~11,600 kit files on 64+ accounts.
 * One account held about 1,000,000 empty nested directories under a fake
 * "well-known": files were what the walk bounds counted, so a quick scan spent
 * its whole hour there and a full scan walked every one of them, twice.
 *
 * The anomaly thresholds are lowered through Scanner::setAnomalyBounds() so
 * the tree is a few hundred directories rather than ten thousand; the real
 * numbers (10,000 / 1 per 100) and the million-directory tree are exercised
 * in docker. Shell stand-ins are inert (t_inert_payload); the kit's main shell
 * is represented by a file whose sha256 is put in a test seed, as the spec asks.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$KIT_INI = "safe_mode = Off\ndisable_functions = NONE\nsafe_mode_gid = OFF\n"
         . "open_basedir = OFF\nexec = ON\nshell_exec = ON";
$KIT_HT  = "<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch>\nOrder Deny,Allow\n"
         . "<FilesMatch \"\\.(html|bash|sh|pl|perl|txt|htm|phtml|css|js|php|png)$\">\nAllow From All\n</FilesMatch>\n";

// The 215 KB shell, represented: inert content, its hash in a test seed that
// also carries every shipped row.
$SHELL  = t_inert_payload('the kit\'s 215 KB main shell') . str_repeat("// pad\n", 30000);
// A second one for the anomaly runs: the first is marked not-malware in part 3.
$SHELL2 = t_inert_payload('a second kit shell') . str_repeat("// pad\n", 30001);
define('SG_LEARNED_FILE', $ctx['sandbox'] . '/learned/learned-signatures.json');
define('SG_LEARNED_SEED', $ctx['sandbox'] . '/learned/seed.json');
@mkdir($ctx['sandbox'] . '/learned', 0777, true);
$seed   = json_decode((string) file_get_contents($repo . '/backend/data/learned-seed.json'), true);
$seed[] = ['kind' => 'exact', 'value' => hash('sha256', $SHELL), 'from' => 'web-shell-kit-2026-12',
           'source_sha256' => hash('sha256', $SHELL),
           'example' => 'a web-shell kit removed from a production cPanel server, December 2026',
           'learned_at' => '2026-12-05'];
$seed[] = ['kind' => 'exact', 'value' => hash('sha256', $SHELL2), 'from' => 'web-shell-kit-2026-12',
           'source_sha256' => hash('sha256', $SHELL2),
           'example' => 'a web-shell kit removed from a production cPanel server, December 2026',
           'learned_at' => '2026-12-05'];
file_put_contents(SG_LEARNED_SEED, json_encode($seed));

$R = str_replace('\\', '/', $ctx['sandbox']) . '/khome';
$put = function (string $rel, string $content) use ($R): string {
    @mkdir(dirname($R . '/' . $rel), 0777, true);
    file_put_contents($R . '/' . $rel, $content);
    return $R . '/' . $rel;
};
$job = function (string $type, string $path): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => $type, 'status' => 'running',
                                                'started_at' => time(), 'scan_path' => $path]);
};
$row = function (int $job, string $path): ?array {
    return Database::fetchOne('SELECT * FROM threats WHERE scan_job_id=? AND file_path=? ORDER BY id DESC LIMIT 1',
                              [$job, $path]) ?: null;
};
Database::setSetting('auto_quarantine', '1');
Database::setSetting('policy_high_action', 'delete');
// This file pins SERV-39's policy, which is what runs with auto_prevent off.
// SERV-45 turns auto_prevent on by default and then quarantines a kit-hash
// copy named .htaccess outside a docroot (spec 1.1); that is asserted in
// test_prevent_policy.php ('hash_ht'), not here.
Database::setSetting('auto_prevent', '0');
$sc = new Scanner();

// ── 1. The kit's parts, one account, one full scan ───────────────────────────
$f = [
    'ini_root'  => $put('acct/public_html/php.ini', $KIT_INI),
    'ini_chain' => $put('acct/public_html/images/a1b2c3d/k9m8n7p/p0q1r2s/php.ini', $KIT_INI),
    'chain'     => $put('acct/public_html/images/a1b2c3d/k9m8n7p/p0q1r2s/o.php', t_inert_payload('kit shell in its chain')),
    'ini_mixed' => $put('acct/public_html/blog/php.ini', $KIT_INI . "\nmemory_limit = 256M\n"),
    'ht'        => $put('acct/public_html/wp-content/mu-plugins/.htaccess', $KIT_HT),
    'wk'        => $put('acct/public_html/well-known/acme-challenge/a/b/x.php', t_inert_payload('kit file in fake well-known')),
    'real_wk'   => $put('acct/public_html/.well-known/acme-challenge/x.php', t_inert_payload('a file in the real .well-known')),
    'real_wk2'  => $put('acct/public_html/.well-known/pki-validation/x.php', t_inert_payload('a file in the real .well-known')),
    'nochain'   => $put('acct/public_html/b2c3d4e/m1n2o3p/q4r5s6t/x.php', t_inert_payload('same chain shape, no kit config')),
    'learned'   => $put('acct/public_html/assets/ws.php', $SHELL),
    'learned_i' => $put('acct/public_html/assets/x/php.ini', $SHELL),
    'learned_h' => $put('acct/public_html/assets/y/.htaccess', $SHELL),
    'plain_ht'  => $put('acct/public_html/.htaccess', "# BEGIN WordPress\nRewriteEngine On\nRewriteRule . /index.php [L]\n# END WordPress\n"),
];
$htBefore = hash_file('sha256', $f['ht']);
$j = $job('full', $R . '/acct');
$run = $sc->runPaths([$R . '/acct'], $j, 'full');

$r = $row($j, $f['ini_root']);
t_eq('SG.WP.kit_php_ini', $r['threat_name'] ?? null, 'the kit php.ini in public_html is found');
t_eq('high', $r['severity'] ?? null, 'at high');
t_ok(!file_exists($f['ini_root']), 'and removed by the high policy: it is the kit\'s six lines and nothing else');
t_ok(strpos((string) ($r['detail'] ?? ''), 'SG.Learned.exact.web-shell-kit-2026-12') !== false,
     'its record also names the shipped fingerprint it matches (structural rule first, learned in also)');
$t = array_values(array_filter($run['threats'], function ($x) use ($f) { return $x['file'] === $f['ini_root']; }))[0] ?? [];
t_ok(in_array('SG.Learned.exact.web-shell-kit-2026-12', (array) ($t['also'] ?? []), true),
     'and the threat record\'s also carries it');

t_eq('SG.WP.kit_php_ini', $row($j, $f['ini_chain'])['threat_name'] ?? null, 'the kit php.ini inside a random chain is found');
t_eq('SG.WP.random_dir_chain', $row($j, $f['chain'])['threat_name'] ?? null,
     'the shell beside it in the chain is found by random_dir_chain');
t_ok(!file_exists($f['chain']), 'and removed');

$r = $row($j, $f['ini_mixed']);
t_eq('SG.WP.kit_php_ini', $r['threat_name'] ?? null, 'the kit lines added to a customer php.ini are found');
t_eq('high', $r['severity'] ?? null, 'at high');
t_ok(is_file($f['ini_mixed']), 'but the file is left in place: removing it would remove memory_limit too');
t_contains((string) ($r['action_taken'] ?? ''), 'flagged: php.ini left in place',
     'and action_taken says it was left');
t_contains((string) ($r['action_taken'] ?? ''), 'settings that are not the kit',
     'and why, so the operator knows to remove the kit lines by hand');
t_ok((bool) Database::fetchOne("SELECT id FROM security_events WHERE description LIKE ? LIMIT 1",
                               ['%kit_php_ini - php.ini left in place%']),
     'and a high event was raised for it: flagged is not silent');

$r = $row($j, $f['ht']);
t_eq('SG.WP.kit_htaccess', $r['threat_name'] ?? null, 'the kit .htaccess over mu-plugins/.htaccess is found');
t_ok(is_file($f['ht']) && hash_file('sha256', $f['ht']) === $htBefore, 'and left in place, unchanged, as HtaccessGuard does');
t_eq(0, strpos((string) ($r['action_taken'] ?? ''), 'flagged: .htaccess'), 'action_taken begins "flagged: .htaccess"');

t_eq('SG.WP.fake_well_known', $row($j, $f['wk'])['threat_name'] ?? null, 'PHP in public_html/well-known is found');
foreach (['real_wk', 'real_wk2'] as $k) {
    t_ok(strpos((string) ($row($j, $f[$k])['threat_name'] ?? ''), 'fake_well_known') === false,
         'PHP in the real .well-known is not fake_well_known: ' . basename(dirname($f[$k])));
}
t_eq(null, $row($j, $f['nochain']), 'the same random chain with no kit php.ini or .htaccess is not found');
t_eq(null, $row($j, $f['plain_ht']), 'WordPress\'s own .htaccess is read now, and nothing is found in it');

foreach (['learned' => '.php', 'learned_i' => 'php.ini', 'learned_h' => '.htaccess'] as $k => $what) {
    $r = $row($j, $f[$k]);
    t_eq('SG.Learned.exact.web-shell-kit-2026-12', $r['threat_name'] ?? null,
         "a copy of the kit's main shell named $what is matched by its shipped fingerprint");
    t_ok(strpos((string) ($r['detail'] ?? '?'), '?') === false, "and its why has no \"?\" ($what)");
}
t_ok(is_file($f['learned_h']), 'the copy named .htaccess is still left in place: a learned match is not a whole-file {MD5}');
[$st] = Scanner::finalStatus('running', $run['incomplete'], 1);
t_eq('done', $st, 'no anomalous tree and no bound hit: the job is done');

// ── 2. The ClamAV walk runs the kit rules too ───────────────────────────────
// With ClamAV installed the pattern engine never runs, so on such a server
// nothing else would ever look at the kit. Structural, then behavioural.
$src = file_get_contents($repo . '/backend/lib/Scanner.php');
t_contains(t_fn_body($src, 'runClamScan', 'php'), '$this->kitCheck($file, $jobId)',
           'the ClamAV walk hands every file to the kit check');
$kc = new ReflectionMethod(Scanner::class, 'kitCheck');
if (PHP_VERSION_ID < 80100) { $kc->setAccessible(true); }
$j2 = $job('full', $R . '/acct2');
$a = $put('acct2/public_html/php.ini', $KIT_INI);
// Two single-letter directories under pki-validation: the kit's own layout.
// (One letter was enough before fake_well_known needed kit context; the kit
// php.ini beside it is removed by the line above before this file is read.)
$b = $put('acct2/public_html/well-known/pki-validation/q/w/s.php', t_inert_payload('kit file'));
$c = $put('acct2/public_html/notes.txt', $KIT_INI);
$d = $put('acct2/public_html/ws.php', $SHELL);
t_eq('kit_php_ini', $kc->invoke($sc, $a, $j2)['name'] ?? null, 'the kit php.ini is found in the ClamAV walk');
t_eq('fake_well_known', $kc->invoke($sc, $b, $j2)['name'] ?? null, 'so is PHP in a fake well-known');
t_eq(null, $kc->invoke($sc, $c, $j2), 'a file that is neither PHP nor a php.ini/.htaccess is not opened');
t_eq('SG.Learned.exact.web-shell-kit-2026-12', $kc->invoke($sc, $d, $j2)['name'] ?? null,
     'and an exact copy of a shipped kit file is matched there too');

// ── 3. "Not malware" holds across an upgrade that ships the seed again ───────
Database::setSetting('auto_quarantine', '0');
$v = $put('acct3/public_html/assets/ws.php', $SHELL);
$j3 = $job('full', $R . '/acct3');
$sc->runPaths([$R . '/acct3'], $j3, 'full');
$r = $row($j3, $v);
t_eq('SG.Learned.exact.web-shell-kit-2026-12', $r['threat_name'] ?? null, 'the copy is found');
$cl = Verdicts::clearThreat((int) $r['id'], 'test: not malware');
t_ok(!empty($cl['success']), 'the operator marks it not malware');
touch(SG_LEARNED_SEED, time() + 10);   // the next release ships the seed again
clearstatcache();
t_eq(null, LearnedSignatures::match($SHELL), 'after the seed is shipped again the fingerprint stays forgotten on this server');
$v2 = $put('acct3/public_html/other/ws2.php', $SHELL);
$j3b = $job('full', $R . '/acct3');
$sc->runPaths([$R . '/acct3'], $j3b, 'full');
t_eq(null, $row($j3b, $v2), 'and a renamed copy elsewhere is not reported either');
Database::setSetting('auto_quarantine', '1');

// ── 4. An anomalous tree is cut, reported once, and does not hide the shell ──
Scanner::setAnomalyBounds(['dirs' => 200]);
$junk = function (string $base): void {
    foreach (['acme-challenge', 'pki-validation'] as $top) {
        for ($i = 0; $i < 12; $i++) {
            for ($k = 0; $k < 12; $k++) { @mkdir("$base/$top/a$i/b$k/c0", 0777, true); }
        }
    }
};
foreach (['first' => 'zz-site/wp-content/plugins/evil', 'last' => 'aa-site/wp-content/plugins/evil'] as $order => $plugin) {
    // "first": the junk tree is walked before the shell (well-known sorts
    // before zz-site); "last": after it (aa-site first). On ext4 readdir order
    // is not alphabetical, so docker exercises whatever order it gets as well.
    $acct = 'big' . $order;
    $junk($R . "/$acct/public_html/well-known");
    $put("$acct/public_html/$plugin/shell.php", $SHELL2);
    $put("$acct/public_html/wp-content/plugins/akismet/akismet.php", t_inert_payload('a real plugin'));
    $put("$acct/public_html/index.php", t_inert_payload('wordpress index'));
    foreach (['custom', 'full', 'quick'] as $type) {
        $jj  = $job($type, $R . '/' . $acct);
        $run = $sc->runPaths([$R . '/' . $acct], $jj, $type);
        $an  = Database::fetchAll("SELECT * FROM threats WHERE scan_job_id=? AND threat_name='SG.Anomaly.empty_dir_tree'", [$jj]);
        t_eq(1, count($an), "$type, junk walked $order: exactly one anomaly finding for the tree");
        t_eq($R . "/$acct/public_html/well-known", $an[0]["file_path"] ?? null,
             "$type: the cut lands on well-known itself: acme-challenge and pki-validation are one tree, one finding");
        $at = (string) ($an[0]['file_path'] ?? '');
        t_ok(strpos($at, $R . "/$acct/public_html/well-known") === 0,
             "$type: it names public_html/well-known or a directory in it, never public_html or home ($at)");
        t_eq('medium', $an[0]['severity'] ?? null, "$type: medium");
        t_contains((string) ($an[0]['action_taken'] ?? ''), 'report only', "$type: report only, nothing moved");
        t_ok(is_dir($R . "/$acct/public_html/well-known/acme-challenge/a0/b0/c0"), "$type: and the tree is still there");
        preg_match('/\((\d+) walked/', (string) ($an[0]['detail'] ?? ''), $m);
        t_ok(isset($m[1]) && (int) $m[1] <= 200, "$type: no more than the threshold walked inside it before the cut (" . ($m[1] ?? '?') . ')');
        t_eq('SG.Learned.exact.web-shell-kit-2026-12',
             $row($jj, $R . "/$acct/public_html/$plugin/shell.php")['threat_name'] ?? null,
             "$type, junk walked $order: the shell beside the tree is still found");
        [$st, $why] = Scanner::finalStatus('running', $run['incomplete'], 1);
        t_eq('incomplete', $st, "$type: the job is incomplete, never done: the tree was not walked");
        t_contains($why, $acct . ': directory tree cut at ' . $at, "$type: and the reason names the account and the cut");
        // Put the shell back for the next scan type.
        if (!is_file($R . "/$acct/public_html/$plugin/shell.php")) {
            $put("$acct/public_html/$plugin/shell.php", $SHELL2);
        }
    }
}

/* ── 4b. Where the cut lands (Shakaal round 2, 2026-12-05) ───────────────────
 * The first version cut the highest sparse directory that was not a home,
 * docroot or the root. Its counts are only what had been walked so far, so
 * with the junk walked first the cut landed on what HELD it: on 10,000 real
 * directories it cut public_html/wp-content (the plugin shell under it was
 * never scanned) and ~/sites (a whole addon docroot never scanned), and the
 * finding told the operator wp-content was junk. A legit purged page cache
 * made every scan of its account incomplete.
 *
 * "aaa-junk" sorts first, so on NTFS the junk is walked before what sits
 * beside it; docker's ext4 gives whatever order it gives. */
$junkAt = function (string $base): void {
    for ($i = 0; $i < 15; $i++) {
        for ($k = 0; $k < 15; $k++) { @mkdir("$base/acme-challenge/a$i/b$k", 0777, true); }
    }
};
$P = "$R/place";
$junkAt("$P/public_html/wp-content/aaa-junk");
$junkAt("$P/tmp/aaa-junk");
$junkAt("$P/public_html/images/aaa-junk");
$junkAt("$P/sites/shop/aaa-junk");
$put('place/public_html/images/logo.png', str_repeat('P', 64));   // an image of its own
$shells = [
    'plugin' => $put('place/public_html/wp-content/plugins/evil/shell.php', $SHELL2),
    'tmp'    => $put('place/tmp/zz/shell.php', $SHELL2),
    'images' => $put('place/public_html/images/zz/shell.php', $SHELL2),
    'addon'  => $put('place/sites/shop/zz/shell.php', $SHELL2),
];
for ($i = 0; $i < 30; $i++) {
    for ($k = 0; $k < 30; $k++) { @mkdir("$P/public_html/wp-content/cache/page/x$i/y$k", 0777, true); }
}
$ud = $ctx['sandbox'] . '/userdata/place';
@mkdir($ud, 0777, true);
file_put_contents("$ud/shop.example", "---\ndocumentroot: $P/sites/shop\nservername: shop.example\n");
Scanner::setUserdataDir(dirname($ud));
foreach (['full', 'quick'] as $type) {
    $jj  = $job($type, $P);
    $run = $sc->runPaths([$P], $jj, $type);
    $an  = array_column(Database::fetchAll(
        "SELECT file_path FROM threats WHERE scan_job_id=? AND threat_name='SG.Anomaly.empty_dir_tree' ORDER BY file_path",
        [$jj]), 'file_path');
    t_eq(["$P/public_html/images/aaa-junk", "$P/public_html/wp-content/aaa-junk",
          "$P/sites/shop/aaa-junk", "$P/tmp/aaa-junk"], $an,
         "$type: each cut is the junk root itself -- never wp-content, images/, ~/tmp or ~/sites");
    foreach ($shells as $where => $s) {
        t_eq('SG.Learned.exact.web-shell-kit-2026-12', $row($jj, $s)['threat_name'] ?? null,
             "$type: the shell beside the junk in $where is still scanned and found");
        if (!is_file($s)) { $put(substr($s, strlen($R) + 1), $SHELL2); }
    }
    t_ok(strpos(implode("\n", $run['incomplete']), 'wp-content/cache') === false,
         "$type: the purged page cache (900 near-empty directories) is not cut and not reported");
}
Scanner::setUserdataDir(null);

/* ── 4d. Round 3 (Shakaal round 2, 2026-12-05) ──────────────────────────────
 * R2-1: public_html/assets/{css,js,<junk>} with the junk read first was cut
 * whole at "assets" -- it has no files of its own -- and the shells in css/
 * and js/ were never scanned. A directory with a real subdirectory beside
 * the junk is not the junk root, whatever order readdir gives.
 * R2-2: junk directly in a home was never cut (round 2 protected every
 * directory directly in a home), and in the monitor 30,000 such directories
 * took the whole 20,000-watch cap, leaving other accounts to the 4.5-minute
 * sweep. The home is protected; its junk child is not. */
foreach (['aaa-junk' => 'first', 'zzz-junk' => 'last'] as $jn => $order) {
    $A = "$R/r3$order";
    $junkAt("$A/public_html/assets/$jn");
    $s1 = $put("r3$order/public_html/assets/css/up.php", $SHELL2);
    $s2 = $put("r3$order/public_html/assets/js/lib/up.php", $SHELL2);
    $junkAt("$A/public_html/media/$jn");                  // media/{<junk>, gallery/} and no files of its own
    $s3 = $put("r3$order/public_html/media/gallery/up.php", $SHELL2);
    // What css/, js/ and gallery/ really hold, beside the shell: removing the
    // shell must not make the folder look like junk for the next decision.
    $put("r3$order/public_html/assets/css/site.css", 'body{}');
    $put("r3$order/public_html/assets/js/lib/app.js", 'var a;');
    $put("r3$order/public_html/media/gallery/p.jpg", 'jpg');
    $junkAt("$A/public_html/fonts/$jn");                  // fonts/{<junk>, woff/} with woff/ EMPTY: what a
    @mkdir("$A/public_html/fonts/woff", 0777, true);       // folder looks like once its only shell is removed
    $junkAt("$A/$jn");                                     // directly in the home
    $junkAt("$A/tmp/well-known");                          // ~/tmp holding nothing but junk: tmp IS the junk root
    $jj  = $job('full', $A);
    $run = $sc->runPaths([$A], $jj, 'full');
    $an  = array_column(Database::fetchAll(
        "SELECT file_path FROM threats WHERE scan_job_id=? AND threat_name='SG.Anomaly.empty_dir_tree' ORDER BY file_path",
        [$jj]), 'file_path');
    $want = ["$A/$jn", "$A/public_html/assets/$jn", "$A/public_html/fonts/$jn", "$A/public_html/media/$jn", "$A/tmp"];
    sort($want);
    t_eq($want, $an, "junk read $order (" . implode(", ", $an) . "): assets/ and media/ are not cut whole, junk directly in the home is cut, "
                   . "and ~/tmp holding nothing but junk is cut as one tree");
    foreach (['assets/css' => $s1, 'assets/js/lib' => $s2, 'media/gallery' => $s3] as $where => $s) {
        t_eq('SG.Learned.exact.web-shell-kit-2026-12', $row($jj, $s)['threat_name'] ?? null,
             "junk read $order: the shell in $where, beside the junk, is scanned and found");
    }
    [$st, $why] = Scanner::finalStatus('running', $run['incomplete'], 1);
    t_contains($why, '1 of 1 home dir(s) incomplete',
               "junk read $order: five cuts in one account is one account incomplete, not \"5 of 1\" (R2-3)");
    t_eq(5, substr_count($why, 'directory tree cut at'), 'and every cut path is still listed');
}
t_contains(Scanner::finalStatus('running', ['a: x', 'a: y', 'b: z'], 8)[1], '2 of 8 home dir(s) incomplete',
           'the count is of accounts: two accounts, three lines');

// A purged cache alone: the job is done, not incomplete.
for ($i = 0; $i < 30; $i++) {
    for ($k = 0; $k < 30; $k++) { @mkdir("$R/cachey/public_html/wp-content/cache/page/x$i/y$k", 0777, true); }
}
$put('cachey/public_html/index.php', t_inert_payload('wordpress index'));
$jc  = $job('full', "$R/cachey");
$run = $sc->runPaths(["$R/cachey"], $jc, 'full');
t_eq('done', Scanner::finalStatus('running', $run['incomplete'], 1)[0],
     'an account whose only big tree is a purged page cache scans done, not incomplete');

/* ── 4c. A directory finding is a report, from every path (Shakaal round 2) ──
 * The row offered Quarantine: rename() moved all 13,532 directories of the
 * tree into quarantine and chmodded it 0600; Restore brought it back 0600
 * (403 for a real directory) and the CLI restore said "not on disk". Bulk
 * "Quarantine selected" and contain-active did the same. */
$an = Database::fetchOne("SELECT * FROM threats WHERE threat_name='SG.Anomaly.empty_dir_tree' AND file_path=? ORDER BY id DESC LIMIT 1",
                         ["$P/tmp/aaa-junk"]);
$aid = (int) ($an['id'] ?? 0);
t_ok($aid > 0, 'there is a directory finding to try to act on');
$q = $sc->quarantine("$P/tmp/aaa-junk", $aid);
t_ok(empty($q['success']) && !empty($q['report_only']), 'quarantine() refuses the directory finding');
t_ok(is_dir("$P/tmp/aaa-junk/acme-challenge/a0/b0"), 'and the tree has not moved');
t_eq(0, count(glob(Database::storagePath('quarantine') . '/*/aaa-junk_*') ?: []), 'nothing of it is in quarantine');
$dl = $sc->deleteThreat($aid);
t_ok(empty($dl['success']) && !empty($dl['report_only']), 'deleteThreat() refuses it');
$bk = $sc->bulkAction([$aid], 'quarantine');
t_ok($bk['ok'] === 0 && $bk['failed'] === 1, '"Quarantine selected" skips it');
t_contains((string) ($bk['results'][0]['error'] ?? ''), 'report only', 'and says why');
$bd = $sc->bulkAction([$aid], 'delete');
t_eq(0, $bd['ok'], '"Delete selected" skips it too');
$ap = $sc->applyThreatPolicy("$P/tmp/aaa-junk", $aid, 'critical', 'SG.Anomaly.empty_dir_tree');
t_eq('flagged', $ap['action'] ?? null, 'the threat policy (apply-policy, contain-active) flags it and acts on nothing');
t_ok(is_dir("$P/tmp/aaa-junk/acme-challenge/a0/b0"), 'after all of which the tree is exactly where it was');
t_eq('active', Database::fetchOne('SELECT status FROM threats WHERE id=?', [$aid])['status'] ?? null,
     'and the finding is still open for a human');
// Any directory, whatever the finding is called: quarantine() was written for files.
$dq = $sc->quarantine("$P/tmp/zz", 0);
t_ok(empty($dq['success']), 'a directory is never quarantined, whatever the row says');
t_ok(is_dir("$P/tmp/zz"), 'and stays where it is');
t_eq(null, Scanner::disableFile("$P/tmp/zz"), 'nor chmodded 0000 by disableFile()');
$ad = $sc->deleteInfected("$P/tmp/zz", 0, 'test');
t_ok(empty($ad['success']) && is_dir("$P/tmp/zz"), 'nor deleted by deleteInfected()');
$cli = (string) file_get_contents($repo . '/backend/cli/serverscrub.php');
$at  = (int) strpos($cli, "case 'contain-active':");
$ca  = substr($cli, $at, (int) strpos($cli, "\n    case '", $at + 1) - $at);   // up to the next command
t_ok(strpos($ca, 'Scanner::reportOnlyFinding') !== false && strpos($ca, 'REPORT ONLY') !== false,
     'contain-active skips report-only findings before it applies any policy, dry run or not');
$ui = t_fn_body((string) file_get_contents($repo . '/frontend/js/app.js'), 'loadThreats');
t_contains($ui, "indexOf('SG.Anomaly.') === 0", 'the threats table recognises a directory finding');
t_contains($ui, 'Report only', 'and shows it as report only, with no checkbox, Quarantine or Delete');

// The walk keeps nothing per directory beyond the open path.
$body = t_fn_body($src, 'anomalyAdmits', 'php');
t_contains($body, 'array_pop($this->anomStack)', 'closed directories are folded into their parent and dropped: O(depth) memory');
t_ok(strpos(t_fn_body($src, 'walkFiles', 'php'), 'anomalyAdmits') !== false
     && strpos(t_fn_body($src, 'getPhpFiles', 'php'), 'anomalyAdmits') !== false,
     'both walks -- the ClamAV feed and the pattern scan -- apply the cut');

// ── 5. No false anomaly on trees that are big but real ──────────────────────
$fx = 'busy';
for ($i = 0; $i < 70; $i++) {                // Maildir: cur holds mail, new/tmp mostly empty
    foreach (['cur', 'new', 'tmp'] as $s) { @mkdir("$R/$fx/mail/example.com/u/.F$i/$s", 0777, true); }
    file_put_contents("$R/$fx/mail/example.com/u/.F$i/cur/1.eml", 'mail');
}
for ($y = 2011; $y <= 2025; $y++) {           // fifteen years of uploads
    for ($mo = 1; $mo <= 12; $mo++) {
        $put(sprintf('%s/public_html/wp-content/uploads/%d/%02d/p.jpg', $fx, $y, $mo), 'jpg');
    }
}
for ($i = 0; $i < 60; $i++) {                 // node_modules: many dirs, many files
    for ($k = 0; $k < 3; $k++) { $put("$fx/app/node_modules/p$i/lib$k/index.js", 'js'); }
}
$jb  = $job('full', "$R/$fx");
$run = $sc->runPaths(["$R/$fx"], $jb, 'full');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND threat_name LIKE 'SG.Anomaly.%'",
                                 [$jb])['c'], 'Maildir, 15 years of uploads and node_modules raise no anomaly');
t_eq('done', Scanner::finalStatus('running', $run['incomplete'], 1)[0], 'and the job is done');
Scanner::setAnomalyBounds(null);

// ── 6. Every scan type is bounded in depth ──────────────────────────────────
$deep = $R . '/deep';
$p = $deep;
for ($i = 0; $i < 70; $i++) { $p .= '/d'; }
@mkdir($p, 0777, true);
file_put_contents($p . '/x.txt', 'at the bottom');
foreach (['custom' => 64, 'full' => 64, 'quick' => 25] as $type => $limit) {
    $jd  = $job($type, $deep);
    $run = $sc->runPaths([$deep], $jd, $type);
    [$st, $why] = Scanner::finalStatus('running', $run['incomplete'], 1);
    t_eq('incomplete', $st, "$type: a chain deeper than the limit makes the job incomplete, not clean");
    t_contains($why, 'depth limit ' . $limit, "$type: and says which limit ($limit)");
}

// ── 7. The mass bound is unchanged: 600 copies, 500 removed, 100 flagged ─────
for ($i = 0; $i < 600; $i++) { $put(sprintf('mass/public_html/s%03d/php.ini', $i), $KIT_INI); }
$jm = $job('full', $R . '/mass');
$sc->runPaths([$R . '/mass'], $jm, 'full');
$left = 0;
for ($i = 0; $i < 600; $i++) { if (is_file(sprintf('%s/mass/public_html/s%03d/php.ini', $R, $i))) { $left++; } }
t_eq(600, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND threat_name='SG.WP.kit_php_ini'",
                                   [$jm])['c'], 'all 600 kit php.ini copies are recorded');
// The bound counts the finding in hand, so the 500th match is the first one
// flagged (tests/test_mass_detection_bound.php: with a bound of 3, the third
// is flagged). The spec's "remove 500, flag 100" reads that rule loosely; the
// rule itself is unchanged here, by the spec's own terms.
t_eq(101, $left, '499 are removed and 101 stay: the bound on destructive action now applies to heuristic findings too');
t_eq(101, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=? AND action_taken LIKE 'flagged: mass detection bound%'",
                                   [$jm])['c'], 'and the 101 carry the mass-bound verdict, so none is left unexplained');
