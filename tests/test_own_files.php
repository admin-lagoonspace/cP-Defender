<?php
/**
 * The product quarantined its own files.
 *
 * ToolkitFolder.php named the toolkit it looks for, so alfa_web_shell took it.
 * With 4.40.2 running and the new package unpacked in /home it was gone within
 * 25 seconds; install.sh then copied what was left, said "installed
 * successfully" and returned 0, and every command after that ended in "Failed
 * opening required ToolkitFolder.php". A full scan of /usr/local/serverscrub
 * did the same to the running installation, and 4.40.2 already did it to its
 * own Heuristics.php.
 *
 * Also: an update while a scan's own clamd was running failed with "Text file
 * busy", because the backup of database/ was copied back over the program.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = str_replace('\\', '/', $ctx['repo']);
$sb   = str_replace('\\', '/', $ctx['sandbox']) . '/own';
@mkdir($sb, 0700, true);
$py = is_file($repo . '/python/python.exe') ? $repo . '/python/python.exe' : 'python3';
$put = function (string $f, string $c): string { @mkdir(dirname($f), 0755, true); file_put_contents($f, $c); return $f; };

// ══ 1. Nothing that ships matches a rule ════════════════════════════════════
// The same allowlist as make-release.sh; test_release_payload.php pins that one.
preg_match('/^for item in ([^;]+); do/m', t_shell($repo . '/scripts/make-release.sh'), $m);
$ship = [];
foreach (preg_split('/\s+/', trim($m[1] ?? '')) as $item) {
    if (is_file("$repo/$item")) { $ship[] = [$item, "$repo/$item"]; continue; }
    if (!is_dir("$repo/$item")) { continue; }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$repo/$item", FilesystemIterator::SKIP_DOTS)) as $f) {
        $rel = substr(str_replace('\\', '/', (string) $f), strlen($repo) + 1);
        // signatures.json: written by the tests before this one, taken out by make-release.sh.
        if (strpos($rel, '__pycache__') !== false || basename($rel) === 'signatures.json' || ($item === 'scripts' && strpos(basename($rel), 'cdn-') !== 0)) { continue; }
        $ship[] = [$rel, "$repo/$rel"];
    }
}
t_ok(count($ship) > 100, count($ship) . ' files ship');
$list = $put("$sb/list.json", (string) json_encode($ship));

// 4.40.2 is the version that is running while this one is unpacked beside it.
// Its rules cannot be changed any more, so the files must not match them.
$old = json_decode((string) gzdecode((string) file_get_contents(__DIR__ . '/fixtures/rules-4.40.2.json.gz')), true);
foreach ($old as $f => $c) { $put("$sb/4.40.2/$f", $c); }
putenv('SG_ROOT=' . $sb);
foreach (['this version' => $repo, '4.40.2' => "$sb/4.40.2"] as $who => $dir) {
    foreach ([[PHP_BINARY, __DIR__ . '/own_files.php', $dir], [$py, __DIR__ . '/own_files.py', $dir . '/backend/daemon/monitor.py']] as $i => $a) {
        $out = [];
        exec(implode(' ', array_map('escapeshellarg', array_merge($a, [$list]))) . ' 2>&1', $out);
        t_eq('-- done', implode("\n", array_filter($out)), ($i ? 'the monitor' : 'the scan') . " of $who finds nothing in any shipped file. "
           . 'A marker must not stand in a file in one piece: write gaco[r] in a regex, \'gaco\' . \'r\' in a string');
    }
}

// ══ 2. Its own files are known by their content ═════════════════════════════
require_once $repo . '/backend/lib/Scanner.php';
$x    = function (string $c): string { return str_replace('~', '', $c); };
$evil = $x("<?php\n\$a = '__AL~FA_SHELL_CODE';\n");     // matches a critical rule
$root = "$sb/install";
$mine = $put("$root/backend/lib/Own.php", $evil);
$was  = $put("$root/backend/lib/Was.php", $evil . "// changed\n");
$new  = $put("$root/backend/lib/cache.php", $evil . "// dropped\n");
$bits = $put("$sb/home/a/public_html/pkg/backend/lib/Own.php", $evil);
$odd  = $put("$sb/home/a/public_html/other.php", $evil . "// shell\n");
$sums = $put("$root/backend/data/package-files.sha256",
             hash('sha256', $evil) . "  backend/lib/Own.php\n" . hash('sha256', "<?php // as shipped\n") . "  backend/lib/Was.php\n");
ProductFiles::use($root, $sums);
foreach (['policy_high_action' => 'quarantine', 'auto_quarantine' => '1'] as $k => $v) { Database::setSetting($k, $v); }
$m = new ReflectionMethod(Scanner::class, 'kitCheck'); $m->setAccessible(true);
$go = function (string $f) use ($m): array {
    $id = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => '/x']);
    $r  = $m->invoke(new Scanner(), $f, $id);
    clearstatcache();
    return [$r['name'] ?? null, is_file($f)];
};
t_eq([null, true], $go($mine), 'a file exactly as it was shipped is no finding, whatever is in it');
t_eq([null, true], $go($bits), 'nor is a copy of the package in an account');
t_eq(['product_file_changed', true], $go($was), 'a changed product file is reported and stays: without it the product does not run');
$r = $go($new);
t_ok($r[0] !== null && $r[0] !== 'product_file_changed' && !$r[1], 'a file dropped into the product\'s own folder is taken away like anywhere else');
$r = $go($odd);
t_ok($r[0] !== null && !$r[1], 'and so is the same code in a site');

// ClamAV finds something in one of them: the same.
$rt = new ReflectionMethod(Scanner::class, 'recordThreat'); $rt->setAccessible(true);
$jid = (int) Database::insert('scan_jobs', ['scan_type' => 'custom', 'status' => 'running', 'started_at' => time(), 'scan_path' => '/x']);
t_eq(null, $rt->invoke(new Scanner(), $mine, 'Php.Webshell.Test-1', $jid), 'ClamAV on an intact product file: no finding');
$rt->invoke(new Scanner(), $was, 'Php.Webshell.Test-1', $jid);
clearstatcache();
t_ok(is_file($was), 'ClamAV on a changed one: it stays');
t_eq(Scanner::FLAGGED_ONLY, Database::fetchOne("SELECT action_taken AS a FROM threats WHERE file_path=? AND threat_name='Php.Webshell.Test-1'", [$was])['a'] ?? null,
     'and is there for a person to decide');

// The buttons. One click on Quarantine, or one "Quarantine selected", took a
// product file away, and the panel and every command ended in a fatal error.
$s   = new Scanner();
$tid = function (string $f, string $name) use ($jid): int {
    return (int) Database::insert('threats', ['scan_job_id' => $jid, 'file_path' => $f, 'threat_name' => $name, 'threat_type' => 'backdoor',
                                              'severity' => 'critical', 'status' => 'active', 'detected_at' => time()]);
};
$up  = "$root/backend/lib/../lib/Was.php";
foreach ([[$was, 'SG.WP.product_file_changed', 'a changed file'], [$was, 'SG.WP.alfa_web_shell', 'an older finding under another rule'],
          [$mine, 'SG.WP.alfa_web_shell', 'an older finding on an intact file'], [$up, 'SG.WP.alfa_web_shell', 'the same file by another path']] as [$f, $name, $what]) {
    $id  = $tid($f, $name);
    $all = ['quarantine' => function () use ($s, $f, $id) { return $s->quarantine($f, $id); },
            'a policy quarantine' => function () use ($s, $f, $id) { return $s->quarantine($f, $id, 'critical'); },
            'delete' => function () use ($s, $id) { return $s->deleteThreat($id); },
            'quarantine selected' => function () use ($s, $id) { return $s->bulkAction([$id], 'quarantine')['results'][0]; },
            'delete selected' => function () use ($s, $id) { return $s->bulkAction([$id], 'delete')['results'][0]; }];
    foreach ($all as $how => $do) {
        $r = $do(); clearstatcache();
        t_eq([false, true, 'active'], [$r['success'], is_file($f), Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status']], "$what, $how: refused, and the file and the finding stay");
        t_ok(strpos($r['error'] ?? '', 'belongs to ServerScrub') !== false && strpos($r['error'], 'install the same version again') !== false, 'and the message says what to do');
        if (!is_file($f)) { $put($was, $evil . "// changed\n"); $put($mine, $evil); }
    }
}
$b = $s->bulkAction([$tid($was, 'SG.WP.product_file_changed'), $tid($put($new, $evil . "// dropped\n"), 'SG.WP.alfa_web_shell')], 'quarantine');
clearstatcache();
t_eq([false, 1, 1, true, false], [$b['success'], $b['ok'], $b['failed'], is_file($was), is_file($new)], 'everything selected: the dropped file goes, the product file stays, and it is not called a success');
$r = $s->deleteThreat($tid($put($new, $evil . "// dropped\n"), 'SG.WP.alfa_web_shell')); clearstatcache();
t_eq([true, false], [$r['success'], is_file($new)], 'a file that is not ours can be deleted from our folder');
$js = (string) file_get_contents(dirname(__DIR__) . '/frontend/js/app.js');
t_ok(preg_match("/endsWith\('product_file_changed'\) \? `\s*<button[^>]*quarantineThreat\(.*?\n\s*<button[^>]*deleteThreat\(/", $js) === 1, 'the row of a changed product file offers neither button');
t_ok(strpos($js, 'setTimeout(() => el.remove(), ms)') !== false, 'a refusal stays on the screen long enough to be read');

ProductFiles::use(null, null);
$go2 = $put("$sb/home/a/public_html/pkg2/Own.php", $evil);
t_ok(!$go($go2)[1], 'with no list (a checkout, not a package) nothing is trusted');

// The monitor, the same four.
$four = $put("$sb/four.py", "import importlib.util, sys\ns = importlib.util.spec_from_file_location('m', sys.argv[1])\nm = importlib.util.module_from_spec(s)\n"
      . "s.loader.exec_module(m)\nm.log.disabled = True\nm.PRODUCT_ROOT, m.PRODUCT_LIST = sys.argv[2], sys.argv[3]\n"
      . "for f in sys.argv[4:]:\n    h = m.scan(f)\n    print(h[0].split('.')[-1] if h else '-', bool(h) and h[0].split('.')[-1] in m.REPORT_RULES)\n");
$put($new, $evil . "// dropped\n");
$out = [];
exec(implode(' ', array_map('escapeshellarg', [$py, $four, "$repo/backend/daemon/monitor.py", $root, $sums, $mine, $bits, $was, $new])) . ' 2>&1', $out);
t_eq(['- False', '- False', 'product_file_changed True', 'alfa_web_shell False'], array_map('trim', $out), 'the monitor decides the same');

// 4.40.2 learned two fingerprints from a copy of its own rules.
$w = json_decode((string) file_get_contents($repo . '/backend/data/withdrawn-false-positives.json'), true);
t_ok(in_array(hash('sha256', $old['backend/lib/Heuristics.php']), array_column($w['official']['files'], 'sha256'), true), 'they are forgotten at the update');

// ══ 3. The package says what is in it, and the installer checks ═════════════
$mk = t_shell($repo . '/scripts/make-release.sh');
t_ok(strpos($mk, 'package-files.sha256') !== false && strpos($mk, 'package-files.sha256') < strpos($mk, 'zip -rq'), 'make-release.sh writes the list before it packs');
t_contains((string) file_get_contents($repo . '/scripts/build.py'), 'package-files.sha256', 'and so does build.py');
$ins = t_shell($repo . '/install.sh');
$first = strpos($ins, "  _sg_check_package \"");
t_ok($first !== false && $first < strpos($ins, 'section "Migrating') && $first < strpos($ins, 'systemctl stop'), 'the package is checked before anything is changed');
$again = strpos($ins, '_sg_check_package ', strpos($ins, 'Stopped running service'));
t_ok($again !== false && $again < strpos($ins, 'Removed stale code dir'), 'again once the monitor is stopped, before the old code is removed');
t_ok(strpos($ins, '_sg_check_installed "$INSTALL_DIR"', strpos($ins, 'cp -r "${SCRIPT_DIR}/backend"')) !== false, 'and the installed files after copying');
$tst = t_shell($repo . '/test.sh');
t_contains($tst, 'serverscrub.php" version', 'the last check starts the command line: a dead one is never a success');

$upd = t_shell($repo . '/update.sh');
t_contains($upd, '! -name scan-av -exec cp -a', 'the running scan daemon\'s program is not in the copy that is put back');
t_ok(preg_match('/\*\/database\b.*\n?.*continue/', $upd) === 1, 'and the database, which an update does not touch, is not written over while scans use it');

if (DIRECTORY_SEPARATOR !== '/') { echo "  NOTE  the installer itself runs in docker/compose.yml\n"; return; }
$pkg = "$sb/pkg";
foreach (['backend/lib/A.php' => '<?php // a', 'backend/lib/B.php' => '<?php // b', 'frontend/index.html' => 'x', 'VERSION' => "9.9.9\n"] as $f => $c) { $put("$pkg/$f", $c); }
copy("$repo/install.sh", "$pkg/install.sh");
$seal = function () use ($pkg) {
    @mkdir("$pkg/backend/data", 0755, true);
    shell_exec('cd ' . escapeshellarg($pkg) . ' && find . -type f ! -name package-files.sha256 | sed "s#^\./##" | xargs sha256sum > backend/data/package-files.sha256');
};
$inst = function () use ($pkg): array {
    $o = []; exec('TERM=dumb bash ' . escapeshellarg("$pkg/install.sh") . ' --mode standalone --no-deps < /dev/null 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
// Never the good case here: that would be a real installation.
$seal(); unlink("$pkg/backend/lib/A.php");
[$rc, $o] = $inst();
t_eq(1, $rc, 'a file of the package is missing: the installer fails');
t_contains($o, 'backend/lib/A.php', 'and names it');
t_contains($o, 'Nothing was changed', 'and says that nothing was changed');
$put("$pkg/backend/lib/A.php", '<?php // other');
[$rc, $o] = $inst();
t_ok($rc === 1 && strpos($o, 'backend/lib/A.php') !== false, 'a file that differs: the same');
unlink("$pkg/backend/data/package-files.sha256");
[$rc, $o] = $inst();
t_ok($rc === 1 && strpos($o, 'package-files.sha256') !== false, 'no list at all: not a whole package');
$put("$pkg/backend/lib/A.php", '<?php // a'); $seal();
$fn = preg_match('/^_sg_check_files\(\) \{.*?^\}/ms', (string) file_get_contents("$repo/install.sh"), $m) ? $m[0] : '';
$o = []; exec('bash -c ' . escapeshellarg($fn . "\n_sg_check_files " . escapeshellarg($pkg) . ' && echo good'), $o);
t_eq(['good'], $o, 'a whole package passes');
