<?php
/**
 * SERV-137 golden fixture: a cPanel server's account and userdata files, and
 * what each caller that read them returned. Included by
 * test_site_inventory_golden.php; run directly (`php thisfile <out.json>`)
 * against the code BEFORE SERV-137 to (re)write the golden answers.
 */
function sg137_fixture(string $sb): void {
    $w = function (string $rel, string $c) use ($sb): void { @mkdir(dirname("$sb/$rel"), 0755, true); file_put_contents("$sb/$rel", $c); };
    $w('cp/users/alice', "DNS=alice.example\nDNS1=addon.example\nDNS2=sub.alice.example\nPHPVERSION=ea-php82\n");
    $w('cp/users/bob', "DNS=bob.example\nPHPVERSION=ea-php74\n");
    $w('cp/users/root', "DNS=host.example\n");
    $w('cp/users/nohome', "DNS=nohome.example\n");
    $w('cp/userdata/alice/main', "main_domain: alice.example\n");
    $w('cp/userdata/alice/alice.example', "documentroot: $sb/home/alice/public_html\nservername: alice.example\n");
    $w('cp/userdata/alice/alice.example_SSL', "documentroot: $sb/home/alice/public_html\nservername: alice.example\n");
    $w('cp/userdata/alice/addon.example', "documentroot: $sb/home/alice/addon\nservername: addon.example\n");
    $w('cp/userdata/alice/sub.alice.example', "documentroot: $sb/srv/sub\nservername: sub.alice.example\n");
    $w('cp/userdata/alice/alice.example.cache', "documentroot: /nowhere\n");
    $w('cp/userdata/bob/bob.example', "documentroot: $sb/home/bob/public_html\nservername: bob.example\n");
    $w('passwd', "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::$sb/home/alice:/bin/bash\nbob:x:1002:1002::$sb/home/bob:/bin/bash\n");
    foreach (['home/alice/public_html', 'home/alice/addon', 'home/bob/public_html', 'srv/sub'] as $d) { @mkdir("$sb/$d", 0755, true); }
}

/** What every seam-able caller answers, with the sandbox replaced by "@". */
function sg137_answers(string $repo, string $sb): array {
    require_once $repo . '/backend/lib/Scanner.php';
    require_once $repo . '/backend/lib/Prevent.php';
    require_once $repo . '/backend/lib/Heuristics.php';
    require_once $repo . '/backend/lib/CMSGuard.php';
    Database::setSetting('scan_paths', "$sb/home");
    Scanner::setCpanelUsersDir("$sb/cp/users");
    Scanner::setUserdataDir("$sb/cp/userdata");
    Heuristics::setCpanelUsersDir("$sb/cp/users");
    putenv("SG_USERDATA_DIR=$sb/cp/userdata");
    putenv("SG_NOSCAN_USERDATA=$sb/cp/userdata");
    putenv("SG_NOSCAN_PASSWD=$sb/passwd");
    if (method_exists('Prevent', 'resetCache')) { Prevent::resetCache(); }
    if (method_exists('Heuristics', 'resetNoScan')) { Heuristics::resetNoScan(); }
    $priv = function (string $cls, string $m, array $a = []) {
        $r = new ReflectionMethod($cls, $m); if (PHP_VERSION_ID < 80100) { $r->setAccessible(true); } return $r->invokeArgs(null, $a);
    };
    $roots = Heuristics::accountRoots(); sort($roots);
    $pd = array_keys(Prevent::docroots()); sort($pd);
    $sd = array_keys($priv('Scanner', 'docroots')); sort($sd);
    $cms = (new CMSGuard(["$sb/nowhere"], "$sb/cp/userdata"))->candidateDocroots(); sort($cms);
    $out = [
        'scanner_accounts' => Scanner::listAccounts(),
        'scanner_docroots' => $sd,
        'prevent_docroots' => $pd,
        'noscan_roots'     => $roots,
        'cms_docroots'     => $cms,
        'domains_alice'    => $priv('Heuristics', 'accountDomains', ['/home/alice/public_html/x']),
        'domains_bob'      => $priv('Heuristics', 'accountDomains', ['/home/bob/public_html/x']),
        'domains_none'     => $priv('Heuristics', 'accountDomains', ['/home/carol/public_html/x']),
    ];
    return json_decode(str_replace(str_replace('/', '\/', $sb), '@', json_encode($out)), true);
}

if (PHP_SAPI === 'cli' && realpath($argv[0] ?? '') === realpath(__FILE__)) {
    $ctx = require dirname(__DIR__) . '/bootstrap.php';
    $sb = str_replace('\\', '/', $ctx['sandbox']) . '/g137';
    sg137_fixture($sb);
    file_put_contents($argv[1], json_encode(sg137_answers($ctx['repo'], $sb), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    echo "written\n";
}
