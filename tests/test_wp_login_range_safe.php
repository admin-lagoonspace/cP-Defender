<?php
/**
 * A /24 is blocked only when that is shown to lock no customer out (SERV-183).
 *
 * On 21 Dec 2026 an automatic block locked a genuine customer out of a live
 * server. The first version of the range block (591d9b34) would have done the
 * same to 256 addresses at a time: it counted every wp-login.php POST, the
 * successful ones too, asked nothing about who else is in the range, skipped
 * the crawler check that single addresses get, needed JetBackup's addresses
 * typed into the allow list, and an "unblock" CSF did not carry out was
 * reported as done. Every case here is one of those.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/WPLoginGuard.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$sys = "$sb/sys"; $dl = "$sb/domlogs";
foreach ([$dl, "$sys/usr/sbin", "$sys/usr/local/cpanel/logs", "$sys/var/log", "$sb/csf"] as $d) @mkdir($d, 0755, true);
WPLoginGuard::$dirs = [$dl];
WPLoginGuard::$csfDir = "$sb/csf";
SignedInUse::$root = $sys;
NetworkGuard::$procDir = "$sb/no-proc";
file_put_contents("$sb/resolv.conf", "nameserver 8.8.8.8\n"); NetworkGuard::$resolvConf = "$sb/resolv.conf";
Database::setSetting('ng_update_ips', json_encode(['ts' => time(), 'ips' => ['192.0.2.10']]));   // no DNS in a test
Database::setSetting('signin_since', '1');

$now = time() - time() % 60;
WPLoginGuard::$clock = function () use (&$now) { return $now; };
$blocked = [];
WPLoginGuard::$blocker = function (string $t, string $reason, int $secs) use (&$blocked) { $blocked[$t] = $secs; return ['success' => true]; };
WPLoginGuard::$denyList = function () use (&$blocked) { return array_map('strval', array_keys($blocked)); };

$log = "$dl/shop.test-ssl_log"; $plain = "$dl/shop.test";
$hit = function (string $ip, string $req, int $code, string $ref = '-') use (&$now) {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', $now - 60) . ' +0000] "' . $req . ' HTTP/1.1" ' . $code . ' 512 "' . $ref . '" "Mozilla/5.0"' . "\n";
};
$R = '185.220.110';
$attack = function (int $code = 200, string $uri = '/wp-login.php') use ($hit, $R) {
    $s = '';
    for ($i = 1; $i <= 30; $i++) $s .= str_repeat($hit("$R.$i", "POST $uri", $code), 2);   // 60 tries, 2 each: 21 Dec
    return $s;
};
$fresh = function () use (&$blocked, &$log, $plain, $sys) {
    WPLoginGuard::ensureSchema(); SignedInUse::ensureSchema();
    foreach (['wpl_hits', 'wpl_blocks', 'wpl_offsets', 'signin_seen', 'signin_offsets', 'blocked_ips'] as $t) Database::query("DELETE FROM $t");
    file_put_contents($log, ''); file_put_contents($plain, '');
    foreach (glob("$sys/usr/sbin/*") as $f) unlink($f);
    foreach (array_merge(glob("$sys/var/log/*"), glob("$sys/usr/local/cpanel/cpsrvd"), glob("$sys/usr/local/cpanel/logs/*")) as $f) unlink($f);
    $blocked = [];
};
$why = function () use ($R) {
    $r = Database::fetchOne('SELECT status, reason FROM wpl_blocks WHERE ip = ? ORDER BY id DESC LIMIT 1', ["$R.0/24"]);
    return $r ? $r['status'] . ': ' . $r['reason'] : 'nothing recorded';
};
$range = function () use (&$blocked, $R) { return isset($blocked["$R.0/24"]); };

// ── The control: with nobody else in it, the 21 Dec range is blocked ────────
$fresh(); file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok($range(), 'an attack range nobody else uses is still blocked: ' . $why());

// ── 1. Only failed sign-ins count ───────────────────────────────────────────
foreach ([[302, '/wp-login.php', 'successful sign-ins (302)'], [200, '/wp-login.php?action=lostpassword', 'lost-password forms'],
          [200, '/xmlrpc.php', 'xmlrpc.php posts, whose answer does not say (an app or Jetpack)'], [503, '/wp-login.php', 'answers from a site that is down']] as [$c, $u, $what]) {
    $fresh(); file_put_contents($log, $attack($c, $u)); $r = WPLoginGuard::run();
    t_ok(!$blocked && $r['ranges_over'] === 0, "60 $what from one /24 are not an attack");
}
$fresh(); file_put_contents($plain, $attack(302)); WPLoginGuard::run();
t_eq(0, (int) Database::fetchOne('SELECT COUNT(*) AS c FROM signin_seen')['c'], 'the redirect from HTTP to HTTPS is not taken for a sign-in');

// ── 1. A customer in the range ──────────────────────────────────────────────
$C = "$R.200";
foreach ([
    'the WordPress dashboard'  => $hit($C, 'GET /wp-admin/index.php', 200),
    'a WordPress sign-in'      => $hit($C, 'POST /wp-login.php', 302),
    'a shop account sign-in'   => $hit($C, 'POST /my-account/', 302),
    'a shop order'             => $hit($C, 'GET /checkout/order-received/881/?key=x', 200),
    'a page read in a browser' => $hit($C, 'GET /wp-content/themes/a/style.css?ver=1', 200, 'https://shop.test/'),
] as $what => $line) {
    $fresh(); file_put_contents($log, $line . $attack()); WPLoginGuard::run();
    t_ok(!$range() && strpos($why(), $C) !== false, "A RANGE WITH A CUSTOMER IN IT IS NOT BLOCKED ($what): " . $why());
}
foreach ([
    'admin-ajax.php'                  => $hit($C, 'POST /wp-admin/admin-ajax.php', 200),
    'a signed-out dashboard request'  => $hit($C, 'GET /wp-admin/', 302),
    'the sign-in page\'s own styles'  => $hit($C, 'GET /wp-admin/css/login.min.css', 200, 'https://shop.test/wp-login.php'),
] as $what => $line) {
    $fresh(); file_put_contents($log, $line . $attack()); WPLoginGuard::run();
    t_ok($range(), "$what does not pass for a customer: " . $why());
}

$svc = [
    'cPanel' => ['/usr/local/cpanel/cpsrvd', '/usr/local/cpanel/logs/access_log',
                 "$C - bob [12/21/2026:08:00:00 -0000] \"GET /cpsess1234567890/frontend/jupiter/index.html HTTP/1.1\" 200 0 \"-\" \"M\" \"s\" \"-\" 2083\n",
                 "$C - - [12/21/2026:08:00:00 -0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"M\"\n"],
    'mail (Dovecot)' => ['/usr/sbin/dovecot', '/var/log/maillog',
                 "Dec 21 08:00:00 host dovecot[9]: imap-login: Login: user=<a@shop.test>, method=PLAIN, rip=$C, lip=192.0.2.1, mpid=77, TLS, session=<abc>\n",
                 "Dec 21 08:00:00 host dovecot[9]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a@shop.test>, method=PLAIN, rip=$C, lip=192.0.2.1, TLS, session=<abc>\n"],
    'mail (Exim)' => ['/usr/sbin/exim', '/var/log/exim_mainlog',
                 "2026-12-21 08:00:00 1abcde-000001-AB <= a@shop.test H=(phone) [$C]:50001 P=esmtpsa X=TLS1.3:x:256 CV=no A=dovecot_login:a@shop.test S=900\n",
                 "2026-12-21 08:00:00 1abcde-000001-AB <= x@else.test H=mx.else.test [$C]:25 P=esmtps S=900\n"],
    'FTP' => ['/usr/sbin/pure-ftpd', '/var/log/messages',
                 "Dec 21 08:00:00 host pure-ftpd[5]: (?@$C) [INFO] bob is now logged in\n",
                 "Dec 21 08:00:00 host pure-ftpd[5]: (?@$C) [WARNING] Authentication failed for user [bob]\n"],
    'SSH' => ['/usr/sbin/sshd', '/var/log/secure',
                 "Dec 21 08:00:00 host sshd[5]: Accepted publickey for bob from $C port 50000 ssh2: RSA SHA256:x\n",
                 "Dec 21 08:00:00 host sshd[5]: Failed password for bob from $C port 50000 ssh2\n"],
];
foreach ($svc as $name => [$bin, $file, $good, $bad]) {
    $fresh(); touch($sys . $bin); file_put_contents($sys . $file, $good); file_put_contents($log, $attack()); WPLoginGuard::run();
    t_ok(!$range() && strpos($why(), $C) !== false, "A RANGE WITH A SUCCESSFUL SIGN-IN IN IT IS NOT BLOCKED ($name): " . $why());
    $fresh(); touch($sys . $bin); file_put_contents($sys . $file, $bad); file_put_contents($log, $attack()); WPLoginGuard::run();
    t_ok($range(), "a line that is no sign-in does not protect the range ($name): " . $why());
}
// Signed in three weeks ago, not today.
$fresh(); SignedInUse::note([$C => 'mail (Dovecot)'], $now - 21 * 86400); file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok(!$range(), 'a sign-in three weeks ago still protects the range');

// ── What could not be checked is not "nobody is there" ──────────────────────
$fresh(); touch("$sys/usr/sbin/dovecot"); LogTrust::$runner = function ($c) { return ['code' => 127, 'out' => '']; };
file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok(!$range() && strpos($why(), 'Dovecot') !== false, 'MAIL SIGN-INS THAT CANNOT BE READ STOP THE RANGE BLOCK: ' . $why());
LogTrust::$runner = null;
$fresh(); Database::setSetting('signin_since', (string) ($now - 3600)); file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok(!$range() && strpos($why(), 'day') !== false, 'no range is blocked in the first day, before anybody\'s sign-in was seen: ' . $why());
Database::setSetting('signin_since', '1');

// A customer who mistypes during somebody else's attack on his site.
$fresh(); $s = $hit('45.90.1.7', 'GET /wp-admin/', 200) . str_repeat($hit('45.90.1.7', 'POST /wp-login.php', 200), 7);
for ($i = 1; $i <= 20; $i++) $s .= str_repeat($hit("45.91.$i.9", 'POST /wp-login.php', 200), 6);
file_put_contents($log, $s); WPLoginGuard::run();
t_ok(!isset($blocked['45.90.1.7']) && isset($blocked['45.91.1.9']), 'under a site-wide attack the attackers over 5 tries are blocked, the customer who signed in here is not');

// ── 2. Crawlers and known services, as for one address ──────────────────────
$fresh();
$run = []; $rules = '';
$bp = new ReflectionProperty('FirewallEngine', 'backend'); if (PHP_VERSION_ID < 80100) $bp->setAccessible(true);
$bp->setValue(null, 'iptables');
FirewallEngine::setRunner(function ($c) use (&$run) { $run[] = $c; return ['out' => '', 'code' => strpos($c, ' -C ') !== false ? 1 : 0]; });
foreach (['66.249.66.0/24' => 'Googlebot', '40.77.167.0/24' => 'Bingbot', '172.67.178.0/24' => 'Cloudflare', '157.55.0.0/16' => 'Bingbot'] as $c => $who) {
    $r = (new Firewall())->blockRange($c, 'test', 3600);
    t_ok(empty($r['success']) && strpos((string) $r['error'], $who) !== false, "$c is refused: it holds $who");
}
$memo = new ReflectionProperty('GoodBots', 'memo'); if (PHP_VERSION_ID < 80100) $memo->setAccessible(true);
$memo->setValue(null, ['185.220.111.5' => 'Applebot', '185.220.111.4' => null]);
$r = (new Firewall())->blockRange('185.220.111.0/24', 'test', 3600, 'wp_login', ['185.220.111.4', '185.220.111.5']);
t_ok(empty($r['success']) && strpos((string) $r['error'], 'Applebot') !== false, 'a range where one address seen is a crawler by reverse DNS is refused');
t_eq([], preg_grep('/ -I /', $run), 'and no refused range reached the firewall');
FirewallEngine::setRunner(null);

file_put_contents("$sb/csf/csf.allow", "# mine\nInclude /etc/csf/cpanel.allow\n198.18.0.1 # x\n");
file_put_contents("$sb/csf/cpanel.allow", "tcp|in|d=2087|s=$R.77 # cPanel\n");
$fresh(); file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok(!$range() && strpos($why(), 'CSF allow list') !== false, 'a range holding an address in CSF\'s allow list (cPanel\'s included file) is not blocked: ' . $why());
unlink("$sb/csf/csf.allow");

// ── 3. JetBackup, with nothing in the allow list ────────────────────────────
t_eq('', (string) Database::setting('bf_whitelist', ''), 'precondition: the allow list is empty');
$api = json_encode(['data' => ['destinations' => [
    ['type' => 'Local', 'options' => ['path' => '/backup', 'host' => '203.0.113.1']],
    ['type' => 'SSH', 'options' => ['host' => 'backup.example.test', 'port' => 22, 'username' => 'u']],
    ['type' => 'S3', 'options' => ['endpoint' => 'https://s3.example.test:9000/x']]]]]);
$jet = function () use ($api, $sys, $R) {
    TrustedSoftware::reset(); TrustedSoftware::$sysRoot = $sys;
    Database::setSetting(TrustedSoftware::ADDR_KEY, '');
    TrustedSoftware::$runner = function ($a) use ($api) { return $a[0] === 'jetbackup5api' ? [0, $api] : [127, '']; };
    TrustedSoftware::$resolver = function ($h) use ($R) { return ['backup.example.test' => ["$R.90"], 's3.example.test' => ['45.95.1.1']][$h] ?? []; };
};
@mkdir("$sys/usr/local/jetapps", 0755, true); $jet();
t_eq(["$R.90", '45.95.1.1'], TrustedSoftware::serviceAddresses(), 'JetBackup\'s remote destinations are asked of JetBackup itself; a local one has no address');
$fresh(); $jet(); file_put_contents($log, $attack()); WPLoginGuard::run();
t_ok(!$range() && strpos($why(), 'JetBackup') !== false, 'A RANGE HOLDING JETBACKUP\'S SERVER IS NOT BLOCKED, WITH NO ALLOW LIST: ' . $why());
$fresh(); $jet(); file_put_contents($log, str_repeat($hit("$R.90", 'POST /wp-login.php', 200), 30)); WPLoginGuard::run();
t_eq([], $blocked, 'nor is that address blocked alone, whatever it is counted for');
t_ok(in_array("$R.90", NetworkGuard::neverBlock(), true) && isset(HttpFlood::neverBlock()["$R.90"]), 'the port-scan, connection-flood and HTTP-flood guards leave it alone too');

// A process JetBackup started (ssh) and its connection; an account's look-alike.
$hex = function (string $ip) { return strtoupper(implode('', array_reverse(array_map(function ($o) { return sprintf('%02x', $o); }, explode('.', $ip))))); };
$P = "$sys/proc"; @mkdir("$P/net", 0755, true);
foreach ([[10, 1, '/usr/local/jetapps/usr/bin/jetbackup5', 501], [11, 10, '/usr/bin/ssh', 502], [12, 1, '/home/bob/usr/local/jetapps/x', 503]] as [$pid, $pp, $exe, $in]) {
    @mkdir("$P/$pid/fd", 0755, true); file_put_contents("$P/$pid/stat", "$pid (x y) S $pp 0 0"); file_put_contents("$P/$pid/exe", $exe); file_put_contents("$P/$pid/fd/3", "socket:[$in]");
}
$t = "  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n";
foreach ([['45.96.1.1', 501], ['45.96.1.2', 502], ['45.96.1.3', 503]] as $i => [$ip, $in]) $t .= "   $i: 0A000001:9C40 " . $hex($ip) . ":0016 01 00000000:00000000 00:00000000 00000000 0 0 $in 1\n";
file_put_contents("$P/net/tcp", $t);
$jet(); $a = TrustedSoftware::serviceAddresses();
t_ok(in_array('45.96.1.1', $a, true) && in_array('45.96.1.2', $a, true), 'addresses JetBackup, and the ssh it started, are connected to are found: ' . implode(' ', $a));
t_ok(!in_array('45.96.1.3', $a, true), 'a program in an account\'s own "jetapps" folder protects nobody');
file_put_contents("$P/net/tcp", strtok($t, "\n") . "\n");
$keep = Database::setting(TrustedSoftware::ADDR_KEY, ''); $jet(); Database::setSetting(TrustedSoftware::ADDR_KEY, $keep);
t_ok(in_array('45.96.1.2', TrustedSoftware::serviceAddresses(), true), 'and remembered when the backup is not running');
TrustedSoftware::reset();

// ── 4. CSF and firewalld: block, read back, unblock ─────────────────────────
WPLoginGuard::$blocker = null; WPLoginGuard::$denyList = null;
$deny = "$sb/csf/csf.deny"; FirewallEngine::$csfDeny = $deny;
$rich = []; $stuck = false; $noSave = false;
// CSF as it is (csf.pl dodeny/dokill): exit 0 whatever happens, one line in csf.deny.
$fw = function ($c) use (&$run, &$rich, &$stuck, &$noSave, $deny) {
    $run[] = $c;
    if (preg_match('#(?:^|\s)(-dr|-d) \W?([0-9./]+)#', $c, $m)) {
        $l = array_filter(explode("\n", (string) @file_get_contents($deny)));
        if ($m[1] === '-d') $l[] = $m[2] . ' # ServerScrub - Mon Dec 21';
        elseif (!$stuck) $l = array_filter($l, function ($x) use ($m) { return strpos($x, $m[2] . ' ') !== 0; });
        file_put_contents($deny, implode("\n", $l) . "\n");
    } elseif (preg_match('#--(add|remove)-rich-rule=.*?source address=\W*([0-9.]+/\d+)#', $c, $m)) {   // Windows quoting drops the inner quotes
        $k = strpos($c, '--permanent') !== false ? 'saved' : 'running';
        if ($noSave && $k === 'saved') return ['out' => 'Error: cannot write', 'code' => 1];
        $m[2] = 'rule family="ipv4" source address="' . $m[2] . '" drop';
        if ($m[1] === 'add') $rich[$k][$m[2]] = true; else unset($rich[$k][$m[2]]);
    } elseif (strpos($c, '--list-rich-rules') !== false) {
        return ['out' => implode("\n", array_keys($rich['running'] ?? [])), 'code' => 0];
    }
    return ['out' => '', 'code' => 0];
};
foreach (['csf', 'firewalld'] as $b) {
    $fresh(); file_put_contents($deny, "$R.0 # one address\n"); $rich = []; $stuck = false; $run = [];
    $bp->setValue(null, $b); FirewallEngine::setRunner($fw);
    file_put_contents($log, $attack()); WPLoginGuard::run();
    t_ok(in_array("$R.0/24", FirewallEngine::listBlocked(), true) && strpos($why(), 'blocked: WordPress') === 0, "$b: the range is blocked and read back as a range: " . $why());
    $p = WPLoginGuard::panel()['blocks'][0];
    t_eq(["$R.0/24", 'blocked'], [$p['ip'], $p['status']], "$b: the panel shows the range as blocked");
    $row = Database::fetchOne('SELECT * FROM blocked_ips WHERE ip_address = ?', ["$R.0/24"]);
    t_ok($row && !(int) $row['permanent'] && abs((int) $row['expires_at'] - time() - 3600) < 30, "$b: it ends by itself after 60 minutes");
    t_eq(1, count(array_filter((new Firewall())->getBlockedIPs(), function ($x) use ($R) { return $x['ip_address'] === "$R.0/24"; })), "$b: and is in the Firewall page's blocked list");

    // ── 5. One click undoes it, and it stays undone ──
    $u = (new Firewall())->unblockIP("$R.0/24");
    t_ok(!empty($u['success']) && !in_array("$R.0/24", FirewallEngine::listBlocked(), true), "$b: one unblock removes the range");
    t_eq('released', WPLoginGuard::panel()['blocks'][0]['status'], "$b: the panel says a person released it");
    file_put_contents($log, $attack(), FILE_APPEND); WPLoginGuard::run();
    t_ok(!in_array("$R.0/24", FirewallEngine::listBlocked(), true), "$b: THE NEXT RUN DOES NOT BLOCK A RANGE A PERSON JUST RELEASED");
}
t_eq([], $rich['saved'] ?? [], 'firewalld: the saved rule is gone too, so a reload does not bring it back');

$bp->setValue(null, 'firewalld'); $fresh(); $rich = []; $noSave = true;
$r = (new Firewall())->blockRange("$R.0/24", 'test', 3600);
t_ok(empty($r['success']) && empty($rich['running']), 'firewalld: a range that cannot be saved is not left half blocked with no record of it');
$noSave = false; (new Firewall())->blockRange("$R.0/24", 'test', 3600); $noSave = true;
$u = (new Firewall())->unblockIP("$R.0/24");
t_ok(empty($u['success']) && Database::fetchOne('SELECT id FROM blocked_ips WHERE ip_address = ?', ["$R.0/24"]), 'firewalld: a saved rule left behind is not "unblocked": the next reload would bring it back');
$noSave = false;

// CSF that keeps the line and still exits 0: not "unblocked".
$fresh(); $bp->setValue(null, 'csf'); file_put_contents($deny, ''); (new Firewall())->blockRange("$R.0/24", 'test', 3600);
$stuck = true; $u = (new Firewall())->unblockIP("$R.0/24");
t_ok(empty($u['success']) && Database::fetchOne('SELECT id FROM blocked_ips WHERE ip_address = ?', ["$R.0/24"]), 'AN UNBLOCK CSF DID NOT CARRY OUT IS A FAILURE, and the row stays so expiry tries again');
$stuck = false; Database::query('UPDATE blocked_ips SET expires_at = 1');
t_ok(Firewall::expireBlocks()['released'] === 1 && FirewallEngine::listBlocked() === [], 'the expired range leaves csf.deny');
$fresh(); WPLoginGuard::$blocker = function () { return ['success' => true]; }; WPLoginGuard::$denyList = function () use ($R) { return ["$R.0/24"]; };
file_put_contents($log, $attack()); WPLoginGuard::run(); $now += 3700;
t_eq('expired', WPLoginGuard::panel()['blocks'][0]['status'], 'a range block past its time is shown as ended');

// ── The panel's one click ───────────────────────────────────────────────────
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'loadWpLogin', 'js'), 'onclick="wplUnblock(', 'the sign-in card has an Unblock button on each block');
t_contains(t_fn_body($js, 'loadFirewallStages', 'js'), 'rangeTag(b.ip_address)', 'the Firewall page marks a range as a range');

FirewallEngine::setRunner(null); $bp->setValue(null, null); FirewallEngine::$csfDeny = '/etc/csf/csf.deny';
WPLoginGuard::$clock = null; WPLoginGuard::$blocker = null; WPLoginGuard::$denyList = null; WPLoginGuard::$dirs = null; WPLoginGuard::$csfDir = '/etc/csf';
SignedInUse::$root = ''; $memo->setValue(null, []);
