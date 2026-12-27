<?php
/**
 * Site owners on a plain Linux server get their own page (SERV-142).
 *
 * On cPanel each hosting customer opens ServerScrub inside their own cPanel
 * and sees their own account. The standalone panel, until 4.41.2, had one
 * login: the administrator's. Every site owner on a plain Linux server was
 * either given the root panel or nothing. Asked for: "there should be
 * absolutely no difference in both installations" (18 Dec 2026); decided the
 * same day that the administrator makes each owner's login in ServerScrub
 * and that Linux system passwords are never used.
 *
 * What would be a breach here, and is asserted against:
 *   - an owner's session opening an administrator's route, or the reverse;
 *   - one owner seeing or restoring another owner's file, also with a
 *     crafted id or a path like /home/alice2 next to /home/alice;
 *   - a Linux password, or a password kept in a readable form;
 *   - a set-password link working twice;
 *   - a disabled or deleted login, or owner sign-in switched off, still
 *     having a working session;
 *   - an inventory that failed shown as "no sites", empty and green.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];
require_once $repo . '/backend/lib/OwnerLogins.php';
require_once $repo . '/backend/lib/OwnerSites.php';
require_once $repo . '/backend/lib/OwnerPortal.php';
require_once $repo . '/backend/lib/OwnerApi.php';

/** A fixed answer for the site inventory (SERV-137 is built separately). */
final class StubSites implements OwnerSiteSource
{
    public $map = [];
    public $fail = '';
    public function sitesOf(string $user): ?array { return $this->fail !== '' ? null : ($this->map[$user] ?? []); }
    public function lastError(): string { return $this->fail; }
}
$stub = new StubSites();
$stub->map = [
    'alice' => [['domain' => 'alice.test', 'aliases' => ['www.alice.test'], 'docroot' => '/var/www/alice-shop/', 'source' => 'nginx vhost']],
    'bob'   => [['domain' => 'bob.test', 'aliases' => [], 'docroot' => '/home/bob/public_html', 'source' => 'nginx vhost']],
];
OwnerSites::useSource($stub);
OwnerLogins::$lookup = function (string $u): ?array {
    $users = ['alice' => 1001, 'bob' => 1002, 'alice2' => 1003, 'daemon' => 2];
    return isset($users[$u]) ? ['uid' => $users[$u], 'dir' => '/home/' . $u] : null;
};
OwnerPortal::$home = function (string $u): ?string { return in_array($u, ['alice', 'bob', 'alice2'], true) ? '/home/' . $u : null; };

// ── Owner sign-in: on for a new install, off on an upgrade ─────────────────
t_eq('1', Database::setting('owner_signin_enabled', ''), 'a NEW install has owner sign-in on, as the spec says');
if (function_exists('proc_open') && extension_loaded('pdo_sqlite')) {
    // An upgrade: a database that already had its settings table.
    $old = "$sandbox/upgrade";
    @mkdir("$old/database", 0700, true);
    $pdo = new PDO("sqlite:$old/database/serverscrub.db");
    $pdo->exec("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER NOT NULL DEFAULT 0)");
    // What every earlier install has: 4.43.0 tells an upgrade by installed_at (SERV-47).
    $pdo->exec("INSERT INTO settings (key, value) VALUES ('installed_at', '1700000000')");
    $pdo = null;
    $c = "const SG_TEST = true; define('SG_API', true); define('SG_ROOT', " . var_export($old, true) . "); define('QUARANTINE_DIR', " . var_export("$old/q", true) . ");"
       . "define('SG_INSTALL_MARKER', " . var_export("$old/m", true) . "); define('INSTALL_MODE', 'standalone');"
       . "require " . var_export("$repo/backend/config/config.php", true) . "; require " . var_export("$repo/backend/lib/Database.php", true) . ";"
       . "echo Database::setting('owner_signin_enabled', 'unset'); Database::close();";
    $got = trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>&1'));
    t_eq('0', $got, 'an UPGRADED server has owner sign-in off: updating must not open a second way in');
}

// ── The administrator makes logins ──────────────────────────────────────────
$a = OwnerLogins::create('Alice', 'alice', 'correct horse battery', 'admin');
t_ok($a['id'] > 0 && !isset($a['link']), 'a login with a password is usable at once and needs no link');
$row = OwnerLogins::find($a['id']);
t_eq('alice', $row['username'], 'login names are kept in lower case, so Alice and alice are one login');
t_ok(strpos((string) $row['pass_hash'], 'correct horse') === false && password_get_info($row['pass_hash'])['algo'] !== null
     && preg_match('/^\$(argon2id|2y)\$/', (string) $row['pass_hash']) === 1,
     'ONLY A STRONG HASH IS STORED (Argon2id or bcrypt), never the password: ' . substr((string) $row['pass_hash'], 0, 10));
$dump = json_encode(Database::fetchAll('SELECT * FROM owner_logins'));
t_ok(strpos($dump, 'correct horse') === false, 'the password appears nowhere in the table');

foreach (['root' => 'root is the administrator', 'daemon' => 'system account', 'nobody-here' => 'no system user', '../etc' => 'not a valid'] as $sys => $why) {
    $err = '';
    try { OwnerLogins::create('x' . substr(md5($sys), 0, 6), $sys, 'long enough password', 'admin'); } catch (InvalidArgumentException $e) { $err = $e->getMessage(); }
    t_contains($err, $why, "a login cannot be mapped to '$sys'");
}
$err = '';
try { OwnerLogins::create('short', 'bob', 'short', 'admin'); } catch (InvalidArgumentException $e) { $err = $e->getMessage(); }
t_contains($err, 'at least ' . OwnerLogins::MIN_PASSWORD, 'a short password is refused with the rule, not silently stored');
$err = '';
try { OwnerLogins::create('ALICE', 'bob', 'another long password', 'admin'); } catch (InvalidArgumentException $e) { $err = $e->getMessage(); }
t_contains($err, 'already', 'a second login with the same name in other case is refused');

// ── Linux passwords are never used ─────────────────────────────────────────
t_ok(OwnerLogins::verify('alice', 'correct horse battery') !== null, 'the password the administrator set signs in');
t_ok(OwnerLogins::verify('alice', 'alices-linux-password') === null, 'ANY OTHER PASSWORD, a Linux one included, is refused');
t_ok(OwnerLogins::verify('nobody', 'correct horse battery') === null, 'an unknown login is refused');
$src = t_code($repo . '/backend/lib/OwnerLogins.php') . t_code($repo . '/backend/lib/OwnerApi.php');
t_ok(!preg_match('~cpcheck|validateCpanel|pam_|/etc/shadow|posix_getpwnam\([^)]*\)\s*\[\s*.passwd~i', $src),
     'nothing in the owner sign-in consults PAM, /etc/shadow or cpcheck');

// ── A one-time set-password link ───────────────────────────────────────────
$b = OwnerLogins::create('bob', 'bob', null, 'admin');
t_ok(isset($b['link']) && preg_match('/^[0-9a-f]{64}$/D', $b['link']) === 1, 'without a password the answer carries a 256-bit link token');
$brow = OwnerLogins::find($b['id']);
t_eq(hash('sha256', $b['link']), $brow['link_hash'], 'only the SHA-256 of the link is kept');
t_ok(OwnerLogins::verify('bob', '') === null && OwnerLogins::verify('bob', 'anything at all') === null, 'a login without a password cannot sign in');
$used = OwnerLogins::useLink($b['link'], 'bobs chosen password');
t_ok($used !== null && $used['username'] === 'bob', 'the link sets the password');
t_ok(OwnerLogins::useLink($b['link'], 'someone elses password') === null, 'THE LINK WORKS ONCE: a second use is refused');
t_ok(OwnerLogins::verify('bob', 'bobs chosen password') !== null, 'and bob signs in with what he chose');
$l2 = OwnerLogins::newLink($b['id']);
Database::query('UPDATE owner_logins SET link_expires = ? WHERE id = ?', [time() - 1, $b['id']]);
t_ok(OwnerLogins::useLink($l2['link'], 'late password here') === null, 'an expired link is refused');

// ── Sessions: separate from the administrator's, and checked every time ────
$ta = OwnerLogins::issue(OwnerLogins::find($a['id']));
t_eq('alice', OwnerLogins::session($ta)['system_user'] ?? null, 'an owner session names its system user');
t_ok(Auth::verifyToken($ta) === null, 'AN OWNER SESSION IS NOT AN ADMIN SESSION: the admin key does not verify it');
$admin = Auth::generateToken('admin', 'root');
t_ok(OwnerLogins::session($admin) === null, 'and an admin session is not an owner session');
[$h, $p] = explode('.', $ta);
$forged = json_decode(base64_decode($p), true);
$forged['sys'] = 'bob';
$fp = base64_encode((string) json_encode($forged));
t_ok(OwnerLogins::session("$h.$fp." . explode('.', $ta)[2]) === null, 'a session edited to name another system user is refused');

OwnerLogins::setEnabled($a['id'], false);
t_ok(OwnerLogins::session($ta) === null && OwnerLogins::verify('alice', 'correct horse battery') === null,
     'DISABLING a login ends its sessions at once and stops its sign-in');
OwnerLogins::setEnabled($a['id'], true);
t_ok(OwnerLogins::session($ta) === null, 'and enabling it again does not bring an old session back');
$ta = OwnerLogins::issue(OwnerLogins::find($a['id']));
OwnerLogins::setPassword($a['id'], 'a brand new password');
t_ok(OwnerLogins::session($ta) === null, 'a new password ends the sessions made with the old one');
$ta = OwnerLogins::issue(OwnerLogins::find($a['id']));
OwnerLogins::setSignInEnabled(false);
t_ok(OwnerLogins::session($ta) === null, 'SIGN-IN SWITCHED OFF ends every owner session');
OwnerLogins::setSignInEnabled(true);
t_ok(OwnerLogins::session($ta) !== null, 'and the session is valid again when it is switched back on');

// ── Each owner sees only their own ─────────────────────────────────────────
$ins = function (string $path, string $status = 'quarantined'): int {
    return Database::insert('threats', ['file_path' => $path, 'threat_name' => 'Test.Shell', 'status' => $status, 'detected_at' => time()]);
};
$ids = [
    'alice_home' => $ins('/home/alice/public_html/x.php'),
    'alice_site' => $ins('/var/www/alice-shop/wp-content/y.php'),
    'bob'        => $ins('/home/bob/public_html/z.php'),
    'alice2'     => $ins('/home/alice2/public_html/w.php'),
    'climb'      => $ins('/home/alice/../bob/public_html/v.php'),
    'shop2'      => $ins('/var/www/alice-shop2/u.php'),
];
$scope = OwnerPortal::scope('alice');
t_eq(['/home/alice', '/var/www/alice-shop'], $scope['roots'], 'alice owns her home and the document root the inventory gives her');
$seen = array_map(function ($r) { return $r['id']; }, OwnerPortal::findings($scope['roots']));
sort($seen);
$want = [$ids['alice_home'], $ids['alice_site']];
sort($want);
t_eq($want, $seen, 'ALICE SEES HER OWN FINDINGS ONLY: not bob\'s, not /home/alice2, not /var/www/alice-shop2, not a path with ..');

$calls = [];
OwnerPortal::$restorer = function (int $id, string $by) use (&$calls): array { $calls[] = [$id, $by]; return ['success' => true]; };
foreach (['bob', 'alice2', 'climb', 'shop2'] as $k) {
    $r = OwnerPortal::restore('alice', 'alice', $ids[$k]);
    t_eq(403, $r['code'] ?? 0, "RESTORE OF ANOTHER'S FILE IS REFUSED with 403 ($k)");
}
t_eq(403, OwnerPortal::restore('alice', 'alice', 999999)['code'] ?? 0, 'a made-up id is the same 403: nothing to tell existing from not');
t_eq([], $calls, 'and the restore code was never reached for any of them');
t_ok(OwnerPortal::restore('alice', 'alice', $ids['alice_site'])['success'] ?? false, 'alice restores her own file');
t_eq([[$ids['alice_site'], 'site owner alice (alice)']], $calls, 'once, recorded as done by the site owner');
OwnerPortal::$restorer = function (int $id, string $by): array { return ['success' => false, 'confirm' => 'changed', 'error' => 'x']; };
t_contains((string) (OwnerPortal::restore('alice', 'alice', $ids['alice_home'])['error'] ?? ''), 'administrator',
           'a copy that differs from the one taken is the administrator\'s decision, never the owner\'s');

// ── The inventory failing is said, not shown as nothing ────────────────────
$stub->fail = 'no web server configuration was found';
$page = OwnerPortal::page('alice', 'alice');
t_ok($page['sites'] === null, 'sites are null, not an empty list, when the inventory cannot answer');
t_contains($page['sites_error'], 'could not be listed', 'and the page says "your sites could not be listed"');
$stub->fail = '';
$page = OwnerPortal::page('alice', 'alice');
t_eq('alice.test', $page['sites'][0]['domain'] ?? '', 'with the inventory, alice\'s page lists her site');
t_eq('/var/www/alice-shop', $page['sites'][0]['docroot'] ?? '', 'with its document root');
t_ok(!isset($page['report']['threats']), 'the report part carries no threat list of its own: findings are the scoped list');

// ── Mail: the owner's own counts, and "not counted" never shown as zero ────
MailGuard::ensureSchema();
$mrow = function (string $acct, int $sent, int $ago, string $script) {
    Database::query('INSERT INTO mail_activity (bucket, account, source, script, sent, recipients, failed) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    [intdiv(time() - $ago, 3600) * 3600, $acct, 'php', $script, $sent, $sent * 2, 1]);
};
$mrow('alice', 7, 600, '/home/alice/public_html/contact.php');
$mrow('alice', 30, 3 * 86400, '/home/alice/public_html/contact.php');
$mrow('alice', 99, 9 * 86400, '/home/alice/public_html/old.php');     // older than a week
$mrow('bob', 5000, 600, '/home/bob/public_html/spam.php');
OwnerPortal::$mailLog = function (): ?string { return '/var/log/maillog'; };
$m = OwnerPortal::mail('alice');
t_ok($m['counted'], 'with a readable mail log alice\'s mail is counted');
t_eq([7, 37], [$m['day']['sent'] ?? -1, $m['week']['sent'] ?? -1], 'ALICE SEES HER OWN MAIL: 7 in a day, 37 in a week, never bob\'s 5,000');
t_eq(['/home/alice/public_html/contact.php'], array_column($m['by_script'], 'script'), 'by script, her own, within the week');
t_eq(7, (int) (OwnerPortal::page('alice', 'alice')['mail']['day']['sent'] ?? -1), 'and the page carries it');
OwnerPortal::$mailLog = function (): ?string { return null; };
$m = OwnerPortal::mail('alice');
t_ok(!$m['counted'] && $m['day'] === null && strpos($m['why'], 'not counted') !== false,
     'NO MAIL LOG: "not counted", with the reason, never a zero');
Database::setSetting('mg_enabled', '0');
OwnerPortal::$mailLog = function (): ?string { return '/var/log/maillog'; };
t_contains(OwnerPortal::mail('alice')['why'], 'switched off', 'mail monitoring off is said as such');
Database::setSetting('mg_enabled', '1');

// ── Failed owner sign-ins reach SERV-141's firewall ladder, not a copy of it ─
$oa = t_code($repo . '/backend/lib/OwnerApi.php');
$tf = t_fn_body($oa, 'toFirewall', 'php');
t_contains($tf, 'BruteForce::recordPanelFailure(', 'owner failures go to BruteForce::recordPanelFailure (SERV-141), the admin sign-in\'s firewall path');
t_eq(2, substr_count(t_fn_body($oa, 'login', 'php'), 'self::toFirewall('), 'both a wrong password and a try while slowed down are counted');
t_ok(strpos(t_fn_body($oa, 'login', 'php'), 'SignInLimit::succeeded(') === false,
     'A SITE OWNER\'S ADDRESS IS NOT MARKED AS THE ADMINISTRATOR\'S: SERV-141 never blocks those');

// Found by the testlinux acceptance run: without a reset, every owner sign-in
// counted as a failure, and the fourth owner from one address got 429.
for ($i = 0; $i < 6; $i++) { SignInLimit::claim('198.51.100.20', 'owner:x'); SignInLimit::forgive('198.51.100.20'); }
t_eq(0, SignInLimit::claim('198.51.100.20', 'owner:x'), 'SIX OWNER SIGN-INS IN A ROW FROM ONE ADDRESS ARE NOT SLOWED DOWN');
t_ok(Database::fetchOne("SELECT 1 AS x FROM signin_limits WHERE who LIKE 'known:%198.51.100.20%'") === null,
     'and the address is not recorded as one the administrator signs in from');
t_contains(t_fn_body($oa, 'login', 'php'), 'SignInLimit::forgive($from)', 'the owner sign-in uses that reset');

// ── Deleting a login leaves the user's data alone ─────────────────────────
$before = (int) Database::fetchOne('SELECT COUNT(*) AS n FROM threats')['n'];
OwnerLogins::delete($a['id']);
t_ok(OwnerLogins::find($a['id']) === null && OwnerLogins::session($ta) === null, 'a deleted login is gone, and so is its session');
t_eq($before, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM threats')['n'], 'DELETING A LOGIN DELETES NO FINDING');

// ── Wiring ─────────────────────────────────────────────────────────────────
$api = t_code($repo . '/backend/api/index.php');
$o = strpos($api, "if (\$module === 'owner')");
t_ok($o !== false && $o < strpos($api, 'Auth::requireAuth()'), 'owner requests are answered before, and never by, the administrator\'s gate');
t_contains($api, "case 'owners':     \$response = routeOwners(", 'the administrator manages logins through the ordinary admin gate');
t_eq(404, OwnerApi::owner('page', 'GET', [])['code'] ?? 0, 'on cPanel the owner module does not exist: owners use their cPanel page');

// ── The real adapter, over SiteInventory's answer (SERV-137) ───────────────
$fixture = function (bool $known): callable {
    return function () use ($known): array {
        return ['sites_known' => $known, 'sites' => [
            ['owner' => 'alice', 'domain' => 'a.test', 'aliases' => [], 'docroot' => '/var/www/a/', 'source' => 'nginx vhost'],
            ['owner' => 'bob', 'domain' => 'b.test', 'aliases' => [], 'docroot' => '/var/www/b', 'source' => 'nginx vhost']]];
    };
};
OwnerSites::useSource(new InventoryOwnerSites($fixture(true)));
$known = OwnerSites::of('alice');
t_eq(['a.test'], array_column((array) $known['sites'], 'domain'), 'through the inventory alice gets her site and not bob\'s');
t_eq('/var/www/a', $known['sites'][0]['docroot'] ?? '', 'with the document root without its trailing slash');
OwnerSites::useSource(new InventoryOwnerSites($fixture(false)));
$unknown = OwnerSites::of('alice');
t_ok($unknown['sites'] === null && $unknown['error'] !== '',
     'SITES UNKNOWN TO THE INVENTORY ARE NULL WITH A REASON, not the [] sitesOf() gives: ' . $unknown['error']);
OwnerSites::useSource(new InventoryOwnerSites(function (): array { throw new RuntimeException('cache unreadable'); }));
t_contains((string) OwnerSites::of('alice')['error'], 'cache unreadable', 'an inventory that throws is "could not be listed", with why');
OwnerSites::useSource($stub);

if (DIRECTORY_SEPARATOR !== '/') { echo "the router is started on POSIX only\n"; return; }

// ── Over HTTP, through the real router in standalone mode ──────────────────
$root = "$sandbox/standalone";
foreach (['database', 'logs', 'frontend'] as $d) { mkdir("$root/$d", 0700, true); }
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg($root));
file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', 'standalone'); define('QUARANTINE_DIR', '$root/q'); define('SG_INSTALL_MARKER', '$root/installed');");
file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
$php = function (string $code) use ($root): string {
    $c = "define('SG_API', true); require '$root/backend/config/config.php'; require '$root/backend/lib/OwnerLogins.php'; require '$root/backend/lib/Auth.php'; $code";
    return trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>&1'));
};
// Rows written directly: the system users need not exist on the machine running the test.
$php("Database::get(); foreach (['carol' => 'carol', 'dave' => 'dave'] as \$l => \$s) { Database::insert('owner_logins', ['username' => \$l, 'system_user' => \$s, 'pass_hash' => OwnerLogins::hash('pw-for-' . \$l . '-123'), 'created_at' => time()]); }"
   . "Database::insert('threats', ['file_path' => '/home/dave/public_html/d.php', 'status' => 'quarantined', 'detected_at' => time()]); echo 'ok';");
$adminTok = $php("echo Auth::generateToken('admin', 'root');");

$sock = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
fclose($sock);
$p = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/backend/standalone-router.php"],
    [1 => ['file', "$root/web.log", 'w'], 2 => ['file', "$root/web.log", 'a']], $x, $root);
register_shutdown_function(function () use ($p) { @proc_terminate($p, 9); });
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(50000); }
$ask = function (string $route, string $token, string $method = 'GET', array $body = []) use ($port): array {
    $c = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'timeout' => 30,
        'content' => $method === 'GET' ? '' : json_encode((object) $body),
        'header' => "Content-Type: application/json\r\n" . ($token === '' ? '' : "Authorization: Bearer $token\r\n")]]);
    $b = json_decode((string) @file_get_contents("http://127.0.0.1:$port/backend/api/index.php?r=$route", false, $c), true);
    preg_match('/ (\d{3})/', $http_response_header[0] ?? '', $m);
    return [(int) ($m[1] ?? 0), is_array($b) ? $b : []];
};

[$code, $r] = $ask('owner/login', '', 'POST', ['username' => 'carol', 'password' => 'carols-linux-password']);
t_eq(401, $code, 'over HTTP: a Linux password is refused at the owner login');
// From 127.0.0.1 the caller is an account on this machine (uid:N, the SSH
// tunnel), which SERV-141 rightly never records; so from an outside address.
$php("\$_SERVER['REMOTE_ADDR'] = '203.0.113.5'; require_once '$root/backend/lib/OwnerApi.php';"
   . "OwnerApi::owner('login', 'POST', ['username' => 'carol', 'password' => 'carols-linux-password']); echo 'x';");
t_eq('1', $php("require_once '$root/backend/lib/BruteForce.php'; BruteForce::ensureSchema(); echo Database::fetchOne(\"SELECT COUNT(*) AS n FROM brute_force_attempts WHERE service = 'serverscrub' AND username = 'owner:carol' AND ip_address = '203.0.113.5'\")['n'];"),
     'THE FAILED OWNER SIGN-IN IS ON THE FIREWALL LADDER: one serverscrub attempt for owner:carol from its address (SERV-141)');
[$code, $r] = $ask('owner/login', '', 'POST', ['username' => 'carol', 'password' => 'pw-for-carol-123']);
t_ok($code === 200 && !empty($r['token']), 'the password the administrator set signs carol in (' . $code . ')');
$carol = (string) ($r['token'] ?? '');
t_eq('owner', $r['user']['role'] ?? '', 'as a site owner');

[$code, $r] = $ask('owner/page', $carol);
t_ok(in_array($code, [200, 402], true), 'carol reaches her page (' . $code . ')');
foreach (['scanner/threats', 'settings/index', 'auth/me', 'owners/list'] as $route) {
    t_eq(401, $ask($route, $carol)[0], "AN OWNER SESSION OPENS NO ADMINISTRATOR ROUTE: $route");
}
t_eq(401, $ask('owner/page', $adminTok)[0], 'and an administrator session is not an owner session');

$dave = (int) $php("echo Database::fetchOne(\"SELECT id FROM threats WHERE file_path = '/home/dave/public_html/d.php'\")['id'];");
[$code, $r] = $ask('owner/restore', $carol, 'POST', ['id' => $dave]);
t_ok(in_array($code, [403, 402], true) && empty($r['success']), "a crafted restore of dave's file by carol is refused ($code)");
t_eq('quarantined', $php("echo Database::fetchOne('SELECT status FROM threats WHERE id = $dave')['status'];"), 'and dave\'s file stays in quarantine');

[$code, $r] = $ask('owners/list', $adminTok);
t_ok(in_array($code, [200, 402], true), 'the administrator lists the logins (' . $code . ')');
$php("OwnerLogins::setSignInEnabled(false); echo 'off';");
t_eq(403, $ask('owner/login', '', 'POST', ['username' => 'carol', 'password' => 'pw-for-carol-123'])[0], 'SIGN-IN OFF: the owner login is refused');
t_eq(403, $ask('owner/page', $carol)[0], 'and so is a session made before');
