<?php
/**
 * Who can sign in to the panel, asked of the real API over HTTP.
 *
 * The API had a built-in test sign-in that no setting could switch off, and
 * signed its sessions with a key that was the same on every server but for the
 * host name. Here a copy of the product is started in each mode and asked.
 *
 * The WHM and cPanel checks answer from stand-ins that exist only inside a
 * test container; elsewhere that part is not run.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

// ── The source: nothing built in ────────────────────────────────────────────
$word = implode('', ['de', 'mo']);           // what the sign-in was called
$flag = 'SG_' . strtoupper($word);
$seed = implode('_', ['serverscrub', 'secret', '2024']);
foreach (['backend/api/index.php', 'backend/lib/Auth.php', 'backend/config/config.php', 'install.sh', 'test.sh',
          'frontend/index.html', 'frontend/js/app.js'] as $f) {
    $s = (string) file_get_contents($repo . '/' . $f);
    t_ok(strpos($s, $flag) === false && strpos($s, $seed) === false, "$f has no environment override and no shared signing key");
    t_ok(!preg_match('/[\'"]' . $word . '\\\\?[\'"]\s*(?:&&|;|,\s*\\\\?[\'"]password)|' . $word . ' ?\/ ?' . $word . '/i', $s), "$f has no built-in sign-in");
}

if (DIRECTORY_SEPARATOR !== '/') { echo "the API is started on POSIX only\n"; return; }

// ── A copy of the product, one per mode ─────────────────────────────────────
$start = function (string $mode, array $env) use ($repo, $sandbox): array {
    $root = "$sandbox/$mode";
    foreach (['database', 'logs', 'frontend'] as $d) { mkdir("$root/$d", 0700, true); }
    exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg($root));
    file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', '$mode'); define('QUARANTINE_DIR', '$root/q');");
    file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/backend/standalone-router.php"],
        [1 => ['file', "$root/web.log", 'w'], 2 => ['file', "$root/web.log", 'a']], $x, $root, $env + getenv());
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(50000); }
    return [$root, $port, $p];
};
$ask = function (int $port, string $route, ?array $post = null, string $token = ''): array {
    $h = "Content-Type: application/json\r\n" . ($token !== '' ? "Authorization: Bearer $token\r\n" : '');
    $c = stream_context_create(['http' => ['method' => $post === null ? 'GET' : 'POST', 'header' => $h, 'ignore_errors' => true,
        'content' => $post === null ? '' : json_encode($post), 'timeout' => 30]]);
    $r = json_decode((string) @file_get_contents("http://127.0.0.1:$port/backend/api/$route", false, $c), true);
    return is_array($r) ? $r : ['success' => null];
};
/** A session signed the way versions up to 4.40.2 signed them. */
$old = function (string $user, string $role) use ($seed): string {
    $b = base64_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT'])) . '.'
       . base64_encode(json_encode(['sub' => $user, 'role' => $role, 'iat' => time(), 'exp' => time() + 3600]));
    return $b . '.' . base64_encode(hash_hmac('sha256', $b, hash('sha256', gethostname() . $seed), true));
};
$local = 'correct-' . bin2hex(random_bytes(6));

[$sRoot, $sPort, $sProc] = $start('standalone', [$flag => '1']);
[$cRoot, $cPort, $cProc] = $start('cpanel', [$flag => '1']);
register_shutdown_function(function () use ($sProc, $cProc) { @proc_terminate($sProc, 9); @proc_terminate($cProc, 9); });

foreach (['standalone' => [$sRoot, $sPort], 'cpanel' => [$cRoot, $cPort]] as $mode => [$root, $port]) {
    t_eq('online', $ask($port, 'auth/status')['status'] ?? null, "$mode: the API answers");
    // An old session first: before anybody signed in there is no key at all.
    foreach ([$word => 'admin', 'root' => 'root'] as $u => $role) {
        t_eq(false, $ask($port, 'auth/me', null, $old($u, $role))['success'], "$mode: a session from an earlier version is refused ($role)");
    }
    t_ok(!file_exists("$root/database/session.key"), 'and a refused session does not create the key');
    t_eq(false, $ask($port, 'auth/login', ['username' => $word, 'password' => $word])['success'], "$mode: the built-in test sign-in is gone");
    t_eq(false, $ask($port, 'auth/login', ['username' => 'root', 'password' => 'wrong'])['success'], "$mode: the environment lets nobody in");
    t_eq(false, $ask($port, 'auth/login', ['username' => 'admin', 'password' => 'admin'])['success'], "$mode: and there is no default password");
}

// ── Standalone ──────────────────────────────────────────────────────────────
$pdo = new PDO("sqlite:$sRoot/database/serverscrub.db");
$pdo->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('local_admin_user', 'boss'), ('local_admin_hash', ?)")
    ->execute([password_hash($local, PASSWORD_BCRYPT)]);
// The three refused sign-ins above are this address's free tries: the fourth
// within the same second is asked to wait one second (SignInLimit, tested in
// test_signin_limit.php). That is the limit working, not this test's subject,
// and whether it hit depended on the clock: the 8.2 "flake" of 15 Dec.
$pdo->exec('DELETE FROM signin_limits');
$r = $ask($sPort, 'auth/login', ['username' => 'boss', 'password' => $local]);
t_ok(($r['success'] ?? null) === true && $r['user']['role'] === 'root', 'standalone: the administrator signs in: ' . json_encode(['code' => $r['code'] ?? null, 'error' => $r['error'] ?? null]));
$t = (string) ($r['token'] ?? '');
t_eq('boss', $ask($sPort, 'auth/me', null, $t)['user']['sub'] ?? null, 'and the session works');
t_eq(false, $ask($sPort, 'auth/me', null, $old('boss', 'root'))['success'], 'an old session is refused now that there is a key, too');
$key = (string) @file_get_contents("$sRoot/database/session.key");
t_ok(preg_match('/^[0-9a-f]{64}$/D', $key) === 1 && (fileperms("$sRoot/database/session.key") & 0777) === 0600, 'the key is random, 256 bits, and only its owner can read it');
t_eq([], glob("$sRoot/database/session.key.*"), 'no temporary file is left');
t_eq(false, $ask($cPort, 'auth/me', null, $t)['success'], 'a session of one installation is refused by another on the same host');
t_eq(false, $ask($sPort, 'auth/auto-login')['success'], 'standalone: nothing signs in by itself');
t_eq(false, $ask($cPort, 'auth/auto-login')['success'], 'cpanel: nor without a WHM session');
// A damaged key signs nobody in with it, and is replaced at the next sign-in.
file_put_contents("$sRoot/database/session.key", '');
$blank = explode('.', $old('boss', 'root'));
$forged = "$blank[0].$blank[1]." . base64_encode(hash_hmac('sha256', "$blank[0].$blank[1]", '', true));
t_eq(false, $ask($sPort, 'auth/me', null, $forged)['success'], 'an empty key file is not a key');
$r = $ask($sPort, 'auth/login', ['username' => 'boss', 'password' => $local]);
t_ok(($ask($sPort, 'auth/me', null, (string) ($r['token'] ?? ''))['success'] ?? null) === true, 'and the next sign-in makes a new one');

// ── cPanel and WHM ──────────────────────────────────────────────────────────
if (!is_file('/.dockerenv') || file_exists('/usr/local/cpanel/bin/cpcheck') || posix_geteuid() !== 0) {
    echo "the WHM stand-ins are for a test container only; not run here\n";
    return;
}
@mkdir('/usr/local/cpanel/bin', 0755, true);
file_put_contents('/usr/local/cpanel/bin/cpcheck', "#!/bin/sh\n[ \"\$2\" = 'pw-'\"\$1\" ]\n");
chmod('/usr/local/cpanel/bin/cpcheck', 0755);
file_put_contents("$sandbox/whm.php", <<<'WHM'
<?php // 127.0.0.1:2087, answering one header: the last Authorization it was sent.
file_put_contents("$argv[1].cnf", "[req]\ndistinguished_name=d\n[d]\n[v]\n");
$o = ['config' => "$argv[1].cnf", 'private_key_bits' => 2048, 'x509_extensions' => 'v'];
$k = openssl_pkey_new($o);
$c = openssl_csr_sign(openssl_csr_new(['CN' => 'localhost'], $k, $o), null, $k, 1, $o);
openssl_x509_export($c, $cert); openssl_pkey_export($k, $pk, null, $o);
file_put_contents("$argv[1].pem", $cert . $pk);
$s = stream_socket_server('ssl://127.0.0.1:2087', $e, $m, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
    stream_context_create(['ssl' => ['local_cert' => "$argv[1].pem"]]));
touch("$argv[1].up");
while (true) {
    if (!($q = @stream_socket_accept($s, 3600))) { continue; }
    $auth = '';
    while (($l = fgets($q)) !== false && trim($l) !== '') { if (stripos($l, 'Authorization: ') === 0) { $auth = trim(substr($l, 15)); } }
    $b = in_array($auth, ['whm root:ROOTTOKEN', 'whm reseller1:RESELLERTOKEN'], true) ? '{"metadata":{"status":1},"status":1}' : '{"status":0}';
    fwrite($q, "HTTP/1.0 200 OK\r\nContent-Length: " . strlen($b) . "\r\n\r\n$b");
    fclose($q);
}
WHM
);
$whm = proc_open([PHP_BINARY, "$sandbox/whm.php", "$sandbox/whm"], [2 => ['file', "$sandbox/whm.log", 'w'], 1 => ['file', '/dev/null', 'w']], $x);
register_shutdown_function(function () use ($whm) {
    @proc_terminate($whm, 9);
    @unlink('/usr/local/cpanel/bin/cpcheck');
    @rmdir('/usr/local/cpanel/bin');
    @rmdir('/usr/local/cpanel');
});
for ($i = 0; $i < 200 && !file_exists("$sandbox/whm.up"); $i++) { usleep(50000); }

$role = function (array $in) use ($ask, $cPort): string {
    $r = $ask($cPort, 'auth/login', $in);
    if (empty($r['success'])) { return 'refused'; }
    return (string) ($ask($cPort, 'auth/me', null, $r['token'])['user']['role'] ?? 'no session');
};
t_eq('admin', $role(['username' => 'root', 'password' => 'pw-root']), 'cpanel: root signs in with the password');
t_eq('user', $role(['username' => 'customer1', 'password' => 'pw-customer1']), 'a customer is an ordinary user');
t_eq('refused', $role(['username' => 'root', 'password' => 'pw-customer1']), 'and not root with another password');
t_eq('root', $role(['username' => 'root', 'password' => 'x', 'token' => 'ROOTTOKEN']), 'root signs in with a WHM token');
t_eq('user', $role(['username' => 'reseller1', 'password' => 'x', 'token' => 'RESELLERTOKEN']), 'a reseller with a token is an ordinary user');
t_eq('refused', $role(['username' => 'root', 'password' => 'x', 'token' => 'RESELLERTOKEN']), 'and not root with it');
t_eq('refused', $role(['username' => 'root', 'password' => 'x', 'token' => "x\r\nAuthorization: whm reseller1:RESELLERTOKEN"]),
     'nor by putting a second header into the token');
