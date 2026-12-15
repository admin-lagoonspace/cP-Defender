<?php
/**
 * The panel works on the whole server, as root, so it is for administrators.
 *
 * Each route used to ask for itself whether the caller may do this, and some
 * did not ask. Now one gate after the sign-in refuses every route that is not
 * on a short list. Here every route the dispatcher knows is asked for over
 * HTTP, by somebody who is signed in and is not an administrator, and so is one
 * that was added a moment ago and that nobody told the gate about.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

// ── The lists, word for word: a longer one has to be meant ──────────────────
$api = t_code($repo . '/backend/api/index.php');
$list = function (string $name) use ($api): array {
    if (!preg_match('/\$' . $name . '\s*=\s*\[(.*?)\];/s', $api, $m)) { return ['no such list']; }
    preg_match_all("/'([^']+)'\s*=>\s*true/", $m[1], $k);
    sort($k[1]);
    return $k[1];
};
t_eq(['auth/auto-login', 'auth/login', 'auth/status'], $list('publicRoutes'), 'three routes need no sign-in');
t_eq(['auth/me'], $list('anyUserRoutes'), 'and one is for anybody who is signed in: who am I');

$gate = strpos($api, 'if (!Auth::isAdmin($user))');
t_ok($gate !== false && $gate < strpos($api, 'HttpFlood::rememberAdminIp('),
     'the address of somebody who is refused is not remembered as an administrator\'s, which is never blocked');

// ── The menu entry in WHM ───────────────────────────────────────────────────
$inst = t_shell($repo . '/install.sh');
preg_match_all('/^acls=.*$/m', $inst, $m);
t_eq(['acls=all'], $m[0], 'WHM shows the panel to root, and to a reseller with every right, only');
t_ok(strpos($inst, 'rm -f /var/cpanel/apps/serverscrub.conf') < strpos($inst, "\nacls=all")
     && strpos($inst, 'rm -f /var/cpanel/apps/serverscrub.conf') !== false, 'an update removes the old entry before it writes this one');
t_contains($inst, "grep -qx 'acls=all' /var/cpanel/apps/serverscrub.conf", 'the installer looks at what WHM really has afterwards');
t_contains($inst, '_panel_as root auth/me', 'and asks the panel as root');
t_contains(t_shell($repo . '/test.sh'), "grep -qx 'acls=all' \"\$APPCONF\"", 'the self-test looks at it, too');

// ── What somebody without rights sees ───────────────────────────────────────
$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'noAccess', 'js'), 'no-access', 'a message takes the place of the empty page');
t_contains((string) file_get_contents($repo . '/frontend/js/api.js'), 'json.admin_only', 'shown for a session that lost its rights');
t_contains((string) file_get_contents($repo . '/frontend/index.html'), 'if (!Auth.mayEnter(res.user))', 'and at the sign-in');

// ── The cPanel page does not need the panel ─────────────────────────────────
$own = t_code($repo . '/cpanel/serverscrub/index.live.php');
t_ok(!preg_match('~backend/api|serverscrub\.cgi|api\.cgi|31150|curl_init|fsockopen|serverscrub\.db~', $own),
     'the page in cPanel asks neither the API nor the database');

if (DIRECTORY_SEPARATOR !== '/') { echo "the API is started on POSIX only\n"; return; }

// ── Every route, asked over HTTP ────────────────────────────────────────────
$root = "$sandbox/role";
foreach (['database', 'logs', 'frontend'] as $d) { mkdir("$root/$d", 0700, true); }
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg($root));
file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', 'cpanel'); define('QUARANTINE_DIR', '$root/q');");
file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
// A route somebody adds next month.
$f = "$root/backend/api/index.php";
$s = (string) file_get_contents($f);
$with = str_replace("        case 'auth':       \$response", "        case 'addedlater': \$response = ['success' => true, 'data' => 'open']; break;\n        case 'auth':       \$response", $s, $n);
t_eq(1, $n, 'the fixture has its new module');
file_put_contents($f, $with);

// Signed with this copy's own key, in a process of its own.
$mint = function (string $user, string $role) use ($root): string {
    $c = "define('SG_API', true); require '$root/backend/config/config.php'; require '$root/backend/lib/Auth.php'; echo Auth::generateToken('$user', '$role');";
    return trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c)));
};
$tok = [];
foreach (['reseller1' => 'user', 'reseller2' => 'reseller', 'odd' => 'nonsense', 'boss' => 'admin', 'root' => 'root'] as $u => $r) { $tok[$r] = $mint($u, $r); }

$sock = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
fclose($sock);
$p = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/backend/standalone-router.php"],
    [1 => ['file', "$root/web.log", 'w'], 2 => ['file', "$root/web.log", 'a']], $x, $root);
register_shutdown_function(function () use ($p) { @proc_terminate($p, 9); });
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(50000); }
$ask = function (string $url, string $token, string $method = 'GET') use ($port): array {
    $c = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'timeout' => 30, 'content' => $method === 'GET' ? '' : '{}',
        'header' => "Content-Type: application/json\r\n" . ($token === '' ? '' : "Authorization: Bearer $token\r\n")]]);
    $b = json_decode((string) @file_get_contents("http://127.0.0.1:$port/backend/api$url", false, $c), true);
    preg_match('/ (\d{3})/', $http_response_header[0] ?? '', $m);
    return [(int) ($m[1] ?? 0), is_array($b) ? $b : []];
};

// module => its handler => the actions it names
preg_match_all("/case '([a-z]+)':\s*\\\$response = (route\w+)\(/", $s, $mods, PREG_SET_ORDER);
t_ok(count($mods) >= 28 && count($mods) === preg_match_all('/\$response = route\w+\(/', $s), 'every module of the dispatcher is found (' . count($mods) . ')');
$routes = [];
foreach ($mods as [, $mod, $fn]) {
    preg_match_all("/case '([a-z0-9-]+)':/", t_fn_body($s, $fn, 'php'), $a);
    foreach (array_merge($a[1], ['index', 'no-such-action']) as $act) { $routes["$mod/$act"] = true; }
}
$routes += ['addedlater/index' => true, 'addedlater/anything' => true, 'nosuchmodule/index' => true];
t_ok(count($routes) > 200, count($routes) . ' routes');
$open = array_flip(array_merge($list('publicRoutes'), ['auth/me']));

$let = [];
foreach (array_keys(array_diff_key($routes, $open)) as $r) {
    foreach (['GET', 'POST'] as $method) {
        [$code, $b] = $ask("/$r/1", $tok['user'], $method);
        if ($code !== 403 || ($b['success'] ?? null) !== false || empty($b['admin_only']) || isset($b['data'])) { $let[] = "$method $r ($code)"; }
    }
}
t_eq([], array_slice($let, 0, 12), 'every one of them is refused to a reseller, whatever the method; ' . count($let) . ' were not');

// The same from another side.
foreach (['reseller', 'nonsense'] as $r) {
    t_eq([403, 403], [$ask('/scanner/threats', $tok[$r])[0], $ask('/addedlater', $tok[$r])[0]], "and to the role '$r'");
}
foreach (['/index.php?r=scanner/threats', '/index.php?r=auth/me/../../scanner/threats', '/index.php?r=//scanner//threats', '/index.php?r=Scanner/threats', '/?r=scanner/threats&x=auth/me'] as $u) {
    [$code, $b] = $ask($u, $tok['user']);
    t_ok($code === 403 || ($b['user']['sub'] ?? '') === 'reseller1', "no spelling of the address gets round it: $u ($code)");
}
t_eq(401, $ask('/addedlater', '')[0], 'without a session it is a 401, as before');

// Past the gate is an answer (200), or the licence question (402).
[$code, $me] = $ask('/auth/me', $tok['user']);
t_eq([200, 'reseller1'], [$code, $me['user']['sub'] ?? ''], 'a reseller can ask who he is');
foreach (['admin', 'root'] as $r) {
    $got = [$ask('/auth/me', $tok[$r])[0], $ask('/scanner/threats', $tok[$r])[0], $ask('/license/status', $tok[$r])[0]];
    t_ok($got[0] === 200 && in_array($got[1], [200, 402], true) && $got[2] === 200, "'$r' gets in (" . implode(', ', $got) . ')');
}
t_contains((string) ($ask('/scanner/threats', $tok['user'])[1]['error'] ?? ''), 'administrator', 'the refusal says who the panel is for');

// Through WHM there is no token on the first request, only its own sign-in.
$whm = function (string $user, string $route) use ($root): array {
    $c = "\$_GET = ['r' => '$route']; \$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REMOTE_USER'] = '$user'; require '$root/backend/api/index.php';";
    return json_decode((string) shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>/dev/null'), true) ?: [];
};
t_ok(!empty($whm('reseller1', 'scanner/threats')['admin_only']), 'a reseller signed in to WHM is refused');
$r = $whm('root', 'scanner/threats');
t_ok(empty($r['admin_only']) && (isset($r['data']) || !empty($r['needs_license'])), 'root signed in to WHM is not: ' . substr((string) json_encode($r), 0, 120));
t_eq('admin', $whm('root', 'auth/me')['user']['role'] ?? '', 'and is the administrator');
