<?php
/**
 * cli/panel-dispatch.php: the only way the standalone panel's root helper runs the API.
 *
 * 4.41.0 took the standalone panel off root. The router itself still runs as
 * root -- it has to, it quarantines and blocks -- but it is now started by
 * daemon/panel_helper.py with a checked request on stdin, not by a root web
 * server. What could go wrong in this one file:
 *
 *   - run from anywhere else (a browser, if it were ever reachable, or a user
 *     on the server), it must do nothing;
 *   - in cPanel mode the router trusts REMOTE_USER as a signed-in WHM user.
 *     INSTALL_MODE falls back to 'cpanel' when mode.php is missing, so a
 *     REMOTE_USER that reached the router from here would be root without a
 *     password. It is cleared first, and this file proves it with a request;
 *   - the body arrives from the helper, not php://input, which does not
 *     exist on the command line.
 */

require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
$disp = $repo . '/backend/cli/panel-dispatch.php';

$src = (string) file_get_contents($disp);
t_contains($src, "PHP_SAPI !== 'cli' || getenv('SG_PANEL_HELPER') !== '1'",
    'the dispatcher refuses outside the command line or without the helper\'s environment');
t_contains($src, "'REMOTE_USER'", 'REMOTE_USER is in what the dispatcher clears');
t_contains($src, "putenv('REMOTE_USER')", 'and is removed from the environment too (config.php reads getenv)');
t_ok(strpos($src, 'eval(') === false && strpos($src, 'shell_exec') === false && strpos($src, 'system(') === false,
    'the dispatcher runs nothing itself: no eval, no shell');

$router = (string) file_get_contents($repo . '/backend/api/index.php');
t_contains($router, "defined('SG_REQUEST_BODY') ? SG_REQUEST_BODY : file_get_contents('php://input')",
    'the router takes the helper\'s body when there is one, php://input otherwise (cPanel unchanged)');

// Run directly, without the helper: nothing happens.
$out = []; $rc = 0;
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($disp) . ' 2>&1', $out, $rc);
t_ok($rc !== 0 && trim(implode("\n", $out)) === '', 'run by hand, without the helper\'s environment, it exits and prints nothing');

if (DIRECTORY_SEPARATOR === '\\' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    echo "NEEDS-LINUX running the dispatcher as root needs the Docker step\n";
    exit(0);
}

/* A copy of backend/ to run from: the router opens its database beside the
 * code (SG_ROOT is two levels up), and the source tree is read-only in the
 * Docker step. No mode.php in the copy, so INSTALL_MODE is 'cpanel' -- the mode
 * in which the router trusts REMOTE_USER, which is the point of the second
 * request below. */
function copy_tree(string $from, string $to): void
{
    @mkdir($to, 0755, true);
    foreach (scandir($from) as $n) {
        if ($n === '.' || $n === '..' || $n === '__pycache__') { continue; }
        is_dir("$from/$n") ? copy_tree("$from/$n", "$to/$n") : copy("$from/$n", "$to/$n");
    }
}
$sand = sys_get_temp_dir() . '/sg-dispatch-' . getmypid();
copy_tree($repo . '/backend', $sand . '/backend');
@unlink($sand . '/backend/config/mode.php');
copy($repo . '/VERSION', $sand . '/VERSION');
$disp = $sand . '/backend/cli/panel-dispatch.php';

/** Run the dispatcher as the helper does; returns [status, decoded body]. */
function dispatch(string $disp, array $req, array $extraEnv = []): array
{
    $env = array_merge(['PATH' => '/usr/bin:/bin', 'SG_PANEL_HELPER' => '1', 'SG_PANEL_FD' => '3'], $extraEnv);
    $p = proc_open([PHP_BINARY, $disp], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'a'],
        2 => ['file', '/dev/null', 'a'], 3 => ['pipe', 'w']], $pipes, null, $env);
    fwrite($pipes[0], json_encode($req));
    fclose($pipes[0]);
    $ans = stream_get_contents($pipes[3]);
    fclose($pipes[3]);
    proc_close($p);
    $env = json_decode((string) $ans, true);
    return [is_array($env) ? ($env['status'] ?? 0) : 0, is_array($env) ? json_decode((string) $env['body'], true) : null];
}

$base = ['method' => 'GET', 'query' => [], 'body' => '', 'token' => '', 'client_ip' => '203.0.113.5'];
[$st, $body] = dispatch($disp, $base + ['route' => 'auth/status']);
t_eq(200, $st, 'auth/status through the dispatcher answers 200');
t_ok(is_array($body) && ($body['success'] ?? false) === true && isset($body['version']),
    'with the router\'s own JSON body');

// The control: the same router, run the way a web server runs it with
// REMOTE_USER set, does let the request past sign-in. Without this the 401
// below could come from anything.
$runner = $sand . '/direct.php';
file_put_contents($runner, '<?php $_SERVER["REQUEST_METHOD"]="GET"; $_SERVER["REMOTE_USER"]="root";'
    . ' $_SERVER["REMOTE_ADDR"]="127.0.0.1"; $_SERVER["REQUEST_URI"]="/x"; $_GET=["r"=>"settings/index"];'
    . ' ob_start(); require ' . var_export($sand . '/backend/api/index.php', true) . '; ob_end_clean();'
    . ' fwrite(STDERR, "CODE=" . http_response_code());');
$o = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runner) . ' 2>&1 >/dev/null');
t_ok(preg_match('/CODE=(\d+)/', $o, $m) === 1 && (int) $m[1] !== 401 && (int) $m[1] !== 503,
    'control: run directly with REMOTE_USER=root, this router does sign the request in (got ' . trim($o) . ')');

[$st, $body] = dispatch($disp, $base + ['route' => 'settings/index'], ['REMOTE_USER' => 'root']);
t_eq(401, $st, 'REMOTE_USER=root in the environment does not sign anybody in through the dispatcher: 401 without a session');

[$st, $body] = dispatch($disp, array_merge($base, ['route' => 'auth/login', 'method' => 'POST',
    'body' => json_encode(['username' => '', 'password' => ''])]));
t_eq(400, $st, 'the helper\'s body reaches the router: empty credentials are a 400, not a missing body');

exec('rm -rf ' . escapeshellarg($sand));
