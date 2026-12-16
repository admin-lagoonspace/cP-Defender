<?php
/**
 * One API request from the standalone panel's root helper (daemon/panel_helper.py).
 *
 * The helper has already checked every field: this only turns the checked
 * request into what the API router expects of a web server, runs the router,
 * and hands back its status and body on the helper's pipe (SG_PANEL_FD).
 *
 * Nothing but the helper may run this. It refuses outside the command line,
 * without the helper's environment, or when not root. REMOTE_USER and every
 * other header-shaped variable are cleared first: in cPanel mode the router
 * trusts REMOTE_USER, and nothing of the kind may reach it from here.
 */

if (PHP_SAPI !== 'cli' || getenv('SG_PANEL_HELPER') !== '1') {
    http_response_code(404);
    exit(1);
}
if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    fwrite(STDERR, "panel-dispatch.php runs as root, under the panel helper\n");
    exit(1);
}

$__sgFd = getenv('SG_PANEL_FD');
if ($__sgFd === false || !ctype_digit($__sgFd)) {
    fwrite(STDERR, "panel-dispatch.php: no answer pipe\n");
    exit(1);
}
$__sgOut = @fopen('php://fd/' . $__sgFd, 'wb');
if ($__sgOut === false) {
    fwrite(STDERR, "panel-dispatch.php: answer pipe not open\n");
    exit(1);
}

$__sgReq = json_decode((string) stream_get_contents(STDIN), true);
if (!is_array($__sgReq) || !isset($__sgReq['method'], $__sgReq['route'], $__sgReq['client_ip'])) {
    fwrite($__sgOut, json_encode(['status' => 400, 'body' => json_encode(['success' => false, 'error' => 'bad request'])]) . "\n");
    exit(1);
}

foreach (array_keys($_SERVER) as $__k) {
    if (strpos($__k, 'HTTP_') === 0 || strpos($__k, 'REDIRECT_') === 0
        || in_array($__k, ['REMOTE_USER', 'PHP_AUTH_USER', 'PHP_AUTH_PW', 'AUTH_TYPE', 'PATH_INFO', 'HTTPS'], true)) {
        unset($_SERVER[$__k]);
    }
}
putenv('REMOTE_USER');

$_SERVER['REQUEST_METHOD'] = (string) $__sgReq['method'];
$_SERVER['REMOTE_ADDR']    = (string) $__sgReq['client_ip'];
// Both ends of the visitor's connection, so the sign-in limit can tell whose
// it is on this machine (PanelAccessGate::who); the helper checked them.
foreach (['client_port' => 'REMOTE_PORT', 'server_ip' => 'SERVER_ADDR', 'server_port' => 'SERVER_PORT'] as $__f => $__v) {
    if (isset($__sgReq[$__f])) { $_SERVER[$__v] = (string) $__sgReq[$__f]; }
}
$_SERVER['REQUEST_URI']    = '/backend/api/index.php';
if (($__sgReq['token'] ?? '') !== '') {
    $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . (string) $__sgReq['token'];
}
$_GET = is_array($__sgReq['query'] ?? null) ? $__sgReq['query'] : [];
$_GET['r'] = (string) $__sgReq['route'];
$_POST = [];
$_COOKIE = [];
$_REQUEST = $_GET;
define('SG_REQUEST_BODY', (string) ($__sgReq['body'] ?? ''));
define('SG_PANEL_HELPER', true);

/* The router ends with exit in many places. Its own shutdown function (a JSON
 * envelope for a fatal error) is registered while it runs, so ours, which
 * must run last, is registered from inside a shutdown function. */
ob_start();
register_shutdown_function(function () use ($__sgOut) {
    register_shutdown_function(function () use ($__sgOut) {
        $body = '';
        while (ob_get_level() > 0) { $body = ob_get_clean() . $body; }
        $status = http_response_code();
        fwrite($__sgOut, json_encode([
            'status' => is_int($status) && $status >= 100 ? $status : 200,
            'body'   => $body,
        ], JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        fclose($__sgOut);
    });
});

require dirname(__DIR__) . '/api/index.php';
