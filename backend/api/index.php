<?php

// Set before anything else so the timing covers the whole request.
if (!defined('SG_REQ_START')) { define('SG_REQ_START', microtime(true)); }
/**
 * ServerScrub — REST API Router
 * Endpoint: /serverscrub/api/{module}/{action}
 */

// Errors must never be PRINTED (that corrupts the JSON body) but they must
// always be RECORDED. The previous error_reporting(0) did both, which meant a
// failure could only ever surface in the UI as "Server error" with no trace
// anywhere on the server — undiagnosable without editing the source.
error_reporting(E_ALL);
@ini_set('display_errors', '0');
@ini_set('log_errors', '1');
@ini_set('error_log', '/usr/local/serverscrub/logs/php-error.log');

// A fatal (parse error in an included file, missing class, exhausted memory)
// bypasses the try/catch below and would otherwise send an empty 200 or an HTML
// error page. Either way the client gets a non-JSON body and shows "Server
// error". This guarantees a JSON envelope no matter how the request dies.
register_shutdown_function(function () {
    $e = error_get_last();
    if ($e === null || !in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        return;
    }
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json');
    }
    echo json_encode([
        'success' => false,
        'error'   => 'Internal error — see logs/php-error.log',
        'detail'  => $e['message'] . ' in ' . $e['file'] . ':' . $e['line'],
    ]);
});

define('SG_API', true);
require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../lib/Database.php';
require_once __DIR__ . '/../lib/DbRepair.php';
require_once __DIR__ . '/../lib/Auth.php';
require_once __DIR__ . '/../lib/SignInLimit.php';
require_once __DIR__ . '/../lib/ProtectionSummary.php';
require_once __DIR__ . '/../lib/PanelAccessGate.php';
require_once __DIR__ . '/../lib/Logger.php';
require_once __DIR__ . '/../lib/Heuristics.php';
require_once __DIR__ . '/../lib/Verdicts.php';
require_once __DIR__ . '/../lib/ThreatStore.php';
require_once __DIR__ . '/../lib/Scanner.php';
require_once __DIR__ . '/../lib/Firewall.php';
require_once __DIR__ . '/../lib/Quarantine.php';
require_once __DIR__ . '/../lib/QuarantineRestore.php';
require_once __DIR__ . '/../lib/GenuineQuarantine.php';
require_once __DIR__ . '/../lib/LinkWatch.php';
require_once __DIR__ . '/../lib/ExternalDefence.php';
require_once __DIR__ . '/../lib/WAF.php';
require_once __DIR__ . '/../lib/BruteForce.php';
require_once __DIR__ . '/../lib/IPReputation.php';
require_once __DIR__ . '/../lib/RealTimeMonitor.php';
require_once __DIR__ . '/../lib/BotShield.php';
require_once __DIR__ . '/../lib/CMSGuard.php';
require_once __DIR__ . '/../lib/WPDatabaseScanner.php';
require_once __DIR__ . '/../lib/AdminWatch.php';
require_once __DIR__ . '/../lib/AdminLockout.php';
require_once __DIR__ . '/../lib/WPComponents.php';
require_once __DIR__ . '/../lib/Updater.php';
require_once __DIR__ . '/../lib/NetworkGuard.php';
require_once __DIR__ . '/../lib/MailGuard.php';
require_once __DIR__ . '/../lib/MailQueue.php';
require_once __DIR__ . '/../lib/MailShield.php';
require_once __DIR__ . '/../lib/MailShieldStore.php';
require_once __DIR__ . '/../lib/MailboxWatch.php';
require_once __DIR__ . '/../lib/HttpFlood.php';
require_once __DIR__ . '/../lib/SiteLogs.php';
require_once __DIR__ . '/../lib/WPLoginGuard.php';
require_once __DIR__ . '/../lib/RootkitScanner.php';
require_once __DIR__ . '/../lib/FileIntegrity.php';
require_once __DIR__ . '/../lib/PHPHardening.php';
require_once __DIR__ . '/../lib/PhpFpmPools.php';
require_once __DIR__ . '/../lib/CrossAccount.php';
require_once __DIR__ . '/../lib/UpdateChecker.php';
require_once __DIR__ . '/../lib/License.php';
require_once __DIR__ . '/../lib/FirewallEngine.php';
require_once __DIR__ . '/../lib/RootkitEngine.php';
require_once __DIR__ . '/../lib/BlocklistRegistry.php';
require_once __DIR__ . '/../lib/WAFInstaller.php';
require_once __DIR__ . '/../lib/SignatureSuppressions.php';
require_once __DIR__ . '/../lib/Prevent.php';
require_once __DIR__ . '/../lib/HtaccessClean.php';
require_once __DIR__ . '/../lib/CoreFiles.php';
require_once __DIR__ . '/../lib/LogRotate.php';
require_once __DIR__ . '/../lib/SiteInventory.php';
require_once __DIR__ . '/../lib/Schedule.php';

// ── CORS & Headers ────────────────────────────────────────────────────────────
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
// Under WHM as before. The standalone panel is only ever its own page.
if (!defined('INSTALL_MODE') || INSTALL_MODE !== 'standalone') {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Authorization, Content-Type');
}

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ── Rate limiting (simple in-memory via APCu) ─────────────────────────────────
$clientIP = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

// ── Route parsing ─────────────────────────────────────────────────────────────
// Three ways in, tried in order of how much they depend on the web server:
//
//   1. ?r=module/action   — works everywhere. No rewrite rule, no PATH_INFO
//                           support required. This is what the UI sends, and it
//                           is the only form that survives being served by
//                           cpsrvd, Apache CGI, mod_php and the standalone
//                           router without per-server configuration.
//   2. PATH_INFO          — set when a CGI wrapper is invoked as
//                           api.cgi/module/action.
//   3. REQUEST_URI        — the original scheme, kept for the Apache alias with
//                           a rewrite. Note it searched for the literal segment
//                           'api', which silently mis-parsed under any path not
//                           containing one (e.g. /cgi/serverscrub/api.cgi).
$route = isset($_GET['r']) ? trim((string)$_GET['r'], '/') : '';

if ($route === '' && !empty($_SERVER['PATH_INFO'])) {
    $route = trim((string)$_SERVER['PATH_INFO'], '/');
}

if ($route !== '') {
    $parts = explode('/', $route);
} else {
    $path   = trim((string)parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/');
    $parts  = $path === '' ? [] : explode('/', $path);
    $apiIdx = array_search('api', $parts, true);
    $parts  = $apiIdx !== false ? array_slice($parts, $apiIdx + 1) : $parts;
}

// Never let a path segment carry a query fragment or traversal through.
$parts = array_values(array_filter(array_map(function ($seg) {
    return preg_replace('/[^A-Za-z0-9_.-]/', '', (string)$seg);
}, $parts), function ($seg) {
    return $seg !== '' && $seg !== '.' && $seg !== '..';
}));

$module = $parts[0] ?? '';
$action = $parts[1] ?? 'index';
$id     = $parts[2] ?? null;

$method = $_SERVER['REQUEST_METHOD'];
// Under the standalone panel's root helper there is no web server and so no
// php://input: cli/panel-dispatch.php hands the checked body over instead.
$body   = json_decode(defined('SG_REQUEST_BODY') ? SG_REQUEST_BODY : file_get_contents('php://input'), true);
if (!is_array($body)) { $body = []; }   // a bare string or number is not a request
$query  = $_GET;

// ── Public routes (no auth required) ─────────────────────────────────────────
$publicRoutes = [
    'auth/login'      => true,
    'auth/status'     => true,
    'auth/auto-login' => true,  // cPanel SSO — trusts REMOTE_USER set by cPanel webserver
];

// Signed in, but not an administrator: only what concerns nobody else. Signing
// out needs no route, the browser drops its session.
$anyUserRoutes = [
    'auth/me' => true,
];
// Until the standalone administrator has chosen a new password, only this.
$mustChangeRoutes = ['auth/me' => true, 'auth/change-password' => true];

$routeKey = "$module/$action";
$user     = null;

/* ── THE DATABASE, BEFORE ANYTHING TOUCHES IT ────────────────────────────────
 *
 * Every route needs it, the authentication check is the first thing to use it,
 * and that check runs before the try/catch below -- so a database that could
 * not be opened produced an uncaught PDOException with a full stack trace as
 * the HTTP body, on every route, instead of the JSON envelope. The database
 * directory is 0700 root-owned by design, so a panel running as anything but
 * root hits exactly this.
 *
 * auth/status is exempt and deliberately so: it reads nothing but constants,
 * it is what the panel polls to find out whether the API is alive, and "the
 * panel is running and its database is not" is the single most useful thing an
 * operator can be told here. It carries db_available so the answer is not
 * mistaken for a healthy server.
 *
 * One sentence, the right status code, and the detail in the log rather than
 * in the response. */
$__dbOptional = ['auth/status' => true];
$__db = Database::ready();
if (!$__db['ok'] && empty($__dbOptional[$routeKey])) {
    http_response_code(503);
    echo json_encode([
        'success' => false,
        'error'   => 'The ServerScrub database could not be opened, so nothing can be read '
                   . 'or recorded. This is usually a permissions problem: the database '
                   . 'directory is root-owned and 0700. See logs/php-error.log and the '
                   . 'ServerScrub log for the path and the reason.',
        'code'    => 503,
    ]);
    exit;
}

/* ── SITE OWNERS (standalone, SERV-142) ──────────────────────────────────────
 *
 * Their own module, their own sessions, their own gate -- before the
 * administrator's, which they never pass: an owner session is signed with
 * another key, so Auth::requireAuth() refuses it on every other route. What
 * an owner may see and do is decided in OwnerApi, as root, from the system
 * user the login maps to; nothing in the request names it. */
if ($module === 'owner') {
    require_once __DIR__ . '/../lib/OwnerApi.php';
    try {
        $response = ['success' => false, 'code' => 402, 'needs_license' => true];
        $lic = License::status();
        if ($lic['protection_allowed'] || in_array($action, ['login', 'set-password'], true)) {
            $response = OwnerApi::owner($action, $method, $body);
        } else {
            $response['error'] = 'ServerScrub is not licensed on this server. Ask the server administrator.';
        }
    } catch (InvalidArgumentException $e) {
        $response = ['success' => false, 'error' => $e->getMessage(), 'code' => 400];
    } catch (Throwable $e) {
        Logger::error("API error [owner/$action]: " . $e->getMessage());
        $response = ['success' => false, 'error' => 'Internal server error', 'code' => 500];
    }
    $code = (int) ($response['code'] ?? 200);
    unset($response['code']);
    http_response_code($code);
    echo json_encode($response);
    exit;
}

/* Authentication and the licence check run BEFORE the dispatcher's try/catch,
 * so anything they throw used to leave the envelope behind entirely. Wrapped
 * here, with the reason in `detail` and no stack trace: the caller is an
 * authenticated WHM root session, but a trace in an HTTP body is still an
 * absolute path list for anybody who reaches this URL unauthenticated. */
try {

if (!isset($publicRoutes[$routeKey])) {
    $user = Auth::requireAuth();

    // ── Administrators only ─────────────────────────────────────────────────
    // This panel reads and changes every account on the server, as root. One
    // question, here, for every route: one that is added later and is not on
    // the list above is closed without anybody having to remember it. A
    // reseller is not an administrator, whatever rights WHM gives him.
    if (INSTALL_MODE === 'standalone' && !isset($mustChangeRoutes[$routeKey])
        && Database::setting('local_admin_must_change', '') === '1') {
        http_response_code(403);
        echo json_encode(['success' => false, 'code' => 403, 'must_change_password' => true,
                          'error' => 'Choose a new password first.']);
        exit;
    }
    if (!isset($anyUserRoutes[$routeKey])) {
        if (!Auth::isAdmin($user)) {
            http_response_code(403);
            echo json_encode([
                'success'    => false,
                'error'      => 'This panel is for the server administrator. Sign in as root to use it.',
                'code'       => 403,
                'admin_only' => true,
            ]);
            exit;
        }

        // Remember where the operator reaches the panel from.
        //
        // The HTTP flood detector blocks addresses automatically, and an
        // automatic blocker that locks the administrator out of the server it is
        // defending has done more damage than the attack. On the day it was
        // built, the operator's own address appeared in the web logs with 261
        // requests in a 2,000-line sample — inside some of the thresholds.
        //
        // Cheap: this writes only when the address is new or the record is over
        // an hour stale, not once per request.
        HttpFlood::rememberAdminIp($clientIP);
    }
}

// ── License gate ──────────────────────────────────────────────────────────────
// EVERY feature is licensed. Only the routes needed to sign in and enter a key
// stay open — without those an unlicensed server would be unrecoverable, since
// there would be no way to supply the license that unlocks it.
$licenseExempt = [
    'auth'    => true,   // sign in / out — otherwise the key can never be entered
    'license' => true,   // must be reachable to ENTER a key
];
if ($user !== null && empty($licenseExempt[$module])) {
    $lic = License::status();
    if (!$lic['protection_allowed']) {
        http_response_code(402);   // Payment Required
        echo json_encode([
            'success'       => false,
            'error'         => $lic['message'],
            'license_state' => $lic['status'],
            'code'          => 402,
            // The UI uses this to show an activation panel rather than an error
            'needs_license' => true,
        ]);
        exit;
    }
}

} catch (Throwable $e) {
    Logger::error('API bootstrap failed [' . $module . '/' . $action . ']: ' . $e->getMessage());
    if (!headers_sent()) { http_response_code(500); }
    echo json_encode([
        'success' => false,
        'error'   => 'The request could not be started: ' . $e->getMessage(),
        'detail'  => basename($e->getFile()) . ':' . $e->getLine(),
        'code'    => 500,
    ]);
    exit;
}

// ── Route dispatcher ──────────────────────────────────────────────────────────
try {
    switch ($module) {
        case 'auth':       $response = routeAuth($action, $method, $body, $user); break;
        case 'license':    $response = routeLicense($action, $method, $body, $user); break;
        case 'dashboard':  $response = routeDashboard($action, $method, $query, $user); break;
        case 'scanner':    $response = routeScanner($action, $method, $body, $query, $id, $user); break;
        case 'firewall':   $response = routeFirewall($action, $method, $body, $query, $id, $user); break;
        case 'waf':        $response = routeWAF($action, $method, $body, $query, $user); break;
        case 'iprep':      $response = routeIPRep($action, $method, $body, $query, $user); break;
        case 'events':     $response = routeEvents($action, $method, $body, $query, $user); break;
        case 'settings':   $response = routeSettings($action, $method, $body, $user); break;
        case 'sites':      $response = routeSites($action, $query, $user); break;
        case 'logs':       $response = routeLogs($action, $method, $query, $user); break;
        case 'monitor':    $response = routeMonitor($action, $method, $body, $query, $user); break;
        case 'storage':    $response = routeStorage($action, $method, $body, $user); break;
        case 'botshield':  $response = routeBotShield($action, $method, $body, $query, $user); break;
        case 'cmsguard':   $response = routeCMSGuard($action, $method, $body, $query, $user); break;
        case 'wpscan':     $response = routeWPScan($action, $method, $body, $query, $user); break;
        case 'exclusions': $response = routeExclusions($action, $method, $body, $query, $user); break;
        case 'verdicts':   $response = routeVerdicts($action, $method, $body, $query, $user); break;
        case 'netguard':   $response = routeNetGuard($action, $method, $body, $query, $user); break;
        case 'mailguard':  $response = routeMailGuard($action, $method, $body, $query, $user); break;
        case 'mailqueue':  $response = routeMailQueue($action, $method, $body, $query, $user); break;
        case 'mailshield': $response = routeMailShield($action, $method, $body, $query, $user); break;
        case 'mailboxes':  $response = routeMailboxes($action, $method, $body, $query, $user); break;
        case 'httpflood':  $response = routeHttpFlood($action, $method, $body, $query, $user); break;
        case 'rootkit':    $response = routeRootkit($action, $method, $body, $query, $id, $user); break;
        case 'bruteforce': $response = routeBruteForce($action, $method, $body, $query, $user); break;
        case 'overview':   $response = routeOverview($action, $method, $query, $user); break;
        // Panel review H1: one row per layer, "protected" only when every layer is verified.
        case 'protection':
            Auth::requireRole('admin', $user);
            $response = $action === 'summary' ? ['success' => true, 'data' => ProtectionSummary::get()]
                                              : ['success' => false, 'error' => 'Not found', 'code' => 404];
            break;
        case 'integrity':  $response = routeIntegrity($action, $method, $body, $query, $id, $user); break;
        case 'phphard':    $response = routePHPHard($action, $method, $body, $query, $user); break;
        case 'update':     $response = routeUpdate($action, $method, $body, $user); break;
        case 'prevent':    $response = routePrevent($action, $method, $body, $query, $user); break;
        case 'owners':     $response = routeOwners($action, $method, $body, $user); break;
        default:
            $response = ['success' => false, 'error' => "Unknown module: $module", 'code' => 404]; break;
    }
} catch (InvalidArgumentException $e) {
    // Bad input from the caller, not a fault in the server. Reported as 400 so
    // the UI can show the reason instead of "Internal server error".
    $response = ['success' => false, 'error' => $e->getMessage(), 'code' => 400];
} catch (Throwable $e) {
    Logger::error("API error [$module/$action]: " . $e->getMessage());
    // Include the detail. The caller is an authenticated WHM root session, and
    // "Internal server error" with the cause hidden in a log file cost several
    // diagnosis cycles that a single line on screen would have ended.
    $response = [
        'success' => false,
        'error'   => 'Internal server error',
        'detail'  => $e->getMessage() . ' in ' . basename($e->getFile()) . ':' . $e->getLine(),
        'code'    => 500,
    ];
}

$code = $response['code'] ?? 200;
unset($response['code']);

// How long this took, so "the page is slow" can be measured instead of
// guessed at. Two attempts at the firewall page were spent reasoning about
// which call was slow without ever timing one.
$__ms = (int) round((microtime(true) - SG_REQ_START) * 1000);
if (is_array($response)) { $response['ms'] = $__ms; }
if ($__ms >= 1000) {
    Logger::warn("Slow API request: {$module}/{$action} took {$__ms}ms");
}

http_response_code($code);
echo json_encode($response);

// ════════════════════════════════════════════════════════════════════════════
// Route Handlers
// ════════════════════════════════════════════════════════════════════════════

function asText($v): string { return is_scalar($v) ? (string) $v : ''; }

/** The standalone administrator: true, false, or the answer that he has to wait. */
function signInLocal(string &$user, string $password)
{
    // Through the tunnel everybody is 127.0.0.1: there, who is the account
    // that opened the connection, as the kernel says.
    $from = PanelAccessGate::who((string) ($_SERVER['REMOTE_ADDR'] ?? ''), (int) ($_SERVER['REMOTE_PORT'] ?? 0),
                                 (int) ($_SERVER['SERVER_PORT'] ?? 0), (string) ($_SERVER['SERVER_ADDR'] ?? ''));
    $wait = SignInLimit::claim($from, $user);
    if ($wait > 0 && SignInLimit::uncounted() !== '') {
        // Not counted, so not tried: never a free guess at the password.
        header('Retry-After: ' . $wait);
        return ['success' => false, 'code' => 503, 'retry_after' => $wait,
                'error' => "Sign-in is busy. Try again in $wait seconds."];
    }
    if ($wait > 0) {
        // Still a guess, refused unread: it counts toward a firewall block
        // exactly like a wrong password, or a bot sending a try a second gets
        // one in sixty counted and is never blocked.
        BruteForce::recordPanelFailure($from, $user);
        header('Retry-After: ' . $wait);
        return ['success' => false, 'code' => 429, 'retry_after' => $wait,
                'error' => "Too many failed sign-ins. Try again in $wait second" . ($wait === 1 ? '.' : 's.')];
    }
    if (Auth::validateLocal($user, $password)) {
        SignInLimit::succeeded($from, $user);
        return true;
    }
    // For the log: one line, whatever was typed.
    $user = substr((string) preg_replace('/[^\x21-\x7e]+/', '?', $user), 0, 64);
    // Same thresholds, ladder and firewall as an SSH or cPanel login failure.
    BruteForce::recordPanelFailure($from, $user);
    return false;
}

function routeAuth(string $action, string $method, array $body, ?array $user): array {
    switch ($action) {
        case 'login':
            return (function() use ($body) {
                $u = trim(asText($body['username'] ?? ''));
                $p = asText($body['password'] ?? '');
                if (!$u || !$p) return ['success' => false, 'error' => 'Missing credentials', 'code' => 400];

                $role = 'admin';
                $ok   = false;

                if (INSTALL_MODE === 'standalone') {
                    // ── Standalone mode: local credential check ───────────────────
                    $ok   = signInLocal($u, $p);
                    $role = 'root';
                    if (is_array($ok)) { return $ok; }
                } else {
                    // ── cPanel mode: cpcheck / WHM token ─────────────────────────
                    if (!empty($body['token'])) {
                        // A valid token proves WHO is calling, not WHAT they may do.
                        //
                        // validateWhmToken() asks WHM whether the token works at
                        // all, and /json-api/version answers for every WHM account
                        // including resellers. This branch then handed out 'root',
                        // the top of the hierarchy -- so a reseller with an API
                        // token could change server-wide settings, while the SAME
                        // reseller signing in with a password correctly got 'user'
                        // from the branch directly below. Two paths to one panel
                        // that disagreed about who you are.
                        //
                        // The identity rule is now the same on both.
                        $ok   = is_string($body['token']) && Auth::validateWhmToken($u, $body['token']);
                        $role = ($u === 'root' || $u === 'cpanel') ? 'root' : 'user';
                    } else {
                        $ok   = Auth::validateCpanel($u, $p);
                        $role = ($u === 'root' || $u === 'cpanel') ? 'admin' : 'user';
                    }
                }

                if (!$ok) {
                    Logger::event('login_fail', 'medium', $_SERVER['REMOTE_ADDR'] ?? '', $u, 'Failed login');
                    return ['success' => false, 'error' => 'Invalid credentials', 'code' => 401];
                }

                Logger::info("Login: $u ($role) [" . INSTALL_MODE . "]");
                return [
                    'success' => true,
                    'token'   => Auth::generateToken($u, $role),
                    'user'    => ['username' => $u, 'role' => $role, 'mode' => INSTALL_MODE],
                    'must_change_password' => INSTALL_MODE === 'standalone'
                        && Database::setting('local_admin_must_change', '') === '1',
                ];
            })();
        // GET auth/auto-login — cPanel SSO: trust REMOTE_USER from cPanel webserver
        case 'auto-login':
            return (function() {
                if (INSTALL_MODE === 'standalone') {
                    return ['success' => false, 'error' => 'Not available in standalone mode', 'code' => 400];
                }
                $token = Auth::autoLoginCpanel();
                if (!$token) {
                    return ['success' => false, 'error' => 'No cPanel session', 'code' => 401];
                }
                $data = Auth::verifyToken($token);
                $user = ['username' => $data['sub'], 'role' => $data['role'], 'mode' => INSTALL_MODE];
                Logger::info("Auto-login: {$data['sub']} ({$data['role']}) via REMOTE_USER");
                return ['success' => true, 'token' => $token, 'user' => $user];
            })();
        case 'status':
            return [
                'success' => true,
                'version' => SG_VERSION,
                'status'  => 'online',
                'mode'    => INSTALL_MODE,
                'port'    => SG_PORT,
                /* The one route that answers without a usable database, so it
                 * is also the one that has to say whether there is one.
                 * "online" with an unopenable database is half the truth. */
                'db_available' => $GLOBALS['__db']['ok'] ?? null,
            ];
        case 'me':
            // Said where only the administrator reads it.
            $notice = '';
            if (INSTALL_MODE === 'standalone' && Auth::isAdmin($user)) {
                require_once __DIR__ . '/../lib/PanelAccess.php';
                $why = (string) Database::setting('panel_move_blocked', '');
                $reach = PanelAccess::reach();
                if ($why !== '') {
                    $notice = 'The panel still answers on every address of this server: ' . $why . '. Run `serverscrub panel` on the server.';
                } elseif (strpos($reach, 'over HTTPS') !== false) {
                    // Opened to an address by the owner: said every time, until it closes.
                    $notice = $reach . ' To close it now: `serverscrub panel close`.';
                }
            }
            return ['success' => true, 'user' => $user, 'panel_notice' => $notice];
        // POST auth/change-password (standalone only)
        case 'change-password':
            return $method === 'POST' ? (function() use ($body, $user) {
                if (INSTALL_MODE !== 'standalone')
                    return ['success' => false, 'error' => 'Only available in standalone mode', 'code' => 400];
                Auth::requireRole('root', $user);
                $newPass = asText($body['password'] ?? '');
                if (strlen($newPass) < 8)
                    return ['success' => false, 'error' => 'Password must be at least 8 characters', 'code' => 400];
                $newUser = trim(asText($body['username'] ?? '')) ?: Database::setting('local_admin_user', 'admin');
                Auth::setLocalCredentials($newUser, $newPass);
                Database::setSetting('local_admin_must_change', '');
                Logger::info("Admin credentials updated by {$user['sub']}");
                // Every session ends; this one goes on with a new token.
                Auth::endSessions();
                return ['success' => true, 'token' => Auth::generateToken($newUser, (string) $user['role'])];
            })() : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

/** Site-owner logins, for the administrator (standalone, SERV-142). */
function routeOwners(string $action, string $method, array $body, ?array $user): array {
    require_once __DIR__ . '/../lib/OwnerApi.php';
    return OwnerApi::admin($action, $method, $body, (array) $user);
}

function routeLicense(string $action, string $method, array $body, ?array $user): array {
    switch ($action) {
        // GET license/status — always reachable, including when unlicensed
        case 'status':
        case 'index':
            return ['success' => true, 'license' => License::status()];
        // POST license/activate {key}
        case 'activate':
            return $method === 'POST' ? (function() use ($body, $user) {
                Auth::requireRole('admin', $user);
                $key = trim((string)($body['key'] ?? ''));
                if ($key === '')
                    return ['success' => false, 'error' => 'License key required', 'code' => 400];
                $r = License::activate($key);
                // Never log the key itself
                Logger::info("License activation attempted by {$user['sub']} — result: {$r['status']}");
                return ['success' => $r['valid'], 'license' => $r,
                        'error' => $r['valid'] ? null : $r['message']];
            })() : ['success' => false, 'code' => 405];
        // POST license/refresh — force a remote re-check
        case 'refresh':
            return $method === 'POST' ? (function() use ($user) {
                Auth::requireRole('admin', $user);
                $r = License::refresh();
                return ['success' => $r['valid'], 'license' => $r,
                        'error' => $r['valid'] ? null : $r['message']];
            })() : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeDashboard(string $action, string $method, array $q, ?array $user): array {
    switch ($action) {
        case 'stats':
        case 'index':
            return (function() {
                $scanner  = new Scanner();
                $firewall = new Firewall();
                $waf      = new WAF();

                $scanStats = $scanner->getStats();
                $fwStats   = $firewall->getStats();
                $wafStats  = $waf->getStats();

                // Files scanned (from last job)
                $lastJob = Database::fetchOne("SELECT * FROM scan_jobs WHERE status='done' ORDER BY id DESC LIMIT 1");

                // Recent events
                $events = Database::fetchAll(
                    "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT 10"
                );

                // Timeline data (last 30 days). "WAF Blocks" counts requests the
                // WAF stopped, by the words the log reader writes (SERV-168): it
                // counted every event, logged-only ones included.
                $timeline = [];
                for ($i = 29; $i >= 0; $i--) {
                    $day   = mktime(0, 0, 0, date('n'), date('j') - $i);
                    $next  = $day + 86400;
                    $wafH  = Database::fetchOne(
                        "SELECT COUNT(*) as c FROM waf_events WHERE action IN ('blocked','dropped','redirected','block') AND timestamp >= ? AND timestamp < ?",
                        [$day, $next]
                    )['c'];
                    $bfH   = Database::fetchOne(
                        "SELECT COUNT(*) as c FROM security_events WHERE type='brute_force' AND timestamp >= ? AND timestamp < ?",
                        [$day, $next]
                    )['c'];
                    $malH  = Database::fetchOne(
                        "SELECT COUNT(*) as c FROM threats WHERE detected_at >= ? AND detected_at < ?",
                        [$day, $next]
                    )['c'];
                    $timeline[] = [
                        'date'        => date('Y-m-d', $day),
                        'waf_blocks'  => (int) $wafH,
                        'brute_force' => (int) $bfH,
                        'malware'     => (int) $malH,
                    ];
                }

                return [
                    'success'   => true,
                    'scanner'   => $scanStats,
                    'firewall'  => $fwStats,
                    'waf'       => $wafStats,
                    // The dashboard charted brute force from the start and had no
                    // numbers to put beside it.
                    'bruteforce'=> BruteForce::stats(),
                    'events'    => $events,
                    // All of them: the badges counted only the ten rows above.
                    'events_unresolved' => (int) Database::fetchOne(
                        "SELECT COUNT(*) as c FROM security_events WHERE resolved = 0")['c'],
                    'timeline'  => $timeline,
                    // SERV-245: the last nightly integrity check, for the red banner.
                    'db_health' => DbRepair::status(),
                    'server'    => [
                        'hostname'   => gethostname(),
                        'php_version'=> PHP_VERSION,
                        'uptime'     => shell_exec('uptime -p 2>/dev/null') ?? '',
                        'load'       => (function_exists('sys_getloadavg') ? sys_getloadavg() : [0, 0, 0]),
                    ],
                ];
            })();
        // SERV-245: one-click rebuild of damaged indexes. Refused unless the
        // recorded damage is confined to indexes and the backup fits on disk.
        case 'db-repair': {
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            $r = DbRepair::repairIndexes('the operator (panel)');
            return ['success' => $r['ok'], 'data' => $r, 'db_health' => DbRepair::status(),
                    'error' => $r['ok'] ? '' : $r['error']];
        }
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeScanner(string $action, string $method, array $body, array $q, ?string $id, ?array $user): array {
    $scanner = new Scanner();
    // One finding: the number it is asked about, or a plain yes.
    $yes = $body['confirm_core'] ?? (isset($q['confirm_core']) ? explode(',', (string) $q['confirm_core']) : null);
    $one = $yes === true ? [(int) $id] : $yes;
    switch ($action) {
        /* Signatures switched off by name. Read by the Scanner page, because a
         * suppressed signature is a hole in the defence and one nobody can see
         * is indistinguishable from a scanner that has stopped working. */
        case 'suppressions':
            return ['success' => true, 'data' => SignatureSuppressions::summary()];

        case 'suppress':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            Auth::requireRole('admin', $user);
            return SignatureSuppressions::add(
                (string) ($body['name'] ?? ''),
                (string) ($body['reason'] ?? ''),
                'panel:' . (string) ($user['sub'] ?? 'unknown'));

        case 'unsuppress':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            Auth::requireRole('admin', $user);
            return SignatureSuppressions::remove((int) ($body['id'] ?? 0));

        // Refusing a second scan is a normal outcome, not a server error, so
        // it is checked here and answered with 409 rather than left to the
        // exception handler's "Internal server error".
        // GET scanner/accounts - who is on this server, for the custom scan.
        case 'accounts':
            return ['success' => true, 'data' => Scanner::listAccounts()];
        // GET scanner/active - the scan in progress, if any.
        //
        // The Stop button used to live behind a progress card that only
        // appeared for a scan THIS browser tab had started. A scan started by
        // cron, or by another admin, or before a page reload, ran with no way
        // to stop it from the interface at all.
        // GET scanner/active — the scan in progress, if there is one, plus the
        // reasons the Scanner page needs to tell the truth about one that is
        // NOT in progress: the last time the scheduled scan was refused and
        // what was in the way, and whether a scan is asleep for a backup
        // rather than stuck. activeScan() reconciles first, so this route
        // cannot be the thing that keeps reporting a dead scan as running.
        case 'active':
            return ['success'  => true,
                    'data'     => Scanner::activeScan(),
                    'paused'   => Scanner::pausedForBackup(),
                    'refusal'  => Scanner::scheduleRefusal(),
                    'reconcile'=> Scanner::lastReapPass()];
        case 'start':
            return $method === 'POST'
                ? (function () use ($scanner, $body) {
                    $live = Scanner::liveScans();
                    $max  = Scanner::maxConcurrent();
                    if (count($live) >= $max) {
                        return ['success' => false, 'code' => 409,
                                'error' => 'Already running ' . count($live) . ' of a maximum '
                                         . $max . ' scan(s)',
                                'running' => count($live), 'max' => $max,
                                'job_id' => (int) $live[count($live) - 1]['id']];
                    }
                    $type = (string) ($body['type'] ?? 'quick');
                    // A custom scan names accounts, not paths. Resolving usernames
                    // against the real account list here means a path typed into
                    // the request cannot send the scanner somewhere of its own
                    // choosing.
                    if ($type === 'custom' && !empty($body['accounts']) && is_array($body['accounts'])) {
                        $want  = array_map('strval', $body['accounts']);
                        $homes = [];
                        foreach (Scanner::listAccounts() as $a) {
                            if (in_array($a['user'], $want, true)) { $homes[] = $a['home']; }
                        }
                        if (!$homes) {
                            return ['success' => false, 'code' => 400,
                                    'error' => 'None of those accounts exist on this server'];
                        }
                        $path = implode(',', $homes);
                    } else {
                        $path = (string) ($body['path'] ?? '/home');
                    }
                    // '@operator': started from WHM by whoever is logged in there. Recorded
                    // so a customer's scan log can say the scan was their host's
                    // doing rather than leaving them to guess.
                    return ['success' => true,
                            'job_id'  => $scanner->startScan($path, $type, false, '@operator')];
                  })()
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        // POST scanner/stop-all — stop every running scan and clean up after
        // it. stopScan() takes one job; when several have stacked up, stopping
        // them individually means finding every job id first.
        case 'stop-all':
            return $method === 'POST'
                ? Scanner::stopAllScans(Scanner::STOP_BY_OPERATOR)
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        // POST scanner/reap — clear jobs whose worker died and kill clamscan
        // processes those dead workers left behind.
        case 'reap':
            return $method === 'POST'
                ? (function () {
                    $jobs = Scanner::reapStaleJobs();
                    $pass = Scanner::lastReapPass();
                    $pids = Scanner::reapOrphanClamscans();
                    // Says what it decided and why, including the jobs it left
                    // alone: "cleared 0" on a server with a stuck row is the
                    // answer that sent this incident unexamined for two days.
                    return ['success' => true,
                            'stale_jobs' => $jobs, 'killed' => count($pids),
                            'reconcile'  => $pass,
                            'message' => "Cleared {$jobs} stale job(s), killed "
                                       . count($pids) . ' orphaned clamscan process(es)'
                                       . (!$pass['available'] ? '; worker liveness could '
                                          . 'not be determined here, so '
                                          . $pass['candidates'] . ' job(s) were left as '
                                          . 'they are' : '')];
                  })()
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        // POST scanner/stop {job_id?} — stop a running scan AND the clamscan it
        // has spawned. There was no way to stop a scan at all: once started it
        // ran to completion whatever the operator did, which is what "the stop
        // button does not stop clamscan" was actually about. The monitor's
        // Stop button stops the monitor, which never runs clamscan.
        case 'stop':
            return $method === 'POST'
                ? Scanner::stopScan(isset($body['job_id']) ? (int)$body['job_id'] : null, Scanner::STOP_BY_OPERATOR)
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        // GET scanner/jobs — the scan log.
        //
        // There was no such thing on this side. The operator could see the
        // scan running RIGHT NOW and the threats it had found, and nothing
        // whatever about the scans before it: not when they ran, not whether
        // they finished, not who started them. The customer-facing page had a
        // scan log; the server's own administrator did not.
        //
        // requested_by is passed through verbatim here, which it deliberately
        // is NOT on the customer page. Root may see which account asked for a
        // scan; one customer may not see another's name.
        case 'jobs':
            return (function () use ($q) {
                /* Reconciled BEFORE it is listed.
                 *
                 * This table read scan_jobs raw, so the page an operator was
                 * looking at was the one place guaranteed to keep showing a
                 * dead scan as 'running' -- for 57 hours, in the report that
                 * produced this change. The pass is the same bounded one the
                 * scheduler runs: 50 rows at most, one look at the process
                 * table, nothing walked. */
                Scanner::reapStaleJobs();

                /* Paged, and it says how many there are.
                 *
                 * This returned the newest 50 with no offset and a hard cap of
                 * 200, so a server with months of nightly sweeps showed its
                 * most recent fifty and gave no way to reach the rest -- or
                 * any sign that a rest existed. "Did last Tuesday's scan
                 * finish?" was unanswerable from the panel.
                 *
                 * limit <= 0 means ALL, which the UI offers as its last page
                 * size. It is still bounded: a browser asked to lay out a
                 * hundred thousand rows stops responding, and a log you cannot
                 * scroll is no more use than one you cannot page. The total
                 * below is the real count either way, so the UI can say when
                 * it is showing a truncated "all".
                 */
                $HARD_MAX = 5000;
                $raw    = (int) ($q['limit'] ?? 50);
                $limit  = $raw <= 0 ? $HARD_MAX : max(1, min($HARD_MAX, $raw));
                $offset = max(0, (int) ($q['offset'] ?? 0));

                $total = (int) (Database::fetchOne(
                    'SELECT COUNT(*) AS c FROM scan_jobs')['c'] ?? 0);

                $items = Database::fetchAll(
                    "SELECT id, scan_type, status, scan_path, started_at, finished_at,
                            files_scanned, threats_found, files_unscanned, requested_by, ignore_backup,
                            stop_reason, not_scanned
                       FROM scan_jobs
                      ORDER BY COALESCE(started_at, created_at) DESC
                      LIMIT {$limit} OFFSET {$offset}");
                // SERV-129 R8: a finished quick or full scan names what it did not read.
                foreach ($items as &$it) {
                    $done = !in_array($it['status'], ['running', 'pending', 'cancelling', 'skipped'], true);
                    $it['not_scanned_list'] = $done && in_array($it['scan_type'], ['quick', 'full'], true)
                        ? Scanner::notScannedList($it['not_scanned'] ?? null) : [];
                    unset($it['not_scanned']);
                }
                unset($it);

                return ['success' => true, 'data' => [
                    'items'  => $items,
                    'total'  => $total,
                    'limit'  => $limit,
                    'offset' => $offset,
                    // True when "All" was asked for and could not be honoured
                    // in full. The UI says so rather than quietly showing a
                    // prefix and calling it everything.
                    'capped' => ($raw <= 0 && $total > $HARD_MAX),
                ]];
              })();
        // GET scanner/running — what is in progress, so the UI can offer Stop
        case 'running':
            return ['success' => true, 'data' => Scanner::runningJob(),
                          'live' => Scanner::liveScans(), 'max' => Scanner::maxConcurrent()];
        case 'status':
            return ['success' => true, 'data' => $scanner->getScanStatus((int)($id ?? $q['job_id'] ?? 0))];
        case 'stats': return ['success' => true, 'data' => $scanner->getStats()];
        // GET scanner/unscanned?job_id= -- the files a scan could not finish, by name
        case 'unscanned': return ['success' => true, 'data' => SlowFiles::of((int) ($q['job_id'] ?? 0))];
        case 'threats':
            return (function() use ($q) {
                $status   = $q['status'] ?? null;
                $sqlWhere = $status ? 'WHERE status = ?' : '';
                $params   = $status ? [$status] : [];

                // Narrow to one scan, for the drill-down behind the Threats count
                // in the scan log. Without it the operator could see that a scan
                // found three things and had no way at all to learn WHICH three:
                // the threats table is server-wide and sorted by time, so a scan
                // that ran overnight had its findings scattered through hundreds
                // of other rows.
                //
                // Deliberately NOT filtered by status here. "What happened to it"
                // is half the question being asked -- a quarantined or deleted
                // finding is exactly what the operator wants to see, and hiding
                // resolved rows would make a scan that found three and cleaned
                // all three look like it found none.
                if (isset($q['job_id']) && ctype_digit((string) $q['job_id'])) {
                    $sqlWhere = 'WHERE scan_job_id = ?';
                    $params   = [(int) $q['job_id']];
                } else {
                    // SERV-81 R33: one row per .htaccess with the lock,
                    // however often found. Not in the per-scan drill-down,
                    // which is about what that scan found.
                    $sqlWhere = ($sqlWhere === '' ? 'WHERE ' : $sqlWhere . ' AND ') . HtaccessClean::DUP_HIDE;
                }
                /* PAGING. The query was a bare `LIMIT 200` with no offset and
                 * no total, so a server with months of findings showed its
                 * newest 200 and offered no way to reach the rest -- nor any
                 * sign that a rest existed. Reported as "Malware scanner logs
                 * do not paginate"; the scan-log table had the same defect and
                 * was fixed first, which left this one, the table an operator
                 * actually works in, still capped.
                 *
                 * Same contract as scanner/jobs and the WAF events table:
                 * limit <= 0 means "All", bounded by one hard ceiling, with a
                 * `capped` flag so the UI can say when All was not all. */
                $HARD_MAX = 5000;
                $raw      = (int) ($q['limit'] ?? 50);
                $limit    = $raw <= 0 ? $HARD_MAX : max(1, min($HARD_MAX, $raw));
                $offset   = max(0, (int) ($q['offset'] ?? 0));

                $total = (int) (Database::fetchOne(
                    "SELECT COUNT(*) AS c FROM threats $sqlWhere", $params
                )['c'] ?? 0);

                // order=severity (panel review): worst first across every page,
                // not only within the page the panel happens to hold. Open
                // findings before settled ones: a year of deleted criticals
                // must not push today's open finding off page 1 (SERV-173).
                // The default stays spelled out: newest first is pinned by
                // test_quarantine_rescan.
                $listSql = ($q['order'] ?? '') === 'severity'
                    ? "SELECT * FROM threats $sqlWhere ORDER BY (status = 'active') DESC, "
                    . "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, detected_at DESC, id DESC "
                    : "SELECT * FROM threats $sqlWhere ORDER BY detected_at DESC ";
                $threats  = Database::fetchAll(
                    $listSql . "LIMIT {$limit} OFFSET {$offset}",
                    $params
                );
                // How many findings are still OUTSTANDING, independent of the
                // filter and of the 200-row page.
                //
                // The red count beside the filter used to be `data.length` -- the
                // number of rows on screen. With the filter on "All" that counts
                // resolved findings too, so marking all five files not-malware
                // left the badge reading "5" next to five rows that all said "Not
                // malware". It looked exactly like the action had failed.
                //
                // Computed here, with the same `status='active'` the dashboard and
                // the sidebar already use, so there is ONE definition of
                // "outstanding" rather than a second one invented in JavaScript.
                $active = (int) (Database::fetchOne(
                    "SELECT COUNT(*) AS c FROM threats WHERE status = 'active' AND " . HtaccessClean::DUP_HIDE
                )['c'] ?? 0);
                // A file WordPress cannot do without: what it is, whether it is
                // there, and what does not work while it is not.
                foreach ($threats as &$t) {
                    $t['core'] = CoreFiles::note($t);
                    $t['archive'] = Scanner::archiveLeftInPlace((string) $t['file_path'], (string) $t['threat_name']) !== null;
                }
                unset($t);
                $locks = array_column(array_filter($threats, function ($t) {
                    return strpos((string) ($t['threat_name'] ?? ''), 'lock_htaccess') !== false;
                }), 'file_path');
                $seen = HtaccessClean::seen($locks);
                foreach ($threats as &$t) {
                    if (isset($seen[$t['file_path']])) { $t['seen'] = $seen[$t['file_path']]; }
                }
                unset($t);
                return ['success' => true, 'data' => $threats,
                        'meta' => ['active' => $active,
                                   'total'  => $total,
                                   'limit'  => $limit,
                                   'offset' => $offset,
                                   'capped' => ($raw <= 0 && $total > $HARD_MAX)]];
            })();
        case 'quarantine':
            return $method === 'POST' && $id
                ? (function() use ($scanner, $id, $one) {
                    $threat = Database::fetchOne('SELECT file_path FROM threats WHERE id=?', [(int)$id]);
                    if (!$threat) return ['success' => false, 'error' => 'Threat not found', 'code' => 404];
                    if (($no = CoreFiles::refuse([(int) $id], 'quarantine', $one)) !== null) { return $no; }
                    // The result array carries the reason on failure. Wrapping it in
                    // ['success' => ...] as before discarded that, which is how
                    // "there seems to be some issue accessing files" became the
                    // only thing the user ever saw.
                    return $scanner->quarantine($threat['file_path'], (int)$id);
                })()
                : ['success' => false, 'error' => 'Invalid request', 'code' => 400];
        case 'restore':
            return $method === 'POST' && $id
                ? (LinkWatch::restore((int) $id) ?? GenuineQuarantine::restore((int) $id, 'panel') ?? QuarantineRestore::byId((int) $id, 'panel', !empty($body['confirm_changed'])))
                : ['success' => false, 'error' => 'Invalid request', 'code' => 400];
        case 'delete':
            return $method === 'DELETE' && $id
                ? (CoreFiles::refuse([(int) $id], 'delete', $one) ?? $scanner->deleteThreat((int)$id))
                : ['success' => false, 'error' => 'DELETE required', 'code' => 405];
        // POST scanner/official/{id} -- put WordPress's own file back there.
        case 'official':
            return $method === 'POST' && $id
                ? CoreFiles::putBack((int) $id)
                : ['success' => false, 'error' => 'Invalid request', 'code' => 400];
        // Inspect an infected file without running it. Read as data and
        // rendered escaped by the client; nothing includes or evaluates it.
        case 'view':
            return (function() use ($scanner, $id, $q) {
                $tid = (int)($id ?? $q['id'] ?? 0);
                if ($tid <= 0) {
                    return ['success' => false, 'error' => 'No threat id given', 'code' => 400];
                }
                return $scanner->viewThreat($tid);
            })();
        // One action over many selected threats. Each is attempted separately so
        // a single unremovable file does not abort the rest.
        case 'bulk':
            return $method === 'POST'
                ? (function() use ($scanner, $body, $yes) {
                    $ids    = $body['ids'] ?? [];
                    $action = (string)($body['action'] ?? '');
                    if (!is_array($ids) || !$ids) {
                        return ['success' => false, 'error' => 'No threats selected', 'code' => 400];
                    }
                    return Scanner::tooMany($ids) ?? CoreFiles::refuse($ids, $action, $yes) ?? $scanner->bulkAction($ids, $action);
                })()
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        case 'update-sigs':
            return $method === 'POST'
                ? $scanner->updateSignatures()
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeFirewall(string $action, string $method, array $body, array $q, ?string $id, ?array $user): array {
    // Built-in engine status / setup, before the existing actions
    if ($action === 'engine') {
        return ['success' => true, 'data' => FirewallEngine::backendInfo()];
    }
    if ($action === 'engine-init' && $method === 'POST') {
        Auth::requireRole('admin', $user);
        $r = FirewallEngine::initialise();
        Logger::info('Firewall engine init: ' . json_encode($r));
        return ['success' => (bool)($r['success'] ?? false), 'data' => $r,
                'error' => $r['error'] ?? null];
    }

    $fw = new Firewall();
    Auth::requireRole('admin', $user);

    switch ($action) {
        case 'status': return ['success' => true, 'data' => $fw->getCSFStatus()];
        case 'stats': return ['success' => true, 'data' => $fw->getStats()];
        // Paged. This returned every row, and on a live server that was
        // 343,000 of them — enough to lock the browser tab solid.
        case 'rules':
            return ['success' => true, 'data' => $fw->getRules(
                (int)($q['limit'] ?? 100), (int)($q['offset'] ?? 0),
                (string)($q['search'] ?? '')
            )];
        case 'blocked':
            return ['success' => true, 'data' => $fw->getBlockedIPs(
                (int)($q['limit'] ?? 100), (int)($q['offset'] ?? 0)
            )];
        case 'block':
            return $method === 'POST'
                ? $fw->blockIP(
                    $body['ip'] ?? '',
                    $body['reason'] ?? 'Manual block',
                    !empty($body['permanent']),
                    (int)($body['ttl'] ?? 86400)
                )
                : ['success' => false, 'code' => 405];
        case 'unblock':
            return $method === 'POST'
                ? $fw->unblockIP($body['ip'] ?? '')
                : ['success' => false, 'code' => 405];
        case 'allow':
            return $method === 'POST'
                ? $fw->allowIP($body['ip'] ?? '', $body['comment'] ?? '')
                : ['success' => false, 'code' => 405];
        case 'add-rule':
            return $method === 'POST'
                ? $fw->addRule($body)
                : ['success' => false, 'code' => 405];
        case 'toggle-rule':
            return $method === 'POST'
                ? $fw->toggleRule((int)($body['id'] ?? 0), (bool)($body['enabled'] ?? false))
                : ['success' => false, 'code' => 405];
        case 'delete-rule':
            return $method === 'DELETE' && $id
                ? $fw->deleteRule((int)$id)
                : ['success' => false, 'code' => 405];
        case 'geo-block':
            /* GET exists because the panel had no way to read the current list
             * back: it called Database::setting() in the browser, threw, and
             * rendered every country unselected -- after which Save posted the
             * empty selection and erased CC_DENY. */
            if ($method === 'GET') { return $fw->getGeoBlock(); }
            return $method === 'POST'
                ? $fw->setGeoBlock($body['countries'] ?? [],
                                   !empty($body['clear_all']))
                : ['success' => false, 'code' => 405];
        case 'reload':
            return $method === 'POST'
                ? $fw->reloadFirewall()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

/**
 * Brute-force detection.
 *
 * The dashboard's "Brute Force" series queries security_events for
 * type='brute_force'. Nothing wrote one until BruteForce existed, so the line
 * was flat at zero on servers that were certainly being attacked.
 */
/**
 * Headline figures for the dashboard, this period against the last.
 *
 * Every number here is something the product actually measures. A metric we do
 * not collect is left out rather than shown as zero -- "Database infections: 0"
 * on a product that never looks at a database is a claim, not a reading, and
 * this dashboard has had enough of those.
 */
function routeOverview(string $action, string $method, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    if ($action !== 'stats' && $action !== '') {
        return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }

    $days = max(1, min(90, (int) ($q['days'] ?? 30)));
    $now  = time();
    $curFrom  = $now - ($days * 86400);
    $prevFrom = $now - (2 * $days * 86400);

    // null, never 0, when a count could not be taken (panel review H3): "could
    // not count" rendered as a clean 0.
    $count = function (string $sql, array $p): ?int {
        try { $r = Database::fetchOne($sql, $p); return isset($r['c']) ? (int) $r['c'] : null; }
        catch (Throwable $e) { return null; }
    };

    // ── The three headline numbers: outcomes only (panel review H3) ─────────
    // "Threats stopped" was every threat row, open and not-malware included;
    // "Web attacks blocked" every WAF event, logged-only included (400
    // "blocked" on a server with no WAF engine); "Connections blocked" every
    // saved block, with no firewall to enforce it.
    $stopped = "status IN ('quarantined','deleted')";
    $threatsCur  = $count("SELECT COUNT(*) c FROM threats WHERE $stopped AND detected_at >= CAST(? AS INTEGER)", [$curFrom]);
    $threatsPrev = $count("SELECT COUNT(*) c FROM threats WHERE $stopped AND detected_at >= CAST(? AS INTEGER) AND detected_at < CAST(? AS INTEGER)", [$prevFrom, $curFrom]);
    $threatsAll  = $count("SELECT COUNT(*) c FROM threats WHERE $stopped", []);

    // The log reader writes blocked / dropped / redirected / detected / unknown
    // (WAF::actionFromMessage). This asked for 'block', which nothing has
    // written since 4.33.0, so the card said 0 whatever the WAF refused and
    // gave every refusal as "logged, not blocked" (SERV-168).
    $wafStop = "action IN ('blocked','dropped','redirected','block')";
    $wafCur  = $count("SELECT COUNT(*) c FROM waf_events WHERE $wafStop AND timestamp >= CAST(? AS INTEGER)", [$curFrom]);
    $wafPrev = $count("SELECT COUNT(*) c FROM waf_events WHERE $wafStop AND timestamp >= CAST(? AS INTEGER) AND timestamp < CAST(? AS INTEGER)", [$prevFrom, $curFrom]);
    $wafAll  = $count("SELECT COUNT(*) c FROM waf_events WHERE $wafStop", []);
    $wafLogged = $count("SELECT COUNT(*) c FROM waf_events WHERE NOT ($wafStop) AND timestamp >= CAST(? AS INTEGER)", [$curFrom]);
    // Of those, how many have no recorded outcome: not known to be served.
    $wafUnknown = $count("SELECT COUNT(*) c FROM waf_events WHERE action = 'unknown' AND timestamp >= CAST(? AS INTEGER)", [$curFrom]);

    // A block is an outcome only where a firewall enforces it.
    $fwEnf = Firewall::enforcing();
    $blkCur  = $fwEnf['enforced'] ? $count("SELECT COUNT(*) c FROM blocked_ips WHERE blocked_at >= CAST(? AS INTEGER)", [$curFrom]) : null;
    $blkPrev = $fwEnf['enforced'] ? $count("SELECT COUNT(*) c FROM blocked_ips WHERE blocked_at >= CAST(? AS INTEGER) AND blocked_at < CAST(? AS INTEGER)", [$prevFrom, $curFrom]) : null;
    $blkAll  = $fwEnf['enforced'] ? $count("SELECT COUNT(*) c FROM blocked_ips", []) : null;
    $blkSaved = $count("SELECT COUNT(*) c FROM blocked_ips", []);

    // Percentage change, with the awkward cases spelled out: from nothing to
    // something is not "infinity percent", and nothing to nothing is not a
    // change at all. Unknown in, unknown out.
    $delta = function (?int $cur, ?int $prev): ?float {
        if ($cur === null || $prev === null) { return null; }
        if ($prev === 0) { return $cur === 0 ? 0.0 : null; }
        return round((($cur - $prev) / $prev) * 100, 2);
    };

    // ── Per-day series ──────────────────────────────────────────────────────
    $labels = []; $wafDay = []; $threatDay = []; $bfDay = [];
    for ($i = $days - 1; $i >= 0; $i--) {
        $d0 = strtotime('today -' . $i . ' days');
        $d1 = $d0 + 86400;
        $labels[]    = date('Y-m-d', $d0);
        $wafDay[]    = $count("SELECT COUNT(*) c FROM waf_events WHERE $wafStop AND timestamp >= CAST(? AS INTEGER) AND timestamp < CAST(? AS INTEGER)", [$d0, $d1]);
        $threatDay[] = $count("SELECT COUNT(*) c FROM threats WHERE $stopped AND detected_at >= CAST(? AS INTEGER) AND detected_at < CAST(? AS INTEGER)", [$d0, $d1]);
        $bfDay[]     = $count("SELECT COUNT(*) c FROM brute_force_attempts WHERE attempted_at >= CAST(? AS INTEGER) AND attempted_at < CAST(? AS INTEGER)", [$d0, $d1]);
    }

    // In CSF TESTING mode every block counted above was accepted by CSF and
    // then flushed, so the count carries the qualifier wherever it is shown.
    // '' when no qualifier applies. One read of csf.conf for the request.
    // With no firewall enforcing at all, the reason is the qualifier instead.
    $blkQual = $fwEnf['enforced'] ? ExternalDefence::enforcement()['label'] : $fwEnf['reason'];

    // ── Summary: only things we actually look at ────────────────────────────
    // checked:false and a null value where the module has never run (panel
    // review H7): "0 outdated applications" from a discovery that never ran
    // is a claim, not a reading.
    $cmsRan = (int) (Database::setting('cms_last_scan_at', '0') ?? 0) > 0;
    $compAt = (int) (Database::setting('components_last_run', '0') ?? 0);
    // Outdated sites (core, plugins or themes): null when neither discovery nor
    // the component check ever ran, and null on error -- never a 0 (H3).
    $outdated = null;
    if ($cmsRan || $compAt > 0) {
        try { $outdated = WPComponents::sitesOutdated(); } catch (Throwable $e) { $outdated = null; }
    }
    $fiRan  = (int) ($count("SELECT COUNT(*) c FROM file_integrity", []) ?? 0) > 0;
    $summary = [
        // Core alone said 0 while every plugin on a site was years old (SERV-123).
        ['label' => 'Outdated applications (sites: core, plugins or themes)', 'value' => $outdated,
         'page' => 'cms', 'checked' => $cmsRan || $compAt > 0,
         'checked_at' => (int) Database::setting('components_last_run', '0')],
        ['label' => 'Applications with issues', 'value' => $cmsRan ? $count("SELECT COUNT(*) c FROM cms_installs WHERE status != 'ok'", []) : null, 'page' => 'cms', 'checked' => $cmsRan],
        ['label' => $fwEnf['enforced'] ? 'Addresses blocked' : 'Addresses saved, not enforced', 'value' => $fwEnf['enforced'] ? $blkAll : $blkSaved,
         'page' => 'firewall', 'qualifier' => $blkQual, 'checked' => true],
        ['label' => 'Files in quarantine',   'value' => $count("SELECT COUNT(*) c FROM threats WHERE status = 'quarantined'", []), 'page' => 'scanner', 'checked' => true],
        ['label' => 'Changed system files',  'value' => $fiRan ? $count("SELECT COUNT(*) c FROM file_integrity WHERE status != 'clean'", []) : null, 'page' => 'integrity', 'checked' => $fiRan],
    ];

    return ['success' => true, 'data' => [
        'days' => $days,
        'cards' => [
            ['key' => 'threats', 'label' => 'Threats stopped',    'value' => $threatsCur, 'overall' => $threatsAll, 'delta' => $delta($threatsCur, $threatsPrev), 'prev' => $threatsPrev],
            ['key' => 'waf',     'label' => 'Web attacks blocked','value' => $wafCur,     'overall' => $wafAll,     'delta' => $delta($wafCur, $wafPrev),         'prev' => $wafPrev, 'logged' => $wafLogged, 'unknown' => $wafUnknown],
            ['key' => 'blocked', 'label' => 'Connections blocked','value' => $blkCur,     'overall' => $blkAll,     'delta' => $delta($blkCur, $blkPrev),         'prev' => $blkPrev,
             'qualifier' => $blkQual, 'enforced' => $fwEnf['enforced'], 'saved' => $blkSaved],
        ],
        'series'  => ['labels' => $labels, 'waf' => $wafDay, 'threats' => $threatDay, 'brute' => $bfDay],
        'summary' => $summary,
    ]];
}

function routeBruteForce(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);

    switch ($action) {
        case 'stats': return ['success' => true, 'data' => BruteForce::stats()];
        case 'timeline':
            return ['success' => true,
                            'data' => BruteForce::timeline((int)($q['days'] ?? 14))];
        case 'offenders':
            return ['success' => true,
                            'data' => BruteForce::offenders((int)($q['limit'] ?? 100))];
        case 'targets': return ['success' => true, 'data' => BruteForce::topTargets()];
        // WordPress sign-in tries per address, HTTP and HTTPS together (SERV-135).
        case 'wplogin': return ['success' => true, 'data' => WPLoginGuard::panel()];
        // Run the detector now rather than waiting for the next tick.
        case 'scan':
            return $method === 'POST'
                ? ['success' => true, 'data' => BruteForce::run()]
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        // Unblock an address and forget it. Needed when the detector catches
        // somebody who simply mistyped a password a few times.
        case 'release':
            return $method === 'POST'
                ? BruteForce::release((string)($body['ip'] ?? ''))
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeWAF(string $action, string $method, array $body, array $q, ?array $user): array {
    // Provisioning — install and manage ModSecurity + OWASP CRS ourselves, so
    // the operator does not have to set the engine up before the WAF page works.
    if ($action === 'engine-status') {
        $s = WAFInstaller::status();
        $s['engine'] = WAFInstaller::engineState($s);   // panel review H5: one verdict the page and the summary share
        return ['success' => true, 'data' => $s];
    }
    if ($action === 'engine-install' && $method === 'POST') {
        Auth::requireRole('admin', $user);
        $r = WAFInstaller::install();
        Logger::info('WAF install: ' . ($r['success'] ? 'ok' : ($r['error'] ?? 'failed')));
        return ['success' => (bool)$r['success'], 'data' => $r, 'error' => $r['error'] ?? null];
    }
    // Large form posts (rule 30155, 4.42.2): a form body over 2 MB is refused
    // outside the WordPress editors. Sites with a genuine one (an ACF options
    // page, a page builder) are excused here, per site and optionally path.
    // GET lists; POST {op:add,domain,path,reason} or {op:remove,id}; each
    // change rewrites the WAF config in the mode it is in.
    if ($action === 'large-forms') {
        if ($method === 'POST') {
            Auth::requireRole('admin', $user);
            $op = (string) ($body['op'] ?? '');
            if ($op === 'add') {
                $r = WAFExclusions::addLargeFormSite((string) ($body['domain'] ?? ''), (string) ($body['path'] ?? ''),
                                                     (string) ($body['reason'] ?? ''));
            } elseif ($op === 'remove') {
                $r = WAFExclusions::removeLargeFormSite((int) ($body['id'] ?? 0));
            } else {
                return ['success' => false, 'error' => 'op must be add or remove', 'code' => 400];
            }
            if (empty($r['success'])) { return ['success' => false, 'error' => $r['error'] ?? 'not saved']; }
            return ['success' => true, 'data' => ['sites' => WAFExclusions::largeFormSites(), 'apply' => WAFInstaller::reapplyConfig()]];
        }
        return ['success' => true, 'data' => ['sites' => WAFExclusions::largeFormSites()]];
    }
    // SERV-185: per site, which logs carry it, which feature reads them, and
    // whether ModSecurity in Apache sees its requests. Metadata only.
    if ($action === 'site-coverage') {
        return ['success' => true, 'data' => SiteLogs::coverage()];
    }
    // Measured for one site: last hour in nginx's log against Apache's.
    if ($action === 'site-measure') {
        Auth::requireRole('admin', $user);
        $site = strtolower(trim((string) ($q['site'] ?? '')));
        if (!preg_match('/^[a-z0-9][a-z0-9.-]{0,252}$/', $site)) {
            return ['success' => false, 'error' => 'not a site name'];
        }
        return ['success' => true, 'data' => SiteLogs::measure($site)];
    }
    // Scanner blocking (rules 39000-39011): limits and allow-list. Saving
    // rewrites the WAF config in the mode it is in.
    if ($action === 'scanblock') {
        if ($method === 'POST') {
            Auth::requireRole('admin', $user);
            $r = WAFScanBlock::save($body);
            $r['apply'] = WAFInstaller::reapplyConfig();
            return ['success' => true, 'data' => $r];
        }
        // Scanner blocking is ModSecurity rules: with no engine it is a saved
        // setting, not a protection (panel review H5).
        $e = WAFInstaller::engineState(WAFInstaller::status());
        return ['success' => true, 'data' => WAFScanBlock::settings() + ['effective' => $e['running'], 'effective_reason' => $e['reason']]];
    }
    // SERV-143: SELinux and regex JIT. Only an admin's click changes the
    // boolean; who and when are logged and kept.
    if ($action === 'regex-jit' && $method === 'POST') {
        Auth::requireRole('admin', $user);
        $who = 'panel:' . (string) ($user['username'] ?? $user['sub'] ?? 'admin');
        $r = WAFInstaller::setRegexJit(!empty($body['allow']), $who);
        return ['success' => (bool) $r['success'], 'data' => $r, 'error' => $r['error'] ?? null];
    }
    if ($action === 'engine-mode' && $method === 'POST') {
        Auth::requireRole('admin', $user);
        $r = WAFInstaller::setMode((string)($body['mode'] ?? ''));
        return ['success' => (bool)$r['success'], 'data' => $r, 'error' => $r['error'] ?? null];
    }

    $waf = new WAF();
    switch ($action) {
        case 'status': return ['success' => true, 'data' => $waf->getStatus()];
        case 'stats': return ['success' => true, 'data' => $waf->getStats()];
        // Returns {items,total,limit,offset}. It used to return a bare list
        // capped at 100, so the panel showed the newest hundred of 148,551
        // events with no way to reach -- or even see the existence of -- the
        // rest.
        case 'events':
            return ['success' => true, 'data' => $waf->getEvents(
                (int)($q['limit'] ?? 100), $q['severity'] ?? null, $q['ip'] ?? null,
                (int)($q['offset'] ?? 0)
            )];
        case 'categories': return ['success' => true, 'data' => $waf->getRuleCategories()];
        case 'set-mode':
            return $method === 'POST'
                ? $waf->setMode($body['mode'] ?? 'On')
                : ['success' => false, 'code' => 405];
        /* The id is NOT defaulted. It used to default to uniqid('SG'), which
         * produced `id:SG6910abc12def3` -- ModSecurity ids are numeric, so
         * that is a syntax error written into a config Apache loads, followed
         * by a graceful restart of Apache. addCustomRule() rejects it now, and
         * sending no id gets the same rejection with the same explanation. */
        case 'add-rule':
            return $method === 'POST'
                ? $waf->addCustomRule((string) ($body['id'] ?? ''),
                                      (string) ($body['pattern'] ?? ''),
                                      (string) ($body['action'] ?? 'block'))
                : ['success' => false, 'code' => 405];
        case 'ingest-logs':
            return $method === 'POST'
                ? ['success' => true, 'ingested' => $waf->ingestModSecLog(),
                   'status' => $waf->ingestStatus()]
                : ['success' => false, 'code' => 405];
        // GET waf/ingest-status — whether we are reading a ModSecurity log at
        // all. An empty events table means "no attacks" or "we never looked",
        // and those render identically; this is what tells them apart.
        case 'ingest-status':
            return ['success' => true, 'data' => $waf->ingestStatus()];
        // GET waf/parse-test — what the parser makes of the real log on this
        // server. The address parsing has been wrong twice because the log was
        // not laid out as assumed; this reports ground truth instead.
        case 'parse-test':
            return ['success' => true,
                             'data' => $waf->parseTest((int)($q['limit'] ?? 5))];
        // POST waf/reingest {clear} — read the log again from the start.
        // Events already stored keep whatever was parsed at the time, so a
        // parser fix does nothing for them without this.
        case 'reingest':
            return $method === 'POST'
                ? $waf->reingest(!empty($body['clear']))
                : ['success' => false, 'error' => 'POST required', 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeIPRep(string $action, string $method, array $body, array $q, ?array $user): array {
    // GET iprep/blocklists?ip=... — full per-service matrix for the UI, so an
    // operator can see WHICH list to request delisting from. A single collapsed
    // score cannot answer that.
    if ($action === 'blocklists') {
        $ip = trim((string)($q['ip'] ?? ''));
        if ($ip === '') {
            $ips = BlocklistRegistry::serverIps();
            $ip  = $ips[0] ?? '';
        }
        if ($ip === '') {
            return ['success' => false, 'error' => 'No IP supplied and none detected', 'code' => 400];
        }
        return ['success' => true, 'data' => BlocklistRegistry::checkAll($ip)];
    }
    // GET iprep/server-ips — the addresses this host actually sends from
    if ($action === 'server-ips') {
        return ['success' => true, 'data' => BlocklistRegistry::serverIps()];
    }

    // GET iprep/check-server-ips — run the blocklist matrix over EVERY address
    // this server sends from.
    //
    // Nothing did this. The scheduled job re-checks the addresses that have
    // attacked the server, which is a different question, and the UI only ever
    // pre-filled the first server IP into a manual lookup box. So the one thing
    // an operator most needs to know from this module -- whether their own mail
    // or web IP has landed on a blocklist -- was never checked by anything.
    if ($action === 'check-server-ips') {
        $ips = BlocklistRegistry::serverIps();
        if (!$ips) {
            return ['success' => false, 'error' => 'No public IPv4 address detected on this host', 'code' => 404];
        }

        $out = [];
        $worst = 0;
        foreach ($ips as $ip) {
            // One address failing its lookups must not abandon the rest.
            try {
                $r = BlocklistRegistry::checkAll($ip);
            } catch (Throwable $e) {
                $r = ['ip' => $ip, 'error' => 'Lookup failed', 'listed' => 0, 'score' => 0, 'results' => []];
            }
            $worst = max($worst, (int)($r['score'] ?? 0));
            $out[] = $r;
        }

        Database::setSetting('iprep_server_last_run', (string)time());
        Database::setSetting('iprep_server_worst_score', (string)$worst);

        $listedIps = array_values(array_filter($out, fn($r) => (int)($r['listed'] ?? 0) > 0));
        if ($listedIps) {
            Logger::warn('Server IP reputation: ' . count($listedIps) . ' of ' . count($out)
                       . ' address(es) listed on a blocklist');
        }

        return ['success' => true, 'data' => [
            'checked'     => count($out),
            'listed'      => count($listedIps),
            'worst_score' => $worst,
            'ips'         => $out,
        ]];
    }

    $rep = new IPReputation();
    switch ($action) {
        case 'check': return ['success' => true, 'data' => $rep->check($q['ip'] ?? $body['ip'] ?? '')];
        case 'bulk':
            return $method === 'POST'
                ? ['success' => true, 'data' => $rep->bulkCheck($body['ips'] ?? [])]
                : ['success' => false, 'code' => 405];
        case 'top-attackers': return ['success' => true, 'data' => $rep->getTopAttackingIPs()];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeEvents(string $action, string $method, array $body, array $q, ?array $user): array {
    // Resolving an event is a privileged action -- it clears a security finding
    // from the operator's queue. Every other module gates its writes this way;
    // this one only had requireAuth from the dispatcher.
    if (in_array($action, ['resolve', 'resolve-bulk', 'resolve-all'], true)) {
        Auth::requireRole('admin', $user);
    }

    switch ($action) {
        case 'list':
        case 'index':
            return (function() use ($q) {
                $limit    = (int)($q['limit'] ?? 50);
                $severity = $q['severity'] ?? null;
                $where    = $severity ? 'WHERE severity = ?' : '';
                $params   = $severity ? [$severity, $limit] : [$limit];
                $events   = Database::fetchAll(
                    "SELECT * FROM security_events $where ORDER BY timestamp DESC LIMIT ?",
                    $params
                );
                $unresolved = Database::fetchOne(
                    "SELECT COUNT(*) as c FROM security_events WHERE resolved = 0"
                )['c'];
                return ['success' => true, 'data' => $events, 'unresolved' => (int) $unresolved];
            })();
        // The id may arrive as a query parameter or in the body; accept both,
        // and report what actually changed rather than an unconditional
        // success. Reporting success for an id that matched no row is how a
        // button appears to work while doing nothing.
        case 'resolve':
            return $method === 'POST'
                ? (function() use ($q, $body) {
                    $id = (int)($body['id'] ?? $q['id'] ?? 0);
                    if ($id <= 0) {
                        return ['success' => false, 'error' => 'An event id is required', 'code' => 400];
                    }
                    Database::query("UPDATE security_events SET resolved=1 WHERE id=?", [$id]);
                    $still = Database::fetchOne(
                        "SELECT COUNT(*) AS c FROM security_events WHERE id=? AND resolved=0", [$id]
                    )['c'];
                    if ((int)$still !== 0) {
                        return ['success' => false, 'error' => 'Event ' . $id . ' was not found', 'code' => 404];
                    }
                    Logger::info('Security event resolved: #' . $id);
                    return ['success' => true, 'resolved' => 1];
                })()
                : ['success' => false, 'code' => 405];
        // POST events/resolve-bulk {ids:[...]} — clearing a page of events one
        // click at a time was the only option.
        case 'resolve-bulk':
            return $method === 'POST'
                ? (function() use ($body) {
                    $ids = array_values(array_unique(array_filter(
                        array_map('intval', (array)($body['ids'] ?? [])),
                        fn($i) => $i > 0
                    )));
                    if (!$ids) {
                        return ['success' => false, 'error' => 'No events selected', 'code' => 400];
                    }
                    // Chunked: SQLite has a hard limit on bound variables, and a
                    // select-all over a busy events table can exceed it.
                    $done = 0;
                    foreach (array_chunk($ids, 200) as $chunk) {
                        $in = implode(',', array_fill(0, count($chunk), '?'));
                        $before = (int) Database::fetchOne(
                            "SELECT COUNT(*) AS c FROM security_events WHERE id IN ($in) AND resolved=0",
                            $chunk
                        )['c'];
                        Database::query(
                            "UPDATE security_events SET resolved=1 WHERE id IN ($in)", $chunk
                        );
                        $done += $before;
                    }
                    Logger::info('Security events resolved in bulk: ' . $done . ' of ' . count($ids));
                    return ['success' => true, 'resolved' => $done, 'requested' => count($ids)];
                })()
                : ['success' => false, 'code' => 405];
        case 'resolve-all':
            return $method === 'POST'
                ? (function() {
                    $n = (int) Database::fetchOne(
                        "SELECT COUNT(*) AS c FROM security_events WHERE resolved=0"
                    )['c'];
                    Database::query("UPDATE security_events SET resolved=1 WHERE resolved=0");
                    Logger::info('All security events resolved: ' . $n);
                    return ['success' => true, 'resolved' => $n];
                })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

/**
 * Sites on this server (SERV-137): from cPanel, or the web server's vhosts,
 * with what could not be resolved and why. ?refresh=1 reads again now.
 */
function routeSites(string $action, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    $inv = SiteInventory::get(!empty($q['refresh']));
    $sites = array_map(function ($s) {
        return ['owner' => $s['owner'], 'domain' => $s['domain'], 'aliases' => $s['aliases'],
                'docroot' => $s['docroot'], 'source' => $s['source']];
    }, array_slice($inv['sites'], 0, 2000));
    return ['success' => true, 'data' => [
        'source' => $inv['source'], 'sites_known' => (bool) $inv['sites_known'], 'built_at' => (int) $inv['built_at'],
        'accounts' => count($inv['accounts']), 'total' => count($inv['sites']), 'sites' => $sites,
        'unresolved' => array_slice($inv['unresolved'], 0, 500),
    ]];
}

function routeSettings(string $action, string $method, array $body, ?array $user): array {
    Auth::requireRole('admin', $user);
    switch ($action) {
        case 'get':
        case 'index':
            return (function() {
                $rows = Database::fetchAll("SELECT key, value FROM settings ORDER BY key");
                $out  = [];
                foreach ($rows as $r) $out[$r['key']] = $r['value'];
                // SERV-265: every HH:MM setting is the server's local time; the panel shows which zone.
                $z = Schedule::zoneInfo();
                $out['server_time_zone'] = $z['name'];
                $out['server_time_zone_known'] = $z['known'] ? '1' : '0';
                return ['success' => true, 'data' => $out];
            })();
        case 'set':
            return $method === 'POST'
                ? (function() use ($body, $user) {
                    if (($why = sg_retention_problem($body)) !== '') {
                        return ['success' => false, 'error' => $why, 'code' => 400];
                    }
                    // SERV-87: the folder-watch limit is checked before
                    // anything in the request is stored, and every change is
                    // logged with both numbers and who made it.
                    if (array_key_exists('rt_max_watches', $body)) {
                        if (($why = RealTimeMonitor::watchLimitProblem($body['rt_max_watches'])) !== '') {
                            return ['success' => false, 'error' => $why, 'code' => 400];
                        }
                        $body['rt_max_watches'] = (string) (int) trim((string) $body['rt_max_watches']);
                        $old = (string) (Database::setting('rt_max_watches', '') ?? '');
                        if ($old !== $body['rt_max_watches']) {
                            Logger::info('Folder-watch limit changed from ' . ($old === '' ? '(unset)' : $old) . ' to '
                                . $body['rt_max_watches'] . ' by ' . (string) ($user['username'] ?? $user['sub'] ?? 'unknown'));
                        }
                    }
                    // SERV-202: every allow-list entry checked before anything
                    // is stored; one bad line refuses the whole save, naming it.
                    $allowNotes = [];
                    if (array_key_exists('bf_whitelist', $body)) {
                        $al = BruteForce::validateAllowList((string) $body['bf_whitelist']);
                        if ($al['errors']) {
                            return ['success' => false, 'code' => 400, 'errors' => $al['errors'],
                                    'error' => 'Allow list not saved: ' . implode('; ', array_slice($al['errors'], 0, 5))];
                        }
                        $body['bf_whitelist'] = $al['value'];
                        $allowNotes = $al['notes'];
                    }
                    foreach ($body as $k => $v) {
                        if (preg_match('/^[a-z_]+$/', $k)) {
                            Database::setSetting($k, (string)$v);
                        }
                    }
                    return $allowNotes ? ['success' => true, 'notes' => $allowNotes] : ['success' => true];
                })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

/**
 * Stop reinfection automatically (SERV-45): what it did, what it left, where
 * it cannot see, and an undo for each action.
 */
function routePrevent(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    switch ($action) {
        case 'status':
            $since = time() - 86400;
            $counts = [];
            foreach (Database::fetchAll('SELECT kind, status, COUNT(*) AS c FROM prevent_actions WHERE at > ? GROUP BY kind, status', [$since]) as $r) {
                $counts[$r['kind'] . ':' . $r['status']] = (int) $r['c'];
            }
            $page  = max(0, (int) ($q['page'] ?? 0));
            $rows  = Database::fetchAll('SELECT id, at, kind, path, cpanel_user, rule, action, status, detail, threat_id, reverted_at
                                           FROM prevent_actions ORDER BY id DESC LIMIT 50 OFFSET ' . ($page * 50));
            $total = (int) (Database::fetchOne('SELECT COUNT(*) AS c FROM prevent_actions')['c'] ?? 0);
            $nv    = Database::fetchAll("SELECT install_path, state, detail, checked_at FROM core_verify
                                          WHERE state IN ('not_verified','skipped','too_many','mixed') ORDER BY install_path LIMIT 200");
            return ['success' => true, 'data' => [
                'auto_prevent'   => Database::setting('auto_prevent', '1'),
                'prevent_report' => Database::setting('prevent_report', '1'),
                'report_time'    => Database::setting('prevent_report_time', '07:00'),
                'report_failed'  => Database::setting('prevent_report_failed', ''),
                // SERV-47: the last PHP-exec run says what it did or why not.
                'harden_php'     => json_decode((string) Database::setting('harden_php_state', ''), true) ?: null,
                'webshell_block' => Database::setting('webshell_block', 'report'),
                'report_sent'    => (int) Database::setting('prevent_report_last_sent', '0'),
                'coverage'       => Prevent::coverage(),
                'counts'         => $counts,
                'actions'        => $rows,
                'total'          => $total,
                'not_verified'   => $nv,
                'core_progress'  => json_decode((string) Database::setting('core_check_progress', 'null'), true),
            ]];
        // SERV-81: site .htaccess files the lock was removed from, one row each.
        case 'htclean':
            return ['success' => true, 'data' => ['rows' => HtaccessClean::rows(), 'enabled' => HtaccessClean::enabled()]];
        case 'htclean-history':
            return ['success' => true, 'data' => HtaccessClean::history((string) ($q['path'] ?? ''))];
        case 'htclean-now':
        case 'htclean-start':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            $p = (string) ($body['path'] ?? '');
            // Only a path this feature already knows: the panel never names a file to write.
            if ($p === '' || !Database::fetchOne("SELECT id FROM prevent_actions WHERE kind LIKE 'htaccess_clean%' AND path=?", [$p])) {
                return ['success' => false, 'error' => 'not a .htaccess this server has handled'];
            }
            $by = 'panel:' . (string) ($user['username'] ?? $user['sub'] ?? 'admin');
            if ($action === 'htclean-start') { HtaccessClean::startAgain($p, $by); return ['success' => true]; }
            $t = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='active' ORDER BY id DESC LIMIT 1", [$p]);
            $r = HtaccessClean::clean($p, (int) ($t['id'] ?? 0), true);
            return ['success' => $r['state'] === 'cleaned', 'data' => $r, 'error' => $r['state'] === 'cleaned' ? null : $r['why']];
        // SERV-133: what 4.41.2's look-alike folder rule quarantined, to check and restore.
        case 'twin-taken':
            return ['success' => true, 'data' => Database::fetchAll("SELECT id, file_path, detected_at, cpanel_user FROM threats WHERE status='quarantined'
                AND (threat_name='SG.WP.php_in_twin_dir' OR threat_name='SG.WP.php_in_twin_dir.recurring') ORDER BY id LIMIT 500")];
        // SERV-149: macOS metadata the kit-payload rule took, found by content at upgrade.
        case 'appledouble-taken':
            $ids = array_values(array_filter(array_map('intval', (array) json_decode((string) Database::setting('appledouble_taken_ids', '[]'), true))));
            if (!$ids) { return ['success' => true, 'data' => []]; }
            $ids = array_slice($ids, 0, 500);
            return ['success' => true, 'data' => Database::fetchAll("SELECT id, file_path, detected_at, cpanel_user FROM threats WHERE status='quarantined'
                AND id IN (" . implode(',', array_fill(0, count($ids), '?')) . ") ORDER BY id", $ids)];
        // SERV-209: quarantined for an encoded string alone, found by content at upgrade.
        case 'encoded-taken':
            $ids = array_values(array_filter(array_map('intval', (array) json_decode((string) Database::setting('encoded_taken_ids', '[]'), true))));
            if (!$ids) { return ['success' => true, 'data' => []]; }
            $ids = array_slice($ids, 0, 500);
            return ['success' => true, 'data' => Database::fetchAll("SELECT id, file_path, detected_at, cpanel_user FROM threats WHERE status='quarantined'
                AND id IN (" . implode(',', array_fill(0, count($ids), '?')) . ") ORDER BY id", $ids)];
        case 'undo':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            $r = Prevent::undo((int) ($body['id'] ?? 0), 'panel:' . (string) ($user['username'] ?? $user['sub'] ?? 'admin'));
            return !empty($r['success']) ? ['success' => true] : ['success' => false, 'error' => $r['error'] ?? 'undo failed'];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeLogs(string $action, string $method, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    switch ($action) {
        case 'recent':
            return ['success' => true, 'data' => Logger::getRecentLogs((int)($q['lines'] ?? 200))];
        // GET logs/days — which days have a log at all
        case 'days':
            return ['success' => true, 'data' => Logger::getLogDays((int)($q['limit'] ?? 30))];
        // GET logs/query?date=&level=&search=&lines= — parsed, filtered rows
        case 'query':
            return ['success' => true, 'data' => Logger::query(
                (string)($q['date']   ?? ''),
                (string)($q['level']  ?? ''),
                (string)($q['search'] ?? ''),
                min(2000, max(1, (int)($q['lines'] ?? 500)))
            )];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeMonitor(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    $monitor = new RealTimeMonitor();

    switch ($action) {
        case 'status': return ['success' => true, 'data' => $monitor->getStatus()];
        case 'stats': return ['success' => true, 'data' => $monitor->getDashboardStats()];
        case 'start':
            return $method === 'POST'
                ? $monitor->start()
                : ['success' => false, 'code' => 405];
        case 'stop':
            return $method === 'POST'
                ? $monitor->stop()
                : ['success' => false, 'code' => 405];
        case 'restart':
            return $method === 'POST'
                ? $monitor->restart()
                : ['success' => false, 'code' => 405];
        case 'detections':
            return [
                'success' => true,
                'data'    => $monitor->getRecentDetections((int)($q['limit'] ?? 50))
            ];
        case 'logs':
            return [
                'success' => true,
                'data'    => $monitor->getRecentLogs((int)($q['lines'] ?? 100))
            ];
        case 'add-path':
            return $method === 'POST' && !empty($body['path'])
                ? $monitor->addWatchPath($body['path'])
                : ['success' => false, 'error' => 'POST with {path} required', 'code' => 400];
        case 'remove-path':
            return $method === 'POST' && !empty($body['path'])
                ? $monitor->removeWatchPath($body['path'])
                : ['success' => false, 'error' => 'POST with {path} required', 'code' => 400];
        case 'install-service':
            return $method === 'POST'
                ? $monitor->installService()
                : ['success' => false, 'code' => 405];
        case 'service-status': return ['success' => true, 'data' => $monitor->getServiceStatus()];
        case 'enable-service':
            return $method === 'POST'
                ? $monitor->enableService()
                : ['success' => false, 'code' => 405];
        case 'disable-service':
            return $method === 'POST'
                ? $monitor->disableService()
                : ['success' => false, 'code' => 405];
        case 'service-logs':
            return [
                'success' => true,
                'data'    => $monitor->getServiceLogs((int)($q['lines'] ?? 50))
            ];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ── Storage Management ────────────────────────────────────────────────────────
/** Why this body's quarantine retention cannot be saved, or ''. */
function sg_retention_problem(array $body): string {
    if (!array_key_exists('quarantine_retention_days', $body)) { return ''; }
    $v = $body['quarantine_retention_days'];
    if ((is_string($v) || is_int($v)) && Quarantine::validDays(trim((string) $v))) { return ''; }
    return 'Quarantine retention must be a whole number of days from 0 to '
         . Quarantine::MAX_DAYS . '. 0 means never delete automatically.';
}

function routeStorage(string $action, string $method, array $body, ?array $user): array {
    Auth::requireRole('admin', $user);

    switch ($action) {
        // GET storage/quarantine-usage — where quarantine points right now.
        // The settings page hard-coded /usr/local/serverscrub/quarantine into
        // a label, so it kept naming the root partition long after the default
        // moved to /home, and there was no way to see the real location without
        // the CLI.
        case 'quarantine-usage':
            return (function() {
                $u = Scanner::quarantineUsage();
                $u['writable'] = is_dir($u['dir']) && is_writable($u['dir']);
                return ['success' => true, 'data' => $u];
            })();
        // POST storage/quarantine-check {path} — prove the app can actually
        // read and write there, by writing. Checking is_writable() alone is a
        // guess: it says nothing about a read-only mount, a full volume or
        // SELinux, all of which fail only at the moment a file is moved in --
        // which is the moment a threat is found.
        case 'quarantine-check':
            return $method === 'POST'
                ? (function() use ($body) {
                    $dir = trim((string)($body['path'] ?? ''));
                    if ($dir === '' || $dir[0] !== '/') {
                        return ['success' => false, 'data' => ['writable' => false,
                            'reason' => 'an absolute path is required'], 'code' => 400];
                    }
                    if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
                        return ['success' => false, 'data' => ['writable' => false,
                            'reason' => 'directory does not exist and could not be created']];
                    }
                    $probe = rtrim($dir, '/') . '/.sg-write-test-' . getmypid();
                    if (@file_put_contents($probe, 'x') === false) {
                        return ['success' => false, 'data' => ['writable' => false,
                            'reason' => 'not writable by ' . (function_exists('posix_getpwuid')
                                ? (posix_getpwuid(posix_geteuid())['name'] ?? 'this user')
                                : 'this user')]];
                    }
                    $readBack = @file_get_contents($probe);
                    @unlink($probe);
                    if ($readBack !== 'x') {
                        return ['success' => false, 'data' => ['writable' => false,
                            'reason' => 'written but could not be read back']];
                    }

                    $free = @disk_free_space($dir);
                    return ['success' => true, 'data' => [
                        'writable'   => true,
                        'path'       => $dir,
                        'free_bytes' => $free === false ? null : (int)$free,
                        'on_root'    => strpos(realpath($dir) ?: $dir, '/usr/local') === 0,
                    ]];
                })()
                : ['success' => false, 'code' => 405];
        // POST storage/quarantine-move {path} — relocate, moving the files.
        // Quarantined files are evidence: they are moved, never deleted.
        case 'quarantine-move':
            return $method === 'POST'
                ? (function() use ($body) {
                    $r = Scanner::moveQuarantine(trim((string)($body['path'] ?? '')));
                    return ($r['success'] ?? false)
                        ? ['success' => true, 'data' => $r]
                        : ['success' => false, 'error' => $r['error'] ?? 'Move failed', 'data' => $r];
                })()
                : ['success' => false, 'code' => 405];
        // GET storage/stats
        case 'stats':
            return (function() {
                $quarDir = Database::storagePath('quarantine');
                $logDir  = Database::storagePath('logs');
                $dbFile  = SG_DB;
                $usage   = Scanner::quarantineUsage();

                function sg_dir_size(string $dir): int {
                    $size = 0;
                    if (!is_dir($dir)) return 0;
                    foreach (new RecursiveIteratorIterator(
                        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
                    ) as $f) { $size += $f->getSize(); }
                    return $size;
                }
                function sg_file_count(string $dir, string $ext = ''): int {
                    if (!is_dir($dir)) return 0;
                    $i = 0;
                    foreach (new RecursiveIteratorIterator(
                        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
                    ) as $f) {
                        if ($ext === '' || $f->getExtension() === ltrim($ext, '.')) $i++;
                    }
                    return $i;
                }

                return ['success' => true, 'data' => [
                    'quarantine' => [
                        'path'       => $quarDir,
                        'size_bytes' => $usage['bytes'],
                        'files'      => $usage['files'],
                        'writable'   => is_writable($quarDir),
                        'usage'      => $usage,
                    ],
                    'logs' => [
                        'path'            => $logDir,
                        'size_bytes'      => sg_dir_size($logDir),
                        'files'           => sg_file_count($logDir, 'log'),
                        'writable'        => is_writable($logDir),
                        'monitor_log_bytes' => file_exists($logDir . '/monitor.log')
                            ? filesize($logDir . '/monitor.log') : 0,
                        // SERV-197: each log against its cap, and a failed rotation.
                        'caps'            => LogRotate::status($logDir),
                    ],
                    'database' => [
                        'path'       => $dbFile,
                        'size_bytes' => file_exists($dbFile) ? filesize($dbFile) : 0,
                        'rows'       => [
                            'waf_events'      => (int)(Database::fetchOne("SELECT COUNT(*) as c FROM waf_events")['c'] ?? 0),
                            'security_events' => (int)(Database::fetchOne("SELECT COUNT(*) as c FROM security_events")['c'] ?? 0),
                            'threats'         => (int)(Database::fetchOne("SELECT COUNT(*) as c FROM threats")['c'] ?? 0),
                            'cron_log'        => (int)(Database::fetchOne("SELECT COUNT(*) as c FROM cron_log")['c'] ?? 0),
                        ],
                    ],
                    // What "blank = default" actually resolves to ON THIS SERVER.
                    //
                    // The settings card hard-coded /usr/local/serverscrub/quarantine
                    // as the placeholder for the custom-path box. That is only the
                    // last-resort default: config.php prefers /home/.serverscrub or
                    // /var/.serverscrub whenever either is writable, which on a
                    // cPanel box means quarantine lives under /home and the panel
                    // was naming the wrong partition.
                    //
                    // That is not cosmetic. An operator reading it would size the
                    // wrong filesystem, and this product has already shipped one
                    // bug from the same assumption: an update rolled itself back
                    // after chmod'ing ${INSTALL_DIR}/quarantine on a server whose
                    // quarantine was at /home/.serverscrub/quarantine.
                    'defaults' => [
                        'quarantine_dir' => QUARANTINE_DIR,
                        'log_dir'        => SG_LOGS,
                    ],
                    'settings' => [
                        'quarantine_dir'            => Database::setting('quarantine_dir', ''),
                        'log_dir'                   => Database::setting('log_dir', ''),
                        'log_retention_days'        => (int)Database::setting('log_retention_days', '30'),
                        // As stored: a cast would show a blank as 0, and
                        // "|| 90" in the panel showed a 0 as 90.
                        'quarantine_retention_days' => Quarantine::retention()['raw'],
                        'quarantine_retention_valid' => Quarantine::retention()['valid'],
                        'threat_retention_days'     => Quarantine::findingDays(),
                        'db_max_waf_events'         => (int)Database::setting('db_max_waf_events', '100000'),
                        'db_max_security_events'    => (int)Database::setting('db_max_security_events', '50000'),
                        'db_max_cron_log'           => (int)Database::setting('db_max_cron_log', '1000'),
                        'monitor_log_max_mb'        => (int)Database::setting('monitor_log_max_mb', '50'),
                    ],
                ]];
            })();
        // POST storage/prune — run cleanup immediately
        case 'prune':
            return $method === 'POST' ? (function() {
                $quarDir = Database::storagePath('quarantine');
                $logDir  = Database::storagePath('logs');

                $logDays   = (int)Database::setting('log_retention_days', '30');
                $logCutoff = time() - ($logDays * 86400);
                $logsDeleted = 0;
                if (is_dir($logDir)) {
                    foreach (glob($logDir . '/*.log') as $f) {
                        if (filemtime($f) < $logCutoff && basename($f) !== 'monitor.log') {
                            @unlink($f); $logsDeleted++;
                        }
                    }
                }

                // SERV-197: this renamed monitor.log to a dated .old file;
                // systemd kept writing into the renamed file and no .old was
                // ever capped. Now the same rotation as the scheduler's.
                $rot = LogRotate::run(true, $logDir);
                $monRotated = (bool) array_filter($rot, function ($l) { return strpos($l, 'monitor.log:') === 0; });

                // The same rule as the nightly sweep. This had its own loop: by
                // mtime, with retention 0 meaning "delete everything".
                $sweep = Scanner::sweepQuarantine();
                $qDel  = (int) $sweep['expired'];

                $dbPruned = Database::pruneOldRecords();
                Logger::info("Storage pruned: logs=$logsDeleted, quarantine=$qDel, monitor_rotated=" . ($monRotated?'yes':'no'));

                return ['success' => true, 'data' => [
                    'logs_deleted'       => $logsDeleted,
                    'monitor_rotated'    => $monRotated,
                    'quarantine_deleted' => $qDel,
                    'quarantine_error'   => $sweep['error'],
                    'quarantine_left'    => (int) $sweep['left'],
                    'retention_invalid'  => (bool) $sweep['retention_invalid'],
                    'db_pruned'          => $dbPruned,
                ]];
            })() : ['success' => false, 'code' => 405];
        // POST storage/save-settings
        case 'save-settings':
            return $method === 'POST' ? (function() use ($body) {
                $allowed = [
                    'quarantine_dir', 'log_dir', 'log_retention_days',
                    'quarantine_retention_days', 'db_max_waf_events',
                    'db_max_security_events', 'db_max_cron_log', 'monitor_log_max_mb',
                    'threat_retention_days',
                ];
                if (array_key_exists('threat_retention_days', $body)
                    && (!preg_match('/^\d{1,4}$/D', trim((string) $body['threat_retention_days']))
                        || (int) $body['threat_retention_days'] < 1 || (int) $body['threat_retention_days'] > 3650)) {
                    return ['success' => false, 'error' => 'Keep dealt-with findings: a whole number of days from 1 to 3650', 'code' => 400];
                }
                if (($why = sg_retention_problem($body)) !== '') {
                    return ['success' => false, 'error' => $why, 'code' => 400];
                }
                foreach ($allowed as $key) {
                    if (!array_key_exists($key, $body)) continue;
                    $val = trim((string)$body[$key]);
                    if (in_array($key, ['quarantine_dir', 'log_dir']) && $val !== '') {
                        if (!(strpos($val, '/') === 0))
                            return ['success' => false, 'error' => "$key must be an absolute path", 'code' => 400];
                        if (!is_dir($val) && !@mkdir($val, 0750, true))
                            return ['success' => false, 'error' => "Cannot create directory: $val", 'code' => 400];
                    }
                    Database::setSetting($key, $val);
                }
                return ['success' => true];
            })() : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Bot Shield
// ════════════════════════════════════════════════════════════════════════════
function routeBotShield(string $action, string $method, array $body, array $q, ?array $user): array {
    $bs = new BotShield();
    switch ($action) {
        case 'stats': return ['success' => true, 'data' => $bs->getStats()];
        // Paged, and the page carries its own total so the UI can say "50 of
        // 1,284" rather than showing fifty rows and implying that is all.
        case 'events':
            return ['success' => true,
                                  'data' => $bs->getBotEvents(
                                      (int)($q['limit'] ?? BotShield::MIN_PAGE),
                                      (int)($q['offset'] ?? 0))];
        case 'blocked':
            return ['success' => true,
                                  'data' => $bs->getBlockedBots(
                                      (int)($q['limit'] ?? BotShield::MIN_PAGE),
                                      (int)($q['offset'] ?? 0))];
        case 'whitelist':
            return $method === 'GET'
                ? ['success' => true, 'data' => $bs->getWhitelistedBots()]
                : ['success' => $bs->addWhitelist($body['pattern'] ?? '', $body['note'] ?? '')];
        case 'remove-whitelist':
            return $method === 'POST'
                ? ['success' => $bs->removeWhitelist((int)($body['id'] ?? 0))]
                : ['success' => false, 'code' => 405];
        case 'block':
            return $method === 'POST'
                ? ['success' => $bs->blockBot($body['ip'] ?? '', $body['ua'] ?? '', $body['reason'] ?? 'Manual')]
                : ['success' => false, 'code' => 405];
        case 'unblock':
            return $method === 'POST'
                ? ['success' => $bs->unblockBot($body['ip'] ?? '')]
                : ['success' => false, 'code' => 405];
        case 'scan':
        case 'analyze':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            $r = $bs->runAnalysis();
            // No log read is not "0 bots found" (SERV-118).
            return isset($r['error']) ? ['success' => false, 'error' => $r['error'], 'data' => $r] : ['success' => true, 'data' => $r];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// CMS Guard
// ════════════════════════════════════════════════════════════════════════════
function routeCMSGuard(string $action, string $method, array $body, array $q, ?array $user): array {
    $cg = new CMSGuard();
    switch ($action) {
        case 'stats': return ['success' => true, 'data' => $cg->getStats()];
        case 'installs': return ['success' => true, 'data' => $cg->getInstalls()];
        // Outdated plugins and themes (SERV-123). Report only.
        case 'components': return ['success' => true, 'data' => WPComponents::summary()];
        case 'components-site':
            return ['success' => true, 'data' => WPComponents::forSite((string) ($q['path'] ?? ''))];
        case 'scan':
            return $method === 'POST'
                ? ['success' => true, 'data' => $cg->runScan()]
                : ['success' => false, 'code' => 405];
        case 'check':
            return $method === 'POST'
                ? ['success' => true, 'data' => $cg->checkInstall((int)($body['id'] ?? 0))]
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Scan exclusions
// ════════════════════════════════════════════════════════════════════════════
//
// Exists because this product reported five HIGH threats against Imunify360's
// own scanner. The signatures were right -- ai-bolit genuinely contains
// eval of a base64 text, because a malware scanner carries the patterns it
// hunts for -- and the product was still wrong. There was no way to say so
// from the panel.
function routeExclusions(string $action, string $method, array $body, array $q, ?array $user): array {
    switch ($action) {
        case 'list':
            return ['success' => true, 'data' => [
                'user'    => Heuristics::userExclusions(),
                'raw'     => Database::setting(Heuristics::SETTING, ''),
                'builtin' => Heuristics::builtinExclusions(),
            ]];
        case 'save':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $list = Heuristics::setExclusions((string)($body['raw'] ?? ''));
                      return ['success' => true, 'data' => ['user' => $list]];
                  })()
                : ['success' => false, 'code' => 405];
        // One click from a threat row. The operator is looking at the finding
        // when they decide it is wrong, which is the only moment they have all
        // the context.
        case 'add':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $path = (string)($body['path'] ?? '');
                      if ($path === '') {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'No path given'];
                      }
                      return ['success' => true,
                              'data' => ['user' => Heuristics::addExclusion($path)]];
                  })()
                : ['success' => false, 'code' => 405];
        // Bulk. One vendor tree routinely produces several findings at once,
        // and excluding them individually is how an exclusion list becomes its
        // own unreadable mess.
        case 'add-many':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $paths = (array)($body['paths'] ?? []);
                      if ($paths === []) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'No paths given'];
                      }
                      if (count($paths) > 200) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Refusing more than 200 at once — '
                                           . 'an exclusion list that long is not '
                                           . 'reviewable'];
                      }
                      $before = count(Heuristics::userExclusions());
                      $list   = Heuristics::userExclusions();
                      foreach ($paths as $path) {
                          $list = Heuristics::addExclusion((string)$path);
                      }
                      return ['success' => true, 'data' => [
                          'user'  => $list,
                          'added' => max(0, count($list) - $before),
                      ]];
                  })()
                : ['success' => false, 'code' => 405];
        // Would this path be scanned? Lets the operator check a rule before
        // trusting it, rather than finding out at the next scan.
        case 'test':
            return (function () use ($q) {
                      $path = (string)($q['path'] ?? '');
                      return ['success' => true, 'data' => [
                          'path'     => $path,
                          'excluded' => $path !== '' && Heuristics::isExcluded($path),
                          'by'       => $path !== '' ? Heuristics::excludedBy($path) : null,
                      ]];
                  })();
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Not-malware verdicts
// ════════════════════════════════════════════════════════════════════════════
//
// Distinct from exclusions above, and deliberately so. An exclusion says "never
// look here again" -- a permanent blind spot. A verdict says "I have read THIS
// FILE as it is now, and it is fine": the file is still scanned on every pass,
// and the moment its bytes change it is reported again at full severity.
//
// That distinction is the whole feature. ai-bolit is a malware scanner, so it
// is full of eval of a base64 text and always will be; excluding
// /opt/ai-bolit/ would also hide anything an attacker later dropped beside it.
function routeVerdicts(string $action, string $method, array $body, array $q, ?array $user): array {
    switch ($action) {
        case 'list':
            return ['success' => true, 'data' => [
                'verdicts' => Verdicts::listAll((int)($q['limit'] ?? 500)),
                'stats'    => Verdicts::stats(),
            ]];
        // One finding.
        case 'clear':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $id = (int)($body['id'] ?? 0);
                      if ($id <= 0) {
                          return ['success' => false, 'error' => 'No finding id given',
                                  'code' => 400];
                      }
                      return Verdicts::clearThreat(
                          $id,
                          (string)($body['note'] ?? ''),
                          (string)($user['username'] ?? $user['sub'] ?? '')
                      );
                  })()
                : ['success' => false, 'code' => 405];
        // Several findings. Five rows from one vendor tree is the normal case --
        // that is exactly what ai-bolit produced -- so clearing them one
        // confirmation at a time is the wrong shape of work.
        case 'clear-many':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $ids = $body['ids'] ?? [];
                      if (!is_array($ids) || !$ids) {
                          return ['success' => false, 'error' => 'No findings given',
                                  'code' => 400];
                      }
                      // Bounded: an unbounded list here means an unbounded number of
                      // hash_file() calls in one request on a box that is already
                      // running a scan.
                      if (count($ids) > 500) {
                          return ['success' => false,
                                  'error' => 'Too many at once (max 500)', 'code' => 400];
                      }
                      return Verdicts::clearMany(
                          $ids,
                          (string)($body['note'] ?? ''),
                          (string)($user['username'] ?? $user['sub'] ?? '')
                      );
                  })()
                : ['success' => false, 'code' => 405];
        // Changed your mind. The file becomes reportable again immediately.
        case 'revoke':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      return Verdicts::revoke((int)($body['id'] ?? 0));
                  })()
                : ['success' => false, 'code' => 405];
        // Several at once: 143 verdicts given in one go were undone by hand.
        case 'revoke-many':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $ids = $body['ids'] ?? [];
                      if (!is_array($ids) || !$ids) {
                          return ['success' => false, 'error' => 'No verdicts given', 'code' => 400];
                      }
                      if (count($ids) > Verdicts::REVOKE_MAX) {
                          return ['success' => false, 'error' => 'Too many at once (max ' . Verdicts::REVOKE_MAX . ')', 'code' => 400];
                      }
                      return Verdicts::revokeMany($ids);
                  })()
                : ['success' => false, 'code' => 405];
        case 'prune':
            return $method === 'POST'
                ? (function () use ($user) {
                      Auth::requireRole('admin', $user);
                      return Verdicts::pruneMissing();
                  })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// HTTP flood / scanner detection
// ════════════════════════════════════════════════════════════════════════════
//
// Built after a single address took all eight cores of a live server to load
// 22 with 1.2% idle, and nothing in this product noticed: every one of its
// requests was a 404, so there were no failed logins, no malware on disk and
// no error-rate spike. On WordPress a 404 is a full PHP boot, which is why it
// was both invisible and expensive.
function routeHttpFlood(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);

    switch ($action) {
        case 'status': return ['success' => true, 'data' => HttpFlood::status()];
        // What it WOULD act on, without acting. The panel can show findings
        // before anybody turns blocking on.
        case 'analyse':
            return ['success' => true, 'data' => HttpFlood::analyse()];
        case 'offenders':
            return ['success' => true,
                            'data' => HttpFlood::offenders((int)($q['limit'] ?? 100))];
        case 'run':
            return $method === 'POST'
                ? HttpFlood::enforce()
                : ['success' => false, 'code' => 405];
        case 'release':
            return $method === 'POST'
                ? HttpFlood::release((string)($body['ip'] ?? ''))
                : ['success' => false, 'code' => 405];
        case 'save':
            return $method === 'POST'
                ? (function () use ($body) {
                      foreach ([
                          'hf_enabled', 'hf_monitor_only', 'hf_window',
                          'hf_miss_threshold', 'hf_rate_threshold',
                          'hf_endpoint_threshold', 'hf_block_secs',
                          'hf_probe_paths', 'hf_probe_paths_noua', 'hf_probe_window', 'hf_probe_block_secs',
                      ] as $k) {
                          if (array_key_exists($k, $body)) {
                              Database::setSetting($k, (string) $body[$k]);
                          }
                      }
                      // Report the EFFECTIVE values, clamped, so the panel never
                      // shows a threshold the detector is not actually using.
                      return ['success' => true, 'data' => HttpFlood::status()];
                  })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Mail Queue
// ════════════════════════════════════════════════════════════════════════════
//
// A working queue manager, separate from Spam Monitor on purpose. Spam Monitor
// answers "who is sending too much, from which script". This answers "find me
// that one message among nine thousand and tell me whether it goes out".
//
// Prior art: ConfigServer Mail Queue, now discontinued and GPL-3.0, so no code
// from it is used here. What is reused is which exim command does what, and
// which questions an operator needs to ask -- neither of which is anyone's to
// own.
function routeMailQueue(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);

    switch ($action) {
        case 'summary': return ['success' => true, 'data' => MailQueue::summary()];
        // The listing. Filtering happens against a cached snapshot, so paging
        // and refining a search do not re-run `exim -bp` on a large queue.
        case 'search':
            return ['success' => true, 'data' => MailQueue::search([
                'direction'       => (string)($q['direction'] ?? 'any'),
                'state'           => (string)($q['state'] ?? 'any'),
                'older_than_mins' => (int)($q['older'] ?? 0),
                'field'           => (string)($q['field'] ?? ''),
                'op'              => (string)($q['op'] ?? 'contains'),
                'text'            => (string)($q['text'] ?? ''),
                'negate'          => !empty($q['negate']),
                'sort'            => (string)($q['sort'] ?? 'newest'),
                'limit'           => (int)($q['limit'] ?? 100),
                'offset'          => (int)($q['offset'] ?? 0),
                'refresh'         => !empty($q['refresh']),
            ])];
        // What the main log says about one message. Time-limited: exigrep
        // scans the whole of exim_mainlog, which on a busy server is hundreds
        // of megabytes.
        case 'log':
            return ['success' => true,
                      'data' => MailQueue::deliveryLog((string)($q['id'] ?? ''))];
        // Actions reuse MailGuard's implementations rather than reimplementing
        // the id validation, the caps and the "left the queue" check. Two
        // copies of a destructive path is one too many.
        case 'deliver':
            return $method === 'POST'
                ? (function () use ($body) {
                      if (empty($body['confirm'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Forcing delivery must be confirmed — it '
                                           . 'sends the selected messages and thaws '
                                           . 'any that are frozen'];
                      }
                      $r = MailGuard::deliverMessages((array)($body['ids'] ?? []));
                      MailQueue::invalidate();
                      return ['success' => true, 'data' => $r];
                  })()
                : ['success' => false, 'code' => 405];
        case 'delete':
            return $method === 'POST'
                ? (function () use ($body) {
                      if (empty($body['confirm'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Deleting queued mail must be confirmed'];
                      }
                      $r = MailGuard::deleteMessages((array)($body['ids'] ?? []));
                      MailQueue::invalidate();
                      return ['success' => true, 'data' => $r];
                  })()
                : ['success' => false, 'code' => 405];
        // Park or un-park (Postfix hold queue, Exim freeze/thaw). Nothing is lost (SERV-139).
        case 'hold':
        case 'release':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            $r = MailGuard::holdMessages((array)($body['ids'] ?? []), $action === 'release');
            MailQueue::invalidate();
            return ['success' => true, 'data' => $r];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Outbound mail
// ════════════════════════════════════════════════════════════════════════════
//
// OUTBOUND ONLY, and there is no route here that clears the queue or suspends
// an account. During the incident this was built for, 92,954 of 93,255 queued
// messages were a relay -- which still leaves 301 that a customer was waiting
// for. Throttling exists, takes an explicit limit, and is reversible by setting
// it back.
function routeMailGuard(string $action, string $method, array $body, array $q, ?array $user): array {
    switch ($action) {
        case 'status': return ['success' => true, 'data' => MailGuard::status()];
        case 'senders':
            return ['success' => true,
                          'data' => MailGuard::topSenders((int)($q['hours'] ?? 24),
                                                          (int)($q['limit'] ?? 25))];
        // Looking in the queue. Read-only and bounded: the panel shows a
        // page, never the whole queue -- `exim -bp` on 93,000 messages is
        // megabytes of text on a server that is already struggling.
        case 'queue':
            return ['success' => true,
                        'data' => MailGuard::queueList(
                            !empty($q['frozen']),
                            (int)($q['limit'] ?? 200),
                            (string)($q['search'] ?? ''))];
        // Headers only, never the body. The body is a customer's private mail
        // and nothing here needs it to tell a relay from a receipt.
        case 'message':
            return ['success' => true,
                          'data' => MailGuard::messageHeaders((string)($q['id'] ?? ''))];
        // The only destructive route in this module. Per-message, confirmed,
        // capped, and logged with what was destroyed BEFORE destroying it --
        // afterwards there is nothing left to log.
        case 'delete':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      if (empty($body['confirm'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Deleting queued mail must be confirmed '
                                           . 'explicitly — the queue holds real customer '
                                           . 'mail alongside anything else'];
                      }
                      $ids = (array)($body['ids'] ?? []);
                      if ($ids === []) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Select the messages to delete. There is no '
                                           . '"empty the queue" action by design.'];
                      }
                      return ['success' => true, 'data' => MailGuard::deleteMessages($ids)];
                  })()
                : ['success' => false, 'code' => 405];
        // One message in full: sender, recipients, subject, attachments and
        // the first 1,000 characters of the body.
        //
        // Admin only, and every view is written to the security timeline.
        // Until now this module read headers and never the body on purpose;
        // that is still true of the automatic detection, and this runs only
        // when an operator opens a specific message. Reading a customer's mail
        // should leave a mark.
        case 'view':
            return ['success' => true,
                       'data' => MailGuard::messageView(
                           (string)($q['id'] ?? ''),
                           (string)($user['username'] ?? $user['sub'] ?? ''))];
        // An operator judging an attachment malicious. Recorded with its
        // sha256 so the malware scanner can recognise the same bytes on disk.
        case 'flag-attachment':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      return MailGuard::flagAttachment(
                          (string)($body['id'] ?? ''),
                          (string)($body['filename'] ?? ''),
                          (string)($body['sha256'] ?? ''),
                          (string)($body['content_type'] ?? ''),
                          (int)($body['bytes'] ?? 0),
                          (string)($body['note'] ?? ''),
                          (string)($user['username'] ?? $user['sub'] ?? ''));
                  })()
                : ['success' => false, 'code' => 405];
        case 'unflag-attachment':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      return MailGuard::unflagAttachment(
                          (string)($body['id'] ?? ''), (string)($body['filename'] ?? ''));
                  })()
                : ['success' => false, 'code' => 405];
        case 'flagged':
            return ['success' => true,
                          'data' => MailGuard::flaggedAttachments(
                              (int)($q['limit'] ?? 200))];
        // Force a delivery attempt — cPanel's "Deliver" button.
        //
        // Confirmed like deletion, and for a sharper reason: this SENDS. On a
        // server that once relayed 92,954 messages, an unconfirmed button that
        // pushes selected queue entries out to the internet is the wrong
        // control to build. Capped in MailGuard at 100 because each one is a
        // live SMTP conversation, not a local unlink.
        case 'deliver':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      if (empty($body['confirm'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Forcing delivery must be confirmed '
                                           . 'explicitly — it sends the selected '
                                           . 'messages, and thaws any that are frozen'];
                      }
                      $ids = (array)($body['ids'] ?? []);
                      if ($ids === []) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Select the messages to deliver. There is '
                                           . 'no "flush the whole queue" action by design.'];
                      }
                      return ['success' => true,
                              'data' => MailGuard::deliverMessages($ids)];
                  })()
                : ['success' => false, 'code' => 405];
        case 'settings': return ['success' => true, 'data' => MailGuard::settings()];
        // Saves through MailGuard's own clamps and reports anything it had to
        // adjust, so the panel never displays a threshold the detector is not
        // actually using.
        case 'save-settings':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      return ['success' => true,
                              'data' => MailGuard::saveSettings($body)];
                  })()
                : ['success' => false, 'code' => 405];
        // Read the log and judge it now. Safe: it only records.
        case 'scan':
            return $method === 'POST'
                ? (function () use ($user) {
                      Auth::requireRole('admin', $user);
                      return ['success' => true, 'data' => MailGuard::run()];
                  })()
                : ['success' => false, 'code' => 405];
        // Cap an account through cPanel's own per-account hourly limit, which
        // is the mechanism cPanel already enforces -- rather than a second one
        // exim would not consult. The caller must name the number: there is no
        // default, because the right cap for a newsletter is not the right cap
        // for a contact form.
        case 'throttle':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $acct = (string)($body['account'] ?? '');
                      if (!isset($body['per_hour'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'per_hour is required — pick a limit '
                                           . 'deliberately rather than accepting a default'];
                      }
                      return ['success' => true,
                              'data' => MailGuard::throttle($acct, (int)$body['per_hour'])];
                  })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Mail Shield (SERV-115) — attachment policy, ClamAV in the mail path,
// outbound holds and the mail quarantine
// ════════════════════════════════════════════════════════════════════════════
//
// Every route that changes Exim or releases/deletes mail is admin-only and
// POST. Release delivers; delete destroys; both are capped at 200 per action
// in MailShieldStore and logged by id before they happen.
function routeMailShield(string $action, string $method, array $body, array $q, ?array $user): array {
    $by = (string)($user['username'] ?? $user['sub'] ?? '');
    $post = function (callable $fn) use ($method, $user) {
        if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
        Auth::requireRole('admin', $user);
        return $fn();
    };
    switch ($action) {
        case 'status':   return ['success' => true, 'data' => MailShield::status()];
        case 'settings': return ['success' => true, 'data' => MailShield::settings()];
        // Cheap: read by every page so the hold banner shows everywhere (18a).
        case 'holds':    return ['success' => true, 'data' => MailShield::enabled() ? MailShield::activeHolds() : []];
        case 'outbound': return ['success' => true, 'data' => MailShield::outboundRows((int)($q['days'] ?? 7))];
        case 'quarantine':
            return ['success' => true, 'data' => MailShieldStore::listing([
                'reason' => (string)($q['reason'] ?? ''), 'direction' => (string)($q['direction'] ?? ''),
                'mailbox' => (string)($q['mailbox'] ?? '')], (int)($q['page'] ?? 1))];
        case 'message':  return MailShieldStore::detail((string)($q['id'] ?? ''));
        // SERV-231: these rebuild and test Exim, which takes minutes. They run
        // as a background job; the panel polls 'job'. Never inline here: one
        // hung exim held the WHM request for 5.7 hours.
        case 'enable':   return $post(function () use ($by) { return MailShield::startJob('enable', $by); });
        case 'disable':  return $post(function () use ($by) { return MailShield::startJob('disable', $by); });
        case 'job':      return ['success' => true, 'data' => MailShield::job()];
        case 'save-settings':
            return $post(function () use ($body) { return ['success' => true, 'data' => MailShield::saveSettings($body)]; });
        case 'check':
            return $post(function () use ($by) { return MailShield::startJob('repair', $by); });
        case 'export':
            return $post(function () { return ['success' => true, 'data' => MailShield::exportLearned(true)]; });
        case 'release':
            return $post(function () use ($body, $by) {
                if (empty($body['confirm'])) {
                    return ['success' => false, 'code' => 400, 'error' => 'Releasing must be confirmed: it delivers the selected messages'];
                }
                return MailShieldStore::release((array)($body['ids'] ?? []), $by, !empty($body['allow_sender']));
            });
        case 'delete':
            return $post(function () use ($body, $by) {
                if (empty($body['confirm'])) {
                    return ['success' => false, 'code' => 400, 'error' => 'Deleting quarantined mail must be confirmed'];
                }
                return MailShieldStore::delete((array)($body['ids'] ?? []), $by);
            });
        case 'release-mailbox':
            return $post(function () use ($body, $by) {
                return MailShield::releaseMailbox((string)($body['mailbox'] ?? ''), !empty($body['exempt']), $by);
            });
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Planted mailboxes (SERV-194) — the list, and the operator's Lock / Unlock /
// Not suspicious / Accept batch
// ════════════════════════════════════════════════════════════════════════════
//
// Admin only, reads included: the list holds customers' mailbox names and the
// addresses they sign in from. Lock and Unlock are POST and need confirm:true
// (the panel's dialog); MailboxWatch refuses without it as well, so the rule
// does not live in one place only. Nothing here locks by itself.
function routeMailboxes(string $action, string $method, array $body, array $q, ?array $user): array {
    Auth::requireRole('admin', $user);
    $by = (string)($user['username'] ?? $user['sub'] ?? '');
    $writes = ['mailbox-lock', 'mailbox-unlock', 'mailbox-clear', 'mailbox-accept-batch', 'mailbox-review-past'];
    $map = ['list' => 'mailboxes', 'lock' => 'mailbox-lock', 'unlock' => 'mailbox-unlock', 'clear' => 'mailbox-clear',
            'accept-batch' => 'mailbox-accept-batch', 'review-past' => 'mailbox-review-past'];
    if ($action === 'status') { return ['success' => true, 'data' => MailboxWatch::status()]; }
    if (!isset($map[$action])) { return ['success' => false, 'error' => 'Not found', 'code' => 404]; }
    $a = $map[$action];
    if (in_array($a, $writes, true) && $method !== 'POST') { return ['success' => false, 'code' => 405]; }
    if (in_array($a, ['mailbox-lock', 'mailbox-unlock'], true) && empty($body['confirm'])) {
        return ['success' => false, 'code' => 400, 'error' => 'Lock and Unlock must be confirmed: they stop or restore sign-in and sending'];
    }
    $r = MailboxWatch::api($a, $q, $body, $by);
    $ok = !isset($r['ok']) || $r['ok'];
    return ['success' => $ok, 'data' => $r] + ($ok ? [] : ['error' => (string)($r['reason'] ?? 'refused')]);
}
// ════════════════════════════════════════════════════════════════════════════
// Network guards — port scans, connection floods, egress policy
// ════════════════════════════════════════════════════════════════════════════
//
// There is no "block this IP" route here, deliberately. These detectors record
// into the brute-force table and BruteForce escalates through the ladder that
// already exists, with the same whitelist and the same release. Adding a second
// blocking path would mean a second set of rules about who must never be
// blocked, and the addresses that must never be blocked include the operator's
// own and the backup servers.
function routeNetGuard(string $action, string $method, array $body, array $q, ?array $user): array {
    switch ($action) {
        case 'status': return ['success' => true, 'data' => NetworkGuard::status()];
        // Run both detectors now. Safe to call: they only record.
        case 'scan':
            return $method === 'POST'
                ? (function () use ($user) {
                      Auth::requireRole('admin', $user);
                      return ['success' => true, 'data' => NetworkGuard::run()];
                  })()
                : ['success' => false, 'code' => 405];
        // Outbound policy. DRY RUN unless explicitly told otherwise, because
        // getting this wrong breaks the server's own DNS, updates and backups
        // rather than blocking an attacker.
        case 'egress-preview':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $ports = array_map('intval', (array)($body['ports'] ?? []));
                      return ['success' => true,
                              'data' => NetworkGuard::applyEgress($ports, true)];
                  })()
                : ['success' => false, 'code' => 405];
        case 'egress-apply':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      // The caller has to say so in as many words. A missing flag
                      // is treated as "no", never as "probably yes".
                      if (empty($body['confirm'])) {
                          return ['success' => false, 'code' => 400,
                                  'error' => 'Outbound filtering must be confirmed '
                                           . 'explicitly. Preview it first.'];
                      }
                      $ports = array_map('intval', (array)($body['ports'] ?? []));
                      return ['success' => true,
                              'data' => NetworkGuard::applyEgress($ports, false)];
                  })()
                : ['success' => false, 'code' => 405];
        case 'egress-clear':
            return $method === 'POST'
                ? (function () use ($user) {
                      Auth::requireRole('admin', $user);
                      return ['success' => true, 'data' => NetworkGuard::clearEgress()];
                  })()
                : ['success' => false, 'code' => 405];
        case 'egress-defaults':
            return ['success' => true,
                                  'data' => NetworkGuard::defaultEgressPorts()];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// WordPress Database Scanner
// ════════════════════════════════════════════════════════════════════════════
//
// Everything else in this API reports on files. This reports on database rows,
// because that is where most of what mattered during the October 2026 incident
// actually lived: administrator accounts inserted by SQL, a payload mirrored
// across wp_options and a draft post, a login token in usermeta, and a contact
// form relaying 92,954 spam messages without a single file being modified.
//
// Note what is NOT here: there is no delete route. Every finding needs a human
// to look at the account or the row, and on this server an account matching
// three of the rogue-admin signals turned out to be the client's real
// administrator logging in through a VPN. The operator resolves a finding
// after acting on it; the software does not act for them.
function routeWPScan(string $action, string $method, array $body, array $q, ?array $user): array {
    switch ($action) {
        case 'stats': return ['success' => true, 'data' => WPDatabaseScanner::stats()];
        case 'findings':
            return ['success' => true,
                           'data' => WPDatabaseScanner::openFindings((int)($q['limit'] ?? 200), (string)($q['status'] ?? 'open'))];
        // Synchronous, with a budget. One connection and six queries per
        // install and this server has 503 of them, so the sweep stops when the
        // budget runs out and the next run resumes where it stopped. A request
        // that ran to completion over 503 installs would time out and leave
        // the operator with nothing.
        case 'sweep':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $budget = max(30, min(900, (int)($body['budget'] ?? 240)));
                      $r = WPDatabaseScanner::sweep(null, $budget);
                      Logger::info(sprintf('WP database sweep via API: %d/%d installs, '
                                         . '%d findings', $r['scanned'], $r['installs'],
                                           $r['findings']));
                      return ['success' => true, 'data' => $r];
                  })()
                : ['success' => false, 'code' => 405];
        // One install, on demand. Returns the findings without recording them,
        // so an operator can check a site they are working on without adding
        // rows to the list they are working through.
        case 'install':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $path = (string)($body['path'] ?? '');
                      if ($path === '' || !is_dir($path)) {
                          return ['success' => false, 'error' => 'No such install', 'code' => 400];
                      }
                      return ['success' => true,
                              'data' => (new WPDatabaseScanner())->scanInstall($path)];
                  })()
                : ['success' => false, 'code' => 405];
        // Which drop-ins an install carries. Reported, not judged: real Redis
        // and Memcached caches exist. What the operator needs to know is that
        // the file is there at all, because it runs before every plugin on
        // every request including wp-login.php.
        case 'dropins':
            return (function () use ($q) {
                      $path = (string)($q['path'] ?? '');
                      if ($path === '' || !is_dir($path)) {
                          return ['success' => false, 'error' => 'No such install', 'code' => 400];
                      }
                      return ['success' => true, 'data' => Heuristics::auditDropins($path)];
                  })();
        // ── Administrator watch (SERV-89, SERV-66) ──────────────────────────
        // Reads are open to the panel; every write is admin-only and POST.
        // The lock-out is the one route in this product that writes to a
        // customer's WordPress database, and only with the token from the
        // confirmation the operator was shown: if anything changed in
        // between, nothing is done.
        case 'admins':
            return ['success' => true, 'data' => [
                'status'   => AdminWatch::status(),
                'alerts'   => AdminWatch::alerts((int) ($q['limit'] ?? 300)),
                'lockouts' => AdminLockout::recent(100),
            ]];
        case 'admins-check':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            Auth::requireRole('admin', $user);
            return ['success' => true, 'data' => (new AdminWatch())->round(null, max(30, min(300, (int) ($body['budget'] ?? 240))))];
        case 'admins-preview':
        case 'admins-lockout':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            Auth::requireRole('admin', $user);
            $aid = (int) ($body['alert_id'] ?? 0);
            $targets = AdminLockout::targetsFor($aid, !empty($body['all']));
            if (isset($body['user_id'])) {
                $targets = array_values(array_filter($targets, function ($t) use ($body) {
                    return $t['user_id'] === (int) $body['user_id']
                        && (!isset($body['install_path']) || $t['install_path'] === (string) $body['install_path']);
                }));
            }
            if (!$targets) return ['success' => false, 'error' => 'This alert names no account to lock out.', 'code' => 400];
            $parts = isset($body['parts']) && is_array($body['parts']) ? $body['parts'] : null;
            $lk = new AdminLockout();
            if ($action === 'admins-preview') return ['success' => true, 'data' => $lk->preview($targets, $parts)];
            $r = $lk->apply($targets, $parts, (string) ($body['token'] ?? ''), $aid ?: null);
            return ['success' => !isset($r['error']), 'error' => $r['error'] ?? null, 'data' => $r];
        case 'admins-undo':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            Auth::requireRole('admin', $user);
            $id = (int) ($body['lockout_id'] ?? 0);
            if (!empty($body['defaults'])) return ['success' => true, 'data' => AdminLockout::undoDefaults($id)];
            $r = (new AdminLockout())->undo($id,
                     isset($body['restore_sessions']) ? (bool) $body['restore_sessions'] : null,
                     isset($body['restore_password']) ? (bool) $body['restore_password'] : null);
            return ['success' => $r['ok'], 'error' => $r['error'] ?? null, 'data' => $r];
        case 'admins-giveback':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            Auth::requireRole('admin', $user);
            $r = (new AdminLockout())->giveBack((int) ($body['lockout_id'] ?? 0));
            return ['success' => $r['ok'], 'error' => $r['error'] ?? null, 'data' => $r];
        case 'admins-dismiss':
            if ($method !== 'POST') return ['success' => false, 'code' => 405];
            Auth::requireRole('admin', $user);
            return ['success' => AdminWatch::dismiss((int) ($body['id'] ?? 0))];
        case 'resolve':
            return $method === 'POST'
                ? (function () use ($body, $user) {
                      Auth::requireRole('admin', $user);
                      $ok = WPDatabaseScanner::resolve((int)($body['id'] ?? 0),
                                                       (string)($body['status'] ?? 'resolved'));
                      return ['success' => $ok,
                              'error' => $ok ? null : 'Unknown status'];
                  })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Rootkit Scanner
// ════════════════════════════════════════════════════════════════════════════
function routeRootkit(string $action, string $method, array $body, array $q, ?string $id, ?array $user): array {
    // Native engine — works with no third-party tools installed. rkhunter is
    // still used on top when available for its curated signature database.
    if ($action === 'scan-builtin' && $method === 'POST') {
        Auth::requireRole('admin', $user);
        $r = RootkitEngine::scan();
        Logger::info('Built-in rootkit scan: ' . $r['summary']['critical'] . ' critical, '
                   . $r['summary']['high'] . ' high');
        return ['success' => true, 'data' => $r];
    }

    $rk = new RootkitScanner();
    switch ($action) {
        case 'status': return ['success' => true, 'data' => $rk->getStatus()];
        case 'scans': return ['success' => true, 'data' => $rk->getScans((int)($q['limit'] ?? 10))];
        case 'findings': return ['success' => true, 'data' => $rk->getFindings((int)($id ?? 0))];
        case 'scan':
            return $method === 'POST'
                ? ['success' => true, 'data' => $rk->runScan($body['tool'] ?? 'rkhunter')]
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// File Integrity
// ════════════════════════════════════════════════════════════════════════════
function routeIntegrity(string $action, string $method, array $body, array $q, ?string $id, ?array $user): array {
    $fi = new FileIntegrity();
    switch ($action) {
        case 'stats': return ['success' => true, 'data' => $fi->getStats()];
        case 'baselines': return ['success' => true, 'data' => $fi->getBaselines()];
        case 'changes': return ['success' => true, 'data' => $fi->getChanges($q['status'] ?? '')];
        case 'paths': return ['success' => true, 'data' => $fi->getWatchedPaths()];
        case 'baseline':
            return $method === 'POST'
                ? ['success' => true, 'data' => $fi->createBaseline($body['path'] ?? '/home')]
                : ['success' => false, 'code' => 405];
        case 'check':
            return $method === 'POST'
                ? ['success' => true, 'data' => $fi->runCheck($body['path'] ?? '')]
                : ['success' => false, 'code' => 405];
        case 'reset':
            return $method === 'POST'
                ? ['success' => $fi->resetBaseline($body['path'] ?? '')]
                : ['success' => false, 'code' => 405];
        case 'acknowledge':
            return $method === 'POST'
                ? ['success' => $fi->acknowledgeChange((int)($body['id'] ?? 0))]
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

// ════════════════════════════════════════════════════════════════════════════
// PHP Hardening
// ════════════════════════════════════════════════════════════════════════════
function routePHPHard(string $action, string $method, array $body, array $q, ?array $user): array {
    $ph = new PHPHardening();
    switch ($action) {
        case 'stats': return ['success' => true, 'data' => $ph->getStats()];
        case 'settings': return ['success' => true, 'data' => $ph->getCurrentSettings()];
        case 'recommendations': return ['success' => true, 'data' => $ph->getRecommendations()];
        case 'accounts': return ['success' => true, 'data' => $ph->getCpanelAccounts()];
        case 'account-settings':
            return ['success' => true, 'data' => $ph->getAccountPHPSettings($q['account'] ?? '')];
        case 'apply':
            return $method === 'POST'
                ? ['success' => true, 'data' => $ph->applyHardening($body['settings'] ?? [])]
                : ['success' => false, 'code' => 405];
        // SERV-90: links between accounts and wp-config.php readable by other
        // accounts. Advice only: nothing here changes Apache or a permission.
        case 'cross-account':
            return ['success' => true, 'data' => CrossAccount::last()];
        case 'cross-account-check':
            return $method === 'POST'
                ? ['success' => true, 'data' => CrossAccount::check()]
                : ['success' => false, 'code' => 405];
        case 'cross-account-accept':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            Auth::requireRole('admin', $user);
            return CrossAccount::accept((string) ($body['path'] ?? ''))
                ? ['success' => true, 'data' => CrossAccount::check()]
                : ['success' => false, 'error' => 'That file is not in the last check\'s list; press Check again first.'];
        // SERV-140: PHP-FPM pools on plain Linux, the unit cPanel calls an account.
        case 'fpm-pools':
            return ['success' => true, 'data' => PhpFpmPools::overview()];
        case 'fpm-apply':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            Auth::requireRole('admin', $user);
            $r = PhpFpmPools::apply((string) ($body['file'] ?? ''), (string) ($body['pool'] ?? ''), (string) ($body['key'] ?? ''),
                                    (string) ($body['value'] ?? ''), !empty($body['confirm']));
            return $r['success'] ? ['success' => true, 'data' => $r]
                                 : ['success' => false, 'error' => $r['message'], 'data' => $r];
        case 'fpm-revert':
            if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
            Auth::requireRole('admin', $user);
            $r = PhpFpmPools::revert((string) ($body['file'] ?? ''));
            return $r['success'] ? ['success' => true, 'data' => $r]
                                 : ['success' => false, 'error' => $r['message'], 'data' => $r];
        case 'apply-account':
            return $method === 'POST'
                ? (function() use ($ph, $body) {
                    $r = $ph->applyAccountHardening((string)($body['account'] ?? ''), (array)($body['settings'] ?? []));
                    // Nothing applied is a failure, and says why.
                    return isset($r['error'])
                        ? ['success' => false, 'error' => $r['error'], 'data' => $r]
                        : ['success' => true, 'data' => $r];
                })()
                : ['success' => false, 'code' => 405];
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}

function routeUpdate(string $action, string $method, array $body, ?array $user): array {
    Auth::requireRole('admin', $user);
    switch ($action) {
        // Return cached update status (no network call — fast)
        case 'status':
            return ['success' => true, 'data' => UpdateChecker::getCachedStatus()];
        // Everything the Updates panel needs: the version comparison, whether
        // unattended updating is on, any live run, and -- when it will not
        // update -- the reason in words. "Will not update" with no reason is
        // what this field exists to prevent.
        case 'auto':
            return ['success' => true, 'data' => Updater::status()];
        case 'set-auto':
            return $method === 'POST' ? (function () use ($body) {
                foreach (['auto_update', 'auto_update_major'] as $k) {
                    if (array_key_exists($k, $body)) {
                        Database::setSetting($k, !empty($body[$k]) ? '1' : '0');
                    }
                }
                if (!empty($body['autoupdate_time'])
                    && preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', (string)$body['autoupdate_time'])) {
                    Database::setSetting('autoupdate_time', (string)$body['autoupdate_time']);
                }
                Logger::info('Automatic update settings changed: auto='
                    . Database::setting('auto_update', '1')
                    . ' major=' . Database::setting('auto_update_major', '0')
                    . ' at ' . Database::setting('autoupdate_time', '04:30'));
                return ['success' => true, 'data' => Updater::status()];
            })() : ['success' => false, 'code' => 405];
        // Resume automatic updates after three failures paused them. Separate
        // from the toggle on purpose: clearing the counter is an assertion that
        // somebody has looked at update.log, which flipping a switch is not.
        case 'clear-failures':
            return $method === 'POST' ? (function () {
                Updater::clearFailures();
                return ['success' => true, 'data' => Updater::status()];
            })() : ['success' => false, 'code' => 405];
        // Force an immediate live check against the release channel
        case 'check':
            return $method === 'POST'
                ? ['success' => true, 'data' => UpdateChecker::checkForUpdates()]
                : ['success' => false, 'code' => 405];
        // POST update/run — start the updater DETACHED.
        // It must not run inside this request: the update replaces the very PHP
        // that is serving it, so a synchronous call would be killed partway
        // through, leaving a half-applied install with nothing to report it.
        case 'run':
            // The same start as the automatic update: in a unit of its own, so
            // that restarting the panel does not end it.
            return $method === 'POST' ? (function() {
                $r = Updater::launch(false);
                if (empty($r['success'])) { return $r + ['code' => !empty($r['data']['running']) ? 409 : 500]; }
                Logger::info('Update started from dashboard');
                return $r + ['started' => true];
            })() : ['success' => false, 'code' => 405];
        // GET update/progress — read the state file the updater writes.
        // Deliberately outside SG_ROOT: the update rsyncs over the install dir
        // with --delete, so state kept inside would vanish mid-run.
        case 'progress':
            return (function() {
                $state = '/var/lib/serverscrub/update-state.json';
                if (!is_readable($state)) {
                    return ['success' => true, 'data' => ['status' => 'idle', 'percent' => 0]];
                }
                $d = json_decode((string)file_get_contents($state), true);
                if (!is_array($d)) {
                    return ['success' => true, 'data' => ['status' => 'idle', 'percent' => 0]];
                }
                // A 'running' state that has stopped being written means the updater
                // died outright (OOM, kill). Report it rather than spinning forever.
                if (($d['status'] ?? '') === 'running'
                    && (time() - (int)($d['updated_at'] ?? 0)) > 900) {
                    $d['status']  = 'failed';
                    $d['message'] = 'Update stopped responding. Check logs/update.log.';
                }
                $d['current_version'] = SG_VERSION;
                return ['success' => true, 'data' => $d];
            })();
        default: return ['success' => false, 'error' => 'Not found', 'code' => 404];
    }
}
