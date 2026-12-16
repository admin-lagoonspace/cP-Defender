<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';

/**
 * ServerScrub — Authentication & JWT
 * Validates against cPanel's native auth system
 */

class Auth {

    /**
     * Validate a cPanel login using the cpcheck binary
     */
    public static function validateCpanel(string $username, string $password): bool {
        $cmd = sprintf(
            '%s/bin/cpcheck %s %s 2>/dev/null',
            CPANEL_BASE,
            escapeshellarg($username),
            escapeshellarg($password)
        );
        exec($cmd, $out, $code);
        return $code === 0;
    }

    /**
     * Does this WHM API token belong to this WHM user?
     *
     * AUTHENTICATION ONLY. It establishes identity and nothing else: the
     * endpoint it calls, /json-api/version, answers for every WHM account,
     * resellers included. A caller that reads a `true` here as "this is an
     * administrator" is wrong, and one of them was -- the login route handed
     * every valid token the 'root' role, so a reseller's token outranked the
     * same reseller's password.
     *
     * Decide privilege from the username this returns true FOR, never from
     * the fact that it returned true.
     */
    public static function validateWhmToken(string $user, string $token): bool {
        // Both go into a header line. Anything else in them would add another.
        if (!preg_match('/^[A-Za-z0-9._-]+$/D', $user) || !preg_match('/^[A-Za-z0-9]+$/D', $token)) { return false; }
        $url = 'https://localhost:2087/json-api/version';
        $ctx = stream_context_create([
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
            'http' => [
                'header' => "Authorization: whm $user:$token\r\n",
                'timeout' => 5
            ]
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        return $resp !== false && (strpos($resp, '"status":1') !== false);
    }

    /**
     * The key sessions are signed with: random, made on this server at the
     * first sign-in, and kept beside the database in a directory only root can
     * enter. Null when there is none, and then no session is valid. Deleting
     * the file signs everybody out.
     */
    private static function key(bool $create): ?string {
        $f    = SG_ROOT . '/database/session.key';
        $read = static function () use ($f): ?string {
            $k = is_file($f) ? (string) @file_get_contents($f) : '';
            return preg_match('/^[0-9a-f]{64}$/D', $k) ? $k : null;
        };
        $key = $read();
        if ($key !== null || !$create) { return $key; }

        // Complete before it has its name, so that nobody reads half a key.
        $tmp = $f . '.' . bin2hex(random_bytes(6));
        $was = umask(0077);
        $ok  = @file_put_contents($tmp, bin2hex(random_bytes(32))) === 64;
        umask($was);
        // link() gives way to a key another sign-in has just made; a damaged
        // one is replaced.
        if ($ok && !@link($tmp, $f) && $read() === null) { @rename($tmp, $f); }
        @unlink($tmp);
        return $read();
    }

    /** Every session ends: a new key is made at the next sign-in. */
    public static function endSessions(): void {
        @unlink(SG_ROOT . '/database/session.key');
    }

    public static function generateToken(string $username, string $role = 'user'): string {
        $key = self::key(true);
        if ($key === null) { throw new RuntimeException('The session key could not be written to ' . SG_ROOT . '/database'); }
        $header  = base64_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $payload = base64_encode(json_encode([
            'sub'  => $username,
            'role' => $role,
            'iat'  => time(),
            'exp'  => time() + JWT_EXPIRY,
        ]));
        $sig = base64_encode(hash_hmac('sha256', "$header.$payload", $key, true));
        return "$header.$payload.$sig";
    }

    public static function verifyToken(string $token): ?array {
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;

        [$header, $payload, $sig] = $parts;
        $key = self::key(false);
        if ($key === null) return null;
        $expected = base64_encode(hash_hmac('sha256', "$header.$payload", $key, true));
        if (!hash_equals($expected, $sig)) return null;

        $data = json_decode(base64_decode($payload), true);
        if (!$data || $data['exp'] < time()) return null;

        return $data;
    }

    /**
     * The Authorization header, however this server chose to deliver it.
     *
     * getallheaders() exists under mod_php and PHP-FPM but NOT under the CGI
     * SAPI, which is what cpsrvd uses to run WHM plugins — calling it there is a
     * fatal error on every authenticated request. CGI also frequently drops the
     * Authorization header entirely, or renames it, so $_SERVER is checked in
     * the several places it is known to appear.
     */
    private static function authHeader(): string {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
            if (!empty($_SERVER[$k])) {
                return (string)$_SERVER[$k];
            }
        }
        if (function_exists('getallheaders')) {
            $headers = getallheaders();
            if (is_array($headers)) {
                foreach ($headers as $name => $value) {
                    if (strcasecmp($name, 'Authorization') === 0) {
                        return (string)$value;
                    }
                }
            }
        }
        // Last resort: rebuild from $_SERVER, which every SAPI populates.
        foreach ($_SERVER as $k => $v) {
            if (strcasecmp($k, 'HTTP_AUTHORIZATION') === 0) {
                return (string)$v;
            }
        }
        return '';
    }

    public static function requireAuth(): array {
        $auth = self::authHeader();

        // Under cpsrvd the request is already authenticated — the user got here
        // through WHM, which sets REMOTE_USER. Accept that rather than rejecting
        // a legitimately signed-in root because CGI dropped a header.
        if ($auth === '' && !empty($_SERVER['REMOTE_USER']) && INSTALL_MODE !== 'standalone') {
            $remote = (string)$_SERVER['REMOTE_USER'];
            return [
                'sub'  => $remote,
                'role' => ($remote === 'root' || $remote === 'cpanel') ? 'admin' : 'user',
            ];
        }

        if (!(strpos($auth, 'Bearer ') === 0)) {
            self::deny('Missing authorization token');
        }

        $token = substr($auth, 7);
        $data  = self::verifyToken($token);

        if (!$data) {
            self::deny('Invalid or expired token');
        }

        return $data;
    }

    /** May this caller use the panel? It works on the whole server, as root. */
    public static function isAdmin(array $user): bool {
        return in_array($user['role'] ?? '', ['admin', 'root'], true);
    }

    public static function requireRole(string $role, array $user): void {
        $hierarchy = ['user' => 1, 'reseller' => 2, 'admin' => 3, 'root' => 4];
        $required  = $hierarchy[$role] ?? 1;
        $current   = $hierarchy[$user['role']] ?? 0;

        if ($current < $required) {
            self::deny('Insufficient permissions', 403);
        }
    }

    /**
     * Refuse the request and stop.
     *
     * exit() is right in production -- there is nothing further to do once a
     * caller has been refused, and returning would leave every call site
     * responsible for noticing. It also made the refusal untestable: a test
     * that asserts "a reseller is denied" cannot assert anything after the
     * process has gone. SG_TEST is defined only by tests/bootstrap.php, and
     * tests/ is excluded from the release zip (scripts/build.py asserts its
     * absence), so this seam cannot exist on a server.
     */
    private static function deny(string $msg, int $code = 401): void {
        if (defined('SG_TEST') && SG_TEST) {
            throw new RuntimeException('DENIED ' . $code . ': ' . $msg);
        }
        http_response_code($code);
        /* The code goes in the BODY as well as in the status line. The status
         * was already 401 -- api.js keys its session-expiry logout off it --
         * but the envelope did not say so, and anything reading the envelope
         * rather than the response (the route sweep, a cron caller, a shell
         * script using the CLI's --json) saw `success: false` with no code and
         * defaulted to 200. The licence gate has always included its 402 for
         * the same reason. */
        echo json_encode(['success' => false, 'error' => $msg, 'code' => $code]);
        exit;
    }

    /**
     * Validate against local admin credentials (standalone mode).
     * Credentials are stored as a bcrypt hash in the settings table.
     */
    public static function validateLocal(string $username, string $password): bool {
        $storedUser = Database::setting('local_admin_user', 'admin');
        $storedHash = Database::setting('local_admin_hash', '');

        // Always one full check, also when the answer is known already: the
        // time it takes would say whether the name was right.
        $none = $storedHash === '';
        $ok   = password_verify($password, $none ? '$2y$12$dprSdIWGQc4qo/2oWcVrQeyWBvuP5mBx4UkFnm7.ktHxvVxHGSIKu' : $storedHash);
        return $ok && !$none && $username === $storedUser;
    }

    /**
     * Set the local admin password (called during standalone install and from GUI).
     */
    public static function setLocalCredentials(string $username, string $password): void {
        Database::setSetting('local_admin_user', $username);
        Database::setSetting('local_admin_hash', password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]));
    }

    /**
     * Auto-login for cPanel mode: trust REMOTE_USER set by cPanel's webserver.
     * Returns a JWT if REMOTE_USER is present and non-empty, null otherwise.
     */
    public static function autoLoginCpanel(): ?string {
        // cPanel sets REMOTE_USER when the plugin page is loaded inside the
        // cPanel/WHM UI.  If it's absent (direct browser hit, non-cPanel), bail.
        $remoteUser = $_SERVER['REMOTE_USER'] ?? '';
        if ($remoteUser === '') return null;

        $role = ($remoteUser === 'root' || $remoteUser === 'cpanel') ? 'admin' : 'user';
        return self::generateToken($remoteUser, $role);
    }

    public static function hashPassword(string $password): string {
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public static function verifyPassword(string $password, string $hash): bool {
        return password_verify($password, $hash);
    }
}
