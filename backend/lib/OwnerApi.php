<?php
/**
 * ServerScrub -- the API of the site-owner pages and of their administration
 * (SERV-142). Standalone panel only.
 *
 *   owner/*   a site owner, with an owner session. Everything is scoped, here
 *             and as root, to the system user the login maps to.
 *   owners/*  the administrator, behind the router's ordinary admin gate:
 *             create, disable, delete logins; owner sign-in on or off.
 *
 * Owner requests never pass the administrator's gate and administrator
 * sessions never pass this one: they are signed with different keys.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/SignInLimit.php';
require_once __DIR__ . '/PanelAccessGate.php';
require_once __DIR__ . '/OwnerLogins.php';
require_once __DIR__ . '/OwnerSites.php';
require_once __DIR__ . '/OwnerPortal.php';
require_once __DIR__ . '/BruteForce.php';
require_once __DIR__ . '/SiteInventory.php';

final class OwnerApi
{
    private const OFF = 'Site owner sign-in is switched off on this server. Ask the server administrator.';

    private static function standalone(): bool
    {
        return defined('INSTALL_MODE') && INSTALL_MODE === 'standalone';
    }

    /** The bearer token of this request, as the router or the helper's dispatcher left it. */
    private static function bearer(): string
    {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
            $v = (string) ($_SERVER[$k] ?? '');
            if (strpos($v, 'Bearer ') === 0) { return trim(substr($v, 7)); }
        }
        return '';
    }

    private static function str($v): string { return is_scalar($v) ? (string) $v : ''; }

    // ── owner/* ──────────────────────────────────────────────────────────────

    /** @return array response with 'code' */
    public static function owner(string $action, string $method, array $body): array
    {
        if (!self::standalone()) {
            return ['success' => false, 'code' => 404, 'error' => 'Site owners use the ServerScrub page in their cPanel.'];
        }
        if ($action === 'login') { return $method === 'POST' ? self::login($body) : ['success' => false, 'code' => 405]; }
        if ($action === 'set-password') { return $method === 'POST' ? self::setPassword($body) : ['success' => false, 'code' => 405]; }

        if (!OwnerLogins::signInEnabled()) { return ['success' => false, 'code' => 403, 'error' => self::OFF]; }
        $me = OwnerLogins::session(self::bearer());
        if ($me === null) { return ['success' => false, 'code' => 401, 'error' => 'Sign in first.']; }
        $u = $me['system_user'];

        switch ($action) {
            case 'me':
                return ['success' => true, 'user' => ['username' => $me['username'], 'system_user' => $u, 'role' => 'owner']];
            case 'index':
            case 'page':
                return ['success' => true, 'data' => OwnerPortal::page($u, $me['username'])];
            case 'restore':
                if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
                return OwnerPortal::restore($u, $me['username'], (int) ($body['id'] ?? 0));
            case 'scan':
                if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
                return OwnerPortal::requestScan($u);
            case 'cancel-scan':
                if ($method !== 'POST') { return ['success' => false, 'code' => 405]; }
                return OwnerPortal::cancelScan($u);
            default:
                return ['success' => false, 'code' => 404, 'error' => 'Not found'];
        }
    }

    private static function from(): string
    {
        return PanelAccessGate::who((string) ($_SERVER['REMOTE_ADDR'] ?? ''), (int) ($_SERVER['REMOTE_PORT'] ?? 0),
                                    (int) ($_SERVER['SERVER_PORT'] ?? 0), (string) ($_SERVER['SERVER_ADDR'] ?? ''));
    }

    /**
     * A failed owner sign-in, to the firewall ladder: SERV-141's
     * BruteForce::recordPanelFailure(), the same thresholds and block as a
     * failed admin sign-in. Not duplicated here. A tunnel connection
     * ('uid:N') is an account on this machine and is not recorded there.
     */
    private static function toFirewall(string $from, string $user): void
    {
        BruteForce::recordPanelFailure($from, 'owner:' . $user);
    }

    /** Same protections as the administrator's sign-in: the same limit, the same failure event, the same firewall. */
    private static function login(array $body): array
    {
        if (!OwnerLogins::signInEnabled()) { return ['success' => false, 'code' => 403, 'error' => self::OFF]; }
        $user = strtolower(trim(self::str($body['username'] ?? '')));
        $pass = self::str($body['password'] ?? '');
        if ($user === '' || $pass === '') { return ['success' => false, 'code' => 400, 'error' => 'Missing credentials']; }
        $from = self::from();
        $wait = SignInLimit::claim($from, 'owner:' . $user);
        if ($wait > 0) {
            self::toFirewall($from, $user);
            if (!headers_sent()) { header('Retry-After: ' . $wait); }
            return ['success' => false, 'code' => 429, 'retry_after' => $wait,
                    'error' => "Too many failed sign-ins. Try again in $wait second" . ($wait === 1 ? '.' : 's.')];
        }
        $row = OwnerLogins::verify($user, $pass);
        if ($row === null) {
            $shown = substr((string) preg_replace('/[^\x21-\x7e]+/', '?', $user), 0, 64);
            Logger::event('login_fail', 'medium', (string) ($_SERVER['REMOTE_ADDR'] ?? ''), $shown, 'Failed site-owner login');
            self::toFirewall($from, $shown);
            return ['success' => false, 'code' => 401, 'error' => 'Invalid credentials'];
        }
        // forgive(), not succeeded(): succeeded() marks the address as the
        // administrator's, which SERV-141 never blocks and counts more
        // loosely. A site owner's address earns neither.
        SignInLimit::forgive($from);
        OwnerLogins::noteSignIn((int) $row['id']);
        Logger::info("Owner login: {$row['username']} ({$row['system_user']})");
        return ['success' => true, 'token' => OwnerLogins::issue($row),
                'user' => ['username' => (string) $row['username'], 'system_user' => (string) $row['system_user'], 'role' => 'owner']];
    }

    /** A one-time link from the administrator, used. Counted like a failed sign-in when it does not work. */
    private static function setPassword(array $body): array
    {
        if (!OwnerLogins::signInEnabled()) { return ['success' => false, 'code' => 403, 'error' => self::OFF]; }
        $token = self::str($body['token'] ?? '');
        $pass  = self::str($body['password'] ?? '');
        $from  = self::from();
        $wait  = SignInLimit::claim($from, 'owner-link');
        if ($wait > 0) {
            self::toFirewall($from, 'set-password link');
            if (!headers_sent()) { header('Retry-After: ' . $wait); }
            return ['success' => false, 'code' => 429, 'retry_after' => $wait, 'error' => "Too many attempts. Try again in $wait seconds."];
        }
        $why = OwnerLogins::passwordProblem($pass);
        if ($why !== '') { return ['success' => false, 'code' => 400, 'error' => $why]; }
        $row = OwnerLogins::useLink($token, $pass);
        if ($row === null) {
            Logger::event('login_fail', 'medium', (string) ($_SERVER['REMOTE_ADDR'] ?? ''), 'owner set-password link', 'Unknown or expired set-password link');
            self::toFirewall($from, 'set-password link');
            return ['success' => false, 'code' => 401, 'error' => 'This link has been used, has expired, or was replaced. Ask the server administrator for a new one.'];
        }
        SignInLimit::forgive($from);
        OwnerLogins::noteSignIn((int) $row['id']);
        Logger::info("Owner login {$row['username']} set its password with a link");
        return ['success' => true, 'token' => OwnerLogins::issue($row),
                'user' => ['username' => (string) $row['username'], 'system_user' => (string) $row['system_user'], 'role' => 'owner']];
    }

    // ── owners/* (administrator) ─────────────────────────────────────────────

    /** The router's admin gate has already run. */
    public static function admin(string $action, string $method, array $body, array $admin): array
    {
        if (!self::standalone()) {
            return ['success' => false, 'code' => 404, 'error' => 'On cPanel, site owners sign in to cPanel.'];
        }
        $by = (string) ($admin['sub'] ?? 'admin');
        $id = (int) ($body['id'] ?? 0);
        if ($action !== 'list' && $action !== 'index' && $method !== 'POST') { return ['success' => false, 'code' => 405]; }
        switch ($action) {
            case 'index':
            case 'list':
                $inv = self::candidates();
                return ['success' => true, 'data' => [
                    'enabled'          => OwnerLogins::signInEnabled(),
                    'logins'           => OwnerLogins::all(),
                    'candidates'       => $inv['users'],
                    'candidates_error' => $inv['error'],
                    'min_password'     => OwnerLogins::MIN_PASSWORD,
                ]];
            case 'settings':
                OwnerLogins::setSignInEnabled(!empty($body['enabled']));
                Logger::info('Site owner sign-in switched ' . (!empty($body['enabled']) ? 'on' : 'off') . " by $by");
                return ['success' => true, 'enabled' => OwnerLogins::signInEnabled()];
            case 'create':
                $pw = self::str($body['password'] ?? '');
                $r  = OwnerLogins::create(self::str($body['username'] ?? ''), self::str($body['system_user'] ?? ''),
                                          $pw === '' ? null : $pw, $by);
                return ['success' => true] + $r;
            case 'password':
                OwnerLogins::setPassword($id, self::str($body['password'] ?? ''));
                Logger::info("Owner login $id: password set by $by");
                return ['success' => true];
            case 'link':
                $r = OwnerLogins::newLink($id);
                Logger::info("Owner login $id: set-password link made by $by");
                return ['success' => true] + $r;
            case 'enable':
            case 'disable':
                OwnerLogins::setEnabled($id, $action === 'enable');
                Logger::info("Owner login $id {$action}d by $by");
                return ['success' => true];
            case 'delete':
                OwnerLogins::delete($id);
                Logger::info("Owner login $id deleted by $by; the user's files and findings are kept");
                return ['success' => true];
            default:
                return ['success' => false, 'code' => 404, 'error' => 'Not found'];
        }
    }

    /**
     * System users who own a site, from the inventory, for the "new login"
     * form. Null with the reason when the inventory cannot say.
     *
     * @return array{users:?array,error:string}
     */
    private static function candidates(): array
    {
        try {
            $inv = SiteInventory::get();
        } catch (Throwable $e) {
            return ['users' => null, 'error' => 'the site inventory could not be read: ' . $e->getMessage()];
        }
        if (empty($inv['sites_known'])) {
            return ['users' => null, 'error' => 'no web server configuration was found, so the sites on this server are unknown'];
        }
        $n = [];
        foreach (SiteInventory::sites() as $s) {
            $o = (string) ($s['owner'] ?? '');
            if ($o === '' || $o === 'server') { continue; }
            $n[$o] = ($n[$o] ?? 0) + 1;
        }
        ksort($n);
        $out = [];
        foreach ($n as $u => $c) { $out[] = ['user' => (string) $u, 'sites' => $c]; }
        return ['users' => array_slice($out, 0, OwnerLogins::MAX_LOGINS), 'error' => ''];
    }
}
