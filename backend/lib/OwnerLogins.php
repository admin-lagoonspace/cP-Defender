<?php
/**
 * ServerScrub -- site-owner logins for the standalone panel (SERV-142).
 *
 * On cPanel a hosting customer opens ServerScrub inside their own cPanel and
 * sees their own account. A plain Linux server has no cPanel, so the panel
 * itself gives each site owner a login -- one the ADMINISTRATOR makes, here,
 * mapped to one system user. Decided 18 Dec 2026: Linux system passwords are
 * never used, asked for or checked. A login that happens to share its name
 * with a system user still only opens with the password set here.
 *
 * What is stored is a password_hash() (Argon2id where PHP has it, bcrypt cost
 * 12 otherwise) and, for a set-password link, the SHA-256 of a 256-bit random
 * token. Neither a password nor a link can be read back from the database.
 *
 * Owner sessions are signed with their own key (database/owner-session.key),
 * not the administrator's: an owner's session is not a valid admin session
 * by construction, whatever its payload says, and the root helper checks
 * which key a session was signed with before anything runs. Each request
 * also re-reads the login, so disabling or deleting it, a new password, or
 * switching owner sign-in off ends its sessions at once.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/UserReport.php';

final class OwnerLogins
{
    public const MIN_PASSWORD = 10;
    public const MAX_PASSWORD = 512;
    /** A set-password link works once, within this time. */
    public const LINK_TTL     = 48 * 3600;
    /** Logins on one server: well above any real count, and a bound on the list. */
    public const MAX_LOGINS   = 2000;
    /** System users below this are the server's own (SiteInventory::MIN_UID). */
    public const MIN_UID      = 1000;
    public const SESSION_TTL  = 8 * 3600;

    /** A hash with no password behind it, verified when the name is unknown so the time taken says nothing. */
    private const DUMMY = '$2y$12$dprSdIWGQc4qo/2oWcVrQeyWBvuP5mBx4UkFnm7.ktHxvVxHGSIKu';

    /** @var callable|null test seam: fn(string $user): ?array{uid:int,dir:string} */
    public static $lookup = null;

    // ── On or off ────────────────────────────────────────────────────────────

    /** Owner sign-in as a whole. Off unless the setting says '1'. */
    public static function signInEnabled(): bool
    {
        return Database::setting('owner_signin_enabled', '0') === '1';
    }

    public static function setSignInEnabled(bool $on): void
    {
        Database::setSetting('owner_signin_enabled', $on ? '1' : '0');
    }

    // ── Names ────────────────────────────────────────────────────────────────

    public static function validName(string $name): bool
    {
        return preg_match('/^[a-z0-9][a-z0-9._-]{1,31}$/D', $name) === 1;
    }

    /** The system user's uid and home, or null when there is no such user. */
    public static function systemUser(string $user): ?array
    {
        if (self::$lookup !== null) {
            $r = (self::$lookup)($user);
            return is_array($r) ? $r : null;
        }
        if (!function_exists('posix_getpwnam')) { return null; }
        $pw = @posix_getpwnam($user);
        return is_array($pw) ? ['uid' => (int) $pw['uid'], 'dir' => (string) $pw['dir']] : null;
    }

    /** Why this system user cannot have an owner login; '' when it can. */
    public static function systemUserProblem(string $user): string
    {
        if (!UserReport::validUsername($user)) { return 'not a valid system user name'; }
        if ($user === 'root') { return 'root is the administrator, not a site owner'; }
        $pw = self::systemUser($user);
        if ($pw === null) { return 'there is no system user called ' . $user; }
        if ($pw['uid'] < self::MIN_UID) { return $user . ' is a system account (uid ' . $pw['uid'] . '), not a site owner'; }
        return '';
    }

    public static function passwordProblem(string $p): string
    {
        if (strlen($p) < self::MIN_PASSWORD) { return 'The password must be at least ' . self::MIN_PASSWORD . ' characters.'; }
        if (strlen($p) > self::MAX_PASSWORD) { return 'The password is longer than ' . self::MAX_PASSWORD . ' characters.'; }
        return '';
    }

    public static function hash(string $password): string
    {
        $h = defined('PASSWORD_ARGON2ID')
            ? password_hash($password, PASSWORD_ARGON2ID)
            : password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        if (!is_string($h) || $h === '') { throw new RuntimeException('The password could not be hashed'); }
        return $h;
    }

    // ── The administrator's side ─────────────────────────────────────────────

    /** Every login, without any hash. */
    public static function all(): array
    {
        $rows = Database::fetchAll(
            'SELECT id, username, system_user, enabled, created_at, created_by, last_login_at,
                    pass_hash != \'\' AS has_password, link_hash != \'\' AS link_pending, link_expires
               FROM owner_logins ORDER BY username LIMIT ' . self::MAX_LOGINS);
        $now = time();
        foreach ($rows as &$r) {
            foreach (['id', 'enabled', 'created_at', 'last_login_at', 'has_password', 'link_pending', 'link_expires'] as $k) {
                $r[$k] = (int) $r[$k];
            }
            if ($r['link_pending'] && $r['link_expires'] < $now) { $r['link_pending'] = 0; }
        }
        unset($r);
        return $rows;
    }

    public static function find(int $id): ?array
    {
        return Database::fetchOne('SELECT * FROM owner_logins WHERE id = ?', [$id]);
    }

    /**
     * A new login. With a password it can be used at once; without, the
     * answer carries a one-time set-password token for the administrator to
     * pass on.
     *
     * @return array{id:int,link?:string,link_expires?:int}
     */
    public static function create(string $username, string $systemUser, ?string $password, string $by): array
    {
        $username = strtolower(trim($username));
        if (!self::validName($username)) {
            throw new InvalidArgumentException('A login name is 2 to 32 characters: a-z, 0-9, dot, dash, underscore.');
        }
        $why = self::systemUserProblem($systemUser);
        if ($why !== '') { throw new InvalidArgumentException('Not created: ' . $why . '.'); }
        if ($password !== null && ($p = self::passwordProblem($password)) !== '') { throw new InvalidArgumentException($p); }
        if ((int) (Database::fetchOne('SELECT COUNT(*) AS n FROM owner_logins')['n'] ?? 0) >= self::MAX_LOGINS) {
            throw new InvalidArgumentException('There are already ' . self::MAX_LOGINS . ' owner logins.');
        }
        if (Database::fetchOne('SELECT id FROM owner_logins WHERE username = ?', [$username]) !== null) {
            throw new InvalidArgumentException('There is already a login called ' . $username . '.');
        }
        $id = Database::insert('owner_logins', [
            'username'    => $username,
            'system_user' => $systemUser,
            'pass_hash'   => $password !== null ? self::hash($password) : '',
            'enabled'     => 1,
            'created_at'  => time(),
            'created_by'  => substr($by, 0, 64),
        ]);
        Logger::info("Owner login {$username} created for system user {$systemUser} by {$by}");
        $out = ['id' => $id];
        if ($password === null) { $out += self::newLink($id); }
        return $out;
    }

    /** The administrator sets a password. Every session of the login ends. */
    public static function setPassword(int $id, string $password): void
    {
        if (($p = self::passwordProblem($password)) !== '') { throw new InvalidArgumentException($p); }
        self::need($id);
        Database::query("UPDATE owner_logins SET pass_hash = ?, link_hash = '', link_expires = 0,
                                session_ver = session_ver + 1 WHERE id = ?", [self::hash($password), $id]);
    }

    /**
     * A new one-time set-password token; any earlier one stops working. Only
     * its SHA-256 is kept, so this answer is the only place it exists.
     *
     * @return array{link:string,link_expires:int}
     */
    public static function newLink(int $id): array
    {
        self::need($id);
        $token = bin2hex(random_bytes(32));
        $exp   = time() + self::LINK_TTL;
        Database::query('UPDATE owner_logins SET link_hash = ?, link_expires = ? WHERE id = ?',
                        [hash('sha256', $token), $exp, $id]);
        return ['link' => $token, 'link_expires' => $exp];
    }

    /** Disabling ends every session of the login at once. */
    public static function setEnabled(int $id, bool $on): void
    {
        self::need($id);
        Database::query('UPDATE owner_logins SET enabled = ?, session_ver = session_ver + 1 WHERE id = ?', [$on ? 1 : 0, $id]);
    }

    /**
     * The login goes, and nothing else: the user's files, findings, quarantine
     * and reports are not the login's and are left exactly as they are.
     */
    public static function delete(int $id): void
    {
        self::need($id);
        Database::query('DELETE FROM owner_logins WHERE id = ?', [$id]);
    }

    private static function need(int $id): array
    {
        $r = self::find($id);
        if ($r === null) { throw new InvalidArgumentException('There is no owner login ' . $id . '.'); }
        return $r;
    }

    // ── The owner's side ─────────────────────────────────────────────────────

    /**
     * The login for this name and password, or null. Only the hash stored
     * here is consulted: never PAM, never /etc/shadow, never cpcheck. One full
     * hash check every time, also when the name is unknown.
     */
    public static function verify(string $username, string $password): ?array
    {
        $username = strtolower(trim($username));
        $row  = self::validName($username)
            ? Database::fetchOne('SELECT * FROM owner_logins WHERE username = ?', [$username]) : null;
        $hash = $row !== null && (string) $row['pass_hash'] !== '' ? (string) $row['pass_hash'] : self::DUMMY;
        $ok   = password_verify($password, $hash);
        if (!$ok || $row === null || $hash === self::DUMMY || (int) $row['enabled'] !== 1) { return null; }
        if (password_needs_rehash($hash, defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT,
                                  defined('PASSWORD_ARGON2ID') ? [] : ['cost' => 12])) {
            Database::query('UPDATE owner_logins SET pass_hash = ? WHERE id = ?', [self::hash($password), (int) $row['id']]);
        }
        return $row;
    }

    /** A set-password link used: the login, with its new password, or null. */
    public static function useLink(string $token, string $password): ?array
    {
        if (!preg_match('/^[0-9a-f]{64}$/D', $token)) { return null; }
        if (($p = self::passwordProblem($password)) !== '') { throw new InvalidArgumentException($p); }
        $row = Database::fetchOne('SELECT * FROM owner_logins WHERE link_hash = ?', [hash('sha256', $token)]);
        if ($row === null || (int) $row['link_expires'] < time() || (int) $row['enabled'] !== 1) { return null; }
        // Used once: the hash goes in the same statement that sets the password.
        $n = Database::query("UPDATE owner_logins SET pass_hash = ?, link_hash = '', link_expires = 0,
                                     session_ver = session_ver + 1 WHERE id = ? AND link_hash = ?",
                             [self::hash($password), (int) $row['id'], hash('sha256', $token)])->rowCount();
        return $n === 1 ? self::find((int) $row['id']) : null;
    }

    public static function noteSignIn(int $id): void
    {
        Database::query('UPDATE owner_logins SET last_login_at = ? WHERE id = ?', [time(), $id]);
    }

    // ── Sessions ─────────────────────────────────────────────────────────────

    public static function keyFile(): string { return SG_ROOT . '/database/owner-session.key'; }

    /** The owner-session key; made at the first owner sign-in. Never the admin key. */
    private static function key(bool $create): ?string
    {
        $f    = self::keyFile();
        $read = static function () use ($f): ?string {
            $k = is_file($f) ? (string) @file_get_contents($f) : '';
            return preg_match('/^[0-9a-f]{64}$/D', $k) ? $k : null;
        };
        $key = $read();
        if ($key !== null || !$create) { return $key; }
        $tmp = $f . '.' . bin2hex(random_bytes(6));
        $was = umask(0077);
        $ok  = @file_put_contents($tmp, bin2hex(random_bytes(32))) === 64;
        umask($was);
        if ($ok && !@link($tmp, $f) && $read() === null) { @rename($tmp, $f); }
        @unlink($tmp);
        return $read();
    }

    /** A signed owner session, in the same shape as an admin one, with its own key. */
    public static function issue(array $row): string
    {
        $key = self::key(true);
        if ($key === null) { throw new RuntimeException('The owner session key could not be written to ' . SG_ROOT . '/database'); }
        $h = base64_encode((string) json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $p = base64_encode((string) json_encode([
            'kind' => 'owner',
            'sub'  => (string) $row['username'],
            'sys'  => (string) $row['system_user'],
            'lid'  => (int) $row['id'],
            'ver'  => (int) $row['session_ver'],
            'iat'  => time(),
            'exp'  => time() + self::SESSION_TTL,
        ]));
        return "$h.$p." . base64_encode(hash_hmac('sha256', "$h.$p", $key, true));
    }

    /**
     * Who this owner session belongs to, checked against the database now:
     * null when it is forged, expired, signed with any other key, or its
     * login is gone, disabled, re-passworded or owner sign-in is off.
     *
     * @return array{id:int,username:string,system_user:string}|null
     */
    public static function session(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) { return null; }
        $key = self::key(false);
        if ($key === null) { return null; }
        $want = base64_encode(hash_hmac('sha256', $parts[0] . '.' . $parts[1], $key, true));
        if (!hash_equals($want, $parts[2])) { return null; }
        $d = json_decode((string) base64_decode($parts[1]), true);
        if (!is_array($d) || ($d['kind'] ?? '') !== 'owner' || !is_int($d['exp'] ?? null) || $d['exp'] < time()) { return null; }
        if (!self::signInEnabled()) { return null; }
        $row = self::find((int) ($d['lid'] ?? 0));
        if ($row === null || (int) $row['enabled'] !== 1 || (int) $row['session_ver'] !== (int) ($d['ver'] ?? -1)
            || (string) $row['username'] !== (string) ($d['sub'] ?? '') || (string) $row['system_user'] !== (string) ($d['sys'] ?? '')) {
            return null;
        }
        return ['id' => (int) $row['id'], 'username' => (string) $row['username'], 'system_user' => (string) $row['system_user']];
    }
}
