<?php
/* Pulls in what it uses. A class missing here is a fatal in cron, at a minute
 * past the hour, where nobody reads the output. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/CMSGuard.php';
require_once __DIR__ . '/WPDatabaseScanner.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/PreventReport.php';

/**
 * ServerScrub — WordPress administrator watch (SERV-89, SERV-66)
 *
 * WHY THIS EXISTS
 * ---------------
 * Seen in a live intrusion: the attacker had the database password, wrote a
 * new password straight into the users table on an EXISTING owner's account,
 * logged in as that owner, installed WP File Manager and uploaded a control
 * panel. No file was bad until the last step, and the account looked genuine
 * throughout. A week earlier the same server carried 22,148 administrator
 * accounts matching attacker patterns in 101 databases, and nothing surfaced
 * them.
 *
 * WPDatabaseScanner::checkAdmins() could see a bare MD5 -- weekly, with no
 * memory. WordPress replaces an MD5 with its own format on the next login, so
 * by the time a weekly scan ran the one strong sign was gone, and with no
 * record of the previous state a changed password or email was invisible.
 *
 * So this remembers. Every 10 minutes it reads each site's administrators and
 * compares them with what it saw last time.
 *
 * RULES
 * -----
 * - The password hash is never stored, logged, shown or emailed. What is kept
 *   is a keyed fingerprint (HMAC, key in a root-only file outside the product
 *   database), which can say "same" or "different" and nothing else.
 * - Read only. Nothing here writes to a customer database. The lock-out is a
 *   separate class, run only from the operator's button (AdminLockout).
 * - Session data is read as text with a regex, never unserialize()d.
 * - A site that could not be read is "administrators not checked", never
 *   "no changes". Empty output is not proof of nothing there.
 */
class AdminWatch
{
    /** Limits from the spec. Each is a reason, not a guess: see the header of round(). */
    public const MAX_ADMINS      = 500;
    public const SITE_SECONDS    = 5;
    public const ROUND_SECONDS   = 300;
    public const INTERVAL        = 600;
    public const FM_WINDOW       = 3600;
    public const ADDR_DAYS       = 30;
    public const LEARN_DAYS      = 7;
    public const KEEP_DAYS       = 90;
    public const DROP_DAYS       = 30;
    public const GROUP_SECONDS   = 3600;
    public const BOTH_WINDOW     = 86400;
    /** Plugin folders read per site when wp-content/plugins changed. */
    public const MAX_PLUGIN_DIRS = 400;

    /**
     * File manager plugins by folder. Kept short and maintained: the header
     * check below finds the rest, including a known one under a new name.
     */
    public const FM_FOLDERS = [
        'wp-file-manager', 'wp-file-manager-pro', 'file-manager-advanced',
        'file-manager-advanced-shortcode', 'filester', 'file-manager',
        'wp-filemanager', 'advanced-file-manager', 'fileorganizer',
        'wpide', 'bit-file-manager', 'wp-file-manager-free',
    ];

    /** Plugin Name: header that marks a file manager, whatever its folder is called. */
    public const FM_HEADER_RE = '/^[ \t\/*#@]*Plugin Name:\s*.*(?:file\s*manager|filemanager|elfinder|file\s*organi[sz]er|filester|\bwp\s*ide\b)/im';

    /** Capabilities that let an account manage users. Holding any makes it an administrator here. */
    private const MANAGE_CAPS = ['edit_users', 'promote_users', 'create_users', 'delete_users'];

    /** @var callable(array):PDO */
    private $connect;
    /** @var callable():int */
    private $clock;
    /** @var callable(string):string hosting account of a path */
    private $account;
    /** @var array<int,array> alerts raised during this run, for tests and the CLI */
    public array $raised = [];

    public function __construct(?callable $connect = null, ?callable $clock = null, ?callable $account = null)
    {
        $this->connect = $connect ?? [self::class, 'connectSite'];
        $this->clock   = $clock ?? 'time';
        $this->account = $account ?? [Scanner::class, 'getCpanelUser'];
    }

    private function now(): int { return (int) ($this->clock)(); }

    // ── Fingerprints ────────────────────────────────────────────────────────

    /** Root-only key for the fingerprints. Outside the product database on purpose. */
    public static function keyFile(): string
    {
        return dirname(SG_DB) . '/admin-watch/fingerprint.key';
    }

    public static function key(): string
    {
        static $k = null;
        $f = self::keyFile();
        if ($k !== null && is_file($f)) return $k;
        $dir = dirname($f);
        if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
        @chmod($dir, 0700);
        if (!is_file($f)) {
            $tmp = $f . '.' . getmypid();
            file_put_contents($tmp, bin2hex(random_bytes(32)));
            @chmod($tmp, 0600);
            // link() fails if another process won the race; theirs is kept.
            if (!@link($tmp, $f)) { /* someone else wrote it first */ }
            @unlink($tmp);
        }
        $k = trim((string) @file_get_contents($f));
        if (strlen($k) < 32) throw new RuntimeException('administrator watch key unreadable');
        return $k;
    }

    /** Same hash, same fingerprint; nothing else can be learned from it. */
    public static function fingerprint(string $hash): string
    {
        return substr(hash_hmac('sha256', $hash, self::key()), 0, 32);
    }

    /** Which kind of hash, never the hash. */
    public static function format(string $hash): string
    {
        if ($hash === '') return 'empty';
        if (preg_match('/^[0-9a-f]{32}$/i', $hash)) return 'md5';
        if (strncmp($hash, '$wp$', 4) === 0) return 'wp-bcrypt';
        if (strncmp($hash, '$P$', 3) === 0 || strncmp($hash, '$H$', 3) === 0) return 'phpass';
        if (preg_match('/^\$2[aby]\$/', $hash)) return 'bcrypt';
        if (strncmp($hash, '$argon2', 7) === 0) return 'argon2';
        return 'other';
    }

    /** WordPress upgrades phpass and MD5 at login; this is the order it upgrades in. */
    private static function strength(string $fmt): int
    {
        return ['md5' => 0, 'empty' => 0, 'other' => 0, 'phpass' => 1,
                'bcrypt' => 2, 'wp-bcrypt' => 2, 'argon2' => 2][$fmt] ?? 0;
    }

    // ── Connection ──────────────────────────────────────────────────────────

    /**
     * One connection to one site's database, 5 seconds to connect and 5 per
     * statement. The caller drops it after the site: one connection at a time.
     */
    public static function connectSite(array $cfg): PDO
    {
        if (!extension_loaded('pdo_mysql')) {
            throw new RuntimeException('this PHP has no pdo_mysql, so the database cannot be read');
        }
        // DB_HOST may be "host", "host:port" or "localhost:/path/to.sock".
        $dsn  = "mysql:dbname={$cfg['db']};charset=utf8mb4";
        $host = (string) $cfg['host']; $port = ''; $sock = getenv('SG_MYSQL_SOCK') ?: '/var/lib/mysql/mysql.sock';
        if (preg_match('/^([^:]*):(\d+)$/', $host, $m)) { $host = $m[1]; $port = $m[2]; }
        elseif (preg_match('/^([^:]*):(\/.+)$/', $host, $m)) { $host = $m[1]; $sock = $m[2]; }
        $local = in_array($host, ['localhost', ''], true) && $port === '' && file_exists($sock);
        $dsn .= $local ? ";unix_socket=$sock" : ';host=' . ($host ?: 'localhost') . ($port !== '' ? ";port=$port" : '');
        $opt = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => self::SITE_SECONDS,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC];
        // The site's own credentials only. Trying root first (as the weekly
        // scanner does) doubled the connections -- 391 for 200 sites in the
        // Docker run -- and left a failed root login in the MySQL log for
        // every site every 10 minutes. If the site's own credentials do not
        // work, WordPress cannot connect either, and the site is reported
        // as not checked.
        $pdo = new PDO($dsn, $cfg['user'], $cfg['pass'], $opt);
        // MariaDB, then MySQL. Whichever the server does not know fails, harmlessly.
        try { $pdo->exec('SET SESSION max_statement_time=' . self::SITE_SECONDS); } catch (Throwable $e) {}
        try { $pdo->exec('SET SESSION MAX_EXECUTION_TIME=' . (self::SITE_SECONDS * 1000)); } catch (Throwable $e) {}
        return $pdo;
    }

    /**
     * Credentials plus the custom user tables, read from wp-config as text.
     * An unsafe table name is refused like an unsafe prefix: guessing would
     * read another install's users and call this one unchanged.
     */
    public static function siteConfig(string $root): ?array
    {
        $cfg = WPDatabaseScanner::parseConfig($root);
        if ($cfg === null) return null;
        $src = (string) AccountRead::contents(rtrim($root, '/') . '/wp-config.php', 262144);
        $p = $cfg['prefix'];
        $cfg['users']     = $p . 'users';
        $cfg['usermeta']  = $p . 'usermeta';
        foreach (['CUSTOM_USER_TABLE' => 'users', 'CUSTOM_USER_META_TABLE' => 'usermeta'] as $c => $k) {
            if (preg_match('/define\s*\(\s*[\'"]' . $c . '[\'"]\s*,\s*([^)]*)\)/i', $src, $m)) {
                if (!preg_match('/^\s*[\'"]([A-Za-z0-9_]+)[\'"]\s*$/', $m[1], $v)) return null;
                $cfg[$k] = $v[1];
            }
        }
        $cfg['multisite'] = (bool) preg_match('/define\s*\(\s*[\'"]MULTISITE[\'"]\s*,\s*true\s*\)/i', $src);
        return $cfg;
    }

    // ── One round ───────────────────────────────────────────────────────────

    /**
     * Check every site, within a budget.
     *
     * LIMITS. 200 sites must fit in 5 minutes on a server already running
     * 132 accounts' sites; one site gets 5 seconds and one connection, which
     * is dropped before the next opens. A round that runs out of time saves
     * where it stopped and the next starts there, so a server with more sites
     * than fit becomes "every site every two rounds", never "the first 200
     * always and the rest never". The panel says the round was incomplete.
     *
     * @param string[]|null $roots for tests; null reads the CMS inventory
     * @return array{sites:int,checked:int,unchecked:int,alerts:int,complete:bool,seconds:float}
     */
    public function round(?array $roots = null, int $budget = self::ROUND_SECONDS): array
    {
        $t0    = microtime(true);
        $roots = $roots ?? WPDatabaseScanner::wordpressRoots();
        Database::setSetting('admin_watch_round_started', (string) $this->now());

        $n      = count($roots);
        $cursor = (int) Database::setting('admin_watch_cursor', '0');
        if ($cursor > 0 && $cursor < $n) {
            $roots = array_merge(array_slice($roots, $cursor), array_slice($roots, 0, $cursor));
        }
        $checked = 0; $unchecked = 0; $complete = true; $before = count($this->raised);
        foreach ($roots as $i => $root) {
            if ($budget > 0 && (microtime(true) - $t0) >= $budget) {
                $complete = false;
                Database::setSetting('admin_watch_cursor', (string) (($cursor + $i) % max(1, $n)));
                break;
            }
            $ok = $this->checkSite($root);
            $ok ? $checked++ : $unchecked++;
        }
        if ($complete) Database::setSetting('admin_watch_cursor', '0');

        $this->markMissing($roots);
        $this->sharedHashes();
        $this->notify();
        $this->prune();

        $secs = round(microtime(true) - $t0, 2);
        Database::setSetting('admin_watch_round_finished', (string) $this->now());
        Database::setSetting('admin_watch_round_complete', $complete ? '1' : '0');
        Database::setSetting('admin_watch_round_summary', (string) json_encode([
            'sites' => $n, 'checked' => $checked, 'unchecked' => $unchecked, 'seconds' => $secs]));
        return ['sites' => $n, 'checked' => $checked, 'unchecked' => $unchecked,
                'alerts' => count($this->raised) - $before, 'complete' => $complete, 'seconds' => $secs];
    }

    /** Is a round due? Every INTERVAL, and at once when the last did not finish. */
    public static function due(int $now): bool
    {
        if (Database::setting('admin_watch', '1') !== '1') return false;
        $started = (int) Database::setting('admin_watch_round_started', '0');
        $iv = max(60, (int) Database::setting('admin_watch_interval', (string) self::INTERVAL));
        if (Database::setting('admin_watch_round_complete', '1') === '0') return $now - $started >= 60;
        return $now - $started >= $iv;
    }

    /**
     * One site. True when it was read; false when it could not be, which is
     * recorded as "not checked" with the time of the last good check.
     */
    public function checkSite(string $root): bool
    {
        $now  = $this->now();
        $t0   = microtime(true);
        $site = Database::fetchOne('SELECT * FROM wp_admin_sites WHERE install_path = ?', [$root]);
        $user = (string) ($this->account)($root);
        if (!$site) {
            Database::insert('wp_admin_sites', ['install_path' => $root, 'cpanel_user' => $user,
                                                'status' => 'new', 'last_try_at' => $now]);
            $site = Database::fetchOne('SELECT * FROM wp_admin_sites WHERE install_path = ?', [$root]);
        }
        $fail = function (string $why) use ($root, $now): bool {
            Database::query("UPDATE wp_admin_sites SET status = 'unchecked', last_try_at = ?,
                               last_error = ?, missing_since = NULL WHERE install_path = ?",
                            [$now, mb_substr($why, 0, 300), $root]);
            return false;
        };

        $cfg = self::siteConfig($root);
        if ($cfg === null) return $fail('could not read database settings from wp-config.php, or they name an unsafe table');
        if (!preg_match('/^[A-Za-z0-9_]+$/', $cfg['prefix'])) return $fail('unsafe table prefix refused');

        $pdo = null;
        try {
            $pdo = ($this->connect)($cfg);
            $read = $this->readAdmins($pdo, $cfg);
            $logins = $this->readSessions($pdo, $cfg, array_keys($read['admins']));
            $active = $this->activePlugins($pdo, $cfg);
            $first  = $this->firstPost($pdo, $cfg);
        } catch (Throwable $e) {
            $pdo = null;
            return $fail('database not readable: ' . self::clean($e->getMessage()));
        }
        $pdo = null; // one connection at a time
        $secs = microtime(true) - $t0;

        $baseline = empty($site['baseline_at']);
        Database::get()->exec('BEGIN IMMEDIATE');
        try {
            $this->recordLogins($root, $logins, $now);
            $this->compare($site, $read, $logins, $baseline, $now, $user);
            Database::query("UPDATE wp_admin_sites SET status = 'ok', last_ok_at = ?, last_try_at = ?,
                               last_error = NULL, admin_count = ?, db_name = ?, prefix = ?,
                               baseline_at = COALESCE(baseline_at, ?), missing_since = NULL,
                               cpanel_user = ?, seconds = ?, first_post = ? WHERE install_path = ?",
                            [$now, $now, $read['total'], $cfg['db'], $cfg['prefix'], $now, $user, round($secs, 2), $first, $root]);
            Database::get()->exec('COMMIT');
        } catch (Throwable $e) {
            try { Database::get()->exec('ROLLBACK'); } catch (Throwable $x) {}
            return $fail('could not record the result: ' . self::clean($e->getMessage()));
        }
        if ($active['unread'] > 0) {
            // Read, but not all of it: said, not hidden behind status 'ok'.
            Database::query('UPDATE wp_admin_sites SET last_error = ? WHERE install_path = ?',
                            [$active['unread'] . ' sub-site plugin list(s) could not be read; file managers there are not watched', $root]);
        }
        $this->fileManagers($root, $active['folders'], $baseline, $now, $user);
        return true;
    }

    /** Messages from PDO can carry the DSN; keep the reason, drop the rest. */
    private static function clean(string $m): string
    {
        return mb_substr(preg_replace('/password\S*|\$[A-Za-z0-9.\/$]{20,}/i', '[hidden]', $m), 0, 200);
    }

    /**
     * Every account that can manage users: administrators, any role carrying a
     * user-management capability (a fabricated "internal_cache_sync" role with
     * edit_users was how one framework hid its accounts), the capability held
     * directly, and network administrators.
     *
     * @return array{admins:array<int,array>,total:int}
     */
    private function readAdmins(PDO $pdo, array $cfg): array
    {
        $p = $cfg['prefix']; $u = $cfg['users']; $um = $cfg['usermeta'];
        $needles = array_merge(['administrator'], self::MANAGE_CAPS, $this->manageRoles($pdo, $p));
        $like = [];
        foreach (array_unique($needles) as $r) { $like[] = 'm.meta_value LIKE ' . $pdo->quote('%"' . $r . '"%'); }

        $st = $pdo->query("SELECT u.ID, u.user_login, u.user_email, u.user_pass, u.user_registered,
                                  m.meta_key, m.meta_value
                             FROM `$u` u JOIN `$um` m ON m.user_id = u.ID
                            WHERE m.meta_key LIKE " . $pdo->quote($p . '%capabilities') . "
                              AND (" . implode(' OR ', $like) . ")
                            ORDER BY u.ID LIMIT " . ((self::MAX_ADMINS + 1) * 4));
        $admins = [];
        $keyRe  = '/^' . preg_quote($p, '/') . '(?:(\d+)_)?capabilities$/';
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
            if (!preg_match($keyRe, (string) $r['meta_key'], $km)) continue;
            $roles = [];
            if (preg_match_all('/s:\d+:"([A-Za-z0-9_\-]{1,64})";b:1;/', (string) $r['meta_value'], $mm)) {
                $roles = array_values(array_intersect($mm[1], $needles));
            }
            if (!$roles) continue; // the LIKE matched a value with the right word set false
            $id = (int) $r['ID'];
            $blog = isset($km[1]) && $km[1] !== '' ? $km[1] : '1';
            if (!isset($admins[$id])) {
                $admins[$id] = ['id' => $id, 'login' => (string) $r['user_login'],
                                'email' => (string) $r['user_email'], 'hash' => (string) $r['user_pass'],
                                'registered' => (string) $r['user_registered'], 'roles' => []];
            }
            foreach ($roles as $role) $admins[$id]['roles'][] = $blog . ':' . $role;
        }
        if ($cfg['multisite']) {
            foreach ($this->superAdmins($pdo, $cfg) as $r) {
                $id = (int) $r['ID'];
                if (!isset($admins[$id])) {
                    $admins[$id] = ['id' => $id, 'login' => (string) $r['user_login'],
                                    'email' => (string) $r['user_email'], 'hash' => (string) $r['user_pass'],
                                    'registered' => (string) $r['user_registered'], 'roles' => []];
                }
                $admins[$id]['roles'][] = 'network:super_admin';
            }
        }
        ksort($admins);
        $total = count($admins);
        foreach ($admins as &$a) { $a['roles'] = implode(',', array_unique($a['roles'])); }
        unset($a);
        return ['admins' => array_slice($admins, 0, self::MAX_ADMINS, true), 'total' => $total];
    }

    /**
     * The date of the site's first post (lowest ID; the primary key, so one
     * row read). WordPress writes it at install, so a cloned site keeps it.
     * '' when it cannot be read: then nothing is called a clone (SERV-177).
     */
    private function firstPost(PDO $pdo, array $cfg): string
    {
        try {
            $st = $pdo->query("SELECT post_date FROM `{$cfg['prefix']}posts` ORDER BY ID LIMIT 1");
            $d = $st ? (string) ($st->fetchColumn() ?: '') : '';
        } catch (Throwable $e) {
            return '';
        }
        return preg_match('/^[1-9]\d{3}-\d\d-\d\d \d\d:\d\d:\d\d$/', $d) ? $d : '';
    }

    /** Role names whose capabilities include managing users, read textually from {prefix}user_roles. */
    private function manageRoles(PDO $pdo, string $p): array
    {
        $st = $pdo->query("SELECT option_value FROM `{$p}options` WHERE option_name = "
                          . $pdo->quote($p . 'user_roles') . ' LIMIT 1');
        $blob = (string) ($st->fetchColumn() ?: '');
        $out  = [];
        if (preg_match_all('/s:\d+:"([A-Za-z0-9_\-]{1,64})";a:\d+:\{s:4:"name";/', $blob, $m, PREG_OFFSET_CAPTURE)) {
            foreach ($m[1] as $i => $hit) {
                $start = $hit[1];
                $end   = isset($m[1][$i + 1]) ? $m[1][$i + 1][1] : strlen($blob);
                $chunk = substr($blob, $start, $end - $start);
                foreach (self::MANAGE_CAPS as $cap) {
                    if (strpos($chunk, '"' . $cap . '";b:1') !== false) { $out[] = $hit[0]; break; }
                }
            }
        }
        return $out;
    }

    /** Network administrators: logins listed in sitemeta site_admins, read as text. */
    private function superAdmins(PDO $pdo, array $cfg): array
    {
        $p = $cfg['prefix'];
        $st = $pdo->query("SELECT meta_value FROM `{$p}sitemeta` WHERE meta_key = 'site_admins' LIMIT 5");
        $logins = [];
        foreach ($st->fetchAll(PDO::FETCH_COLUMN) as $v) {
            if (preg_match_all('/s:\d+:"([^"]{1,60})";/', (string) $v, $m)) $logins = array_merge($logins, $m[1]);
        }
        $logins = array_slice(array_unique($logins), 0, self::MAX_ADMINS);
        if (!$logins) return [];
        $in = implode(',', array_map([$pdo, 'quote'], $logins));
        return $pdo->query("SELECT ID, user_login, user_email, user_pass, user_registered
                              FROM `{$cfg['users']}` WHERE user_login IN ($in)")->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Logins from WordPress's own session records: address and time only. The
     * token, the user agent and the rest of the value are never kept.
     *
     * @return array<int,array<int,array{ip:string,at:int}>>
     */
    private function readSessions(PDO $pdo, array $cfg, array $ids): array
    {
        $out = [];
        foreach (array_chunk($ids, 200) as $chunk) {
            $st = $pdo->query("SELECT user_id, SUBSTR(meta_value, 1, 65536) AS v FROM `{$cfg['usermeta']}`
                                WHERE meta_key = 'session_tokens' AND user_id IN ("
                              . implode(',', array_map('intval', $chunk)) . ')');
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $out[(int) $r['user_id']] = self::parseSessions((string) $r['v']);
            }
        }
        return $out;
    }

    /** @return array<int,array{ip:string,at:int}> */
    public static function parseSessions(string $v): array
    {
        $out = [];
        if (!preg_match_all('/a:\d+:\{((?:[^{}"]|"[^"]*")*)\}/', $v, $blocks)) return $out;
        foreach ($blocks[1] as $b) {
            if (!preg_match('/s:5:"login";i:(\d+);/', $b, $l)) continue;
            $ip = preg_match('/s:2:"ip";s:\d+:"([0-9A-Fa-f:.]{2,45})";/', $b, $m) ? $m[1] : '';
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) === false) $ip = '';
            $out[] = ['ip' => $ip, 'at' => (int) $l[1]];
        }
        return array_slice($out, 0, 50);
    }

    /** Sub-sites read per multisite install, for their active plugins. */
    public const MAX_BLOGS = 100;

    /**
     * Every row that says which plugins are active: the main site's
     * active_plugins and, on a multisite, the network-wide list in sitemeta
     * and each sub-site's own active_plugins. A file manager activated on a
     * sub-site, or network-wide, was invisible when only the main site's row
     * was read. Shared with AdminLockout, which deactivates from the same rows.
     *
     * A sub-site whose table cannot be read is counted, not fatal: one
     * deleted blog must not turn the whole install into "not checked".
     *
     * @return array{rows:array<int,array{table:string,idcol:string,valcol:string,id:int,value:string,form:string,where:string}>,unread:int}
     */
    public static function pluginRows(PDO $pdo, array $cfg): array
    {
        $p = $cfg['prefix'];
        $rows = [];
        $r = $pdo->query("SELECT option_id, option_value FROM `{$p}options` WHERE option_name = 'active_plugins' LIMIT 1")
                 ->fetch(PDO::FETCH_ASSOC);
        if ($r) $rows[] = ['table' => $p . 'options', 'idcol' => 'option_id', 'valcol' => 'option_value',
                           'id' => (int) $r['option_id'], 'value' => (string) $r['option_value'], 'form' => 'list', 'where' => 'main site'];
        $unread = 0;
        if (!empty($cfg['multisite'])) {
            $r = $pdo->query("SELECT meta_id, meta_value FROM `{$p}sitemeta` WHERE meta_key = 'active_sitewide_plugins' LIMIT 1")
                     ->fetch(PDO::FETCH_ASSOC);
            if ($r) $rows[] = ['table' => $p . 'sitemeta', 'idcol' => 'meta_id', 'valcol' => 'meta_value',
                               'id' => (int) $r['meta_id'], 'value' => (string) $r['meta_value'], 'form' => 'assoc', 'where' => 'network'];
            $blogs = $pdo->query("SELECT blog_id FROM `{$p}blogs` WHERE blog_id <> 1 AND deleted = 0 ORDER BY blog_id LIMIT "
                                 . self::MAX_BLOGS)->fetchAll(PDO::FETCH_COLUMN);
            foreach ($blogs as $b) {
                $t = $p . (int) $b . '_options';
                try {
                    $r = $pdo->query("SELECT option_id, option_value FROM `$t` WHERE option_name = 'active_plugins' LIMIT 1")
                             ->fetch(PDO::FETCH_ASSOC);
                } catch (Throwable $e) { $unread++; continue; }
                if ($r) $rows[] = ['table' => $t, 'idcol' => 'option_id', 'valcol' => 'option_value',
                                   'id' => (int) $r['option_id'], 'value' => (string) $r['option_value'], 'form' => 'list',
                                   'where' => 'sub-site ' . (int) $b];
            }
        }
        return ['rows' => $rows, 'unread' => $unread];
    }

    /** Plugin folders named in one of those rows, read as text. */
    public static function pluginFolders(string $v): array
    {
        return preg_match_all('/s:\d+:"([^"\/]{1,120})\/[^"]{1,200}";/', $v, $m) ? array_values(array_unique($m[1])) : [];
    }

    /** @return array{folders:string[],unread:int} active plugin folders, anywhere on the install */
    private function activePlugins(PDO $pdo, array $cfg): array
    {
        $pr = self::pluginRows($pdo, $cfg);
        $out = [];
        foreach ($pr['rows'] as $r) $out = array_merge($out, self::pluginFolders($r['value']));
        return ['folders' => array_values(array_unique($out)), 'unread' => $pr['unread']];
    }

    private function recordLogins(string $root, array $logins, int $now): void
    {
        foreach ($logins as $uid => $list) {
            foreach ($list as $l) {
                if ($l['at'] <= 0 || $l['at'] > $now + 300) continue;
                Database::query('INSERT OR IGNORE INTO wp_admin_logins (install_path, user_id, ip, login_at, seen_at)
                                 VALUES (?, ?, ?, ?, ?)', [$root, (int) $uid, $l['ip'], $l['at'], $now]);
            }
        }
    }

    // ── Comparing ───────────────────────────────────────────────────────────

    private function compare(array $site, array $read, array $logins, bool $baseline, int $now, string $user): void
    {
        $root = (string) $site['install_path'];
        $old  = [];
        foreach (Database::fetchAll('SELECT * FROM wp_admin_state WHERE install_path = ?', [$root]) as $r) {
            $old[(int) $r['user_id']] = $r;
        }
        $lastOk = (int) ($site['last_ok_at'] ?? 0);

        if ($read['total'] > self::MAX_ADMINS) {
            $this->raise('high', 'too_many_admins', $root, $user, 0, '', 'count:' . $read['total'],
                sprintf('%d accounts on this site can manage users; only the first %d are watched.',
                        $read['total'], self::MAX_ADMINS),
                'A normal site has one to five. Review the list with the site owner.');
        }

        // An older backup restored: several administrators return to fingerprints
        // seen before, all at once. One alert for the site, not one per account.
        $restored = [];
        if (!$baseline) {
            foreach ($read['admins'] as $id => $a) {
                if (isset($old[$id]) && $old[$id]['fp'] !== self::fingerprint($a['hash'])
                    && (string) $old[$id]['prev_fp'] !== '' && $old[$id]['prev_fp'] === self::fingerprint($a['hash'])) {
                    $restored[] = $id;
                }
            }
            if (count($restored) >= 2) {
                $this->raise('high', 'site_restored', $root, $user, 0, '', 'restore:' . $now,
                    sprintf('%d administrators went back to passwords this site had before, in one check. '
                          . 'This is what restoring an older backup of the database looks like.', count($restored)),
                    'If nobody restored a backup, treat it as a change written directly to the database.',
                    array_map(function ($id) use ($root, $read) {
                        return ['install_path' => $root, 'user_id' => $id, 'login' => $read['admins'][$id]['login']];
                    }, $restored));
            } else {
                $restored = [];
            }
        }

        $patterns = [];
        foreach ($read['admins'] as $id => $a) {
            $fp  = self::fingerprint($a['hash']);
            $fmt = self::format($a['hash']);
            $o   = $old[$id] ?? null;
            $who = sprintf('Administrator "%s" (ID %d)', $a['login'], $id);
            $tgt = [['install_path' => $root, 'user_id' => $id, 'login' => $a['login']]];

            if ($fmt === 'md5' && ($baseline || !$o)) {
                $this->raise('critical', 'password_md5', $root, $user, $id, $a['login'], 'md5:' . $fp,
                    $who . ' has a bare MD5 password hash. WordPress never writes one: it was set directly in the '
                  . 'database, not through WordPress. Hosting tools and phpMyAdmin instructions also do this.',
                    'If nobody did this on purpose, lock the account.', $tgt);
            }
            $sig = self::patternSignals($a, $read['admins']);
            if ($sig) $patterns[$id] = $sig;

            if (!$o) {
                $this->upsertState($root, $a, $fp, $fmt, null, $now, $a['email']);
                if ($baseline) continue;
                // Rights given back by the operator (undo, "Give access back")
                // are not a new administrator.
                if (Database::fetchOne("SELECT 1 AS x FROM wp_admin_lockouts WHERE install_path = ? AND user_id = ?
                                          AND status IN ('undone', 'access_restored') AND COALESCE(undone_at, at) >= ? LIMIT 1",
                                       [$root, $id, $lastOk - 86400])) continue;
                $reg = strtotime($a['registered'] . ' UTC') ?: 0;
                // Registered before the last good check: it existed then, without the rights.
                $gained = $reg > 0 && $lastOk > 0 && $reg < $lastOk;
                $this->raise('high', $gained ? 'gained_rights' : 'new_admin', $root, $user, $id, $a['login'],
                    ($gained ? 'gain:' : 'new:') . $id . ':' . $a['roles'],
                    $gained ? sprintf('%s (%s) gained the right to manage users (%s).', $who, $a['email'] ?: 'no email', $a['roles'])
                            : sprintf('New %s (%s), roles %s.', lcfirst($who), $a['email'] ?: 'no email', $a['roles']),
                    'If nobody added this administrator, remove its rights.', $tgt);
                continue;
            }

            $passChanged  = $o['fp'] !== $fp;
            $emailChanged = strtolower((string) $o['email']) !== strtolower($a['email']);
            $pAt = $passChanged ? $now : (int) $o['pass_changed_at'];
            $eAt = $emailChanged ? $now : (int) $o['email_changed_at'];
            // Both within 24 hours is ONE critical alert, not a critical plus the
            // high or medium for the half that changed this round.
            $both = ($passChanged || $emailChanged) && $pAt > 0 && $eAt > 0
                 && $pAt > $now - self::BOTH_WINDOW && $eAt > $now - self::BOTH_WINDOW;

            if ($both) {
                $this->raise('critical', 'email_and_password', $root, $user, $id, $a['login'], 'both:' . $fp . ':' . strtolower($a['email']),
                    $who . ': both the email and the password changed within 24 hours'
                  . ($emailChanged ? sprintf(' (email now %s, was %s)', $a['email'] ?: '(none)', $o['email'] ?: '(none)') : '')
                  . ($passChanged && $fmt === 'md5' ? '; the password is now a bare MD5, which WordPress never writes' : '')
                  . '. Together these hand the account to whoever made the change.',
                    'If nobody did this on purpose, lock the account; the lock-out restores the last known email.', $tgt);
            } elseif ($emailChanged) {
                $this->raise('high', 'email_changed', $root, $user, $id, $a['login'], 'email:' . $id . ':' . strtolower($a['email']),
                    sprintf('%s email changed from %s to %s.', $who, $o['email'] ?: '(none)', $a['email'] ?: '(none)'),
                    'A changed email lets whoever changed it reset the password at will. '
                  . 'If nobody did this on purpose, lock the account; the lock-out restores the old email.', $tgt);
            }
            if (!$both && $passChanged && !in_array($id, $restored, true)) {
                if ($fmt === 'md5') {
                    $this->raise('critical', 'password_md5', $root, $user, $id, $a['login'], 'md5:' . $fp,
                        $who . ': password changed directly in the database, not through WordPress -- it is now a '
                      . 'bare MD5, which WordPress never writes. Hosting tools and phpMyAdmin instructions also do this.',
                        'If nobody did this on purpose, lock the account.', $tgt);
                } else {
                    $seen = $this->loginSince($root, $id, $lastOk, $logins);
                    $upgrade = self::strength($fmt) > self::strength((string) $o['fmt']);
                    // Information only when the login that upgraded it is visible.
                    // A login from an address this administrator has not used in
                    // 30 days is not a reason to believe it, so that stays medium.
                    // An MD5 upgraded at a visible login is the continuation of the
                    // critical MD5 alert already raised, not a second finding.
                    $afterMd5 = (string) $o['fmt'] === 'md5' && $seen !== 'none';
                    if ($upgrade && ($seen === 'known' || $seen === 'unchecked' || $afterMd5)) {
                        $this->raise('info', 'format_upgraded', $root, $user, $id, $a['login'], 'upg:' . $fp,
                            sprintf('%s: password hash upgraded from %s to %s at a login%s.', $who, $o['fmt'], $fmt,
                                    $seen === 'known' ? ' from a known address'
                                  : ($seen === 'new' ? ' from an address not seen for it in 30 days (see the MD5 alert)'
                                                     : '; login address could not be checked')),
                            $afterMd5 ? 'See the MD5 alert for this account.'
                                      : 'Nothing to do if the owner logged in: WordPress does this itself at login.', $tgt);
                    } else {
                        $this->raise('medium', 'password_changed', $root, $user, $id, $a['login'], 'pw:' . $fp,
                            sprintf('%s: password changed (%s format, was %s). This is what a normal password change '
                                  . 'looks like, and also what a change written with the database password looks like.%s',
                                    $who, $fmt, $o['fmt'], $seen === 'unchecked' ? ' Login address could not be checked.' : ''),
                            'Ask the owner whether they changed it. If not, lock the account.', $tgt);
                    }
                }
            }
            $this->upsertState($root, $a, $fp, $fmt, $o, $now, $emailChanged ? (string) $o['email'] : null,
                               $passChanged ? $now : null, $emailChanged ? $now : null);
        }

        // No longer able to manage users (removed, demoted, locked out): forgotten,
        // not alerted. If the account comes back it is reported as gaining rights.
        $gone = array_diff(array_keys($old), array_keys($read['admins']));
        foreach ($gone as $id) {
            Database::query('DELETE FROM wp_admin_state WHERE install_path = ? AND user_id = ?', [$root, $id]);
        }

        if ($patterns) {
            $lines = []; $tg = [];
            foreach ($patterns as $id => $sig) {
                $lines[] = sprintf('"%s" (ID %d): %s', $read['admins'][$id]['login'], $id, implode('; ', $sig));
                $tg[] = ['install_path' => $root, 'user_id' => $id, 'login' => $read['admins'][$id]['login']];
            }
            $this->raise('high', 'attacker_pattern', $root, $user, 0, '', 'pat:' . md5(implode(',', array_keys($patterns))),
                sprintf('%d administrator(s) match patterns seen on attacker-created accounts: %s%s',
                        count($lines), implode(' | ', array_slice($lines, 0, 20)),
                        count($lines) > 20 ? ' | and ' . (count($lines) - 20) . ' more' : ''),
                'Real accounts can match one of these. Confirm with the site owner, then remove the rights of the ones nobody knows.',
                $tg);
        }
    }

    /**
     * SERV-66: shapes of attacker-created administrators on the December 2026
     * server -- 22,148 accounts in 101 databases. Two weak signs, or one
     * conclusive one, make a match.
     */
    public static function patternSignals(array $a, array $all): array
    {
        $s = []; $strong = false;
        $login = $a['login']; $reg = $a['registered'];
        if (preg_match('/^[a-z]{3,12}_[a-z]{3,12}[0-9]{2,4}$/', $login)) $s[] = 'generated name_name#### login';
        if (preg_match('/ 00:00:00$/', $reg)) $s[] = 'registered at exactly 00:00:00';
        if (strncmp($reg, '1970-', 5) === 0) { $s[] = 'registered in 1970'; $strong = true; }
        if ($a['email'] === '') $s[] = 'no email address';
        if (preg_match('/^(?:wp2|w2s|wp_admin)_[0-9a-f]{6,12}$/i', $login)) { $s[] = 'shell tool\'s generated login'; $strong = true; }
        // Backdated: registered before an account with a lower ID.
        foreach ($all as $o) {
            if ($o['id'] < $a['id'] && $o['registered'] > $reg && $reg !== '' && strncmp($o['registered'], '0000', 4) !== 0) {
                $s[] = 'registered earlier than lower-numbered account ' . $o['id']; break;
            }
        }
        return ($strong || count($s) >= 2) ? $s : [];
    }

    /**
     * Was a login visible for this administrator since the last check, and
     * from where? 'known' = from an address it used in the last 30 days;
     * 'new' = from one it did not; 'unchecked' = the address could not be
     * judged (first 7 days, no address, a proxy or CDN); 'none' = no login seen.
     */
    private function loginSince(string $root, int $id, int $since, array $logins): string
    {
        $result = 'none';
        foreach ($logins[$id] ?? [] as $l) {
            if ($l['at'] < $since - 60) continue;
            $r = $this->judgeAddress($root, $id, $l['ip'], $l['at']);
            if ($r === 'new') return 'new';
            if ($r === 'unchecked' || $result === 'none') $result = $r;
        }
        return $result;
    }

    /** @return string known|new|unchecked */
    public function judgeAddress(string $root, int $id, string $ip, int $at): string
    {
        if ($ip === '' || ProxyRanges::isProxy($ip)) return 'unchecked';
        $base = (int) (Database::fetchOne('SELECT baseline_at FROM wp_admin_sites WHERE install_path = ?', [$root])['baseline_at'] ?? 0);
        if ($base === 0 || $at - $base < self::LEARN_DAYS * 86400) return 'unchecked';
        $seen = Database::fetchOne('SELECT 1 AS x FROM wp_admin_logins WHERE install_path = ? AND user_id = ? AND ip = ?
                                      AND login_at < ? AND login_at >= ? LIMIT 1',
                                   [$root, $id, $ip, $at, $at - self::ADDR_DAYS * 86400]);
        return $seen ? 'known' : 'new';
    }

    private function upsertState(string $root, array $a, string $fp, string $fmt, ?array $o, int $now,
                                 ?string $prevEmail, ?int $passAt = null, ?int $emailAt = null): void
    {
        if (!$o) {
            Database::query('INSERT OR REPLACE INTO wp_admin_state (install_path, user_id, login, email, roles, fp, fmt,
                               prev_fp, prev_email, first_seen, last_seen, pass_changed_at, email_changed_at, registered)
                             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, NULL, NULL, ?)',
                            [$root, $a['id'], $a['login'], $a['email'], $a['roles'], $fp, $fmt, $prevEmail, $now, $now,
                             (string) ($a['registered'] ?? '')]);
            return;
        }
        Database::query('UPDATE wp_admin_state SET login = ?, email = ?, roles = ?, fp = ?, fmt = ?,
                           prev_fp = CASE WHEN fp <> ? THEN fp ELSE prev_fp END,
                           prev_email = COALESCE(?, prev_email), last_seen = ?,
                           pass_changed_at = COALESCE(?, pass_changed_at),
                           email_changed_at = COALESCE(?, email_changed_at), registered = ?
                         WHERE install_path = ? AND user_id = ?',
                        [$a['login'], $a['email'], $a['roles'], $fp, $fmt, $fp, $prevEmail, $now,
                         $passAt, $emailAt, (string) ($a['registered'] ?? ''), $root, $a['id']]);
    }

    /**
     * The same hash on administrators of two or more sites. A salted hash is
     * unique: identical ones were copied. One alert per group, naming every site.
     *
     * A cloned site (SERV-177) -- the same user row (ID, login, email,
     * user_registered) and the same first post date on every site, a normal
     * salted hash, never seen to change -- is low: prod raised 20 alerts, 12
     * critical, for staging and client copies, each with lock advice. It is
     * still critical when any of that differs, when a hash is MD5 (written
     * into the database, not by WordPress), or when a hash was seen to change
     * into the shared value: the 13 Dec stolen-database-password pattern.
     * Copies inside one hosting account with the same login and email, and
     * no clone evidence, stay high.
     */
    public function sharedHashes(): void
    {
        $groups = Database::fetchAll('SELECT fp, COUNT(DISTINCT install_path) AS n FROM wp_admin_state
                                       WHERE fmt <> \'empty\' GROUP BY fp HAVING n >= 2 LIMIT 200');
        foreach ($groups as $g) {
            $rows = Database::fetchAll('SELECT s.install_path, s.user_id, s.login, s.email, s.registered, s.fmt,
                                               s.pass_changed_at, w.cpanel_user, w.first_post
                                          FROM wp_admin_state s JOIN wp_admin_sites w ON w.install_path = s.install_path
                                         WHERE s.fp = ? ORDER BY s.install_path LIMIT 100', [$g['fp']]);
            $accounts = array_unique(array_column($rows, 'cpanel_user'));
            $ids = array_unique(array_map(function ($r) { return strtolower($r['login'] . '|' . $r['email']); }, $rows));
            $copy = count($accounts) === 1 && count($ids) === 1;
            $clone = self::isClone($rows);
            $names = array_map(function ($r) { return $r['install_path'] . ' ("' . $r['login'] . '")'; }, $rows);
            $tg = array_map(function ($r) {
                return ['install_path' => $r['install_path'], 'user_id' => (int) $r['user_id'], 'login' => $r['login']];
            }, $rows);
            $dedupe = 'shared:' . $g['fp'] . ':' . count($rows);
            if ($clone) {
                $what = sprintf('The same password hash is set for administrators on %d sites that are copies of one '
                              . 'site (same administrator account, registration time and first post): %s.',
                                (int) $g['n'], implode(', ', $names));
                $advice = 'A cloned site carries its password with it. Change the password on one copy so a '
                        . 'leak of one does not open the other.';
                // An alert raised before the clone evidence was recorded: the same group, corrected in place.
                Database::query("UPDATE wp_admin_alerts SET severity = 'low', what = ?, advice = ?, targets = '[]'
                                  WHERE dedupe = ? AND kind = 'shared_hash' AND status = 'open' AND severity <> 'low'",
                                [$what, $advice, $rows[0]['install_path'] . '|shared_hash|' . $dedupe]);
                $this->raise('low', 'shared_hash', (string) $rows[0]['install_path'], (string) $rows[0]['cpanel_user'],
                             0, '', $dedupe, $what, $advice, []);
                continue;
            }
            $this->raise($copy ? 'high' : 'critical', 'shared_hash', (string) $rows[0]['install_path'],
                (string) $rows[0]['cpanel_user'], 0, '', $dedupe,
                sprintf('The same password hash is set for administrators on %d sites%s: %s.',
                        (int) $g['n'], $copy ? ', all in one hosting account with the same login and email' : '',
                        implode(', ', $names)),
                $copy ? 'Usually a staging or copied site. If it is not, lock the accounts.'
                      : 'A salted hash is never the same twice by chance: it was copied directly in the database. '
                      . 'If nobody did this on purpose, lock the accounts.', $tg);
        }
    }

    /** Every site a copy of one: same user row and first post, normal hash, never changed. */
    private static function isClone(array $rows): bool
    {
        if (count($rows) < 2) { return false; }
        $sig = function ($r) {
            return implode('|', [(int) $r['user_id'], strtolower((string) $r['login']), strtolower((string) $r['email']),
                                 (string) $r['registered'], (string) $r['first_post']]);
        };
        $first = $sig($rows[0]);
        foreach ($rows as $r) {
            if ((string) $r['registered'] === '' || strpos((string) $r['registered'], '0000') === 0) { return false; }
            if ((string) $r['first_post'] === '') { return false; }
            if (in_array((string) $r['fmt'], ['md5', 'other', 'empty'], true) || $r['pass_changed_at'] !== null) { return false; }
            if ($sig($r) !== $first) { return false; }
        }
        return true;
    }

    // ── File managers ───────────────────────────────────────────────────────

    /**
     * A file manager plugin installed or activated within 60 minutes after a
     * login from a new address, or after a critical alert on the site, is the
     * last step of the intrusion this was written for. The plugin itself is
     * not malware and is never moved.
     *
     * Metadata first: the plugin folder list is read again only when
     * wp-content/plugins changed, so the common round costs one stat per site.
     */
    private function fileManagers(string $root, array $active, bool $baseline, int $now, string $user): void
    {
        $dir = rtrim($root, '/') . '/wp-content/plugins';
        $st  = json_decode((string) (Database::fetchOne('SELECT fm_state FROM wp_admin_sites WHERE install_path = ?',
                                                        [$root])['fm_state'] ?? ''), true);
        $st  = is_array($st) ? $st : ['mtime' => 0, 'items' => []];
        $mt  = is_dir($dir) ? (int) @filemtime($dir) : 0;
        $items = $st['items'] ?? [];
        if ($mt !== (int) ($st['mtime'] ?? 0)) {
            $found = self::findFileManagers($dir);
            $next = [];
            foreach ($found as $folder => $name) {
                $next[$folder] = $items[$folder] ?? ['name' => $name, 'seen' => $now,
                    'installed' => min($now, (int) @filemtime($dir . '/' . $folder) ?: $now), 'active' => false, 'new' => !$baseline];
            }
            $items = $next;
        }
        foreach ($items as $folder => &$it) {
            $isActive = in_array($folder, $active, true);
            $event = null;
            if (!empty($it['new'])) { $event = ['installed', (int) $it['installed']]; $it['new'] = false; }
            if ($isActive && empty($it['active']) && !$baseline) {
                $event = ['activated', $now];
            }
            $it['active'] = $isActive;
            if ($event) $this->fileManagerEvent($root, $user, $folder, (string) $it['name'], $event[0], $event[1]);
        }
        unset($it);
        Database::query('UPDATE wp_admin_sites SET fm_state = ? WHERE install_path = ?',
                        [json_encode(['mtime' => $mt, 'items' => $items]), $root]);
    }

    /** @return array<string,string> folder => plugin name */
    public static function findFileManagers(string $dir): array
    {
        $out = [];
        $ents = @scandir($dir);
        if (!is_array($ents)) return $out;
        $n = 0;
        foreach ($ents as $e) {
            if ($e === '.' || $e === '..' || !is_dir("$dir/$e") || is_link("$dir/$e")) continue;
            if (++$n > self::MAX_PLUGIN_DIRS) break;
            if (in_array(strtolower($e), self::FM_FOLDERS, true)) { $out[$e] = $e; continue; }
            // A renamed folder: the plugin header still says what it is. Top-level
            // PHP files only, 8 KB each, at most six -- WordPress reads no further.
            $files = @glob("$dir/$e/*.php") ?: [];
            foreach (array_slice($files, 0, 6) as $f) {
                $head = (string) AccountRead::contents($f, 8192);
                if (preg_match(self::FM_HEADER_RE, $head, $m)) {
                    $out[$e] = preg_match('/Plugin Name:\s*(.{1,80})/i', $head, $nm) ? trim($nm[1]) : $e;
                    break;
                }
            }
        }
        return $out;
    }

    private function fileManagerEvent(string $root, string $user, string $folder, string $name, string $what, int $at): void
    {
        $why = [];
        $unchecked = false;
        $who = [];   // administrators who logged in within the window: the lock-out targets
        $logins = Database::fetchAll('SELECT user_id, ip, login_at FROM wp_admin_logins WHERE install_path = ?
                                        AND login_at >= ? AND login_at <= ? ORDER BY login_at LIMIT 50',
                                     [$root, $at - self::FM_WINDOW, $at + self::INTERVAL]);
        foreach ($logins as $l) {
            $j = $this->judgeAddress($root, (int) $l['user_id'], (string) $l['ip'], (int) $l['login_at']);
            $who[(int) $l['user_id']] = ($who[(int) $l['user_id']] ?? false) || $j === 'new';
            if ($j === 'new') { $why[] = sprintf('administrator ID %d logged in from %s, an address not seen for it in 30 days, at %s',
                                                 $l['user_id'], $l['ip'], gmdate('Y-m-d H:i', (int) $l['login_at']) . ' UTC'); }
            if ($j === 'unchecked') $unchecked = true;
        }
        $crit = Database::fetchOne("SELECT kind, login FROM wp_admin_alerts WHERE install_path = ? AND severity = 'critical'
                                      AND kind <> 'file_manager' AND at >= ? AND at <= ? LIMIT 1",
                                   [$root, $at - self::FM_WINDOW, $at + self::INTERVAL]);
        if ($crit) $why[] = 'a critical administrator alert (' . $crit['kind'] . ') was raised on this site shortly before';
        $sev = $why ? 'critical' : 'info';
        $txt = sprintf('File manager plugin "%s" (folder %s) was %s.', $name, $folder, $what);
        if ($why) $txt .= ' Within 60 minutes before: ' . implode('; ', $why) . '.';
        elseif ($unchecked) $txt .= ' Login address could not be checked.';
        $this->raise($sev, 'file_manager', $root, $user, 0, '', 'fm:' . $folder . ':' . $what . ':' . $at, $txt,
            $sev === 'critical'
                ? 'This is how the control panel was uploaded in the intrusion this alert was written for. '
                . 'Lock the administrator account and deactivate the plugin; the plugin itself is not malware and is not moved.'
                : 'If the site owner did not install it, deactivate it.',
            $this->fmTargets($root, $who), $folder);
    }

    /** Those who logged in from a new address; failing that, all who logged in. */
    private function fmTargets(string $root, array $who): array
    {
        $ids = array_keys(array_filter($who)) ?: array_keys($who);
        $out = [];
        foreach (array_slice($ids, 0, 50) as $id) {
            $r = Database::fetchOne('SELECT login FROM wp_admin_state WHERE install_path = ? AND user_id = ?', [$root, $id]);
            if ($r) $out[] = ['install_path' => $root, 'user_id' => $id, 'login' => (string) $r['login']];
        }
        return $out;
    }

    // ── Sites gone ──────────────────────────────────────────────────────────

    private function markMissing(array $roots): void
    {
        $now = $this->now();
        $live = array_flip($roots);
        foreach (Database::fetchAll('SELECT install_path, missing_since FROM wp_admin_sites') as $s) {
            if (isset($live[$s['install_path']])) continue;
            if (is_dir($s['install_path']) && is_file($s['install_path'] . '/wp-config.php')) continue;
            if (empty($s['missing_since'])) {
                Database::query("UPDATE wp_admin_sites SET missing_since = ?, status = 'missing' WHERE install_path = ?",
                                [$now, $s['install_path']]);
            } elseif ($now - (int) $s['missing_since'] > self::DROP_DAYS * 86400) {
                foreach (['wp_admin_state', 'wp_admin_logins', 'wp_admin_sites'] as $t) {
                    Database::query("DELETE FROM $t WHERE install_path = ?", [$s['install_path']]);
                }
            }
        }
    }

    // ── Alerts ──────────────────────────────────────────────────────────────

    /**
     * One alert per account and change: the dedupe key holds the change (the
     * new fingerprint, the new email), so a second round sees the same change
     * and raises nothing. Alerts of one kind within an hour share a group,
     * which the panel and the email show as one alert with a list.
     */
    private function raise(string $sev, string $kind, string $root, string $user, int $uid, string $login,
                           string $dedupe, string $what, string $advice, array $targets = [], ?string $plugin = null): void
    {
        $key = $root . '|' . $kind . '|' . $dedupe;
        if (Database::fetchOne('SELECT 1 AS x FROM wp_admin_alerts WHERE dedupe = ?', [$key])) return;
        $now = $this->now();
        $g = Database::fetchOne("SELECT group_key FROM wp_admin_alerts WHERE kind = ? AND severity = ? AND at >= ?
                                   AND status = 'open' ORDER BY id LIMIT 1", [$kind, $sev, $now - self::GROUP_SECONDS]);
        $group = $g ? (string) $g['group_key'] : $kind . ':' . $sev . ':' . $now;
        Database::insert('wp_admin_alerts', [
            'at' => $now, 'severity' => $sev, 'kind' => $kind, 'install_path' => $root, 'cpanel_user' => $user,
            'user_id' => $uid, 'login' => $login, 'what' => $what, 'advice' => $advice, 'dedupe' => $key,
            'group_key' => $group, 'targets' => json_encode($targets), 'plugin' => $plugin, 'status' => 'open',
        ]);
        $this->raised[] = ['severity' => $sev, 'kind' => $kind, 'install_path' => $root, 'user_id' => $uid, 'what' => $what];
    }

    /** Raised by the lock-out recheck; public so AdminLockout uses the same store. */
    public function raiseExternal(string $sev, string $kind, string $root, string $user, int $uid, string $login,
                                  string $dedupe, string $what, string $advice, array $targets = []): void
    {
        $this->raise($sev, $kind, $root, $user, $uid, $login, $dedupe, $what, $advice, $targets);
    }

    /**
     * Email critical and high alerts, one message per group. A group whose
     * first message has gone gets one more, its summary, once its hour is up:
     * at most two emails for an attack across a hundred sites.
     */
    public function notify(): array
    {
        $rows = Database::fetchAll("SELECT * FROM wp_admin_alerts WHERE notified_at IS NULL
                                      AND severity IN ('critical','high') ORDER BY id LIMIT 2000");
        if (!$rows) return ['sent' => 0];
        $now = $this->now();
        $by = [];
        foreach ($rows as $r) $by[$r['group_key']][] = $r;
        $sent = 0;
        foreach ($by as $gk => $list) {
            $prior = Database::fetchOne('SELECT MIN(at) AS first, COUNT(notified_at) AS done FROM wp_admin_alerts WHERE group_key = ?', [$gk]);
            if ((int) $prior['done'] > 0 && $now - (int) $prior['first'] < self::GROUP_SECONDS) continue; // summary later
            $sev = $list[0]['severity'];
            $sites = array_unique(array_column($list, 'install_path'));
            $subject = sprintf('[ServerScrub] %s: %s administrator alert on %d site(s)', gethostname() ?: 'server', $sev, count($sites));
            $body = "WordPress administrator watch\n\n";
            foreach (array_slice($list, 0, 200) as $r) {
                $body .= '- ' . $r['install_path'] . ': ' . $r['what'] . "\n  " . $r['advice'] . "\n";
            }
            $body .= "\nNothing has been changed. Review and lock accounts from the ServerScrub panel, WP Database page.\n";
            $ok = self::mail($subject, $body);
            $ids = implode(',', array_map('intval', array_column($list, 'id')));
            Database::query("UPDATE wp_admin_alerts SET notified_at = ? WHERE id IN ($ids)", [$ok ? $now : -$now]);
            $sent += $ok ? 1 : 0;
        }
        return ['sent' => $sent];
    }

    private static function mail(string $subject, string $body): bool
    {
        $rc = PreventReport::recipient();
        if ($rc['to'] === null) { Database::setSetting('admin_watch_mail_error', $rc['error']); return false; }
        $bin = getenv('SG_SENDMAIL') ?: '/usr/sbin/sendmail';
        if (!is_file($bin) || !is_executable($bin)) { Database::setSetting('admin_watch_mail_error', 'no mail transfer agent at ' . $bin); return false; }
        $host = preg_replace('/[^A-Za-z0-9.-]/', '', (string) (gethostname() ?: 'localhost'));
        $msg = 'To: ' . $rc['to'] . "\nFrom: ServerScrub <root@$host>\nSubject: " . str_replace(["\r", "\n"], ' ', $subject)
             . "\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n" . $body;
        $p = @proc_open([$bin, '-t', '-i'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) return false;
        fwrite($pipes[0], $msg); fclose($pipes[0]);
        stream_get_contents($pipes[1]); stream_get_contents($pipes[2]); fclose($pipes[1]); fclose($pipes[2]);
        $ok = proc_close($p) === 0;
        Database::setSetting('admin_watch_mail_error', $ok ? '' : 'sendmail failed');
        return $ok;
    }

    /** Records and addresses 90 days; lock-out backups 30 (AdminLockout::prune). */
    private function prune(): void
    {
        $cut = $this->now() - self::KEEP_DAYS * 86400;
        Database::query('DELETE FROM wp_admin_logins WHERE login_at < ?', [$cut]);
        Database::query('DELETE FROM wp_admin_alerts WHERE at < ?', [$cut]);
    }

    // ── For the panel ───────────────────────────────────────────────────────

    public static function status(): array
    {
        $sites = Database::fetchAll("SELECT install_path, cpanel_user, status, last_ok_at, last_try_at, last_error,
                                            admin_count, missing_since FROM wp_admin_sites ORDER BY
                                            CASE status WHEN 'unchecked' THEN 0 WHEN 'new' THEN 1 ELSE 2 END, install_path LIMIT 1000");
        $summary = json_decode((string) Database::setting('admin_watch_round_summary', '{}'), true) ?: [];
        return [
            'enabled'   => Database::setting('admin_watch', '1') === '1',
            'started'   => (int) Database::setting('admin_watch_round_started', '0'),
            'finished'  => (int) Database::setting('admin_watch_round_finished', '0'),
            'complete'  => Database::setting('admin_watch_round_complete', '1') === '1',
            'summary'   => $summary,
            'mail_error'=> (string) Database::setting('admin_watch_mail_error', ''),
            'error'     => (string) Database::setting('admin_watch_error', ''),
            'unchecked' => count(array_filter($sites, function ($s) { return $s['status'] === 'unchecked'; })),
            'sites'     => $sites,
        ];
    }

    public static function alerts(int $limit = 300): array
    {
        $rows = Database::fetchAll("SELECT id, at, severity, kind, install_path, cpanel_user, user_id, login, what, advice,
                                           group_key, targets, plugin, status FROM wp_admin_alerts WHERE status = 'open'
                                     ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                                              at DESC LIMIT " . max(1, min(1000, $limit)));
        foreach ($rows as &$r) { $r['targets'] = json_decode((string) $r['targets'], true) ?: []; }
        unset($r);
        return $rows;
    }

    public static function dismiss(int $id): bool
    {
        Database::query("UPDATE wp_admin_alerts SET status = 'dismissed' WHERE id = ?", [$id]);
        return true;
    }
}
