<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * Brute-force detection.
 *
 * The dashboard has charted a "Brute Force" series since it was written, and
 * it queries security_events for type='brute_force'. Nothing has ever written
 * one, so the line sat flat at zero on servers that were certainly being
 * hammered. `rate_limit_ssh` was seeded as a setting and read by nothing at
 * all. This is the detector both of those were waiting for.
 *
 * It reads authentication logs, groups failures by source address, and acts
 * when one crosses a threshold inside a window. Reading is incremental, with
 * the same offset handling the WAF ingester uses: an auth log on a server
 * under attack grows quickly, and re-reading it from the top every few minutes
 * is how a detector becomes the load problem it was meant to report on.
 *
 * cPanel ships cPHulk, which does something similar for cPanel's own services.
 * This is deliberately not a replacement: it covers SSH, mail and FTP in one
 * place alongside everything else this product reports, and it feeds the
 * firewall that is already here.
 */

require_once __DIR__ . '/ExternalDefence.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/FirewallEngine.php';
require_once __DIR__ . '/HttpFlood.php';
require_once __DIR__ . '/SignInLimit.php';

class BruteForce
{
    /** Prefix of block_error for an address that is protected, not failed. */
    const NEVER_PREFIX  = 'Never blocked: ';
    /** Prefix of block_error for an address held back by the hourly cap. */
    const REPORT_PREFIX = 'Report only: ';

    /** @var string test seam: a directory standing in for / when looking for panels */
    public static $panelRoot = '';
    /** @var string[]|null test seam: this server's own addresses */
    public static $serverIps = null;
    /** @var bool|null test seam: standalone install (our own panel sign-in) */
    public static $standalone = null;
    /** @var string[]|null test seam: read only these sources (a test box has real logs) */
    public static $onlySources = null;

    /**
     * Where authentication failures are logged, and how to recognise one.
     *
     * Each source is tried in order and the first readable path wins. The
     * patterns capture the source address; the username, where the format
     * offers one, is useful for telling a targeted attack from a spray.
     */
    public static function sources(): array
    {
        // Shakaal 64: a file syslog fills (secure, auth.log, maillog, mail.log,
        // messages, syslog) is never read here -- every account can write to
        // it with logger. LogTrust::file() refuses them; those daemons are read
        // from the journal instead, on fields an account cannot set (_UID,
        // _SYSTEMD_UNIT, _COMM).
        //
        // Shakaal 66/67: every pattern is anchored at the start of the daemon's
        // message (after LINE_PREFIX is taken off a file line) and takes the
        // address from the field the daemon writes itself, before any text a
        // client chose: Exim's [ip] after the HELO, pure-ftpd's "(?@ip)" lead,
        // proFTPD's "(name[ip])", Postfix's "name[ip]". Where the client's text
        // comes first (sshd's user, Dovecot's user=<>, vsftpd's [user]) the
        // address is the daemon's fixed tail: "from IP port N" at the end of
        // the line, the last "rip=IP, lip=", the last quoted Client "IP".
        $ip = '(?P<ip>[0-9a-fA-F:.]+)';
        return [
            'ssh' => [
                'label' => 'SSH',
                'paths' => ['/var/log/secure', '/var/log/auth.log'],
                // sshd logs as root (privilege separation forwards the child's lines).
                // Debian's ssh.service and any unit: _COMM plus uid 0 decide.
                'journal' => ['match' => ['_COMM=sshd', '_COMM=sshd-session'], 'uid' => '0'],
                'patterns' => [
                    // Failed password for [invalid user] NAME from IP port N ssh2
                    '/^Failed password for (?:invalid user )?(?P<user>.+?) from ' . $ip . '(?: port \d+)?(?: ssh2)?\s*$/',
                    // Invalid user NAME from IP port N
                    '/^Invalid user (?P<user>.*?) from ' . $ip . '(?: port \d+)?(?: \[preauth\])?\s*$/',
                    // Connection closed by authenticating user NAME IP port N [preauth]
                    '/^Connection closed by authenticating user (?P<user>.+?) ' . $ip . '(?: port \d+)?(?: \[preauth\])?\s*$/',
                ],
            ],
            'cpanel' => [
                'label' => 'cPanel / WHM',
                // Written by cpsrvd itself, not syslog. The address leads the line;
                // FAILED LOGIN must follow the quoted request, not sit inside it.
                'paths' => ['/usr/local/cpanel/logs/login_log'],
                'patterns' => [
                    // IP - USER [date] "..." FAILED LOGIN service
                    '/^' . $ip . '\s+-\s+(?P<user>\S+)\s+\[[^\]]*\]\s+"(?:[^"\\\\]|\\\\.)*"\s+FAILED LOGIN\b/i',
                ],
            ],
            'mail' => [
                'label' => 'Mail (Exim / Dovecot)',
                // exim_mainlog is Exim's own file; maillog / mail.log are syslog (SERV-121).
                'paths' => ['/var/log/exim_mainlog', '/var/log/maillog', '/var/log/mail.log'],
                'journal' => ['units' => ['dovecot.service', 'postfix.service', 'exim.service', 'exim4.service']],
                'patterns' => [
                    // postfix: warning: unknown[IP]: SASL LOGIN authentication failed
                    '/^warning: [\w.-]+\[' . $ip . '\]: SASL [\w-]+ authentication failed\b/i',
                    // dovecot_login authenticator failed for [H=][name ][(helo) ][IP]:port
                    // [I=[lip]:port]: 535 -- the helo may be "[1.2.3.4]" itself, so the
                    // address is the bracket after it. A helo holding a space or a
                    // bracket does not match at all.
                    '/^[\w-]+ authenticator failed for (?:H=)?(?:[\w.-]+ )?(?:\([^\s()]*\) )?\[' . $ip . '\](?::\d+)?(?: I=\[[0-9a-fA-F:.]+\](?::\d+)?)?: 535\b/i',
                    // dovecot: imap-login: Disconnected (auth failed, ...): user=<x>, ...,
                    // rip=IP, lip=... -- "auth failed" in the daemon's lead, before any
                    // field. The field list is read by dovecotRip() (SERV-174), not
                    // by a regex: user=<> comes first and holds anything, ">" too.
                    '/^[\w-]+-login: [^<=]*\(auth failed\b[^<=]*: (?P<dovecot>user=<.*)$/i',
                ],
            ],
            'ftp' => [
                'label' => 'FTP',
                // Narrowed to the FTP server found: see ftpServer() (SERV-122). Its own
                // log file when it writes one; otherwise the journal for its unit.
                'paths' => ['/var/log/messages', '/var/log/syslog'],
                // Shakaal 68: Debian ships pure-ftpd as pure-ftpd-mysql / -postgresql /
                // -ldap units. By unit, not uid 0: vsftpd may log from its
                // unprivileged session process. An account's uid is refused anyway.
                'journal' => ['units' => ['pure-ftpd.service', 'pure-ftpd-mysql.service', 'pure-ftpd-postgresql.service',
                                          'pure-ftpd-ldap.service', 'vsftpd.service', 'proftpd.service']],
                'patterns' => [
                    // pure-ftpd: (?@IP) [WARNING] Authentication failed for user [x] -- "?" is
                    // the account before login; the line ends with the user's bracket
                    '/^\(\?@' . $ip . '\) \[WARNING\] Authentication failed for user \[.*\]\s*$/i',
                    // vsftpd: [pid n] [user] FAIL LOGIN: Client "::ffff:IP" -- the user
                    // bracket holds no "]", so it cannot reach into a later field
                    '/^(?:\[pid \d+\] )?\[(?P<user>[^\]]*)\] FAIL LOGIN: Client "(?:::ffff:)?' . $ip . '"\s*$/',
                    // proFTPD: host (name[IP]) - USER x (Login failed): Incorrect password
                    //          host (name[IP]): USER x: no such user found from name [IP] to ...
                    '/^\S+ \([\w.:-]*\[' . $ip . '\]\)(?: -|:) USER (?P<user>.+?)'
                        . '(?:: no such user found from \S* ?\[[0-9a-fA-F:.]+\] to \S+'
                        . '| \(Login failed\): (?:Incorrect password\.?|Invalid shell: \'[^\']*\'|User in \S+ denied by \S+(?: \S+)?))\s*$/i',
                ],
            ],
        ] + self::panelSources();
    }

    /**
     * Control panels other than cPanel, read when they are installed.
     *
     * On a plain-Linux server nothing watched panel sign-ins at all: cPanel
     * has cPHulk and login_log, and the same server without cPanel had our own
     * panel slowing guesses down and nothing ever blocking them, and Webmin on
     * port 10000 taking guesses for ever.
     *
     * Each pattern is taken from the panel's own source, not guessed:
     *   Webmin   miniserv-lib.pl -- a failed session login re-serves the form
     *            and logs the original "POST /session_login.cgi" with 401;
     *            merely opening the form is a GET, so it is not counted. After
     *            five failures Webmin holds the host for 60 s itself and every
     *            further POST is a 403 -- still a guess, and on a test server
     *            26 of 30 guesses were those, so they count too.
     *   Hestia / Vesta  bin/v-log-user-login, v-check-user-password:
     *            "$date $time $user $ip failed to login".
     *   ISPConfig 3.1+  /var/log/ispconfig/auth.log:
     *            "Failed login for user 'x' from IP at ...".
     *   phpMyAdmin  AuthLog to syslog: "user denied: x (mysql-denied) from IP".
     *
     * 'shape' is what any line of that log looks like, attempt or not. A log
     * that keeps growing and stops matching it has changed format, and that is
     * reported as "not watched" -- never as "no attacks".
     *
     * 'unsupported' panels are listed when found, with the reason, and never
     * read: a guessed pattern that matches nothing looks exactly like safety.
     */
    public static function panelSources(): array
    {
        $r   = self::$panelRoot;
        $wm  = self::webminConf();
        $log = (string) ($wm['logfile'] ?? '');
        $syslog = '/^(?:[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\s/';
        return [
            'webmin' => [
                'label'    => 'Webmin / Virtualmin',
                'panel'    => true,
                'detect'   => [$r . '/etc/webmin/miniserv.conf'],
                'paths'    => array_values(array_unique(array_filter([
                    $log !== '' ? $r . $log : '', $r . '/var/webmin/miniserv.log']))),
                'patterns' => [
                    '/^(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[[^\]]*\] "POST \/session_login\.cgi[^"]*" 40[13] /',
                ],
                'shape'    => '/^\S+ \S+ \S+ \[[^\]]+\] "/',
            ],
            'hestia' => [
                'label'    => 'HestiaCP',
                'panel'    => true,
                'detect'   => [$r . '/usr/local/hestia/bin'],
                'paths'    => [$r . '/usr/local/hestia/log/auth.log', $r . '/var/log/hestia/auth.log'],
                'patterns' => ['/^\S+ \S+ (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+) failed to login/'],
                'shape'    => '/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+ \S+ /',
            ],
            'vesta' => [
                'label'    => 'VestaCP',
                'panel'    => true,
                'detect'   => [$r . '/usr/local/vesta/bin'],
                'paths'    => [$r . '/usr/local/vesta/log/auth.log'],
                'patterns' => ['/^\S+ \S+ (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+) failed to login/'],
                'shape'    => '/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+ \S+ /',
            ],
            'ispconfig' => [
                'label'    => 'ISPConfig',
                'panel'    => true,
                'detect'   => [$r . '/usr/local/ispconfig/interface'],
                'paths'    => [$r . '/var/log/ispconfig/auth.log'],
                // Failed login for user 'NAME' from IP at DATE -- the name is the
                // client's, so the address is the fixed tail after it.
                'patterns' => ["/^Failed login for user '(?P<user>.*)' from (?P<ip>[0-9a-fA-F:.]+) at \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\s*$/i"],
                'shape'    => '/ for user .* from \S+/i',
            ],
            'phpmyadmin' => [
                'label'    => 'phpMyAdmin',
                'panel'    => true,
                'detect'   => [$r . '/usr/share/phpmyadmin', $r . '/usr/share/phpMyAdmin',
                               $r . '/etc/phpmyadmin', $r . '/var/www/html/phpmyadmin'],
                'paths'    => [$r . '/var/log/secure', $r . '/var/log/auth.log'],
                // syslog date, host, phpMyAdmin[pid]: user denied: NAME (x-denied) from IP --
                // the name is the client's, so the address is the line's fixed tail.
                'patterns' => ['/^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ phpMyAdmin(?:\[\d+\])?: user denied: (?P<user>.*) \((?:mysql|empty|root|allow)-denied\) from (?P<ip>[0-9a-fA-F:.]+)\s*$/i'],
                'shape'    => $syslog,
            ],
            'aapanel' => [
                'label'       => 'aaPanel',
                'panel'       => true,
                'detect'      => [$r . '/www/server/panel/BT-Panel', $r . '/www/server/panel/class'],
                'paths'       => [],
                'patterns'    => [],
                'unsupported' => 'aaPanel keeps failed sign-ins only in its own database, '
                               . 'not in a log; use its own login limits',
            ],
            'cyberpanel' => [
                'label'       => 'CyberPanel',
                'panel'       => true,
                'detect'      => [$r . '/usr/local/CyberCP'],
                'paths'       => [],
                'patterns'    => [],
                'unsupported' => 'CyberPanel does not log failed sign-ins in a form that can '
                               . 'be told apart from successful ones',
            ],
        ];
    }

    /**
     * The writer's own lead on a file line, taken off before the patterns see
     * the daemon's message: proFTPD's log, Exim's mainlog (date, pid, message
     * id), syslog (date, host, tag[pid]:), vsftpd's log, Exim through syslog
     * ("[pid] "). A journal MESSAGE has none of these.
     */
    public const LINE_PREFIX = '/^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ \S+ proftpd\[\d+\] '
        . '|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: [+-]\d{4})?(?: \[\d+\])?(?: \w{6}-\w{6,11}-\w{2,4})? '
        . '|(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*) \S+ [\w.\/-]+(?:\[\d+\])?: '
        . '|[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4} '
        . '|\[\d+\] )/';

    /**
     * Webmin's miniserv.conf, which says where its log is and whether it logs.
     * Bounded: the file is a few hundred bytes, and anything past 64 KB is not
     * a Webmin config.
     */
    public static function webminConf(): array
    {
        $f = self::$panelRoot . '/etc/webmin/miniserv.conf';
        if (!@is_file($f)) { return []; }
        $raw = (string) @file_get_contents($f, false, null, 0, 65536);
        $out = [];
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            if (preg_match('/^([a-z_]+)=(.*)$/', trim($line), $m)) { $out[$m[1]] = trim($m[2]); }
        }
        return $out;
    }

    /** Is this panel on the server? Metadata only: a marker path exists. */
    public static function panelInstalled(string $key): bool
    {
        $src = self::sources()[$key] ?? null;
        if ($src === null || empty($src['panel'])) { return false; }
        foreach ($src['detect'] as $p) {
            if (@file_exists($p)) { return true; }
        }
        return false;
    }

    /** Our own panel's sign-in is ours to watch only on a standalone install. */
    public static function standalone(): bool
    {
        if (self::$standalone !== null) { return self::$standalone; }
        return defined('INSTALL_MODE') && INSTALL_MODE === 'standalone';
    }

    /**
     * A failed sign-in on our own panel, fed to the same engine as SSH and
     * cPanel logins: same threshold, same ladder, same firewall, same list.
     *
     * Before this the standalone panel slowed a guesser down (SignInLimit) and
     * never blocked it, so a bot could keep guessing for as long as it liked
     * at one try a minute. A connection through the SSH tunnel ('uid:N') is an
     * account on this machine, not an address, and is never recorded.
     */
    public static function recordPanelFailure(string $ip, string $user): void
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return; }
        try {
            self::ensureSchema();
            Database::query(
                'INSERT INTO brute_force_attempts (ip_address, service, username, attempted_at)
                 VALUES (?,?,?,?)',
                [$ip, 'serverscrub', mb_substr($user, 0, 64), time()]);
        } catch (Throwable $e) {
            // Never let recording an attack stop the owner signing in.
            Logger::warn('Failed sign-in could not be recorded for brute force: ' . $e->getMessage());
        }
    }

    /** Labels of every panel this can watch, for "which panels are supported". */
    public static function supportedPanels(): array
    {
        $out = ['ServerScrub (this panel)', 'cPanel / WHM'];
        foreach (self::panelSources() as $src) {
            if (empty($src['unsupported'])) { $out[] = $src['label']; }
        }
        return $out;
    }

    /**
     * Every panel found on this server, and whether its sign-ins are watched.
     *
     * "Not watched" always carries the reason. A missing log, a log that has
     * changed format, logging switched off: each of those is a panel nobody is
     * defending, and the one thing this list must never do is let that read as
     * "no attacks".
     *
     * @return list<array{key:string,label:string,watched:bool,reason:string,log_path:?string,attempts_24h:int}>
     */
    public static function panels(): array
    {
        self::ensureSchema();
        $day = time() - 86400;
        $n24 = function (string $key) use ($day): int {
            return (int) (Database::fetchOne(
                'SELECT COUNT(*) c FROM brute_force_attempts WHERE service=? AND attempted_at >= ?',
                [$key, $day])['c'] ?? 0);
        };
        $off = !self::enabled() ? 'brute-force protection is switched off' : '';
        $out = [];

        if (self::standalone()) {
            $out[] = ['key' => 'serverscrub', 'label' => 'ServerScrub (this panel)',
                      'watched' => $off === '', 'reason' => $off, 'log_path' => null,
                      'attempts_24h' => $n24('serverscrub')];
        }

        foreach (self::panelSources() as $key => $src) {
            if (!self::panelInstalled($key)) { continue; }
            $path   = !empty($src['unsupported']) ? null : self::sourcePath($key);
            $reason = $off;
            if (!empty($src['unsupported'])) {
                $reason = (string) $src['unsupported'];
            } elseif ($path === null) {
                $reason = 'no readable log at ' . implode(' or ', $src['paths']);
            } elseif ($key === 'webmin' && (self::webminConf()['log'] ?? '1') === '0') {
                $reason = 'Webmin request logging is off (log=0 in miniserv.conf)';
            } elseif ($key === 'webmin' && (self::webminConf()['session'] ?? '1') === '0') {
                $reason = 'Webmin uses browser (basic) authentication, whose failures '
                        . 'cannot be told apart in its log';
            } else {
                $fmt = json_decode((string) (Database::setting('bf_shape_' . $key, '') ?? ''), true);
                if (is_array($fmt) && (int) ($fmt['lines'] ?? 0) >= 10
                    && (int) ($fmt['shaped'] ?? 0) * 10 < (int) $fmt['lines']) {
                    $reason = 'the log format is not recognised (' . (int) $fmt['shaped'] . ' of '
                            . (int) $fmt['lines'] . ' new lines looked like ' . $src['label'] . ' log lines)';
                }
            }
            $out[] = ['key' => $key, 'label' => $src['label'], 'watched' => $reason === '',
                      'reason' => $reason, 'log_path' => $path, 'attempts_24h' => $n24($key)];
        }
        return $out;
    }

    /**
     * Why this address must never be blocked, or null.
     *
     * Loopback, private ranges and the allow list are checked by the caller
     * as they always were. These are the rest: this server's own addresses,
     * anybody who used the panel in the last day, and any address the owner
     * has signed in from in the last 30 days. The last is the shared-address
     * case -- an office or a mobile carrier puts the owner and a bot behind
     * one address, and blocking the bot there blocks the owner from his own
     * server. The attack is still recorded and listed; only the block is held.
     */
    public static function protectedReason(string $ip): ?string
    {
        $own = self::$serverIps ?? HttpFlood::serverIPs();
        if (in_array($ip, $own, true)) { return $ip . ' is this server\'s own address'; }

        $admin = HttpFlood::recentAdminIPs();
        if (isset($admin[$ip])) { return 'someone used this panel from ' . $ip . ' in the last day'; }

        $ssh = self::sshSignedInSince($ip);
        if ($ssh !== null) {
            return 'someone signed in over SSH from ' . $ip . ' on ' . gmdate('Y-m-d', $ssh)
                 . '; blocking it would lock the administrator out of SSH';
        }

        $known = SignInLimit::knownSince($ip);
        if ($known !== null) {
            return 'the owner signed in from ' . $ip . ' on ' . gmdate('Y-m-d', $known)
                 . '; a shared address is not blocked';
        }
        return null;
    }

    /** Keep successful SSH sign-ins this long, and at most this many addresses. */
    public const SSH_SIGNIN_DAYS = 30;
    public const SSH_SIGNIN_ROWS = 1000;

    /** When somebody last signed in over SSH from this address, within SSH_SIGNIN_DAYS; else null. */
    public static function sshSignedInSince(string $ip): ?int
    {
        try {
            $r = Database::fetchOne('SELECT last FROM ssh_signins WHERE ip_address = ? AND last >= ?',
                                    [$ip, time() - self::SSH_SIGNIN_DAYS * 86400]);
        } catch (Throwable $e) {
            return null;
        }
        return $r === null ? null : (int) $r['last'];
    }

    /** @param array<string,int> $seen address => when */
    private static function rememberSshSignins(array $seen): void
    {
        if ($seen === []) { return; }
        foreach ($seen as $ip => $at) {
            // Two statements, not an upsert: SQLite before 3.24 has no ON CONFLICT DO UPDATE.
            Database::query('INSERT OR IGNORE INTO ssh_signins (ip_address, last) VALUES (?, ?)', [$ip, $at]);
            Database::query('UPDATE ssh_signins SET last = ? WHERE ip_address = ? AND last < ?', [$at, $ip, $at]);
        }
        Database::query('DELETE FROM ssh_signins WHERE last < ?', [time() - self::SSH_SIGNIN_DAYS * 86400]);
        Database::query('DELETE FROM ssh_signins WHERE ip_address IN (SELECT ip_address FROM ssh_signins
                         ORDER BY last DESC LIMIT -1 OFFSET ?)', [self::SSH_SIGNIN_ROWS]);
    }

    /**
     * Is the address really in the firewall's deny list now?
     *
     * The firewall tool's exit code is what it says it did; the deny list is
     * what it did. Read once per block, which the hourly cap bounds.
     */
    public static function confirmBlocked(string $ip): bool
    {
        foreach (FirewallEngine::listBlocked() as $b) {
            if (strcasecmp(preg_replace('#/(32|128)$#', '', trim((string) $b)), $ip) === 0) { return true; }
        }
        return false;
    }

    /** Create the tables this needs. Called from the scan path, idempotent. */
    public static function ensureSchema(): void
    {
        Database::get()->exec("
            -- Addresses somebody signed in from over SSH (4.44.0). Never
            -- blocked: an administrator who mistypes the panel password from
            -- the address he administers the server from must not lose SSH.
            CREATE TABLE IF NOT EXISTS ssh_signins (
                ip_address TEXT PRIMARY KEY,
                last       INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS brute_force_attempts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address  TEXT NOT NULL,
                service     TEXT NOT NULL,
                username    TEXT,
                attempted_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
            );
            CREATE INDEX IF NOT EXISTS idx_bfa_ip   ON brute_force_attempts(ip_address);
            CREATE INDEX IF NOT EXISTS idx_bfa_time ON brute_force_attempts(attempted_at);

            CREATE TABLE IF NOT EXISTS brute_force_offenders (
                ip_address   TEXT PRIMARY KEY,
                service      TEXT,
                attempts     INTEGER NOT NULL DEFAULT 0,
                usernames    TEXT,
                first_seen   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
                last_seen    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
                blocked      INTEGER NOT NULL DEFAULT 0,
                blocked_at   INTEGER
            );
        ");

        // Added in 4.2.0, so existing installs need them bolted on. SQLite has
        // no ADD COLUMN IF NOT EXISTS, and a failed ALTER inside exec() would
        // abort the rest of the batch, so each is checked first.
        $have = [];
        foreach (Database::fetchAll('PRAGMA table_info(brute_force_offenders)') as $c) {
            $have[(string) $c['name']] = true;
        }
        // How many times this address has earned a block. The ladder is keyed
        // on this, not on attempts: an address that comes back after its term
        // has expired is a repeat offender regardless of how hard it tried.
        if (!isset($have['offences'])) {
            Database::get()->exec(
                'ALTER TABLE brute_force_offenders ADD COLUMN offences INTEGER NOT NULL DEFAULT 0');
        }
        // Why an address that earned a block did not get one.
        //
        // Escalation only set blocked=1 when the firewall reported success. A
        // refusal -- no firewall backend, a rule that would not apply, auto
        // blocking switched off -- fell through silently, leaving the row at
        // blocked=0, which the panel rendered as "Watching". An operator
        // looking at an address with 398 port-scan hits marked "Watching" is
        // right to ask what the product is doing, and nothing on the page or
        // in the database could answer.
        if (!isset($have['block_error'])) {
            Database::get()->exec(
                'ALTER TABLE brute_force_offenders ADD COLUMN block_error TEXT');
        }
        if (!isset($have['block_tried_at'])) {
            Database::get()->exec(
                'ALTER TABLE brute_force_offenders ADD COLUMN block_tried_at INTEGER');
        }
        // When the current block lifts. NULL while blocked means permanent.
        if (!isset($have['blocked_until'])) {
            Database::get()->exec(
                'ALTER TABLE brute_force_offenders ADD COLUMN blocked_until INTEGER');
        }
        // When the last block was lifted. Attempts recorded before this are
        // evidence that has already been punished; counting them again would
        // re-block the address the moment its term ended.
        if (!isset($have['cleared_at'])) {
            Database::get()->exec(
                'ALTER TABLE brute_force_offenders ADD COLUMN cleared_at INTEGER');
        }

        // An address blocked before the ladder existed has served no recorded
        // strike, so its next offence would start again at three hours. One is
        // the honest count: it has been blocked once.
        Database::query(
            'UPDATE brute_force_offenders SET offences=1 WHERE blocked=1 AND offences=0');
    }

    /**
     * The escalation ladder, in seconds. 0 means permanent.
     *
     * Three hours, then six, then a day, then for good. Each term is served
     * for one offence; coming back after it expires earns the next rung. The
     * point of escalating rather than blocking permanently on the first
     * offence is that addresses are reassigned and people mistype passwords,
     * so a first offence should cost an afternoon, not a customer.
     */
    public static function ladder(): array
    {
        $raw = (string) (Database::setting('bf_ladder', '10800,21600,86400,0') ?? '');
        $out = [];
        foreach (explode(',', $raw) as $part) {
            $v = trim($part);
            if ($v === '') { continue; }
            $out[] = max(0, min(2592000, (int) $v));
            if ((int) $v === 0) { break; }    // permanent ends the ladder
        }
        return $out !== [] ? $out : [10800, 21600, 86400, 0];
    }

    /**
     * How long the Nth offence is blocked for. 0 means permanent.
     *
     * Past the end of the ladder the last rung repeats, so a ladder that does
     * not end in 0 never becomes permanent -- which is a legitimate choice for
     * an operator who does not want permanent blocks, and must not silently
     * turn into one.
     */
    public static function termFor(int $offence): int
    {
        $l = self::ladder();
        $i = max(1, $offence) - 1;
        return $l[min($i, count($l) - 1)];
    }

    // ── Settings ─────────────────────────────────────────────────────────────

    public static function enabled(): bool
    {
        return (Database::setting('bf_enabled', '1') ?? '1') === '1';
    }

    /** Failures from one address within the window before it counts as an attack. */
    public static function threshold(): int
    {
        return max(3, min(1000, (int) (Database::setting('bf_threshold', '5') ?? 5)));
    }

    /** The window, in seconds. */
    public static function window(): int
    {
        return max(60, min(86400, (int) (Database::setting('bf_window', '600') ?? 600)));
    }

    public static function autoBlock(): bool
    {
        return (Database::setting('bf_auto_block', '1') ?? '1') === '1';
    }

    /**
     * Addresses never blocked, however they behave: the EXACT addresses of
     * the allow list, as a set. Ranges are not in it; ask allowedBy().
     */
    public static function whitelist(): array
    {
        return self::allowList()['exact'];
    }

    // ── The allow list (SERV-202) ────────────────────────────────────────────
    //
    // It matched exact addresses only. A range such as Anthropic's crawler
    // /22, which the user approved trusting, was stored and shown but
    // protected nothing: the crawler was blocked 5 times on a cleaned site's
    // dead spam links. Ranges now work, for every guard that reads the list.

    /** At most this many entries. */
    public const ALLOW_MAX = 1000;
    /** Narrowest-allowed widths: IPv4 /8, IPv6 /16. */
    public const ALLOW_MIN_BITS = [4 => 8, 6 => 16];

    /** @var array{raw:?string,list:array}|null parsed once per run */
    private static $allowMemo = null;

    /**
     * One entry, checked. Returns [normalised, note, error]: error '' when
     * usable; note when the stored form differs from what was typed.
     *
     * @return array{0:string,1:string,2:string}
     */
    public static function allowEntry(string $t): array
    {
        $t = trim($t);
        $ip = $t; $bits = null;
        if (strpos($t, '/') !== false) { [$ip, $bits] = explode('/', $t, 2); }
        $v4 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $v6 = !$v4 && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        if (!$v4 && !$v6) { return ['', '', 'not an IP address or range']; }
        $fam = $v4 ? 4 : 6; $max = $v4 ? 32 : 128;
        $packed = (string) inet_pton($ip);
        if ($bits === null) { return [(string) inet_ntop($packed), '', '']; }
        if (!preg_match('/^\d{1,3}$/D', $bits) || (int) $bits > $max) { return ['', '', 'the range width must be /0 to /' . $max]; }
        $bits = (int) $bits;
        if ($bits < self::ALLOW_MIN_BITS[$fam]) {
            return ['', '', 'wider than /' . self::ALLOW_MIN_BITS[$fam] . ' (IPv' . $fam . '): too much of the internet to trust'];
        }
        $net = (string) inet_ntop(self::maskBits($packed, $bits));
        $n = $bits === $max ? $net : $net . '/' . $bits;
        return [$n, strtolower($t) !== strtolower($n) ? 'stored as ' . $n : '', ''];
    }

    private static function maskBits(string $packed, int $bits): string
    {
        $out = '';
        for ($i = 0, $len = strlen($packed); $i < $len; $i++) {
            $take = max(0, min(8, $bits - $i * 8));
            $out .= chr(ord($packed[$i]) & ((0xFF << (8 - $take)) & 0xFF));
        }
        return $out;
    }

    /**
     * Check a list typed in the panel. Nothing is saved by this; the caller
     * saves 'value' only when 'errors' is empty.
     *
     * @return array{value:string,errors:string[],notes:string[]}
     */
    public static function validateAllowList(string $raw): array
    {
        $ok = []; $errors = []; $notes = []; $line = 0;
        foreach (preg_split('/\r\n|\n|\r/', $raw) ?: [] as $l) {
            $line++;
            foreach (preg_split('/[\s,]+/', trim($l)) ?: [] as $t) {
                if ($t === '') { continue; }
                [$n, $note, $err] = self::allowEntry($t);
                $show = mb_substr($t, 0, 60);
                if ($err !== '') { $errors[] = 'line ' . $line . ': "' . $show . '" ' . $err; continue; }
                if ($note !== '') { $notes[] = 'line ' . $line . ': "' . $show . '" ' . $note; }
                $ok[$n] = true;
            }
        }
        if (count($ok) > self::ALLOW_MAX) { $errors[] = count($ok) . ' entries: at most ' . self::ALLOW_MAX; }
        return ['value' => implode(', ', array_keys($ok)), 'errors' => $errors, 'notes' => $notes];
    }

    /**
     * The stored list, parsed once per run (rebuilt only when the setting
     * changes): exact addresses as a set, ranges grouped by width so a lookup
     * is one masked hash probe per width in use. An entry that cannot be
     * parsed is skipped with one warning naming it; the rest still applies.
     *
     * @return array{exact:array<string,bool>,ranges:array<int,array<string,string>>,entries:string[],bad:string[]}
     */
    public static function allowList(): array
    {
        $raw = (string) (Database::setting('bf_whitelist', '') ?? '');
        if (self::$allowMemo !== null && self::$allowMemo['raw'] === $raw) { return self::$allowMemo['list']; }
        $l = ['exact' => [], 'ranges' => [], 'entries' => [], 'bad' => []];
        foreach (preg_split('/[\s,]+/', trim($raw)) ?: [] as $t) {
            if ($t === '') { continue; }
            if (count($l['entries']) >= self::ALLOW_MAX) { $l['bad'][] = $t; continue; }
            [$n, , $err] = self::allowEntry($t);
            if ($err !== '') { $l['bad'][] = $t; continue; }
            $l['entries'][] = $n;
            if (strpos($n, '/') === false) {
                $l['exact'][$n] = true;
                // As typed too, so an older caller's exact lookup still matches.
                if ($t !== $n && filter_var($t, FILTER_VALIDATE_IP) !== false) { $l['exact'][$t] = true; }
                continue;
            }
            [$net, $bits] = explode('/', $n, 2);
            $l['ranges'][(int) $bits][(string) inet_pton($net)] = $n;
        }
        krsort($l['ranges']);   // narrowest first: the most specific entry is named
        foreach ($l['bad'] as $b) {
            Logger::warn('Allow list: entry "' . mb_substr($b, 0, 60) . '" cannot be used and is skipped; the rest of the list applies');
        }
        self::$allowMemo = ['raw' => $raw, 'list' => $l];
        self::markActivatedRanges($l);
        return $l;
    }

    /** The allow-list entry that covers $ip (the address or its range), or null. */
    public static function allowedBy(string $ip): ?string
    {
        $ip = trim($ip);
        $p = @inet_pton($ip);
        if ($p === false) { return null; }
        $l = self::allowList();
        $norm = (string) inet_ntop($p);
        if (isset($l['exact'][$ip])) { return $ip; }
        if (isset($l['exact'][$norm])) { return $norm; }
        foreach ($l['ranges'] as $bits => $nets) {
            if ($bits > strlen($p) * 8) { continue; }
            $k = self::maskBits($p, $bits);
            if (isset($nets[$k]) && strlen($k) === strlen($p)) { return $nets[$k]; }
        }
        return null;
    }

    /**
     * A block the allow list prevented. One per address per entry per day:
     * the guards re-judge every tick, and a count per tick would say nothing.
     */
    public static function notePrevented(string $entry, string $ip): void
    {
        try {
            Database::get()->exec('CREATE TABLE IF NOT EXISTS allow_list_prevented (entry TEXT NOT NULL, day INTEGER NOT NULL, ip TEXT NOT NULL, PRIMARY KEY (entry, day, ip))');
            Database::query('INSERT OR IGNORE INTO allow_list_prevented (entry, day, ip) VALUES (?, ?, ?)', [$entry, intdiv(time(), 86400), $ip]);
            Database::query('DELETE FROM allow_list_prevented WHERE day < ?', [intdiv(time(), 86400) - 30]);
        } catch (Throwable $e) {
            Logger::warn('Allow list: could not count a prevented block: ' . $e->getMessage());
        }
    }

    /**
     * Each entry, for the panel: how many blocks it prevented in the last 7
     * days, and whether it is a range saved before ranges worked.
     *
     * @return array<int,array{entry:string,prevented_7d:int,note:string}>
     */
    public static function allowListPanel(): array
    {
        $l = self::allowList();
        $n = [];
        try {
            Database::get()->exec('CREATE TABLE IF NOT EXISTS allow_list_prevented (entry TEXT NOT NULL, day INTEGER NOT NULL, ip TEXT NOT NULL, PRIMARY KEY (entry, day, ip))');
            foreach (Database::fetchAll('SELECT entry, COUNT(*) AS n FROM allow_list_prevented WHERE day >= ? GROUP BY entry', [intdiv(time(), 86400) - 6]) as $r) {
                $n[(string) $r['entry']] = (int) $r['n'];
            }
        } catch (Throwable $e) { $n = []; }
        $activated = array_flip(array_filter(explode(',', (string) (Database::setting('bf_allow_ranges_activated', '') ?? ''))));
        $out = [];
        foreach ($l['entries'] as $e) {
            $out[] = ['entry' => $e, 'prevented_7d' => $n[$e] ?? 0,
                      'note' => isset($activated[$e]) ? 'now active: saved before ranges worked, it protected nothing until this update' : ''];
        }
        foreach ($l['bad'] as $b) { $out[] = ['entry' => $b, 'prevented_7d' => 0, 'note' => 'cannot be used: not an address or an allowed range']; }
        return $out;
    }

    /** One-time: name the ranges that were saved before they worked (SERV-202, 3). */
    private static function markActivatedRanges(array $l): void
    {
        if (Database::onceDone('serv202_allow_ranges_activated')) { return; }
        Database::runOnce('serv202_allow_ranges_activated', function () use ($l) {
            $r = array_filter($l['entries'], function ($e) { return strpos($e, '/') !== false; });
            Database::setSetting('bf_allow_ranges_activated', implode(',', $r));
        });
    }

    // ── Reading the logs ─────────────────────────────────────────────────────

    /** FTP servers whose failed logins are understood: name => [config files, own logs]. */
    public const FTP_SERVERS = [
        'pure-ftpd' => [['/etc/pure-ftpd.conf', '/etc/pure-ftpd/pure-ftpd.conf', '/usr/sbin/pure-ftpd'], []],
        'vsftpd'    => [['/etc/vsftpd.conf', '/etc/vsftpd/vsftpd.conf'], ['/var/log/vsftpd.log']],
        'proftpd'   => [['/etc/proftpd.conf', '/etc/proftpd/proftpd.conf'], ['/var/log/proftpd/proftpd.log']],
    ];

    /**
     * The FTP server installed, if it is one we understand; null otherwise.
     * Then the FTP source is "not watched", never "no failures" (SERV-122).
     * SG_SYS_ROOT prefixes the paths in tests.
     */
    public static function ftpServer(): ?string
    {
        $root = rtrim((string) getenv('SG_SYS_ROOT'), '/');
        foreach (self::FTP_SERVERS as $name => [$marks]) {
            foreach ($marks as $m) { if (file_exists($root . $m)) { return $name; } }
        }
        return null;
    }

    /** The readable path for a source, or null. */
    public static function sourcePath(string $key): ?string
    {
        $src = self::sources()[$key] ?? null;
        if ($src === null) { return null; }
        $override = (string) (Database::setting('bf_log_' . $key, '') ?? '');
        // An operator's own path (bf_log_ftp) is read as given. Otherwise only
        // the FTP server found decides where to look.
        if ($key === 'ftp' && $override === '') {
            $srv = self::ftpServer();
            if ($srv === null) { return null; }
            $root = rtrim((string) getenv('SG_SYS_ROOT'), '/');
            $src['paths'] = array_map(function ($p) use ($root) { return $root . $p; },
                                      array_merge(self::FTP_SERVERS[$srv][1], $src['paths']));
        }
        $paths    = $override !== '' ? array_merge([$override], $src['paths']) : $src['paths'];

        foreach ($paths as $p) {
            // Shakaal 64: never a file an account can write a line into.
            if (is_readable($p) && LogTrust::file($p) === null) { return $p; }
        }
        return null;
    }

    /** Why a source's files are not read: the first readable one refused by LogTrust. */
    public static function refusedPath(string $key): ?string
    {
        $src = self::sources()[$key] ?? null;
        $override = (string) (Database::setting('bf_log_' . $key, '') ?? '');
        foreach (array_merge($override !== '' ? [$override] : [], $src['paths'] ?? []) as $p) {
            if (is_readable($p) && ($why = LogTrust::file($p)) !== null) { return $why; }
        }
        return null;
    }

    /** Dovecot field lists that could not be read for certain this run: counted, never blocked. */
    public static int $unparsable = 0;

    /**
     * The client address from Dovecot's field list, by position (SERV-174).
     *
     * user=<...> comes first and is the client's: Dovecot does not escape ">"
     * in it, so a user name ">, method=PLAIN, rip=9.9.9.9, lip=..." reads
     * like the daemon's own fields. The daemon's fields are read from the END
     * of the line, where they have a fixed grammar (method, rip, lip, mpid,
     * TLS/SSL/secured, optionally "TLS: <error>" or "TLS handshaking: <error>"
     * with no comma in it (Shakaal 4.42.1 #72), session=<id>); the user value
     * is whatever lies between
     * "user=<" and that tail, opaque. The tail is the leftmost ">" from which
     * the whole rest of the line parses as daemon fields: text a client typed
     * is followed by the daemon's own ">, method=" and so never parses to the
     * end, which is why a second rip= inside the user name is skipped, not
     * counted, and the line still counts the client's real address. Not
     * "unparsable" as SERV-174 asked: a brute forcer would then put "rip=" in
     * every user name and never be counted. A tail this grammar does not know,
     * or a newline: null, never an address.
     */
    public static function dovecotRip(string $fields): ?string
    {
        if (strpbrk($fields, "\r\n\0") !== false) { return null; }
        $ipc = '[0-9a-fA-F:.]+';
        $tail = '/>(?:, method=[\w-]+)?, rip=(' . $ipc . '), lip=' . $ipc
              . '(?:, mpid=\d+)?(?:, (?:secured|(?:TLS|SSL)(?: handshaking)?(?:: [^,]*)?))*(?:, session=<[A-Za-z0-9+\/=]*>)?\s*\z/';
        if (strpos($fields, 'user=<') !== 0 || !preg_match($tail, $fields, $t, PREG_OFFSET_CAPTURE)) { return null; }
        $ip = $t[1][0];
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
    }


    /**
     * The address of a successful SSH sign-in, or null. Anchored at the start
     * of sshd's message, like the failure patterns: a file line has its
     * writer's lead taken off first ($file), a journal MESSAGE has none.
     */
    public static function acceptedFrom(string $line, bool $file): ?string
    {
        $msg = $file ? (string) preg_replace(self::LINE_PREFIX, '', $line, 1) : $line;
        if (strncmp($msg, 'Accepted ', 9) !== 0) { return null; }
        if (!preg_match('/^Accepted [\w@.-]+ for \S+ from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2\b/', $msg, $m)) { return null; }
        return filter_var($m['ip'], FILTER_VALIDATE_IP) !== false ? $m['ip'] : null;
    }

    /**
     * One line: the first pattern that matches, as [ip, user], or null.
     * $strip: take the writer's lead off first (daemon logs and the journal).
     * A panel's own log is matched whole: its patterns are anchored on the
     * panel's line, date included, and LINE_PREFIX would eat Hestia's date.
     */
    private static function match(array $patterns, string $line, bool $strip = true): ?array
    {
        $msg = $strip ? (string) preg_replace(self::LINE_PREFIX, '', $line, 1) : $line;
        foreach ($patterns as $re) {
            if (!preg_match($re, $msg, $m)) { continue; }
            if (isset($m['dovecot']) && $m['dovecot'] !== '') {
                $ip = self::dovecotRip($m['dovecot']);
                if ($ip === null) { self::$unparsable++; return null; }
                return [$ip, null];
            }
            if (!empty($m['ip'])) {
                if (filter_var($m['ip'], FILTER_VALIDATE_IP) === false) { return null; }
                return [$m['ip'], ($m['user'] ?? '') !== '' ? $m['user'] : null];
            }
        }
        return null;
    }

    /**
     * Failures from the journal, on fields journald takes from the kernel:
     * _UID for sshd (root), _SYSTEMD_UNIT for the mail and FTP daemons.
     * @return array<int,array{0:string,1:string,2:?string}>|null null: no journal
     */
    public static function journalFailures(string $key): ?array
    {
        $src = self::sources()[$key] ?? [];
        $j = $src['journal'] ?? null;
        if ($j === null) { return []; }
        $match = $j['match'] ?? array_map(function ($u) { return '_SYSTEMD_UNIT=' . $u; }, $j['units'] ?? []);
        $es = LogTrust::journal($match, 'bf_cursor_' . $key, time() - self::window());
        if ($es === null) { return null; }
        $rows = [];
        $accepted = [];
        foreach ($es as $e) {
            if (isset($j['uid']) && ($e['_UID'] ?? '') !== $j['uid']) { continue; }
            if (isset($j['units']) && !in_array($e['_SYSTEMD_UNIT'] ?? '', $j['units'], true)) { continue; }
            // A daemon's unit, but never a line sent as a hosting account or the web user.
            if (LogTrust::untrustedUid((int) ($e['_UID'] ?? -1)) !== null || !isset($e['_UID'])) { continue; }
            if (isset($j['match']) && !in_array('_COMM=' . ($e['_COMM'] ?? ''), $j['match'], true)) { continue; }
            if ($key === 'ssh' && ($aip = self::acceptedFrom((string) ($e['MESSAGE'] ?? ''), false)) !== null) {
                $accepted[$aip] = time();
            }
            $hit = self::match($src['patterns'], (string) ($e['MESSAGE'] ?? ''));
            if ($hit !== null) { $rows[] = [$hit[0], $key, $hit[1]]; }
            if (count($rows) >= 5000) { break; }
        }
        if ($accepted !== []) {
            try { self::rememberSshSignins($accepted); }
            catch (Throwable $e) { Logger::warn('SSH sign-ins could not be recorded: ' . $e->getMessage()); }
        }
        return $rows;
    }

    /**
     * Read new failures from every source into brute_force_attempts.
     *
     * Returns the number of failures recorded.
     */
    /**
     * Log bytes read per run, across every source together. 50 MB by default:
     * an auth log on a server under attack grows quickly, and a first read of
     * a year of it must not be the load spike. What is left is read next run.
     */
    public static function byteBudget(): int
    {
        return max(1048576, min(1073741824,
            (int) (Database::setting('bf_max_bytes_per_run', '52428800') ?? 52428800)));
    }

    /** Blocks per hour before the detector only reports. */
    public static function maxBlocksPerHour(): int
    {
        return max(1, min(10000, (int) (Database::setting('bf_max_blocks_per_hour', '100') ?? 100)));
    }

    public static function collect(): int
    {
        self::ensureSchema();
        $total  = 0;
        $budget = self::byteBudget();

        // Panels first. Their logs are small and they are the reason a
        // plain-Linux server has this at all; a busy /var/log/secure must not
        // spend the whole budget before a Webmin attack is read.
        $all  = self::sources();
        $keys = array_keys($all);
        usort($keys, function ($a, $b) use ($all) {
            $pa = !empty($all[$a]['panel']);
            $pb = !empty($all[$b]['panel']);
            return $pa === $pb ? 0 : ($pa ? -1 : 1);
        });

        foreach ($keys as $key) {
            if ($budget <= 0) {
                Logger::info('Brute force: read budget of ' . self::byteBudget()
                    . ' bytes spent; the rest is read next run');
                break;
            }
            $src = $all[$key];
            if (self::$onlySources !== null && !in_array($key, self::$onlySources, true)) { continue; }
            if (!empty($src['panel'])
                && (!empty($src['unsupported']) || !self::panelInstalled($key))) {
                continue;
            }
            // The journal first: sshd, Dovecot, Postfix and pure-ftpd write only
            // to syslog, and syslog files are not read (Shakaal 64).
            $jrows = self::journalFailures($key) ?? [];
            if ($jrows) {
                $now = time();
                $db  = Database::get();
                $db->beginTransaction();
                $stmt = $db->prepare('INSERT INTO brute_force_attempts (ip_address, service, username, attempted_at) VALUES (?,?,?,?)');
                foreach ($jrows as $r) { $stmt->execute([$r[0], $r[1], $r[2], $now]); }
                $db->commit();
                $total += count($jrows);
            }
            $path = self::sourcePath($key);
            if ($path === null) {
                // Installed, no log yet: Webmin writes miniserv.log on its
                // first request. When it appears everything in it is new, so
                // it is read from the top rather than skipped as history --
                // which is what the first version did, on a real Webmin, to
                // the very attack this was written for.
                if (!empty($src['panel'])
                    && Database::setting('bf_offset_' . $key, null) === null) {
                    Database::setSetting('bf_offset_' . $key, '0');
                }
                continue;
            }

            // A panel log is new to this product, and what is already in it
            // happened before anybody was watching. Reading it from the top
            // would stamp months of history as failures from the last minute
            // and block on them. New bytes only, from the first sight on.
            if (!empty($src['panel'])
                && Database::setting('bf_offset_' . $key, null) === null) {
                clearstatcache(true, $path);
                Database::setSetting('bf_offset_' . $key, (string) (int) @filesize($path));
                continue;
            }

            /* The stat cache is PHP-process-wide and is NOT invalidated by
             * another process appending to the file, nor by this one. A
             * stale size compares equal to the stored offset and the whole
             * read is skipped -- "no new lines" from a log that has grown.
             * Harmless from cron, where every run is a fresh process; wrong
             * anywhere the same process reads twice, which is the daemon, the
             * test suite and any future long-running caller. */
            clearstatcache(true, $path);
            $size   = (int) @filesize($path);
            $offKey = 'bf_offset_' . $key;
            $offset = (int) (Database::setting($offKey, '0') ?? 0);

            // Rotated or replaced: start again rather than seeking past the end.
            if ($size < $offset) { $offset = 0; }
            if ($size === $offset) { continue; }

            $fh = @fopen($path, 'r');
            if ($fh === false) { continue; }
            if ($offset > 0) { @fseek($fh, $offset); }

            $patterns = $src['patterns'];
            $shape    = (string) ($src['shape'] ?? '');
            $rows     = [];
            $lines    = 0;
            $shaped   = 0;

            $accepted = [];
            while (($line = fgets($fh)) !== false) {
                $budget -= strlen($line);
                $lines++;
                // A successful SSH sign-in: the address is the administrator's.
                if ($key === 'ssh' && ($aip = self::acceptedFrom($line, true)) !== null) {
                    $accepted[$aip] = time();
                }
                if ($shape !== '' && preg_match($shape, $line)) { $shaped++; }
                $hit = self::match($patterns, $line, empty($src['panel']));
                if ($hit !== null) { $rows[] = [$hit[0], $key, $hit[1]]; }
                // A single pass must not be able to eat all the memory on a
                // server that has been under attack for hours.
                if (count($rows) >= 5000) { break; }
                if ($budget <= 0) { break; }
            }
            $newOffset = ftell($fh);
            fclose($fh);
            if ($accepted !== []) {
                try { self::rememberSshSignins($accepted); }
                catch (Throwable $e) { Logger::warn('SSH sign-ins could not be recorded: ' . $e->getMessage()); }
            }

            // What the new lines looked like, for "not watched: format
            // changed". Only a run that read something overwrites it, so a
            // quiet log keeps its last verdict instead of losing it.
            if ($shape !== '' && $lines > 0) {
                Database::setSetting('bf_shape_' . $key,
                    json_encode(['lines' => $lines, 'shaped' => $shaped, 'at' => time()]));
            }

            if ($rows) {
                $now = time();
                $db  = Database::get();
                $db->beginTransaction();
                $stmt = $db->prepare(
                    'INSERT INTO brute_force_attempts (ip_address, service, username, attempted_at)
                     VALUES (?,?,?,?)'
                );
                foreach ($rows as $r) { $stmt->execute([$r[0], $r[1], $r[2], $now]); }
                $db->commit();
                $total += count($rows);
            }

            Database::setSetting($offKey, (string) (int) $newOffset);
        }

        return $total;
    }

    /**
     * End blocks whose term has been served.
     *
     * Two things happen, and both matter. The firewall rule goes, which is
     * what makes a three-hour block three hours rather than for ever. And the
     * address's recorded attempts are discarded, because they are evidence it
     * has already been punished for -- leaving them in place would push it
     * straight back over the threshold the instant it was released, which
     * would turn every first offence into a permanent block within minutes
     * and make the ladder meaningless.
     *
     * The strike count is deliberately NOT reset. That is the whole ladder:
     * an address that comes back is on its second offence.
     */
    public static function releaseExpired(): array
    {
        self::ensureSchema();
        $now = time();

        $due = Database::fetchAll(
            "SELECT ip_address FROM brute_force_offenders
              WHERE blocked = 1
                AND blocked_until IS NOT NULL
                AND blocked_until > 0
                AND blocked_until <= CAST(? AS INTEGER)",
            [$now]
        );

        $fw       = new Firewall();
        $released = 0;
        foreach ($due as $r) {
            $ip  = (string) $r['ip_address'];
            $res = $fw->unblockIP($ip);
            if (empty($res['success'])) {
                // Try again next run rather than record a release that did
                // not happen.
                continue;
            }
            Database::query(
                'UPDATE brute_force_offenders
                    SET blocked=0, blocked_until=NULL, cleared_at=?, attempts=0
                  WHERE ip_address=?',
                [$now, $ip]
            );
            Database::query('DELETE FROM brute_force_attempts WHERE ip_address=?', [$ip]);
            $released++;
            Logger::info("Brute force: {$ip} released, term served");
        }

        return ['released' => $released, 'due' => count($due)];
    }

    /**
     * Find addresses over the threshold, record them, and block if configured.
     *
     * @return array{checked:int,offenders:int,blocked:int}
     */
    public static function evaluate(): array
    {
        self::ensureSchema();

        $since = time() - self::window();
        $min   = self::threshold();

        // CAST, because this comparison does not work without it.
        //
        // PDO's SQLite driver binds every parameter as TEXT, and SQLite orders
        // integers before text, so COUNT(*) >= '10' is false for any count.
        // The detector found nothing at all until this was tracked down -- it
        // collected failures correctly and then silently never crossed its own
        // threshold. Verified: execute([5]) and execute(['5']) both return
        // nothing here; a literal, a CAST, or bindValue with PARAM_INT work.
        $rows = Database::fetchAll(
            "SELECT ip_address,
                    COUNT(*)              AS attempts,
                    GROUP_CONCAT(DISTINCT service)  AS services,
                    GROUP_CONCAT(DISTINCT username) AS usernames,
                    MIN(attempted_at)     AS first_seen,
                    MAX(attempted_at)     AS last_seen
               FROM brute_force_attempts
              WHERE attempted_at >= CAST(? AS INTEGER)
           GROUP BY ip_address
             HAVING COUNT(*) >= CAST(? AS INTEGER)",
            [$since, $min]
        );

        $white   = self::whitelist();
        $blocked = 0;
        $acted   = 0;
        $skipped = 0;

        foreach ($rows as $r) {
            $ip = (string) $r['ip_address'];

            // Never act against the server's own addresses or anything the
            // operator has protected: locking the admin out of the box while
            // defending it is not a trade worth making.
            if (self::isLocal($ip)) { $skipped++; continue; }
            // Ranges too (SERV-202): a listed /22 used to protect nothing.
            if (($by = self::allowedBy($ip)) !== null) { self::notePrevented($by, $ip); $skipped++; continue; }

            $acted++;
            $existing = Database::fetchOne(
                'SELECT * FROM brute_force_offenders WHERE ip_address=?', [$ip]
            );

            Database::query(
                "INSERT INTO brute_force_offenders
                    (ip_address, service, attempts, usernames, first_seen, last_seen, blocked)
                 VALUES (?,?,?,?,?,?,?)
                 ON CONFLICT(ip_address) DO UPDATE SET
                    service   = excluded.service,
                    attempts  = excluded.attempts,
                    usernames = excluded.usernames,
                    last_seen = excluded.last_seen",
                [$ip, (string) $r['services'], (int) $r['attempts'],
                 mb_substr((string) $r['usernames'], 0, 400),
                 (int) $r['first_seen'], (int) $r['last_seen'],
                 (int) ($existing['blocked'] ?? 0)]
            );

            // One event per offender per window, not one per failed password:
            // a thousand events for one attack buries everything else on the
            // dashboard and tells the operator nothing extra.
            $recent = Database::fetchOne(
                "SELECT id FROM security_events
                  WHERE type='brute_force' AND source_ip=? AND timestamp >= CAST(? AS INTEGER)",
                [$ip, time() - self::window()]
            );
            if (!$recent) {
                Database::insert('security_events', [
                    'type'        => 'brute_force',
                    'severity'    => (int) $r['attempts'] >= ($min * 5) ? 'high' : 'medium',
                    'source_ip'   => $ip,
                    'target'      => (string) $r['services'],
                    'description' => $r['attempts'] . ' failed authentication attempt(s) from '
                                   . $ip . ' against ' . $r['services']
                                   . ' in the last ' . round(self::window() / 60) . ' minute(s)',
                ]);
            }

            // Escalate.
            //
            // Until 4.2.0 this blocked only when the address had never been
            // blocked before, and nothing ever lifted a block -- so in
            // practice an address was blocked once, for ever, or (far more
            // often, since nothing expired anything) watched indefinitely
            // while it kept trying. An operator looking at a list of addresses
            // marked "Watching" after two hundred failures is right to ask
            // what the product is for.
            // Auto blocking switched off is a DECISION, and the panel has to
            // show it as one. Left unrecorded it looked identical to a block
            // that failed and to an address still below its next rung: all
            // three rendered as "Watching".
            // Protected addresses are listed with the reason and never blocked.
            $never = empty($existing['blocked']) ? self::protectedReason($ip) : null;
            if ($never !== null) {
                Database::query(
                    'UPDATE brute_force_offenders SET block_error = ?, block_tried_at = ?
                      WHERE ip_address = ?',
                    [mb_substr(self::NEVER_PREFIX . $never, 0, 200), time(), $ip]);
                $acted--;
                $skipped++;
                continue;
            }

            // At most so many blocks an hour, then report only. A runaway --
            // a misread log, a proxy logging every visitor as one address --
            // must not be able to fill the firewall.
            if (self::autoBlock() && empty($existing['blocked'])) {
                $lastHour = (int) (Database::fetchOne(
                    'SELECT COUNT(*) c FROM brute_force_offenders
                      WHERE blocked_at >= CAST(? AS INTEGER)', [time() - 3600])['c'] ?? 0);
                if ($lastHour >= self::maxBlocksPerHour()) {
                    Database::query(
                        'UPDATE brute_force_offenders SET block_error = ?, block_tried_at = ?
                          WHERE ip_address = ?',
                        [self::REPORT_PREFIX . $lastHour . ' blocks in the last hour (limit '
                            . self::maxBlocksPerHour() . '); not blocked until the hour passes',
                         time(), $ip]);
                    continue;
                }
            }

            if (!self::autoBlock() && empty($existing['blocked'])) {
                Database::query(
                    'UPDATE brute_force_offenders
                        SET block_error = ?, block_tried_at = ?
                      WHERE ip_address = ?',
                    ['auto-block is switched off', time(), $ip]
                );
            }

            if (self::autoBlock() && empty($existing['blocked'])) {
                $offence = (int) ($existing['offences'] ?? 0) + 1;
                $ttl     = self::termFor($offence);
                $perm    = ($ttl === 0);

                $fw  = new Firewall();
                $res = $fw->blockIP(
                    $ip,
                    'Brute force: ' . $r['attempts'] . ' failures against ' . $r['services']
                        . ' (offence ' . $offence . ')',
                    $perm,
                    $perm ? 86400 : $ttl
                );
                // Read back. The tool's exit code says what it meant to do;
                // the deny list says what it did. A block that is not there is
                // reported as NOT blocked, and the row blockIP() wrote is taken
                // back so the Firewall page does not claim it either.
                if (!empty($res['success']) && !self::confirmBlocked($ip)) {
                    Database::query('DELETE FROM blocked_ips WHERE ip_address = ?', [$ip]);
                    $res = ['success' => false, 'readback' => true,
                            'error' => 'NOT blocked: ' . FirewallEngine::detect()
                                     . ' accepted the block but ' . $ip
                                     . ' is not in its deny list on read-back'];
                }
                if (!empty($res['success'])) {
                    Database::query(
                        'UPDATE brute_force_offenders
                            SET blocked=1, blocked_at=?, blocked_until=?, offences=?,
                                block_error=NULL, block_tried_at=?
                          WHERE ip_address=?',
                        [time(), $perm ? null : time() + $ttl, $offence, time(), $ip]
                    );
                    $blocked++;
                    Logger::warn(ExternalDefence::qualify(
                        "Brute force: blocked {$ip} after {$r['attempts']} failures"
                        . ' — offence ' . $offence . ', '
                        . ($perm ? 'permanent' : self::humanTerm($ttl))));
                } else {
                    // THE FAILURE THAT USED TO VANISH.
                    //
                    // Without this the row stayed at blocked=0 and the panel
                    // said "Watching" — which reads as a deliberate choice to
                    // observe rather than "we tried to block this and the
                    // firewall would not do it". The operator has no way to
                    // discover the difference, and the address keeps knocking.
                    $why = trim((string) ($res['error'] ?? '')) ?: 'the firewall refused the block';
                    // CSF usually knows exactly why, and says so in its own
                    // files: the address is in csf.allow, it is already in
                    // csf.deny, or CSF is in TESTING mode and flushing every
                    // rule it writes. Any of those is actionable; "refused"
                    // is not.
                    //
                    // Except when WE declined. A proxy address we refused is
                    // usually already in csf.deny from before this guard
                    // existed, so CSF would answer "already in csf.deny" and
                    // bury the only reason the operator can act on.
                    // Nor when the firewall said yes and the read-back said no:
                    // that reason is the one to show, not what CSF thinks now.
                    if (empty($res['proxy'])) {
                        if (empty($res['readback'])) {
                            $csfWhy = ExternalDefence::explainRefusal($ip);
                            if ($csfWhy !== '') { $why = $csfWhy; }
                        }
                    }
                    Database::query(
                        'UPDATE brute_force_offenders
                            SET block_error = ?, block_tried_at = ?
                          WHERE ip_address = ?',
                        [mb_substr($why, 0, 200), time(), $ip]
                    );
                    Logger::error("Brute force: could NOT block {$ip} after "
                        . "{$r['attempts']} failures — {$why}");
                    Database::insert('security_events', [
                        'type'        => 'brute_force_block_failed',
                        'severity'    => 'high',
                        'source_ip'   => $ip,
                        'target'      => (string) $r['services'],
                        'description' => 'Wanted to block ' . $ip . ' after '
                                       . $r['attempts'] . ' failures but could not: ' . $why,
                    ]);
                }
            }
        }

        // 'offenders' counts addresses actually acted on, not every row over
        // the threshold: the two differ whenever something was skipped for
        // being loopback, private or whitelisted, and reporting the larger
        // number would claim action that was deliberately not taken.
        return [
            'checked'   => count($rows),
            'offenders' => $acted,
            'skipped'   => $skipped,
            'blocked'   => $blocked,
        ];
    }

    /** A block term as an operator would say it. 0 is permanent. */
    public static function humanTerm(int $secs): string
    {
        if ($secs <= 0) { return 'permanent'; }
        // Days only past two of them: the policy is written in hours, and a
        // ladder rung shown as "1d" next to "3h" and "6h" reads as a different
        // kind of quantity rather than the next step up.
        if ($secs >= 172800 && $secs % 86400 === 0) { return ($secs / 86400) . 'd'; }
        if ($secs % 3600 === 0) { return ($secs / 3600) . 'h'; }
        if ($secs % 60 === 0)    { return ($secs / 60) . 'm'; }
        return $secs . 's';
    }

    /** Loopback and private ranges, which must never be auto-blocked. */
    private static function isLocal(string $ip): bool
    {
        if ($ip === '127.0.0.1' || $ip === '::1') { return true; }
        // A private address reaching an auth log usually means a proxy or a
        // misconfiguration, and blocking it can take the whole network out.
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) === false;
    }

    /** Collect then evaluate. This is what the scheduler calls. */
    public static function run(): array
    {
        if (!self::enabled()) {
            return ['enabled' => false, 'collected' => 0, 'offenders' => 0, 'blocked' => 0];
        }
        $collected = self::collect();

        // Before evaluating, not after: an address whose term ended must be
        // out of the blocked state by the time evaluate() looks at it, or its
        // return visit is recorded against a block that has already been
        // served and it never climbs the ladder.
        $rel = self::releaseExpired();

        $r = self::evaluate();
        self::prune();

        Database::setSetting('bf_last_run', (string) time());
        return [
            'enabled'   => true,
            'collected' => $collected,
            'offenders' => $r['offenders'],
            'blocked'   => $r['blocked'],
            'released'  => $rel['released'],
        ];
    }

    /**
     * Drop attempts older than the retention period.
     *
     * Without this the attempts table grows without limit on a server under
     * sustained attack, which is exactly the server that can least afford it.
     */
    public static function prune(): int
    {
        $days = max(1, min(90, (int) (Database::setting('bf_retention_days', '7') ?? 7)));
        $cut  = time() - ($days * 86400);
        $n    = Database::query(
            'DELETE FROM brute_force_attempts WHERE attempted_at < CAST(? AS INTEGER)', [$cut]
        )->rowCount();
        // An address that has served a term keeps its strike count for much
        // longer than its attempts are kept.
        //
        // Attempts are evidence and expire in a week. The strike count is
        // history, and pruning it on the same clock quietly reset the ladder:
        // an address released after a three-hour block goes to blocked=0, and
        // seven quiet days later its row was deleted along with the record
        // that it had ever offended. An attacker returning every eighth day
        // would have been blocked for three hours, for ever, which is the
        // behaviour the ladder exists to prevent.
        $memDays = max(1, min(365,
            (int) (Database::setting('bf_offence_memory_days', '30') ?? 30)));
        $memCut  = time() - ($memDays * 86400);

        Database::query(
            'DELETE FROM brute_force_offenders
              WHERE blocked = 0
                AND ((offences = 0 AND last_seen < CAST(? AS INTEGER))
                  OR (offences > 0 AND last_seen < CAST(? AS INTEGER)))',
            [$cut, $memCut]
        );
        return $n;
    }

    // ── Reporting ────────────────────────────────────────────────────────────

    public static function stats(): array
    {
        self::ensureSchema();
        $day  = time() - 86400;
        $week = time() - (7 * 86400);

        $sources = [];
        foreach (self::sources() as $key => $src) {
            // Panels are listed in 'panels', and only when installed: six
            // red crosses for panels this server does not run is noise.
            if (!empty($src['panel'])) { continue; }
            $path = self::sourcePath($key);
            // FTP's journal is that of the FTP server found; with none, it is not watched (SERV-122).
            $jr   = isset($src['journal']) && ($key !== 'ftp' || self::ftpServer() !== null) && LogTrust::hasJournal()
                  ? 'the journal (' . (isset($src['journal']['uid']) ? 'sshd running as root' : implode(', ', $src['journal']['units'])) . ')' : null;
            $refused = self::refusedPath($key);
            $sources[$key] = [
                'label'     => $src['label'],
                'log_found' => $path !== null || $jr !== null,
                'log_path'  => $path ?? $jr,
                'journal'   => $jr,
                // A syslog file, or one an account can write: not read for blocking (Shakaal 64).
                'refused'   => $refused,
                // Why nothing is read, when nothing is.
                'not_watched' => ($path !== null || $jr !== null) ? null
                    : ($key === 'ftp' && self::ftpServer() === null && (string) (Database::setting('bf_log_ftp', '') ?? '') === ''
                        ? 'not watched: no FTP server this version understands (pure-ftpd, vsftpd, proFTPD)'
                        : ($refused !== null ? 'not watched: ' . $refused . ', and there is no journal to read instead'
                                             : 'not watched: no readable log found')),
                'attempts_24h' => (int) (Database::fetchOne(
                    'SELECT COUNT(*) c FROM brute_force_attempts WHERE service=? AND attempted_at >= ?',
                    [$key, $day])['c'] ?? 0),
            ];
        }

        return [
            'enabled'        => self::enabled(),
            'threshold'      => self::threshold(),
            'window'         => self::window(),
            'auto_block'     => self::autoBlock(),
            'ladder'         => array_map([self::class, 'humanTerm'], self::ladder()),
            'ladder_secs'    => self::ladder(),
            // Both of these were saved by the settings form and never sent
            // back to it, so the form could not populate them. The allow-list
            // box therefore always LOOKED empty -- its placeholder is a pair of
            // RFC 5737 documentation addresses, which reads like a configured
            // list -- and "Keep records for" always showed the markup's 7.
            //
            // Saving the form posts whatever is in the boxes, so changing the
            // threshold also silently emptied the allow list and reset the
            // retention. A settings page that quietly discards settings is
            // worse than one that has none.
            // The other defences on this box. Without these the panel implies
            // it is the only thing standing between the server and the
            // internet, which on a cPanel box is simply untrue.
            'csf'            => ExternalDefence::csf(),
            'cphulk'         => ExternalDefence::cphulk(),
            // Qualifies 'blocked' below: in CSF TESTING mode that count is
            // addresses we asked CSF to block, not addresses being blocked.
            'enforcement'    => ExternalDefence::enforcement(),
            // CSF's TESTING switch is one way a block does nothing; no firewall
            // at all is the other (SERV-169).
            'enforced'       => Firewall::enforcing(),
            'whitelist'      => (string) (Database::setting('bf_whitelist', '') ?? ''),
            'allow_list'     => self::allowListPanel(),
            'retention_days' => max(1, min(90,
                                   (int) (Database::setting('bf_retention_days', '7') ?? 7))),
            'last_run'       => (int) (Database::setting('bf_last_run', '0') ?? 0),
            'attempts_24h'   => (int) (Database::fetchOne(
                'SELECT COUNT(*) c FROM brute_force_attempts WHERE attempted_at >= ?',
                [$day])['c'] ?? 0),
            'attempts_7d'    => (int) (Database::fetchOne(
                'SELECT COUNT(*) c FROM brute_force_attempts WHERE attempted_at >= ?',
                [$week])['c'] ?? 0),
            'offenders'      => (int) (Database::fetchOne(
                'SELECT COUNT(*) c FROM brute_force_offenders')['c'] ?? 0),
            'blocked'        => (int) (Database::fetchOne(
                'SELECT COUNT(*) c FROM brute_force_offenders WHERE blocked=1')['c'] ?? 0),
            'sources'        => $sources,
            'panels'         => self::panels(),
            'panels_supported' => self::supportedPanels(),
            'max_blocks_per_hour' => self::maxBlocksPerHour(),
        ];
    }

    /** Failures per day, for the chart. */
    public static function timeline(int $days = 14): array
    {
        self::ensureSchema();
        $out = [];
        for ($i = $days - 1; $i >= 0; $i--) {
            $start = strtotime('today -' . $i . ' days');
            $end   = $start + 86400;
            $out[] = [
                'date'     => date('Y-m-d', $start),
                'attempts' => (int) (Database::fetchOne(
                    'SELECT COUNT(*) c FROM brute_force_attempts WHERE attempted_at >= ? AND attempted_at < ?',
                    [$start, $end])['c'] ?? 0),
                'blocked'  => (int) (Database::fetchOne(
                    'SELECT COUNT(*) c FROM brute_force_offenders WHERE blocked_at >= ? AND blocked_at < ?',
                    [$start, $end])['c'] ?? 0),
            ];
        }
        return $out;
    }

    public static function offenders(int $limit = 100): array
    {
        self::ensureSchema();
        $rows = Database::fetchAll(
            'SELECT * FROM brute_force_offenders ORDER BY last_seen DESC LIMIT ' . max(1, min(500, $limit))
        );

        // Derived here rather than in the front end so the list, the API and
        // the logs all describe a block the same way.
        $now   = time();
        $white = self::whitelist();

        // What the REST of the server is doing about these addresses.
        //
        // A cPanel box runs lfd and usually cPHulk before this product is
        // installed. Reporting "Not blocked" while lfd dropped the address
        // minutes ago is true of us and false of the server, and it invites
        // an operator to go and fix a problem that does not exist.
        //
        // Read once for the whole page, never per row.
        require_once __DIR__ . '/ExternalDefence.php';
        $external = ExternalDefence::reconcile(
            array_map(fn($x) => (string) ($x['ip_address'] ?? ''), $rows));

        // Whether a block shown here is actually holding. In CSF TESTING mode
        // `csf -d` succeeds and the rule is flushed minutes later, and lfd
        // does not run -- so neither our "Blocked" nor "Blocked by lfd" is
        // true of the packets. Read once for the page (csf() is cached).
        $enf  = ExternalDefence::enforcement();
        $qual = $enf['qualified'] ? ['state' => $enf['state'], 'label' => $enf['label']] : null;

        foreach ($rows as &$r) {
            $off   = (int) ($r['offences'] ?? 0);
            $until = $r['blocked_until'] === null ? null : (int) $r['blocked_until'];
            $r['offences']      = $off;
            $r['blocked_until'] = $until;
            $r['permanent']     = (int) (!empty($r['blocked']) && $until === null);
            $r['expires_in']    = ($until !== null && !empty($r['blocked']))
                                    ? max(0, $until - $now) : null;
            // What the next offence will cost, which is the part that makes
            // the ladder visible instead of implied.
            $r['next_term']     = self::humanTerm(self::termFor($off + 1));

            // "Watching" used to mean four different things, and the operator
            // could not tell them apart: below the threshold, auto-block
            // switched off, a block the firewall refused, and an address on
            // the allow list. Three of those mean the product is NOT acting,
            // and one of them is a fault. Saying "Watching" for all four is
            // how an address with 398 port-scan hits sat there looking as
            // though that were the plan.
            $err = trim((string) ($r['block_error'] ?? ''));
            $ext = $external[(string) $r['ip_address']]
                   ?? ['denied_by' => null, 'allowed_by' => null, 'note' => ''];
            $r['external'] = $ext;

            if (!empty($r['blocked'])) {
                $r['state'] = ($until === null) ? 'permanent' : 'blocked';
            } elseif ($ext['denied_by'] !== null) {
                // Someone else got there first. The server IS protected from
                // this address, which is the fact that matters -- far more
                // than whose rule did it.
                $r['state'] = 'blocked_external';
                $r['state_reason'] = $ext['note'];
            } elseif ($ext['allowed_by'] === 'csf') {
                // And this is why our block is refused every single time: CSF
                // will never deny an address in csf.allow.
                $r['state'] = 'allowlisted_csf';
                $r['state_reason'] = $ext['note'];
            } elseif (self::allowedBy((string) $r['ip_address']) !== null) {
                $r['state'] = 'allowlisted';
            } elseif (strpos($err, self::NEVER_PREFIX) === 0) {
                // Protected: this server, the owner's address, a live panel
                // session. Not a fault, and must not raise the red banner.
                $r['state'] = 'protected';
            } elseif (strpos($err, self::REPORT_PREFIX) === 0) {
                $r['state'] = 'report_only';
            } elseif ($err !== '') {
                $r['state'] = (stripos($err, 'switched off') !== false)
                    ? 'monitor_only'
                    : 'block_failed';
            } else {
                $r['state'] = 'watching';
            }
            if (!isset($r['state_reason'])) { $r['state_reason'] = $err; }
            // Only on the states that claim the address is blocked.
            $r['enforcement'] = in_array($r['state'], ['blocked', 'permanent', 'blocked_external'], true)
                ? $qual : null;
            // What it would take to act, so "watching" is a number rather
            // than a mood.
            $r['threshold']    = self::threshold();
            $r['window_mins']  = (int) round(self::window() / 60);
        }
        unset($r);
        return $rows;
    }

    /** Which usernames are being tried — a spray looks different from a target. */
    public static function topTargets(int $limit = 10): array
    {
        self::ensureSchema();
        return Database::fetchAll(
            "SELECT username, COUNT(*) AS attempts
               FROM brute_force_attempts
              WHERE username IS NOT NULL AND username != '' AND attempted_at >= ?
           GROUP BY username ORDER BY attempts DESC LIMIT " . max(1, min(50, $limit)),
            [time() - 86400]
        );
    }

    /** Release an address: unblock it at the firewall and forget it. */
    public static function release(string $ip): array
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return ['success' => false, 'error' => 'Not a valid IP address', 'code' => 400];
        }
        $fw = new Firewall();
        $fw->unblockIP($ip);
        // The strike count goes too. A manual release is the operator saying
        // this address is not an attacker, so starting it back at the first
        // rung is the point rather than a side effect. An address that is
        // merely serving its term is released by releaseExpired(), which
        // deliberately keeps the count.
        Database::query('DELETE FROM brute_force_offenders WHERE ip_address=?', [$ip]);
        Database::query('DELETE FROM brute_force_attempts  WHERE ip_address=?', [$ip]);
        Logger::info('Brute force: released ' . $ip);
        return ['success' => true, 'ip' => $ip];
    }
}
