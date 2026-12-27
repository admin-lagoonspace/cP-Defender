<?php
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/BruteForce.php';
require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/ProxyRanges.php';

/**
 * Who really uses this server: addresses that signed in, or used a site as a
 * person does (SERV-183).
 *
 * WHY. A /24 block stops 256 addresses for what a few of them did. A mobile
 * carrier or an office puts many customers in one /24, and on 21 Dec 2026 an
 * automatic block locked a genuine customer out of a live server. So a range
 * is blocked only when nothing here says a customer is in it, and "could not
 * check" counts as a customer.
 *
 * WHAT COUNTS as a sign-in, kept 30 days per address:
 *   - WordPress: /wp-admin/ pages answered 200 (signed-out visitors get a
 *     redirect), a wp-login.php POST answered 302 (over plain HTTP only when
 *     the site has no HTTPS log, or it is just the redirect to HTTPS);
 *   - WooCommerce: a my-account POST answered 302, an order-received page;
 *   - cPanel, WHM, webmail: a /cpsess page with a user name, answered 200;
 *   - mail: Dovecot "Login:", Exim mail accepted from a signed-in sender;
 *   - FTP (pure-ftpd, vsftpd, proFTPD) and SSH.
 * And, looked up only when a range is about to be blocked: a visitor, that is
 * an address that loaded a site's styles, scripts or images from a page.
 *
 * TRUST. LogTrust limits which logs may BLOCK somebody. Nothing here blocks:
 * it only prevents a range block, and addresses over the limit are still
 * blocked one by one.
 *
 * BOUNDS. New bytes only, 50 MB a run; a log seen for the first time from its
 * last 8 MB. The visitor search reads the last 512 KB of site logs written in
 * the last day, 400 MB and 30 seconds at most.
 */
class SignedInUse
{
    public const KEEP_DAYS   = 30;
    public const ROWS_MAX    = 200000;
    public const MAX_BYTES   = 52428800;
    public const FIRST_BYTES = 8388608;
    /** Nothing is known on the first day, so no range is blocked on it. */
    public const LEARN_SECS  = 86400;
    public const VISIT_TAIL  = 524288;
    public const VISIT_BYTES = 419430400;
    public const VISIT_SECS  = 30;

    /** Tests: prefix for the system paths below. */
    public static $root = '';

    /**
     * Services with sign-ins: how to see one is installed, its logs, and the
     * journal units to ask when it has none.
     */
    private static function sources(): array
    {
        return [
            'cPanel' => ['detect' => ['/usr/local/cpanel/cpsrvd', '/usr/local/cpanel/cpanel'], 'units' => [],
                         'logs' => ['/usr/local/cpanel/logs/access_log']],
            'mail (Dovecot)' => ['detect' => ['/usr/sbin/dovecot'], 'units' => ['dovecot.service'],
                         'logs' => ['/var/log/maillog', '/var/log/mail.log']],
            'mail (Exim)' => ['detect' => ['/usr/sbin/exim', '/usr/sbin/exim4'], 'units' => ['exim.service', 'exim4.service'],
                         'logs' => ['/var/log/exim_mainlog', '/var/log/exim4/mainlog', '/var/log/exim/main.log']],
            'FTP' => ['detect' => ['/usr/sbin/pure-ftpd', '/usr/sbin/vsftpd', '/usr/sbin/proftpd'],
                         'units' => ['pure-ftpd.service', 'vsftpd.service', 'proftpd.service'],
                         'logs' => ['/var/log/messages', '/var/log/syslog', '/var/log/vsftpd.log', '/var/log/proftpd/proftpd.log']],
            'SSH' => ['detect' => ['/usr/sbin/sshd'], 'units' => ['sshd.service', 'ssh.service'],
                         'logs' => ['/var/log/secure', '/var/log/auth.log']],
        ];
    }

    public static function ensureSchema(): void
    {
        $db = Database::get();
        $db->exec('CREATE TABLE IF NOT EXISTS signin_seen (ip TEXT PRIMARY KEY, how TEXT NOT NULL, last INTEGER NOT NULL)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_signin_seen_last ON signin_seen(last)');
        $db->exec('CREATE TABLE IF NOT EXISTS signin_offsets (path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER)');
    }

    /** "::ffff:192.0.2.1" is 192.0.2.1; anything that is no address is null. */
    private static function ip(string $s): ?string
    {
        if (stripos($s, '::ffff:') === 0 && strpos($s, '.') !== false) { $s = substr($s, 7); }
        return filter_var($s, FILTER_VALIDATE_IP) !== false ? $s : null;
    }

    /**
     * Signed-in use in one site access-log line.
     * @param bool $redirects a 302 here may be only the redirect to HTTPS
     * @return array{0:string,1:string}|null address, how
     */
    public static function siteLine(string $l, bool $redirects): ?array
    {
        // Cheap test first: this sees every request of every site.
        if (strpos($l, 'wp-admin') === false && strpos($l, 'wp-login.php') === false
            && strpos($l, 'my-account') === false && strpos($l, 'order-received') === false) { return null; }
        if (!preg_match('#^(\S+) \S+ .*?\] "(GET|POST) (\S+)[^"]*" (\d{3})#', $l, $m)) { return null; }
        [, $ip, $method, $uri, $code] = $m;
        $path = (string) strtok($uri, '?');
        $how = null;
        if ($code === '200' && preg_match('#/wp-admin/(?:(?:network|user)/)?(?:([a-z0-9-]+)\.php)?$#', $path, $p)) {
            // Pages that answer signed-out visitors too.
            if (!in_array($p[1] ?? '', ['admin-ajax', 'admin-post', 'load-styles', 'load-scripts', 'install', 'setup-config', 'upgrade', 'maint'], true)) {
                $how = 'WordPress dashboard';
            }
        } elseif ($method === 'POST' && ($code === '302' || $code === '303') && !$redirects) {
            if (preg_match('#/wp-login\.php$#', $path)) {
                // action=lostpassword and the like also answer 302.
                if (!preg_match('/[?&]action=(?!login\b)/', $uri)) { $how = 'WordPress sign-in'; }
            } elseif (preg_match('#/my-account(?:/|$)#', $path)) {
                $how = 'shop account sign-in';
            }
        } elseif ($method === 'GET' && $code === '200' && preg_match('#/order-received/\d+#', $path)) {
            $how = 'shop order';
        }
        if ($how === null || ($a = self::ip($ip)) === null) { return null; }
        return [$a, $how];
    }

    /**
     * A successful sign-in in one line of a service's log or journal.
     * @return array{0:string,1:string}|null address, how
     */
    public static function serviceLine(string $service, string $l): ?array
    {
        $ip = '(?:::ffff:)?([0-9a-fA-F:.]+)';
        $got = null; $how = $service;
        if ($service === 'cPanel') {
            if (preg_match('#^(\S+) \S+ (\S+) \[[^\]]*\] "[A-Z]+ /cpsess\d+/\S*[^"]*" 200\b#', $l, $m) && $m[2] !== '-') { $got = $m[1]; }
        } elseif ($service === 'mail (Dovecot)') {
            if (preg_match('/-login: (?:Info: )?(?:Login|Logged in): (user=<.*)$/', rtrim($l), $m)) {
                $got = BruteForce::dovecotRip($m[1]);
                // A tail that reader does not know: any address will do, it only protects.
                if ($got === null && preg_match_all('/\brip=' . $ip . '/', $m[1], $all)) { $got = end($all[1]); }
            }
        } elseif ($service === 'mail (Exim)') {
            if (strpos($l, ' <= ') !== false && preg_match('/ H=(?:[\w.-]+ )?(?:\([^)]*\) )?\[' . $ip . '\](?::\d+)? .*?\bA=\w+:/', $l, $m)) { $got = $m[1]; }
        } elseif ($service === 'FTP') {
            if (preg_match('/\([^()@\s]*@' . $ip . '\) \[INFO\] .* is now logged in/', $l, $m)
                || preg_match('/\] OK LOGIN: Client "' . $ip . '"/', $l, $m)
                || preg_match('/\[' . $ip . '\]\)(?: -|:) USER .*: Login successful/', $l, $m)) { $got = $m[1]; }
        } elseif ($service === 'SSH') {
            if (preg_match('/\bAccepted [\w@.\/-]+ for \S+ from ' . $ip . ' port \d+/', $l, $m)) { $got = $m[1]; }
        }
        if ($got === null || ($a = self::ip($got)) === null) { return null; }
        return [$a, $how];
    }

    /** @param array<string,string> $seen address => how */
    public static function note(array $seen, int $now): void
    {
        if ($seen === []) { return; }
        self::ensureSchema();
        $db = Database::get();
        $db->beginTransaction();
        // REPLACE, not an upsert: SQLite before 3.24 has none.
        $st = $db->prepare('INSERT OR REPLACE INTO signin_seen (ip, how, last) VALUES (?, ?, ?)');
        foreach ($seen as $ip => $how) { $st->execute([(string) $ip, $how, $now]); }
        $db->commit();
    }

    /**
     * Read the services' new sign-ins. What could not be read is returned:
     * a service whose sign-ins are not visible is never "nobody signed in".
     * @return string[] services not checked, with the reason
     */
    public static function collect(int $now): array
    {
        self::ensureSchema();
        if ((int) Database::setting('signin_since', '0') === 0) { Database::setSetting('signin_since', (string) $now); }
        $budget = self::MAX_BYTES; $seen = []; $missing = [];
        foreach (self::sources() as $name => $s) {
            $there = false;
            foreach ($s['detect'] as $d) { if (@file_exists(self::$root . $d)) { $there = true; break; } }
            if (!$there) { continue; }
            $read = false; $bad = '';
            foreach ($s['logs'] as $p) {
                $p = self::$root . $p;
                if (!@is_file($p)) { continue; }
                $r = self::readNew($p, $budget, function (string $l) use ($name, &$seen) {
                    $h = self::serviceLine($name, $l);
                    if ($h !== null) { $seen[$h[0]] = $h[1]; }
                });
                if ($r === '') { $read = true; } else { $bad = $r; }
            }
            if (!$read && $bad === '' && $s['units'] && LogTrust::hasJournal()) {
                $es = LogTrust::journal(array_map(function ($u) { return '_SYSTEMD_UNIT=' . $u; }, $s['units']),
                                        'signin_cursor_' . md5($name), $now - self::LEARN_SECS);
                if ($es !== null) {
                    $read = true;
                    foreach ($es as $e) {
                        $h = self::serviceLine($name, (string) ($e['MESSAGE'] ?? ''));
                        if ($h !== null) { $seen[$h[0]] = $h[1]; }
                    }
                }
            }
            if ($bad !== '') { $missing[] = $name . ': ' . $bad; }
            elseif (!$read) { $missing[] = $name . ': no log or journal could be read'; }
        }
        self::note($seen, $now);
        Database::query('DELETE FROM signin_seen WHERE last < CAST(? AS INTEGER)', [$now - self::KEEP_DAYS * 86400]);
        Database::query('DELETE FROM signin_seen WHERE ip IN (SELECT ip FROM signin_seen ORDER BY last DESC LIMIT -1 OFFSET ' . self::ROWS_MAX . ')');
        return $missing;
    }

    /** New whole lines of one log to $each. '' when all of it was read, else why not. */
    private static function readNew(string $p, int &$budget, callable $each): string
    {
        clearstatcache(true, $p);
        $st = @stat($p);
        $fh = @fopen($p, 'rb');
        if ($st === false || $fh === false) { return $p . ' cannot be read'; }
        $size = (int) $st['size']; $ino = (int) $st['ino'];
        $o = Database::fetchOne('SELECT inode, offset FROM signin_offsets WHERE path = ?', [$p]);
        $start = $o ? (int) $o['offset'] : max(0, $size - self::FIRST_BYTES);
        if ($o && ($size < $start || ($ino !== 0 && (int) $o['inode'] !== $ino))) { $start = 0; }   // rotated
        $end = min($size, $start + max(0, $budget));
        fseek($fh, $start);
        if (!$o && $start > 0) { fgets($fh); }
        while (ftell($fh) < $end && ($l = fgets($fh, 16384)) !== false) {
            if (substr($l, -1) !== "\n" && feof($fh)) { fseek($fh, -strlen($l), SEEK_CUR); $size = (int) ftell($fh); break; }   // still being written
            $each($l);
        }
        $pos = (int) ftell($fh);
        fclose($fh);
        $budget -= $pos - $start;
        Database::query('INSERT OR REPLACE INTO signin_offsets (path, inode, offset) VALUES (?, ?, ?)', [$p, $ino, $pos]);
        return $pos < $size ? $p . ' is not read to its end yet' : '';
    }

    /** Has this been watching long enough to say that nobody signed in? */
    public static function learned(int $now): bool
    {
        $since = (int) Database::setting('signin_since', '0');
        return $since > 0 && $now - $since >= self::LEARN_SECS;
    }

    /** When and how this address last signed in, or ''. */
    public static function by(string $ip): string
    {
        self::ensureSchema();
        $r = Database::fetchOne('SELECT how, last FROM signin_seen WHERE ip = ?', [$ip]);
        return $r ? $r['how'] . ', ' . gmdate('Y-m-d', (int) $r['last']) : '';
    }

    /** An address in this range that signed in, with how and when, or ''. */
    public static function inRange(string $cidr): string
    {
        self::ensureSchema();
        // The text prefix narrows it for IPv4; the address test decides.
        $like = strpos($cidr, ':') === false ? implode('.', array_slice(explode('.', $cidr), 0, 2)) . '.%' : '%:%';
        foreach (Database::fetchAll('SELECT ip, how, last FROM signin_seen WHERE ip LIKE ? ORDER BY last DESC', [$like]) as $r) {
            if (ProxyRanges::inRange((string) $r['ip'], $cidr)) {
                return $r['ip'] . ' (' . $r['how'] . ', ' . gmdate('Y-m-d', (int) $r['last']) . ')';
            }
        }
        return '';
    }

    /**
     * An address in this IPv4 /24 that visited a site as a person does: it
     * loaded styles, scripts or images from one of the site's pages. The
     * sign-in page's own do not count, a browser-driven bot loads those.
     * @param string[] $logs
     * @return array{ip:string,site:string,complete:bool}
     */
    public static function visitor(string $cidr, array $logs, int $now): array
    {
        $none = ['ip' => '', 'site' => '', 'complete' => true];
        $pre = implode('.', array_slice(explode('.', $cidr), 0, 3)) . '.';
        $left = self::VISIT_BYTES; $stop = microtime(true) + self::VISIT_SECS;
        foreach ($logs as $p) {
            clearstatcache(true, $p);
            $st = @stat($p);
            if ($st === false || (int) $st['size'] === 0 || (int) $st['mtime'] < $now - 86400) { continue; }
            if ($left <= 0 || microtime(true) > $stop) { return ['complete' => false] + $none; }
            $fh = @fopen($p, 'rb');
            if ($fh === false) { return ['complete' => false] + $none; }
            $from = max(0, (int) $st['size'] - self::VISIT_TAIL);
            fseek($fh, $from);
            $buf = "\n" . (string) stream_get_contents($fh, self::VISIT_TAIL);
            fclose($fh);
            $left -= strlen($buf);
            for ($i = 0; ($i = strpos($buf, "\n" . $pre, $i)) !== false; $i++) {
                $e = strpos($buf, "\n", $i + 1);
                $l = substr($buf, $i + 1, $e === false ? 4096 : min(4096, $e - $i - 1));
                if (preg_match('#^(\S+) .*?\] "GET \S+\.(?:css|js|png|jpe?g|gif|webp|avif|svg|woff2?)(?:\?\S*)? [^"]*" (?:200|304) \S+ "(https?://[^"]+)"#i', $l, $m)
                    && strpos($m[2], 'wp-login.php') === false && self::ip($m[1]) !== null) {
                    return ['ip' => $m[1], 'site' => basename($p), 'complete' => true];
                }
            }
        }
        return $none;
    }
}
