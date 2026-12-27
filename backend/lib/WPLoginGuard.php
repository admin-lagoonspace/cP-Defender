<?php
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/BruteForce.php';
require_once __DIR__ . '/HttpFlood.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/FirewallEngine.php';
require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/SiteFront.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/VisitorBlock.php';
require_once __DIR__ . '/NetworkGuard.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/SignedInUse.php';

/**
 * WordPress sign-in brute force, per address, across every site (SERV-135).
 *
 * WHY. On 18 Dec 2026 one address sent about 500 WordPress sign-in tries in
 * an hour and nothing blocked it. Nothing could have: BruteForce reads SSH,
 * cPanel, mail and FTP logs only; HttpFlood counts floods from many addresses
 * against one path (200 in 5 minutes); Bot Shield goes by user agent. No code
 * counted POSTs to wp-login.php per address at all, so a patient bot below
 * the flood line was never seen, over HTTP or HTTPS.
 *
 * WHAT COUNTS. A POST to /wp-login.php or /xmlrpc.php (under any folder) is
 * one try whatever the scheme -- cPanel logs HTTP in <domain> and HTTPS in
 * <domain>-ssl_log, and both are read -- and whatever the answer (200, 302 to
 * HTTPS, 403). admin-ajax.php, the editor and the REST API are not counted.
 * Author enumeration (GET /author/<name>/ or ?author=<N>, 5+ different values
 * from one address to one site in 10 minutes) is reported (medium) and adds a
 * try per 5 such requests.
 *
 * WHAT HAPPENS. Over N tries (default 20) in M minutes (10) from one address,
 * summed over every site, the address is blocked for T minutes (60) through
 * Firewall::blockIP (CSF with ipset where present), which already declines
 * proxies and verified crawlers. Never blocked: this server's addresses,
 * loopback and private ranges, the allow list and addresses that used the
 * panel (HttpFlood::neverBlock). A skipped block is recorded with its reason.
 * A block is called "blocked" only when the address is read back from the
 * firewall's deny list; otherwise it is "NOT blocked: <reason>" or "not
 * confirmed".
 *
 * A SITE'S OWN PROXY (SERV-192) is left alone: the tries it passed to its own
 * site are not counted against it; tries on any other site are. They are not
 * limited in another way: no per-site sign-in limit works on cPanel Apache,
 * ea-nginx and plain Linux alike, and the report says so.
 *
 * MANY ADDRESSES, FEW TRIES EACH (SERV-183). Prod, 21 Dec 2026: 60 tries
 * from about 30 addresses in one /24, 2 to 5 each, on one site, and the
 * per-address count never came near 20. Two more counts over the same window:
 * a /24 (IPv6: /48) over 40 FAILED tries is blocked as a range for 60
 * minutes; one site over 100 from 10 or more addresses is reported (high) and
 * every address over 5 is blocked. Failed is a wp-login.php POST answered with
 * the form again (200) or refused (401, 403). A redirect is a sign-in or the
 * way to HTTPS, and an xmlrpc.php answer does not say, so neither counts here.
 *
 * A range holds other people too: a mobile carrier puts hundreds of customers
 * in one /24. It is blocked only when that is shown to be safe (rangeUnsafe):
 * nobody in it signed in to anything in 30 days or visited a site in the last
 * day (SignedInUse), no crawler, proxy or known service is in it, and every
 * one of those checks could be made. Otherwise it is reported and its
 * addresses are blocked one by one. Addresses on the never-block list --
 * now also the resolvers and the update servers this machine calls, cPanel's
 * included (NetworkGuard) -- are not counted, and a range holding any of them
 * is never blocked whole: its addresses are blocked one by one. IPv6 ranges
 * are reported, not blocked whole (the firewall sets hold IPv4 ranges). The
 * reason on every block names the count that tripped: address, range or site.
 *
 * BOUNDS. Only bytes added since the last run (offset per log, reset on
 * rotation; a log seen for the first time from its last 1 MB). At most 50 MB
 * a run and 5,000 logs. At most 100 blocks an hour, then report only. Runs
 * every minute from its own cron line; flock keeps runs from overlapping.
 */
class WPLoginGuard
{
    public const LOG_DIRS     = ['/usr/local/apache/domlogs', '/var/log/nginx/domains'];
    public const MAX_BYTES    = 52428800;   // 50 MB a run
    public const FIRST_BYTES  = 1048576;    // a log seen for the first time
    public const MAX_LOGS     = 5000;
    public const MAX_BLOCKS_H = 100;
    public const AUTHOR_MIN   = 5;
    public const AUTHOR_WIN   = 600;
    public const KEEP         = 86400;
    /** Address x site rows read a run for the range and site counts (SERV-183). */
    public const MAX_AGG_ROWS = 200000;

    private const LINE = '#^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]{3,8}) (\S+)[^"]*" (\d{3})#';
    private const LOGIN = '#^(?:/[^?\s]*)?/(?:wp-login|xmlrpc)\.php(?:\?|$)#i';
    private const WP_LOGIN = '#^(?:/[^?\s]*)?/wp-login\.php(?:\?|$)#i';
    private const AUTHOR_PATH = '#/author/([^/?\s]{1,80})/?(?:\?|$)#i';
    private const AUTHOR_Q = '#[?&]author=(\d{1,9})(?:&|$)#';

    /** Test seams. */
    public static $clock = null;
    /** @var (callable(string $ip, string $reason, int $secs): array)|null */
    public static $blocker = null;
    /** @var (callable(): string[])|null the firewall's deny list, read back */
    public static $denyList = null;
    /** @var string[]|null */
    public static $dirs = null;
    /** @var array<string,string>|null the never-block list, read once a run */
    private static $never = null;
    /** @var string[] why "nobody signed in" cannot be said this run */
    private static $blind = [];
    /** CSF's folder; tests point it at fixtures. */
    public static $csfDir = '/etc/csf';

    /** ip => site => pages missing or refused, in the last collect(). */
    private static $misses = [];

    private static function now(): int { return self::$clock ? (int) (self::$clock)() : time(); }

    // ── Settings ────────────────────────────────────────────────────────────

    public static function enabled(): bool   { return Database::setting('wpl_enabled', '1') === '1'; }
    public static function autoBlock(): bool { return Database::setting('wpl_auto_block', '1') === '1'; }
    public static function tries(): int      { return max(5, min(1000, (int) Database::setting('wpl_tries', '20'))); }
    public static function minutes(): int    { return max(1, min(1440, (int) Database::setting('wpl_minutes', '10'))); }
    public static function blockMinutes(): int { return max(5, min(10080, (int) Database::setting('wpl_block_minutes', '60'))); }
    // SERV-183 defaults (analyst's, the operator may change them): a /24 over
    // 40 tries in M minutes is blocked for 60; one site over 100 tries from 10+
    // addresses blocks every address over 5 tries on it.
    public static function rangeTries(): int   { return max(10, min(100000, (int) Database::setting('wpl_range_tries', '40'))); }
    public static function rangeBlockMinutes(): int { return max(5, min(10080, (int) Database::setting('wpl_range_block_minutes', '60'))); }
    public static function siteTries(): int    { return max(20, min(100000, (int) Database::setting('wpl_site_tries', '100'))); }
    public static function siteSources(): int  { return max(2, min(10000, (int) Database::setting('wpl_site_sources', '10'))); }
    public static function sourceTries(): int  { return max(1, min(1000, (int) Database::setting('wpl_source_tries', '5'))); }

    public static function ensureSchema(): void
    {
        $db = Database::get();
        $db->exec("CREATE TABLE IF NOT EXISTS wpl_offsets (path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER, seen_at INTEGER)");
        $db->exec("CREATE TABLE IF NOT EXISTS wpl_hits (ip TEXT NOT NULL, site TEXT NOT NULL, scheme TEXT NOT NULL,
                     kind TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', minute INTEGER NOT NULL, n INTEGER NOT NULL,
                     PRIMARY KEY (ip, site, scheme, kind, value, minute))");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_wpl_hits_min ON wpl_hits(minute)");
        $db->exec("CREATE TABLE IF NOT EXISTS wpl_blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL,
                     tries INTEGER, http INTEGER, https INTEGER, sites TEXT, status TEXT NOT NULL, reason TEXT,
                     at INTEGER NOT NULL, until INTEGER)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_wpl_blocks_ip ON wpl_blocks(ip, at)");
    }

    // ── Reading the logs ────────────────────────────────────────────────────

    /** @return array{logs:string[],unreadable:string[]} */
    public static function logFiles(): array
    {
        $logs = []; $bad = [];
        // SERV-185: the shared list, each real folder once (cPanel Ubuntu links one domlogs path to the other).
        foreach (self::$dirs ?? SiteLogs::dirs() as $dir) {
            if (!@is_dir($dir)) continue;
            $top = @scandir($dir);
            if ($top === false) { $bad[] = $dir; continue; }
            foreach ($top as $e) {
                if ($e === '.' || $e === '..') continue;
                $p = "$dir/$e";
                // cPanel's piped logging keeps one folder per account.
                $files = @is_dir($p) && !is_link($p) ? (@scandir($p) ?: []) : [$e];
                $base = @is_dir($p) && !is_link($p) ? $p : $dir;
                foreach ($files as $f) {
                    if ($f === '.' || $f === '..' || !self::isAccessLog($f)) continue;
                    $fp = "$base/$f";
                    if (!@is_file($fp)) continue;
                    if (!@is_readable($fp)) { $bad[] = $fp; continue; }
                    $logs[] = $fp;
                    if (count($logs) >= self::MAX_LOGS) break 3;
                }
            }
        }
        // SERV-218: off cPanel, the web servers' own access logs, if only the
        // web server can write them (a log a site can write is said in the panel).
        foreach (SiteLogs::linuxLogs() as $fp => $_m) {
            if (count($logs) >= self::MAX_LOGS) break;
            if (!@is_readable($fp)) { $bad[] = $fp; continue; }
            if (SiteLogs::linuxTrust($fp) !== null) continue;   // said in the panel (log_warnings)
            $logs[] = $fp;
        }
        return ['logs' => $logs, 'unreadable' => $bad];
    }

    public static function isAccessLog(string $f): bool
    {
        if (!SiteLogs::isAccessLog($f)) return false;
        if ($f[0] === '.' || preg_match('/(?:bytes_log|\.gz|\.bz2|\.zip|\.bkup|\.offset|ftp_log|ftpxferlog)$/i', $f)) return false;
        if (strpos($f, '127.0.0.1') === 0 || strpos($f, 'cpanel') === 0 || strpos($f, 'proxy-subdomains') === 0) return false;
        return true;
    }

    /** The site and scheme a log is for. */
    public static function siteOf(string $path): array
    {
        if (SiteLogs::isLinuxLog($path)) return SiteLogs::siteOf($path);
        $b = basename($path);
        if (substr($b, -8) === '-ssl_log') return [substr($b, 0, -8), 'https'];
        return [$b, 'http'];
    }

    /**
     * One request line, or null.
     * @return array{ip:string,at:int,kind:string,value:string,failed?:bool}|null
     */
    public static function parse(string $line): ?array
    {
        if (!preg_match(self::LINE, $line, $m)) return null;
        $ip = $m[1];
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) return null;
        $d = DateTime::createFromFormat('d/M/Y:H:i:s O', $m[2]);
        if ($d === false) return null;
        $uri = $m[4];
        if ($m[3] === 'POST' && preg_match(self::LOGIN, $uri)) {
            // Lost-password and register forms are not password tries.
            $failed = in_array($m[5], ['200', '401', '403'], true) && preg_match(self::WP_LOGIN, $uri)
                   && !preg_match('/[?&]action=(?!login\b)/', $uri);
            return ['ip' => $ip, 'at' => $d->getTimestamp(), 'kind' => 'login', 'value' => '', 'failed' => $failed];
        }
        if ($m[3] === 'GET' && (preg_match(self::AUTHOR_PATH, $uri, $a) || preg_match(self::AUTHOR_Q, $uri, $a))) {
            return ['ip' => $ip, 'at' => $d->getTimestamp(), 'kind' => 'author', 'value' => strtolower(rawurldecode($a[1]))];
        }
        return null;
    }

    /** Read new bytes of every log into wpl_hits. */
    public static function collect(): array
    {
        self::ensureSchema();
        $list = self::logFiles();
        $budget = self::MAX_BYTES;
        $lines = 0; $hits = 0; $behind = 0;
        $agg = [];
        self::$misses = [];
        $fronts = SiteFront::known();
        $signed = [];
        $have = array_flip($list['logs']);
        $off = [];
        foreach (Database::fetchAll('SELECT path, inode, offset FROM wpl_offsets') as $o) $off[$o['path']] = $o;
        $db = Database::get();
        $save = $db->prepare('INSERT INTO wpl_offsets (path, inode, offset, seen_at) VALUES (?, ?, ?, ?)
                              ON CONFLICT(path) DO UPDATE SET inode = excluded.inode, offset = excluded.offset, seen_at = excluded.seen_at');
        foreach ($list['logs'] as $p) {
            clearstatcache(true, $p);
            $st = @stat($p);
            if ($st === false) continue;
            $size = (int) $st['size']; $ino = (int) $st['ino'];
            $o = $off[$p] ?? null;
            if ($o === null) {
                $start = max(0, $size - self::FIRST_BYTES);
            } else {
                $start = (int) $o['offset'];
                if ($size < $start || ((int) $o['inode'] !== 0 && $ino !== 0 && (int) $o['inode'] !== $ino)) $start = 0;   // rotated
            }
            if ($size === $start) { if ($o === null) $save->execute([$p, $ino, $size, self::now()]); continue; }
            if ($budget <= 0) { $behind++; continue; }
            $fh = @fopen($p, 'rb');
            if ($fh === false) { $list['unreadable'][] = $p; continue; }
            if ($start > 0) {
                fseek($fh, $start);
                // Mid-line after a first-sight seek: skip to the next line.
                if ($o === null) { fgets($fh); }
            }
            [$site, $scheme] = self::siteOf($p);
            $end = min($size, $start + $budget);
            $redirects = $scheme === 'http' && isset($have[$p . '-ssl_log']);
            while (ftell($fh) < $end && ($line = fgets($fh, 8192)) !== false) {
                if (substr($line, -1) !== "\n") { fseek($fh, -strlen($line), SEEK_CUR); break; }   // still being written
                $lines++;
                $line = SiteLogs::stripVhost($line);
                if (strpos($line, '" 404 ') !== false || strpos($line, '" 403 ') !== false) {
                    $mip = substr($line, 0, (int) strpos($line, ' '));
                    self::$misses[$mip][$site] = (self::$misses[$mip][$site] ?? 0) + 1;
                }
                $use = SignedInUse::siteLine($line, $redirects);
                if ($use !== null) $signed[$use[0]] = $use[1];
                $r = self::parse($line);
                if ($r === null) continue;
                // SERV-195: through Cloudflare the first field is the edge, which is never
                // blocked, so the attacker never was. Counted by the visitor Cloudflare names
                // (believed only from a Cloudflare address), and blocked at the web server.
                if (!isset($fronts[$r['ip']][strtolower($site)]) && ProxyRanges::nameFor($r['ip']) === 'Cloudflare'
                    && ($real = ProxyRanges::clientFromLine($line)) !== null) {
                    $r['ip'] = $real; VisitorBlock::sawVia($real, 'Cloudflare');
                }
                // Which visitor the site's own proxy names, when its log line has that. For the
                // report only: the customer controls that proxy, and must not choose whom we firewall.
                if ($r['kind'] === 'login' && isset($fronts[$r['ip']][strtolower($site)])) $r['value'] = (string) ProxyRanges::clientFromLine($line);
                $k = $r['ip'] . "\0" . $site . "\0" . $scheme . "\0" . $r['kind'] . "\0" . $r['value'] . "\0" . intdiv($r['at'], 60) * 60;
                $agg[$k] = ($agg[$k] ?? 0) + 1;
                if (!empty($r['failed'])) {
                    $k = $r['ip'] . "\0" . $site . "\0" . $scheme . "\0fail\0\0" . intdiv($r['at'], 60) * 60;
                    $agg[$k] = ($agg[$k] ?? 0) + 1;
                }
                $hits++;
            }
            $pos = (int) ftell($fh);
            fclose($fh);
            $budget -= $pos - $start;
            if ($pos < $size) $behind++;
            $save->execute([$p, $ino, $pos, self::now()]);
        }
        VisitorBlock::flushSeen();
        if ($agg) {
            $db->beginTransaction();
            $ins = $db->prepare('INSERT INTO wpl_hits (ip, site, scheme, kind, value, minute, n) VALUES (?, ?, ?, ?, ?, ?, ?)
                                 ON CONFLICT(ip, site, scheme, kind, value, minute) DO UPDATE SET n = n + excluded.n');
            foreach ($agg as $k => $n) { $ins->execute(array_merge(explode("\0", $k), [$n])); }
            $db->commit();
        }
        SignedInUse::note($signed, self::now());
        self::$blind = SignedInUse::collect(self::now());
        if ($list['unreadable']) self::$blind[] = count($list['unreadable']) . ' site log(s) cannot be read, such as ' . $list['unreadable'][0];
        if ($behind > 0) self::$blind[] = $behind . ' site log(s) not read to the end yet';
        if (count($list['logs']) >= self::MAX_LOGS) self::$blind[] = 'more than ' . self::MAX_LOGS . ' site logs, not all read';
        // A log that could not be read is a site not watched, never "no attacks".
        Database::setSetting('wpl_not_watched', (string) json_encode(array_slice($list['unreadable'], 0, 200)));
        return ['logs' => count($list['logs']), 'unreadable' => count($list['unreadable']), 'lines' => $lines,
                'hits' => $hits, 'behind' => $behind];
    }

    // ── Deciding ────────────────────────────────────────────────────────────

    /**
     * Every address and range that must never be counted or blocked: the
     * allow list, this server's addresses, anyone who used the panel
     * (HttpFlood::neverBlock), the resolvers, the update and licence servers
     * this machine calls -- cPanel's included (NetworkGuard::neverBlock,
     * SERV-164). Entries may be ranges. Read once a run.
     * @return array<string,string> entry => why
     */
    public static function neverList(): array
    {
        if (self::$never !== null) return self::$never;
        $out = [];
        foreach (HttpFlood::neverBlock() as $ip => $why) $out[(string) $ip] = (string) $why;
        // SERV-202 allow-list ranges: a /24 holding one is never blocked whole.
        foreach (BruteForce::allowList()['entries'] as $e) {
            if (strpos((string) $e, '/') !== false && !isset($out[$e])) $out[(string) $e] = 'allow list';
        }
        try {
            foreach (NetworkGuard::neverBlock() as $e) {
                if (!isset($out[$e])) $out[$e] = 'this server, its resolvers or a server it updates from';
            }
        } catch (Throwable $e) {
            Logger::warn('WordPress sign-in: the never-block list is incomplete: ' . $e->getMessage());
            self::$blind[] = 'the never-block list is incomplete';
        }
        // CSF's own allow and ignore lists, cPanel's included file with them.
        foreach (['csf.allow' => 'CSF allow list', 'csf.ignore' => 'CSF ignore list'] as $f => $why) {
            $files = [self::$csfDir . '/' . $f];
            for ($i = 0; $i < count($files) && $i < 20; $i++) {
                $raw = @is_file($files[$i]) ? (string) @file_get_contents($files[$i], false, null, 0, 1048576) : '';
                foreach (explode("\n", $raw) as $l) {
                    $l = trim((string) preg_replace('/#.*/', '', $l));
                    if (preg_match('#^Include\s+(/etc/csf)(/[\w.-]+)$#', $l, $m)) { $files[] = self::$csfDir . $m[2]; }
                    elseif (preg_match('#(?:^|=)([0-9a-fA-F:.]+(?:/\d{1,3})?)$#', $l, $m)
                            && filter_var(explode('/', $m[1])[0], FILTER_VALIDATE_IP) !== false) { $out[$m[1]] = $out[$m[1]] ?? $why; }
                }
            }
        }
        return self::$never = $out;
    }

    /** The /24 (IPv4) or /48 (IPv6) an address is in. */
    public static function rangeOf(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return long2ip(ip2long($ip) & 0xFFFFFF00) . '/24';
        }
        $b = (string) @inet_pton($ip);
        if (strlen($b) !== 16) return $ip;
        return inet_ntop(substr($b, 0, 6) . str_repeat("\0", 10)) . '/48';
    }

    /** Is $ip inside $cidr (either family). */
    public static function inRange(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $a = (string) @inet_pton($ip); $n = (string) @inet_pton((string) $net);
        if ($a === '' || strlen($a) !== strlen($n)) return false;
        $bits = $bits === null ? strlen($a) * 8 : max(0, min(strlen($a) * 8, (int) $bits));
        $full = intdiv($bits, 8);
        if (substr($a, 0, $full) !== substr($n, 0, $full)) return false;
        if ($bits % 8 === 0) return true;
        $m = (0xFF << (8 - $bits % 8)) & 0xFF;
        return (ord($a[$full]) & $m) === (ord($n[$full]) & $m);
    }

    /** Why this range must not be blocked as a whole, or ''. */
    public static function rangeProtectedWhy(string $cidr): string
    {
        [$net] = explode('/', $cidr, 2);
        foreach (self::neverList() as $e => $why) {
            $e = (string) $e;
            $hit = strpos($e, '/') === false ? self::inRange($e, $cidr)
                 : (self::inRange($net, $e) || self::inRange(explode('/', $e, 2)[0], $cidr));
            if ($hit) return 'it holds ' . $e . ' (' . $why . '): its addresses are blocked one by one, never the range';
        }
        if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return 'a private or reserved range';
        }
        return '';
    }

    /**
     * Why blocking this /24 is not shown to be safe, or ''. Everything here
     * must be answered: a check that could not run is a reason, not a pass.
     */
    public static function rangeUnsafe(string $cidr): string
    {
        $why = self::rangeProtectedWhy($cidr);
        if ($why !== '') return $why;
        $who = SignedInUse::inRange($cidr);
        if ($who !== '') return 'a customer may be in it: ' . $who . ' signed in';
        if (!SignedInUse::learned(self::now())) return 'who uses this server is known only after a day of watching';
        if (self::$blind) return 'not known who else is in it: ' . implode('; ', array_slice(self::$blind, 0, 3));
        // Last, because it reads the logs again: people who did not sign in.
        $v = SignedInUse::visitor($cidr, self::logFiles()['logs'], self::now());
        if ($v['ip'] !== '') return 'a visitor is in it: ' . $v['ip'] . ' uses ' . $v['site'];
        if (!$v['complete']) return 'not known who else is in it: the site logs could not all be searched';
        return '';
    }

    /** The decision on this target that still stands, or null. A range a person released is left alone for a day. */
    private static function standing(string $target, int $since, int $now): ?array
    {
        $last = Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY at DESC, id DESC LIMIT 1', [$target]);
        if (!$last) return null;
        if ($last['status'] === 'blocked' || $last['status'] === 'unconfirmed') return (int) $last['until'] > $now ? $last : null;
        if ($last['status'] === 'released') return (int) $last['until'] > $now - 86400 ? $last : null;
        return (int) $last['at'] >= $since ? $last : null;
    }

    /** Why this address must not be blocked, or ''. */
    public static function protectedWhy(string $ip): string
    {
        if ($ip === '127.0.0.1' || $ip === '::1') return 'loopback';
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return 'private or reserved address (a proxy or this network)';
        }
        $never = self::neverList();
        if (($nw = HttpFlood::neverWhy($never, $ip, true)) !== null) return 'never blocked: ' . $nw;
        foreach ($never as $e => $why) {
            $e = (string) $e;
            if (strpos($e, '/') !== false && self::inRange($ip, $e)) return 'never blocked: ' . $why;
        }
        return '';
    }

    public static function evaluate(): array
    {
        self::ensureSchema();
        self::$never = null;
        $now = self::now();
        $since = $now - self::minutes() * 60;
        $n = self::tries();
        $out = ['over' => 0, 'blocked' => 0, 'unconfirmed' => 0, 'failed' => 0, 'skipped' => 0, 'enumerations' => 0,
                'ranges_over' => 0, 'sites_over' => 0];

        // Author enumeration: report, and count towards the address's tries.
        $enum = Database::fetchAll("SELECT ip, site, COUNT(DISTINCT value) AS vals, SUM(n) AS reqs FROM wpl_hits
                                     WHERE kind = 'author' AND minute >= CAST(? AS INTEGER) GROUP BY ip, site", [$now - self::AUTHOR_WIN]);
        $extra = [];
        foreach ($enum as $e) {
            if ((int) $e['vals'] < self::AUTHOR_MIN) continue;
            $extra[$e['ip']][$e['site']] = intdiv((int) $e['reqs'], 5);
            $seen = Database::fetchOne("SELECT id FROM security_events WHERE type = 'wp_author_enum' AND source_ip = ? AND target = ?
                                          AND timestamp >= CAST(? AS INTEGER)", [$e['ip'], $e['site'], $now - self::AUTHOR_WIN]);
            if ($seen) continue;
            Database::insert('security_events', ['type' => 'wp_author_enum', 'severity' => 'medium', 'source_ip' => $e['ip'],
                'target' => $e['site'], 'timestamp' => $now,
                'description' => $e['ip'] . ' listed ' . $e['vals'] . ' different WordPress authors on ' . $e['site']
                               . ' in 10 minutes: collecting user names to try passwords on']);
            $out['enumerations']++;
        }

        $rows = Database::fetchAll("SELECT ip, SUM(n) AS tries, SUM(CASE WHEN scheme = 'http' THEN n ELSE 0 END) AS http,
                                           SUM(CASE WHEN scheme = 'https' THEN n ELSE 0 END) AS https,
                                           GROUP_CONCAT(DISTINCT site) AS sites
                                      FROM wpl_hits WHERE kind = 'login' AND minute >= CAST(? AS INTEGER) GROUP BY ip", [$since]);
        $by = [];
        foreach ($rows as $r) $by[$r['ip']] = $r;
        foreach ($extra as $ip => $x) {
            $by[$ip] = $by[$ip] ?? ['ip' => $ip, 'tries' => 0, 'http' => 0, 'https' => 0, 'sites' => ''];
            $by[$ip]['tries'] = (int) $by[$ip]['tries'] + array_sum($x);
        }
        SiteFront::newRun();

        // 1. One address over N tries, summed over every site (SERV-135).
        foreach ($by as $ip => $r) {
            $tries = (int) $r['tries'];
            if ($tries <= $n) continue;
            $out['over']++;
            $http = (int) $r['http']; $https = (int) $r['https']; $sitesTxt = (string) $r['sites'];
            if (self::protectedWhy((string) $ip) === '') {
                // SERV-192: tries a site's own proxy passed to its own site are not counted against it.
                $s = self::withoutOwnProxy((string) $ip, $since, $extra[$ip] ?? []);
                if ($s['why'] !== '' && $s['tries'] <= $n) {
                    $st = $s['own'] ? 'skipped' : 'not_blocked';
                    if ($st === 'not_blocked') $out['failed']++;
                    Logger::warn("WordPress sign-in: $ip made $tries tries; not blocked: " . $s['why']);
                    self::record((string) $ip, $tries, $http, $https, $sitesTxt, 'address', $tries . ' tries in ' . self::minutes() . ' min',
                                 $st, $s['why'], $since, $now, $out);
                    continue;
                }
                if ($s['why'] !== '') {
                    // Over the limit on sites it is not the proxy of: those tries decide.
                    $tries = $s['tries']; $http = $s['http']; $https = $s['https']; $sitesTxt = implode(',', $s['sites']);
                }
            }
            self::act((string) $ip, $tries, $http, $https, $sitesTxt,
                      'address', $tries . ' tries in ' . self::minutes() . ' min', self::blockMinutes() * 60, $since, $now, $out);
        }

        // 2 and 3 (SERV-183): many addresses, a few tries each. Prod, 21 Dec
        // 2026: 60 tries from about 30 addresses in one /24, 2 to 5 each, on
        // one site -- no address came near 20 and nothing was blocked. An
        // address on the never-block list is not counted towards either.
        $per = Database::fetchAll("SELECT ip, site, SUM(n) AS tries, SUM(CASE WHEN scheme = 'http' THEN n ELSE 0 END) AS http,
                                          SUM(CASE WHEN scheme = 'https' THEN n ELSE 0 END) AS https
                                     FROM wpl_hits WHERE kind = 'fail' AND minute >= CAST(? AS INTEGER)
                                    GROUP BY ip, site LIMIT " . self::MAX_AGG_ROWS, [$since]);
        $src = []; $ranges = []; $sites = [];
        $fronts = SiteFront::known();
        foreach ($per as $p) {
            $ip = (string) $p['ip'];
            if (self::protectedWhy($ip) !== '') continue;
            // SERV-192: a site's own proxy passing its visitors' tries to that site is not one of them.
            if (isset($fronts[$ip][strtolower((string) $p['site'])])) continue;
            $t = (int) $p['tries'];
            $s = $src[$ip] ?? ['tries' => 0, 'http' => 0, 'https' => 0, 'sites' => []];
            $s['tries'] += $t; $s['http'] += (int) $p['http']; $s['https'] += (int) $p['https']; $s['sites'][$p['site']] = true;
            $src[$ip] = $s;
            $g = self::rangeOf($ip);
            $ranges[$g]['tries'] = ($ranges[$g]['tries'] ?? 0) + $t;
            $ranges[$g]['http']  = ($ranges[$g]['http'] ?? 0) + (int) $p['http'];
            $ranges[$g]['https'] = ($ranges[$g]['https'] ?? 0) + (int) $p['https'];
            $ranges[$g]['ips'][$ip] = true;
            $ranges[$g]['sites'][$p['site']] = true;
            $sites[$p['site']]['tries'] = ($sites[$p['site']]['tries'] ?? 0) + $t;
            $sites[$p['site']]['ips'][$ip] = ($sites[$p['site']]['ips'][$ip] ?? 0) + $t;
        }
        $min = self::sourceTries();
        $covered = [];   // ranges blocked this run: their addresses need no block of their own
        $one = function (string $ip, string $scope, string $what) use (&$src, &$covered, $min, $since, $now, &$out) {
            $s = $src[$ip] ?? null;
            if ($s === null || $s['tries'] <= $min) return;
            foreach ($covered as $c) { if (self::inRange($ip, $c)) return; }
            // Six typing mistakes by a customer during somebody else's attack.
            $use = SignedInUse::by($ip);
            if ($use !== '') {
                self::record($ip, $s['tries'], $s['http'], $s['https'], implode(',', array_keys($s['sites'])), 'address', $what,
                             'skipped', 'it signed in here before (' . $use . ')', $since, $now, $out);
                return;
            }
            self::act($ip, $s['tries'], $s['http'], $s['https'], implode(',', array_keys($s['sites'])), $scope,
                      $what . '; this address ' . $s['tries'] . ' tries', self::blockMinutes() * 60, $since, $now, $out);
        };

        // 2. One /24 over 40 tries in M minutes: the range is blocked for 60 minutes.
        foreach ($ranges as $g => $r) {
            if ($r['tries'] <= self::rangeTries()) continue;
            $out['ranges_over']++;
            $what = $r['tries'] . ' failed tries from ' . count($r['ips']) . ' addresses in ' . $g . ' in ' . self::minutes() . ' min';
            $sitesTxt = implode(',', array_keys($r['sites']));
            if (strpos($g, ':') !== false) {
                // IPv6: the firewall engine holds IPv4 ranges only. Reported, and
                // the addresses over the per-source line are blocked one by one.
                self::record($g, $r['tries'], $r['http'], $r['https'], $sitesTxt, 'range', $what, 'skipped',
                             'an IPv6 range cannot be blocked whole here; its addresses over ' . $min . ' tries are blocked one by one', $since, $now, $out);
                foreach (array_keys($r['ips']) as $ip) $one((string) $ip, 'range', $what);
                continue;
            }
            $st = self::standing($g, $since, $now);
            if ($st !== null && in_array($st['status'], ['blocked', 'unconfirmed', 'released'], true)) {
                Database::query('UPDATE wpl_blocks SET tries = MAX(tries, ?) WHERE id = ?', [$r['tries'], $st['id']]);
                $covered[] = $g;
                continue;
            }
            // Judged once a window: the visitor search reads many logs.
            $why = $st !== null ? (string) $st['reason'] : self::rangeUnsafe($g);
            if ($why !== '') {
                if ($st === null) self::record($g, $r['tries'], $r['http'], $r['https'], $sitesTxt, 'range', $what, 'skipped', $why, $since, $now, $out);
                foreach (array_keys($r['ips']) as $ip) $one((string) $ip, 'range', $what);
                continue;
            }
            $st = self::act($g, $r['tries'], $r['http'], $r['https'], $sitesTxt, 'range', $what,
                            self::rangeBlockMinutes() * 60, $since, $now, $out, array_map('strval', array_keys($r['ips'])));
            if ($st === 'blocked' || $st === 'unconfirmed') $covered[] = $g;
        }

        // 3. One site over 100 tries from 10+ addresses: reported (high), and
        // every address over 5 tries on it is blocked.
        foreach ($sites as $site => $s) {
            if ($s['tries'] <= self::siteTries() || count($s['ips']) < self::siteSources()) continue;
            $out['sites_over']++;
            $what = $s['tries'] . ' failed tries on ' . $site . ' from ' . count($s['ips']) . ' addresses in ' . self::minutes() . ' min';
            $seen = Database::fetchOne("SELECT id FROM security_events WHERE type = 'wp_login_site_attack' AND target = ?
                                          AND timestamp >= CAST(? AS INTEGER)", [$site, $since]);
            if (!$seen) {
                Database::insert('security_events', ['type' => 'wp_login_site_attack', 'severity' => 'high', 'source_ip' => '',
                    'target' => $site, 'timestamp' => $now,
                    'description' => 'WordPress sign-in attack on one site: ' . $what
                                   . '; addresses over ' . $min . ' tries are blocked']);
            }
            foreach ($s['ips'] as $ip => $t) $one((string) $ip, 'site', $what);
        }
        return $out;
    }

    /**
     * The address's tries on sites it is not the proxy of, and why the others
     * are left out ('' when none is).
     */
    private static function withoutOwnProxy(string $ip, int $since, array $extra): array
    {
        $by = [];
        foreach (Database::fetchAll("SELECT site, scheme, value, SUM(n) AS n FROM wpl_hits WHERE kind = 'login' AND ip = ?
                                       AND minute >= CAST(? AS INTEGER) GROUP BY site, scheme, value", [$ip, $since]) as $h) {
            $by[$h['site']][$h['scheme']] = ($by[$h['site']][$h['scheme']] ?? 0) + (int) $h['n'];
            $by[$h['site']]['n'] = ($by[$h['site']]['n'] ?? 0) + (int) $h['n'];
            if ($h['value'] !== '') $by[$h['site']]['from'][$h['value']] = ($by[$h['site']]['from'][$h['value']] ?? 0) + (int) $h['n'];
        }
        foreach ($extra as $site => $x) $by[$site]['n'] = ($by[$site]['n'] ?? 0) + $x;
        uasort($by, function ($a, $b) { return $b['n'] <=> $a['n']; });
        $s = SiteFront::split($ip, array_keys($by));
        $o = ['tries' => 0, 'http' => 0, 'https' => 0, 'sites' => $s['other'], 'own' => (bool) $s['own'], 'why' => ''];
        foreach ($s['other'] as $site) {
            $o['tries'] += $by[$site]['n']; $o['http'] += $by[$site]['http'] ?? 0; $o['https'] += $by[$site]['https'] ?? 0;
        }
        if (!$s['own'] && !$s['unknown']) return $o;
        $o['why'] = $s['why'];
        if (!$s['own']) return $o;
        $o['why'] .= '. Its sign-in tries on that site are not limited';
        $from = [];
        foreach ($s['own'] as $site) foreach ($by[$site]['from'] ?? [] as $v => $c) $from[$v] = ($from[$v] ?? 0) + $c;
        if ($from) {
            arsort($from);
            $t = [];
            foreach (array_slice($from, 0, 5, true) as $v => $c) $t[] = "$v ($c)";
            $o['why'] .= '; the proxy names these visitors: ' . implode(', ', $t);
        }
        return $o;
    }

    /** One decision row and its event, without touching the firewall. */
    private static function record(string $target, int $tries, int $http, int $https, string $sites, string $scope, string $what,
                                   string $status, string $reason, int $since, int $now, array &$out): void
    {
        $last = Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY at DESC LIMIT 1', [$target]);
        if ($last && $last['status'] === $status && (int) $last['at'] >= $since) return;
        if ($status === 'skipped') $out['skipped']++;
        Database::insert('wpl_blocks', ['ip' => $target, 'tries' => $tries, 'http' => $http, 'https' => $https,
            'sites' => mb_substr($sites, 0, 1000), 'status' => $status, 'reason' => $reason, 'at' => $now, 'until' => null]);
        Database::insert('security_events', ['type' => 'wp_login_bruteforce', 'severity' => 'high', 'source_ip' => $target,
            'target' => mb_substr($sites, 0, 1000), 'timestamp' => $now,
            'description' => 'WordPress sign-in brute force (' . $scope . '): ' . $what . ': NOT blocked as a ' . $scope . ': ' . $reason]);
    }

    /** Is this in the firewall's deny list, as itself: x.x.x.0 alone is one address, not the /24. */
    private static function inDeny(string $target, array $deny): bool
    {
        return in_array($target, $deny, true) || (strpos($target, '/') === false && in_array($target . '/32', $deny, true));
    }

    /**
     * Decide on one address or range: block it, or record why not. One
     * decision per target while it stands: an active block, or a recorded
     * skip/failure within the window, is not repeated every minute.
     * @return string the status recorded or standing
     */
    private static function act(string $target, int $tries, int $http, int $https, string $sites, string $scope, string $what,
                                int $secs, int $since, int $now, array &$out, array $seen = []): string
    {
        $isRange = strpos($target, '/') !== false;
        $last = self::standing($target, $since, $now);
        if ($last !== null) {
            Database::query('UPDATE wpl_blocks SET tries = MAX(tries, ?), http = ?, https = ?, sites = ? WHERE id = ?',
                            [$tries, $http, $https, mb_substr($sites, 0, 1000), $last['id']]);
            return (string) $last['status'];
        }
        $row = ['ip' => $target, 'tries' => $tries, 'http' => $http, 'https' => $https,
                'sites' => mb_substr($sites, 0, 1000), 'at' => $now, 'until' => null];
        $why = $isRange ? self::rangeProtectedWhy($target) : self::protectedWhy($target);
        $hour = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM wpl_blocks WHERE status IN ('blocked', 'unconfirmed')
                                             AND at >= CAST(? AS INTEGER)", [$now - 3600])['c'] ?? 0);
        // The block reason names the aggregation: address, range or site (SERV-183).
        $reason = 'WordPress sign-in brute force (' . $scope . '): ' . $what . ' (' . $http . ' HTTP, ' . $https . ' HTTPS)';
        if ($why !== '') {
            $row['status'] = 'skipped'; $row['reason'] = $why; $out['skipped']++;
            Logger::warn("WordPress sign-in: $target ($scope) $what; not blocked: $why");
        } elseif (!self::autoBlock()) {
            $row['status'] = 'not_blocked'; $row['reason'] = 'automatic blocking is switched off'; $out['failed']++;
        } elseif ($hour >= self::MAX_BLOCKS_H) {
            $row['status'] = 'not_blocked'; $row['reason'] = self::MAX_BLOCKS_H . ' blocks in the last hour: report only until the hour passes';
            $out['failed']++;
        } else {
            try {
                if (self::$blocker) {
                    $res = (self::$blocker)($target, $reason, $secs);
                } elseif ($isRange) {
                    $res = (new Firewall())->blockRange($target, $reason, $secs, 'wp_login', $seen);
                } else {
                    $res = (new Firewall())->blockIP($target, $reason, false, $secs, false, 'wp_login');
                }
            } catch (Throwable $e) {
                $res = ['success' => false, 'error' => $e->getMessage()];
            }
            if (!$isRange && !empty($res['queued'])) {
                // SERV-195: arrives through Cloudflare; called blocked only once the web server has loaded it.
                try { VisitorBlock::apply(); } catch (Throwable $e) { Logger::error('Visitor blocks: ' . $e->getMessage()); }
                $vb = VisitorBlock::state($target);
                $row['until'] = $now + $secs;
                if ($vb && $vb['state'] === 'loaded') {
                    $row['status'] = 'blocked'; $row['reason'] = $vb['label']; $out['blocked']++;
                    Logger::warn("WordPress sign-in: blocked $target ($scope) at the web server (arrives through Cloudflare): $what");
                } elseif ($vb && $vb['state'] === 'pending') {
                    $row['status'] = 'unconfirmed'; $row['reason'] = mb_substr($vb['label'], 0, 300); $out['unconfirmed']++;
                } else {
                    $row['status'] = 'not_blocked'; $row['reason'] = mb_substr($vb ? $vb['label'] : 'NOT blocked: web-server block not recorded', 0, 300);
                    $out['failed']++;
                }
            } elseif (empty($res['success'])) {
                $row['status'] = 'not_blocked';
                $row['reason'] = mb_substr(trim((string) ($res['error'] ?? '')) ?: 'the firewall refused the block', 0, 300);
                $out['failed']++;
                Logger::error("WordPress sign-in: could NOT block $target ($scope): " . $row['reason']);
            } else {
                $row['until'] = $now + $secs;
                $deny = self::$denyList ? (self::$denyList)() : FirewallEngine::listBlocked();
                if (self::inDeny($target, $deny)) {
                    $row['status'] = 'blocked'; $out['blocked']++;
                    Logger::warn("WordPress sign-in: blocked $target ($scope) for " . intdiv($secs, 60) . " min: $what");
                } else {
                    $row['status'] = 'unconfirmed';
                    $row['reason'] = 'the firewall accepted the block but ' . $target . ' is not in its deny list';
                    $out['unconfirmed']++;
                }
            }
        }
        $row['reason'] = isset($row['reason']) ? $row['reason'] : $reason;
        Database::insert('wpl_blocks', $row);
        Database::insert('security_events', ['type' => 'wp_login_bruteforce', 'severity' => 'high', 'source_ip' => $target,
            'target' => $row['sites'], 'timestamp' => $now,
            'description' => 'WordPress sign-in brute force (' . $scope . '): ' . $what . ' from ' . $target . ' ('
                           . $http . ' HTTP, ' . $https . ' HTTPS): '
                           . ($row['status'] === 'blocked' ? 'blocked' : 'NOT blocked: ' . $row['reason'])]);
        return $row['status'];
    }

    public static function prune(): void
    {
        $cut = self::now() - self::KEEP;
        Database::query('DELETE FROM wpl_hits WHERE minute < CAST(? AS INTEGER)', [$cut]);
        Database::query('DELETE FROM wpl_blocks WHERE at < CAST(? AS INTEGER)', [self::now() - 30 * 86400]);
        Database::query('DELETE FROM wpl_offsets WHERE seen_at < CAST(? AS INTEGER)', [self::now() - 30 * 86400]);
    }

    public static function run(): array
    {
        if (!self::enabled()) return ['enabled' => false];
        $c = self::collect();
        $e = self::evaluate();
        SiteFront::watchMisses(self::$misses);
        self::prune();
        Database::setSetting('wpl_last_run', (string) self::now());
        Database::setSetting('wpl_last_result', (string) json_encode($c + $e));
        return ['enabled' => true] + $c + $e;
    }

    /** For the panel: recent decisions, and what is not watched. */
    public static function panel(): array
    {
        self::ensureSchema();
        $rows = Database::fetchAll('SELECT ip, tries, http, https, sites, status, reason, at, until FROM wpl_blocks ORDER BY at DESC LIMIT 200');
        // A block is "blocked" only while it is in the firewall's deny list now.
        $deny = null;
        foreach ($rows as &$r) {
            if ($r['status'] === 'blocked' && (int) $r['until'] <= self::now()) { $r['status'] = 'expired'; }
            if ($r['status'] === 'blocked') {
                if ($deny === null) { $deny = self::$denyList ? (self::$denyList)() : FirewallEngine::listBlocked(); }
                if (!self::inDeny((string) $r['ip'], $deny)) { $r['status'] = 'unconfirmed'; $r['reason'] = 'no longer in the firewall deny list'; }
            }
        }
        unset($r);
        return ['enabled' => self::enabled(), 'auto_block' => self::autoBlock(), 'tries' => self::tries(), 'minutes' => self::minutes(),
                'block_minutes' => self::blockMinutes(),
                'range_tries' => self::rangeTries(), 'range_block_minutes' => self::rangeBlockMinutes(),
                'site_tries' => self::siteTries(), 'site_sources' => self::siteSources(), 'source_tries' => self::sourceTries(), 'last_run' => (int) Database::setting('wpl_last_run', '0'),
                'last' => json_decode((string) Database::setting('wpl_last_result', ''), true) ?: null,
                'not_watched' => json_decode((string) Database::setting('wpl_not_watched', '[]'), true) ?: [],
                // SERV-218: a web server log a site could write is not read: said, not skipped.
                'log_warnings' => SiteLogs::linuxWarnings(),
                'blocks' => $rows];
    }
}
