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

    private const LINE = '#^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]{3,8}) (\S+)[^"]*" (\d{3})#';
    private const LOGIN = '#^(?:/[^?\s]*)?/(?:wp-login|xmlrpc)\.php(?:\?|$)#i';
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

    /** ip => site => pages missing or refused, in the last collect(). */
    private static $misses = [];

    private static function now(): int { return self::$clock ? (int) (self::$clock)() : time(); }

    // ── Settings ────────────────────────────────────────────────────────────

    public static function enabled(): bool   { return Database::setting('wpl_enabled', '1') === '1'; }
    public static function autoBlock(): bool { return Database::setting('wpl_auto_block', '1') === '1'; }
    public static function tries(): int      { return max(5, min(1000, (int) Database::setting('wpl_tries', '20'))); }
    public static function minutes(): int    { return max(1, min(1440, (int) Database::setting('wpl_minutes', '10'))); }
    public static function blockMinutes(): int { return max(5, min(10080, (int) Database::setting('wpl_block_minutes', '60'))); }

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
        $b = basename($path);
        if (substr($b, -8) === '-ssl_log') return [substr($b, 0, -8), 'https'];
        return [$b, 'http'];
    }

    /**
     * One request line, or null.
     * @return array{ip:string,at:int,kind:string,value:string}|null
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
            return ['ip' => $ip, 'at' => $d->getTimestamp(), 'kind' => 'login', 'value' => ''];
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
            while (ftell($fh) < $end && ($line = fgets($fh, 8192)) !== false) {
                if (substr($line, -1) !== "\n") { fseek($fh, -strlen($line), SEEK_CUR); break; }   // still being written
                $lines++;
                if (strpos($line, '" 404 ') !== false || strpos($line, '" 403 ') !== false) {
                    $mip = substr($line, 0, (int) strpos($line, ' '));
                    self::$misses[$mip][$site] = (self::$misses[$mip][$site] ?? 0) + 1;
                }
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
        // A log that could not be read is a site not watched, never "no attacks".
        Database::setSetting('wpl_not_watched', (string) json_encode(array_slice($list['unreadable'], 0, 200)));
        return ['logs' => count($list['logs']), 'unreadable' => count($list['unreadable']), 'lines' => $lines,
                'hits' => $hits, 'behind' => $behind];
    }

    // ── Deciding ────────────────────────────────────────────────────────────

    /** Why this address must not be blocked, or ''. */
    public static function protectedWhy(string $ip): string
    {
        if ($ip === '127.0.0.1' || $ip === '::1') return 'loopback';
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return 'private or reserved address (a proxy or this network)';
        }
        $never = HttpFlood::neverBlock();
        if (($nw = HttpFlood::neverWhy($never, $ip, true)) !== null) return 'never blocked: ' . $nw;
        return '';
    }

    public static function evaluate(): array
    {
        self::ensureSchema();
        $now = self::now();
        $since = $now - self::minutes() * 60;
        $n = self::tries();
        $out = ['over' => 0, 'blocked' => 0, 'unconfirmed' => 0, 'failed' => 0, 'skipped' => 0, 'enumerations' => 0];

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

        foreach ($by as $ip => $r) {
            $tries = (int) $r['tries'];
            if ($tries <= $n) continue;
            $out['over']++;
            $ip = (string) $ip;
            // One decision per address while it stands: an active block, or a
            // recorded skip/failure within the window, is not repeated every minute.
            $last = Database::fetchOne('SELECT * FROM wpl_blocks WHERE ip = ? ORDER BY at DESC LIMIT 1', [$ip]);
            if ($last && (($last['status'] === 'blocked' || $last['status'] === 'unconfirmed') && (int) $last['until'] > $now
                          || $last['status'] !== 'blocked' && $last['status'] !== 'unconfirmed' && (int) $last['at'] >= $since)) {
                Database::query('UPDATE wpl_blocks SET tries = MAX(tries, ?), http = ?, https = ?, sites = ? WHERE id = ?',
                                [$tries, (int) $r['http'], (int) $r['https'], mb_substr((string) $r['sites'], 0, 1000), $last['id']]);
                continue;
            }
            $row = ['ip' => $ip, 'tries' => $tries, 'http' => (int) $r['http'], 'https' => (int) $r['https'],
                    'sites' => mb_substr((string) $r['sites'], 0, 1000), 'at' => $now, 'until' => null];
            $why = self::protectedWhy($ip);
            $held = false;
            if ($why === '') {
                $s = self::withoutOwnProxy($ip, $since, $extra[$ip] ?? []);
                if ($s['tries'] <= $n) { $why = $s['why']; $held = !$s['own']; }
                elseif ($s['why'] !== '') {
                    // Over the limit on sites it is not the proxy of: those tries decide.
                    $tries = $row['tries'] = $s['tries']; $row['http'] = $s['http']; $row['https'] = $s['https'];
                    $row['sites'] = mb_substr(implode(',', $s['sites']), 0, 1000);
                    $r['http'] = $s['http']; $r['https'] = $s['https'];
                }
            }
            $hour = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM wpl_blocks WHERE status IN ('blocked', 'unconfirmed')
                                                 AND at >= CAST(? AS INTEGER)", [$now - 3600])['c'] ?? 0);
            if ($why !== '') {
                $row['status'] = $held ? 'not_blocked' : 'skipped'; $row['reason'] = $why; $out[$held ? 'failed' : 'skipped']++;
                Logger::warn("WordPress sign-in: $ip made $tries tries; not blocked: $why");
            } elseif (!self::autoBlock()) {
                $row['status'] = 'not_blocked'; $row['reason'] = 'automatic blocking is switched off'; $out['failed']++;
            } elseif ($hour >= self::MAX_BLOCKS_H) {
                $row['status'] = 'not_blocked'; $row['reason'] = self::MAX_BLOCKS_H . ' blocks in the last hour: report only until the hour passes';
                $out['failed']++;
            } else {
                $secs = self::blockMinutes() * 60;
                $reason = 'WordPress sign-in brute force: ' . $tries . ' tries in ' . self::minutes() . ' min ('
                        . (int) $r['http'] . ' HTTP, ' . (int) $r['https'] . ' HTTPS)';
                try {
                    $res = self::$blocker ? (self::$blocker)($ip, $reason, $secs) : (new Firewall())->blockIP($ip, $reason, false, $secs, false, 'wp_login');
                } catch (Throwable $e) {
                    $res = ['success' => false, 'error' => $e->getMessage()];
                }
                if (!empty($res['queued'])) {
                    // Called blocked only once the web server has loaded it.
                    try { VisitorBlock::apply(); } catch (Throwable $e) { Logger::error('Visitor blocks: ' . $e->getMessage()); }
                    $st = VisitorBlock::state($ip);
                    $row['until'] = $now + $secs;
                    if ($st && $st['state'] === 'loaded') {
                        $row['status'] = 'blocked'; $row['reason'] = $st['label']; $out['blocked']++;
                        Logger::warn("WordPress sign-in: blocked $ip at the web server (arrives through Cloudflare) after $tries tries");
                    } elseif ($st && $st['state'] === 'pending') {
                        // Batched: loaded at the next reload; the Firewall page says when.
                        $row['status'] = 'unconfirmed'; $row['reason'] = mb_substr($st['label'], 0, 300); $out['unconfirmed']++;
                    } else {
                        $row['status'] = 'not_blocked'; $row['reason'] = mb_substr($st ? $st['label'] : 'NOT blocked: web-server block not recorded', 0, 300);
                        $out['failed']++;
                    }
                } elseif (empty($res['success'])) {
                    $row['status'] = 'not_blocked';
                    $row['reason'] = mb_substr(trim((string) ($res['error'] ?? '')) ?: 'the firewall refused the block', 0, 300);
                    $out['failed']++;
                    Logger::error("WordPress sign-in: could NOT block $ip after $tries tries: " . $row['reason']);
                } else {
                    $row['until'] = $now + $secs;
                    $deny = self::$denyList ? (self::$denyList)() : FirewallEngine::listBlocked();
                    if (in_array($ip, $deny, true)) {
                        $row['status'] = 'blocked'; $out['blocked']++;
                        Logger::warn("WordPress sign-in: blocked $ip for " . self::blockMinutes() . " min after $tries tries");
                    } else {
                        $row['status'] = 'unconfirmed';
                        $row['reason'] = 'the firewall accepted the block but ' . $ip . ' is not in its deny list';
                        $out['unconfirmed']++;
                    }
                }
            }
            Database::insert('wpl_blocks', $row);
            Database::insert('security_events', ['type' => 'wp_login_bruteforce', 'severity' => 'high', 'source_ip' => $ip,
                'target' => $row['sites'], 'timestamp' => $now,
                'description' => $tries . ' WordPress sign-in tries from ' . $ip . ' in ' . self::minutes() . ' minutes ('
                               . $row['http'] . ' HTTP, ' . $row['https'] . ' HTTPS): '
                               . ($row['status'] === 'blocked' ? 'blocked' : 'NOT blocked: ' . $row['reason'])]);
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
            if ($r['status'] === 'blocked' && (int) $r['until'] > self::now()) {
                if ($deny === null) { $deny = self::$denyList ? (self::$denyList)() : FirewallEngine::listBlocked(); }
                if (!in_array($r['ip'], $deny, true)) { $r['status'] = 'unconfirmed'; $r['reason'] = 'no longer in the firewall deny list'; }
            }
        }
        unset($r);
        return ['enabled' => self::enabled(), 'auto_block' => self::autoBlock(), 'tries' => self::tries(), 'minutes' => self::minutes(),
                'block_minutes' => self::blockMinutes(), 'last_run' => (int) Database::setting('wpl_last_run', '0'),
                'last' => json_decode((string) Database::setting('wpl_last_result', ''), true) ?: null,
                'not_watched' => json_decode((string) Database::setting('wpl_not_watched', '[]'), true) ?: [],
                'blocks' => $rows];
    }
}
