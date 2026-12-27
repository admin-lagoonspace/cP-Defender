<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/ExternalDefence.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/HttpFlood.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/SiteFront.php';
require_once __DIR__ . '/VisitorBlock.php';

/**
 * ServerScrub — Bot Shield Module
 * Detects and blocks malicious bots via access log analysis and UA pattern matching
 */

class BotShield {

    /** UA pattern groups that indicate bad bots */
    private array $badBotPatterns = [
        'scanner' => '/masscan|zgrab|nuclei|nmap|nikto|sqlmap|dirbuster|gobuster|wfuzz|hydra|acunetix|nessus|qualys/i',
        'exploit' => '/(?:python-requests|curl\/)[^\s]+ .+(?:wp-login|xmlrpc)|Go-http-client.+(?:wp-admin|wp-login|xmlrpc)/i',
        // Declared SEO and search crawlers. Counted, never blocked for the name
        // (4.42.2): customers use these tools. Last, so it hides no attack.
        'scraper' => '/AhrefsBot|SemrushBot|DotBot|MJ12bot|BLEXBot|DataForSeoBot|PetalBot/i',
    ];

    /** UA patterns for legitimate crawlers — never block these */
    private array $goodBotPatterns = [
        '/Googlebot|Bingbot|Slurp|DuckDuckBot|Baiduspider|YandexBot|facebot|ia_archiver|Twitterbot/i',
    ];

    /**
     * Access log locations to try, in order. /var/log/httpd is plain Apache on
     * AlmaLinux/Rocky/RHEL (SERV-118): without it bot shield read nothing there.
     * SG_BOT_LOGS (comma-separated) replaces the list in tests.
     */
    public const LOG_PATHS = [
        '/usr/local/apache/logs/access_log',
        '/var/log/httpd/access_log',
        '/var/log/apache2/access.log',
        '/var/log/nginx/access.log',
    ];

    /**
     * Per-site logs read on top of the server-wide one (SERV-185). On cPanel
     * the server-wide log carries almost nothing, and since 18 Dec 279 of 386
     * production sites log only to /var/log/nginx/domains. The most recently
     * written logs, across Apache and nginx, a fixed number of lines each.
     */
    public const SITE_LOGS = 25;
    public const SITE_LINES = 2000;

    /**
     * Matching requests from one address, inside WINDOW, before it is blocked.
     * Until 4.42.2 ONE log line firewalled an address off every site and port
     * for 24 hours. Five, because one `curl -L` can log three (http, https,
     * www). Ten for a plain script on the login page, which people also run
     * by hand. A kind that is not listed is never blocked.
     */
    public const MIN_HITS = ['scanner' => 5, 'exploit' => 10];
    public const WINDOW = 86400;

    /** On a site where the address is signed in to wp-admin, only this many count. */
    public const SIGNED_IN_CEILING = 200;

    /** An hour first; a day when it comes back within REPEAT_DAYS. */
    public const FIRST_BLOCK = 3600;
    public const REPEAT_BLOCK = 86400;
    public const REPEAT_DAYS = 30;

    /** The Bot Shield switch in Settings. Nothing read it before 4.42.2. */
    public static function enabled(): bool
    {
        return (string) (Database::setting('bot_shield_enabled', '1') ?? '1') !== '0';
    }

    public static function logPaths(): array
    {
        $e = getenv('SG_BOT_LOGS');
        return $e !== false && $e !== '' ? explode(',', $e) : self::LOG_PATHS;
    }

    /** Lines read per run across every log, newest logs first. */
    public const MAX_LINES_PER_RUN = 50000;
    /** Logs read per run, most recently written first. */
    public const MAX_LOGS_PER_RUN  = 100;
    /** No log gets fewer lines than this while lines are left. */
    public const MIN_LINES_PER_LOG = 500;
    /** Bytes read from the end of one log, at most. */
    public const TAIL_BYTES        = 4194304;

    /**
     * The logs to read and the ones that cannot be (SERV-138). Every site's
     * own log, the web servers' access logs and cPanel's domain logs, from
     * SiteLogs: Bot Shield read one main access log, so 160 sqlmap requests
     * to a site with its own CustomLog were never seen (Shakaal 2, P2). A log
     * without user agents (common format) cannot show a bot and is listed as
     * not watched. SG_BOT_LOGS replaces the server-wide logs in tests; the
     * per-site logs (SiteLogs::all(), SERV-185) are still read beside them.
     *
     * @return array{read:string[],not_watched:array<int,array{path:string,site:?string,reason:string}>,sites:array<string,string>}
     */
    public static function logsToRead(): array
    {
        $e = getenv('SG_BOT_LOGS');
        $read = [];
        $not = [];
        if ($e !== false && $e !== '') {
            $sites = [];
            foreach (explode(',', $e) as $p) {
                // Only a log the web server writes itself, never one an account can (Shakaal 64).
                if (file_exists($p) && is_readable($p) && LogTrust::file($p) === null) { $read[] = $p; $sites[$p] = ''; }
            }
            $m = [];
            foreach (SiteLogs::all() as $p => $mt) {
                if (isset($sites[$p]) || !@is_readable($p) || LogTrust::file($p) !== null) { continue; }
                $m[$p] = (int) $mt;
            }
            arsort($m);
            foreach (array_slice(array_keys($m), 0, max(0, self::MAX_LOGS_PER_RUN - count($read))) as $p) {
                $read[] = $p; $sites[$p] = SiteLogs::siteOf($p)[0];
            }
            return ['read' => $read, 'not_watched' => [], 'sites' => $sites];
        }
        $f = SiteLogs::files();
        $not = $f['not_watched'];
        $m = [];
        $sites = [];
        foreach ($f['watched'] as $p => $meta) {
            if (empty($meta['combined'])) {
                $not[] = ['path' => $p, 'site' => $meta['site'] ?? null, 'reason' => 'format (no user agent)'];
                continue;
            }
            // Only a log the web server writes itself, never one an account can (Shakaal 64).
            if (($why = LogTrust::file($p)) !== null) {
                $not[] = ['path' => $p, 'site' => $meta['site'] ?? null, 'reason' => $why];
                continue;
            }
            $m[$p] = (int) (@filemtime($p) ?: 0);
            $from = (string) ($meta['from'] ?? '');
            $sites[$p] = $from === 'domlogs' ? SiteLogs::siteOf($p)[0]
                       : ($from === 'vhost' ? strtolower((string) ($meta['site'] ?? '')) : '');
        }
        arsort($m);
        $read = array_slice(array_keys($m), 0, self::MAX_LOGS_PER_RUN);
        return ['read' => $read, 'not_watched' => $not, 'sites' => array_intersect_key($sites, array_flip($read))];
    }

    public function __construct() {
        $this->ensureSchema();
    }

    private function ensureSchema(): void {
        Database::get()->exec("
            CREATE TABLE IF NOT EXISTS bot_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address  TEXT NOT NULL,
                user_agent  TEXT,
                uri         TEXT,
                method      TEXT,
                country     TEXT,
                threat_type TEXT,
                action      TEXT NOT NULL DEFAULT 'block',
                hits        INTEGER NOT NULL DEFAULT 1,
                timestamp   INTEGER NOT NULL DEFAULT (strftime('%s','now'))
            );

            CREATE TABLE IF NOT EXISTS bot_whitelist (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern  TEXT NOT NULL UNIQUE,
                note     TEXT,
                added_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
            );
        ");
    }

    // ── Stats ─────────────────────────────────────────────────────────────────

    public function getStats(): array {
        $today         = mktime(0, 0, 0);
        $blockedToday  = Database::fetchOne(
            "SELECT COUNT(*) as c FROM bot_events WHERE action='block' AND timestamp >= ?", [$today]
        )['c'];
        $totalBlocked  = Database::fetchOne(
            "SELECT COUNT(*) as c FROM bot_events WHERE action='block'"
        )['c'];
        $whitelisted   = Database::fetchOne("SELECT COUNT(*) as c FROM bot_whitelist")['c'];
        $lastParse     = Database::setting('bot_last_requests_analyzed', '0');
        $log           = (string) Database::setting('bot_log_file', '');
        $nLogs         = (int) (Database::setting('bot_log_count', '0') ?? 0);
        $notWatched    = json_decode((string) (Database::setting('bot_logs_not_watched', '[]') ?? '[]'), true);

        return [
            'bots_blocked_today'  => (int) $blockedToday,
            'total_blocked'       => (int) $totalBlocked,
            'whitelisted'         => (int) $whitelisted,
            'requests_analyzed'   => (int) $lastParse,
            // '' = never looked; 'none' = no access log readable, so the zero
            // above means nothing was read, not that no bots came.
            'log_file'            => $log === 'none' ? null : ($log !== '' ? $log : null),
            'log_missing'         => $log === 'none',
            // A log was found but held nothing (finding 36): on cPanel traffic
            // goes to the domlogs and Apache's own access_log is often 0 bytes.
            // Read nothing is not "no bots".
            // An incremental run that found nothing NEW in logs that hold
            // lines is not an empty log (SERV-138).
            'log_empty'           => $log !== '' && $log !== 'none' && (int) $lastParse === 0
                                     && (Database::setting('bot_last_incremental', '0') !== '1'
                                         || (int) (Database::setting('bot_log_bytes', '0') ?? 0) === 0),
            'incremental'         => Database::setting('bot_last_incremental', '0') === '1',
            'log_tried'           => self::logPaths(),
            'enabled'             => self::enabled(),
            // Qualifies both blocked counts: in CSF TESTING mode they are
            // addresses CSF accepted and then flushed.
            'enforcement'         => ExternalDefence::enforcement(),
            // CSF's TESTING switch is one way a block does nothing; no firewall
            // at all is the other (SERV-169).
            'enforced'            => Firewall::enforcing(),
            // SERV-138: how many logs the last run read, and the ones it could not.
            'log_count'           => $log === 'none' ? 0 : max($nLogs, $log !== '' ? 1 : 0),
            'logs_not_watched'    => is_array($notWatched) ? $notWatched : [],
        ];
    }

    // ── Event Fetching ────────────────────────────────────────────────────────

    /** 50 by default, 500 at most. Beyond that a page stops being a page. */
    public const MIN_PAGE = 50;
    public const MAX_PAGE = 500;

    public static function clampPage(int $n): int
    {
        return max(self::MIN_PAGE, min(self::MAX_PAGE, $n));
    }

    /**
     * One page of events, WITH the total.
     *
     * The total is the point. The previous version returned up to 100 rows and
     * the front end then silently rendered the first 50 of them, so a server
     * with thousands of events showed fifty and said nothing at all. A table
     * that shows part of the data without saying so invites exactly the wrong
     * conclusion -- that there is nothing more to see.
     *
     * @return array{items:array,total:int,limit:int,offset:int}
     */
    public function getBotEvents(int $limit = self::MIN_PAGE, int $offset = 0): array {
        $limit  = self::clampPage($limit);
        $offset = max(0, $offset);
        $total  = (int) (Database::fetchOne(
            'SELECT COUNT(*) AS c FROM bot_events')['c'] ?? 0);
        $rows = Database::fetchAll(
            'SELECT * FROM bot_events ORDER BY timestamp DESC LIMIT ? OFFSET ?',
            [$limit, $offset]
        ) ?: [];
        foreach ($rows as &$r) {
            $r['description'] = self::describe($r['threat_type'] ?? null,
                                               $r['user_agent'] ?? null);
        }
        unset($r);
        return ['items' => $rows, 'total' => $total,
                'limit' => $limit, 'offset' => $offset];
    }

    /**
     * One page of blocked addresses, WITH the total.
     *
     * Counted over the grouped set, not the rows: this groups by address, so
     * COUNT(*) on bot_events would report the number of EVENTS and the pager
     * would offer pages that do not exist.
     *
     * @return array{items:array,total:int,limit:int,offset:int}
     */
    public function getBlockedBots(int $limit = self::MIN_PAGE, int $offset = 0): array {
        $limit  = self::clampPage($limit);
        $offset = max(0, $offset);
        $total  = (int) (Database::fetchOne(
            "SELECT COUNT(*) AS c FROM (
                 SELECT ip_address FROM bot_events
                  WHERE action = 'block' GROUP BY ip_address)")['c'] ?? 0);
        $rows = Database::fetchAll(
            // threat_type was stored from the first version and never
            // selected, so every row in the panel read "bot". With exactly one
            // MAX() aggregate SQLite takes the bare columns from the matching
            // row, so this is the type and agent of the most recent hit.
            "SELECT ip_address, user_agent, threat_type, SUM(hits) as hits, country,
                    MAX(timestamp) as last_seen
             FROM bot_events
             WHERE action = 'block'
             GROUP BY ip_address
             ORDER BY last_seen DESC
             LIMIT ? OFFSET ?", [$limit, $offset]
        ) ?: [];
        // Every row here is a block, so every row carries the same qualifier.
        // Read once for the page.
        $enf  = ExternalDefence::enforcement();
        $qual = $enf['qualified'] ? ['state' => $enf['state'], 'label' => $enf['label']] : null;
        foreach ($rows as &$r) {
            $r['description'] = self::describe($r['threat_type'] ?? null,
                                               $r['user_agent'] ?? null);
            $r['enforcement'] = $qual;
        }
        unset($r);
        return ['items' => $rows, 'total' => $total,
                'limit' => $limit, 'offset' => $offset];
    }

    public function getWhitelistedBots(): array {
        return Database::fetchAll("SELECT * FROM bot_whitelist ORDER BY added_at DESC");
    }

    // ── Log Analysis ──────────────────────────────────────────────────────────

    /**
     * @param bool $incremental read only what was written since the last
     *   incremental run (the scheduler; offsets per log, rotation followed by
     *   inode, SERV-138). The panel's "Analyze" reads the latest lines instead.
     */
    public function analyzeLogs(bool $incremental = false): array {
        $logs = self::logsToRead();
        // Only a log the web server writes itself, never one an account can (Shakaal 64).
        // logsToRead() already refuses the rest; checked again where it is read.
        $logs['read'] = array_values(array_filter($logs['read'], function ($p) { return LogTrust::file($p) === null; }));
        Database::setSetting('bot_logs_not_watched', json_encode(array_slice($logs['not_watched'], 0, 50), JSON_UNESCAPED_SLASHES));
        $logFile = $logs['read'][0] ?? null;

        $siteLogs = array_values(array_filter($logs['read'], function ($p) use ($logs) { return ($logs['sites'][$p] ?? '') !== ''; }));
        $logFile  = $logs['read'][0] ?? null;

        if ($logFile === null) {
            Logger::error('BotShield: no accessible access log found');
            Database::setSetting('bot_log_file', 'none');
            Database::setSetting('bot_log_count', '0');
            Database::setSetting('bot_last_requests_analyzed', '0');
            return ['error' => 'No access log could be read (looked in ' . implode(', ', array_merge(self::logPaths(), SiteLogs::dirs() ?: SiteLogs::DIRS))
                             . ($logs['not_watched'] ? ' and ' . count($logs['not_watched']) . ' site log(s) not readable' : '')
                             . '): bots are not being watched',
                    'findings' => []];
        }

        $findings        = [];
        $requestsRead    = 0;
        $whitelistPats   = $this->getWhitelistedBots();
        $never           = HttpFlood::neverBlock();

        // At most 50,000 lines and 50 MB a run across every log, newest logs
        // first; each gets an equal share and no less than 500 lines (SERV-138).
        // Each line keeps its site and layout: one request through nginx to
        // Apache is a line in both logs, and must count once (SERV-185).
        $signed  = HttpFlood::signedIn();   // "ip|site" => last proof
        $since   = time() - HttpFlood::SESSION_TTL;
        $own    = array_flip(HttpFlood::serverIPs());
        $lines  = [];
        $left   = self::MAX_LINES_PER_RUN;
        $budget = SiteLogs::BYTES_PER_RUN;
        $share  = max(self::MIN_LINES_PER_LOG, intdiv(self::MAX_LINES_PER_RUN, count($logs['read'])));
        foreach ($logs['read'] as $p) {
            if ($left <= 0 || $budget <= 0) { break; }
            $n = min($share, $left);
            if ($incremental) {
                $r = SiteLogs::readNew('bot', $p, (int) min($budget, self::TAIL_BYTES), $n);
                $t = array_values(array_filter($r['lines'], function ($l) { return $l !== ''; }));
                $budget -= $r['bytes'];
            } else {
                $t = $this->tailFile($p, $n);
                $budget -= (int) min((int) (@filesize($p) ?: 0), self::TAIL_BYTES);
            }
            $left -= count($t);
            $fmt    = SiteLogs::parserFor($p);
            $site   = (string) ($logs['sites'][$p] ?? '');
            $layout = $site === '' ? 'server' : SiteLogs::layout($p);
            foreach ($t as $l) { $lines[] = [$l, $fmt, $site, $layout]; }
        }

        foreach ($lines as [$line, $fmt, $site, $layout]) {
            $requestsRead++;

            // The same proof of a signed-in editor that HTTP flood uses.
            if (strpos($line, '/wp-admin/') !== false && ($r = HttpFlood::parseLine($line, $fmt)) !== null
                && $r['ts'] >= $since && HttpFlood::provesSignIn($r)) {
                $k = $r['ip'] . '|' . $site;
                $signed[$k] = max($signed[$k] ?? 0, min($r['ts'], time()));
            }

            if ($fmt !== null) {
                // The vhost's own LogFormat / log_format (SERV-138).
                $p = SiteLogs::parse($line, $fmt);
                if ($p === null || $p['ua'] === '') { continue; }
                [$ip, $method, $uri, $ua] = [$p['ip'], $p['method'], $p['path'], $p['ua']];
            } else {
                // Combined Log Format:
                // 1.2.3.4 - - [date] "METHOD /uri HTTP/1.1" status size "ref" "ua"
                if (!preg_match(
                    '/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\w+)\s+(\S+)\s+\S+"\s+(\d+)\s+\S+(?:\s+"[^"]*")?\s+"([^"]*)"/',
                    $line, $m
                )) {
                    continue;
                }
                [, $ip, , $method, $uri, , $ua] = $m;
            }

            // Skip good bots
            if ($this->isGoodBot($ua)) continue;

            // Skip whitelisted patterns
            if ($this->isWhitelisted($ua, $whitelistPats)) continue;

            $threat = $this->detectThreatType($ua, $uri);
            if ($threat === null) continue;

            // The visitor, not the proxy in front of the site. The allow list,
            // this server and recent panel users are spared in runAnalysis().
            $r = HttpFlood::parseLine($line, $fmt);
            // This server and loopback are never a finding (SERV-138; testlinux:
            // 80 local sqlmap lines from 127.0.0.2 were findings).
            $vip = (string) ($r['ip'] ?? $ip);
            if (strpos($vip, '127.') === 0 || $vip === '::1' || isset($own[$vip])) continue;

            $findings[] = [
                'ip'         => $r['ip'] ?? $ip,
                'ts'         => $r['ts'] ?? 0,
                'site'       => $site,
                'layout'     => $layout,
                'user_agent' => $ua,
                'uri'        => $uri,
                'method'     => $method,
                'threat_type'=> $threat,
            ];
        }

        $server  = array_values(array_diff($logs['read'], $siteLogs));
        $summary = $server ? $server[0] . (count($server) > 1 ? ' + ' . (count($server) - 1) . ' more' : '') : '';
        if ($siteLogs) {
            $nNginx = count(array_filter($siteLogs, function ($p) { return SiteLogs::layout($p) === 'nginx'; }));
            $summary .= ($summary !== '' ? ' + ' : '') . count($siteLogs) . ' site logs (' . $nNginx . ' nginx, ' . (count($siteLogs) - $nNginx) . ' Apache)';
        }
        Database::setSetting('bot_last_requests_analyzed', (string) $requestsRead);
        Database::setSetting('bot_log_file', $summary);
        Database::setSetting('bot_log_count', (string) count($logs['read']));
        Database::setSetting('bot_last_incremental', $incremental ? '1' : '0');
        $bytes = 0;
        foreach ($logs['read'] as $p) { $bytes += (int) (@filesize($p) ?: 0); }
        Database::setSetting('bot_log_bytes', (string) $bytes);
        Logger::info("BotShield: analyzed $requestsRead log lines, found " . count($findings) . " bot hits");

        return [
            'log_file'          => $summary,
            'site_logs'         => $siteLogs,
            'log_count'         => count($logs['read']),
            'logs_not_watched'  => $logs['not_watched'],
            'requests_analyzed' => $requestsRead,
            'findings'          => $findings,
            'signed_in'         => $signed,
        ];
    }

    // ── Block / Unblock ───────────────────────────────────────────────────────

    public function blockBot(string $ip, string $ua, string $reason, int $ttl = self::REPEAT_BLOCK, array $proof = []): bool {
        try {
            // Through the firewall gate, not around it.
            //
            // This used to shell out to `csf -d` itself, which meant it
            // bypassed every check Firewall::blockIP() performs — including
            // the proxy guard added in 4.21.3, so Bot Shield could still put a
            // Cloudflare edge into csf.deny after that guard shipped. A guard
            // that each caller has to remember is a guard the next caller will
            // not have.
            //
            // The firewall is asked FIRST and the row is written only if it
            // agrees, for the same reason blockIP() checks before writing
            // blocked_ips: a panel listing an address as blocked while packets
            // from it keep arriving is the most expensive kind of wrong a
            // security tool can be.
            $fw  = $this->firewall();
            // What it did, so the block can be judged later. Old rows have none.
            $why = $reason . (isset($proof['text']) ? ': ' . $proof['text'] : '');
            $res = $fw->blockIP($ip, 'Bot Shield: ' . $why, false, $ttl, false, 'bot_shield');
            // SERV-195: through Cloudflare the block is made at the web server,
            // and is a block only once the web server has loaded it.
            if (!empty($res['queued'])) {
                try { VisitorBlock::apply(); } catch (Throwable $e) { Logger::error('Visitor blocks: ' . $e->getMessage()); }
                $st  = VisitorBlock::state($ip);
                $res = $st && $st['state'] === 'loaded' ? ['success' => true] : ['success' => false, 'error' => $st ? $st['label'] : 'web-server block not recorded'];
            }
            if (empty($res['success'])) {
                $no = trim((string) ($res['error'] ?? '')) ?: 'the firewall refused the block';
                Logger::warn("BotShield: could NOT block {$ip} — {$no} ({$why})");
                return false;
            }

            // Upsert bot_events — increment hits if already present
            $existing = Database::fetchOne(
                "SELECT id, hits FROM bot_events WHERE ip_address = ? AND action = 'block'", [$ip]
            );
            if ($existing) {
                Database::query(
                    "UPDATE bot_events SET hits = hits + 1, timestamp = strftime('%s','now'),
                     user_agent = ?, threat_type = ?, uri = ?, method = ? WHERE id = ?",
                    [$ua, $reason, $proof['uri'] ?? null, $proof['method'] ?? null, $existing['id']]
                );
            } else {
                Database::insert('bot_events', [
                    'ip_address'  => $ip,
                    'user_agent'  => $ua,
                    'uri'         => $proof['uri'] ?? null,
                    'method'      => $proof['method'] ?? null,
                    'threat_type' => $reason,
                    'action'      => 'block',
                ]);
            }

            Logger::info(ExternalDefence::qualify("BotShield: blocked bot IP $ip — $why"));
            Logger::event('bot_blocked', 'medium', $ip, 'web',
                          ExternalDefence::qualify("Bot blocked: {$why}"));
            return true;
        } catch (Exception $e) {
            Logger::error('BotShield::blockBot — ' . $e->getMessage());
            return false;
        }
    }

    /** Test seam. */
    protected function firewall(): Firewall {
        return new Firewall();
    }

    public function unblockBot(string $ip): bool {
        try {
            Database::query(
                // Dated, so requests from before the unblock cannot block it again.
                "UPDATE bot_events SET action = 'unblocked', timestamp = strftime('%s','now')
                  WHERE ip_address = ? AND action = 'block'", [$ip]
            );

            if (file_exists(CSF_BIN)) {
                exec(CSF_BIN . " -dr " . escapeshellarg($ip) . " 2>/dev/null");
            } else {
                exec(IPTABLES_BIN . " -D INPUT -s " . escapeshellarg($ip) . " -j DROP 2>/dev/null");
            }

            Logger::info("BotShield: unblocked IP $ip");
            return true;
        } catch (Exception $e) {
            Logger::error('BotShield::unblockBot — ' . $e->getMessage());
            return false;
        }
    }

    // ── Whitelist ─────────────────────────────────────────────────────────────

    public function addWhitelist(string $pattern, string $note = ''): bool {
        try {
            Database::insert('bot_whitelist', ['pattern' => $pattern, 'note' => $note]);
            Logger::info("BotShield: whitelisted pattern '$pattern'");
            return true;
        } catch (Exception $e) {
            Logger::error('BotShield::addWhitelist — ' . $e->getMessage());
            return false;
        }
    }

    public function removeWhitelist(int $id): bool {
        try {
            Database::query("DELETE FROM bot_whitelist WHERE id = ?", [$id]);
            return true;
        } catch (Exception $e) {
            Logger::error('BotShield::removeWhitelist — ' . $e->getMessage());
            return false;
        }
    }

    // ── Run Analysis ──────────────────────────────────────────────────────────

    /**
     * Read the logs and block the bots in them.
     *
     * The automatic path, so it has HTTP flood's rails (allow list, recent
     * panel addresses, this server, signed-in editors) and needs repeated
     * evidence. A block an operator asks for goes straight to blockBot().
     */
    public function runAnalysis(bool $incremental = false): array {
        if (!self::enabled()) {
            $why = 'Bot Shield is switched off in Settings: bots are not being watched';
            return ['requests_analyzed' => 0, 'findings' => 0, 'newly_blocked' => 0, 'already_blocked' => 0,
                    'log_file' => null, 'skipped' => $why, 'error' => $why];
        }

        $result = $this->analyzeLogs($incremental);
        $signed = $result['signed_in'] ?? [];
        $byIp   = [];
        foreach ($result['findings'] ?? [] as $f) { $byIp[(string) $f['ip']][] = $f; }

        $never   = $byIp ? HttpFlood::neverBlock() : [];
        // Fail safe, as HTTP flood does: with this server's own addresses
        // unknown, any of these may be the server itself.
        $selfUnknown = $byIp && !HttpFlood::knowsOwnAddresses();
        if ($selfUnknown) {
            Logger::error('BotShield: this server\'s own addresses could not be read, so nothing was blocked');
        }

        $blocked = $already = $below = $failed = $crawlers = 0;
        $spared  = [];
        SiteFront::newRun();
        foreach ($byIp as $ip => $hits) {
            $ip   = (string) $ip;
            $acts = array_filter($hits, function ($f) { return isset(self::MIN_HITS[$f['threat_type']]); });
            if (!$acts) { $crawlers++; continue; }
            $hits = $acts;
            if (HttpFlood::isLocal($ip)) { $spared[$ip] = 'local address'; continue; }
            if (($nw = HttpFlood::neverWhy($never, $ip, true)) !== null) { $spared[$ip] = $nw; continue; }
            if ($this->isBlockedNow($ip)) { $already++; continue; }

            // Only requests since the last block or unblock: the same old
            // lines are read again every hour and must not count twice.
            $last = Database::fetchOne(
                'SELECT action, timestamp, uri FROM bot_events WHERE ip_address = ? ORDER BY timestamp DESC, id DESC LIMIT 1', [$ip]);
            $from = max(time() - self::WINDOW, $last ? (int) $last['timestamp'] + 1 : 0);
            $hits = array_filter($hits, function ($f) use ($from, $last) {
                return $f['ts'] > 0 ? $f['ts'] >= $from : !$last;
            });
            if (!$hits) { continue; }

            [$type, $n, $excused] = self::evidence($ip, $hits, $signed);
            if ($type === null) {
                if ($excused > 0) { $spared[$ip] = 'signed in to wp-admin on that site'; } else { $below++; }
                continue;
            }
            if ($selfUnknown) { $spared[$ip] = 'this server\'s own addresses could not be read, so it might be one of them'; continue; }

            // SERV-192: what came through a site's own proxy is some visitor's
            // doing. Only what it asked of other sites counts against it. The
            // server-wide log ('') goes last: the site logs may name the proxy.
            $sites = array_unique(array_column($hits, 'site'));
            rsort($sites);
            $s = SiteFront::split($ip, $sites);
            if ($s['own'] || $s['unknown']) {
                $hits = array_filter($hits, function ($f) use ($s) { return in_array($f['site'], $s['other'], true); });
                [$type, $n] = self::evidence($ip, $hits, $signed);
                if ($type === null) {
                    $spared[$ip] = $s['why'];
                    SiteFront::report($ip, (string) (array_merge($s['own'], $s['unknown'])[0]), 'Bot Shield', $s['why']);
                    continue;
                }
            }

            // A row with no request on it is a one-line block from before
            // 4.42.2, or one made by hand: not a first offence.
            $repeat = $last && $last['action'] === 'block' && (string) $last['uri'] !== ''
                   && (int) $last['timestamp'] > time() - self::REPEAT_DAYS * 86400;
            $ttl   = $repeat ? self::REPEAT_BLOCK : self::FIRST_BLOCK;
            $proof = self::proof($hits, $type, $n, $ttl);
            if ($this->blockBot($ip, $proof['ua'], $type, $ttl, $proof)) {
                $blocked++;
            } else {
                $failed++;
            }
        }
        foreach (array_slice($spared, 0, 20, true) as $ip => $why) {
            Logger::info("BotShield: $ip not blocked: $why");
        }

        return [
            'requests_analyzed' => $result['requests_analyzed'] ?? 0,
            'findings'          => count($result['findings'] ?? []),
            'newly_blocked'     => $blocked,
            // Addresses, not log lines.
            'already_blocked'   => $already,
            'too_few'           => $below,
            'refused'           => $failed,
            'spared'            => $spared,
            'crawlers'          => $crawlers,
            'log_file'          => $result['log_file'] ?? null,
        ] + (isset($result['error']) ? ['error' => $result['error']] : []);
    }

    /**
     * Is there enough against this address? Per site the fuller of nginx's
     * and Apache's log, never the sum; the server-wide log may repeat the
     * site logs, so the larger of the two, not both.
     *
     * @return array{0:?string,1:int,2:int} type to block for, its requests, requests excused
     */
    private static function evidence(string $ip, array $hits, array $signed): array {
        $n = [];
        foreach ($hits as $f) {
            $n[$f['threat_type']][$f['site']][$f['layout']] = ($n[$f['threat_type']][$f['site']][$f['layout']] ?? 0) + 1;
        }
        $excused = 0;
        foreach ($n as $type => $sites) {
            $server = 0;
            $sum    = 0;
            if (!isset(self::MIN_HITS[$type])) { continue; }
            foreach ($sites as $site => $layouts) {
                $c = max($layouts);
                if ($c < self::SIGNED_IN_CEILING && self::isSignedIn($ip, (string) $site, $signed)) { $excused += $c; continue; }
                if ((string) $site === '') { $server = $c; } else { $sum += $c; }
            }
            $c = max($server, $sum);
            if ($c >= self::MIN_HITS[$type]) { return [$type, $c, $excused]; }
        }
        return [null, 0, $excused];
    }

    /**
     * The requests behind a block, for the log, the panel and the firewall
     * list. Up to three different ones, newest first. No query string: it can
     * carry a customer's password reset key.
     */
    private static function proof(array $hits, string $type, int $n, int $ttl): array {
        $clean = function (string $s, int $max): string {
            return substr((string) preg_replace('/[^\x21-\x7e ]/', '?', $s), 0, $max);
        };
        $of = array_values(array_filter($hits, function ($f) use ($type) { return $f['threat_type'] === $type; }));
        usort($of, function ($a, $b) { return $b['ts'] <=> $a['ts']; });
        $eg = [];
        foreach ($of as $f) {
            $path = $clean((string) (strtok($f['uri'], '?') ?: '/'), 80) . (strpos($f['uri'], '?') !== false ? '?...' : '');
            $k = $f['method'] . ' ' . $path;
            if (isset($eg[$k])) { continue; }
            $eg[$k] = $k . ($f['site'] !== '' ? ' on ' . $clean($f['site'], 60) : '') . ($f['ts'] ? ' at ' . date('j M H:i:s', $f['ts']) : '');
            if (count($eg) >= 3) { break; }
        }
        $ua = $of[0]['user_agent'];
        return [
            'text'   => $n . ' requests in 24 h, blocked for ' . (int) ($ttl / 3600) . ' h, agent "' . $clean($ua, 60) . '": ' . implode('; ', $eg),
            'uri'    => $clean((string) (strtok($of[0]['uri'], '?') ?: '/'), 200),
            'method' => $of[0]['method'],
            'ua'     => $ua,
        ];
    }

    /** On that site; the server-wide log does not name one, so there on any. */
    private static function isSignedIn(string $ip, string $site, array $signed): bool {
        if ($site !== '') { return isset($signed["$ip|$site"]); }
        foreach ($signed as $k => $_) { if (strpos((string) $k, "$ip|") === 0) { return true; } }
        return false;
    }

    /** A block that ended is not a block: an address let out can be blocked again. */
    private function isBlockedNow(string $ip): bool {
        $r = Database::fetchOne('SELECT permanent, expires_at FROM blocked_ips WHERE ip_address = ?', [$ip]);
        return $r && ((int) $r['permanent'] === 1 || $r['expires_at'] === null || (int) $r['expires_at'] > time());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private function isGoodBot(string $ua): bool {
        foreach ($this->goodBotPatterns as $pattern) {
            if (preg_match($pattern, $ua)) return true;
        }
        return false;
    }

    private function isWhitelisted(string $ua, array $whitelistRows): bool {
        foreach ($whitelistRows as $row) {
            $pat = $row['pattern'];
            // Support plain substring or /regex/ patterns
            if ((strpos($pat, '/') === 0)) {
                if (@preg_match($pat, $ua)) return true;
            } else {
                if (stripos($ua, $pat) !== false) return true;
            }
        }
        return false;
    }

    /**
     * The tools behind the user agents we block, in the words an operator
     * would use. Keyed on a lowercase fragment of the user agent.
     *
     * Deliberately short labels: this ends up on one line of a narrow table,
     * and a description that wraps to three lines is a description nobody
     * reads.
     */
    private const TOOL_LABELS = [
        'sqlmap'          => 'sqlmap',
        'nuclei'          => 'nuclei',
        'nikto'           => 'Nikto',
        'nmap'            => 'Nmap',
        'masscan'         => 'masscan',
        'zgrab'           => 'ZGrab',
        'dirbuster'       => 'DirBuster',
        'gobuster'        => 'Gobuster',
        'wfuzz'           => 'Wfuzz',
        'hydra'           => 'Hydra',
        'acunetix'        => 'Acunetix',
        'nessus'          => 'Nessus',
        'qualys'          => 'Qualys',
        'ahrefsbot'       => 'AhrefsBot',
        'semrushbot'      => 'SemrushBot',
        'dataforseobot'   => 'DataForSeoBot',
        'blexbot'         => 'BLEXBot',
        'petalbot'        => 'PetalBot',
        'mj12bot'         => 'MJ12bot',
        'dotbot'          => 'DotBot',
        'python-requests' => 'a Python script',
        'go-http-client'  => 'a Go program',
        'curl'            => 'curl',
    ];

    /** The recognisable tool in a user agent, or '' if none stands out. */
    public static function toolLabel(?string $ua): string
    {
        $ua = strtolower(trim((string) $ua));
        if ($ua === '' || $ua === '-') { return ''; }
        foreach (self::TOOL_LABELS as $needle => $label) {
            if (strpos($ua, $needle) !== false) { return $label; }
        }
        return '';
    }

    /**
     * One line saying what this bot was doing.
     *
     * The table used to show the word "bot" on every row — the type was being
     * stored and never selected, so the column said nothing at all. An
     * operator looking at a list of blocked addresses needs to know whether
     * they stopped a vulnerability scanner or an SEO crawler, because those
     * warrant completely different reactions.
     */
    public static function describe(?string $type, ?string $ua): string
    {
        $tool = self::toolLabel($ua);
        $via  = $tool !== '' ? ' (' . $tool . ')' : '';

        switch ((string) $type) {
            case 'scanner':
                return 'Scanning for known vulnerabilities' . $via;
            case 'scraper':
                return 'Crawling the site for its own index' . $via;
            case 'exploit':
                return 'Attacking WordPress login or XML-RPC' . $via;
        }

        // Older rows predate the type being recorded, and an empty user agent
        // is itself worth saying out loud: ordinary browsers always send one.
        if (trim((string) $ua) === '' || trim((string) $ua) === '-') {
            return 'Automated client that sent no user agent';
        }
        return 'Automated client' . $via;
    }

    private function detectThreatType(string $ua, string $uri): ?string {
        foreach ($this->badBotPatterns as $type => $pattern) {
            if ($type === 'exploit') {
                // Exploit bots: combine UA + URI for context
                if (preg_match('/python-requests|curl\//i', $ua) &&
                    preg_match('/wp-login|xmlrpc/i', $uri)) {
                    return 'exploit';
                }
                if (preg_match('/Go-http-client/i', $ua) &&
                    preg_match('/wp-admin|wp-login|xmlrpc/i', $uri)) {
                    return 'exploit';
                }
            } else {
                if (preg_match($pattern, $ua)) return $type;
            }
        }
        return null;
    }

    /**
     * Return the last $n lines of a file without loading the whole file into memory.
     */
    /**
     * The last $lines lines of a file, at most TAIL_BYTES read (SiteLogs::tail),
     * without loading the whole file. Was tail(1), which also made the test
     * Linux-only. Protected with two arguments: tests replace it.
     */
    protected function tailFile(string $path, int $lines): array {
        return array_values(array_filter(SiteLogs::tail($path, $lines, self::TAIL_BYTES) ?? [], function ($l) { return $l !== ''; }));
    }
}
