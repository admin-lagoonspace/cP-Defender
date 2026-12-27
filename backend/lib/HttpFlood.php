<?php

/**
 * HTTP flood and scanner detection, from the web logs.
 *
 * WHY THIS EXISTS
 * ---------------
 * On 2026-10-27 a single address took all eight cores of a live server to
 * load 22 with 1.2% idle. Nothing in this product noticed.
 *
 *   185.177.72.49  — 1,963 of 2,000 requests on one vhost, brute-forcing
 *                    filenames across EVERY site on the box looking for
 *                    leaked secrets: /.env, /.git/config, /settings.py,
 *                    /stack.json, ~/.aws/credentials
 *
 * Every one of those requests was a 404. That is precisely why it was
 * invisible: no failed logins, no malware on disk, no 500s, nothing any
 * existing check watches. But WordPress handles 404s IN PHP, so each miss was
 * a full framework boot plus database queries. Thousands of them, across
 * seven pools, is the whole machine.
 *
 * A separate, smaller event the same day: ~10 addresses sending 509 of 2,000
 * requests to /xmlrpc.php on one vhost. XML-RPC is cheap to send and
 * expensive to serve — system.multicall attempts hundreds of password guesses
 * in a single request — so a handful of hosts can saturate a server.
 *
 * WHY BOT SHIELD MISSED BOTH
 * --------------------------
 *   1. it reads /var/log/nginx/access.log, which on a cPanel box carries
 *      almost nothing — per-vhost traffic goes to /var/log/nginx/domains/*
 *   2. it classifies by USER-AGENT, and neither attack had a distinctive one
 *
 * So this detector keys on shape rather than identity:
 *
 *   A. 404 STORM      one IP, many misses, several vhosts  -> scanner
 *   B. ENDPOINT FLOOD many IPs, one costly path            -> xmlrpc/wp-login
 *   C. RATE           one IP far above everyone else       -> brute hammer
 *
 * BOUNDS. This runs on a box that is, by definition, already in trouble when
 * it matters. It reads the N most recently written vhost logs, tails a fixed
 * number of lines from each, and considers only lines inside the window. It
 * never scans a log whole: /var/log/nginx/domains was 5.4 GB on the server
 * this was written for.
 */

declare(strict_types=1);


/* Pulls in what it uses, rather than trusting the caller to have done
 * it. UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/BruteForce.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/TrustedSoftware.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/ExternalDefence.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/WAFScanBlock.php';
require_once __DIR__ . '/SiteFront.php';
require_once __DIR__ . '/VisitorBlock.php';
require_once __DIR__ . '/GoodBots.php';
require_once __DIR__ . '/ShellProbes.php';
require_once __DIR__ . '/SiteLogs.php';

class HttpFlood
{
    /** Per-vhost logs, which is where cPanel actually records traffic. */
    private const LOG_DIRS = ['/var/log/nginx/domains', '/usr/local/apache/domlogs'];
    /** log path => site, for logs found without cPanel (their name is not the site's). */
    private static $logSite = [];

    /** Most recently written logs to look at. */
    private const MAX_LOGS = 25;

    /** Lines tailed from each. More than the ceiling below, or a busy site's log could never show it. */
    private const MAX_LINES = 12000;

    /** After this many lines in a row older than the window, the rest of a log is history. */
    private const OLD_RUN = 50;

    /** Volume alone, per window. 600 firewalled a customer editing their own site (21 Dec 2026). */
    public const RATE_DEFAULT = 3000;

    /** Volume that is blocked even from a signed-in session: 30 requests a second for five minutes. */
    private const RATE_CEILING = 9000;

    /** How long a proven wp-admin session is remembered, and how many are. */
    public const SESSION_TTL = 28800;
    private const SESSION_MAX = 500;

    /**
     * wp-admin screens that call auth_redirect(): WordPress answers 200 only
     * to somebody signed in and 302 to wp-login.php to everybody else. Left
     * out on purpose, because anyone gets 200 from them: admin-ajax.php,
     * admin-post.php, async-upload.php, load-scripts.php, load-styles.php,
     * install.php, upgrade.php, setup-config.php, maint/repair.php.
     */
    private const SIGNED_IN_SCREENS = '#^/(?:[A-Za-z0-9._~-]+/)*wp-admin/(?:network/|user/)?'
        . '(?:(?:index|post|post-new|edit|upload|media-new|edit-tags|term|edit-comments|comment|admin|plugins|themes|'
        . 'customize|site-editor|nav-menus|widgets|users|user-edit|user-new|profile|tools|update-core|'
        . 'options-[a-z]+)\.php)?$#';

    /** Files the web server sends itself. */
    private const STATIC_EXT = '/\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg|pdf)$/i';

    /** Bytes read per log, so a single enormous line cannot blow memory. */
    private const MAX_BYTES = 4194304;   // 4 MB

    /** Paths worth counting on their own: cheap to request, costly to serve. */
    public const COSTLY_PATHS = [
        '/xmlrpc.php', '/wp-login.php', '/wp-cron.php', '/wp-comments-post.php',
        '/xmlrpc.php?rsd', '/wp-json/wp/v2/users',
    ];

    /** Paths that only ever mean somebody is hunting for secrets. */
    public const SECRET_PATHS = [
        '/.env', '/.git/config', '/.git/HEAD', '/settings.py', '/stack.json',
        '/config.json', '/credentials', '/.aws/credentials', '/server-status',
        '/.ssh/id_rsa', '/docker-compose.yml', '/wp-config.php.bak',
    ];

    // ── Settings ────────────────────────────────────────────────────────────

    public static function enabled(): bool
    {
        return (Database::setting('hf_enabled', '1') ?? '1') === '1';
    }

    /** Detect only, never block. The honest default for a new auto-blocker. */
    public static function monitorOnly(): bool
    {
        return (Database::setting('hf_monitor_only', '0') ?? '0') === '1';
    }

    public static function window(): int
    {
        return max(60, min(3600, (int) (Database::setting('hf_window', '300') ?? 300)));
    }

    /** 404s from one address, within the window, before it is a scanner. */
    public static function missThreshold(): int
    {
        return max(10, min(10000, (int) (Database::setting('hf_miss_threshold', '100') ?? 100)));
    }

    /** Requests from one address, within the window, before it is a hammer. */
    public static function rateThreshold(): int
    {
        return max(20, min(100000, (int) (Database::setting('hf_rate_threshold', (string) self::RATE_DEFAULT) ?? self::RATE_DEFAULT)));
    }

    /** Requests from one address that nothing excuses, a signed-in session included. */
    public static function rateCeiling(): int
    {
        return max(self::RATE_CEILING, 3 * self::rateThreshold());
    }

    /**
     * Does this log line prove a signed-in WordPress session? Judged by the
     * server's answer, never by what was asked for: an attacker can request
     * /wp-admin/ all day and gets a 302. A site that answers 200 to every
     * address would fool this, and so would anyone with a real account on the
     * site, which is why rateCeiling() still applies.
     */
    public static function provesSignIn(array $r): bool
    {
        if ($r['method'] !== 'GET' || $r['status'] !== 200) { return false; }
        $bare = strtok($r['path'], '?');
        return $bare !== false && preg_match(self::SIGNED_IN_SCREENS, $bare) === 1;
    }

    /**
     * A file served without PHP. By status as well as name: WordPress answers
     * a made-up /x.css itself (404 or 301), and /index.php/x.css is PHP.
     */
    public static function isStaticHit(array $r): bool
    {
        if (!in_array($r['method'], ['GET', 'HEAD'], true) || !in_array($r['status'], [200, 206, 304], true)) { return false; }
        $bare = strtok($r['path'], '?');
        return $bare !== false && stripos($bare, '.php/') === false && preg_match(self::STATIC_EXT, $bare) === 1;
    }

    /**
     * Sessions proven on earlier runs: "ip|site" => when. An editor open for
     * an hour sends only admin-ajax.php, and the page load that proves the
     * session is by then outside the lines read.
     * @return array<string,int>
     */
    public static function signedIn(): array
    {
        $out = [];
        $j = json_decode((string) (Database::setting('hf_signed_in', '') ?? ''), true);
        foreach (is_array($j) ? $j : [] as $k => $t) {
            if (is_int($t) && $t > time() - self::SESSION_TTL && $t <= time()) { $out[(string) $k] = $t; }
        }
        return $out;
    }

    /** Hits on one costly endpoint, within the window, before it is a flood. */
    public static function endpointThreshold(): int
    {
        return max(20, min(100000, (int) (Database::setting('hf_endpoint_threshold', '200') ?? 200)));
    }

    /** SERV-217: distinct web-shell probe paths from one address, within probeWindow(), before a block. */
    public static function probeThreshold(): int
    {
        return max(3, min(1000, (int) (Database::setting('hf_probe_paths', '10') ?? 10)));
    }

    /** The same, when none of its probes carried a user agent. */
    public static function probeThresholdNoUa(): int
    {
        return max(3, min(self::probeThreshold(), (int) (Database::setting('hf_probe_paths_noua', '5') ?? 5)));
    }

    public static function probeWindow(): int
    {
        return max(60, min(3600, (int) (Database::setting('hf_probe_window', '600') ?? 600)));
    }

    public static function probeBlockSeconds(): int
    {
        return max(300, min(2592000, (int) (Database::setting('hf_probe_block_secs', '3600') ?? 3600)));
    }

    /** Distinct probe paths kept per address: enough for any threshold and the samples. */
    private const PROBE_PATHS_MAX = 200;

    /** How long a block lasts. */
    public static function blockSeconds(): int
    {
        return max(300, min(2592000, (int) (Database::setting('hf_block_secs', '3600') ?? 3600)));
    }

    // ── Safety rails ────────────────────────────────────────────────────────

    /**
     * Addresses this must never block, whatever they do.
     *
     * An automatic blocker that locks the administrator out of the server it
     * is defending has done more damage than the attack. On the day this was
     * written the operator's own address appeared in the logs with 261
     * requests in a 2,000-line sample — comfortably inside some of these
     * thresholds.
     *
     * Three sources, all of them deliberate:
     *   - the Brute Force allow list, so one list governs both
     *   - this server's own addresses, read from the interfaces
     *   - any address with a live authenticated panel session
     */
    /**
     * Why $ip is never blocked, or null: an entry of neverBlock(), or a range
     * of the allow list (SERV-202; neverBlock() holds exact addresses only).
     * $prevented: the caller knows a block was due, so it is counted for the
     * entry (the flood guard asks before judging, and does not count).
     */
    public static function neverWhy(array $never, string $ip, bool $prevented = false): ?string
    {
        $by = BruteForce::allowedBy($ip);
        if ($by !== null && $prevented) { BruteForce::notePrevented($by, $ip); }
        if (isset($never[$ip])) { return $never[$ip]; }
        if ($by === null) { return null; }
        return 'allow list (' . $by . ')';
    }

    public static function neverBlock(): array
    {
        $out = [];

        foreach (BruteForce::whitelist() as $ip => $_) { $out[$ip] = 'allow list'; }

        foreach (self::serverIPs() as $ip) { $out[$ip] = 'this server'; }

        // JetBackup's servers, without anybody having to list them.
        foreach (TrustedSoftware::serviceAddresses() as $ip) { $out[$ip] = 'JetBackup on this server works with it'; }

        // Whoever has used the panel recently. Blocking them would end the
        // session that could undo the block.
        //
        // Recorded explicitly rather than read from a sessions table: this
        // product authenticates against cPanel and keeps no session table of
        // its own, so the first version of this queried a table that does not
        // exist — a safety rail that would have thrown on every run.
        foreach (self::recentAdminIPs() as $ip => $when) {
            $out[$ip] = 'used the panel ' . max(0, (int) round((time() - $when) / 60))
                      . ' minute(s) ago';
        }

        return $out;
    }

    /** How long a panel visit protects an address. */
    private const ADMIN_IP_TTL = 86400;

    /** @return array<string,int> ip => last seen */
    public static function recentAdminIPs(): array
    {
        $raw = (string) (Database::setting('hf_admin_ips', '') ?? '');
        $out = [];
        $now = time();
        foreach (explode(',', $raw) as $pair) {
            $pair = trim($pair);
            if ($pair === '' || strpos($pair, '|') === false) { continue; }
            [$ip, $ts] = explode('|', $pair, 2);
            $ip = trim($ip); $ts = (int) $ts;
            if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) { continue; }
            if ($now - $ts > self::ADMIN_IP_TTL) { continue; }
            $out[$ip] = $ts;
        }
        return $out;
    }

    /**
     * Note that an administrator reached the panel from this address.
     *
     * Called on every authenticated API request. Cheap: it writes only when
     * the address is new or the record is more than an hour stale, so a busy
     * panel does not turn into a settings write per request.
     */
    public static function rememberAdminIp(string $ip): void
    {
        $ip = trim($ip);
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) { return; }
        if (self::isLocal($ip)) { return; }

        $known = self::recentAdminIPs();
        if (isset($known[$ip]) && (time() - $known[$ip]) < 3600) { return; }

        $known[$ip] = time();
        // Newest first, bounded, so one roaming admin cannot grow this setting
        // without limit.
        arsort($known);
        $known = array_slice($known, 0, 20, true);

        $parts = [];
        foreach ($known as $k => $t) { $parts[] = $k . '|' . $t; }
        Database::setSetting('hf_admin_ips', implode(',', $parts));
    }

    /**
     * This machine's own addresses, loopback included.
     *
     * Read from /proc and cPanel's files, no command run. This used to run
     * `ip`, which is in /usr/sbin; cron gives a job PATH=/usr/bin:/bin, so
     * from the scheduler it found nothing, said nothing, and the server
     * blocked its own address on 20 and 21 Dec 2026.
     */
    public static function serverIPs(): array
    {
        return array_merge(['127.0.0.1', '::1'], WAFScanBlock::serverAddresses());
    }

    /** False when not one address of this server could be read: then nothing may be blocked. */
    public static function knowsOwnAddresses(): bool
    {
        return WAFScanBlock::serverAddresses() !== [];
    }

    /** Loopback and private ranges are never an external attacker. */
    public static function isLocal(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return true; }
        return filter_var($ip, FILTER_VALIDATE_IP,
                          FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    // ── Reading the logs ────────────────────────────────────────────────────

    /**
     * The vhost logs most likely to contain current traffic.
     *
     * Most recently MODIFIED, not largest. Sorting by size picks logs that
     * were huge months ago: on the server this was written for, the biggest
     * files were autodiscover logs eleven days stale, and sampling those
     * showed nothing while the live attack was in a smaller file.
     *
     * Byte logs and the internal 127.0.0.1 / cpanel logs are excluded: they
     * are not request logs and would only add noise.
     */
    public static function logFiles(int $max = self::MAX_LOGS): array
    {
        // SERV-185: one list across BOTH folders and cPanel's per-account
        // folders. This returned the first folder that had files, so with
        // /var/log/nginx/domains present Apache's domlogs were never read.
        $keep = [];
        $cpanel = false;
        // SERV-218: and the web server's own access logs off cPanel.
        $cp = SiteLogs::all();
        foreach ($cp + SiteLogs::linuxLogs() as $f => $_m) {
            $base = basename($f);
            if (strpos($base, 'bytes_log') !== false) { continue; }
            if (!@is_readable($f)) { continue; }
            // Only a log Apache/nginx writes itself, never one an account can (Shakaal 64).
            if (LogTrust::file($f) !== null) { continue; }
            if (SiteLogs::isLinuxLog($f) && SiteLogs::linuxTrust($f) !== null) { continue; }   // said in the panel
            $keep[$f] = (int) (@filemtime($f) ?: 0);
            if (isset($cp[$f])) { $cpanel = true; }
        }
        // 4.43.0 merge: SERV-218's default access logs no longer stand in for
        // SERV-138's per-site list (each site's own log, its format, its site);
        // without cPanel domain logs both are read, each under its own checks.
        if (!$cpanel) {
            // No cPanel domain logs (SERV-138): every site's own log and the web
            // servers' access logs, from SiteLogs. Before this a server without
            // cPanel read 0 logs and showed no flood through 160 scanner requests.
            foreach (SiteLogs::files()['watched'] as $f => $meta) {
                if (LogTrust::file($f) !== null) { continue; }
                if (SiteLogs::isLinuxLog($f) && SiteLogs::linuxTrust($f) !== null) { continue; }
                $keep[$f] = (int) (@filemtime($f) ?: 0);
                if (!empty($meta['site'])) { self::$logSite[$f] = strtolower((string) $meta['site']); }
            }
        }
        arsort($keep);
        return array_slice(array_keys($keep), 0, max(1, $max));
    }

    /**
     * Logs that exist but cannot be read, with why (SERV-138): "not watched:
     * format", never "no attacks". Only where the cPanel domain logs are not
     * the source. @return array<int,array{path:string,site:?string,reason:string}>
     */
    public static function notWatched(): array
    {
        foreach (SiteLogs::dirs() as $dir) {
            if (@glob($dir . '/*')) { return []; }
        }
        return array_slice(SiteLogs::files()['not_watched'], 0, 50);
    }

    /**
     * The window's lines of one log. When the live file was rotated inside
     * the window -- read whole and its first line is still inside it -- the
     * end of the rotated copy is read too, so a rotation mid-attack loses no
     * lines. $budget is the bytes left this run and is reduced.
     *
     * @return string[]
     */
    public static function windowLines(string $file, int $cutoff, int &$budget): array
    {
        $size  = (int) (@filesize($file) ?: 0);
        $bytes = (int) min(self::MAX_BYTES, max(0, $budget));
        $lines = static::tail($file, self::MAX_LINES, $bytes);
        $fmt   = SiteLogs::parserFor($file);
        $budget -= min($size, $bytes);
        if ($size > $bytes || count($lines) >= self::MAX_LINES || $budget <= 0) { return $lines; }
        $first = null;
        foreach ($lines as $l) {
            if ($l === '') { continue; }
            $r = static::parseLine($l, $fmt);
            if ($r !== null) { $first = $r['ts']; break; }
        }
        if ($first !== null && $first > 0 && $first <= $cutoff) { return $lines; }
        $old = SiteLogs::rotatedSibling($file);
        if ($old === null) { return $lines; }
        $more  = (int) min(self::MAX_BYTES, $budget);
        $prev  = static::tail($old, self::MAX_LINES - count($lines), $more);
        $budget -= (int) min((int) (@filesize($old) ?: 0), $more);
        return array_merge($prev, $lines);
    }

    /** Last N lines of a file, capped in bytes. Never reads a log whole. */
    public static function tail(string $file, int $lines, int $maxBytes): array
    {
        $fh = @fopen($file, 'rb');
        if ($fh === false) { return []; }
        $size = @filesize($file);
        if ($size === false) { @fclose($fh); return []; }
        $read = (int) min($size, $maxBytes);
        if ($size > $read) { @fseek($fh, $size - $read); }
        $buf = (string) @stream_get_contents($fh);
        @fclose($fh);
        if ($buf === '') { return []; }
        $all = explode("\n", $buf);
        // The first line is probably a fragment, since we seeked mid-file.
        if (count($all) > 1 && $size > $read) { array_shift($all); }
        return array_slice($all, -$lines);
    }

    /** SERV-196: a request naming a crawler GoodBots can verify by DNS. Only a reason to check its address, never proof. */
    public const CLAIM_RX = '/googlebot|google-inspectiontool|adsbot-google|bingbot|bingpreview|msnbot|slurp|yandex|baiduspider|duckduckbot|applebot|gptbot|claudebot/i';

    /** The user agent of a combined-log line ('' when there is none). */
    private static function uaOf(string $line): string
    {
        return preg_match('/"[^"]*"\s+\d{3}\s+\S+\s+"(?:[^"\\\\]|\\\\.)*"\s+"((?:[^"\\\\]|\\\\.)*)"/', $line, $m) ? $m[1] : '';
    }

    /**
     * Parse one combined-log line.
     *
     * @return array{ip:string,ts:int,method:string,path:string,status:int}|null
     */
    public static function parseLine(string $line, ?array $fmt = null): ?array
    {
        if ($fmt !== null) {
            // The vhost's own LogFormat / log_format (SERV-138).
            $p = SiteLogs::parse($line, $fmt);
            if ($p === null) { return null; }
            $m = [1 => $p['ip'], 3 => $p['method'], 4 => $p['path'], 5 => (string) $p['status']];
            $ts = $p['ts'];
        } else {
            // SERV-218: Debian's other_vhosts_access.log puts "host:port" first.
            $line = SiteLogs::stripVhost($line);
            if (!preg_match(
                    '/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})/',
                    $line, $m)) {
                return null;
            }
            $ts = strtotime(str_replace(':', ' ', substr($m[2], 0, 11)) . substr($m[2], 11));
            if ($ts === false) { $ts = 0; }
        }

        // Who actually sent this request.
        //
        // When a site is behind a CDN the first field is the CDN's edge, not a
        // visitor, and counting requests by that field merges thousands of
        // unrelated people into one apparent attacker. On a live server that
        // put two Cloudflare edges into csf.deny.
        //
        // If the proxy recorded the originating address in the line, act on
        // that. If it did not, keep the edge: the block gate declines proxy
        // addresses and says why, which tells the operator their logs need
        // real-client addresses — far more useful than discarding the line and
        // showing nothing at all.
        $ip    = $m[1];
        $proxy = ProxyRanges::nameFor($ip);
        if ($proxy !== null) {
            $real = ProxyRanges::clientFromLine($line);
            // SERV-195: remembered, so a block of it goes to the web server.
            if ($real !== null) { $ip = $real; VisitorBlock::sawVia($real, $proxy); }
        }

        return ['ip' => $ip, 'ts' => $ts, 'method' => $m[3],
                'path' => $m[4], 'status' => (int) $m[5],
                'via' => $proxy];
    }

    // ── Detection ───────────────────────────────────────────────────────────

    /**
     * Look for the three shapes.
     *
     * Read-only. Returns what it WOULD act on; enforce() does the acting, so
     * the panel can show findings without anything being blocked.
     */
    public static function analyse(): array
    {
        $window  = static::window();
        $cutoff  = time() - $window;
        // static::, not self:: — late static binding, so the log source can be
        // overridden by a subclass. Without it the replay test that proves
        // this detector catches the real 2026-10-27 attack silently read the
        // production log directories instead of its fixtures, found nothing,
        // and would have "passed" against a detector that did not work.
        $logs    = static::logFiles();
        $never   = static::neverBlock();
        $budget  = SiteLogs::BYTES_PER_RUN;

        $seen    = [];   // ip => site => layout => counters
        $hits    = [];   // costly path => ip => site => layout => n
        $names   = [];   // ip => secret paths asked for
        $signed  = self::signedIn();   // "ip|site" => last proof
        $since   = time() - self::SESSION_TTL;
        $scanned = 0;
        // SERV-196: verified crawlers are left out before counting.
        $crawled = [];   // crawler => requests not counted
        GoodBots::newRun();
        // SERV-217: web-shell path probes, whatever the answer was.
        ShellProbes::newRun();
        $probeOn  = ShellProbes::available();
        $pCutoff  = time() - static::probeWindow();
        $oldest   = min($cutoff, $pCutoff);
        $probes   = [];  // ip => ['paths' => path => true, 'sites' => site => n, 'ua' => bool]
        $live     = [];  // possible live web shells: "site|path" => details
        $probeReq = 0;

        foreach ($logs as $file) {
            [$site] = isset(self::$logSite[$file]) ? [self::$logSite[$file]] : SiteLogs::siteOf($file);
            $layout = SiteLogs::layout($file);
            $old    = 0;
            if ($budget <= 0) { break; }
            $fmt = SiteLogs::parserFor($file);
            // Newest first; a rotation inside the window adds the rotated copy's end (SERV-138).
            foreach (array_reverse(static::windowLines($file, $cutoff, $budget)) as $line) {
                if ($line === '') { continue; }
                if ($old >= self::OLD_RUN && strpos($line, '/wp-admin/') === false) { continue; }
                $r = static::parseLine($line, $fmt);
                if ($r === null) { continue; }
                $ip = $r['ip'];

                if ($r['ts'] >= $since && self::provesSignIn($r)) {
                    $k = $ip . '|' . $site;
                    $signed[$k] = max($signed[$k] ?? 0, min($r['ts'], time()));
                }

                // A line with no usable timestamp is counted: refusing it
                // would silently drop whole logs whose format differs
                // slightly, and under-counting an attack is the failure that
                // matters here.
                if ($r['ts'] > 0 && $r['ts'] < $oldest) { $old++; continue; }
                $old = 0;
                // Older than the flood window but inside the probe window:
                // looked at for probes only.
                $probeOnly = $r['ts'] > 0 && $r['ts'] < $cutoff;
                $isProbe = $probeOn && ($r['ts'] <= 0 || $r['ts'] >= $pCutoff) && ShellProbes::matches($r['path']);
                if ($probeOnly && !$isProbe) { continue; }
                if (!$probeOnly) { $scanned++; }

                // A verified crawler (published range, or a crawler name
                // confirmed by forward-checked reverse DNS) following dead
                // links is not an attack: not counted, and nothing logged per
                // request. A client that only claims the name is counted.
                $ua = self::uaOf($line);
                if (($bot = GoodBots::verifiedCrawler($ip, (bool) preg_match(self::CLAIM_RX, $ua))) !== null) {
                    if (!$probeOnly) { $crawled[$bot] = ($crawled[$bot] ?? 0) + 1; }
                    continue;
                }

                if ($isProbe) {
                    $bp = strtolower(ShellProbes::bare($r['path']));
                    $disk = ShellProbes::onDisk($site, $r['path']);
                    if ($disk !== null && $disk['exists']) {
                        // The site has this file: not a probe of it. Answered
                        // 200 and not known clean, it may be a live web shell.
                        if ($r['status'] === 200 && !$disk['clean'] && count($live) < 50) {
                            $live[$site . '|' . $bp] = ['site' => $site, 'path' => $bp, 'file' => $disk['file'],
                                                        'ip' => $ip, 'flagged' => $disk['flagged']];
                        }
                    } else {
                        $probeReq++;
                        if (!isset($probes[$ip])) { $probes[$ip] = ['paths' => [], 'sites' => [], 'ua' => false]; }
                        if (count($probes[$ip]['paths']) < self::PROBE_PATHS_MAX) { $probes[$ip]['paths'][$bp] = true; }
                        $probes[$ip]['sites'][$site] = ($probes[$ip]['sites'][$site] ?? 0) + 1;
                        if ($ua !== '' && $ua !== '-') { $probes[$ip]['ua'] = true; }
                    }
                }
                if ($probeOnly) { continue; }

                if (!isset($seen[$ip][$site][$layout])) {
                    $seen[$ip][$site][$layout] = ['total' => 0, 'misses' => 0, 'secrets' => 0, 'volume' => 0, 'dynamic' => 0];
                }
                $c = &$seen[$ip][$site][$layout];
                $c['total']++;
                if ($r['status'] === 404 || $r['status'] === 403) { $c['misses']++; }
                if (!self::isStaticHit($r)) {
                    $c['dynamic']++;
                    if ($r['status'] !== 304) { $c['volume']++; }
                }

                $bare = strtok($r['path'], '?');
                if ($bare === false) { $bare = $r['path']; }

                foreach (self::SECRET_PATHS as $s) {
                    if (stripos($bare, $s) !== false) {
                        $c['secrets']++;
                        $names[$ip][$bare] = true;
                        break;
                    }
                }
                unset($c);
                foreach (self::COSTLY_PATHS as $p) {
                    if (strcasecmp($bare, strtok($p, '?') ?: $p) === 0) {
                        $hits[$p][$ip][$site][$layout] = ($hits[$p][$ip][$site][$layout] ?? 0) + 1;
                        break;
                    }
                }
            }
        }

        // One request through nginx to Apache is a line in BOTH logs of the
        // site: take the fuller log, never the sum, or every threshold is
        // halved for the sites that log twice.
        $byIp = [];
        foreach ($seen as $ip => $sites) {
            $ip = (string) $ip;
            $t = ['total' => 0, 'misses' => 0, 'secrets' => 0, 'volume' => 0, 'dynamic' => 0, 'signed' => 0,
                  'by_site' => [], 'vhosts' => $sites, 'paths' => $names[$ip] ?? []];
            foreach ($sites as $site => $layouts) {
                foreach (['total', 'misses', 'secrets', 'volume', 'dynamic'] as $f) {
                    $n = max(array_column($layouts, $f));
                    // Work in a proven wp-admin session is not volume, on that site only.
                    if ($f === 'volume' && isset($signed[$ip . '|' . $site])) { $t['signed'] += $n; continue; }
                    $t[$f] += $n;
                    $t['by_site'][$site][$f] = $n;
                }
            }
            $byIp[$ip] = $t;
        }
        $byPath = [];
        foreach ($hits as $path => $ips) {
            foreach ($ips as $ip => $sites) {
                $byPath[$path][$ip] = array_sum(array_map('max', $sites));
            }
        }

        $findings = [];

        // SERV-217: web-shell path probes, before the other shapes: the more
        // specific reason. Local addresses and the never-block list (hosting
        // software on this server, the panel's users) are never counted.
        $probed = [];
        $probeAddrs = 0;
        foreach ($probes as $ip => $p) {
            $ip = (string) $ip;
            if (self::isLocal($ip) || self::neverWhy($never, $ip) !== null) { continue; }
            $probeAddrs++;
            $n = count($p['paths']);
            $noUa = !$p['ua'];
            if ($n < ($noUa ? self::probeThresholdNoUa() : self::probeThreshold())) { continue; }
            $sites = count($p['sites']);
            $c = $byIp[$ip] ?? ['total' => 0, 'misses' => 0, 'secrets' => 0, 'by_site' => []];
            $f = self::finding($ip, 'shell_probe',
                'web-shell path probes: ' . $n . ' distinct path(s) on ' . $sites . ' site(s) in '
              . round(static::probeWindow() / 60) . ' minute(s)' . ($noUa ? ', no user agent' : '')
              . ' — such as ' . implode(', ', array_slice(array_keys($p['paths']), 0, 5)),
                $c, $sites);
            $f['total'] = max((int) $f['total'], array_sum($p['sites']));
            $f['probe_sites'] = $p['sites'];
            $f['secs'] = static::probeBlockSeconds();
            $findings[] = $f;
            $probed[$ip] = true;
        }

        // A + C: per-address shapes.
        foreach ($byIp as $ip => $c) {
            $ip = (string) $ip;
            if (isset($probed[$ip])) { continue; }
            if (self::isLocal($ip) || self::neverWhy($never, $ip) !== null) { continue; }

            $vhosts = count($c['vhosts']);

            // A. 404 storm. The one that took the server down, and the one
            // nothing else watches: thousands of misses leave no trace in any
            // error count, yet each is a full PHP boot on WordPress.
            if ($c['misses'] >= self::missThreshold()) {
                $findings[] = self::finding($ip, 'scanner',
                    $c['misses'] . ' not-found responses across ' . $vhosts
                  . ' site(s) in ' . round($window / 60) . ' minute(s)'
                  . ($c['secrets'] > 0
                      ? ' — including ' . $c['secrets'] . ' request(s) for secrets '
                        . 'such as ' . implode(', ', array_slice(array_keys($c['paths']), 0, 3))
                      : ''),
                    $c, $vhosts);
                continue;
            }

            // C. Sheer rate. Static files, 304s and signed-in wp-admin work
            // are left out, up to a ceiling no person reaches.
            $over = $c['volume'] >= self::rateThreshold();
            if ($over || $c['dynamic'] >= self::rateCeiling()) {
                $findings[] = self::finding($ip, 'rate',
                    ($over ? $c['volume'] : $c['dynamic']) . ' requests across ' . $vhosts . ' site(s) in '
                  . round($window / 60) . ' minute(s), static files not counted'
                  . (!$over && $c['signed'] > 0 ? ' (over the ceiling for a signed-in session)' : ''), $c, $vhosts);
            }
        }

        // B. Endpoint floods: many addresses onto one costly path. Each sender
        // may be modest on its own, which is exactly why a per-IP rate rule
        // never catches this.
        $endpoints = [];
        foreach ($byPath as $path => $ips) {
            $total = array_sum($ips);
            if ($total < self::endpointThreshold()) { continue; }
            arsort($ips);
            $endpoints[] = [
                'path'    => $path,
                'total'   => $total,
                'sources' => count($ips),
                'top'     => array_slice($ips, 0, 10, true),
            ];
        }

        return [
            'scanned'   => $scanned,
            'logs'      => count($logs),
            'window'    => $window,
            'findings'  => $findings,
            'signed_in' => $signed,
            'endpoints' => $endpoints,
            'monitor_only' => self::monitorOnly(),
            'protected' => count($never),
            'crawlers'  => $crawled,
            'probes'    => ['on' => $probeOn, 'requests' => $probeReq, 'addresses' => $probeAddrs,
                            'over' => count($probed), 'live' => array_values($live)],
        ];
    }

    private static function finding(string $ip, string $kind, string $why,
                                    array $c, int $vhosts): array
    {
        return [
            'ip'      => $ip,
            'kind'    => $kind,
            'reason'  => $why,
            'total'   => $c['total'],
            'misses'  => $c['misses'],
            'secrets' => $c['secrets'],
            'vhosts'  => $vhosts,
            'by_site' => $c['by_site'] ?? [],
        ];
    }

    /**
     * SERV-192: leave out what came through a site's own proxy. Returns why
     * the address must not be blocked, or '' when the rest is over a limit on
     * its own (the finding then says so).
     */
    private static function siteProxyWhy(array &$f): string
    {
        if (($f['kind'] ?? '') === 'shell_probe') {
            // Probes through a site's own proxy are that site's visitors: only
            // the probes on other sites may block it.
            $ps = $f['probe_sites'] ?? [];
            $s = SiteFront::split((string) $f['ip'], array_keys($ps));
            if (!$s['own'] && !$s['unknown']) { return ''; }
            if (!$s['other']) { return $s['why']; }
            $f['reason'] .= '; on site(s) it is not the proxy of: ' . implode(', ', array_slice($s['other'], 0, 3));
            return '';
        }
        $by = $f['by_site'] ?? [];
        uasort($by, function ($a, $b) { return ($b['total'] ?? 0) <=> ($a['total'] ?? 0); });
        $s = SiteFront::split((string) $f['ip'], array_keys($by));
        if (!$s['own'] && !$s['unknown']) { return ''; }
        $sum = ['misses' => 0, 'volume' => 0, 'dynamic' => 0];
        foreach ($s['other'] as $site) { foreach ($sum as $k => $_n) { $sum[$k] += $by[$site][$k] ?? 0; } }
        if ($sum['misses'] < self::missThreshold() && $sum['volume'] < self::rateThreshold() && $sum['dynamic'] < self::rateCeiling()) { return $s['why']; }
        $f['reason'] .= '; ' . $sum['dynamic'] . ' of them, ' . $sum['misses'] . ' not found, on site(s) it is not the proxy of';
        return '';
    }

    // ── Acting on it ────────────────────────────────────────────────────────

    /**
     * Block what analyse() found.
     *
     * Every refusal is recorded with its reason. A block that fails silently
     * is how this product spent a week reporting "Watching" against addresses
     * it had never managed to block.
     */
    public static function enforce(): array
    {
        self::ensureSchema();

        if (!self::enabled()) {
            return ['success' => true, 'skipped' => 'detection is switched off',
                    'blocked' => 0, 'findings' => 0];
        }

        $res      = self::analyse();
        $blocked  = 0;
        // One line per run at most, never one per request (SERV-196).
        if (!empty($res['crawlers'])) {
            $parts = [];
            foreach ($res['crawlers'] as $bot => $n) { $parts[] = $bot . ' ' . $n; }
            Logger::info('HttpFlood: ' . array_sum($res['crawlers']) . ' requests from verified crawlers not counted (' . implode(', ', $parts) . ')');
        }
        $failed   = [];
        $monitor  = self::monitorOnly();
        self::saveSignedIn($res['signed_in']);

        // Fail safe: with this server's own addresses unknown, a finding may
        // be the server itself. Recorded and said, not blocked.
        $queued   = [];
        $selfUnknown = !self::knowsOwnAddresses();
        if ($selfUnknown && $res['findings'] && !$monitor) {
            Logger::error('HttpFlood: this server\'s own addresses could not be read, so nothing was blocked');
        }

        SiteFront::newRun();
        foreach ($res['findings'] as $f) {
            $ip = (string) $f['ip'];

            // Already dealt with, by us or by anything else on the box.
            if (self::recentlyActioned($ip)) { continue; }

            self::record($ip, $f, $monitor);

            if ($monitor) { continue; }
            if ($selfUnknown) {
                $why = 'this server\'s own addresses could not be read, so it might be one of them';
                $failed[] = ['ip' => $ip, 'error' => $why];
                Database::query('UPDATE http_flood_offenders SET block_error = ? WHERE ip_address = ?', [$why, $ip]);
                continue;
            }

            $why = self::siteProxyWhy($f);
            if ($why !== '') {
                $failed[] = ['ip' => $ip, 'error' => $why];
                SiteFront::report($ip, (string) (array_keys($f['by_site'])[0] ?? ''), 'HTTP flood', $why);
                Database::query('UPDATE http_flood_offenders SET block_error = ? WHERE ip_address = ?', [mb_substr($why, 0, 200), $ip]);
                continue;
            }

            $fw  = new Firewall();
            $out = $fw->blockIP($ip, ($f['kind'] === 'shell_probe' ? 'HTTP ' : 'HTTP ' . $f['kind'] . ': ') . $f['reason'],
                                false, (int) ($f['secs'] ?? self::blockSeconds()), false, 'http_flood');
            if (!empty($out['queued'])) {
                $queued[$ip] = $f;
                Database::query('UPDATE http_flood_offenders SET block_error = ? WHERE ip_address = ?', [mb_substr((string) $out['error'], 0, 200), $ip]);
            } elseif (!empty($out['success'])) {
                $blocked++;
                Logger::warn(ExternalDefence::qualify('HttpFlood: blocked ' . $ip . ' — ' . $f['reason']));
                Logger::event('http_flood_blocked', 'high', $ip, '',
                              ExternalDefence::qualify('Blocked ' . $ip . ': ' . $f['reason']));
                Database::query(
                    'UPDATE http_flood_offenders SET blocked = 1, block_error = NULL
                      WHERE ip_address = ?', [$ip]);
            } else {
                $why = trim((string) ($out['error'] ?? '')) ?: 'the firewall refused it';
                $failed[] = ['ip' => $ip, 'error' => $why];
                Logger::error('HttpFlood: could NOT block ' . $ip . ' — ' . $why);
                Database::query(
                    'UPDATE http_flood_offenders SET block_error = ? WHERE ip_address = ?',
                    [mb_substr($why, 0, 200), $ip]);
            }
        }

        // SERV-195: web-server blocks, loaded once for the whole run, and
        // called blocked only when loaded.
        try { $vb = VisitorBlock::apply(); } catch (Throwable $e) { $vb = ['error' => $e->getMessage()]; }
        foreach ($queued as $ip => $f) {
            $st = VisitorBlock::state((string) $ip);
            if ($st && $st['state'] === 'loaded') {
                $blocked++;
                Logger::warn('HttpFlood: blocked ' . $ip . ' at the web server (arrives through ' . $st['via'] . ') — ' . $f['reason']);
                Logger::event('http_flood_blocked', 'high', (string) $ip, '', 'Blocked ' . $ip . ' at the web server: ' . $f['reason']);
                Database::query('UPDATE http_flood_offenders SET blocked = 1, block_error = NULL WHERE ip_address = ?', [$ip]);
            } else {
                $why = $st ? $st['label'] : 'NOT blocked: ' . ($vb['error'] ?? 'unknown');
                if ($st && $st['state'] !== 'pending') { $failed[] = ['ip' => $ip, 'error' => $why]; }
                Database::query('UPDATE http_flood_offenders SET block_error = ? WHERE ip_address = ?', [mb_substr($why, 0, 200), $ip]);
            }
        }

        Database::setSetting('hf_last_run', (string) time());
        self::probeReport($res['probes'] ?? []);

        return ['success' => true, 'blocked' => $blocked,
                'findings' => count($res['findings']),
                'endpoints' => count($res['endpoints']),
                'scanned' => $res['scanned'], 'logs' => $res['logs'],
                'monitor_only' => $monitor, 'failed' => $failed,
                // So "N blocked" is never reported bare in CSF TESTING mode.
                'enforcement' => $blocked > 0 ? ExternalDefence::enforcement() : null];
    }

    /**
     * SERV-217: what the last run saw of web-shell probes, for the panel, and
     * each possible live web shell reported critical, once a day per file.
     * Never a block: a file the site really serves is not noise.
     */
    private static function probeReport(array $p): void
    {
        if (!$p) { return; }
        Database::setSetting('hf_probe_last', (string) json_encode(['at' => time(), 'on' => !empty($p['on']),
            'requests' => (int) ($p['requests'] ?? 0), 'addresses' => (int) ($p['addresses'] ?? 0), 'over' => (int) ($p['over'] ?? 0)]));
        if (empty($p['live'])) { return; }
        $seen = json_decode((string) (Database::setting('hf_live_shells', '') ?? ''), true);
        $seen = is_array($seen) ? array_filter($seen, function ($t) { return is_int($t) && $t > time() - 86400; }) : [];
        foreach ($p['live'] as $l) {
            $k = (string) $l['file'];
            if (isset($seen[$k])) { continue; }
            $seen[$k] = time();
            $msg = 'Possible live web shell: ' . $l['site'] . $l['path'] . ' answered 200 from ' . $k
                 . ' to a web-shell probe from ' . $l['ip']
                 . ($l['flagged'] ? ' (ServerScrub has already flagged this file)' : ' (not known clean)')
                 . '. Not blocked as noise; look at the file';
            Logger::warn('HttpFlood: ' . $msg);
            Logger::event('possible_web_shell', 'critical', (string) $l['ip'], $k, $msg);
        }
        arsort($seen);
        Database::setSetting('hf_live_shells', (string) json_encode(array_slice($seen, 0, 200, true)));
    }

    /** Newest SESSION_MAX proven sessions, written only when they changed. */
    private static function saveSignedIn(array $signed): void
    {
        arsort($signed);
        $new = (string) json_encode(array_slice($signed, 0, self::SESSION_MAX, true));
        if ($new !== (string) (Database::setting('hf_signed_in', '') ?? '')) { Database::setSetting('hf_signed_in', $new); }
    }

    /** Acted on in the last window already. */
    private static function recentlyActioned(string $ip): bool
    {
        $row = Database::fetchOne(
            'SELECT last_seen FROM http_flood_offenders
              WHERE ip_address = ? AND blocked = 1', [$ip]);
        if (!$row) { return false; }
        return (time() - (int) $row['last_seen']) < self::blockSeconds();
    }

    private static function record(string $ip, array $f, bool $monitor): void
    {
        Database::query(
            "INSERT INTO http_flood_offenders
                 (ip_address, kind, reason, requests, misses, secrets, vhosts,
                  first_seen, last_seen, blocked)
             VALUES (?,?,?,?,?,?,?,strftime('%s','now'),strftime('%s','now'),0)
             ON CONFLICT(ip_address) DO UPDATE SET
                 kind = excluded.kind, reason = excluded.reason,
                 requests = excluded.requests, misses = excluded.misses,
                 secrets = excluded.secrets, vhosts = excluded.vhosts,
                 last_seen = excluded.last_seen",
            [$ip, (string) $f['kind'], mb_substr((string) $f['reason'], 0, 400),
             (int) $f['total'], (int) $f['misses'], (int) $f['secrets'],
             (int) $f['vhosts']]);

        if ($monitor) {
            Logger::info('HttpFlood: would block ' . $ip . ' — ' . $f['reason']
                       . ' (monitor only)');
        }
    }

    public static function offenders(int $limit = 100): array
    {
        self::ensureSchema();
        $rows = Database::fetchAll(
            'SELECT * FROM http_flood_offenders ORDER BY last_seen DESC LIMIT '
            . max(1, min(500, $limit))) ?: [];
        // blocked=1 is "CSF accepted the rule", which in TESTING mode is not
        // "blocked". One read of CSF's state for the page.
        $enf  = ExternalDefence::enforcement();
        $qual = $enf['qualified'] ? ['state' => $enf['state'], 'label' => $enf['label']] : null;
        foreach ($rows as &$r) {
            $r['enforcement'] = !empty($r['blocked']) ? $qual : null;
        }
        unset($r);
        return $rows;
    }

    public static function release(string $ip): array
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return ['success' => false, 'error' => 'Not a valid IP address'];
        }
        (new Firewall())->unblockIP($ip);
        Database::query('DELETE FROM http_flood_offenders WHERE ip_address = ?', [$ip]);
        Logger::info('HttpFlood: released ' . $ip);
        return ['success' => true, 'ip' => $ip];
    }

    public static function ensureSchema(): void
    {
        Database::get()->exec("
            CREATE TABLE IF NOT EXISTS http_flood_offenders (
                ip_address  TEXT PRIMARY KEY,
                kind        TEXT NOT NULL DEFAULT '',
                reason      TEXT NOT NULL DEFAULT '',
                requests    INTEGER NOT NULL DEFAULT 0,
                misses      INTEGER NOT NULL DEFAULT 0,
                secrets     INTEGER NOT NULL DEFAULT 0,
                vhosts      INTEGER NOT NULL DEFAULT 0,
                first_seen  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
                last_seen   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
                blocked     INTEGER NOT NULL DEFAULT 0,
                block_error TEXT
            )");
        Database::get()->exec("CREATE INDEX IF NOT EXISTS idx_hf_seen
                                 ON http_flood_offenders(last_seen DESC)");
    }

    public static function status(): array
    {
        self::ensureSchema();
        return [
            'enabled'            => self::enabled(),
            'monitor_only'       => self::monitorOnly(),
            'window'             => self::window(),
            'miss_threshold'     => self::missThreshold(),
            'rate_threshold'     => self::rateThreshold(),
            'endpoint_threshold' => self::endpointThreshold(),
            'block_secs'         => self::blockSeconds(),
            // SERV-217: shell-path probes seen (last run) and blocked.
            'probe_paths'        => self::probeThreshold(),
            'probe_paths_noua'   => self::probeThresholdNoUa(),
            'probe_window'       => self::probeWindow(),
            'probe_block_secs'   => self::probeBlockSeconds(),
            'probes_last'        => json_decode((string) (Database::setting('hf_probe_last', '') ?? ''), true) ?: null,
            'probes_blocked'     => (int) (Database::fetchOne("SELECT COUNT(*) AS n FROM http_flood_offenders WHERE kind = 'shell_probe' AND blocked = 1")['n'] ?? 0),
            'last_run'           => (int) (Database::setting('hf_last_run', '0') ?? 0),
            'logs_found'         => count(self::logFiles()),
            // SERV-218: a web server log a site could write is not read: said, not skipped.
            'log_warnings'       => SiteLogs::linuxWarnings(),
            'logs_not_watched'   => self::notWatched(),
            'protected'          => self::neverBlock(),
            // Qualifies "blocking enabled" and the findings' "will block".
            'enforcement'        => ExternalDefence::enforcement(),
            // CSF's TESTING switch is one way a block does nothing; no firewall
            // at all is the other (SERV-169).
            'enforced'           => Firewall::enforcing(),
        ];
    }
}
