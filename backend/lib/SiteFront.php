<?php
/**
 * SiteFront: is this address the proxy in front of the site it is asking for?
 * (SERV-192)
 *
 * WHY. On 21 Dec 2026, 21 WordPress sign-in tries reached a customer site
 * through one of its three front proxies. The sign-in guard counted them as
 * the proxy's own and firewalled it for an hour: everybody routed through it
 * got 502. The product knew Cloudflare's ranges and no other proxy.
 *
 * THE PROOF is public DNS: a name of the site (www and aliases included) has
 * an A/AAAA record for the address. Never the user agent, never a header; the
 * client writes those. The answer holds FOR THAT SITE ONLY. An account owner
 * controls their own DNS, so a record that excused an address everywhere would
 * let any customer excuse an attacker. Every blocker therefore leaves out only
 * what the address sent to its own site, and judges the rest as before.
 *
 * WHEN DNS CANNOT BE READ the site's requests are held, not blocked: volume
 * alone is no proof. An answer seen in the last 24 h still counts. A name
 * whose own DNS has answered "server failure" for 24 h resolves for nobody,
 * so no visitor can be behind it, and it is judged as before.
 *
 * WHO IS ASKED. The resolvers in resolv.conf, except this server itself: a
 * cPanel name server answers from its own zone files, which can differ from
 * the public ones. With no other resolver, two public ones.
 *
 * BOUNDS. Looked up only when a block is near; 20 new names per address, 2 s
 * a name, 10 s a run, answers kept 10 minutes.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/WAFScanBlock.php';
require_once __DIR__ . '/WAFInstaller.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/FirewallEngine.php';

class SiteFront
{
    public const MAX_NAMES  = 20;
    public const RUN_SECS   = 10.0;
    public const FRESH      = 600;
    public const LAST_GOOD  = 86400;
    public const MAX_FRONTS = 64;
    public const PUBLIC_DNS = ['1.1.1.1', '8.8.8.8'];
    public const VHOST_GLOBS = ['/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/*.conf', '/etc/apache2/sites-enabled/*',
                                '/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*'];

    /** Test seams. */
    public static $clock = null;
    /** @var (callable(string $name, string $type): array{ok:bool,ips:string[],err:string})|null */
    public static $resolver = null;
    /** @var string[][]|null names of each site, grouped */
    public static $groups = null;
    /** @var (callable(): array)|null writes the WAF config again */
    public static $reapply = null;
    /** @var (callable(string $ip): bool)|null lifts a block, true when it is gone */
    public static $lifter = null;
    /** @var string[]|null name servers, "ip" or "ip:port" */
    public static $servers = null;

    private static $spent = 0.0;
    /** A name server did not answer in this run. */
    private static $dead = false;
    private static $asked = [];
    private static $ready = false;
    private static $groupCache = null;

    private static function now(): int { return self::$clock ? (int) (self::$clock)() : time(); }

    /** A run of a long-lived process starts with a full time budget. */
    public static function newRun(): void { self::$spent = 0.0; self::$dead = false; self::$asked = []; self::$groupCache = null; }

    public static function ensureSchema(): void
    {
        if (self::$ready) { return; }
        $db = Database::get();
        $db->exec("CREATE TABLE IF NOT EXISTS site_dns (name TEXT NOT NULL, type TEXT NOT NULL, ips TEXT NOT NULL DEFAULT '{}',
                     ok_at INTEGER NOT NULL DEFAULT 0, tried_at INTEGER NOT NULL DEFAULT 0, broken_since INTEGER NOT NULL DEFAULT 0,
                     PRIMARY KEY (name, type))");
        $db->exec("CREATE TABLE IF NOT EXISTS site_fronts (ip TEXT NOT NULL, site TEXT NOT NULL, name TEXT NOT NULL,
                     verified_at INTEGER NOT NULL, PRIMARY KEY (ip, site))");
        self::$ready = true;
    }

    // ── The question every blocker asks ─────────────────────────────────────

    /**
     * What an address is to one site.
     *   own      public DNS of the site points to it: leave these requests out
     *   unknown  DNS could not be read: hold, do not block on these requests
     *   other    an ordinary address for this site
     *   limit    the bounds were reached before every name was asked; split() decides
     * $site '' means the log does not name the site.
     * @return array{is:string,name:string,why:string}
     */
    public static function standing(string $ip, string $site): array
    {
        $other = ['is' => 'other', 'name' => '', 'why' => ''];
        $key = self::norm($ip);
        // Cloudflare has its own check, in Firewall::blockIP().
        if ($key === '' || ProxyRanges::nameFor($key) !== null) { return $other; }
        self::ensureSchema();
        $type = strpos($key, ':') === false ? 'A' : 'AAAA';
        $names = $site === '' ? self::allNames() : self::names($site);
        if ($site === '' && isset(self::known()[$key])) {
            $n = (string) reset(self::known()[$key]);
            return ['is' => 'own', 'name' => $n, 'why' => self::ownWhy($n, $n)];
        }
        $failed = ''; $limit = '';
        foreach ($names as $n) {
            $a = self::lookup($key, $n, $type);
            if ($a === null) { $failed = $failed ?: $n; continue; }
            if ($a === false) { $limit = $limit ?: $n; continue; }
            if (isset($a[$key])) {
                if ($site !== '') {
                    Database::query('INSERT INTO site_fronts (ip, site, name, verified_at) VALUES (?, ?, ?, ?)
                                     ON CONFLICT(ip, site) DO UPDATE SET name = excluded.name, verified_at = excluded.verified_at',
                                    [$key, strtolower($site), $n, (int) $a[$key]]);
                }
                return ['is' => 'own', 'name' => $n, 'why' => self::ownWhy($site !== '' ? $site : $n, $n)];
            }
        }
        if ($failed !== '') {
            return ['is' => 'unknown', 'name' => $failed,
                    'why' => 'proxy check failed: the public DNS of ' . $failed . ' could not be read, so it may be the site\'s own proxy'];
        }
        if ($limit !== '' && $site !== '') {
            return ['is' => 'limit', 'name' => $limit, 'why' => 'proxy check not finished: ' . $limit . ' is asked in a later run'];
        }
        return $other;
    }

    private static function ownWhy(string $site, string $name): string
    {
        return 'this is a proxy in front of ' . $site . ' (public DNS of ' . $name . ' points to it), and blocking it would cut off that site\'s visitors';
    }

    /**
     * Sort an address's sites, busiest first.
     * @param string[] $sites
     * @return array{own:string[],unknown:string[],other:string[],why:string}
     */
    public static function split(string $ip, array $sites): array
    {
        $r = ['own' => [], 'unknown' => [], 'other' => [], 'why' => ''];
        $hold = ''; $limit = [];
        foreach ($sites as $s) {
            $a = self::standing($ip, (string) $s);
            if ($a['is'] === 'limit') { $limit[] = (string) $s; $hold = $hold ?: $a['why']; continue; }
            $r[$a['is']][] = (string) $s;
            if ($a['is'] === 'own' && $r['why'] === '') { $r['why'] = $a['why']; }
            if ($a['is'] === 'unknown' && $hold === '') { $hold = $a['why']; }
        }
        // Not one of the sites asked about is behind it, and DNS answered: an ordinary address on many sites.
        $to = $r['other'] && !$r['own'] && !$r['unknown'] ? 'other' : 'unknown';
        $r[$to] = array_merge($r[$to], $limit);
        if ($r['why'] === '') { $r['why'] = $hold; }
        return $r;
    }

    /** One event per address, site and day: a blocker met a proxy and let it be. */
    public static function report(string $ip, string $site, string $who, string $why): void
    {
        $seen = Database::fetchOne("SELECT id FROM security_events WHERE type = 'site_proxy_not_blocked' AND source_ip = ? AND target = ?
                                      AND timestamp >= CAST(? AS INTEGER)", [$ip, $site, self::now() - 86400]);
        if ($seen) { return; }
        Logger::warn("$who: did not block $ip: $why");
        Database::insert('security_events', ['type' => 'site_proxy_not_blocked', 'severity' => 'medium', 'source_ip' => $ip,
            'target' => $site, 'timestamp' => self::now(), 'description' => $who . ' did NOT block ' . $ip . ': ' . $why]);
    }

    /** Proxies verified in the last 24 h. @return array<string,array<string,string>> ip => site => name */
    public static function known(): array
    {
        self::ensureSchema();
        $out = [];
        foreach (Database::fetchAll('SELECT ip, site, name FROM site_fronts WHERE verified_at >= CAST(? AS INTEGER)
                                      ORDER BY verified_at DESC, ip, site LIMIT ' . self::MAX_FRONTS, [self::now() - self::LAST_GOOD]) as $r) {
            $out[$r['ip']][$r['site']] = $r['name'];
        }
        return $out;
    }

    // ── The scanner rule in Apache ──────────────────────────────────────────

    /**
     * The scanner rule refuses an address inside Apache, where no DNS can be
     * asked, so it is told beforehand. $misses: ip => site => missing or
     * refused pages in the last minute.
     */
    public static function watchMisses(array $misses): void
    {
        $s = WAFScanBlock::settings();
        if (!$s['enabled']) { return; }
        foreach ($misses as $ip => $sites) {
            if (array_sum($sites) < max(5, intdiv((int) $s['limit'], 2))) { continue; }
            arsort($sites);
            foreach (array_slice(array_keys($sites), 0, self::MAX_NAMES) as $site) {
                $a = self::standing((string) $ip, (string) $site);
                if ($a['is'] === 'own') { self::report((string) $ip, (string) $site, 'Scanner rule', $a['why']); }
            }
        }
    }

    /** "ip name" for every proxy and each name of its site. @return string[] */
    public static function pairs(): array
    {
        $out = [];
        foreach (self::known() as $ip => $sites) {
            foreach ($sites as $site => $_n) {
                foreach (array_slice(self::names((string) $site), 0, self::MAX_NAMES) as $n) { $out[$ip . ' ' . $n] = true; }
            }
        }
        $out = array_keys($out);
        sort($out);
        return $out;
    }

    /** Check known proxies again and write the WAF config when the list changed. At most one reload in 10 minutes. */
    public static function sync(): string
    {
        self::ensureSchema();
        $now = self::now();
        foreach (Database::fetchAll('SELECT ip, site FROM site_fronts WHERE verified_at < CAST(? AS INTEGER) ORDER BY verified_at LIMIT 20',
                                    [$now - 21600]) as $r) { self::standing($r['ip'], $r['site']); }
        Database::query('DELETE FROM site_fronts WHERE verified_at < CAST(? AS INTEGER)', [$now - self::LAST_GOOD]);
        Database::query('DELETE FROM site_dns WHERE tried_at < CAST(? AS INTEGER)', [$now - 7 * 86400]);

        $want = implode("\n", self::pairs());
        if ($want === (string) Database::setting('sf_waf_pairs', '') || !WAFScanBlock::settings()['enabled']) { return 'unchanged'; }
        if ($now - (int) Database::setting('sf_waf_tried', '0') < 600) { return 'waiting'; }
        Database::setSetting('sf_waf_tried', (string) $now);
        if (self::$reapply === null && in_array(WAFInstaller::currentMode(), ['unknown', 'off'], true)) { return 'no WAF'; }
        $r = self::$reapply ? (self::$reapply)() : WAFInstaller::reapplyConfig();
        if (empty($r['applied'])) {
            Logger::error('Site proxies: the scanner rule could NOT be told about them: ' . ($r['message'] ?? 'unknown error'));
            return 'failed';
        }
        Database::setSetting('sf_waf_pairs', $want);
        return 'applied';
    }

    // ── Blocks made before this check existed ───────────────────────────────

    /** Lift, once, active automatic blocks of a site's own proxy. An operator's blocks stay. */
    public static function liftOld(): int
    {
        self::ensureSchema();
        $now = self::now();
        // The list is taken once, inside the marker's lock; DNS and the firewall are asked outside it.
        Database::runOnce('sf_lift_4423', function (PDO $db) use ($now) {
            $q = [];
            // The sign-in guard used to record its blocks as an operator's; its reason tells them apart.
            foreach ($db->query("SELECT ip_address FROM blocked_ips WHERE permanent = 0 AND expires_at > $now
                                   AND (source IN ('http_flood', 'bot_shield') OR reason LIKE 'WordPress sign-in brute force: %')
                                 ORDER BY blocked_at DESC LIMIT 500")->fetchAll(PDO::FETCH_COLUMN) as $ip) { $q[$ip] = null; }
            $db->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('sf_lift_queue', ?)")->execute([json_encode(['at' => $now, 'ips' => $q])]);
        });
        $st = json_decode((string) Database::setting('sf_lift_queue', ''), true);
        if (!is_array($st) || empty($st['ips'])) { return 0; }
        $q = $st['ips'];
        if (in_array(null, $q, true)) { $q = self::sitesSeen($q); }
        $lifted = 0;
        foreach ($q as $ip => $sites) {
            $ip = (string) $ip;
            $s = self::split($ip, (array) $sites);
            if ($s['own']) {
                if (!self::lift($ip)) { Logger::error("Site proxies: could NOT lift the block on $ip; tried again in a minute"); continue; }
                Database::query("UPDATE wpl_blocks SET status = 'lifted', reason = ? WHERE ip = ? AND status IN ('blocked', 'unconfirmed')", [$s['why'], $ip]);
                Logger::warn("Site proxies: lifted the automatic block on $ip: " . $s['why']);
                Database::insert('security_events', ['type' => 'site_proxy_unblocked', 'severity' => 'medium', 'source_ip' => $ip,
                    'target' => $s['own'][0], 'timestamp' => $now, 'description' => 'Lifted the automatic block on ' . $ip . ': ' . $s['why']]);
                $lifted++;
            } elseif ($s['unknown']) {
                continue;   // DNS not readable: asked again next minute, for a day
            }
            unset($q[$ip]);
        }
        if ($now - (int) $st['at'] > self::LAST_GOOD) { $q = []; }
        Database::setSetting('sf_lift_queue', (string) json_encode(['at' => (int) $st['at'], 'ips' => $q]));
        return $lifted;
    }

    private static function lift(string $ip): bool
    {
        if (self::$lifter) { return (bool) (self::$lifter)($ip); }
        (new Firewall())->unblockIP($ip);
        if (in_array($ip, FirewallEngine::listBlocked(), true)) { return false; }
        foreach (["UPDATE http_flood_offenders SET blocked = 0, block_error = 'lifted: a proxy in front of a hosted site' WHERE ip_address = ?",
                  "UPDATE bot_events SET action = 'unblocked' WHERE ip_address = ?"] as $sql) {
            try { Database::query($sql, [$ip]); } catch (Throwable $e) { /* that guard has not run here: no table, no row */ }
        }
        return true;
    }

    /** Which sites each address asked for: the last 512 KB of the 100 newest logs, read once. */
    private static function sitesSeen(array $ips): array
    {
        $out = array_map(function ($v) { return (array) $v; }, $ips);
        foreach (Database::fetchAll('SELECT ip, sites FROM wpl_blocks ORDER BY at DESC LIMIT 1000') as $r) {
            if (isset($out[$r['ip']])) { foreach (array_filter(explode(',', (string) $r['sites'])) as $s) { $out[$r['ip']][] = $s; } }
        }
        foreach (SiteLogs::recent(100) as $p) {
            $fh = @fopen($p, 'rb');
            if ($fh === false) { continue; }
            $size = (int) @filesize($p);
            if ($size > 524288) { fseek($fh, $size - 524288); fgets($fh); }
            [$site] = SiteLogs::siteOf($p);
            while (($l = fgets($fh, 8192)) !== false) {
                $ip = substr($l, 0, (int) strpos($l, ' '));
                if (isset($out[$ip])) { $out[$ip][] = $site; $out[$ip] = array_values(array_unique($out[$ip])); }
            }
            fclose($fh);
        }
        return $out;
    }

    // ── Names of a site ─────────────────────────────────────────────────────

    /** @return string[] every public name of the site, www included */
    public static function names(string $site): array
    {
        $site = strtolower($site);
        $n = [$site];
        foreach (self::groupList() as $g) { if (in_array($site, $g, true)) { $n = array_merge($n, $g); } }
        $out = [];
        foreach ($n as $d) {
            foreach ([$d, strpos($d, 'www.') === 0 ? substr($d, 4) : 'www.' . $d] as $x) {
                if (preg_match('/^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/D', $x)) { $out[$x] = true; }
            }
        }
        return array_keys($out);
    }

    /** For a log that does not name the site: every hosted name. */
    private static function allNames(): array
    {
        $out = [];
        foreach (self::groupList() as $g) { foreach ($g as $d) { foreach (self::names($d) as $n) { $out[$n] = true; } } }
        return array_keys($out);
    }

    /** Names that belong to one site. An addon domain on cPanel logs under a subdomain of the account's main domain. */
    private static function groupList(): array
    {
        if (self::$groups !== null) { return self::$groups; }
        if (self::$groupCache !== null) { return self::$groupCache; }
        $g = is_file('/etc/userdatadomains')
            ? self::cpanelGroups((string) @file_get_contents('/etc/userdatadomains', false, null, 0, 8388608))
            : self::vhostGroups(self::VHOST_GLOBS);
        return self::$groupCache = $g;
    }

    /** /etc/userdatadomains: "name: user==owner==type==vhost==docroot==...". */
    public static function cpanelGroups(string $text): array
    {
        $g = [];
        foreach (explode("\n", $text) as $l) {
            if (!preg_match('/^([a-z0-9._-]+):\s*(\S.*)$/i', trim($l), $m)) { continue; }
            $f = explode('==', $m[2]);
            $d = strtolower($m[1]);
            $g[$d][] = $d;
            // For a subdomain the 4th field is only its parent, another site.
            if (in_array($f[2] ?? '', ['addon', 'parked'], true) && ($f[3] ?? '') !== '') { $g[strtolower($f[3])][] = $d; $g[$d][] = strtolower($f[3]); }
        }
        return array_values(array_map('array_unique', $g));
    }

    /** Apache and nginx virtual hosts: 500 files of 256 KB at most. */
    public static function vhostGroups(array $globs): array
    {
        $g = []; $n = 0;
        foreach ($globs as $glob) {
            foreach (@glob($glob) ?: [] as $f) {
                if (++$n > 500) { break 2; }
                $t = (string) @file_get_contents($f, false, null, 0, 262144);
                foreach (preg_split('/^\s*(?:<VirtualHost\b.*|server\s*\{)/mi', $t) ?: [] as $block) {
                    $names = [];
                    if (preg_match_all('/^\s*(?:ServerName|ServerAlias|server_name)\s+([^;#\r\n]+)/mi', $block, $m)) {
                        foreach (preg_split('/\s+/', strtolower(implode(' ', $m[1]))) ?: [] as $d) {
                            $d = preg_replace('#^https?://|:\d+$|"#', '', $d);
                            if (strpos((string) $d, '.') !== false) { $names[] = (string) $d; }
                        }
                    }
                    if ($names) { $g[] = array_values(array_unique($names)); }
                }
            }
        }
        return $g;
    }

    // ── DNS ─────────────────────────────────────────────────────────────────

    private static function norm(string $ip): string
    {
        $b = @inet_pton(trim($ip));
        return $b === false ? '' : (string) inet_ntop($b);
    }

    /**
     * Addresses a name had in the last 24 h (ip => last seen), null when unreadable, false when the bounds are reached.
     * Kept for 24 h because a pool of proxies answers with a few of them at a time.
     * @return array<string,int>|null|false
     */
    private static function lookup(string $ip, string $name, string $type)
    {
        $now = self::now();
        $c = Database::fetchOne('SELECT * FROM site_dns WHERE name = ? AND type = ?', [$name, $type])
             ?: ['ips' => '{}', 'ok_at' => 0, 'tried_at' => 0, 'broken_since' => 0];
        $ips = [];
        foreach ((array) json_decode((string) $c['ips'], true) as $k => $t) { if ($now - (int) $t <= self::LAST_GOOD) { $ips[$k] = (int) $t; } }
        $okAt = (int) $c['ok_at'];
        $last = function () use (&$ips, &$okAt, $now, $c): ?array {
            if ($now - $okAt <= self::LAST_GOOD) { return $ips; }
            // Failing by itself for a day: nobody can reach the site by this name.
            return (int) $c['broken_since'] > 0 && $now - (int) $c['broken_since'] >= self::LAST_GOOD ? [] : null;
        };
        if ($now - $okAt < self::FRESH) { return $ips; }
        if ($now - (int) $c['tried_at'] < 60) { return $last(); }
        self::$asked[$ip] = self::$asked[$ip] ?? 0;
        // Half the questions are kept for names never asked, or a long list would never be finished.
        $max = $now - $okAt <= self::LAST_GOOD ? intdiv(self::MAX_NAMES, 2) : self::MAX_NAMES;
        if (self::$spent >= self::RUN_SECS || self::$asked[$ip] >= $max) {
            $a = $last();
            return $a === null && !self::$dead ? false : $a;
        }
        self::$asked[$ip]++;

        $t0 = microtime(true);
        $r = self::$resolver ? (self::$resolver)($name, $type) : self::query($name, $type);
        self::$spent += microtime(true) - $t0;
        if ($r['ok']) {
            foreach ($r['ips'] as $a) { $a = self::norm((string) $a); if ($a !== '') { $ips[$a] = $now; } }
            arsort($ips);
            $ips = array_slice($ips, 0, 64, true);
            $okAt = $now; $c['broken_since'] = 0;
        } elseif ($r['err'] !== 'broken') {
            self::$dead = true;
            $c['broken_since'] = 0;
        } elseif ((int) $c['broken_since'] === 0) {
            $c['broken_since'] = $now;
        }
        Database::query('INSERT OR REPLACE INTO site_dns (name, type, ips, ok_at, tried_at, broken_since) VALUES (?, ?, ?, ?, ?, ?)',
                        [$name, $type, json_encode((object) $ips), $okAt, $now, (int) $c['broken_since']]);
        return $r['ok'] ? $ips : $last();
    }

    /** Name servers to ask: resolv.conf's, never this server's own. @return string[] */
    public static function servers(string $resolv, array $own): array
    {
        $out = [];
        if (preg_match_all('/^\s*nameserver\s+(\S+)/mi', $resolv, $m)) {
            foreach ($m[1] as $s) {
                $s = self::norm($s);
                // 127.0.0.53 is systemd-resolved, which only forwards.
                if ($s === '' || in_array($s, $own, true) || $s === '::1' || (strpos($s, '127.') === 0 && $s !== '127.0.0.53')) { continue; }
                $out[] = $s;
            }
        }
        return array_slice(array_values(array_unique(array_merge($out, self::PUBLIC_DNS))), 0, 2);
    }

    /**
     * One question over UDP, 1 s a server, two servers.
     * @return array{ok:bool,ips:string[],err:string} err: 'noreply' or 'broken' (the name's own DNS fails)
     */
    public static function query(string $name, string $type): array
    {
        if (self::$servers === null) {
            self::$servers = self::servers((string) @file_get_contents('/etc/resolv.conf', false, null, 0, 65536), WAFScanBlock::serverAddresses());
        }
        $want = $type === 'AAAA' ? 28 : 1;
        $q = '';
        foreach (explode('.', $name) as $l) { $q .= chr(strlen($l)) . $l; }
        $q .= "\0" . pack('nn', $want, 1);
        $err = 'noreply';
        foreach (self::$servers as $s) {
            $port = 53;
            if (preg_match('/^([\d.]+):(\d+)$/', $s, $m)) { $s = $m[1]; $port = (int) $m[2]; }
            $id = random_int(0, 65535);
            $fp = @stream_socket_client('udp://' . (strpos($s, ':') !== false ? "[$s]" : $s) . ':' . $port, $e, $es, 1);
            if (!$fp) { continue; }
            stream_set_timeout($fp, 1);
            @fwrite($fp, pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0) . $q);
            $b = (string) @fread($fp, 4096);
            fclose($fp);
            // The answer must be to this question.
            if (strlen($b) < 12 + strlen($q) || substr($b, 0, 2) !== pack('n', $id) || !(ord($b[2]) & 0x80)
                || strcasecmp(substr($b, 12, strlen($q)), $q) !== 0) { continue; }
            $rc = ord($b[3]) & 15;
            if ($rc === 3) { return ['ok' => true, 'ips' => [], 'err' => '']; }
            if ($rc === 2) { $err = 'broken'; continue; }
            if ($rc !== 0) { continue; }
            return ['ok' => true, 'ips' => self::answers($b, 12 + strlen($q), $want), 'err' => ''];
        }
        return ['ok' => false, 'ips' => [], 'err' => $err];
    }

    /** @return string[] */
    private static function answers(string $b, int $o, int $want): array
    {
        $n = unpack('n', substr($b, 6, 2))[1];
        $len = strlen($b);
        $out = [];
        for ($i = 0; $i < $n && $i < 100; $i++) {
            while ($o < $len && ($c = ord($b[$o])) !== 0 && $c < 192) { $o += $c + 1; }
            if ($o >= $len) { break; }
            $o += ord($b[$o]) >= 192 ? 2 : 1;
            if ($o + 10 > $len) { break; }
            $h = unpack('ntype/nclass/Nttl/nlen', substr($b, $o, 10));
            $o += 10;
            $d = substr($b, $o, $h['len']);
            $o += $h['len'];
            if ($h['type'] === $want && strlen($d) === ($want === 1 ? 4 : 16)) { $out[] = (string) inet_ntop($d); }
        }
        return $out;
    }
}
