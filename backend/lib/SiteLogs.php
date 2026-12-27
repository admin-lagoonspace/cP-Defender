<?php
/**
 * Per-site access logs, Apache and nginx, for every reader (SERV-185).
 *
 * Since 18 Dec 2026, 279 of the 386 sites on the production server have
 * logged only to /var/log/nginx/domains (cPanel ea-nginx). Each reader had
 * its own list of folders:
 *   - the PEAR-installer write check (monitor.py) read Apache's domlogs only,
 *     so it was blind on those 279 sites;
 *   - Bot Shield read the server-wide access_log only;
 *   - HTTP flood listed both folders but stopped at the first one that had
 *     files, so with nginx present it never read Apache's domlogs, and it
 *     never looked inside cPanel's per-account folders.
 * This class is the one list. Each reader still applies its own caps.
 *
 * Bounded: one level of per-account folders, at most MAX_ENTRIES directory
 * entries looked at per call, metadata only (no log is opened here).
 *
 * And every web access log worth reading, and why any is not read
 * (SERV-138).
 *
 * Flood and scanner detection read only cPanel's per-domain logs
 * (/usr/local/apache/domlogs, /var/log/nginx/domains), so on a server without
 * cPanel they read nothing: 0 logs, 0 requests, through 160 sqlmap and Nikto
 * requests to a real site (Shakaal 2, P1). Bot Shield read one main access
 * log; a site with its own CustomLog was never read (P2).
 *
 * This is the list both now read:
 *   1. cPanel's per-domain logs, when they exist (unchanged);
 *   2. every site's own log from the site inventory (CustomLog / access_log);
 *   3. the access logs in /var/log/httpd, /var/log/apache2 and /var/log/nginx
 *      (this catches ssl_access_log and logs of vhosts the inventory merged);
 *   4. the server-wide default logs.
 *
 * A log that cannot be read is listed with the reason -- missing, unreadable,
 * or a format that is not common/combined -- and the panel says "not
 * watched", never "no attacks".
 *
 * Bounded: at most 2,000 log files; the format check reads the last 16 KB of
 * each; callers read at most 50 MB per run between them (BYTES_PER_RUN).
 * Rotated files (.1, .gz, -YYYYMMDD) are not listed; a reader that needs the
 * minutes before a rotation asks rotatedSibling().
 */

declare(strict_types=1);

require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/SiteInventory.php';

class SiteLogs
{
    /** Apache (cPanel RHEL-family, cPanel Ubuntu) and ea-nginx. */
    public const DIRS = ['/usr/local/apache/domlogs', '/etc/apache2/logs/domlogs', '/var/log/nginx/domains'];

    /** Directory entries looked at per call: 386 sites x 3 files is ~1,200. */
    public const MAX_ENTRIES = 20000;

    /** A log not written for this long counts as not carrying the site's traffic. */
    public const ACTIVE_SECS = 86400;

    /**
     * SERV-218: a server without cPanel logs to the web server's own default
     * files, which the flood guard never read: on plain Linux it saw nothing.
     * AlmaLinux/Rocky httpd (access_log, ssl_access_log, vhost files), Debian/
     * Ubuntu apache2 (access.log, other_vhosts_access.log), nginx (access.log,
     * <site>.access.log), and one level of per-site folders. Current files
     * only: a rotated access.log.1 or access_log-20261201 does not end in "log".
     */
    public const LINUX_GLOBS = ['/var/log/httpd/*access*log', '/var/log/httpd/*/*access*log',
                                '/var/log/apache2/*access*log', '/var/log/apache2/*/*access*log',
                                '/var/log/nginx/*access*log', '/var/log/nginx/*/*access*log'];
    /** Files taken from LINUX_GLOBS at most. */
    public const LINUX_MAX = 200;

    /** Test seams. */
    public static $linuxGlobs = null;
    public static $dirs = null;
    public static $userdomains = null;
    public static $nginxConf = null;

    /**
     * The folders, existing ones only, each real folder once. On cPanel
     * Ubuntu one domlogs path is a link to the other; reading both would
     * count every request twice (WP login guard would block at half the
     * threshold).
     */
    public static function dirs(): array
    {
        $list = self::$dirs;
        if ($list === null) {
            $e = getenv('SG_SITE_LOG_DIRS');
            $list = $e !== false && $e !== '' ? explode(':', $e) : self::DIRS;
        }
        $out = [];
        $seen = [];
        foreach ($list as $d) {
            if ($d === '' || !@is_dir($d)) { continue; }
            $r = @realpath($d) ?: $d;
            if (isset($seen[$r])) { continue; }
            $seen[$r] = true;
            $out[] = $d;
        }
        return $out;
    }

    /** 'nginx' for ea-nginx's folder, else 'apache'. */
    public static function layout(string $path): string
    {
        $p = str_replace('\\', '/', $path);
        return (strpos($p, '/nginx/') !== false) ? 'nginx' : 'apache';
    }

    /** A request log: not a byte log, an archive, an offset file or cPanel's own. */
    public static function isAccessLog(string $f): bool
    {
        if ($f === '' || $f[0] === '.') { return false; }
        if (preg_match('/(?:bytes_log|\.gz|\.bz2|\.zip|\.bkup|\.offset|ftp_log|ftpxferlog|error_log)$/i', $f)) { return false; }
        if (strpos($f, '127.0.0.1') === 0 || strpos($f, 'cpanel') === 0 || strpos($f, 'proxy-subdomains') === 0) { return false; }
        return true;
    }

    /** [domain, scheme] for a log file. */
    public static function siteOf(string $path): array
    {
        $p = str_replace('\\', '/', $path);
        $b = basename($p);
        if (substr($b, -8) === '-ssl_log') { return [strtolower(substr($b, 0, -8)), 'https']; }
        // SERV-218: a web server's own access log off cPanel. The site is in
        // the name or the folder; a server-wide log ('') holds every site.
        if (self::isLinuxLog($p) && preg_match('/^(?:(.+?)[-_.])??(ssl[-_.])?access[._]log$/i', $b, $m)) {
            $site = strtolower($m[1] ?? '');
            if ($site === 'other_vhosts' || $site === 'default' || $site === 'localhost') { $site = ''; }
            $dir = basename(dirname($p));
            if ($site === '' && !in_array($dir, ['httpd', 'apache2', 'nginx'], true) && strpos($dir, '.') !== false) { $site = strtolower($dir); }
            return [$site, ($m[2] ?? '') !== '' ? 'https' : 'http'];
        }
        return [strtolower($b), 'http'];
    }

    /**
     * Default access logs that are NOT read because a site could write them
     * (LogTrust): file => reason. Said in the panel, never skipped quietly.
     * @return array<string,string>
     */
    public static function linuxWarnings(): array
    {
        $out = [];
        foreach (self::linuxLogs() as $f => $_m) {
            $why = self::linuxTrust($f);
            if ($why !== null) { $out[$f] = $why; }
        }
        return $out;
    }

    /**
     * Why a web server's own log is not believed, or null. Stricter than
     * LogTrust: root's, and writable by no one else -- the web server's master
     * runs as root and opens it, so nothing else needs to write it.
     */
    public static function linuxTrust(string $f): ?string
    {
        if (($why = LogTrust::file($f)) !== null) { return $why; }
        $st = @stat($f);
        if ($st === false) { return $f . ' cannot be read'; }
        if ((int) $st['uid'] !== 0) { return $f . ' is not root\'s (uid ' . (int) $st['uid'] . ')'; }
        if (($st['mode'] & 0020) && (int) $st['gid'] !== 0) { return $f . ' can be written by its group (gid ' . (int) $st['gid'] . ')'; }
        return null;
    }

    /** Debian's other_vhosts_access.log starts "host:port ": the rest is a combined line. */
    public static function stripVhost(string $line): string
    {
        return preg_match('/^[A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*:\d{1,5}\s+(?=\S+\s+\S+\s+\S+\s+\[)/', $line, $vh)
            ? substr($line, strlen($vh[0])) : $line;
    }

    /** Is this one of the web server's own default logs (not a cPanel domain log)? */
    public static function isLinuxLog(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        foreach (self::$linuxGlobs ?? self::LINUX_GLOBS as $g) {
            $base = dirname(str_replace('/*/', '/', $g));
            if (strpos($p, $base . '/') === 0 && strpos($p, '/var/log/nginx/domains/') === false) { return true; }
        }
        return false;
    }

    /**
     * SERV-218: the default access logs, path => mtime, on a server that has
     * none of cPanel's per-site folders (where nginx's own access.log carries
     * almost nothing and would only be read twice). Each real file once.
     * @return array<string,int>
     */
    public static function linuxLogs(): array
    {
        if (self::dirs() !== []) { return []; }
        $out = []; $seen = [];
        foreach (self::$linuxGlobs ?? self::LINUX_GLOBS as $g) {
            foreach (glob($g) ?: [] as $f) {
                $f = str_replace('\\', '/', $f);
                if (strpos($f, '/nginx/domains/') !== false || !@is_file($f) || preg_match('/error/i', basename($f))) { continue; }
                $st = @stat($f);
                if ($st === false) { continue; }
                $id = $st['dev'] . ':' . $st['ino'];
                if ((int) $st['ino'] !== 0 && isset($seen[$id])) { continue; }
                $seen[$id] = true;
                $out[$f] = (int) $st['mtime'];
                if (count($out) >= self::LINUX_MAX) { return $out; }
            }
        }
        return $out;
    }

    /**
     * Every per-site log: path => mtime. Top level and one level of
     * per-account folders (cPanel's piped logging).
     * @return array<string,int>
     */
    public static function all(): array
    {
        $out = [];
        $budget = self::MAX_ENTRIES;
        // cPanel hard-links each domain log into the account's own folder:
        // one file under two names is one log, or every request counts twice.
        $inodes = [];
        $add = function (string $p) use (&$out, &$inodes): void {
            $st = @stat($p);
            if ($st === false) { return; }
            $id = $st['dev'] . ':' . $st['ino'];
            if ((int) $st['ino'] !== 0 && isset($inodes[$id])) { return; }
            $inodes[$id] = true;
            $out[$p] = (int) $st['mtime'];
        };
        foreach (self::dirs() as $dir) {
            $top = @scandir($dir);
            if ($top === false) { continue; }
            foreach ($top as $e) {
                if ($e === '.' || $e === '..') { continue; }
                if (--$budget < 0) { break 2; }
                $p = "$dir/$e";
                if (@is_dir($p) && !is_link($p)) {
                    foreach ((@scandir($p) ?: []) as $f) {
                        if ($f === '.' || $f === '..') { continue; }
                        if (--$budget < 0) { break 3; }
                        if (self::isAccessLog($f) && @is_file("$p/$f")) { $add("$p/$f"); }
                    }
                    continue;
                }
                if (self::isAccessLog($e) && @is_file($p)) { $add($p); }
            }
        }
        return $out;
    }

    /**
     * The $max most recently written logs, across ALL folders, that only the
     * web server can write (Shakaal 64). Newest first.
     * @return string[]
     */
    public static function recent(int $max): array
    {
        $all = self::all();
        arsort($all);
        $keep = [];
        foreach ($all as $p => $_m) {
            if (!@is_readable($p) || LogTrust::file($p) !== null) { continue; }
            $keep[] = $p;
            if (count($keep) >= $max) { break; }
        }
        return $keep;
    }

    /** domain => account, from cPanel's /etc/userdomains. Empty off cPanel. */
    public static function domains(): array
    {
        if (self::$userdomains !== null) { return self::$userdomains; }
        $out = [];
        $fh = @fopen('/etc/userdomains', 'rb');
        if ($fh === false) { return $out; }
        $n = 0;
        while (($l = fgets($fh)) !== false && ++$n <= 20000) {
            if (preg_match('/^([a-z0-9.-]+):\s*([a-z0-9_.-]+)\s*$/i', trim($l), $m) && $m[2] !== 'nobody') {
                $out[strtolower($m[1])] = $m[2];
            }
        }
        fclose($fh);
        return $out;
    }

    /**
     * Does nginx run ModSecurity itself (ea-nginx's ModSecurity connector)?
     * true / false, or null when nginx's config cannot be read. Bounded:
     * nginx.conf and conf.d, one level, 2 MB in all.
     */
    public static function nginxModsec(): ?bool
    {
        $files = self::$nginxConf;
        if ($files === null) {
            if (!@is_dir('/etc/nginx')) { return null; }
            $files = array_merge(['/etc/nginx/nginx.conf'], (array) @glob('/etc/nginx/conf.d/*.conf'));
        }
        $read = 0;
        $any = false;
        foreach ($files as $f) {
            $t = @file_get_contents($f, false, null, 0, 262144);
            if ($t === false) { continue; }
            $any = true;
            if (preg_match('/^\s*modsecurity\s+on\s*;/mi', $t)) { return true; }
            $read += strlen($t);
            if ($read > 2097152) { break; }
        }
        return $any ? false : null;
    }

    /**
     * One row per site: which logs carry it, which feature reads them, and
     * whether Apache's ModSecurity sees its requests. Metadata only.
     *
     * Feature caps (each reader's own, stated so the panel never implies
     * more): HTTP flood and Bot Shield read the 25 most recently written
     * logs per run; WP login guard reads up to 5,000; the PEAR check reads the
     * site's own logs whenever a PHP file is written.
     */
    public static function coverage(int $now = 0, int $recentCap = 25): array
    {
        $now = $now ?: time();
        $all = self::all();
        $recent = array_flip(self::recent($recentCap));
        $sites = [];
        foreach (self::domains() as $d => $acct) {
            $sites[$d] = ['site' => $d, 'account' => $acct, 'apache' => [], 'nginx' => []];
        }
        foreach ($all as $p => $m) {
            [$d] = self::siteOf($p);
            if (!isset($sites[$d])) { $sites[$d] = ['site' => $d, 'account' => '', 'apache' => [], 'nginx' => []]; }
            $sites[$d][self::layout($p)][$p] = $m;
        }
        $modsecNginx = self::nginxModsec();
        $rows = [];
        foreach ($sites as $d => $s) {
            $files = $s['apache'] + $s['nginx'];
            $trusted = [];
            $why = [];
            foreach ($files as $p => $_m) {
                $w = LogTrust::file($p);
                if ($w === null) { $trusted[] = $p; } else { $why[] = $w; }
            }
            $aNew = $s['apache'] ? max($s['apache']) : 0;
            $nNew = $s['nginx'] ? max($s['nginx']) : 0;
            $aActive = $aNew > 0 && $now - $aNew <= self::ACTIVE_SECS;
            $nActive = $nNew > 0 && $now - $nNew <= self::ACTIVE_SECS;

            if (!$files) {
                $not = 'not watched: no access log in ' . implode(' or ', self::dirs() ?: self::DIRS);
                $feat = ['pear' => $not, 'bot' => $not, 'flood' => $not, 'wplogin' => $not];
            } elseif (!$trusted) {
                $not = 'not watched: ' . $why[0];
                $feat = ['pear' => 'watched (its logs are read for the PEAR check only)', 'bot' => $not, 'flood' => $not, 'wplogin' => $not];
            } else {
                $inRecent = (bool) array_intersect_key(array_flip($trusted), $recent);
                $cap = $inRecent ? 'watched' : 'not watched this run: not among the ' . $recentCap . ' most recently written logs';
                $feat = ['pear' => 'watched', 'bot' => $cap, 'flood' => $cap, 'wplogin' => 'watched'];
            }

            // Does Apache's ModSecurity see this site's requests?
            if ($modsecNginx === true) {
                $waf = ['sees' => 'yes', 'why' => 'ModSecurity runs in nginx (ea-nginx connector)'];
            } elseif ($nActive && !$aActive) {
                $waf = ['sees' => 'no', 'why' => 'nginx logged requests in the last 24 h and Apache logged none: nginx answers this site itself, so ModSecurity in Apache does not see its requests'];
            } elseif ($nActive && $aActive) {
                $waf = ['sees' => 'partly', 'why' => 'Apache sees the requests nginx passes on; anything nginx answers itself (cache, static files) is not seen. Measure per site for numbers'];
            } elseif ($aActive) {
                $waf = ['sees' => 'yes', 'why' => 'Apache logged this site\'s requests in the last 24 h'];
            } else {
                $waf = ['sees' => 'unknown', 'why' => $files ? 'no log written in the last 24 h' : 'no access log found'];
            }
            $rows[] = [
                'site' => $d, 'account' => $s['account'],
                'apache_logs' => count($s['apache']), 'nginx_logs' => count($s['nginx']),
                'apache_last' => $aNew ?: null, 'nginx_last' => $nNew ?: null,
                'features' => $feat, 'waf' => $waf,
            ];
        }
        usort($rows, function ($a, $b) { return strcmp($a['site'], $b['site']); });
        $count = function (string $v) use ($rows) {
            $n = 0;
            foreach ($rows as $r) { if ($r['waf']['sees'] === $v) { $n++; } }
            return $n;
        };
        return [
            'dirs' => self::dirs(), 'sites' => count($rows), 'nginx_modsec' => $modsecNginx,
            'waf_blind' => $count('no'), 'waf_partly' => $count('partly'),
            'nginx_only' => count(array_filter($rows, function ($r) { return $r['nginx_logs'] > 0 && $r['apache_logs'] === 0; })),
            'rows' => $rows,
        ];
    }

    /**
     * Measured, for one site: requests in the last hour in nginx's log and in
     * Apache's. The gap is what nginx answered itself, unseen by Apache's
     * ModSecurity. Bounded: the last 512 KB of each log.
     */
    public static function measure(string $site, int $now = 0): array
    {
        $now = $now ?: time();
        $site = strtolower($site);
        $n = ['apache' => 0, 'nginx' => 0];
        $files = ['apache' => [], 'nginx' => []];
        foreach (self::all() as $p => $_m) {
            if (self::siteOf($p)[0] !== $site) { continue; }
            $l = self::layout($p);
            $files[$l][] = $p;
            $fh = @fopen($p, 'rb');
            if ($fh === false) { continue; }
            $size = (int) @filesize($p);
            if ($size > 524288) { fseek($fh, $size - 524288); fgets($fh); }
            while (($line = fgets($fh)) !== false) {
                if (preg_match('/\[(\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]/', $line, $m)) {
                    $d = DateTime::createFromFormat('d/M/Y:H:i:s O', $m[1]);
                    if ($d !== false && $now - $d->getTimestamp() <= 3600 && $d->getTimestamp() <= $now + 60) { $n[$l]++; }
                }
            }
            fclose($fh);
        }
        $gap = max(0, $n['nginx'] - $n['apache']);
        return ['site' => $site, 'nginx_requests' => $n['nginx'], 'apache_requests' => $n['apache'],
                'unseen_by_apache' => $files['nginx'] ? $gap : null, 'files' => $files,
                'note' => !$files['nginx'] ? 'no nginx log for this site: nothing to compare'
                        : ($n['apache'] === 0 ? 'Apache logged none of them: ModSecurity in Apache saw none of this site\'s requests'
                                              : 'requests nginx logged beyond Apache\'s were answered by nginx alone and not seen by ModSecurity in Apache')];
    }

    // ── Every access log, with or without cPanel (SERV-138) ─────────────────

    public const MAX_FILES     = 2000;
    public const BYTES_PER_RUN = 52428800;   // 50 MB
    public const SNIFF_BYTES   = 16384;
    public const SNIFF_LINES   = 20;

    /** cPanel's per-domain logs: the first that holds files is the source, as before. */
    public const CPANEL_DIRS = ['/var/log/nginx/domains', '/usr/local/apache/domlogs'];
    /** Where Apache and nginx keep their own logs on plain Linux. */
    public const SERVER_DIRS = ['/var/log/httpd', '/var/log/apache2', '/var/log/nginx'];
    /** Server-wide default logs. */
    public const SERVER_LOGS = [
        '/usr/local/apache/logs/access_log',
        '/var/log/httpd/access_log',
        '/var/log/apache2/access.log',
        '/var/log/nginx/access.log',
    ];

    /** Common Log Format, and combined (referer + user agent) on top of it. */
    public const COMMON_RX   = '/^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s/';
    public const COMBINED_RX = '/^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"[^"]*"/';

    /** Test seam: a path prefix. '' is the real filesystem. */
    private static $root = '';
    /** @var array|null */
    private static $mem = null;

    public static function setRoot(?string $root): void { self::$root = rtrim((string) $root, '/'); self::reset(); }
    public static function reset(): void { self::$mem = null; self::$declared = null; }

    /** Is this a rotated copy rather than the live log? */
    public static function isRotated(string $name): bool
    {
        return (bool) preg_match('/(?:\.\d+|\.(?:gz|bz2|xz|zst|zip|old|bak)|-\d{8}(?:\.\w+)?)$/i', $name);
    }

    /** Not a request log: byte counts, cPanel's own and loopback logs, error logs. */
    private static function notRequestLog(string $name): bool
    {
        return strpos($name, 'bytes_log') !== false || strpos($name, '127.0.0.1') === 0
            || strpos($name, 'cpanel') === 0 || stripos($name, 'error') !== false
            || substr($name, -4) === '.pid';
    }

    /**
     * Every candidate log, in order of the list above, deduplicated by real
     * path, at most MAX_FILES.
     *
     * @return array<string,array{site:?string,owner:?string,from:string}> path => what it is
     */
    public static function candidates(): array
    {
        $out = [];
        $add = function (string $p, ?string $site, ?string $owner, string $from) use (&$out): void {
            if (count($out) >= self::MAX_FILES) { return; }
            $k = $p;
            $real = @realpath($p);
            if ($real !== false) { $k = str_replace('\\', '/', $real); }
            if (isset($out[$k])) { return; }
            $out[$k] = ['site' => $site, 'owner' => $owner, 'from' => $from, 'path' => $p];
        };

        // 1. cPanel: Apache's domlogs AND ea-nginx's folder, and cPanel's
        // per-account folders (SERV-185: stopping at the first folder that had
        // files left Apache's logs unread wherever nginx was present).
        $cp = [];
        if (self::$root === '') {
            foreach (self::all() as $f => $_m) { $cp[] = $f; }
        } else {
            foreach (self::CPANEL_DIRS as $d) {
                foreach (@glob(self::$root . $d . '/*') ?: [] as $f) { $cp[] = $f; }
            }
        }
        foreach ($cp as $f) {
            $b = basename($f);
            if (!@is_file($f) || self::notRequestLog($b) || self::isRotated($b)) { continue; }
            $add($f, (string) preg_replace('/-ssl_log$/', '', $b), null, 'domlogs');
        }

        // 2. Each site's own log, from the inventory.
        foreach (self::inventorySites() as $s) {
            $log = (string) ($s['log'] ?? '');
            if ($log === '') { continue; }
            $p = self::resolve($log, (string) ($s['source'] ?? ''));
            if ($p === null) {
                $out['relative:' . $log] = ['site' => (string) $s['domain'], 'owner' => (string) ($s['owner'] ?? ''),
                                            'from' => 'vhost', 'path' => $log, 'reason' => 'log path could not be resolved'];
                continue;
            }
            $add(self::$root . $p, (string) $s['domain'], (string) ($s['owner'] ?? ''), 'vhost');
        }

        // 3. The web servers' log folders, one level (nginx/domains is item 1).
        foreach (self::SERVER_DIRS as $d) {
            foreach (@glob(self::$root . $d . '/*') ?: [] as $f) {
                $b = basename($f);
                if (!@is_file($f) || self::notRequestLog($b) || self::isRotated($b) || stripos($b, 'access') === false) { continue; }
                $add($f, null, null, 'server');
            }
        }

        // 4. Server-wide defaults.
        foreach (self::SERVER_LOGS as $p) {
            if (@is_file(self::$root . $p)) { $add(self::$root . $p, null, null, 'server'); }
        }
        return $out;
    }

    /**
     * Logs that can be read, and logs that cannot with the reason.
     *
     * @return array{watched:array<string,array>,not_watched:array<int,array{path:string,site:?string,reason:string}>}
     */
    public static function files(): array
    {
        if (self::$mem !== null) { return self::$mem; }
        $w = [];
        $n = [];
        foreach (self::candidates() as $k => $m) {
            $reason = $m['reason'] ?? self::problem($m['path']);
            if ($reason !== null) {
                $n[] = ['path' => self::strip($m['path']), 'site' => $m['site'], 'reason' => $reason];
                continue;
            }
            $m['format']   = self::parserFor($m['path']);
            $m['combined'] = self::combined($m['path']);
            $w[$m['path']] = $m;
        }
        return self::$mem = ['watched' => $w, 'not_watched' => $n];
    }

    /** Why this log cannot be read, or null when it can. */
    public static function problem(string $path): ?string
    {
        clearstatcache(false, $path);
        if (!@file_exists($path)) { return 'missing'; }
        if (!@is_file($path)) { return 'not a regular file'; }
        if (!@is_readable($path)) { return 'unreadable'; }
        $lines = self::sniff($path);
        if ($lines === null) { return 'unreadable'; }
        $fmt = self::declaredFormat($path);
        if ($fmt !== null) {
            // The vhost says how it logs: it must name the client, the time,
            // the request and the status, and the lines must match it.
            $c = self::compile($fmt['format'], $fmt['kind']);
            if ($c === null) { return 'format'; }
            if (!$lines) { return null; }
            foreach ($lines as $l) { if (self::parse($l, $c) !== null) { return null; } }
            return 'format';
        }
        if (!$lines) { return null; }                       // empty: read, nothing in it yet
        foreach ($lines as $l) { if (preg_match(self::COMMON_RX, $l)) { return null; } }
        return 'format';
    }

    /** Does it carry user agents (combined)? Bot Shield needs them. */
    public static function combined(string $path): bool
    {
        $c = self::parserFor($path);
        if ($c !== null) { return in_array('ua', $c['fields'], true); }
        $lines = self::sniff($path) ?? [];
        if (!$lines) { return true; }                       // empty: nothing says otherwise yet
        foreach ($lines as $l) { if (preg_match(self::COMBINED_RX, $l)) { return true; } }
        return false;
    }

    /** The last complete lines of a log, at most SNIFF_LINES; null when it cannot be opened. */
    private static function sniff(string $path): ?array
    {
        $t = self::tail($path, self::SNIFF_LINES, self::SNIFF_BYTES);
        if ($t === null) { return null; }
        return array_values(array_filter($t, function ($l) { return trim($l) !== ''; }));
    }

    /**
     * Last $lines lines of a file, at most $maxBytes read. Never reads a log
     * whole. Null when it cannot be opened.
     *
     * @return string[]|null
     */
    public static function tail(string $file, int $lines, int $maxBytes): ?array
    {
        $fh = @fopen($file, 'rb');
        if ($fh === false) { return null; }
        $st = @fstat($fh);
        $size = is_array($st) ? (int) $st['size'] : 0;
        $read = (int) min($size, max(0, $maxBytes));
        if ($read <= 0) { @fclose($fh); return []; }
        if ($size > $read) { @fseek($fh, $size - $read); }
        $buf = (string) @stream_get_contents($fh, $read);
        @fclose($fh);
        $all = explode("\n", rtrim($buf, "\n"));
        if (count($all) > 1 && $size > $read) { array_shift($all); }   // a fragment: we seeked mid-line
        return array_slice($all, -$lines);
    }

    // ── Log formats (LogFormat / log_format) ────────────────────────────────

    /** Apache's and nginx's built-in formats, for logs that name one without defining it. */
    private const BUILTIN = [
        'apache' => ['common'   => '%h %l %u %t \"%r\" %>s %b',
                     'combined' => '%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\"'],
        'nginx'  => ['combined' => '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"'],
    ];
    /** @var array|null path => [format, kind] */
    private static $declared = null;

    /**
     * The compiled format of a log, when its vhost declares one; null when
     * nothing declares it (the line shape is then checked as common/combined).
     */
    public static function parserFor(string $path): ?array
    {
        $f = self::declaredFormat($path);
        return $f === null ? null : self::compile($f['format'], $f['kind']);
    }

    /** @return array{format:string,kind:string}|null */
    public static function declaredFormat(string $path): ?array
    {
        if (self::$declared === null) { self::$declared = self::scanFormats(); }
        $k = self::strip(str_replace('\\', '/', $path));
        return self::$declared[$k] ?? null;
    }

    /**
     * CustomLog/access_log lines and the LogFormat/log_format they name, from
     * the config files under /etc/httpd, /etc/apache2 and /etc/nginx. Bounded:
     * MAX_FILES files of 1 MB, three folder levels.
     *
     * @return array<string,array{format:string,kind:string}> log path => format
     */
    private static function scanFormats(): array
    {
        $files = [];
        foreach (['/etc/httpd' => 'apache', '/etc/apache2' => 'apache', '/etc/nginx' => 'nginx'] as $d => $kind) {
            foreach (['/*', '/*/*', '/*/*/*'] as $g) {
                foreach (@glob(self::$root . $d . $g) ?: [] as $f) {
                    if (count($files) >= self::MAX_FILES) { break 3; }
                    $b = basename($f);
                    if (!@is_file($f) || (int) @filesize($f) > 1048576 || self::isRotated($b)
                        || preg_match('/\.(?:so|load|types|pem|key|crt|dpkg-\w+|rpmnew|rpmsave)$/', $b)) { continue; }
                    $files[$f] = $kind;
                }
            }
        }
        $env = ['APACHE_LOG_DIR' => '/var/log/apache2'];
        foreach ((array) @file(self::$root . '/etc/apache2/envvars', FILE_IGNORE_NEW_LINES) as $l) {
            if (preg_match('/^\s*export\s+([A-Z_]+)=["\']?([^"\'$\s]+)/', (string) $l, $m)) { $env[$m[1]] = $m[2]; }
        }
        $defs = self::BUILTIN;
        $uses = [];
        foreach ($files as $f => $kind) {
            $t = (string) @file_get_contents($f);
            if ($kind === 'apache') {
                $t = (string) preg_replace_callback('/\$\{(\w+)\}/', function ($m) use ($env) { return $env[$m[1]] ?? $m[0]; }, $t);
                foreach (preg_split('/\r?\n/', $t) ?: [] as $l) {
                    $l = trim($l);
                    if (preg_match('/^LogFormat\s+"((?:[^"\\\\]|\\\\.)*)"\s+(\S+)/i', $l, $m)) {
                        $defs['apache'][$m[2]] = $m[1];
                    } elseif (preg_match('/^(?:CustomLog|TransferLog)\s+("?)([^"\s|]+)\1\s*(?:"((?:[^"\\\\]|\\\\.)*)"|(\S+))?/i', $l, $m)) {
                        $uses[] = ['apache', $m[2], ($m[3] ?? '') !== '' ? ['inline', $m[3]] : ['name', ($m[4] ?? '') !== '' ? $m[4] : 'common']];
                    }
                }
            } else {
                $t = (string) preg_replace('/#[^\n]*/', '', $t);
                if (preg_match_all('/\blog_format\s+(\S+)\s+((?:(?:\'[^\']*\'|"[^"]*")\s*)+);/', $t, $mm, PREG_SET_ORDER)) {
                    foreach ($mm as $m) {
                        preg_match_all('/\'([^\']*)\'|"([^"]*)"/', $m[2], $parts, PREG_SET_ORDER);
                        $defs['nginx'][$m[1]] = implode('', array_map(function ($p) { return ($p[1] ?? '') !== '' ? $p[1] : ($p[2] ?? ''); }, $parts));
                    }
                }
                if (preg_match_all('/\baccess_log\s+(\S+)(?:\s+([^\s;=]+))?[^;]*;/', $t, $mm, PREG_SET_ORDER)) {
                    foreach ($mm as $m) {
                        if ($m[1] === 'off' || strpos($m[1], 'syslog:') === 0) { continue; }
                        $uses[] = ['nginx', trim($m[1], '"\''), ['name', ($m[2] ?? '') !== '' ? $m[2] : 'combined']];
                    }
                }
            }
        }
        $out = [];
        foreach ($uses as [$kind, $path, $fmt]) {
            if ($path[0] !== '/') {
                $base = $kind === 'nginx' ? '/etc/nginx' : (@is_dir(self::$root . '/etc/httpd') ? '/etc/httpd' : '/etc/apache2');
                $path = $base . '/' . $path;
            }
            $real = @realpath(self::$root . $path);
            $key = $real !== false ? self::strip(str_replace('\\', '/', $real)) : $path;
            $f = $fmt[0] === 'inline' ? stripcslashes($fmt[1]) : (isset($defs[$kind][$fmt[1]]) ? stripcslashes($defs[$kind][$fmt[1]]) : null);
            if ($f === null) { continue; }
            $out[$key] = ['format' => $f, 'kind' => $kind];
            if ($key !== $path) { $out[$path] = $out[$key]; }
        }
        return $out;
    }

    /**
     * A format as a regular expression. Fields this product reads: the client
     * (%h %a / $remote_addr), the time (%t / [$time_local]), the request (%r /
     * $request), the status (%>s %s / $status) and the user agent. Null when
     * one of the first four is missing: such a log cannot show an attack.
     *
     * @return array{rx:string,fields:string[]}|null
     */
    public static function compile(string $fmt, string $kind): ?array
    {
        $tok = $kind === 'nginx'
            ? '/\$(?:\{(\w+)\}|(\w+))/'
            : '/%(?:[<>]?(?:\{([^}]*)\})?[<>]?([a-zA-Z%]))/';
        $rx = '';
        $fields = [];
        $pos = 0;
        $quoted = false;
        if (!preg_match_all($tok, $fmt, $mm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) { return null; }
        foreach ($mm as $m) {
            $lit = substr($fmt, $pos, $m[0][1] - $pos);
            $quoted = (substr_count($lit, '"') % 2 === 1) ? !$quoted : $quoted;
            $rx .= preg_quote($lit, '/');
            $pos = $m[0][1] + strlen($m[0][0]);
            $name = $kind === 'nginx' ? (($m[1][0] ?? '') !== '' ? $m[1][0] : $m[2][0]) : $m[2][0];
            $arg  = $kind === 'nginx' ? '' : strtolower($m[1][0] ?? '');
            $f = null;
            if ($kind === 'nginx') {
                $map = ['remote_addr' => 'ip', 'time_local' => 'time', 'request' => 'request', 'status' => 'status', 'http_user_agent' => 'ua'];
                $f = $map[$name] ?? null;
            } else {
                if ($name === 'h' || $name === 'a') { $f = 'ip'; }
                elseif ($name === 't' && $arg === '') { $f = 'time'; }
                elseif ($name === 'r') { $f = 'request'; }
                elseif ($name === 's') { $f = 'status'; }
                elseif ($name === 'i' && $arg === 'user-agent') { $f = 'ua'; }
                elseif ($name === '%') { $rx .= '%'; continue; }
            }
            if ($f !== null && in_array($f, $fields, true)) { $f = null; }   // the first wins
            $any = $quoted ? '[^"]*' : '\S+';
            if ($f === null)        { $rx .= '(?:' . $any . ')'; continue; }
            $fields[] = $f;
            if ($f === 'time')      { $rx .= $kind === 'nginx' ? '([^\]]+)' : '\[([^\]]+)\]'; }
            elseif ($f === 'status'){ $rx .= '(\d{3})'; }
            else                    { $rx .= '(' . $any . ')'; }
        }
        $rx .= preg_quote(substr($fmt, $pos), '/');
        foreach (['ip', 'time', 'request', 'status'] as $need) {
            if (!in_array($need, $fields, true)) { return null; }
        }
        return ['rx' => '/^' . $rx . '/', 'fields' => $fields];
    }

    /**
     * One line in a compiled format.
     * @return array{ip:string,ts:int,method:string,path:string,status:int,ua:string}|null
     */
    public static function parse(string $line, array $c): ?array
    {
        if (!preg_match($c['rx'], $line, $m)) { return null; }
        $v = [];
        foreach ($c['fields'] as $i => $f) { $v[$f] = $m[$i + 1] ?? ''; }
        $req = explode(' ', (string) $v['request']);
        if (count($req) < 2) { return null; }
        $t = (string) $v['time'];
        $ts = strtotime(str_replace(':', ' ', substr($t, 0, 11)) . substr($t, 11));
        return ['ip' => (string) $v['ip'], 'ts' => $ts === false ? 0 : $ts, 'method' => $req[0], 'path' => $req[1],
                'status' => (int) $v['status'], 'ua' => (string) ($v['ua'] ?? '')];
    }

    // ── Reading what is new (offsets, rotation by inode) ────────────────────

    /** @var array<string,array<string,array{i:int,o:int}>> consumer => path => inode, offset */
    private static $offsets = [];

    /**
     * The complete lines written to $path since $consumer last read it, at
     * most $maxBytes and $maxLines; what is left is read next time, so
     * nothing is skipped. First read: the last $maxBytes. When the file was
     * rotated (a new inode) the rest of the old file is read first from the
     * rotated copy with the old inode; when it was truncated, from the start.
     *
     * @return array{lines:string[],bytes:int,rotated:bool}
     */
    public static function readNew(string $consumer, string $path, int $maxBytes, int $maxLines): array
    {
        $out = ['lines' => [], 'bytes' => 0, 'rotated' => false];
        clearstatcache();                                  // a cached size read as a truncation
        $st = @stat($path);
        if (!is_array($st)) { return $out; }
        $all  = self::loadOffsets($consumer);
        $prev = $all[$path] ?? null;
        $ino  = (int) $st['ino'];
        $size = (int) $st['size'];
        $off  = 0;
        if ($prev !== null && $ino !== 0 && (int) $prev['i'] !== $ino) {
            $old = self::rotatedSibling($path);
            $os  = $old !== null ? @stat($old) : false;
            if (is_array($os) && (int) $os['ino'] === (int) $prev['i']) {
                $r = self::readFrom($old, (int) $prev['o'], $maxBytes, $maxLines);
                $out['lines'] = $r[0];
                $out['bytes'] = $r[1];
                $out['rotated'] = true;
            }
        } elseif ($prev !== null) {
            $off = (int) $prev['o'] <= $size ? (int) $prev['o'] : 0;
        } else {
            $off = max(0, $size - $maxBytes);
        }
        $r = self::readFrom($path, $off, $maxBytes - $out['bytes'], $maxLines - count($out['lines']), $prev === null && $off > 0);
        foreach ($r[0] as $l) { $out['lines'][] = $l; }
        $out['bytes'] += $r[1];
        $all[$path] = ['i' => $ino, 'o' => $off + $r[1]];
        self::saveOffsets($consumer, $all);
        return $out;
    }

    /** @return array{0:string[],1:int} lines, bytes consumed (complete lines only) */
    private static function readFrom(string $path, int $off, int $maxBytes, int $maxLines, bool $dropFirst = false): array
    {
        if ($maxBytes <= 0 || $maxLines <= 0) { return [[], 0]; }
        $fh = @fopen($path, 'rb');
        if ($fh === false) { return [[], 0]; }
        @fseek($fh, $off);
        $buf = (string) @stream_get_contents($fh, $maxBytes);
        @fclose($fh);
        $start = 0;
        if ($dropFirst) {                                  // seeked into the middle of a line
            $p = strpos($buf, "\n");
            if ($p === false) { return [[], 0]; }
            $start = $p + 1;
        }
        $end = strrpos($buf, "\n");
        if ($end === false || $end < $start) { return [[], $start]; }   // no complete line yet
        $lines = explode("\n", substr($buf, $start, $end - $start));
        if (count($lines) > $maxLines) { $lines = array_slice($lines, 0, $maxLines); }
        $used = $start;
        foreach ($lines as $l) { $used += strlen($l) + 1; }
        return [$lines, $used];
    }

    private static function loadOffsets(string $consumer): array
    {
        if (!isset(self::$offsets[$consumer])) {
            $raw = (string) (Database::setting('log_offsets_' . $consumer, '') ?? '');
            $j = $raw !== '' ? json_decode($raw, true) : null;
            self::$offsets[$consumer] = is_array($j) ? $j : [];
        }
        return self::$offsets[$consumer];
    }

    private static function saveOffsets(string $consumer, array $all): void
    {
        if (count($all) > self::MAX_FILES) { $all = array_slice($all, -self::MAX_FILES, null, true); }
        self::$offsets[$consumer] = $all;
        Database::setSetting('log_offsets_' . $consumer, json_encode($all, JSON_UNESCAPED_SLASHES));
    }

    /** Forget the offsets (tests). */
    public static function resetOffsets(): void { self::$offsets = []; }

    /**
     * The copy logrotate made of this log most recently (access_log.1,
     * access_log-20261218), uncompressed only; null when there is none.
     */
    public static function rotatedSibling(string $path): ?string
    {
        if (@is_file($path . '.1')) { return $path . '.1'; }
        $best = null;
        $bestM = 0;
        foreach (@glob($path . '-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]') ?: [] as $f) {
            $m = (int) @filemtime($f);
            if (@is_file($f) && $m > $bestM) { $best = $f; $bestM = $m; }
        }
        return $best;
    }

    /** The inventory's site rows, or none when it is not installed or fails. */
    private static function inventorySites(): array
    {
        try {
            return SiteInventory::sites();
        } catch (\Throwable $e) {
            return [];
        }
    }

    /** A log path from a vhost as an absolute path; relative ones against the server's root. */
    private static function resolve(string $log, string $source): ?string
    {
        if ($log[0] === '/') { return $log; }
        $bases = stripos($source, 'nginx') !== false ? ['/etc/nginx', '/usr/share/nginx'] : ['/etc/httpd', '/etc/apache2'];
        foreach ($bases as $b) {
            if (@is_dir(self::$root . $b)) {
                $p = $b . '/' . $log;
                if (@file_exists(self::$root . $p)) { return $p; }
            }
        }
        return null;
    }

    private static function strip(string $p): string
    {
        return self::$root !== '' && strpos($p, self::$root) === 0 ? substr($p, strlen(self::$root)) : $p;
    }
}
