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
 */

declare(strict_types=1);

require_once __DIR__ . '/LogTrust.php';

class SiteLogs
{
    /** Apache (cPanel RHEL-family, cPanel Ubuntu) and ea-nginx. */
    public const DIRS = ['/usr/local/apache/domlogs', '/etc/apache2/logs/domlogs', '/var/log/nginx/domains'];

    /** Directory entries looked at per call: 386 sites x 3 files is ~1,200. */
    public const MAX_ENTRIES = 20000;

    /** A log not written for this long counts as not carrying the site's traffic. */
    public const ACTIVE_SECS = 86400;

    /** Test seams. */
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
        $b = basename(str_replace('\\', '/', $path));
        if (substr($b, -8) === '-ssl_log') { return [strtolower(substr($b, 0, -8)), 'https']; }
        return [strtolower($b), 'http'];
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
}
