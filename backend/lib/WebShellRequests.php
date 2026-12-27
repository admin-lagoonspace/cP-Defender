<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/HttpFlood.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/FirewallEngine.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/SiteInventory.php';
require_once __DIR__ . '/SiteLogs.php';

/**
 * Web-shell requests from the Apache logs (SERV-47, spec 2026-12-10 R8).
 *
 * A shell that is already on disk is used by POSTing to it. The monitor and
 * the scan judge files; nothing looked at who was using them. Each scheduler
 * tick this reads the new lines of every domlog, takes POST 200s to a .php
 * file inside the vhost's document root, and gives the file the scanner's
 * own verdict. Malicious: the file is contained (auto_prevent decides, as
 * for every other indicator) and the source is blocked for a while, behind
 * HttpFlood::neverBlock(), the proxy/crawler refusals in Firewall::blockIP()
 * and two caps. A clean file is never acted on because of a POST alone.
 *
 * webshell_block: on | report (would have blocked) | off. Bounds (8.8):
 * 2 MB per log and 64 MB per tick, 200 verdicts, 120 s, backlog > 24 h
 * skipped and said, first sight of a log starts 2 MB from its end.
 * SG_DOMLOG_DIR and SG_USERDATA_DIR redirect the inputs in tests.
 */
class WebShellRequests
{
    public const PER_LOG_BYTES  = 2097152;
    public const PER_TICK_BYTES = 67108864;
    public const MAX_VERDICTS   = 200;
    public const MAX_SECS       = 120;
    public const MAX_AGE        = 86400;
    public const BLOCKS_PER_HOUR = 30;
    public const BLOCKS_ACTIVE   = 300;
    public const MAX_LOGS        = 5000;
    public const REASON_PREFIX   = 'Web-shell request';

    /** Tests only: replaces the scanner's verdict. fn(string[] $files): array<file,rule> */
    public static $judge = null;
    /** Tests only: the firewall backend name instead of FirewallEngine::detect(). */
    public static $backend = null;

    public static function mode(): string
    {
        $m = (string) (Database::setting('webshell_block', 'report') ?? 'report');
        return in_array($m, ['on', 'report', 'off'], true) ? $m : 'report';
    }

    /** Block length, 1 hour to 7 days, default 24 hours. */
    public static function ttl(): int
    {
        return max(3600, min(604800, (int) (Database::setting('webshell_block_ttl', '86400') ?? 86400)));
    }

    /**
     * The logs to read: log => what it belongs to. cPanel's domlogs when
     * there are any (site = the domain in the file name, as before).
     * Otherwise -- plain Linux -- every log SiteLogs reads (SERV-138): a
     * site's own CustomLog/access_log (site = its domain), or a server-wide
     * log (site = null). Before this, a server without cPanel read no log at
     * all, and every POST to a web shell went unanswered.
     *
     * @return array<string,array{site:?string,format:?array}>
     */
    public static function logMap(): array
    {
        $out = [];
        foreach (self::logs() as $l) { $out[$l] = ['site' => self::vhostOf($l), 'format' => null]; }
        if ($out) { return $out; }
        foreach (SiteLogs::files()['watched'] as $p => $m) {
            if (count($out) >= self::MAX_LOGS) { break; }
            $out[(string) $p] = ['site' => isset($m['site']) && $m['site'] !== '' ? strtolower((string) $m['site']) : null,
                                 'format' => $m['format'] ?? null];
        }
        return $out;
    }

    /** A server-wide log names no site: a target is looked for in at most this many document roots. */
    public const SHARED_ROOTS_MAX = 200;
    /** ... and taken only when it exists in at most this many (admin-ajax.php is in every WordPress). */
    public const SHARED_MATCH_MAX = 3;

    /** domlog files: request logs only, bounded. */
    public static function logs(): array
    {
        $dir = rtrim(getenv('SG_DOMLOG_DIR') ?: '/usr/local/apache/domlogs', '/');
        $out = [];
        $walk = function (string $d, int $depth) use (&$walk, &$out): void {
            foreach ((array) @scandir($d) as $e) {
                if (count($out) >= self::MAX_LOGS) { return; }
                if (!is_string($e) || $e === '.' || $e === '..') { continue; }
                $p = $d . '/' . $e;
                if (is_link($p)) { continue; }
                if (is_dir($p)) { if ($depth < 1) { $walk($p, $depth + 1); } continue; }
                if (strpos($e, 'bytes_log') !== false || strpos($e, '127.0.0.1') === 0 || strpos($e, 'cpanel') === 0
                    || preg_match('/\.(?:gz|bz2|xz|zip|offset|bkup)$/', $e)) { continue; }
                $out[] = $p;
            }
        };
        if (is_dir($dir)) { $walk($dir, 0); }
        sort($out);
        return $out;
    }

    /**
     * domain => document root, every name a site answers to. From the site
     * inventory (SERV-137): cPanel's userdata where it exists, else the
     * Apache/nginx vhosts. The inventory bounds the read.
     */
    public static function docrootMap(): array
    {
        $out = [];
        foreach (SiteInventory::sites() as $site) {
            foreach (array_merge([(string) $site['domain']], (array) ($site['aliases'] ?? [])) as $d) {
                $d = strtolower($d);
                if ($d !== '' && $d !== '(default)' && !isset($out[$d])) { $out[$d] = rtrim((string) $site['docroot'], '/'); }
            }
        }
        return $out;
    }

    /** The vhost a domlog belongs to: "example.com" or "example.com-ssl_log". */
    public static function vhostOf(string $log): string
    {
        return strtolower((string) preg_replace('/-ssl_log$/', '', basename($log)));
    }

    /**
     * The file a request path names, inside $docroot, or null (8.3). Query
     * string ignored; `..` and links leading out of the document root discarded.
     */
    public static function target(string $docroot, string $reqPath): ?string
    {
        $p = rawurldecode((string) strtok($reqPath, '?#'));
        if ($p === '' || $p[0] !== '/' || strpos($p, "\0") !== false) { return null; }
        if (!preg_match('/\.php$/i', $p)) { return null; }
        if (preg_match('#(?:^|/)\.\.?(?:/|$)#', $p)) { return null; }
        $root = realpath($docroot);
        if ($root === false) { return null; }
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $real = realpath($docroot . $p);
        if ($real === false) {
            // Gone (already quarantined?): the folder must still resolve inside.
            $dir = realpath(dirname($docroot . $p));
            if ($dir === false) { return null; }
            $real = rtrim(str_replace('\\', '/', $dir), '/') . '/' . basename($p);
        } elseif (!is_file($real)) {
            return null;
        }
        $real = str_replace('\\', '/', $real);
        return strpos($real, $root . '/') === 0 ? $real : null;
    }

    /**
     * A clean POST target worth listing (8.5): inside a WordPress install and
     * outside the places PHP is normally posted to.
     */
    public static function unusual(string $file): bool
    {
        $root = Prevent::wpRoot($file);
        if ($root === null) { return false; }                       // not WordPress: never
        $rel = substr($file, strlen(rtrim($root, '/')) + 1);
        if (preg_match('#^wp-content/(?:plugins|themes|mu-plugins)/#', $rel)) { return false; }
        if (strpos($rel, 'wp-content/') === 0) { return true; }      // uploads, cache, odd folders
        if (preg_match('#^wp-(?:includes|admin)/#', $rel) || strpos($rel, '/') === false) {
            // Core places: unusual only when the checksums say the file is not core.
            $v = CoreIntegrity::versionOf($root);
            if (empty($v['version']) || !CoreIntegrity::haveChecksums($v['version'], $v['locale'])) { return false; }
            $sums = CoreIntegrity::checksums($v['version'], $v['locale'])['sums'] ?? null;
            return is_array($sums) && !isset($sums[$rel]);
        }
        return true;                                                  // a non-WordPress folder in the site
    }

    /**
     * Not looked at (8.4): plugin and theme files (the scanner and monitor
     * cover them, and POSTs to them are normal) and core files that match
     * the cached checksums.
     */
    public static function ignored(string $file): ?string
    {
        if (preg_match('#/wp-content/(?:plugins|themes)/#', $file)) { return 'plugin or theme file'; }
        $root = Prevent::wpRoot($file);
        if ($root === null) { return null; }
        $rel = substr($file, strlen(rtrim($root, '/')) + 1);
        if (!CoreIntegrity::inScope($rel)) { return null; }
        $v = CoreIntegrity::versionOf($root);
        if (empty($v['version']) || !CoreIntegrity::haveChecksums($v['version'], $v['locale'])) { return null; }
        $sums = CoreIntegrity::checksums($v['version'], $v['locale'])['sums'] ?? null;
        if (is_array($sums) && isset($sums[$rel]) && @md5_file($file) === $sums[$rel]) { return 'WordPress core file, matches its checksum'; }
        return null;
    }

    /** Why an address may not be blocked, or null. */
    public static function refuse(string $ip, array $never): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return 'not an address'; }
        if (HttpFlood::isLocal($ip)) { return 'private, loopback or reserved address'; }
        if (isset($never[$ip])) { return 'never block: ' . $never[$ip]; }
        if (($n = ProxyRanges::nameFor($ip)) !== null) { return 'a ' . $n . ' proxy address'; }
        return null;
    }

    /** Lines of new log text since the stored offset, within the bounds. */
    private static function readNew(string $log, array &$state, int &$budget, array &$out): array
    {
        $st = @stat($log);
        if ($st === false) { return []; }
        $ino = (int) $st['ino'];
        $size = (int) $st['size'];
        $s = $state[$log] ?? null;
        if ($s === null) {
            $off = max(0, $size - self::PER_LOG_BYTES);          // first sight: the last 2 MB
        } elseif ((int) $s['ino'] !== $ino || (int) $s['off'] > $size) {
            $off = 0;                                           // rotated
        } else {
            $off = (int) $s['off'];
        }
        $want = min(self::PER_LOG_BYTES, $budget, $size - $off);
        if ($want <= 0) { $state[$log] = ['ino' => $ino, 'off' => $off]; return []; }
        $h = @fopen($log, 'rb');
        if (!$h) { $out['unreadable']++; return []; }
        fseek($h, $off);
        $buf = (string) fread($h, $want);
        fclose($h);
        $cut = strrpos($buf, "\n");
        if ($cut === false) {
            // One line longer than the slice: skip it rather than stall here.
            $state[$log] = ['ino' => $ino, 'off' => $off + strlen($buf)];
            return [];
        }
        $buf = substr($buf, 0, $cut + 1);
        $budget -= strlen($buf);
        $out['bytes'] += strlen($buf);
        $state[$log] = ['ino' => $ino, 'off' => $off + strlen($buf)];
        if ($off + strlen($buf) < $size) { $out['left'] = true; }
        return explode("\n", rtrim($buf, "\n"));
    }

    /**
     * One tick. Returns what it did, for the scheduler log and the report.
     * @return array<string,mixed>
     */
    public static function run(?int $now = null, ?Firewall $fw = null): array
    {
        $now = $now ?? time();
        $t0 = microtime(true);
        $mode = self::mode();
        $out = ['mode' => $mode, 'logs' => 0, 'bytes' => 0, 'unreadable' => 0, 'candidates' => 0, 'verdicts' => 0,
                'malicious' => [], 'clean' => 0, 'ignored' => 0, 'blocked' => [], 'not_blocked' => [],
                'stale_skipped' => 0, 'left' => false, 'stopped' => '', 'error' => ''];
        if ($mode === 'off') { return $out; }
        $logs = self::logMap();
        if (!$logs) {
            $out['error'] = 'web-shell request check unavailable: no readable logs';
            return $out;
        }
        $state = json_decode((string) (Database::setting('webshell_log_state', '{}') ?? '{}'), true) ?: [];
        $map = self::docrootMap();
        $pre = SiteInventory::root();
        $shared = array_slice(array_values(array_unique($map)), 0, self::SHARED_ROOTS_MAX);
        $budget = self::PER_TICK_BYTES;
        $files = [];          // file => [ip => ts]
        $seen = [];           // request path => files it names (server-wide logs)
        foreach ($logs as $log => $info) {
            if (microtime(true) - $t0 > self::MAX_SECS) { $out['stopped'] = 'time'; $out['left'] = true; break; }
            if ($budget <= 0) { $out['stopped'] = 'bytes'; $out['left'] = true; break; }
            $out['logs']++;
            $site = $info['site'];
            $root = $site !== null ? ($map[$site] ?? null) : null;
            foreach (self::readNew($log, $state, $budget, $out) as $line) {
                if (strpos($line, 'POST ') === false) { continue; }
                $r = HttpFlood::parseLine($line, $info['format']);
                if ($r === null || $r['method'] !== 'POST' || $r['status'] !== 200) { continue; }
                if ($r['ts'] > 0 && $now - $r['ts'] > self::MAX_AGE) { $out['stale_skipped']++; continue; }
                if ($root !== null) {
                    $f = self::target($pre . $root, $r['path']);
                    if ($f === null) { continue; }
                    $out['candidates']++;
                    $files[$f][$r['ip']] = $r['ts'];
                    continue;
                }
                if ($site !== null) { continue; }      // a site with no known document root
                // A server-wide log: the file in whichever site has it.
                $key = (string) strtok($r['path'], '?#');
                if (!isset($seen[$key])) {             // once per path a run, not once per line
                    $hit = [];
                    foreach ($shared as $dr) {
                        $f = self::target($pre . $dr, $r['path']);
                        if ($f !== null && is_file($f)) { $hit[] = $f; }
                        if (count($hit) > self::SHARED_MATCH_MAX) { break; }
                    }
                    $seen[$key] = count($seen) < 20000 ? $hit : [];
                }
                $hit = $seen[$key];
                if (!$hit || count($hit) > self::SHARED_MATCH_MAX) { continue; }
                foreach ($hit as $f) {
                    $out['candidates']++;
                    $files[$f][$r['ip']] = $r['ts'];
                }
            }
        }
        Database::setSetting('webshell_log_state', (string) json_encode($state));

        // Verdicts, at most MAX_VERDICTS per tick (the rest next tick: the
        // lines are read, so they are counted as not judged and said).
        $judge = [];
        foreach ($files as $f => $ips) {
            if (($why = self::ignored($f)) !== null) { $out['ignored']++; continue; }
            if (count($judge) >= self::MAX_VERDICTS) { $out['not_judged'] = ($out['not_judged'] ?? 0) + 1; continue; }
            $judge[$f] = $ips;
        }
        $present = array_values(array_filter(array_keys($judge), 'is_file'));
        $bad = $present ? self::verdicts($present) : [];
        $bad += self::alreadyContained(array_diff(array_keys($judge), $present));
        $out['verdicts'] = count($judge);
        $never = HttpFlood::neverBlock();
        foreach ($judge as $f => $ips) {
            if (!isset($bad[$f])) {
                if (!is_file($f)) { continue; }      // gone, and never a finding: nothing to judge
                $out['clean']++;
                if (self::unusual($f)) {
                    Prevent::record(['kind' => 'webshell_post', 'path' => $f, 'rule' => 'webshell_post', 'action' => 'reported',
                                     'status' => 'reported', 'detail' => 'suspicious POST target, clean by every rule']);
                }
                continue;
            }
            $out['malicious'][] = $f;
            foreach ($ips as $ip => $ts) {
                $r = self::block((string) $ip, $f, $bad[$f], $never, $mode, $now, $fw);
                $out[$r['blocked'] ? 'blocked' : 'not_blocked'][] = ['ip' => (string) $ip, 'file' => $f, 'why' => $r['why']];
            }
        }
        return $out;
    }

    /**
     * file => threat name for every file the scanner judges malicious: a
     * finding with an automatic action, already quarantined, or a SERV-45
     * indicator. The scan's own policy contains it (auto_prevent).
     *
     * @param string[] $files
     * @return array<string,string>
     */
    public static function verdicts(array $files): array
    {
        if (is_callable(self::$judge)) { return (array) call_user_func(self::$judge, $files); }
        $job = (int) Database::insert('scan_jobs', ['scan_type' => 'webshell_post', 'status' => 'running',
                                                    'started_at' => time(), 'scan_path' => 'web-shell requests']);
        try {
            (new Scanner())->runPaths($files, $job, 'files');
        } catch (\Throwable $e) {
            Logger::error('WebShellRequests: verdicts failed: ' . $e->getMessage());
        }
        Database::query("UPDATE scan_jobs SET status='completed', finished_at=? WHERE id=?", [time(), $job]);
        $out = [];
        $in = implode(',', array_fill(0, count($files), '?'));
        foreach (Database::fetchAll("SELECT file_path, threat_name, status FROM threats WHERE scan_job_id=? AND file_path IN ($in)",
                                    array_merge([$job], $files)) as $r) {
            if (in_array($r['status'], ['quarantined', 'disabled', 'deleted'], true)
                || Prevent::isIndicator((string) $r['threat_name'])) {
                $out[(string) $r['file_path']] = (string) $r['threat_name'];
            }
        }
        return $out;
    }

    /**
     * Files no longer on disk that were quarantined as a SERV-45 indicator:
     * the POST went to a shell that has since been contained.
     *
     * @param string[] $files
     * @return array<string,string>
     */
    public static function alreadyContained(array $files): array
    {
        $out = [];
        foreach (array_slice(array_values($files), 0, self::MAX_VERDICTS) as $f) {
            $r = Database::fetchOne("SELECT threat_name FROM threats WHERE file_path=? AND status='quarantined' ORDER BY id DESC LIMIT 1", [$f]);
            if ($r && Prevent::isIndicator((string) $r['threat_name'])) { $out[$f] = (string) $r['threat_name']; }
        }
        return $out;
    }

    /** One source of a malicious POST. @return array{blocked:bool,why:string} */
    private static function block(string $ip, string $file, string $rule, array $never, string $mode, int $now, ?Firewall $fw): array
    {
        if (($why = self::refuse($ip, $never)) !== null) { return ['blocked' => false, 'why' => $why]; }
        $hour = (int) (Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE kind='webshell_block' AND status='done' AND at > ?",
                                          [$now - 3600])['n'] ?? 0);
        $active = (int) (Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE kind='webshell_block' AND status='done' AND at > ?",
                                            [$now - self::ttl()])['n'] ?? 0);
        if ($hour >= self::BLOCKS_PER_HOUR || $active >= self::BLOCKS_ACTIVE) {
            $cap = $hour >= self::BLOCKS_PER_HOUR ? self::BLOCKS_PER_HOUR . ' new blocks in an hour' : self::BLOCKS_ACTIVE . ' active blocks';
            // One critical event per hour of being at the cap, not one per address.
            if ($now - (int) (Database::setting('webshell_cap_event_at', '0') ?? 0) >= 3600) {
                Database::setSetting('webshell_cap_event_at', (string) $now);
                Logger::event('webshell_block_cap', 'critical', $ip, $file,
                              'Web-shell request blocking stopped at ' . $cap . '; files are still contained');
            }
            self::note($ip, $file, $rule, 'not blocked: cap of ' . $cap . ' reached', 'reported');
            return ['blocked' => false, 'why' => 'cap of ' . $cap . ' reached'];
        }
        if ($mode === 'report') {
            self::note($ip, $file, $rule, 'would have blocked (report-only)', 'reported');
            return ['blocked' => false, 'why' => 'would have blocked (report-only)'];
        }
        $engine = self::$backend !== null ? (string) self::$backend : FirewallEngine::detect();
        if ($engine === 'none') {
            self::note($ip, $file, $rule, 'not blocked: no firewall', 'failed');
            return ['blocked' => false, 'why' => 'not blocked: no firewall'];
        }
        $fw = $fw ?? new Firewall();
        try {
            $r = $fw->blockIP($ip, self::REASON_PREFIX . ' to ' . basename($file) . ' (' . $rule . ')', false, self::ttl());
        } catch (\Throwable $e) {
            $r = ['success' => false, 'error' => $e->getMessage()];
        }
        if (empty($r['success'])) {
            $why = trim((string) ($r['error'] ?? '')) ?: 'the firewall refused it';
            self::note($ip, $file, $rule, 'not blocked: ' . $why, 'failed');
            return ['blocked' => false, 'why' => $why];
        }
        self::note($ip, $file, $rule, 'blocked for ' . (int) (self::ttl() / 3600) . ' h', 'done');
        return ['blocked' => true, 'why' => ''];
    }

    private static function note(string $ip, string $file, string $rule, string $what, string $status): void
    {
        Prevent::record(['kind' => $status === 'done' ? 'webshell_block' : 'webshell_post', 'path' => $file, 'rule' => $rule,
                         'action' => $what, 'status' => $status, 'detail' => 'source ' . $ip]);
    }
}
