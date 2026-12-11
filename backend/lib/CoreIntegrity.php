<?php

/**
 * WordPress core integrity, daily, with automatic restore (SERV-45 R3).
 *
 * In December 2026 the attacker overwrote core files -- a root index.php set
 * to 0444 so it could not be put back, extra PHP in wp-includes -- and nothing
 * in the product compared core against what WordPress ships. This does, for
 * every install CMSGuard found, against api.wordpress.org's checksums for the
 * install's own version and locale, and puts back a changed file from the
 * official zip of that same version and locale. WP-CLI is not used.
 *
 * WHAT IT WILL NOT DO, each of which would be worse than the attack:
 *  - touch wp-content/, wp-config.php, or any root file not in the list;
 *  - recreate a missing file (an interrupted update is likelier than an attack);
 *  - restore during an update (.maintenance, a fresh version.php, a busy
 *    wp-content/upgrade/);
 *  - restore anything in an install where more than 50 files differ (a version
 *    or locale mismatch is likelier than 50 changed files);
 *  - fall back to en_US checksums for another locale;
 *  - write bytes that do not hash to the API's checksum for that path.
 *
 * Every restore takes a backup first (Prevent::backup) and is one
 * prevent_actions row with an undo.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/ThreatStore.php';
require_once __DIR__ . '/WpConfigRepair.php';

class CoreIntegrity
{
    /** More differing files than this in one install: restore nothing (R3.7). */
    public const MAX_DIFF = 50;
    /** A daily run stops here and resumes from where it stopped. */
    public const RUN_SECS = 2700;
    /** wordpress.org: at most one request a second and 200 a day. */
    public const REQ_PER_DAY = 200;
    public const TIMEOUT = 20;
    public const CHECKSUM_TTL = 604800;
    /** Zip cache, least recently used evicted above this. */
    public const ZIP_CACHE_MAX = 1073741824;
    /** No download when the cache's filesystem has less than this free. */
    public const ZIP_MIN_FREE = 5368709120;
    /** Update-in-progress window (R3.6). */
    public const UPDATE_WINDOW = 1800;
    /** Bound on the extra-file walk of wp-admin/ and wp-includes/. */
    public const WALK_MAX = 20000;

    private static float $lastReq = 0.0;

    public static function cacheDir(): string
    {
        $d = getenv('SG_CORE_CACHE') ?: (SG_ROOT . '/cache/wp-core');
        if (!is_dir($d)) { @mkdir($d, 0700, true); }
        return $d;
    }

    // ── wordpress.org ────────────────────────────────────────────────────────

    /** Base URLs; overridable for tests only, through the environment. */
    private static function apiBase(): string { return rtrim(getenv('SG_WPORG_API') ?: 'https://api.wordpress.org', '/'); }
    private static function dlBase(): string  { return rtrim(getenv('SG_WPORG_DL')  ?: 'https://downloads.wordpress.org', '/'); }

    /**
     * GET a URL within the request budget. Null and a reason on any failure:
     * TLS failure, timeout, a non-200, or the daily budget spent.
     *
     * @return array{body:?string,error:string}
     */
    public static function fetch(string $url, string $budget = 'core_http', int $perDay = self::REQ_PER_DAY): array
    {
        // $budget names a separate daily counter, so plugin checksum lookups
        // (OfficialChecksums) cannot spend the core check's 200 requests.
        $day = date('Y-m-d');
        $cnt = Database::setting($budget . '_day', '') === $day ? (int) Database::setting($budget . '_count', '0') : 0;
        if ($cnt >= $perDay) {
            return ['body' => null, 'error' => 'the daily budget of ' . $perDay . ' wordpress.org requests is spent'];
        }
        $wait = 1.0 - (microtime(true) - self::$lastReq);
        if ($wait > 0) { usleep((int) ($wait * 1e6)); }
        self::$lastReq = microtime(true);
        Database::setSetting($budget . '_day', $day);
        Database::setSetting($budget . '_count', (string) ($cnt + 1));

        if (strpos($url, 'file://') === 0) {
            // Tests only: SG_WPORG_* pointing at a local fixture directory.
            $p = substr($url, 7);
            $q = strpos($p, '?');
            if ($q !== false) {
                parse_str(substr($p, $q + 1), $qs);
                $p = substr($p, 0, $q) . '/' . ($qs['version'] ?? '') . '-' . ($qs['locale'] ?? '') . '.json';
            }
            $b = @file_get_contents($p);
            return $b === false ? ['body' => null, 'error' => 'not reachable'] : ['body' => $b, 'error' => ''];
        }
        if (strpos($url, 'https://') !== 0) { return ['body' => null, 'error' => 'only https is used']; }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_CONNECTTIMEOUT => self::TIMEOUT, CURLOPT_TIMEOUT => 120,
                CURLOPT_LOW_SPEED_LIMIT => 1024, CURLOPT_LOW_SPEED_TIME => self::TIMEOUT,
                CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_USERAGENT => 'ServerScrub core-integrity',
            ]);
            $body = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err  = curl_error($ch);
            curl_close($ch);
            if ($body === false) { return ['body' => null, 'error' => 'request failed: ' . $err]; }
            if ($code !== 200)   { return ['body' => null, 'error' => 'HTTP ' . $code]; }
            return ['body' => (string) $body, 'error' => ''];
        }
        $ctx = stream_context_create([
            'http' => ['timeout' => self::TIMEOUT, 'user_agent' => 'ServerScrub core-integrity', 'ignore_errors' => true],
            'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $fh = @fopen($url, 'rb', false, $ctx);
        if ($fh === false) { return ['body' => null, 'error' => 'request failed']; }
        $meta = stream_get_meta_data($fh);
        $status = (string) (($meta['wrapper_data'] ?? [])[0] ?? '');
        $body = stream_get_contents($fh);
        fclose($fh);
        if ($body === false) { return ['body' => null, 'error' => 'request failed']; }
        if (!preg_match('#^HTTP/\S+\s+200\b#', $status)) { return ['body' => null, 'error' => $status !== '' ? $status : 'no status']; }
        return ['body' => $body, 'error' => ''];
    }

    /**
     * rel => md5 for one version and locale, cached 7 days. Null with a reason
     * when there is no usable list. Never another locale's list.
     *
     * @return array{sums:?array,error:string}
     */
    public static function checksums(string $version, string $locale): array
    {
        $f = self::cacheDir() . '/checksums-' . $version . '-' . $locale . '.json';
        if (is_file($f) && time() - (int) @filemtime($f) < self::CHECKSUM_TTL) {
            $j = json_decode((string) @file_get_contents($f), true);
            if (is_array($j) && $j) { return ['sums' => $j, 'error' => '']; }
        }
        $r = self::fetch(self::apiBase() . '/core/checksums/1.0/?version=' . rawurlencode($version)
                         . '&locale=' . rawurlencode($locale));
        if ($r['body'] === null) { return ['sums' => null, 'error' => 'checksums unavailable: ' . $r['error']]; }
        $j = json_decode($r['body'], true);
        $sums = is_array($j) ? ($j['checksums'] ?? null) : null;
        if (is_array($sums) && isset($sums[$version]) && is_array($sums[$version])) { $sums = $sums[$version]; }
        if (!is_array($sums) || !$sums) {
            return ['sums' => null, 'error' => 'wordpress.org has no checksums for ' . $version . ' (' . $locale . ')'];
        }
        $clean = [];
        foreach ($sums as $rel => $md5) {
            if (is_string($rel) && is_string($md5) && preg_match('/^[0-9a-f]{32}$/', $md5)
                && strpos($rel, '..') === false && $rel !== '' && $rel[0] !== '/') {
                $clean[$rel] = $md5;
            }
        }
        if (!$clean) { return ['sums' => null, 'error' => 'the checksum answer was not usable']; }
        @file_put_contents($f, json_encode($clean));
        return ['sums' => $clean, 'error' => ''];
    }

    /**
     * The official zip for this version and locale, from the cache or
     * downloaded. Each file taken from it is checked against the API's
     * checksum before it is written anywhere (R3.3), so the zip itself needs
     * no other proof.
     *
     * @return array{path:?string,error:string}
     */
    public static function zip(string $version, string $locale): array
    {
        $name = 'wordpress-' . $version . ($locale === 'en_US' ? '' : '-' . $locale) . '.zip';
        $f = self::cacheDir() . '/' . $name;
        if (is_file($f) && filesize($f) > 0) { @touch($f); return ['path' => $f, 'error' => '']; }
        $free = @disk_free_space(self::cacheDir());
        if ($free !== false && $free < (int) (getenv('SG_CORE_MIN_FREE') ?: self::ZIP_MIN_FREE)) {
            return ['path' => null, 'error' => 'not downloaded: less than 5 GB free where the zip cache is'];
        }
        $url = self::dlBase() . '/release/' . ($locale === 'en_US' ? '' : $locale . '/') . 'wordpress-' . $version . '.zip';
        $r = self::fetch($url);
        if ($r['body'] === null || substr((string) $r['body'], 0, 2) !== 'PK') {
            return ['path' => null, 'error' => 'the official zip could not be downloaded' . ($r['error'] !== '' ? ': ' . $r['error'] : ' (not a zip)')];
        }
        $tmp = $f . '.part';
        if (@file_put_contents($tmp, $r['body']) === false || !@rename($tmp, $f)) {
            @unlink($tmp);
            return ['path' => null, 'error' => 'the zip could not be cached'];
        }
        self::evictZips();
        return ['path' => $f, 'error' => ''];
    }

    /** Keep the zip cache under 1 GB, least recently used first. */
    private static function evictZips(): void
    {
        $z = [];
        foreach ((array) glob(self::cacheDir() . '/*.zip') as $f) { $z[(string) $f] = [(int) @filemtime((string) $f), (int) @filesize((string) $f)]; }
        $total = array_sum(array_column($z, 1));
        uasort($z, function ($a, $b) { return $a[0] <=> $b[0]; });
        foreach ($z as $f => $m) {
            if ($total <= self::ZIP_CACHE_MAX) { break; }
            @unlink($f);
            $total -= $m[1];
        }
    }

    /** Bytes of one file from the zip, or null. */
    private static function fromZip(string $zip, string $rel): ?string
    {
        if (!class_exists('ZipArchive')) {
            $out = @shell_exec('unzip -p ' . escapeshellarg($zip) . ' ' . escapeshellarg('wordpress/' . $rel) . ' 2>/dev/null');
            return is_string($out) ? $out : null;
        }
        $za = new ZipArchive();
        if ($za->open($zip) !== true) { return null; }
        $b = $za->getFromName('wordpress/' . $rel);
        $za->close();
        return $b === false ? null : $b;
    }

    // ── One install ─────────────────────────────────────────────────────────

    /**
     * ['version' => ..., 'locale' => ...] or ['error' => ...]. From
     * wp-includes/version.php, read as text, never included.
     */
    public static function versionOf(string $root): array
    {
        $c = @file_get_contents($root . '/wp-includes/version.php', false, null, 0, 65536);
        if ($c === false) { return ['error' => 'wp-includes/version.php could not be read']; }
        if (!preg_match('/\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/', $c, $m)) {
            return ['error' => 'no $wp_version in wp-includes/version.php'];
        }
        $v = $m[1];
        if (!preg_match('/^\d+\.\d+(?:\.\d+)?$/', $v)) {
            return ['error' => 'version ' . $v . ' is a pre-release or not a release number', 'version' => $v];
        }
        $l = preg_match('/\$wp_local_package\s*=\s*[\'"]([A-Za-z_]{2,12})[\'"]/', $c, $lm) ? $lm[1] : 'en_US';
        return ['version' => $v, 'locale' => $l];
    }

    /** Why this install is mid-update, or null (R3.6). */
    public static function updating(string $root, ?int $now = null): ?string
    {
        $now = $now ?? time();
        if (file_exists($root . '/.maintenance')) { return '.maintenance is present'; }
        $vt = @filemtime($root . '/wp-includes/version.php');
        if ($vt !== false && $now - $vt < self::UPDATE_WINDOW) { return 'wp-includes/version.php changed in the last 30 minutes'; }
        $up = $root . '/wp-content/upgrade';
        if (is_dir($up)) {
            $n = 0;
            foreach ((array) @scandir($up) as $e) {
                if ($e === '.' || $e === '..' || !is_string($e)) { continue; }
                if (++$n > 500) { break; }
                $t = @filemtime($up . '/' . $e);
                if ($t !== false && $now - $t < self::UPDATE_WINDOW) { return 'wp-content/upgrade/ has an entry from the last 30 minutes'; }
            }
        }
        return null;
    }

    /** In-scope core path (R3.2): never wp-content/, never wp-config.php. */
    public static function inScope(string $rel): bool
    {
        return $rel !== '' && strpos($rel, 'wp-content/') !== 0 && $rel !== 'wp-config.php'
            && strpos($rel, '..') === false;
    }

    /**
     * Verify one install and repair what may be repaired.
     *
     * @param string[]|null $only relative paths to look at (the monitor's
     *        targeted check), or null for the whole install
     * @return array{state:string,detail:string,modified:array,missing:array,extra_php:array,extra_other:array,restored:int,quarantined:int,perms:int}
     */
    public static function checkInstall(string $root, ?array $only = null, ?int $now = null): array
    {
        $now = $now ?? time();
        $root = rtrim($root, '/');
        $out = ['state' => '', 'detail' => '', 'modified' => [], 'missing' => [], 'extra_php' => [],
                'extra_other' => [], 'restored' => 0, 'quarantined' => 0, 'perms' => 0,
                'version' => '', 'locale' => ''];
        $done = function (string $state, string $detail) use (&$out, $root, $now) {
            $out['state'] = $state;
            $out['detail'] = $detail;
            Database::query('INSERT OR REPLACE INTO core_verify(install_path,version,locale,checked_at,state,detail) VALUES(?,?,?,?,?,?)',
                            [$root, $out['version'], $out['locale'], $now, $state, mb_substr($detail, 0, 2000)]);
            return $out;
        };

        if (!is_file($root . '/wp-load.php') || !is_dir($root . '/wp-includes')) {
            return $done('not_verified', 'not a WordPress install any more');
        }
        $v = self::versionOf($root);
        $out['version'] = (string) ($v['version'] ?? '');
        if (isset($v['error'])) { return $done('not_verified', 'not verified: ' . $v['error']); }
        $out['locale'] = $v['locale'];
        if (($u = self::updating($root, $now)) !== null) { return $done('skipped', 'skipped: update in progress (' . $u . ')'); }

        $cs = self::checksums($v['version'], $v['locale']);
        if ($cs['sums'] === null) { return $done('not_verified', 'not verified: ' . $cs['error']); }
        $sums = array_filter($cs['sums'], [self::class, 'inScope'], ARRAY_FILTER_USE_KEY);
        $want = $only === null ? $sums : array_intersect_key($sums, array_flip($only));

        // File cache: (size, mtime, ctime, inode) unchanged since a verify
        // that passed means it is not hashed again. ctime cannot be set from
        // user space, so a reset mtime does not fool it.
        $cacheFile = self::cacheDir() . '/state-' . sha1($root) . '.json';
        $cache = json_decode((string) @file_get_contents($cacheFile), true);
        $cache = is_array($cache) && ($cache['v'] ?? '') === $v['version'] . '/' . $v['locale'] ? $cache : ['v' => $v['version'] . '/' . $v['locale'], 'f' => []];

        $lockedFiles = [];
        foreach ($want as $rel => $md5) {
            $p = $root . '/' . $rel;
            $st = @lstat($p);
            if (!is_array($st)) { $out['missing'][] = $rel; continue; }
            if (($st['mode'] & 0170000) !== 0100000) { $out['modified'][] = $rel; continue; }   // a link or dir where a file belongs
            if (($st['mode'] & 0777) === 0444) { $lockedFiles[] = $rel; }
            $key = $st['size'] . ':' . $st['mtime'] . ':' . $st['ctime'] . ':' . $st['ino'];
            if (($cache['f'][$rel] ?? null) === $key) { continue; }
            $h = @md5_file($p);
            if ($h === false) { $out['modified'][] = $rel; continue; }
            if ($h !== $md5) { $out['modified'][] = $rel; continue; }
            $cache['f'][$rel] = $key;
        }

        // Extra files in wp-admin/ and wp-includes/ (R3.5): .php are
        // quarantined, anything else only reported (Directory Privacy writes
        // wp-admin/.htaccess). Locked core directories are noted for R2.5.
        $lockedDirs = [];
        $walked = 0;
        foreach (['wp-admin', 'wp-includes'] as $top) {
            if ($only !== null) { break; }
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($root . '/' . $top, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::SELF_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD);
            foreach ($it as $fi) {
                if (++$walked > self::WALK_MAX) { break 2; }
                $p = str_replace('\\', '/', $fi->getPathname());
                $rel = substr($p, strlen($root) + 1);
                if ($fi->isLink()) { continue; }
                if ($fi->isDir()) {
                    if ((@fileperms($p) & 0777) === 0555) { $lockedDirs[] = $p; }
                    continue;
                }
                if (isset($sums[$rel])) { continue; }
                if (preg_match('/\.(?:php[0-9]?|phtml|phar)$/i', $rel)) { $out['extra_php'][] = $rel; }
                else { $out['extra_other'][] = $rel; }
            }
        }
        if ($only !== null) {
            foreach ($only as $rel) {
                if (!isset($sums[$rel]) && self::inScope($rel) && preg_match('#^wp-(?:admin|includes)/.+\.(?:php[0-9]?|phtml|phar)$#i', $rel)
                    && is_file($root . '/' . $rel) && !is_link($root . '/' . $rel)) {
                    $out['extra_php'][] = $rel;
                }
            }
        }
        foreach ([$root . '/wp-admin', $root . '/wp-includes'] as $d) {
            if (is_dir($d) && !is_link($d) && (@fileperms($d) & 0777) === 0555) { $lockedDirs[] = $d; }
        }

        $diff = count($out['modified']) + count($out['extra_php']);
        if ($diff > self::MAX_DIFF) {
            Logger::event('core_integrity', 'critical', '', $root,
                'WordPress core differs in ' . $diff . ' files; not restored automatically, likely a '
                . 'version or locale mismatch or an incomplete update');
            Prevent::record(['kind' => 'core_restore', 'path' => $root, 'rule' => 'core_too_many',
                             'action' => 'nothing restored', 'status' => 'skipped',
                             'detail' => 'core differs in ' . $diff . ' files (more than ' . self::MAX_DIFF . ')']);
            return $done('too_many', 'core differs in ' . $diff . ' files; nothing restored');
        }

        @file_put_contents($cacheFile, json_encode($cache));

        $on = Prevent::enabled();
        if ($on !== true) {
            $why = $on === null ? 'the auto_prevent setting could not be read' : 'Stop reinfection automatically is off';
            foreach ($out['modified'] as $rel) {
                Prevent::record(['kind' => 'core_restore', 'path' => $root . '/' . $rel, 'rule' => 'core_modified',
                                 'action' => 'left in place', 'status' => $on === null ? 'skipped' : 'report', 'detail' => $why]);
            }
            foreach ($out['extra_php'] as $rel) {
                Prevent::record(['kind' => 'core_extra', 'path' => $root . '/' . $rel, 'rule' => 'core_extra_php',
                                 'action' => 'left in place', 'status' => $on === null ? 'skipped' : 'report', 'detail' => $why]);
            }
            self::reportOthers($root, $out);
            return $done($diff ? 'differs' : 'verified', ($diff ? $diff . ' file(s) differ, left in place: ' : 'verified; ') . $why);
        }

        // R2.5: core directories at 0555 and core files at 0444 go back to
        // 0755/0644, recorded. Within the per-account daily cap.
        foreach ($lockedDirs as $d) { $out['perms'] += self::unlockMode($d, 0555, 0755); }
        foreach ($lockedFiles as $rel) {
            if (in_array($rel, $out['modified'], true)) { continue; }     // the restore sets its mode
            $out['perms'] += self::unlockMode($root . '/' . $rel, 0444, 0644);
        }

        $zip = null;
        foreach ($out['modified'] as $rel) {
            $p = $root . '/' . $rel;
            if ($zip === null) {
                $z = self::zip($v['version'], $v['locale']);
                if ($z['path'] === null) {
                    foreach ($out['modified'] as $r2) {
                        Prevent::record(['kind' => 'core_restore', 'path' => $root . '/' . $r2, 'rule' => 'core_modified',
                                         'action' => 'not restored', 'status' => 'failed', 'detail' => $z['error']]);
                    }
                    $out['detail'] = $z['error'];
                    break;
                }
                $zip = $z['path'];
            }
            $bytes = self::fromZip($zip, $rel);
            if ($bytes === null || md5($bytes) !== $sums[$rel]) {
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored',
                                 'status' => 'failed', 'detail' => 'the official copy did not match the checksum for this path; nothing was written']);
                continue;
            }
            if (($sp = Prevent::storeProblem()) !== null) {
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored',
                                 'status' => 'failed', 'detail' => $sp]);
                continue;
            }
            if (is_link($p) || (file_exists($p) && !is_file($p))) {
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored',
                                 'status' => 'report', 'detail' => 'a link or directory stands where a core file belongs; review it by hand']);
                continue;
            }
            $b = Prevent::backup($p, 'core', 'WordPress core file restored from the official ' . $v['version'] . ' (' . $v['locale'] . ') copy');
            if (!$b['ok']) {
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored',
                                 'status' => 'failed', 'detail' => $b['error'] ?? 'no backup']);
                continue;
            }
            Prevent::unlockParents($p, 'the core restore');
            if (!Prevent::atomicWrite($p, $bytes, 0644) || @md5_file($p) !== $sums[$rel]) {
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored',
                                 'status' => 'failed', 'detail' => 'the write failed or did not verify', 'threat_id' => $b['threat_id']]);
                continue;
            }
            $out['restored']++;
            Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified',
                             'action' => 'restored from WordPress ' . $v['version'] . ' (' . $v['locale'] . ')', 'status' => 'done',
                             'detail' => 'the previous content is kept as finding #' . $b['threat_id'],
                             'threat_id' => $b['threat_id'], 'new_hash' => hash('sha256', $bytes)]);
        }

        $sc = new Scanner();
        foreach ($out['extra_php'] as $rel) {
            $p = $root . '/' . $rel;
            if (is_link($p) || !is_file($p)) { continue; }
            $tid = ThreatStore::record([
                'scan_job_id' => null, 'file_path' => $p, 'threat_name' => 'SG.Prevent.core_extra_php',
                'threat_type' => 'backdoor', 'severity' => 'high', 'hash' => @hash_file('sha256', $p) ?: null,
                'size' => (int) @filesize($p), 'status' => 'active', 'cpanel_user' => Prevent::account($p),
                'detail' => 'A PHP file inside ' . explode('/', $rel)[0] . '/ that WordPress ' . $v['version'] . ' does not ship',
            ]);
            if ($tid === null) { continue; }      // an operator cleared these bytes
            if (($sp = Prevent::storeProblem()) !== null) {
                Prevent::record(['kind' => 'core_extra', 'path' => $p, 'rule' => 'core_extra_php', 'action' => 'left in place',
                                 'status' => 'failed', 'detail' => $sp, 'threat_id' => $tid]);
                continue;
            }
            Prevent::unlockParents($p, 'its quarantine');
            $r = $sc->quarantine($p, $tid, 'high');
            if (!empty($r['success'])) { $out['quarantined']++; }
            Prevent::record(['kind' => 'core_extra', 'path' => $p, 'rule' => 'core_extra_php',
                             'action' => !empty($r['success']) ? 'quarantined' : 'left in place',
                             'status' => !empty($r['success']) ? 'done' : 'failed',
                             'detail' => !empty($r['success']) ? 'extra PHP in WordPress core folders' : ($r['error'] ?? 'quarantine failed'),
                             'threat_id' => $tid]);
        }
        self::reportOthers($root, $out);
        $state = $diff === 0 ? 'verified' : 'repaired';
        return $done($state, $diff === 0 ? 'verified' : $out['restored'] . ' restored, ' . $out['quarantined'] . ' extra PHP quarantined'
            . ($out['missing'] ? ', ' . count($out['missing']) . ' missing (not recreated)' : ''));
    }

    /** Missing files and extra non-PHP files: reported, never touched. */
    private static function reportOthers(string $root, array $out): void
    {
        foreach (array_slice($out['missing'], 0, 50) as $rel) {
            Prevent::record(['kind' => 'core_missing', 'path' => $root . '/' . $rel, 'rule' => 'core_missing',
                             'action' => 'not recreated', 'status' => 'report',
                             'detail' => 'a core file is missing; more often an interrupted update than an attack']);
        }
        foreach (array_slice($out['extra_other'], 0, 50) as $rel) {
            Prevent::record(['kind' => 'core_extra', 'path' => $root . '/' . $rel, 'rule' => 'core_extra_other',
                             'action' => 'left in place', 'status' => 'report',
                             'detail' => 'a non-PHP file in core folders WordPress does not ship (cPanel Directory Privacy writes wp-admin/.htaccess)']);
        }
    }

    /** One recorded mode reset, inside the daily per-account cap. Returns 1 when done. */
    private static function unlockMode(string $p, int $from, int $to): int
    {
        if (is_link($p) || (@fileperms($p) & 0777) !== $from) { return 0; }
        $acct = Prevent::account($p);
        $today = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM prevent_actions WHERE kind='permission' AND status='done'
                                             AND cpanel_user=? AND at >= ?", [$acct, strtotime('today')])['c'] ?? 0);
        if ($today >= Prevent::PERM_CAP) { return 0; }
        $ok = @chmod($p, $to);
        Prevent::record(['kind' => 'permission', 'path' => $p, 'rule' => 'core_perms',
                         'action' => sprintf('mode %o -> %o', $from, $to), 'status' => $ok ? 'done' : 'failed',
                         'detail' => 'core ' . (is_dir($p) ? 'directory' : 'file') . ' locked read-only',
                         'old_mode' => $from, 'new_mode' => $to]);
        return $ok ? 1 : 0;
    }

    // ── Runs ────────────────────────────────────────────────────────────────

    /**
     * The daily run: every WordPress install in cms_installs, one at a time,
     * resuming after the last one a stopped run finished. Bounded by $budget.
     *
     * @return array{checked:int,stopped:bool,states:array<string,int>}
     */
    public static function run(int $budget = self::RUN_SECS): array
    {
        $lock = @fopen(self::cacheDir() . '/run.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { return ['checked' => 0, 'stopped' => false, 'states' => [], 'busy' => true]; }
        if (function_exists('proc_nice')) { @proc_nice(19); }
        $start = microtime(true);
        $cursor = (string) Database::setting('core_check_cursor', '');
        $rows = Database::fetchAll("SELECT install_path FROM cms_installs WHERE cms_type='wordpress' ORDER BY install_path");
        $paths = array_values(array_map(function ($r) { return rtrim((string) $r['install_path'], '/'); }, $rows));
        // Resume after the cursor, then wrap round to the ones before it.
        $i = 0;
        if ($cursor !== '') { while ($i < count($paths) && strcmp($paths[$i], $cursor) <= 0) { $i++; } }
        $order = array_merge(array_slice($paths, $i), array_slice($paths, 0, $i));
        $out = ['checked' => 0, 'stopped' => false, 'states' => []];
        foreach ($order as $root) {
            if (microtime(true) - $start >= $budget) { $out['stopped'] = true; break; }
            try {
                $r = self::checkInstall($root);
                // R4.4: the daily run also reads wp-config.php.
                $cfg = WpConfigRepair::locate($root);
                if ($cfg !== null) { WpConfigRepair::check($cfg); }
            } catch (\Throwable $e) {
                $r = ['state' => 'not_verified'];
                Logger::error('Core check failed for ' . $root . ': ' . $e->getMessage());
            }
            $out['checked']++;
            $out['states'][$r['state']] = ($out['states'][$r['state']] ?? 0) + 1;
            Database::setSetting('core_check_cursor', $root);
        }
        if (!$out['stopped']) { Database::setSetting('core_check_cursor', ''); }
        Database::setSetting('core_check_progress', json_encode(['at' => time(), 'checked' => $out['checked'],
            'total' => count($paths), 'stopped' => $out['stopped']]));
        flock($lock, LOCK_UN);
        return $out;
    }

    /**
     * Installs the monitor saw written to and that have been quiet for 15
     * minutes: a targeted check of the changed files (R3.9). One still
     * updating stays queued.
     */
    public static function runDue(int $quiet = 900): array
    {
        $out = ['checked' => 0, 'requeued' => 0];
        $rows = Database::fetchAll('SELECT install_path, last_write, paths FROM core_queue WHERE last_write <= ? ORDER BY last_write LIMIT 50',
                                   [time() - $quiet]);
        foreach ($rows as $row) {
            $root = (string) $row['install_path'];
            if (self::updating($root) !== null) {
                Database::query('UPDATE core_queue SET last_write=? WHERE install_path=?', [time(), $root]);
                $out['requeued']++;
                continue;
            }
            $rels = json_decode((string) $row['paths'], true);
            Database::query('DELETE FROM core_queue WHERE install_path=?', [$root]);
            try { self::checkInstall($root, is_array($rels) ? array_values(array_filter($rels, 'is_string')) : null); }
            catch (\Throwable $e) { Logger::error('Targeted core check failed for ' . $root . ': ' . $e->getMessage()); }
            $out['checked']++;
        }
        return $out;
    }
}
