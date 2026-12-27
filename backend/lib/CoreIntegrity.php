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
 *  - touch a file that is WordPress's own of ANOTHER release (SERV-84): an
 *    update replaces version.php late, and undoing its first file made one
 *    site start over every 12 hours. It is reported when the update has had an
 *    hour. What is official in no release is repaired, update or not, so that
 *    nobody can switch repair off with an upgrade folder of his own;
 *  - restore anything in an install where more than 50 files are official
 *    nowhere (a version or locale mismatch is likelier than 50 changed files);
 *  - fall back to en_US checksums for another locale;
 *  - repair what it could not look up, unless a malware rule knows the file;
 *  - write bytes that do not hash to the API's checksum for that path.
 *
 * Every restore takes a backup first (Prevent::backup) and is one
 * prevent_actions row with an undo.
 */

declare(strict_types=1);

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/PathGuard.php';
require_once __DIR__ . '/AccountFiles.php';
require_once __DIR__ . '/UserReport.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/ThreatStore.php';
require_once __DIR__ . '/WpConfigRepair.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/CoreReleases.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/CoreRewriter.php';
require_once __DIR__ . '/LearnedSignatures.php';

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
    /** A version.php or package folder this fresh is a sign of an update. */
    public const UPDATE_WINDOW = 1800;
    /** An update gets this long from its first sign before it is reported as unfinished. */
    public const UPDATE_WAIT = 3600;
    /** A changed file must hold the same bytes this long before it is repaired. */
    public const SETTLE = 60;
    /** Seconds from the first write the monitor saw to the check of it. */
    public const DUE_AFTER = 300;
    private const DAY = 86400;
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
    public static function apiBase(): string { return rtrim(getenv('SG_WPORG_API') ?: 'https://api.wordpress.org', '/'); }
    private static function dlBase(): string  { return rtrim(getenv('SG_WPORG_DL')  ?: 'https://downloads.wordpress.org', '/'); }

    /**
     * GET a URL within the request budget. Null and a reason on any failure:
     * TLS failure, timeout, a non-200, or the daily budget spent.
     *
     * @return array{body:?string,error:string}
     */
    /**
     * Count one request against a daily wordpress.org budget and keep to one
     * a second. '' when the request may go; the reason when it may not. One
     * place, so the outdated plugin check (WPComponents, SERV-123) spends the
     * same counter as everything else rather than keeping its own.
     */
    public static function spend(string $budget = 'core_http', int $perDay = self::REQ_PER_DAY): string
    {
        $day = date('Y-m-d');
        $cnt = Database::setting($budget . '_day', '') === $day ? (int) Database::setting($budget . '_count', '0') : 0;
        if ($cnt >= $perDay) {
            return 'the daily budget of ' . $perDay . ' wordpress.org requests is spent';
        }
        $wait = 1.0 - (microtime(true) - self::$lastReq);
        if ($wait > 0) { usleep((int) ($wait * 1e6)); }
        self::$lastReq = microtime(true);
        Database::setSetting($budget . '_day', $day);
        Database::setSetting($budget . '_count', (string) ($cnt + 1));
        return '';
    }

    public static function fetch(string $url, string $budget = 'core_http', int $perDay = self::REQ_PER_DAY): array
    {
        // $budget names a separate daily counter, so plugin checksum lookups
        // (OfficialChecksums) cannot spend the core check's 200 requests.
        $spent = self::spend($budget, $perDay);
        if ($spent !== '') { return ['body' => null, 'error' => $spent]; }

        if (strpos($url, 'file://') === 0) {
            // Tests only: SG_WPORG_* pointing at a local fixture directory.
            $p = substr($url, 7);
            if (substr($p, -1) === '/') { $p .= 'index.json'; }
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

    /** Is this list in the cache, so that asking for it makes no request? */
    public static function haveChecksums(string $version, string $locale): bool
    {
        $f = self::cacheDir() . '/checksums-' . $version . '-' . $locale . '.json';
        return is_file($f) && time() - (int) @filemtime($f) < self::CHECKSUM_TTL;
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
        $had = is_file($f) ? json_decode((string) @file_get_contents($f), true) : null;
        if (is_array($had) && $had && self::haveChecksums($version, $locale)) { return ['sums' => $had, 'error' => '']; }
        $r = self::fetch(self::apiBase() . '/core/checksums/1.0/?version=' . rawurlencode($version)
                         . '&locale=' . rawurlencode($locale));
        if ($r['body'] === null) {
            // What a release contains never changes: an old list is still right.
            if (is_array($had) && $had) { return ['sums' => $had, 'error' => '']; }
            return ['sums' => null, 'error' => 'checksums unavailable: ' . $r['error']];
        }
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
        $c = AccountRead::contents($root . '/wp-includes/version.php', 65536);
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

    /**
     * Signs that WordPress is being updated here. They only delay the report
     * of a half-finished update; none of them stops a repair.
     *
     * @return array{fresh:bool,say:string[],packages:string[]} fresh: one is
     *         new; say: leftovers worth naming; packages: releases unpacked here
     */
    public static function signs(string $root, int $now): array
    {
        $out = ['fresh' => false, 'say' => [], 'packages' => []];
        $m = @lstat($root . '/.maintenance');
        if (is_array($m)) {
            $out['fresh'] = $now - $m['ctime'] < self::UPDATE_WINDOW;
            $out['say'][] = '.maintenance (WordPress shows a maintenance page because of it)';
        }
        $v = @lstat($root . '/wp-includes/version.php');
        if (is_array($v) && $now - max($v['mtime'], $v['ctime']) < self::UPDATE_WINDOW) { $out['fresh'] = true; }
        $up = $root . '/wp-content/upgrade';
        if (!is_dir($up) || is_link($up) || !($h = @opendir($up))) { return $out; }
        $found = [];
        for ($n = 0; $n < 500 && ($e = readdir($h)) !== false; $n++) {
            $d = $up . '/' . $e . '/wordpress';
            if ($e === '.' || $e === '..' || is_link($up . '/' . $e) || !is_dir($d) || is_link($d)) { continue; }
            $t = (int) ((@lstat($up . '/' . $e) ?: [])['ctime'] ?? 0);
            if ($now - $t < self::UPDATE_WINDOW) { $out['fresh'] = true; }
            $found[$e] = $t;
        }
        closedir($h);
        arsort($found);
        foreach (array_slice($found, 0, CoreReleases::MAX_PACKAGES, true) as $e => $t) {
            $out['say'][] = 'wp-content/upgrade/' . $e;
            $pv = (string) (self::versionOf($up . '/' . $e . '/wordpress')['version'] ?? '');
            if (preg_match('/^\d+\.\d+(?:\.\d+)?$/', $pv)) { $out['packages'][] = $pv; }
        }
        return $out;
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
                'extra_other' => [], 'mixed' => [], 'unchecked' => [], 'waiting' => [], 'looping' => [], 'restored' => 0, 'quarantined' => 0, 'perms' => 0,
                'version' => '', 'locale' => ''];
        $linked = [];                    // a folder that is a link => true
        $done = function (string $state, string $detail) use (&$out, &$linked, $root, $now) {
            if ($linked) {
                $say = 'not checked: ' . implode(', ', array_keys($linked)) . ' (a link to another place)';
                if ($state === 'verified') { $state = 'not_verified'; $detail = $say; }
                elseif ($state !== 'not_verified') { $detail .= '; ' . $say; }
                $was = (string) (Database::fetchOne('SELECT detail FROM core_verify WHERE install_path=?', [$root])['detail'] ?? '');
                foreach (array_keys($linked) as $l) {
                    if (strpos($was, (string) $l) !== false) { continue; }      // said before
                    Prevent::record(['kind' => 'core_unverified', 'path' => $l[0] === '/' ? $l : $root . '/' . $l, 'rule' => 'core_link',
                                     'action' => 'left in place', 'status' => 'report',
                                     'detail' => 'a link where a folder of WordPress belongs. What is behind it is not checked or changed; review it by hand']);
                }
            }
            $out['state'] = $state;
            $out['detail'] = $detail;
            Database::query('INSERT OR REPLACE INTO core_verify(install_path,version,locale,checked_at,state,detail) VALUES(?,?,?,?,?,?)',
                            [$root, $out['version'], $out['locale'], $now, $state, mb_substr($detail, 0, 2000)]);
            return $out;
        };
        $via = function (string $rel) use ($root, &$linked): bool {
            $l = self::linkOnTheWay($root, $rel);
            if ($l !== '') { $linked[$l] = true; }
            return $l !== '';
        };

        if (!is_file($root . '/wp-load.php') || !is_dir($root . '/wp-includes')) {
            return $done('not_verified', 'not a WordPress install any more');
        }
        // Never through a link: it can lead into another account's site, and
        // this runs as root. Nothing there is read, judged or changed.
        if ($via('wp-includes/version.php') || $via('wp-admin/index.php')) {
            return $done('not_verified', 'not verified: ' . implode(', ', array_keys($linked)) . ' is a link to another place');
        }
        $v = self::versionOf($root);
        $out['version'] = (string) ($v['version'] ?? '');
        if (isset($v['error'])) {
            // Without a release there is nothing to compare with. An attacker who
            // edits one line of version.php switched the whole check off, silently.
            $say = 'not verified: ' . $v['error'];
            $was = Database::fetchOne('SELECT detail FROM core_verify WHERE install_path=?', [$root]);
            if (($was['detail'] ?? '') !== $say) {
                Prevent::record(['kind' => 'core_unverified', 'path' => $root . '/wp-includes/version.php', 'rule' => 'core_version',
                                 'action' => 'core files not checked', 'status' => 'report',
                                 'detail' => $v['error'] . '. WordPress\'s own files are not checked or repaired in this site until '
                                           . 'version.php names a real release. If you do not run a beta, look at that file']);
            }
            return $done('not_verified', $say);
        }
        $out['locale'] = $v['locale'];
        $cs = self::checksums($v['version'], $v['locale']);
        // wordpress.org did not answer: our own list of that release will do.
        // In another language it can recognise files, but condemn none.
        $ours = $cs['sums'] === null && strpos($cs['error'], 'checksums unavailable') === 0;
        if ($ours) { $cs['sums'] = CoreReleaseData::sums($v['version']); }
        if ($cs['sums'] === null) { return $done('not_verified', 'not verified: ' . $cs['error']); }
        $signs = self::signs($root, $now);
        $look = new CoreReleases($v['version'], $v['locale'], $signs['packages'], $cs['sums']);
        $look->failed = $ours && $v['locale'] !== 'en_US';
        $sums = array_filter($cs['sums'], [self::class, 'inScope'], ARRAY_FILTER_USE_KEY);
        $want = $only === null ? $sums : array_intersect_key($sums, array_flip($only));

        // File cache: (size, mtime, ctime, inode) unchanged since a verify
        // that passed means it is not hashed again. ctime cannot be set from
        // user space, so a reset mtime does not fool it.
        $cacheFile = self::cacheDir() . '/state-' . sha1($root) . '.json';
        $cache = json_decode((string) @file_get_contents($cacheFile), true);
        $cache = is_array($cache) && ($cache['v'] ?? '') === $v['version'] . '/' . $v['locale'] ? $cache : ['v' => $v['version'] . '/' . $v['locale'], 'f' => []];

        $lockedFiles = [];
        $hash = [];              // rel => md5 of a file that is not the installed release's
        $through = [];                  // folder => is a link on the way to it?
        foreach ($want as $rel => $md5) {
            $p = $root . '/' . $rel;
            $dir = dirname($rel);
            if ($through[$dir] = $through[$dir] ?? $via($rel)) { continue; }
            $st = @lstat($p);
            if (!is_array($st)) { $out['missing'][] = $rel; continue; }
            if (($st['mode'] & 0170000) !== 0100000) { $out['modified'][] = $rel; continue; }   // a link or dir where a file belongs
            if (($st['mode'] & 0777) === 0444) { $lockedFiles[] = $rel; }
            $key = $st['size'] . ':' . $st['mtime'] . ':' . $st['ctime'] . ':' . $st['ino'];
            if (($cache['f'][$rel] ?? null) === $key) { continue; }
            $h = AccountRead::md5($p);
            if ($h === false) { $out['modified'][] = $rel; continue; }
            if ($h !== $md5) { $out['modified'][] = $rel; $hash[$rel] = $h; continue; }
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
                    && is_file($root . '/' . $rel) && !is_link($root . '/' . $rel) && !$via($rel)) {
                    $out['extra_php'][] = $rel;
                }
            }
        }
        foreach ([$root . '/wp-admin', $root . '/wp-includes'] as $d) {
            if (is_dir($d) && !is_link($d) && (@fileperms($d) & 0777) === 0555) { $lockedDirs[] = $d; }
        }

        // Whose files are these? (SERV-84) First what our own list knows, then
        // what has to be asked, so that the answers of the first help there.
        foreach ($out['extra_php'] as $rel) {
            $h = is_link($root . '/' . $rel) ? false : AccountRead::md5($root . '/' . $rel);
            if ($h !== false) { $hash[$rel] = $h; }
        }
        $by = []; $unsure = [];
        foreach ($hash as $rel => $h) { if ($w = CoreReleaseData::of((string) $rel, $h)) { $by[$rel] = $w; } }
        $seen = array_keys(self::tally($by));
        foreach ($hash as $rel => $h) {
            if (isset($by[$rel])) { continue; }
            if ($w = $look->find((string) $rel, $root . '/' . $rel, $h, $seen)) { $by[$rel] = $w; } else { $unsure[] = $rel; }
        }
        $own = array_intersect_key($by, $sums);       // another release's file where this one has its own
        $out['modified']  = array_values(array_diff($out['modified'], array_keys($by)));
        $out['extra_php'] = array_values(array_diff($out['extra_php'], array_keys($by)));
        $out['mixed'] = array_keys($by);
        // Not found, and not everybody could be asked: no verdict, unless a
        // malware rule knows the file.
        if ($look->failed) {
            foreach ($unsure as $rel) {
                if (!self::knownBad($root . '/' . $rel)) { $out['unchecked'][] = $rel; }
            }
            $out['modified']  = array_values(array_diff($out['modified'], $out['unchecked']));
            $out['extra_php'] = array_values(array_diff($out['extra_php'], $out['unchecked']));
        }
        $n = 0;
        $out['extra_other'] = array_values(array_filter($out['extra_other'], function ($rel) use ($root, &$n) {
            return ++$n > 500 || !CoreReleaseData::of($rel, (string) AccountRead::md5($root . '/' . $rel));
        }));
        $wait = self::waiting($root, $own, $signs, $now);
        // Time to say it: look at every file first, not only the ones written to.
        if ($only !== null && $own && !$wait) { return self::checkInstall($root, null, $now); }
        self::forget($root, $only, array_merge($out['modified'], $out['extra_php'], $out['unchecked']));

        $diff = count($out['modified']) + count($out['extra_php']);
        if ($diff > self::MAX_DIFF) {
            Logger::event('core_integrity', 'critical', '', $root,
                'WordPress core differs in ' . $diff . ' files that belong to no release; not restored automatically, '
                . 'likely a version or locale mismatch');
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
            foreach ($out['unchecked'] as $rel) {
                Prevent::record(['kind' => 'core_restore', 'path' => $root . '/' . $rel, 'rule' => 'core_unchecked',
                                 'action' => 'left in place', 'status' => 'report', 'detail' => 'could not be checked: wordpress.org did not answer. ' . $why]);
            }
            foreach ($out['extra_php'] as $rel) {
                Prevent::record(['kind' => 'core_extra', 'path' => $root . '/' . $rel, 'rule' => 'core_extra_php',
                                 'action' => 'left in place', 'status' => $on === null ? 'skipped' : 'report', 'detail' => $why]);
            }
            self::reportOthers($root, $out, $wait);
            if ($own && !$wait) { self::reportMixed($root, $v['version'], $sums, $own, $out, $signs, $now); }
            $diff += count($out['unchecked']);
            return $done($diff || $own ? 'differs' : 'verified', ($diff || $own ? ($diff + count($own)) . ' file(s) differ, left in place: ' : 'verified; ') . $why);
        }

        // R2.5: core directories at 0555 and core files at 0444 go back to
        // 0755/0644, recorded. Within the per-account daily cap.
        foreach ($lockedDirs as $d) { $out['perms'] += self::unlockMode($d, 0555, 0755); }
        foreach ($lockedFiles as $rel) {
            if (in_array($rel, $out['modified'], true)) { continue; }     // the restore sets its mode
            $out['perms'] += self::unlockMode($root . '/' . $rel, 0444, 0644);
        }

        foreach ($out['unchecked'] as $rel) {
            if (self::hold($root, $rel, $hash[$rel], $now)) {
                Prevent::record(['kind' => 'core_restore', 'path' => $root . '/' . $rel, 'rule' => 'core_unchecked', 'action' => 'left in place',
                                 'status' => 'report', 'detail' => 'could not be checked: wordpress.org did not answer. It differs from WordPress '
                                 . $v['version'] . ' and may belong to a newer release; it is looked up again every hour']);
            }
        }
        $fail = function (string $rel, string $why, string $status = 'failed', ?int $tid = null) use ($root, $hash, $now) {
            // Tried again every hour; said once a day.
            if (!self::hold($root, $rel, $hash[$rel] ?? '', $now)) { return; }
            Prevent::record(['kind' => 'core_restore', 'path' => $root . '/' . $rel, 'rule' => 'core_modified', 'action' => 'not restored',
                             'status' => $status, 'detail' => $why, 'threat_id' => $tid]);
        };
        foreach ($out['modified'] as $rel) {
            $p = $root . '/' . $rel;
            if ($via($rel) || is_link($p) || (file_exists($p) && !is_file($p))) {
                $fail($rel, 'a link or directory stands where a core file belongs; review it by hand', 'report');
                continue;
            }
            if (!self::settled($root, $rel, $hash[$rel] ?? '', $now)) { $out['waiting'][] = $rel; continue; }
            // From the release the rest of its folder is.
            [$from, $md5] = self::source($root, $rel, $v['version'], $look);
            $z = self::zip($from, $v['locale']);
            if ($z['path'] === null) { $fail($rel, $z['error']); $out['detail'] = $z['error']; continue; }
            $bytes = self::fromZip($z['path'], $rel);
            if ($bytes === null || md5($bytes) !== $md5) {
                $fail($rel, 'the official copy did not match the checksum for this path; nothing was written');
                continue;
            }
            if (($sp = Prevent::storeProblem()) !== null) { $fail($rel, $sp); continue; }
            // SERV-63: a file put back again and again is being rewritten by
            // something still running. Repairing it every 16 minutes (94 and
            // 62 times on two prod sites) only hid that.
            if (($loop = self::rewriteLoop($p, $now)) !== null) {
                $out['looping'][] = $rel;
                Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_rewrite_loop', 'action' => 'left in place',
                                 'status' => 'failed', 'detail' => $loop]);
                continue;
            }
            $b = Prevent::backup($p, 'core', 'WordPress core file restored from the official ' . $from . ' (' . $v['locale'] . ') copy');
            if (!$b['ok']) { $fail($rel, $b['error'] ?? 'no backup'); continue; }
            // As it is now, not as it was when it was judged: the update may
            // have replaced it in between. It is judged again in a minute.
            clearstatcache(true, $p);
            $is = (string) AccountRead::md5($p);
            if ($is !== ($hash[$rel] ?? '')) { $out['waiting'][] = $rel; self::again($root, $rel, $is, $now); continue; }
            $bad = self::write($root, $rel, $bytes, (string) $b['hash']);
            if ($bad !== '' || AccountRead::md5($p) !== $md5) {
                $fail($rel, $bad !== '' ? $bad : 'the write did not verify', 'failed', (int) $b['threat_id']);
                continue;
            }
            $out['restored']++;
            self::forget($root, [$rel], []);
            Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified',
                             'action' => 'restored from WordPress ' . $from . ' (' . $v['locale'] . ')', 'status' => 'done',
                             'detail' => 'the previous content is kept as finding #' . $b['threat_id'],
                             'threat_id' => $b['threat_id'], 'new_hash' => hash('sha256', $bytes)]);
        }

        $sc = new Scanner();
        foreach ($out['extra_php'] as $rel) {
            $p = $root . '/' . $rel;
            if (is_link($p) || !is_file($p) || $via($rel)) { continue; }
            if (!self::settled($root, $rel, $hash[$rel] ?? '', $now)) { $out['waiting'][] = $rel; continue; }
            $is = (string) AccountRead::md5($p);
            if ($is !== ($hash[$rel] ?? '')) { $out['waiting'][] = $rel; self::again($root, $rel, $is, $now); continue; }
            $tid = ThreatStore::record([
                'scan_job_id' => null, 'file_path' => $p, 'threat_name' => 'SG.Prevent.core_extra_php',
                'threat_type' => 'backdoor', 'severity' => 'high', 'hash' => AccountRead::sha256($p) ?: null,
                'size' => (int) @filesize($p), 'status' => 'active', 'cpanel_user' => Prevent::account($p),
                'detail' => 'A PHP file inside ' . explode('/', $rel)[0] . '/ that WordPress ' . $v['version'] . ' does not ship',
            ]);
            self::forget($root, [$rel], []);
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
        self::reportOthers($root, $out, $wait);
        $say = $diff === 0 ? 'verified' : $out['restored'] . ' restored, ' . $out['quarantined'] . ' extra PHP quarantined'
            . ($out['waiting'] ? ', ' . count($out['waiting']) . ' still changing, checked again in a minute' : '')
            . ($out['looping'] ? ', ' . count($out['looping']) . ' rewritten after every repair, NOT repaired again (see alerts)' : '')
            . ($out['missing'] ? ', ' . count($out['missing']) . ' missing (not recreated)' : '');
        $and = $diff ? '; ' . $say : '';
        if ($own && !$wait) {
            return $done('mixed', self::reportMixed($root, $v['version'], $sums, $own, $out, $signs, $now) . $and);
        }
        if ($out['looping']) {
            // Never "repaired": the next minute it is infected again.
            return $done('not_verified', 'not clean: ' . count($out['looping']) . ' file(s) rewritten after every repair' . $and);
        }
        if ($out['unchecked']) {
            return $done('not_verified', 'not verified: ' . count($out['unchecked'])
                         . ' file(s) could not be checked, wordpress.org did not answer' . $and);
        }
        if ($own) { return $done('skipped', 'skipped: update in progress, ' . count($own) . ' file(s) of another release so far' . $and); }
        // One complete release: the next update gets an hour of its own.
        if ($only === null && $diff === 0 && !$out['missing'] && !$signs['fresh']) {
            Database::query('DELETE FROM core_update WHERE install_path=?', [$root]);
        }
        return $done($diff === 0 ? 'verified' : 'repaired', $say);
    }

    /** Releases by how many of these files each ships, most first; the newer one on a tie. */
    private static function tally(array $by): array
    {
        $n = [];
        foreach ($by as $vs) { foreach ($vs as $one) { $n[$one] = ($n[$one] ?? 0) + 1; } }
        uksort($n, function ($a, $b) use ($n) { return $n[$b] <=> $n[$a] ?: version_compare((string) $b, (string) $a); });
        return $n;
    }

    /**
     * Put WordPress's own copy of one file back, now, because a rule named
     * what stands there and the site cannot do without it. The same official
     * zip, checksum and backup as the check above. The finding's number of the
     * backup and the release, or an error; then it is tried again when due.
     *
     * $sha256 '' is for a file that is gone, asked for by an operator in the
     * panel (CoreFiles). Nothing recreates a missing file by itself.
     *
     * @return array{release:string,backup:?int,error:string}
     */
    public static function putBack(string $root, string $rel, string $sha256): array
    {
        $v = self::versionOf($root);
        $no = function (string $why) use ($v): array { return ['release' => (string) ($v['version'] ?? ''), 'backup' => null, 'error' => $why]; };
        $p = $root . '/' . $rel;
        if (isset($v['error'])) { return $no($v['error']); }
        $l = self::linkOnTheWay($root, $rel);
        if ($l !== '') { return $no($l . ' is a link to another place'); }
        $gone = $sha256 === '' && !is_link($p) && !file_exists($p);
        if (!$gone && (is_link($p) || !is_file($p))) { return $no('not a regular file'); }
        $late = function (string $why) use ($no, $root, $rel, $p, $gone): array {
            if ($gone) { return $no($why); }
            self::again($root, $rel, (string) AccountRead::md5($p), time());
            return $no($why);
        };
        $cs = self::checksums($v['version'], $v['locale']);
        if ($cs['sums'] === null) { return $late($cs['error']); }
        [$from, $md5] = self::source($root, $rel, $v['version'], new CoreReleases($v['version'], $v['locale'], [], $cs['sums']));
        if ($md5 === '') { return $no('WordPress ' . $v['version'] . ' has no such file'); }
        $z = self::zip($from, $v['locale']);
        if ($z['path'] === null) { return $late($z['error']); }
        $bytes = self::fromZip($z['path'], $rel);
        if ($bytes === null || md5($bytes) !== $md5) { return $no('the official copy did not match its checksum'); }
        if ($gone) {
            clearstatcache(true, $p);
            if (is_link($p) || file_exists($p)) { return $no('a file has appeared there in the meantime'); }
            $bad = self::write($root, $rel, $bytes, '');
            if ($bad !== '' || AccountRead::md5($p) !== $md5) { return $no($bad !== '' ? $bad : 'the write did not verify'); }
            self::forget($root, [$rel], []);
            Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_missing',
                             'action' => 'put back from WordPress ' . $from . ' (' . $v['locale'] . ')', 'status' => 'done',
                             'detail' => 'the file was missing; put back from the panel', 'new_hash' => hash('sha256', $bytes)]);
            return ['release' => $from, 'backup' => null, 'error' => ''];
        }
        if (($sp = Prevent::storeProblem()) !== null) { return $no($sp); }
        $b = Prevent::backup($p, 'core', 'WordPress core file restored from the official ' . $from . ' (' . $v['locale'] . ') copy');
        if (!$b['ok']) { return $no($b['error'] ?? 'no backup'); }
        clearstatcache(true, $p);
        if ((string) AccountRead::sha256($p) !== $sha256) { return $late('it changed while it was being judged'); }
        $bad = self::write($root, $rel, $bytes, $sha256);
        if ($bad !== '' || AccountRead::md5($p) !== $md5) { return $no($bad !== '' ? $bad : 'the write did not verify'); }
        self::forget($root, [$rel], []);
        Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'login_password_stealer',
                         'action' => 'restored from WordPress ' . $from . ' (' . $v['locale'] . ')', 'status' => 'done',
                         'detail' => 'the previous content is kept as finding #' . $b['threat_id'],
                         'threat_id' => $b['threat_id'], 'new_hash' => hash('sha256', $bytes)]);
        return ['release' => $from, 'backup' => (int) $b['threat_id'], 'error' => ''];
    }

    /**
     * The path of a site without the links an administrator made, such as a
     * /home that is on another disk: a link of root, in a folder only root can
     * write. Any other link was made by somebody who could point it anywhere.
     *
     * @return array{0:string,1:string} [the path, ''], or ['', the link]
     */
    private static function realRoot(string $root): array
    {
        if (DIRECTORY_SEPARATOR !== '/') { return [$root, '']; }
        $todo = explode('/', trim($root, '/'));
        $at = '';
        for ($n = 0; $todo; $n++) {
            $part = array_shift($todo);
            if ($part === '' || $part === '.') { continue; }
            if ($part === '..') { $at = $at === '' ? '' : (string) substr($at, 0, (int) strrpos($at, '/')); continue; }
            $next = $at . '/' . $part;
            clearstatcache(true, $next);
            if (!is_link($next)) { $at = $next; continue; }
            $l = @lstat($next);
            $d = @lstat($at === '' ? '/' : $at);
            $to = @readlink($next);
            if ($n > 200 || !is_array($l) || !is_array($d) || $to === false || $l['uid'] !== 0 || $d['uid'] !== 0 || ($d['mode'] & 022)) {
                return ['', $next];
            }
            if ($to[0] === '/') { $at = ''; }
            $todo = array_merge(explode('/', trim($to, '/')), $todo);
        }
        return [$at, ''];
    }

    /**
     * Where a site is, its path free of links: [account, its home, the site
     * relative to it], or ['', the site, ''] when it is in no account's home.
     */
    private static function placeOf(string $real): array
    {
        [, $acct] = Prevent::homeOf($real . '/x');
        $users = $acct !== '' ? [$acct] : [];
        // A home kept somewhere else still belongs to whoever owns the site.
        $pw = function_exists('posix_getpwuid') ? @posix_getpwuid((int) @fileowner($real)) : false;
        if (is_array($pw)) { $users[] = (string) $pw['name']; }
        foreach ($users as $u) {
            $h = UserReport::homeDir($u);
            $as = $h === null || (int) @fileowner($h) < 500 ? '' : (string) @realpath($h);
            if ($as !== '' && strpos($real . '/', $as . '/') === 0) { return [$u, $h, (string) substr($real, strlen($as) + 1)]; }
        }
        return ['', $real, ''];
    }

    /**
     * The first folder on the way to this file that is a link, or ''. An
     * account can make a folder of its site a link into another account's, and
     * root would follow it.
     */
    private static function linkOnTheWay(string $root, string $rel): string
    {
        [$real, $link] = self::realRoot($root);
        if ($link !== '') { return $link; }
        $parts = explode('/', $rel);
        array_pop($parts);
        $on = '';
        foreach ($parts as $part) {
            $on .= ($on === '' ? '' : '/') . $part;
            clearstatcache(true, $real . '/' . $on);
            if (is_link($real . '/' . $on)) { return $on; }
        }
        return '';
    }

    /**
     * Write an official file over what has this $sha256 now ('' for nothing),
     * as the account and never through a link. '' or why it was not written.
     */
    private static function write(string $root, string $rel, string $bytes, string $sha256): string
    {
        if (DIRECTORY_SEPARATOR !== '/') {       // a development machine: there is no helper
            if (self::linkOnTheWay($root, $rel) !== '') { return 'a path is a link'; }
            Prevent::unlockParents($root . '/' . $rel, 'the core restore');
            return Prevent::atomicWrite($root . '/' . $rel, $bytes, 0644) ? '' : 'the write failed';
        }
        [$real, $link] = self::realRoot($root);
        if ($link !== '') { return $link . ' is a link to another place'; }
        [$user, $base, $site] = self::placeOf($real);
        $opened = AccountFiles::place($user, $base, $site, $rel, $sha256, $bytes);
        clearstatcache(true);
        if ($opened === null) { return 'it could not be written: ' . AccountFiles::lastError(); }
        foreach ($opened as $d) {
            Prevent::record(['kind' => 'permission', 'path' => rtrim($base . '/' . $d, '/'), 'rule' => 'parent_unlock',
                             'action' => 'mode 0555 -> 0755', 'status' => 'done',
                             'detail' => 'made writable so the core restore could complete', 'old_mode' => 0555, 'new_mode' => 0755]);
        }
        return '';
    }

    /** Does a rule that acts, or a fingerprint, know this file? */
    private static function knownBad(string $p): bool
    {
        $c = is_file($p) && !is_link($p) && (int) @filesize($p) <= SCAN_MAX_SIZE ? @file_get_contents($p) : false;
        if ($c === false) { return false; }
        $h = Heuristics::evaluate($p, $c);
        $l = LearnedSignatures::match($c);
        return ($h !== null && empty($h['report_only'])) || ($l !== null && strpos($l['name'], LearnedSignatures::ADDRESS) !== 0);
    }

    /**
     * [release, md5] to repair a file from: the release that most official
     * files beside it belong to, the installed one on a tie. Never one that
     * only an unpacked folder names.
     */
    private static function source(string $root, string $rel, string $installed, CoreReleases $look): array
    {
        $mine = $look->list($installed) ?? [];
        $dir = dirname($rel) === '.' ? '' : dirname($rel) . '/';
        $by = [];
        $h = @opendir($root . '/' . $dir);
        for ($n = 0; $h && $n < 2000 && ($e = readdir($h)) !== false; $n++) {
            $f = $root . '/' . $dir . $e;
            if (!isset($mine[$dir . $e]) || is_link($f) || !is_file($f)) { continue; }
            $md5 = (string) AccountRead::md5($f);
            $r = CoreReleaseData::of($dir . $e, $md5);
            if ($mine[$dir . $e] === $md5) { $r[] = $installed; }
            if ($r) { $by[] = array_unique($r); }
        }
        if ($h) { closedir($h); }
        $t = self::tally($by);
        $best = $t ? (string) array_key_first($t) : $installed;
        if (($t[$installed] ?? 0) !== ($t[$best] ?? 0)) {
            $want = ($look->list($best) ?? [])[$rel] ?? null;
            if ($want !== null) { return [$best, $want]; }
        }
        return [$installed, $mine[$rel] ?? ''];
    }

    // ── What is remembered between checks ───────────────────────────────────

    /**
     * Has this file held the same bytes for a minute? Its ctime says so, which
     * the account cannot set; failing that, the same content in two checks a
     * minute apart. A file that will not hold still is reported after an hour.
     */
    private static function settled(string $root, string $rel, string $hash, int $now): bool
    {
        $p = $root . '/' . $rel;
        clearstatcache(true, $p);
        $st = @lstat($p);
        if (is_array($st) && $now - max($st['ctime'], $st['mtime']) >= self::SETTLE) { return true; }
        $row = Database::fetchOne('SELECT hash, hash_at FROM core_pending WHERE path=?', [$p]);
        if ($row && $row['hash'] === $hash && $now - (int) $row['hash_at'] >= self::SETTLE) { return true; }
        self::again($root, $rel, $hash, $now);
        return false;
    }

    /** Repairs of one file in REPAIR_WINDOW before it is no longer repaired, only escalated (setting core_repair_max). */
    public const REPAIR_MAX = 3;
    public const REPAIR_WINDOW = 86400;

    /**
     * Has this file been put back REPAIR_MAX times in REPAIR_WINDOW? Then say
     * so (critical, once a day per file), name what may be writing it, and
     * return why it is not repaired again. Null: repair as usual.
     */
    public static function rewriteLoop(string $p, int $now): ?string
    {
        $max = (int) (Database::setting('core_repair_max', (string) self::REPAIR_MAX) ?? self::REPAIR_MAX);
        if ($max <= 0) { return null; }
        $n = (int) (Database::fetchOne("SELECT COUNT(*) c FROM prevent_actions WHERE kind='core_restore' AND rule='core_modified'
                                         AND status='done' AND path=? AND at>=?", [$p, $now - self::REPAIR_WINDOW])['c'] ?? 0);
        if ($n < $max) { return null; }
        $who = self::writers(dirname($p, 1));
        $why = 'rewritten again after ' . $n . ' repairs in 24 hours: something still running rewrites it. Not repaired again '
             . 'until it is found and stopped' . ($who ? '. Running in this site: ' . implode('; ', $who) : '. No process was found running in this site');
        $said = Database::fetchOne("SELECT id FROM prevent_actions WHERE rule='core_rewrite_loop' AND path=? AND at>=?", [$p, $now - self::REPAIR_WINDOW]);
        if (!$said) {
            // Once a day, so that a loop does not read the folder every minute.
            [$files, $left] = self::rewriterFiles(self::siteRoot(dirname($p)));
            if ($files) { $why .= '. This must-use plugin code writes WordPress files by itself, look at it first: ' . implode(', ', $files); }
            if ($left > 0) { $why .= '. ' . $left . ' must-use plugin file(s) could not be checked'; }
            Logger::event('core_rewrite_loop', 'critical', '', $p, 'WordPress core file ' . $p . ' ' . $why);
        }
        return $why;
    }

    /** Must-use plugin files read for one alert, and how deep: the folder and the folders in it. */
    public const MU_FILES = 200;

    /**
     * Must-use plugins of this site that write core files by themselves
     * (SERV-63: a job every 30 seconds, not a process, so writers() saw
     * nothing), and how many files were not judged.
     * @return array{0:string[],1:int}
     */
    public static function rewriterFiles(string $site): array
    {
        $mu = $site . '/wp-content/mu-plugins';
        $files = array_merge(glob($mu . '/*.php') ?: [], glob($mu . '/*/*.php') ?: []);
        $out = []; $left = max(0, count($files) - self::MU_FILES);
        foreach (array_slice($files, 0, self::MU_FILES) as $f) {
            $c = is_link($f) || (int) @filesize($f) > CoreRewriter::MAX ? false : AccountRead::contents($f, CoreRewriter::MAX);
            if (!is_string($c)) { $left++; continue; }
            try { $r = CoreRewriter::find($f, $c); } catch (Throwable $e) { $left++; continue; }
            if ($r !== null) { $out[] = substr($f, strlen($site) + 1) . ' (' . $r['target'] . ')'; }
        }
        return [array_slice($out, 0, 5), $left];
    }

    /**
     * Processes that may be writing into $dir: their working folder or a
     * script argument is inside it. One /proc pass, argv and cwd only; never
     * stopped from here. Up to 5, as "PID n (owner): command".
     * @return string[]
     */
    public static function writers(string $dir, string $proc = ''): array
    {
        $proc = $proc !== '' ? $proc : (getenv('SG_PROC_ROOT') ?: '/proc');
        $site = self::siteRoot($dir);
        $ids = @scandir($proc);
        if ($ids === false) { return []; }
        $out = [];
        foreach ($ids as $d) {
            if (!ctype_digit($d) || count($out) >= 5) { continue; }
            $cwd = (string) @readlink("$proc/$d/cwd");
            $argv = str_replace("\0", ' ', rtrim((string) @file_get_contents("$proc/$d/cmdline", false, null, 0, 4096), "\0"));
            if (strpos($cwd . '/', $site . '/') !== 0 && strpos($argv, $site . '/') === false) { continue; }
            $uid = preg_match('/^Uid:\s+(\d+)/m', (string) @file_get_contents("$proc/$d/status", false, null, 0, 4096), $m) ? (int) $m[1] : -1;
            $own = function_exists('posix_getpwuid') && $uid >= 0 ? (posix_getpwuid($uid)['name'] ?? (string) $uid) : (string) $uid;
            $out[] = 'PID ' . $d . ' (' . $own . '): ' . substr($argv !== '' ? $argv : $cwd, 0, 160);
        }
        return $out;
    }

    /** The site a core file belongs to: the folder holding wp-includes, or the folder itself. */
    private static function siteRoot(string $dir): string
    {
        for ($d = rtrim($dir, '/'), $i = 0; $i < 4 && $d !== '' && $d !== '/'; $d = dirname($d), $i++) {
            if (is_dir($d . '/wp-includes')) { return $d; }
        }
        return rtrim($dir, '/');
    }

    /** Look at this file again in a minute. */
    private static function again(string $root, string $rel, string $hash, int $now): void
    {
        $p = $root . '/' . $rel;
        $row = Database::fetchOne('SELECT * FROM core_pending WHERE path=?', [$p]);
        $first = (int) ($row['first_at'] ?? $now);
        $said  = (int) ($row['said_at'] ?? 0);
        if ($now - $first >= self::UPDATE_WAIT && $now - $said >= self::DAY) {
            $said = $now;
            Prevent::record(['kind' => 'core_restore', 'path' => $p, 'rule' => 'core_modified', 'action' => 'not restored', 'status' => 'report',
                             'detail' => 'this core file has been changing for an hour: something on the site keeps rewriting it, and has to be found first']);
        }
        $at = $row && $row['hash'] === $hash ? (int) $row['hash_at'] : $now;
        self::pend($p, $root, $hash, $at, $first, $now + self::SETTLE, $said);
    }

    /** Try this file again in an hour. True when it may be reported now: once a day. */
    private static function hold(string $root, string $rel, string $hash, int $now): bool
    {
        $p = $root . '/' . $rel;
        $row = Database::fetchOne('SELECT * FROM core_pending WHERE path=?', [$p]);
        $said = (int) ($row['said_at'] ?? 0);
        $say = $now - $said >= self::DAY;
        self::pend($p, $root, $hash, $now, (int) ($row['first_at'] ?? $now), $now + 3600, $say ? $now : $said);
        return $say;
    }

    private static function pend(string $p, string $root, string $hash, int $hashAt, int $first, int $next, int $said): void
    {
        Database::query('INSERT OR REPLACE INTO core_pending(path,install_path,hash,hash_at,first_at,next_at,said_at) VALUES(?,?,?,?,?,?,?)',
                        [$p, $root, $hash, $hashAt, $first, $next, $said]);
    }

    /** Drop what was remembered of the files just looked at, except $keep. */
    private static function forget(string $root, ?array $only, array $keep): void
    {
        foreach (Database::fetchAll('SELECT path FROM core_pending WHERE install_path=?', [$root]) as $r) {
            $rel = substr((string) $r['path'], strlen($root) + 1);
            if (in_array($rel, $keep, true) || ($only !== null && !in_array($rel, $only, true))) { continue; }
            Database::query('DELETE FROM core_pending WHERE path=?', [$r['path']]);
        }
    }

    /**
     * Is an update still inside its hour? Counted from its first sign and kept
     * in the database: touching, deleting or making the signs again does not
     * move it. A new hour starts only once core was seen complete, or a day
     * later.
     */
    private static function waiting(string $root, array $own, array $signs, int $now): bool
    {
        $row = Database::fetchOne('SELECT * FROM core_update WHERE install_path=?', [$root]);
        if (!$own && !$signs['fresh'] && !$row) { return false; }
        $at = 0;
        foreach (array_keys($own) as $rel) { $at = max($at, (int) ((@lstat($root . '/' . $rel) ?: [])['ctime'] ?? 0)); }
        $start = $own ? min($now, $at) : $now;
        if ($row && $now - (int) $row['first_at'] < self::DAY) { $start = (int) $row['first_at']; }
        $said = (int) ($row['said_at'] ?? 0);
        $next = $own ? max($start + self::UPDATE_WAIT, $said ? $said + self::DAY : 0) : 0;
        Database::query('INSERT OR REPLACE INTO core_update(install_path,first_at,said_at,next_at) VALUES(?,?,?,?)', [$root, $start, $said, $next]);
        return $now - $start < self::UPDATE_WAIT;
    }

    /** An update that did not finish: said once a day per site, nothing moved. Returns the sentence. */
    private static function reportMixed(string $root, string $installed, array $sums, array $own, array $out, array $signs, int $now): string
    {
        // Name as few releases as explain the files.
        $left = $own; $parts = [];
        while ($left && count($parts) < 4) {
            $v = (string) array_key_first(self::tally($left));
            $n = count($left);
            $left = array_filter($left, function ($vs) use ($v) { return !in_array($v, $vs, true); });
            $parts[] = ($n - count($left)) . ' from ' . $v;
        }
        $mine = count($sums) - count($own) - count($out['modified']) - count($out['missing']) - count($out['unchecked']);
        $blocked = 0;
        $owner = @fileowner($root);
        foreach (array_keys($sums) as $rel) {
            $st = @lstat($root . '/' . $rel);
            if (is_array($st) && ($st['uid'] !== $owner || !($st['mode'] & 0200))) { $blocked++; }
        }
        $say = 'WordPress files from more than one release: ' . $mine . ' from ' . $installed . ', ' . implode(', ', $parts)
             . '. The update did not finish; run it again. Nothing was moved'
             . ($signs['say'] ? '. Left behind: ' . implode(', ', $signs['say']) : '')
             . ($blocked ? '. The account cannot change ' . $blocked . ' of its core files (wrong owner or mode), and that stops an update' : '');
        $row = Database::fetchOne('SELECT said_at FROM core_update WHERE install_path=?', [$root]);
        if ($now - (int) ($row['said_at'] ?? 0) < self::DAY) { return $say; }
        Database::query('UPDATE core_update SET said_at=?, next_at=? WHERE install_path=?', [$now, $now + self::DAY, $root]);
        Logger::event('core_integrity', 'medium', '', $root, $say);
        Prevent::record(['kind' => 'core_mixed', 'path' => $root, 'rule' => 'core_mixed', 'action' => 'left in place',
                         'status' => 'report', 'detail' => $say]);
        return $say;
    }

    /** Missing files and extra non-PHP files: reported, never touched. */
    private static function reportOthers(string $root, array $out, bool $updating): void
    {
        // Files come and go while an update runs.
        foreach ($updating ? [] : array_slice($out['missing'], 0, 50) as $rel) {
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
        $ok = !empty(PathGuard::chmod($p, $to, $from)['changed']);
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
     * Installs the monitor saw written to, five minutes after the first write:
     * a targeted check of the changed files (R3.9, SERV-84). Not once they are
     * quiet -- whoever keeps writing would never be checked. Also files that
     * wait for a second look, and updates whose hour is over.
     */
    public static function runDue(int $after = self::DUE_AFTER, ?int $now = null): array
    {
        $now = $now ?? time();
        $out = ['checked' => 0, 'requeued' => 0];
        $todo = [];                                     // install => files, or null for all of it
        foreach (Database::fetchAll('SELECT install_path FROM core_update WHERE next_at > 0 AND next_at <= ? ORDER BY next_at LIMIT 50', [$now]) as $row) {
            $todo[(string) $row['install_path']] = null;
            Database::query('UPDATE core_update SET next_at=? WHERE install_path=?', [$now + self::DAY, $row['install_path']]);
        }
        foreach (Database::fetchAll('SELECT install_path, paths FROM core_queue WHERE last_write <= ? ORDER BY last_write LIMIT 50', [$now - $after]) as $row) {
            $root = (string) $row['install_path'];
            $rels = json_decode((string) $row['paths'], true);
            Database::query('DELETE FROM core_queue WHERE install_path=?', [$root]);
            if (!array_key_exists($root, $todo)) { $todo[$root] = is_array($rels) ? array_values(array_filter($rels, 'is_string')) : null; }
        }
        foreach (Database::fetchAll('SELECT path, install_path FROM core_pending WHERE next_at <= ? ORDER BY next_at LIMIT 2000', [$now]) as $row) {
            $root = (string) $row['install_path'];
            // Should the check never get to it, it is not asked for every minute.
            Database::query('UPDATE core_pending SET next_at=? WHERE path=?', [$now + 3600, $row['path']]);
            if (array_key_exists($root, $todo) && $todo[$root] === null) { continue; }
            $todo[$root][] = substr((string) $row['path'], strlen($root) + 1);
            $out['requeued']++;
        }
        foreach ($todo as $root => $rels) {
            try { self::checkInstall((string) $root, $rels === null ? null : array_values(array_unique($rels)), $now); }
            catch (\Throwable $e) { Logger::error('Targeted core check failed for ' . $root . ': ' . $e->getMessage()); }
            $out['checked']++;
        }
        return $out;
    }
}
