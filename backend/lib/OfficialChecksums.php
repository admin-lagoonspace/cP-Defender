<?php
/**
 * Is this file byte-for-byte the one wordpress.org ships?
 *
 * A read-only production dry run of SERV-46 found 1,392 high and critical
 * heuristic hits on plugin files whose sha256 matched wordpress.org's own
 * plugin checksums: 845 charmap_obfuscation, 203 login_token_plant, 140
 * auth_cookie_from_request, 100 admin_creator and more, across Elementor,
 * WooCommerce, Jetpack, ACF, Contact Form 7, UpdraftPlus and others. Every one
 * was a working customer plugin reported as malware; with auto-quarantine on,
 * moved out of the site.
 *
 * A file whose hash wordpress.org publishes for the installed version of its
 * plugin (or of WordPress core) is not a heuristic finding. Fingerprint
 * matches still apply: a known-bad hash is known-bad wherever it sits.
 *
 * Offline, over budget, or no checksum list for that version: null, and the
 * file is scanned as before. Nothing is suppressed on a guess.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/Prevent.php';

class OfficialChecksums
{
    /** wordpress.org lookups per day, separate from the core check's budget. */
    public const REQ_PER_DAY = 1000;
    /**
     * Lookups one process may make; the rest wait for the next scan. Was 300:
     * a server with more installed slug@version pairs than that (production
     * has 174 WordPress sites) left the rest unsuppressed for a whole night,
     * which is the likely source of the 46 official-file hits on the
     * December 11 rescan. Each list is cached, so this is a first-run cost.
     */
    public const REQ_PER_RUN = 1000;
    /** A version wordpress.org had no list for is asked again after this. */
    public const MISS_TTL = 86400;
    /** Top-level PHP files read to find a plugin's header, at most. */
    public const HEADER_FILES = 40;

    private static int $runReqs = 0;
    /** @var array<string,?string> plugin dir => version */
    private static array $versions = [];
    /** @var array<string,?array> slug@version => rel => [sha256...] */
    private static array $lists = [];
    /** @var array<string,?array> core root => ['sums'=>rel=>md5] or null */
    private static array $core = [];

    public static function cacheDir(): string
    {
        $d = getenv('SG_PLUGIN_SUMS_CACHE') ?: (SG_ROOT . '/cache/plugin-checksums');
        if (!is_dir($d)) { @mkdir($d, 0700, true); }
        return $d;
    }

    public static function reset(): void
    {
        self::$runReqs = 0;
        self::$versions = [];
        self::$lists = [];
        self::$core = [];
    }

    /**
     * 'plugin <slug> <version>' or 'core <version>' when $content is the
     * official file at $path; null otherwise (including "could not tell").
     */
    public static function verify(string $path, string $content): ?string
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match('#^(.*/wp-content/plugins/)([A-Za-z0-9._-]+)/(.+)$#', $p, $m)) {
            $dir = $m[1] . $m[2];
            $v = self::pluginVersion($dir, $m[2]);
            if ($v === null) { return null; }
            $list = self::pluginList($m[2], $v);
            $want = $list[$m[3]] ?? null;
            if ($want === null) { return null; }
            return in_array(hash('sha256', $content), $want, true) ? 'plugin ' . $m[2] . ' ' . $v : null;
        }
        $root = Prevent::wpRoot($p);
        if ($root === null || strpos($p, $root . '/') !== 0) { return null; }
        $rel = substr($p, strlen($root) + 1);
        $sums = self::coreList($root);
        if ($sums === null || !isset($sums['sums'][$rel])) { return null; }
        return hash_equals($sums['sums'][$rel], md5($content)) ? 'core ' . $sums['version'] : null;
    }

    /** The Version: header of the plugin's main file, as WordPress reads it. */
    public static function pluginVersion(string $dir, string $slug): ?string
    {
        if (array_key_exists($dir, self::$versions)) { return self::$versions[$dir]; }
        if (count(self::$versions) > 4096) { self::$versions = []; }
        $files = [];
        if (is_file($dir . '/' . $slug . '.php')) { $files[] = $dir . '/' . $slug . '.php'; }
        foreach ((array) @glob($dir . '/*.php') as $f) {
            if (count($files) >= self::HEADER_FILES) { break; }
            if (is_string($f) && !in_array($f, $files, true)) { $files[] = $f; }
        }
        $v = null;
        foreach ($files as $f) {
            if (is_link($f)) { continue; }
            $h = @file_get_contents($f, false, null, 0, 8192);
            if ($h === false || !preg_match('/^[ \t\/*#@]*Plugin Name:/mi', $h)) { continue; }
            if (preg_match('/^[ \t\/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$/mi', $h, $m)) { $v = $m[1]; }
            break;
        }
        return self::$versions[$dir] = $v;
    }

    /** rel => [sha256...] for slug@version, from the cache or wordpress.org. */
    public static function pluginList(string $slug, string $version): ?array
    {
        $key = $slug . '@' . $version;
        if (array_key_exists($key, self::$lists)) { return self::$lists[$key]; }
        if (count(self::$lists) > 512) { self::$lists = []; }
        $d = self::cacheDir() . '/' . $slug;
        $f = $d . '/' . $version . '.json';
        $miss = $f . '.miss';
        if (is_file($f)) {
            $j = json_decode((string) @file_get_contents($f), true);
            if (is_array($j)) { return self::$lists[$key] = $j; }
        }
        if (is_file($miss) && time() - (int) @filemtime($miss) < self::MISS_TTL) { return self::$lists[$key] = null; }
        if (self::$runReqs >= self::REQ_PER_RUN) { return self::$lists[$key] = null; }
        self::$runReqs++;
        $base = rtrim(getenv('SG_WPORG_DL') ?: 'https://downloads.wordpress.org', '/');
        $r = CoreIntegrity::fetch($base . '/plugin-checksums/' . rawurlencode($slug) . '/' . rawurlencode($version) . '.json',
                                  'plugin_sums_http', self::REQ_PER_DAY);
        $list = null;
        if ($r['body'] !== null) {
            $j = json_decode($r['body'], true);
            if (is_array($j) && ($j['version'] ?? null) === $version && is_array($j['files'] ?? null)) {
                $list = [];
                foreach ($j['files'] as $rel => $h) {
                    if (!is_string($rel) || $rel === '' || strpos($rel, '..') !== false || !is_array($h)) { continue; }
                    $s = $h['sha256'] ?? null;
                    $s = is_array($s) ? $s : ($s === null ? [] : [$s]);
                    $s = array_values(array_filter(array_map('strtolower', array_filter($s, 'is_string')),
                        function ($x) { return (bool) preg_match('/^[0-9a-f]{64}$/', $x); }));
                    if ($s) { $list[$rel] = $s; }
                }
                if (!$list) { $list = null; }
            }
        }
        if (!is_dir($d)) { @mkdir($d, 0700, true); }
        if ($list !== null) {
            @file_put_contents($f, json_encode($list));
        } elseif ($r['body'] !== null || strpos((string) $r['error'], 'HTTP 404') === 0) {
            // wordpress.org answered and has no list (a premium or closed
            // plugin, or a version it never hosted): do not ask every scan.
            @touch($miss);
        }
        return self::$lists[$key] = $list;
    }

    /** Largest official file fetched for a restore. A shipped .htaccess is under 2 KB. */
    public const OFFICIAL_FILE_MAX = 65536;

    /**
     * The wordpress.org entry for a file inside an installed plugin, whatever
     * the file holds now: ['slug','version','rel','sha256' => [..]], or null
     * when the plugin, its version or its list is unknown or the path is not
     * one it ships. On production the attacker wrote its lock over akismet
     * 5.7.2's own .htaccess; this is how that is told apart from a lock in a
     * folder no plugin ships an .htaccess for (SERV-46 .htaccess handling).
     */
    public static function shipped(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (!preg_match('#^(.*/wp-content/plugins/)([A-Za-z0-9._-]+)/(.+)$#', $p, $m)) { return null; }
        $v = self::pluginVersion($m[1] . $m[2], $m[2]);
        if ($v === null) { return null; }
        $list = self::pluginList($m[2], $v);
        if (!isset($list[$m[3]])) { return null; }
        return ['slug' => $m[2], 'version' => $v, 'rel' => $m[3], 'sha256' => $list[$m[3]]];
    }

    /**
     * The official bytes for a shipped() entry, or null. Fetched as one small
     * file from the plugin's SVN tag (then trunk, which some plugins release
     * from), and accepted ONLY when its sha256 is the one wordpress.org lists
     * for this path and version -- nothing else is ever written to a site.
     * Cached by hash, so 13,000 copies of one plugin's file cost one request.
     * Shares the per-run and per-day request budgets with the checksum lists.
     */
    public static function officialBytes(array $s): ?string
    {
        $want = (array) ($s['sha256'] ?? []);
        if (!$want || !isset($s['slug'], $s['version'], $s['rel'])) { return null; }
        $d = self::cacheDir() . '/' . $s['slug'] . '/' . $s['version'] . '.files';
        foreach ($want as $h) {
            $f = $d . '/' . $h;
            if (is_file($f) && !is_link($f)) {
                $b = (string) @file_get_contents($f);
                if (hash('sha256', $b) === $h) { return $b; }
            }
        }
        $base = rtrim(getenv('SG_WPORG_SVN') ?: 'https://plugins.svn.wordpress.org', '/');
        $rel  = implode('/', array_map('rawurlencode', explode('/', (string) $s['rel'])));
        foreach (['tags/' . rawurlencode((string) $s['version']), 'trunk'] as $where) {
            if (self::$runReqs >= self::REQ_PER_RUN) { return null; }
            self::$runReqs++;
            $r = CoreIntegrity::fetch($base . '/' . rawurlencode((string) $s['slug']) . '/' . $where . '/' . $rel,
                                      'plugin_sums_http', self::REQ_PER_DAY);
            $b = $r['body'];
            if ($b === null || strlen($b) > self::OFFICIAL_FILE_MAX) { continue; }
            $h = hash('sha256', $b);
            if (!in_array($h, $want, true)) { continue; }
            if (!is_dir($d)) { @mkdir($d, 0700, true); }
            @file_put_contents($d . '/' . $h, $b);
            return $b;
        }
        return null;
    }

    /** ['version'=>..., 'sums'=>rel=>md5] for a WordPress root, or null. */
    private static function coreList(string $root): ?array
    {
        if (array_key_exists($root, self::$core)) { return self::$core[$root]; }
        if (count(self::$core) > 1024) { self::$core = []; }
        $v = CoreIntegrity::versionOf($root);
        if (!isset($v['version'], $v['locale'])) { return self::$core[$root] = null; }
        $c = CoreIntegrity::checksums($v['version'], $v['locale']);
        return self::$core[$root] = ($c['sums'] === null ? null : ['version' => $v['version'], 'sums' => $c['sums']]);
    }
}
