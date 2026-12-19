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

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/CoreReleases.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/ProductFiles.php';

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

    /** Seconds a version is believed: an update changes it in the middle of a scan. Unknown is never remembered. */
    public const VERSION_TTL = 30;
    /** Seconds the newest version's number is believed. */
    public const LATEST_TTL = 3600;

    /**
     * Seconds (SERV-77). A package is judged once nothing in it has changed for
     * 'quiet' and it says what it is, or after 'max' whatever it says. 'plugin'
     * is that limit for a new folder in plugins/: its files run already.
     */
    public static array $wait = ['quiet' => 30, 'max' => 600, 'plugin' => 120];
    /** Entries of a package looked at for the time of its last change. */
    private const PACKAGE_ENTRIES = 5000;
    /** The index of known official files is read up to KNOWN_MAX bytes, and kept in memory up to INDEX_KEEP. */
    private const INDEX_KEEP = 25165824;
    private static array $index = ['', ''];
    private const KNOWN_MAX = 268435456;

    private static int $runReqs = 0;
    /** @var array<string,array{0:string,1:int}> plugin dir => version, when read */
    private static array $versions = [];
    /** @var array<string,?array> slug@version => rel => [sha256...] */
    private static array $lists = [];
    /** @var array<string,bool> sha256 => is it in the index */
    private static array $known = [];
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
        self::$known = [];
        self::$index = ['', ''];
    }

    /**
     * A plugin's folder, its name and the file in it. Also the two places
     * WordPress keeps a copy during an update (SERV-77): the old version in
     * upgrade-temp-backup, put back if the update fails, and the new one
     * unpacked in upgrade. A plugin's own file was taken away from there, and
     * the rollback with it. Kept in step with _P_PLUGIN in monitor.py.
     */
    private const PLUGIN_FILE = '#^(.*/wp-content/(?:plugins/|upgrade-temp-backup/plugins/|upgrade/[^/]+/))([A-Za-z0-9._-]+)/(.+)$#';

    /** A file of an unpacked WordPress package: its root, and the path in it. _P_PACKAGE in monitor.py. */
    private const PACKAGE_FILE = '#^(.*/wp-content/upgrade/[^/]+/wordpress)/(.+)$#';

    /** Folders WordPress fills and empties by itself during an update, themes too. _P_UPDATE in monitor.py. */
    public static function updateCopy(string $path): bool
    {
        return preg_match('#/wp-content/(?:upgrade-temp-backup/(?:plugins|themes)|upgrade)/#', str_replace('\\', '/', $path)) === 1;
    }

    /**
     * 'plugin <slug> <version>' or 'core <version>' when $content is the
     * official file at $path; null otherwise (including "could not tell").
     * $hit: something matched this file and it may be acted on, so one more
     * question is worth a request.
     */
    public static function verify(string $path, string $content, bool $hit = false): ?string
    {
        if (ProductFiles::is($path, $content)) { return 'ServerScrub'; }
        $p = str_replace('\\', '/', $path);
        // WordPress itself, unpacked for an update (SERV-84). It read as a
        // plugin called "wordpress", and nothing in it was recognised.
        if (preg_match(self::PACKAGE_FILE, $p, $m)) {
            $of = CoreReleaseData::ofContent($m[2], $content);
            if ($of) { return 'core ' . end($of); }
            $sums = self::coreList($m[1]);
            return isset($sums['sums'][$m[2]]) && hash_equals($sums['sums'][$m[2]], md5($content)) ? 'core ' . $sums['version'] : null;
        }
        if (preg_match(self::PLUGIN_FILE, $p, $m)) {
            $dir = $m[1] . $m[2];
            $v = self::pluginVersion($dir, $m[2]);
            $sha = hash('sha256', $content);
            if ($v !== null && in_array($sha, self::pluginList($m[2], $v)[$m[3]] ?? [], true)) { return 'plugin ' . $m[2] . ' ' . $v; }
            // Written over the old version, main file last: the header still
            // names the old one, or there is none yet. Only a slug
            // wordpress.org has is asked about, and only once an hour.
            $new = $hit ? self::latest($m[2]) : null;
            return $new !== null && $new !== $v && in_array($sha, self::pluginList($m[2], $new)[$m[3]] ?? [], true)
                ? 'plugin ' . $m[2] . ' ' . $new : null;
        }
        $root = Prevent::wpRoot($p);
        if ($root === null || strpos($p, $root . '/') !== 0) { return null; }
        $rel = substr($p, strlen($root) + 1);
        $sums = self::coreList($root);
        if (isset($sums['sums'][$rel]) && hash_equals($sums['sums'][$rel], md5($content))) { return 'core ' . $sums['version']; }
        // WordPress's own file of another release: an update is under way, or stopped.
        $of = CoreReleaseData::ofContent($rel, $content);
        return $of ? 'core ' . end($of) : null;
    }

    /** verify(), for a file on disk. */
    public static function ownPlace(string $path): bool
    {
        if (!is_file($path) || is_link($path) || (int) @filesize($path) > SCAN_MAX_SIZE) { return false; }
        $c = AccountRead::contents($path);
        return $c !== false && self::verify($path, $c, true) !== null;
    }

    /** The Version: header of the plugin's main file, as WordPress reads it. */
    public static function pluginVersion(string $dir, string $slug): ?string
    {
        $c = self::$versions[$dir] ?? null;
        if ($c !== null && time() - $c[1] < self::VERSION_TTL) { return $c[0]; }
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
            $h = AccountRead::contents($f, 8192);
            if ($h === false || !preg_match('/^[ \t\/*#@]*Plugin Name:/mi', $h)) { continue; }
            if (preg_match('/^[ \t\/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$/mi', $h, $m)) { $v = $m[1]; }
            break;
        }
        unset(self::$versions[$dir]);
        if ($v !== null) { self::$versions[$dir] = [$v, time()]; }
        return $v;
    }

    /** The number of the newest release of a plugin wordpress.org hosts, or null. */
    private static function latest(string $slug): ?string
    {
        $f = self::cacheDir() . '/' . $slug . '/latest';
        if (is_file($f) && time() - (int) @filemtime($f) < self::LATEST_TTL) {
            $v = trim((string) @file_get_contents($f));
            return $v === '' ? null : $v;
        }
        if (self::$runReqs >= self::REQ_PER_RUN) { return null; }
        self::$runReqs++;
        $base = rtrim(getenv('SG_WPORG_API') ?: 'https://api.wordpress.org', '/');
        $r = CoreIntegrity::fetch($base . '/plugins/info/1.0/' . rawurlencode($slug) . '.json', 'plugin_sums_http', self::REQ_PER_DAY);
        $j = $r['body'] === null ? null : json_decode($r['body'], true);
        $v = is_array($j) && ($j['slug'] ?? null) === $slug && is_string($j['version'] ?? null)
             && preg_match('/^[0-9A-Za-z._-]{1,32}$/D', $j['version']) ? $j['version'] : null;
        // No answer at all is not "wordpress.org does not have it".
        if ($v !== null || $r['body'] !== null || strpos((string) $r['error'], 'HTTP 404') === 0) {
            if (!is_dir(dirname($f))) { @mkdir(dirname($f), 0700, true); }
            @file_put_contents($f, (string) $v);
        }
        return $v;
    }

    /**
     * Versions of a plugin that ship exactly this content at this path, among
     * those that can be known: $installed, the lists in the cache, and, when
     * $ask, the newest. @return string[]
     */
    public static function versionsOf(string $slug, string $rel, string $content, ?string $installed, bool $ask): array
    {
        return self::versionsOfHash($slug, $rel, hash('sha256', $content), $installed, $ask);
    }

    /** versionsOf(), when only the sha256 is left of the file. @return string[] */
    public static function versionsOfHash(string $slug, string $rel, string $sha, ?string $installed, bool $ask): array
    {
        $vs = $installed !== null ? [$installed] : [];
        if ($ask && ($n = self::latest($slug)) !== null) { $vs[] = $n; }
        foreach ((array) @glob(self::cacheDir() . '/' . $slug . '/*.json') as $f) { $vs[] = basename((string) $f, '.json'); }
        $out = [];
        foreach (array_slice(array_unique($vs), 0, 40) as $v) {
            if (!$ask && !is_file(self::cacheDir() . '/' . $slug . '/' . $v . '.json')) { continue; }
            if (in_array($sha, self::pluginList($slug, (string) $v)[$rel] ?? [], true)) { $out[] = (string) $v; }
        }
        return $out;
    }

    // ── Official content anywhere (SERV-77) ─────────────────────────────────

    /**
     * Is this, byte for byte, a file wordpress.org publishes, wherever it lies?
     * Known are WordPress itself since 5.0 and every plugin version whose list
     * this server has fetched. Makes no request.
     */
    public static function known(string $content): bool
    {
        if ($content === '') { return false; }
        $sha = hash('sha256', $content, true);
        if (isset(self::$known[$sha])) { return self::$known[$sha]; }
        if (count(self::$known) > 4096) { self::$known = []; }
        if (CoreReleaseData::has(md5($content))) { return self::$known[$sha] = true; }
        return self::$known[$sha] = self::listed($sha);
    }

    /**
     * What wordpress.org calls this content, at this path or anywhere: verify(),
     * known(), or the file of a plugin whose folder was moved or renamed
     * (plugins.old/<slug>), found by the plugin's own header above it.
     */
    public static function anywhere(string $path, string $content): ?string
    {
        $of = self::verify($path, $content, true);
        if ($of !== null) { return $of; }
        if (self::known($content)) { return 'published on wordpress.org'; }
        $p = str_replace('\\', '/', $path);
        for ($d = dirname($p), $i = 0; $i < 8 && strlen($d) > 1 && basename($d) !== 'wp-content' && !preg_match('#^/home\d*/[^/]+$#', $d); $d = dirname($d), $i++) {
            $slug = basename($d);
            if (!preg_match('/^[A-Za-z0-9._-]+$/D', $slug) || ($v = self::pluginVersion($d, $slug)) === null) { continue; }
            return in_array(hash('sha256', $content), self::pluginList($slug, $v)[substr($p, strlen($d) + 1)] ?? [], true) ? 'plugin ' . $slug . ' ' . $v : null;
        }
        return null;
    }

    /** Has wordpress.org not yet said what this plugin version holds? Its list is not here, nor its answer that there is none. */
    public static function unasked(string $slug, string $version): bool
    {
        $f = self::cacheDir() . '/' . $slug . '/' . $version . '.json';
        return !is_file($f) && !is_file($f . '.miss');
    }

    /** Is this sha256 (binary) in a plugin list this server has fetched? */
    public static function listed(string $sha): bool
    {
        if (ProductFiles::has(bin2hex($sha))) { return true; }
        $f = self::cacheDir() . '/known.idx';
        if (!is_file($f)) { self::buildKnown($f); }
        // Asked once for every learned fingerprint at an update: kept in memory.
        clearstatcache(true, $f);
        $key = (int) @filemtime($f) . ':' . ($size = (int) @filesize($f));
        if ($size <= self::INDEX_KEEP) {
            if (self::$index[0] !== $key) { self::$index = [$key, (string) @file_get_contents($f)]; }
            for ($i = strpos(self::$index[1], $sha); $i !== false && $i % 32; $i = strpos(self::$index[1], $sha, $i + 1)) { }
            return $i !== false;
        }
        $h = @fopen($f, 'rb');
        if ($h === false) { return false; }
        $hit = false;
        for ($read = 0; !$hit && $read < self::KNOWN_MAX && ($b = (string) fread($h, 1048576)) !== ''; $read += strlen($b)) {
            while (strlen($b) % 32 && ($more = (string) fread($h, 32 - strlen($b) % 32)) !== '') { $b .= $more; }
            for ($i = strpos($b, $sha); $i !== false; $i = strpos($b, $sha, $i + 1)) {
                if ($i % 32 === 0) { $hit = true; break; }
            }
        }
        fclose($h);
        return $hit;
    }

    /** The index from the lists an earlier version fetched. Afterwards each new list is added to it. */
    private static function buildKnown(string $f): void
    {
        $tmp = $f . '.tmp' . getmypid();
        $h = @fopen($tmp, 'wb');
        if ($h === false) { return; }
        foreach ((array) @glob(self::cacheDir() . '/*/*.json') as $one) {
            $j = json_decode((string) @file_get_contents((string) $one), true);
            if (is_array($j)) { fwrite($h, self::packed($j)); }
        }
        fclose($h);
        @rename($tmp, $f);
    }

    private static function packed(array $list): string
    {
        $out = '';
        foreach ($list as $hashes) {
            foreach ((array) $hashes as $x) { if (is_string($x) && preg_match('/^[0-9a-f]{64}$/D', $x)) { $out .= hex2bin($x); } }
        }
        return $out;
    }

    // ── A package that is still being unpacked (SERV-77) ────────────────────

    /**
     * The package a file belongs to while WordPress unpacks or keeps it:
     * ['dir', 'slug', 'max' => seconds it may be waited for, 'update' => is
     * it one of WordPress's own update folders], or null. A file
     * lying in upgrade/ or upgrade-temp-backup/ itself belongs to none. Nor
     * does one in plugins/ once its plugin has a version. package() in
     * monitor.py.
     */
    public static function package(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match('#^(.*/wp-content/(?:upgrade-temp-backup/(?:plugins|themes)|upgrade/[^/]+)/([^/]+))/.#s', $p, $m)) {
            return ['dir' => $m[1], 'slug' => $m[2], 'max' => self::$wait['max'], 'update' => true];
        }
        if (preg_match('#^(.*/wp-content/plugins/([A-Za-z0-9._-]+))/.#s', $p, $m) && self::pluginVersion($m[1], $m[2]) === null) {
            return ['dir' => $m[1], 'slug' => $m[2], 'max' => self::$wait['plugin'], 'update' => false];
        }
        return null;
    }

    /** Does the package say what it is yet: a plugin's or a theme's version, or WordPress's? */
    public static function packageNamed(array $k): bool
    {
        return self::pluginVersion($k['dir'], $k['slug']) !== null
            || preg_match('/^[ \t\/*#@]*Version:\s*\S/mi', (string) AccountRead::contents($k['dir'] . '/style.css', 8192)) === 1
            || is_file($k['dir'] . '/wp-includes/version.php');
    }

    /** Seconds since anything in the package changed, by the clock the owner cannot set (ctime). */
    public static function packageQuiet(array $k): int
    {
        $new = (int) @filectime($k['dir']);
        $todo = [$k['dir']];
        for ($n = 0; $todo && $n < self::PACKAGE_ENTRIES;) {
            $d = array_pop($todo);
            $h = @opendir($d);
            if ($h === false) { continue; }
            while ($n < self::PACKAGE_ENTRIES && ($e = readdir($h)) !== false) {
                if ($e === '.' || $e === '..') { continue; }
                $n++;
                $st = @lstat($d . '/' . $e);
                if ($st === false) { continue; }
                $new = max($new, (int) $st['ctime']);
                if (($st['mode'] & 0170000) === 0040000) { $todo[] = $d . '/' . $e; }
            }
            closedir($h);
        }
        return max(0, time() - $new);
    }

    /** May a finding in this package be judged now? Quiet and named, or quiet for as long as it may wait. */
    public static function packageReady(array $k): bool
    {
        $q = self::packageQuiet($k);
        return $q >= $k['max'] || ($q >= self::$wait['quiet'] && self::packageNamed($k));
    }

    /** Is there an official list to compare this package with? */
    public static function packageListed(array $k): bool
    {
        if ($k['slug'] === 'wordpress' && is_file($k['dir'] . '/wp-includes/version.php')) { return self::coreList($k['dir']) !== null; }
        if (strpos($k['dir'], '/upgrade-temp-backup/themes/') !== false) { return false; }
        $v = self::pluginVersion($k['dir'], $k['slug']);
        return $v !== null && preg_match('/^[A-Za-z0-9._-]+$/D', $k['slug']) && self::pluginList($k['slug'], $v) !== null;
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
            $idx = self::cacheDir() . '/known.idx';
            if (is_file($idx)) { @file_put_contents($idx, self::packed($list), FILE_APPEND | LOCK_EX); }
            self::$known = [];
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
        if (!preg_match(self::PLUGIN_FILE, $p, $m)) { return null; }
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

    /**
     * Does the official package ship a file at this path, whatever it holds?
     * true: listed for the installed version (a plugin from wordpress.org, or
     * core including its bundled themes). false: the list is there and this
     * path is not in it. null: no list (premium plugin, other theme, offline)
     * -- unknown, never "not shipped". For the twin-folder rule: guzzle/guzzle
     * and phpseclib/phpseclib are listed; wpforms-lite/includes/includes/
     * index.php was not (prod, 16 Dec 2026).
     */
    public static function inPackage(string $path): ?bool
    {
        $p = str_replace('\\', '/', $path);
        if (strpos($p, '/../') !== false) { return null; }
        if (preg_match(self::PLUGIN_FILE, $p, $m)) {
            $v = self::pluginVersion($m[1] . $m[2], $m[2]);
            $list = $v === null ? null : self::pluginList($m[2], $v);
            return $list === null ? null : isset($list[$m[3]]);
        }
        if (preg_match('#^(.*)/(wp-content/themes/[^/]+/.+|wp-admin/.+|wp-includes/.+)$#', $p, $m) && is_file($m[1] . '/wp-includes/version.php')) {
            $c = self::coreList($m[1]);
            if ($c === null) { return null; }
            if (isset($c['sums'][$m[2]])) { return true; }
            // A theme core does not bundle is not core's to judge.
            if (strpos($m[2], 'wp-content/themes/') === 0) {
                $t = explode('/', $m[2])[2];
                foreach ($c['sums'] as $rel => $_) { if (strpos((string) $rel, "wp-content/themes/$t/") === 0) { return false; } }
                return null;
            }
            return false;
        }
        return null;
    }

    /** Earlier versions asked about per plugin (SERV-133). */
    public const EARLIER_MAX = 5;
    /** How long the list of a plugin's versions is kept: a day. */
    public const VERSIONS_TTL = 86400;

    /**
     * SERV-133: the earlier version of this plugin whose official list has
     * this path (any content), or null. A file a plugin shipped before and
     * dropped is left behind whenever the plugin is updated by copying over
     * it -- creative-mail 1.6.0 shipped vendor/phpstan/phpstan/bootstrap.php,
     * 1.6.9 does not, and 4.41.2 quarantined the copy left on a site.
     * Lists already cached are read first (no request); then at most
     * EARLIER_MAX versions below the installed one, newest first, inside the
     * same daily wordpress.org limit. Unreachable: null (unknown).
     */
    public static function inEarlierPackage(string $path): ?string
    {
        $p = str_replace('\\', '/', $path);
        if (strpos($p, '/../') !== false || !preg_match(self::PLUGIN_FILE, $p, $m)) { return null; }
        $slug = $m[2]; $rel = $m[3];
        if (!preg_match('/^[A-Za-z0-9._-]+$/D', $slug)) { return null; }
        $installed = self::pluginVersion($m[1] . $m[2], $slug);
        if ($installed === null) { return null; }
        $older = function (string $v) use ($installed): bool { return $v !== $installed && version_compare($v, $installed, '<'); };
        foreach ((array) @glob(self::cacheDir() . '/' . $slug . '/*.json') as $f) {
            $v = basename((string) $f, '.json');
            if ($older($v) && isset(self::pluginList($slug, $v)[$rel])) { return $v; }
        }
        $vs = array_values(array_filter(self::releases($slug), $older));
        usort($vs, function ($a, $b) { return version_compare($b, $a); });
        foreach (array_slice($vs, 0, self::EARLIER_MAX) as $v) {
            if (isset(self::pluginList($slug, $v)[$rel])) { return $v; }
        }
        return null;
    }

    /** Version numbers wordpress.org lists for a plugin (cached a day); [] when unknown. @return string[] */
    private static function releases(string $slug): array
    {
        $f = self::cacheDir() . '/' . $slug . '/versions';
        if (is_file($f) && time() - (int) @filemtime($f) < self::VERSIONS_TTL) {
            return array_values(array_filter(explode("\n", (string) @file_get_contents($f))));
        }
        if (self::$runReqs >= self::REQ_PER_RUN) { return []; }
        self::$runReqs++;
        $base = rtrim(getenv('SG_WPORG_API') ?: 'https://api.wordpress.org', '/');
        $r = CoreIntegrity::fetch($base . '/plugins/info/1.0/' . rawurlencode($slug) . '.json', 'plugin_sums_http', self::REQ_PER_DAY);
        $j = $r['body'] === null ? null : json_decode($r['body'], true);
        if (!is_array($j) || ($j['slug'] ?? null) !== $slug) { return []; }
        $out = [];
        foreach (array_keys((array) ($j['versions'] ?? [])) as $v) {
            if (is_string($v) && $v !== 'trunk' && preg_match('/^[0-9A-Za-z._-]{1,32}$/D', $v)) { $out[] = $v; }
            if (count($out) >= 2000) { break; }
        }
        if (!is_dir(dirname($f))) { @mkdir(dirname($f), 0700, true); }
        @file_put_contents($f, implode("\n", $out));
        return $out;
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
