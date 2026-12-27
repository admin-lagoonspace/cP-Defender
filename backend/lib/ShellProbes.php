<?php
/**
 * Web-shell path probes in the web logs (SERV-217).
 *
 * Prod, 4.42.4: five cloud addresses with no user agent sent 4,389 requests to
 * one site for web-shell names (wp_filemanager.php, <word>_hello_world.php,
 * 222.php ...). The site answered every one with a 301, which they never
 * followed. The flood guard counts misses only on 404/403 and knew no such
 * names, so nothing counted them and nothing blocked them.
 *
 * This holds the shipped list (backend/data/shell-probe-paths.json, updated
 * with the definitions, never in code), matches a path against it, and says
 * whether a site really has the file. HttpFlood counts and blocks.
 *
 * Bounds: names are one hash lookup, at most MAX_PATTERNS patterns; at most one
 * disk check per distinct path per site per run, cached for the run.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/SiteInventory.php';
require_once __DIR__ . '/Verdicts.php';
require_once __DIR__ . '/OfficialChecksums.php';

class ShellProbes
{
    public const MAX_PATTERNS = 50;
    /** A file larger than this is not read to judge it: it counts as not known clean. */
    public const HASH_MAX = 5242880;
    /** Web server configs read for document roots on a server without cPanel. */
    private const CONF_GLOBS = ['/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*', '/etc/httpd/conf.d/*.conf',
                                '/etc/apache2/sites-enabled/*', '/etc/nginx/nginx.conf'];
    private const CONF_MAX = 200;

    /** Tests only. */
    public static ?string $listFile = null;
    public static ?string $userdataDir = null;
    /** @var array<string,string>|null Tests only: site => document root */
    public static ?array $docrootOverride = null;

    /** @var array{names:array<string,true>,patterns:string[]}|false|null */
    private static $list = null;
    private static bool $warned = false;
    /** @var array<string,?string> site => document root (null: unknown) */
    private static array $roots = [];
    /** @var array<string,?array> "site|path" => what is on disk */
    private static array $disk = [];
    /** @var array<string,string>|null server name => root, from the web server's own config */
    private static ?array $confRoots = null;

    /** A new run: the disk answers are cached for one run only. */
    public static function newRun(): void
    {
        self::$disk = [];
        self::$roots = [];
        self::$confRoots = null;
    }

    /** Tests only. */
    public static function reset(): void
    {
        self::newRun();
        self::$list = null; self::$warned = false;
        self::$listFile = null; self::$userdataDir = null; self::$docrootOverride = null;
    }

    /** Is the list loaded? false: the rule is off (one warning, other flood rules unaffected). */
    public static function available(): bool
    {
        return self::load() !== false;
    }

    /** @return array{names:array<string,true>,patterns:string[]}|false */
    private static function load()
    {
        if (self::$list !== null) { return self::$list; }
        $f = self::$listFile ?? dirname(__DIR__) . '/data/shell-probe-paths.json';
        $j = json_decode((string) @file_get_contents($f, false, null, 0, 1048576), true);
        if (!is_array($j) || !is_array($j['names'] ?? null) || !is_array($j['patterns'] ?? null)) {
            if (!self::$warned) { Logger::warn('HttpFlood: the web-shell probe list ' . $f . ' could not be read; shell-path probes are not counted'); }
            self::$warned = true;
            return self::$list = false;
        }
        $names = [];
        foreach ($j['names'] as $n) {
            $n = strtolower(trim((string) $n));
            if ($n !== '' && strpos($n, '/') === false) { $names[$n] = true; }
        }
        $pats = [];
        foreach (array_slice($j['patterns'], 0, self::MAX_PATTERNS) as $p) {
            $p = (string) $p;
            if ($p !== '' && @preg_match($p, '') !== false) { $pats[] = $p; }
        }
        return self::$list = ['names' => $names, 'patterns' => $pats];
    }

    /** Is this request path (query included or not) a known web-shell probe? */
    public static function matches(string $path): bool
    {
        $l = self::load();
        if ($l === false) { return false; }
        $bare = strtolower(self::bare($path));
        if ($bare === '' || $bare[0] !== '/') { return false; }
        if (isset($l['names'][basename($bare)])) { return true; }
        foreach ($l['patterns'] as $p) {
            if (preg_match($p, $bare) === 1) { return true; }
        }
        return false;
    }

    /** The path without its query, percent-decoded once. */
    public static function bare(string $path): string
    {
        $b = strtok($path, '?');
        return rawurldecode($b === false ? $path : $b);
    }

    /**
     * What is on disk at $path of $site: null when the site's document root is
     * not known (cannot tell), else ['exists' => bool, 'file' => string,
     * 'clean' => bool, 'flagged' => bool]. One check per site and path per run.
     */
    public static function onDisk(string $site, string $path): ?array
    {
        $k = $site . '|' . strtolower(self::bare($path));
        if (array_key_exists($k, self::$disk)) { return self::$disk[$k]; }
        if (count(self::$disk) > 5000) { self::$disk = []; }
        $root = self::docroot($site);
        if ($root === null) { return self::$disk[$k] = null; }
        $rel = self::bare($path);
        if (strpos($rel, "\0") !== false || preg_match('#(?:^|/)\.\.(?:/|$)#', $rel)) {
            return self::$disk[$k] = ['exists' => false, 'file' => '', 'clean' => false, 'flagged' => false];
        }
        $file = rtrim($root, '/') . '/' . ltrim($rel, '/');
        $real = @realpath($file);
        $rr = @realpath($root);
        if ($real !== false) { $real = str_replace('\\', '/', $real); }
        if ($rr !== false) { $rr = str_replace('\\', '/', $rr); }
        if ($real === false || $rr === false || strpos($real, rtrim($rr, '/') . '/') !== 0 || !@is_file($real)) {
            return self::$disk[$k] = ['exists' => false, 'file' => $file, 'clean' => false, 'flagged' => false];
        }
        $clean = false; $flagged = false;
        try {
            $row = Database::fetchOne("SELECT id FROM threats WHERE file_path = ? AND status IN ('active','quarantined') LIMIT 1", [$real]);
            $flagged = (bool) $row;
        } catch (\Throwable $e) { $flagged = false; }
        if (!$flagged) {
            $sz = (int) @filesize($real);
            if ($sz <= self::HASH_MAX) {
                $body = (string) @file_get_contents($real, false, null, 0, self::HASH_MAX);
                $sha = hash('sha256', $body);
                try { $clean = Verdicts::isCleared($real, $sha) || OfficialChecksums::known($body); }
                catch (\Throwable $e) { $clean = false; }
            }
        }
        return self::$disk[$k] = ['exists' => true, 'file' => $real, 'clean' => $clean, 'flagged' => $flagged];
    }

    /** A site's document root: cPanel's userdata, else the web server's own config. null when not known. */
    public static function docroot(string $site): ?string
    {
        $site = strtolower($site);
        if (self::$docrootOverride !== null) { return self::$docrootOverride[$site] ?? null; }
        if (array_key_exists($site, self::$roots)) { return self::$roots[$site]; }
        $root = null;
        $bare = preg_replace('/^www\./', '', $site);
        $users = SiteLogs::domains();
        $ud = self::$userdataDir ?? SiteInventory::userdataDir();   // SERV-137: one place knows the path
        foreach ([$site, $bare, 'www.' . $bare] as $d) {
            $u = $users[$d] ?? null;
            if ($u === null || !preg_match('/^[a-z0-9_.-]+$/i', $u)) { continue; }
            foreach ([$d, $bare] as $f) {
                $t = (string) @file_get_contents("$ud/$u/$f", false, null, 0, 65536);
                if (preg_match('/^documentroot:\s*(\S+)/m', $t, $m) && $m[1][0] === '/') { $root = rtrim($m[1], '/'); break 2; }
            }
        }
        if ($root === null) {
            $conf = self::confRoots();
            $root = $conf[$site] ?? $conf[$bare] ?? $conf['www.' . $bare] ?? null;
        }
        if (count(self::$roots) > 2000) { self::$roots = []; }
        return self::$roots[$site] = $root;
    }

    /** server_name/ServerName => root/DocumentRoot from nginx and Apache configs. Bounded. */
    private static function confRoots(): array
    {
        if (self::$confRoots !== null) { return self::$confRoots; }
        $out = []; $n = 0;
        foreach (self::CONF_GLOBS as $g) {
            foreach (glob($g) ?: [] as $f) {
                if (++$n > self::CONF_MAX) { break 2; }
                $t = (string) @file_get_contents($f, false, null, 0, 262144);
                foreach (preg_split('/^\s*(?:<VirtualHost\b[^>]*>|server\s*\{)/mi', $t) ?: [] as $block) {
                    if (!preg_match('/^\s*(?:root|DocumentRoot)\s+"?([^";\s]+)/mi', $block, $r) || $r[1][0] !== '/') { continue; }
                    if (!preg_match_all('/^\s*(?:ServerName|ServerAlias|server_name)\s+([^;#\r\n]+)/mi', $block, $m)) { continue; }
                    foreach (preg_split('/\s+/', strtolower(implode(' ', $m[1]))) ?: [] as $d) {
                        $d = preg_replace('#^https?://|:\d+$|"#', '', (string) $d);
                        if (strpos((string) $d, '.') !== false && !isset($out[$d])) { $out[(string) $d] = rtrim($r[1], '/'); }
                    }
                }
            }
        }
        return self::$confRoots = $out;
    }
}
