<?php
// Database is optional at run time (class_exists guards below), but required
// here so the lib loads standalone and preflight's sibling check holds.
require_once __DIR__ . '/Database.php';
/**
 * ServerScrub -- one inventory of accounts, sites, domains and document roots
 * (SERV-137).
 *
 * Nine places read cPanel's own files for this: the scanner (accounts, every
 * document root), CMS Guard, the noscan marker, the own-domain check, the
 * cleaner's document-root test, the user report, the mail module, PHP
 * hardening and the link check -- and the real-time monitor, in Python. On a
 * server without cPanel every one of them saw nothing: no sites, no domains,
 * no document roots, so per-site features silently did not apply. Asked for
 * (18 Dec 2026): "there should be absolutely no difference in both
 * installations".
 *
 * This is now the only code that knows where those facts live:
 *
 *   - on cPanel: its account files and its userdata, read exactly as before;
 *   - elsewhere: Apache's and nginx's own configuration -- httpd.conf,
 *     apache2.conf, nginx.conf and what they Include -- with a site's owner
 *     being the owner of its document root;
 *   - with neither: the home directories, as accounts only, and the panel
 *     says the sites are unknown.
 *
 * A vhost that cannot be resolved is listed with the reason, never dropped.
 *
 * Bounded: config files only (2,000 files, 1 MB each, Include depth 8, no
 * glob outside /etc/httpd, /etc/apache2 and /etc/nginx); cPanel userdata
 * 20,000 files of 256 KB. It never walks /home.
 *
 * Built at most every 10 minutes, at once when a file it read has changed
 * (mtime), and on demand. The result is kept in database/site-inventory.json,
 * which monitor.py reads instead of cPanel's files.
 */

final class SiteInventory
{
    public const MAX_CONF_FILES     = 2000;
    public const MAX_CONF_BYTES     = 1048576;
    public const MAX_INCLUDE_DEPTH  = 8;
    public const MAX_USERDATA_FILES = 20000;
    public const MAX_USERDATA_BYTES = 262144;
    public const MAX_DOMAINS        = 200;
    public const TTL                = 600;
    /** Document roots owned below this uid are the server's, not a customer's. */
    public const MIN_UID            = 1000;
    /** Bumped when the shape of the cached result changes. */
    public const FORMAT             = 1;

    /** Test seams. '' is the real filesystem. */
    private static $root = '';
    private static $usersDir = null;
    private static $userdataDir = null;
    private static $cacheFile = null;
    /** @var array|null this process's copy */
    private static $mem = null;

    // A seam set (tests, or a caller pointing at other files) always reads
    // again: a cache file built a second earlier may not show a change made
    // in the same second (mtime granularity).
    public static function setRoot(?string $root): void { self::$root = rtrim((string) $root, '/'); self::reset(true); }
    public static function setCpanelUsersDir(?string $dir): void { self::$usersDir = $dir; self::reset(true); }
    public static function setUserdataDir(?string $dir): void { self::$userdataDir = $dir; self::reset(true); }
    public static function setCacheFile(?string $f): void { self::$cacheFile = $f; self::reset(true); }
    public static function reset(bool $rebuild = false): void { self::$mem = null; if ($rebuild) { self::$rebuild = true; } }
    /** @var bool the next get() builds, ignoring the cache file */
    private static $rebuild = false;

    /** cPanel's account files: one per account, DNS= lines are its domains. */
    public static function cpanelUsersDir(): string
    {
        if (self::$usersDir !== null) { return self::$usersDir; }
        $e = getenv('SG_CPUSERS_DIR');
        return $e !== false && $e !== '' ? $e : self::$root . '/var/cpanel/users';
    }

    /** cPanel's file for one account under a system root (NginxCache asks; one place knows the path). */
    public static function cpanelUserFile(string $sysRoot, string $user): string
    {
        return rtrim($sysRoot, '/') . '/var/cpanel/users/' . $user;
    }

    /**
     * cPanel account names under another system root (LogTrust's SG_SYS_ROOT
     * seam), straight from the directory listing; null when there is no
     * /var/cpanel/users there. Metadata only: one scandir.
     * @return array<string,int>|null name => index
     */
    public static function cpanelAccountNames(string $sysRoot): ?array
    {
        $cp = rtrim($sysRoot, '/') . '/var/cpanel/users';
        if (!is_dir($cp)) { return null; }
        return array_flip(array_values(array_filter((array) @scandir($cp), function ($n) { return $n !== '' && $n[0] !== '.'; })));
    }

    /** cPanel's userdata: one file per domain, naming its documentroot. */
    public static function userdataDir(): string
    {
        if (self::$userdataDir !== null) { return self::$userdataDir; }
        foreach (['SG_USERDATA_DIR', 'SG_NOSCAN_USERDATA'] as $k) {
            $e = getenv($k);
            if ($e !== false && $e !== '') { return $e; }
        }
        return self::$root . '/var/cpanel/userdata';
    }

    public static function cacheFile(): string
    {
        if (self::$cacheFile !== null) { return self::$cacheFile; }
        $e = getenv('SG_SITE_INVENTORY');
        if ($e !== false && $e !== '') { return $e; }
        return (defined('SG_ROOT') ? SG_ROOT : dirname(__DIR__, 2)) . '/database/site-inventory.json';
    }

    // ── Reading ──────────────────────────────────────────────────────────────

    /**
     * The inventory.
     *
     * @return array{format:int,key:string,built_at:int,source:string,sites_known:bool,
     *   accounts:array<string,array{home:?string,domains:string[],php:?string}>,
     *   sites:array<int,array<string,mixed>>,unresolved:array<int,array{file:string,reason:string}>,
     *   stamps:array<string,int>,files_read:int}
     */
    public static function get(bool $refresh = false): array
    {
        if (self::$rebuild) { $refresh = true; self::$rebuild = false; }
        if (!$refresh && self::$mem !== null && self::fresh(self::$mem)) { return self::$mem; }
        if (!$refresh) {
            $c = self::readCache();
            if ($c !== null && self::fresh($c)) { return self::$mem = $c; }
        }
        $inv = self::build();
        self::writeCache($inv);
        return self::$mem = $inv;
    }

    /** Is this cPanel's account list (authoritative), rather than a guess? */
    public static function accountsAuthoritative(): bool
    {
        return is_dir(self::cpanelUsersDir());
    }

    /** @return array<string,string> account => home */
    public static function accounts(): array
    {
        $out = [];
        foreach (self::get()['accounts'] as $u => $a) {
            if (!empty($a['home'])) { $out[(string) $u] = (string) $a['home']; }
        }
        return $out;
    }

    public static function isAccount(string $user): bool
    {
        return $user !== '' && isset(self::get()['accounts'][$user]);
    }

    /** @return array<string,true> every site's document root */
    public static function docroots(): array
    {
        $out = [];
        foreach (self::get()['sites'] as $s) {
            if (!empty($s['docroot'])) { $out[(string) $s['docroot']] = true; }
        }
        return $out;
    }

    /** The filesystem prefix the inventory reads under ('' outside tests). */
    public static function root(): string { return self::$root; }

    /** At most this many site roots are added to the scan and watch roots. */
    public const EXTRA_ROOTS_MAX = 500;

    /**
     * Site document roots that lie outside $roots, to be scanned and watched
     * as well (parity: on plain Linux a site at /srv/site was in no scan
     * root, so it was never scanned or watched). Plain Linux only: on cPanel
     * the scan roots are the operator's choice, as before (golden test).
     * Top-level folders (/srv, /usr) and /proc, /sys, /dev, /run are never
     * added; a root inside another is added once. Same rule as
     * monitor.py inventory_extra_roots().
     * @param string[] $roots
     * @return string[]
     */
    public static function extraRoots(array $roots): array
    {
        if (self::get()['source'] !== 'vhosts') { return []; }
        $base = array_map(function ($p) { return rtrim((string) $p, '/'); }, $roots);
        $docs = array_keys(self::docroots());
        sort($docs, SORT_STRING);
        $out = [];
        foreach ($docs as $d) {
            $d = rtrim((string) $d, '/');
            if ($d === '' || $d[0] !== '/' || substr_count($d, '/') < 2) { continue; }
            if (preg_match('#^/(?:proc|sys|dev|run)/#', $d)) { continue; }
            foreach (array_merge($base, $out) as $b) {
                if ($b !== '' && ($d === $b || strpos($d, $b . '/') === 0)) { continue 2; }
            }
            if (!is_dir(self::$root . $d)) { continue; }
            $out[] = $d;
            if (count($out) >= self::EXTRA_ROOTS_MAX) { break; }
        }
        return $out;
    }

    /**
     * The account's domains (main, addon, parked, sub -- or on plain Linux
     * every ServerName and alias of the sites it owns). Null when unknown.
     * @return string[]|null
     */
    public static function domainsFor(string $user): ?array
    {
        $a = self::get()['accounts'][$user] ?? null;
        return $a && !empty($a['domains']) ? array_values($a['domains']) : null;
    }

    /** The account's PHP version or handler, when known. */
    public static function phpFor(string $user): ?string
    {
        $a = self::get()['accounts'][$user] ?? null;
        return $a && isset($a['php']) && $a['php'] !== '' ? (string) $a['php'] : null;
    }

    /** @return array<int,array<string,mixed>> */
    public static function sites(): array { return self::get()['sites']; }

    /** Sites of one account. @return array<int,array<string,mixed>> */
    public static function sitesOf(string $user): array
    {
        return array_values(array_filter(self::get()['sites'], function ($s) use ($user) { return $s['owner'] === $user; }));
    }

    /** The site serving $domain (its name or an alias), or null. */
    public static function siteForDomain(string $domain): ?array
    {
        $d = strtolower(rtrim($domain, '.'));
        foreach (self::get()['sites'] as $s) {
            if ($s['domain'] === $d || in_array($d, (array) $s['aliases'], true)) { return $s; }
        }
        return null;
    }

    /** The site whose document root holds $path (the deepest one), or null. */
    public static function siteForPath(string $path): ?array
    {
        $best = null;
        $p = rtrim(str_replace('\\', '/', $path), '/') . '/';
        foreach (self::get()['sites'] as $s) {
            $d = rtrim((string) $s['docroot'], '/') . '/';
            if (strpos($p, $d) === 0 && ($best === null || strlen($d) > strlen(rtrim($best['docroot'], '/') . '/'))) { $best = $s; }
        }
        return $best;
    }

    /** Vhost files or entries that could not be turned into a site, with why. */
    public static function unresolved(): array { return self::get()['unresolved']; }

    /** Are sites known at all? False: accounts from home directories only ("sites unknown"). */
    public static function sitesKnown(): bool { return (bool) self::get()['sites_known']; }

    /** 'cpanel' | 'vhosts' | 'homes'. */
    public static function source(): string { return (string) self::get()['source']; }

    // ── Building ─────────────────────────────────────────────────────────────

    /** Read everything now. */
    public static function build(): array
    {
        $inv = ['format' => self::FORMAT, 'key' => self::key(), 'built_at' => time(), 'source' => 'homes',
                'sites_known' => false, 'accounts' => [], 'sites' => [], 'unresolved' => [], 'stamps' => [],
                'files_read' => 0];
        if (is_dir(self::cpanelUsersDir()) || is_dir(self::userdataDir())) {
            self::buildCpanel($inv);
        } else {
            self::buildVhosts($inv);
        }
        self::addHomes($inv);
        ksort($inv['accounts']);
        usort($inv['sites'], function (array $a, array $b): int {
            return [$a['owner'], $a['domain'], $a['docroot']] <=> [$b['owner'], $b['domain'], $b['docroot']];
        });
        return $inv;
    }

    /** cPanel: exactly what the nine readers read before (SERV-137 req. 1). */
    private static function buildCpanel(array &$inv): void
    {
        $inv['source'] = 'cpanel';
        $inv['sites_known'] = true;
        $users = self::cpanelUsersDir();
        self::stamp($inv, $users);
        foreach ((array) @scandir($users) as $u) {
            if (!is_string($u) || $u === '.' || $u === '..' || $u === 'root') { continue; }
            $f = $users . '/' . $u;
            if (!is_file($f)) { continue; }
            self::stamp($inv, $f);
            [$domains, $php] = self::readCpanelUser($f);
            $inv['accounts'][$u] = ['home' => self::homeOf($u), 'domains' => $domains, 'php' => $php];
        }

        $ud = self::userdataDir();
        self::stamp($inv, $ud);
        $n = 0;
        foreach ((array) @scandir($ud) as $u) {
            if (!is_string($u) || $u === '.' || $u === '..' || !is_dir($ud . '/' . $u)) { continue; }
            self::stamp($inv, $ud . '/' . $u);
            foreach ((array) @scandir($ud . '/' . $u) as $name) {
                if (!is_string($name) || $name === '.' || $name === '..') { continue; }
                if (++$n > self::MAX_USERDATA_FILES) { break 2; }
                if (preg_match('/\.(?:cache|lock|json|db|yaml)$/', $name)) { continue; }
                $f = $ud . '/' . $u . '/' . $name;
                if (!is_file($f) || is_link($f)) { continue; }
                if ((int) @filesize($f) > self::MAX_USERDATA_BYTES) {
                    $inv['unresolved'][] = ['file' => $f, 'reason' => 'larger than 256 KB, not read'];
                    continue;
                }
                $body = (string) @file_get_contents($f);
                $inv['files_read']++;
                if (!preg_match('/^\s*documentroot:\s*(.+)$/m', $body, $m)) { continue; }   // main, cache: no site
                $doc = rtrim(trim($m[1], " \t\r\"'"), '/');
                if ($doc === '' || !self::absolute($doc)) {
                    $inv['unresolved'][] = ['file' => $f, 'reason' => 'documentroot is not an absolute path'];
                    continue;
                }
                $domain  = preg_match('/^\s*servername:\s*(\S+)/m', $body, $sn) ? strtolower(trim($sn[1], "\"'")) : $name;
                $aliases = [];
                if (preg_match('/^\s*serveralias:\s*(.+)$/m', $body, $sa)) {
                    foreach (preg_split('/\s+/', trim($sa[1], " \t\r\"'")) ?: [] as $a) {
                        if ($a !== '' && strtolower($a) !== $domain) { $aliases[] = strtolower($a); }
                    }
                }
                $php = preg_match('/^\s*phpversion:\s*(\S+)/m', $body, $pv) ? trim($pv[1], "\"'") : null;
                $log = null;
                if (preg_match('/^\s*-?\s*target:\s*(\S+domlogs\S+)/m', $body, $lg)) { $log = trim($lg[1], "\"'"); }
                $inv['sites'][] = [
                    'owner'   => $u, 'domain' => $domain, 'aliases' => array_values(array_unique($aliases)),
                    'docroot' => $doc, 'php' => $php, 'log' => $log, 'source' => 'cPanel',
                    'file'    => $f, 'ssl' => substr($name, -4) === '_SSL',
                ];
            }
        }
        // A domain's _SSL twin is the same site: one row, as the panel shows it.
        $seen = [];
        $keep = [];
        foreach ($inv['sites'] as $s) {
            $k = $s['owner'] . "\0" . $s['domain'] . "\0" . $s['docroot'];
            if (isset($seen[$k])) { continue; }
            $seen[$k] = true;
            unset($s['ssl']);
            $keep[] = $s;
        }
        $inv['sites'] = $keep;
    }

    /** @return array{0:string[],1:?string} domains (DNS=, DNSn=) and PHPVERSION */
    private static function readCpanelUser(string $f): array
    {
        if (is_link($f) || !is_readable($f) || (int) @filesize($f) > self::MAX_USERDATA_BYTES) { return [[], null]; }
        $domains = [];
        $php = null;
        foreach (preg_split('/\r?\n/', (string) @file_get_contents($f)) ?: [] as $line) {
            $line = trim($line);
            if (preg_match('/^DNS\d*=([a-z0-9][a-z0-9.-]{0,252})$/i', $line, $d) && count($domains) < self::MAX_DOMAINS) {
                $domains[strtolower($d[1])] = true;
            } elseif (preg_match('/^PHPVERSION=(.+)$/', $line, $p)) {
                $php = trim($p[1]);
            }
        }
        return [array_keys($domains), $php];
    }

    /** Plain Linux: Apache's and nginx's vhosts. */
    private static function buildVhosts(array &$inv): void
    {
        $st = ['files' => 0, 'seen' => []];
        $found = false;
        $sites = [];
        foreach (['/etc/httpd/conf/httpd.conf' => '/etc/httpd', '/etc/apache2/apache2.conf' => '/etc/apache2'] as $main => $sr) {
            if (!is_file(self::$root . $main)) { continue; }
            $found = true;
            $env = self::apacheEnvvars($sr);
            $ctx = ['sr' => $sr, 'env' => $env, 'global' => ['docroot' => null, 'name' => null]];
            self::readApache(self::$root . $main, 0, $ctx, $st, $inv, $sites);
            // httpd.conf's own DocumentRoot is the site every unmatched name gets.
            if ($ctx['global']['docroot'] !== null) {
                $sites[] = ['kind' => 'Apache vhost', 'file' => self::$root . $main, 'names' => array_filter([$ctx['global']['name']]),
                            'docroot' => $ctx['global']['docroot'], 'php' => null, 'log' => null, 'default' => true];
            }
        }
        if (is_file(self::$root . '/etc/nginx/nginx.conf')) {
            $found = true;
            self::readNginx(self::$root . '/etc/nginx/nginx.conf', 0, $st, $inv, $sites);
        }
        $inv['files_read'] = $st['files'];
        if (!$found) { return; }
        $inv['source'] = 'vhosts';
        $inv['sites_known'] = true;
        self::resolveSites($inv, $sites);
    }

    /** Turn parsed vhosts into sites with owners, merging port 80/443 twins. */
    private static function resolveSites(array &$inv, array $raw): void
    {
        $byKey = [];
        $named = [];
        foreach ($raw as $v) {
            foreach ($v['names'] as $n) { $named[$n] = true; }
        }
        foreach ($raw as $v) {
            $names = array_values(array_unique($v['names']));
            if (empty($v['docroot'])) {
                // A redirect-only vhost (port 80 to https) for a name another
                // vhost serves is that site, not a second one.
                $other = false;
                foreach ($names as $n) {
                    foreach ($raw as $w) { if ($w !== $v && !empty($w['docroot']) && in_array($n, $w['names'], true)) { $other = true; } }
                }
                if (!$other) {
                    $inv['unresolved'][] = ['file' => $v['file'], 'reason' => 'no document root (redirect or proxy only): '
                                           . ($names ? implode(' ', $names) : 'no server name')];
                }
                continue;
            }
            $doc = rtrim($v['docroot'], '/');
            if ($doc === '' || !self::absolute($doc)) {
                $inv['unresolved'][] = ['file' => $v['file'], 'reason' => 'document root is not an absolute path: ' . $v['docroot']];
                continue;
            }
            $k = $doc . "\0" . ($names[0] ?? '');
            if (isset($byKey[$k])) {
                $byKey[$k]['aliases'] = array_values(array_unique(array_merge($byKey[$k]['aliases'], array_slice($names, 1))));
                $byKey[$k]['php'] = $byKey[$k]['php'] ?? $v['php'];
                $byKey[$k]['log'] = $byKey[$k]['log'] ?? $v['log'];
                continue;
            }
            $owner = self::ownerOf($doc);
            if ($owner === null) {
                $inv['unresolved'][] = ['file' => $v['file'], 'reason' => 'document root ' . $doc . ' does not exist'
                                       . ($names ? ' (' . implode(' ', $names) . ')' : '')];
                continue;
            }
            $byKey[$k] = ['owner' => $owner, 'domain' => $names[0] ?? '(default)', 'aliases' => array_slice($names, 1),
                          'docroot' => $doc, 'php' => $v['php'], 'log' => $v['log'], 'source' => $v['kind'], 'file' => $v['file']];
        }
        foreach ($byKey as $s) {
            $inv['sites'][] = $s;
            if ($s['owner'] === 'server') { continue; }
            $u = $s['owner'];
            if (!isset($inv['accounts'][$u])) {
                $inv['accounts'][$u] = ['home' => self::homeOf($u), 'domains' => [], 'php' => null];
            }
            foreach (array_merge([$s['domain']], $s['aliases']) as $d) {
                if (self::isHostname($d) && count($inv['accounts'][$u]['domains']) < self::MAX_DOMAINS
                    && !in_array($d, $inv['accounts'][$u]['domains'], true)) {
                    $inv['accounts'][$u]['domains'][] = $d;
                }
            }
            if ($inv['accounts'][$u]['php'] === null && $s['php'] !== null) { $inv['accounts'][$u]['php'] = $s['php']; }
        }
    }

    /**
     * Who a document root belongs to: its owner's name, or 'server' for root
     * and system users (below MIN_UID, unless listed in site_owner_users).
     * Null when it does not exist.
     */
    private static function ownerOf(string $doc): ?string
    {
        $path = self::$root . $doc;
        if (!is_dir($path)) { return null; }
        $uid = @fileowner($path);
        if ($uid === false) { return null; }
        $name = null;
        if (function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid((int) $uid);
            if (is_array($pw) && !empty($pw['name'])) { $name = (string) $pw['name']; }
        }
        $extra = [];
        if (class_exists('Database', false)) {
            foreach (explode(',', (string) (Database::setting('site_owner_users', '') ?? '')) as $x) {
                if (trim($x) !== '') { $extra[] = trim($x); }
            }
        }
        if ($name !== null && in_array($name, $extra, true)) { return $name; }
        if ((int) $uid < self::MIN_UID || $name === null) { return 'server'; }
        return $name;
    }

    /** Home directories as accounts: the only answer with no cPanel and no vhosts. */
    private static function addHomes(array &$inv): void
    {
        if ($inv['source'] === 'cpanel' && $inv['accounts']) { return; }
        foreach (self::scanRoots() as $root) {
            foreach ((array) @scandir($root) as $f) {
                if (!is_string($f) || $f === '.' || $f === '..' || strpos($f, '.') === 0) { continue; }
                $dir = $root . '/' . $f;
                if (!is_dir($dir) || is_link($dir)) { continue; }
                if (!isset($inv['accounts'][$f])) { $inv['accounts'][$f] = ['home' => $dir, 'domains' => [], 'php' => null]; }
                elseif (empty($inv['accounts'][$f]['home'])) { $inv['accounts'][$f]['home'] = $dir; }
            }
        }
    }

    private static function homeOf(string $user): ?string
    {
        foreach (self::scanRoots() as $root) {
            if (is_dir($root . '/' . $user)) { return $root . '/' . $user; }
        }
        $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($user) : false;
        if (is_array($pw) && !empty($pw['dir']) && is_dir(self::$root . $pw['dir'])) {
            return rtrim($pw['dir'], '/');
        }
        return null;
    }

    /** @return string[] */
    private static function scanRoots(): array
    {
        $raw = '/home';
        if (class_exists('Database', false)) { $raw = (string) (Database::setting('scan_paths', '/home') ?? '/home'); }
        $out = [];
        foreach (explode(',', $raw) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p !== '' && is_dir(self::$root . $p)) { $out[] = self::$root . $p; }
        }
        return $out;
    }

    // ── Apache ───────────────────────────────────────────────────────────────

    /** Debian's ${APACHE_LOG_DIR} and friends, from envvars. */
    private static function apacheEnvvars(string $sr): array
    {
        $env = [];
        $f = self::$root . $sr . '/envvars';
        if (!is_file($f) || (int) @filesize($f) > self::MAX_CONF_BYTES) { return $env; }
        foreach ((array) @file($f, FILE_IGNORE_NEW_LINES) as $l) {
            if (preg_match('/^\s*export\s+([A-Z_][A-Z0-9_]*)=["\']?([^"\'$\s]*)/', (string) $l, $m)) { $env[$m[1]] = $m[2]; }
        }
        return $env;
    }

    private static function readApache(string $file, int $depth, array &$ctx, array &$st, array &$inv, array &$sites): void
    {
        $text = self::readConf($file, $st, $inv);
        if ($text === null) { return; }
        $parsed = self::parseApache($text, $ctx['env']);
        if ($parsed['error'] !== '') {
            $inv['unresolved'][] = ['file' => $file, 'reason' => 'not read: ' . $parsed['error']];
            return;
        }
        if ($parsed['serverroot'] !== null) { $ctx['sr'] = $parsed['serverroot']; }
        if ($parsed['global_docroot'] !== null) { $ctx['global']['docroot'] = $parsed['global_docroot']; }
        if ($parsed['global_name'] !== null) { $ctx['global']['name'] = $parsed['global_name']; }
        foreach ($parsed['vhosts'] as $v) { $v['file'] = $file; $v['kind'] = 'Apache vhost'; $sites[] = $v; }
        foreach ($parsed['includes'] as $inc) {
            foreach (self::expandInclude($inc, $ctx['sr'], $file, $depth, $inv) as $f) {
                self::readApache($f, $depth + 1, $ctx, $st, $inv, $sites);
            }
        }
    }

    /**
     * One Apache config file, parsed. Pure: no filesystem.
     *
     * @return array{error:string,vhosts:array,includes:string[],serverroot:?string,global_docroot:?string,global_name:?string}
     */
    public static function parseApache(string $text, array $env = []): array
    {
        $out = ['error' => '', 'vhosts' => [], 'includes' => [], 'serverroot' => null,
                'global_docroot' => null, 'global_name' => null];
        $text = preg_replace('/\\\\\r?\n/', ' ', $text);            // line continuations
        $text = preg_replace_callback('/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/', function ($m) use ($env) {
            return $env[$m[1]] ?? $m[0];
        }, (string) $text);
        $cur = null;
        $open = 0;
        foreach (preg_split('/\r?\n/', (string) $text) ?: [] as $i => $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') { continue; }
            if (preg_match('#^<VirtualHost\b#i', $line)) {
                if ($cur !== null) { $out['error'] = 'nested <VirtualHost> at line ' . ($i + 1); return $out; }
                $cur = ['names' => [], 'docroot' => null, 'php' => null, 'log' => null, 'line' => $i + 1];
                continue;
            }
            if (preg_match('#^</VirtualHost>#i', $line)) {
                if ($cur === null) { $out['error'] = '</VirtualHost> without <VirtualHost> at line ' . ($i + 1); return $out; }
                $out['vhosts'][] = $cur;
                $cur = null;
                continue;
            }
            if (preg_match('#^<(?!/)([A-Za-z]+)#', $line)) { $open++; }
            elseif (preg_match('#^</#', $line)) { $open--; }
            if (!preg_match('/^(\S+)\s*(.*)$/', $line, $m)) { continue; }
            $dir  = strtolower($m[1]);
            $args = self::args($m[2]);
            if ($dir === 'include' || $dir === 'includeoptional') {
                if (isset($args[0])) { $out['includes'][] = $args[0]; }
                continue;
            }
            if ($cur === null) {
                if ($dir === 'serverroot' && isset($args[0])) { $out['serverroot'] = rtrim($args[0], '/'); }
                if ($dir === 'documentroot' && isset($args[0]) && $open <= 0) { $out['global_docroot'] = $args[0]; }
                if ($dir === 'servername' && isset($args[0])) { $out['global_name'] = self::hostOnly($args[0]); }
                continue;
            }
            switch ($dir) {
                case 'servername':
                    if (isset($args[0])) { array_unshift($cur['names'], self::hostOnly($args[0])); }
                    break;
                case 'serveralias':
                    foreach ($args as $a) { $cur['names'][] = self::hostOnly($a); }
                    break;
                case 'documentroot':
                    if (isset($args[0])) { $cur['docroot'] = $args[0]; }
                    break;
                case 'customlog':
                case 'transferlog':
                    if ($cur['log'] === null && isset($args[0]) && $args[0][0] !== '|') { $cur['log'] = $args[0]; }
                    break;
                case 'sethandler':
                case 'proxypassmatch':
                case 'addhandler':
                case 'fcgiwrapper':
                    $all = implode(' ', $args);
                    if ($cur['php'] === null && preg_match('/php|fcgi|proxy:unix/i', $all)) { $cur['php'] = $all; }
                    break;
            }
        }
        if ($cur !== null) { $out['error'] = '<VirtualHost> at line ' . $cur['line'] . ' is never closed'; return $out; }
        foreach ($out['vhosts'] as &$v) { $v['names'] = array_values(array_unique(array_filter($v['names']))); unset($v['line']); }
        unset($v);
        return $out;
    }

    // ── nginx ────────────────────────────────────────────────────────────────

    private static function readNginx(string $file, int $depth, array &$st, array &$inv, array &$sites): void
    {
        $text = self::readConf($file, $st, $inv);
        if ($text === null) { return; }
        $parsed = self::parseNginx($text);
        if ($parsed['error'] !== '') {
            $inv['unresolved'][] = ['file' => $file, 'reason' => 'not read: ' . $parsed['error']];
            return;
        }
        foreach ($parsed['servers'] as $v) { $v['file'] = $file; $v['kind'] = 'nginx vhost'; $sites[] = $v; }
        foreach ($parsed['includes'] as $inc) {
            foreach (self::expandInclude($inc, '/etc/nginx', $file, $depth, $inv) as $f) {
                self::readNginx($f, $depth + 1, $st, $inv, $sites);
            }
        }
    }

    /**
     * One nginx config file, parsed. Pure: no filesystem. A server block is
     * read at its own level (server_name, root, access_log) and fastcgi_pass
     * anywhere inside it; a root only inside `location /` counts when the
     * server has none.
     *
     * @return array{error:string,servers:array,includes:string[]}
     */
    public static function parseNginx(string $text): array
    {
        $out = ['error' => '', 'servers' => [], 'includes' => []];
        $tokens = self::nginxTokens($text);
        $stack = [];            // block names
        $stmt = [];
        $srv = null;
        $srvDepth = -1;
        foreach ($tokens as $t) {
            if ($t === '{') {
                $name = strtolower($stmt[0] ?? '');
                $stack[] = ['name' => $name, 'args' => array_slice($stmt, 1)];
                if ($name === 'server' && $srv === null) {
                    $srv = ['names' => [], 'docroot' => null, 'locroot' => null, 'php' => null, 'log' => null];
                    $srvDepth = count($stack);
                }
                $stmt = [];
                continue;
            }
            if ($t === '}') {
                if (!$stack) { $out['error'] = 'unbalanced "}"'; return $out; }
                if ($srv !== null && count($stack) === $srvDepth) {
                    if ($srv['docroot'] === null) { $srv['docroot'] = $srv['locroot']; }
                    unset($srv['locroot']);
                    $srv['names'] = array_values(array_unique(array_filter($srv['names'])));
                    $out['servers'][] = $srv;
                    $srv = null;
                    $srvDepth = -1;
                }
                array_pop($stack);
                $stmt = [];
                continue;
            }
            if ($t === ';') {
                $d = strtolower($stmt[0] ?? '');
                $a = array_slice($stmt, 1);
                $stmt = [];
                if ($d === 'include' && isset($a[0])) { $out['includes'][] = $a[0]; continue; }
                if ($srv === null) { continue; }
                $level = count($stack) - $srvDepth;            // 0: the server block itself
                if ($d === 'server_name' && $level === 0) {
                    foreach ($a as $n) { if ($n !== '_' && $n !== '""') { $srv['names'][] = self::hostOnly($n); } }
                } elseif ($d === 'root' && isset($a[0])) {
                    if ($level === 0) { $srv['docroot'] = $a[0]; }
                    elseif ($srv['locroot'] === null && ($stack[count($stack) - 1]['args'] ?? []) === ['/']) { $srv['locroot'] = $a[0]; }
                } elseif ($d === 'access_log' && $level === 0 && isset($a[0]) && $a[0] !== 'off' && $srv['log'] === null) {
                    $srv['log'] = $a[0];
                } elseif ($d === 'fastcgi_pass' && isset($a[0]) && $srv['php'] === null) {
                    $srv['php'] = $a[0];
                }
                continue;
            }
            $stmt[] = $t;
        }
        if ($stack) { $out['error'] = 'a block is never closed ("' . $stack[count($stack) - 1]['name'] . '")'; }
        return $out;
    }

    /** @return string[] words, quoted strings unquoted, and { } ; */
    private static function nginxTokens(string $text): array
    {
        $out = [];
        $len = strlen($text);
        $i = 0;
        while ($i < $len) {
            $c = $text[$i];
            if ($c === '#') { while ($i < $len && $text[$i] !== "\n") { $i++; } continue; }
            if (ctype_space($c)) { $i++; continue; }
            if ($c === '{' || $c === '}' || $c === ';') { $out[] = $c; $i++; continue; }
            if ($c === '"' || $c === "'") {
                $j = $i + 1;
                $s = '';
                while ($j < $len && $text[$j] !== $c) { if ($text[$j] === '\\' && $j + 1 < $len) { $j++; } $s .= $text[$j]; $j++; }
                $out[] = $s;
                $i = $j + 1;
                continue;
            }
            $j = $i;
            while ($j < $len && !ctype_space($text[$j]) && strpos('{};', $text[$j]) === false) { $j++; }
            $out[] = substr($text, $i, $j - $i);
            $i = $j;
        }
        return $out;
    }

    // ── Shared ───────────────────────────────────────────────────────────────

    /** A config file's text, within the bounds; null when skipped. */
    private static function readConf(string $file, array &$st, array &$inv): ?string
    {
        $real = realpath($file);
        if ($real === false) { return null; }
        if (isset($st['seen'][$real])) { return null; }          // an Include loop
        $st['seen'][$real] = true;
        if (++$st['files'] > self::MAX_CONF_FILES) {
            if ($st['files'] === self::MAX_CONF_FILES + 1) {
                $inv['unresolved'][] = ['file' => $file, 'reason' => 'more than ' . self::MAX_CONF_FILES . ' config files: the rest were not read'];
            }
            return null;
        }
        if ((int) @filesize($file) > self::MAX_CONF_BYTES) {
            $inv['unresolved'][] = ['file' => $file, 'reason' => 'larger than 1 MB, not read'];
            return null;
        }
        $t = @file_get_contents($file);
        if ($t === false) {
            $inv['unresolved'][] = ['file' => $file, 'reason' => 'could not be read'];
            return null;
        }
        self::stamp($inv, $file);
        self::stamp($inv, dirname($file));
        return $t;
    }

    /**
     * An Include, as files. Relative to the server root; globs only inside
     * /etc/httpd, /etc/apache2 and /etc/nginx; depth at most 8.
     * @return string[]
     */
    private static function expandInclude(string $pat, string $sr, string $from, int $depth, array &$inv): array
    {
        if ($depth + 1 > self::MAX_INCLUDE_DEPTH) {
            $inv['unresolved'][] = ['file' => $from, 'reason' => 'Include deeper than ' . self::MAX_INCLUDE_DEPTH . ' levels: ' . $pat];
            return [];
        }
        $p = $pat[0] === '/' ? $pat : rtrim($sr, '/') . '/' . $pat;
        $p = self::normalise($p);
        // RHEL nginx loads its modules from here: load_module lines only, never
        // a server block, so not reading it loses nothing and is not worth a line.
        if (preg_match('#^/usr/share/nginx/modules/#', $p)) { return []; }
        if (!preg_match('#^/etc/(?:httpd|apache2|nginx)(?:/|$)#', $p)) {
            $inv['unresolved'][] = ['file' => $from, 'reason' => 'Include outside /etc/httpd, /etc/apache2 and /etc/nginx not followed: ' . $pat];
            return [];
        }
        $full = self::$root . $p;
        if (is_dir($full)) { $full .= '/*'; }
        $files = strpbrk($full, '*?[') !== false ? (glob($full) ?: []) : (is_file($full) ? [$full] : []);
        sort($files);
        return array_values(array_filter($files, 'is_file'));
    }

    private static function normalise(string $p): string
    {
        $out = [];
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.') { continue; }
            if ($seg === '..') { array_pop($out); continue; }
            $out[] = $seg;
        }
        return '/' . implode('/', $out);
    }

    /** @return string[] */
    private static function args(string $s): array
    {
        preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"|(\S+)/', $s, $m, PREG_SET_ORDER);
        $out = [];
        foreach ($m as $x) { $out[] = isset($x[2]) && $x[2] !== '' ? $x[2] : stripcslashes($x[1]); }
        return $out;
    }

    private static function hostOnly(string $n): string
    {
        $n = strtolower(trim($n, "\"' "));
        $n = (string) preg_replace('#^[a-z]+://#', '', $n);
        return (string) preg_replace('/:\d+$/', '', $n);
    }

    /** An absolute path (a drive-letter path too, so the fixtures run on a Windows checkout). */
    private static function absolute(string $p): bool
    {
        return $p !== '' && ($p[0] === '/' || (bool) preg_match('#^[A-Za-z]:[\\\\/]#', $p));
    }

    private static function isHostname(string $d): bool
    {
        return strlen($d) <= 253 && (bool) preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $d);
    }

    private static function stamp(array &$inv, string $path): void
    {
        $m = @filemtime($path);
        if ($m !== false) { $inv['stamps'][$path] = (int) $m; }
    }

    /** What the cache was built from; a different seam is a different inventory. */
    private static function key(): string
    {
        return md5(self::$root . "\0" . self::cpanelUsersDir() . "\0" . self::userdataDir() . "\0" . self::FORMAT);
    }

    /** Young enough, built from the same places, and nothing it read has changed. */
    private static function fresh(array $inv): bool
    {
        if (($inv['format'] ?? 0) !== self::FORMAT || ($inv['key'] ?? '') !== self::key()) { return false; }
        if (time() - (int) ($inv['built_at'] ?? 0) >= self::TTL) { return false; }
        $built = (int) ($inv['built_at'] ?? 0);
        $now   = time();
        foreach ((array) ($inv['stamps'] ?? []) as $p => $m) {
            clearstatcache(false, (string) $p);
            if (@filemtime((string) $p) !== (int) $m) { return false; }
            // Changed in the second the build ran: a site added later in that
            // second leaves the same mtime (one-second resolution), so this
            // build may have missed it. Build again once the second has
            // passed. A future mtime (clock skew) is not chased.
            if ((int) $m >= $built && (int) $m <= $now) { return false; }
        }
        // Something that did not exist when it was built (cPanel installed since).
        if (($inv['source'] ?? '') !== 'cpanel' && (is_dir(self::cpanelUsersDir()) || is_dir(self::userdataDir()))) { return false; }
        return true;
    }

    private static function readCache(): ?array
    {
        $f = self::cacheFile();
        if (!is_file($f) || (int) @filesize($f) > 64 * 1048576) { return null; }
        $j = json_decode((string) @file_get_contents($f), true);
        return is_array($j) && isset($j['accounts'], $j['sites']) ? $j : null;
    }

    private static function writeCache(array $inv): void
    {
        $f = self::cacheFile();
        if (!is_dir(dirname($f))) { return; }
        $tmp = $f . '.' . getmypid() . '.tmp';
        if (@file_put_contents($tmp, json_encode($inv, JSON_UNESCAPED_SLASHES)) === false) { @unlink($tmp); return; }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $f)) { @unlink($tmp); }
    }
}
