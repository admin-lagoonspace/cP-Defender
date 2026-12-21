<?php
/**
 * VaultKit — the attacker's "vault" kit in WordPress uploads (prod, 16 Dec 2026).
 *
 * Found on one site: wp-content/uploads/.<random>/ held manifest_latest.json
 * (keys v, cms, vault_relpath, vault_abs, ts, ts_close, files[] with a role
 * per file -- index, ttc_dashicons, pseudo_php, wp_lifecycle_load,
 * wp_lifecycle_plugin -- and target, pre_md5, post_md5, backup_blob), a
 * history/ folder, a LATEST file, and read-only (0444) PHP blobs under fake
 * extensions (.jpeg, .old, .dat). The payload sat at
 * uploads/.static/fonts/.core.ttc, plain text where a font belongs, and the
 * kit's snapshots at uploads/.cache/assets/.<hex>/.<hex>/.<hex>/.<hex>/
 * {pre_sed,post_sed,full_snapshot}_<date>_<hash>.zip.
 *
 * Every part is judged by structure or place, never by a name alone:
 *   vault_kit_manifest  the manifest, by its JSON structure (critical)
 *   vault_kit_file      any file in a dot-folder of uploads/ that holds such a
 *                       manifest, or under four nested .<6 hex> folders (critical)
 *   vault_kit_payload   .core.ttc in uploads/ that is not a font (critical)
 *   vault_kit_snapshot  the kit's snapshot zips in the nested hex folders (high)
 *   vault_kit_target    a site file the manifest says it changed, still with the
 *                       kit's post_md5: REPORTED, never moved -- it may be
 *                       index.php or a plugin the site needs (high, report only)
 * The kit's own parts are SERV-45 indicators: quarantined with a copy kept,
 * never deleted, never learned from (a snapshot is a copy of the customer's
 * site). Mirrored for the monitor by vault_kit() in backend/daemon/monitor.py.
 *
 * A second site (17 Dec 2026) had the same kit elsewhere: the manifest in
 * var/cache/.<12 random>/, backups in runtime/cache/.26inj_bak/ and
 * uploads/.static/vendor/, the payload at cache/.sys.ttc, and the pseudo_php
 * files under .woff2/.webp/.png names two or more .<6 hex> folders deep. So
 * nothing here depends on wp-content/uploads any more:
 *   - a manifest is any .json in a dot-folder anywhere, by structure;
 *   - a vault is any dot-folder (up to 4 levels above a file) holding one;
 *   - a backup is any file a manifest names as backup_blob (registered when
 *     the manifest is read, and recorded at once);
 *   - the payload is any dot-named font file (.ttc .ttf .otf .woff .woff2)
 *     that is not a font;
 *   - the nest is two or more .<6 hex> folders in a row, anywhere.
 * 0 of 63 gated plugins and core have a dot-named font or such a nest.
 *
 * Bounded: a manifest is read up to 256 KB and 500 entries; a vault folder is
 * walked 6 levels and 2,000 entries in all; a dot-folder is asked for at most
 * 20 .json files.
 *
 * The "entry registry" kit (prod, 17 Dec 2026) is judged here too, so every
 * caller of judge() sees it: docroot/image/g_entry_registry.json, JSON
 * {version, entries[{slot, action:"created", dir, path, rel_path, url}]},
 * listed the shells it planted at docroot/<2-6 random chars>/index.php. Beside
 * it: app.php (405 bytes) and app.php.bak, a .b26_sed_bak/ folder and a
 * log.txt of print_r() dumps ("Array ( [data] => ...").
 *   entry_registry          the registry, by structure, any name (critical)
 *   entry_registry_shell    a file it lists as "created": PHP, inside the
 *                           registry's account home, not in the site root,
 *                           wp-admin or wp-includes (critical)
 *   entry_registry_file     PHP named app.php* beside the registry, and files
 *                           in a *sed_bak dot-folder beside it (critical)
 *   entry_registry_target   a listed file that fails those checks (report only)
 *   entry_registry_log      log.txt of print_r dumps beside it (report only)
 * A .json is read 4 KB first and parsed only if "entries" is in it; at most
 * 256 KB and 500 entries, as a manifest.
 */

declare(strict_types=1);

class VaultKit
{
    public const ROLES = ['index', 'ttc_dashicons', 'pseudo_php', 'wp_lifecycle_load', 'wp_lifecycle_plugin'];
    public const RULES = ['vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot'];
    public const MANIFEST_MAX = 262144;
    public const ENTRIES_MAX = 500;
    public const WALK_MAX = 2000;
    public const DEPTH_MAX = 6;

    /** wp-content/uploads/.<d>/... : group 1 the uploads folder, group 2 the dot-folder. */
    private const IN_DOTDIR = '#^(.*/wp-content/uploads)/(\.[^/]+)/.+$#';
    private const HEXNEST   = '#(?:/\.[0-9a-f]{6}){2,}/#i';
    private const DOTFONT   = '#/\.[^/]*\.(?:ttc|ttf|otf|woff2?)$#i';
    private const JSON_ASK  = 20;
    private const SNAPSHOT  = '#/(?:pre_sed|post_sed|full_snapshot)_[0-9][0-9_-]{5,}_[0-9a-f]{6,64}\.zip$#i';

    /** Font magic: TrueType collection, TrueType, OpenType, Apple. */
    private const FONT_MAGIC = ["ttcf", "\x00\x01\x00\x00", 'OTTO', 'true', 'typ1', 'wOFF', 'wOF2'];

    /** @var array<string, string> backup_blob path => manifest that names it */
    private static array $blobs = [];

    /** @var array<string, string> planted path => registry that lists it */
    private static array $planted = [];

    public const REGISTRY_RULES = ['entry_registry', 'entry_registry_shell', 'entry_registry_file'];
    public const REGISTRY_REPORT = ['entry_registry_target', 'entry_registry_log'];
    private const REG_HEAD = 4096;
    private const REG_PHP = '#\.(?:php\d?|phtml|phar|inc)$#i';

    /** Name only, no syscall: could the walk need judge() for this path? */
    public static function mayBeKit(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        return strpos($p, '/.') !== false || isset(self::$planted[$p]) || strtolower(substr($p, -5)) === '.json';
    }

    /**
     * The registry's structure: version, and entries[] with slot, action, url
     * and a path. @return array<string,mixed>|null
     */
    public static function registry(string $path): ?array
    {
        if (!preg_match('#\.json$#i', $path) || is_link($path) || !is_file($path)) { return null; }
        $sz = @filesize($path);
        if ($sz === false || $sz <= 0 || $sz > self::MANIFEST_MAX) { return null; }
        $head = (string) @file_get_contents($path, false, null, 0, self::REG_HEAD);
        if (strpos($head, '"entries"') === false) { return null; }
        $j = json_decode($sz <= self::REG_HEAD ? $head : (string) @file_get_contents($path), true);
        if (!is_array($j) || !array_key_exists('version', $j) || !is_array($j['entries'] ?? null)) { return null; }
        foreach (array_slice($j['entries'], 0, self::ENTRIES_MAX) as $e) {
            if (is_array($e) && isset($e['slot'], $e['action'], $e['url'])
                && (is_string($e['path'] ?? null) || is_string($e['rel_path'] ?? null))) {
                return $j;
            }
        }
        return null;
    }

    /**
     * Every file a registry names, sorted: [planted shells, files to report].
     * Resolved as given (absolute) or against the site root and the folder
     * above the registry; never through ../ or a link, never outside the
     * registry's account home.
     * @return array{0: string[], 1: string[]}
     */
    public static function registryFiles(string $reg): array
    {
        $j = self::registry($reg);
        if ($j === null) { return [[], []]; }
        $r = str_replace('\\', '/', $reg);
        $site = self::siteOf($r);
        $home = preg_match('#^(/home\d*/[^/]+)/#', $r, $h) ? $h[1] : $site;
        $shells = []; $other = [];
        foreach (array_slice($j['entries'], 0, self::ENTRIES_MAX) as $e) {
            if (!is_array($e)) { continue; }
            $cand = [];
            if (is_string($e['path'] ?? null) && $e['path'] !== '') { $cand[] = str_replace('\\', '/', $e['path']); }
            if (is_string($e['rel_path'] ?? null) && $e['rel_path'] !== '') {
                foreach (array_unique([$site, dirname($r, 2)]) as $b) { $cand[] = $b . '/' . ltrim(str_replace('\\', '/', $e['rel_path']), '/'); }
            }
            foreach ($cand as $c) {
                if (!($c[0] === '/' || preg_match('#^[A-Za-z]:/#', $c)) || strpos('/' . $c . '/', '/../') !== false) { continue; }
                if (strpos($c, $home . '/') !== 0 || is_link($c) || !is_file($c)) { continue; }
                $inRoot = dirname($c) === $site || preg_match('#/wp-(?:admin|includes)/#', substr($c, strlen($site)));
                if (($e['action'] ?? '') === 'created' && preg_match(self::REG_PHP, $c) && !$inRoot) {
                    $shells[] = $c; self::$planted[$c] = $r;
                } else {
                    $other[] = $c;
                }
                break;
            }
        }
        if (count(self::$planted) > 5000) { self::$planted = array_slice(self::$planted, -2500, null, true); }
        return [array_values(array_unique($shells)), array_values(array_unique(array_diff($other, $shells)))];
    }

    /**
     * A registry found: what it lists and what lies beside it.
     * @return array<int, array{file:string,name:string,severity:string,why:string,report_only?:bool}>
     */
    public static function registryRelated(string $reg): array
    {
        [$shells, $other] = self::registryFiles($reg);
        $out = [];
        foreach ($shells as $s) {
            $out[] = ['file' => $s, 'name' => 'entry_registry_shell', 'severity' => 'critical',
                      'why'  => 'A web shell the attacker\'s entry registry lists as planted (' . $reg . ')'];
        }
        foreach ($other as $o) {
            $out[] = ['file' => $o, 'name' => 'entry_registry_target', 'severity' => 'high', 'report_only' => true,
                      'why'  => 'Named in the attacker\'s entry registry (' . $reg . ') but not as a file it created, or in a '
                              . 'place a site needs. Left in place for review'];
        }
        $d = dirname(str_replace('\\', '/', $reg));
        $seen = 0;
        foreach ((array) @scandir($d) as $e) {
            if (!is_string($e) || $e === '.' || $e === '..' || ++$seen > 200) { continue; }
            $p = "$d/$e";
            if (is_link($p)) { continue; }
            if (is_file($p) && preg_match('/^app\.php(?:\.\w{1,8})?$/i', $e) && @filesize($p) <= 65536
                && strpos((string) @file_get_contents($p, false, null, 0, 1024), '<?') !== false) {
                $out[] = ['file' => $p, 'name' => 'entry_registry_file', 'severity' => 'critical',
                          'why'  => 'PHP beside the attacker\'s entry registry, where its kit keeps its loader'];
            } elseif (is_dir($p) && $e[0] === '.' && stripos($e, 'sed_bak') !== false) {
                $n = 0;
                foreach (self::walk($p, $n) as $f) {
                    $out[] = ['file' => $f, 'name' => 'entry_registry_file', 'severity' => 'critical',
                              'why'  => 'Kept in the attacker\'s backup folder beside its entry registry'];
                }
            } elseif (is_file($p) && strtolower($e) === 'log.txt' && @filesize($p) <= self::MANIFEST_MAX
                      && preg_match('/Array\s*\(\s*\[data\]\s*=>/', (string) @file_get_contents($p, false, null, 0, self::REG_HEAD))) {
                $out[] = ['file' => $p, 'name' => 'entry_registry_log', 'severity' => 'medium', 'report_only' => true,
                          'why'  => 'A log of print_r() dumps beside the attacker\'s entry registry: what its kit received. Kept for review'];
            }
        }
        return $out;
    }

    /** @var array<string, bool> dot-folder => holds a kit manifest */
    private static array $vaults = [];

    /**
     * Is this one file part of the kit? Name, place and at most one small read.
     * @return array{name:string,severity:string,why:string}|null
     */
    public static function judge(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (isset(self::$planted[$p]) && !is_link($p) && is_file($p)) {
            return ['name' => 'entry_registry_shell', 'severity' => 'critical',
                    'why'  => 'A web shell the attacker\'s entry registry lists as planted (' . self::$planted[$p] . ')'];
        }
        if (strtolower(substr($p, -5)) === '.json' && self::registry($p) !== null) {
            self::registryFiles($p);
            return ['name' => 'entry_registry', 'severity' => 'critical',
                    'why'  => 'The attacker\'s entry registry: it lists the web shells it planted on this site, each of which is quarantined'];
        }
        if (strpos($p, '/.') === false || is_link($p) || !is_file($p)) { return null; }
        if (isset(self::$blobs[$p])) {
            return ['name' => 'vault_kit_file', 'severity' => 'critical',
                    'why'  => 'A backup the "vault" attack kit keeps, named in its manifest ' . self::$blobs[$p]];
        }
        if (preg_match(self::HEXNEST, $p)) {
            return preg_match(self::SNAPSHOT, $p)
                ? ['name' => 'vault_kit_snapshot', 'severity' => 'high',
                   'why'  => 'A snapshot the "vault" attack kit took of this site, kept in its nested hidden hex folders']
                : ['name' => 'vault_kit_file', 'severity' => 'critical',
                   'why'  => 'A file in nested hidden hex folders, where the "vault" attack kit keeps its files under image and font names'];
        }
        if (preg_match(self::DOTFONT, $p) && !self::isFont($p) && !self::appleDoubleWithoutCode($p)) {
            return ['name' => 'vault_kit_payload', 'severity' => 'critical',
                    'why'  => 'A hidden file named as a font (' . basename($p) . ') that is not one: the "vault" attack kit\'s payload'];
        }
        $dirs = explode('/', dirname($p));
        if (preg_match('#\.json$#i', $p) && preg_grep('/^\./', $dirs) && self::isManifest($p)) {
            self::register($p);
            return ['name' => 'vault_kit_manifest', 'severity' => 'critical',
                    'why'  => 'The "vault" attack kit\'s manifest: it lists the site files the kit changed and where it keeps their backups'];
        }
        // A dot-folder up to 4 levels above that holds a manifest.
        for ($i = count($dirs) - 1, $k = 0; $i > 0 && $k < 4; $i--, $k++) {
            if ($dirs[$i] !== '' && $dirs[$i][0] === '.' && self::isVault(implode('/', array_slice($dirs, 0, $i + 1)))) {
                return ['name' => 'vault_kit_file', 'severity' => 'critical',
                        'why'  => 'Kept in the "vault" attack kit\'s hidden folder, beside its manifest'];
            }
        }
        return null;
    }

    /** Does this dot-folder of uploads hold a kit manifest (itself or in history/)? */
    public static function isVault(string $dir): bool
    {
        $dir = rtrim(str_replace('\\', '/', $dir), '/');
        if (!array_key_exists($dir, self::$vaults)) {
            $hit = false; $n = 0;
            foreach ([$dir, $dir . '/history'] as $d) {
                foreach ((array) @scandir($d) as $e) {
                    if ($hit || $n >= self::JSON_ASK) { break 2; }
                    if (!is_string($e) || !preg_match('/\.json$/i', $e)) { continue; }
                    $n++;
                    if (self::isManifest("$d/$e")) { $hit = true; self::register("$d/$e"); }
                }
            }
            self::$vaults[$dir] = $hit;
            if (count(self::$vaults) > 1000) { self::$vaults = array_slice(self::$vaults, -500, null, true); }
        }
        return self::$vaults[$dir];
    }

    /** The manifest's structure, not its name: vault_relpath/vault_abs and files[] with a role and a checksum. */
    public static function isManifest(string $path): bool
    {
        return self::manifest($path) !== null;
    }

    /** @return array<string,mixed>|null the decoded manifest, or null when it is not one. */
    public static function manifest(string $path): ?array
    {
        if (!preg_match('#\.json$#i', $path) || is_link($path) || !is_file($path)) { return null; }
        $sz = @filesize($path);
        if ($sz === false || $sz <= 0 || $sz > self::MANIFEST_MAX) { return null; }
        $j = json_decode((string) @file_get_contents($path), true);
        if (!is_array($j) || !(isset($j['vault_relpath']) || isset($j['vault_abs'])) || !isset($j['files']) || !is_array($j['files'])) {
            return null;
        }
        $roles = 0;
        foreach (array_slice($j['files'], 0, self::ENTRIES_MAX) as $f) {
            if (is_array($f) && in_array($f['role'] ?? null, self::ROLES, true)
                && (isset($f['pre_md5']) || isset($f['post_md5']) || isset($f['backup_blob']))) {
                $roles++;
            }
        }
        return $roles > 0 ? $j : null;
    }

    /**
     * Note the backup blobs a manifest names, resolved against vault_abs,
     * vault_relpath and the manifest's own folder; only existing files that
     * share the manifest's account home, never through ../ or a link.
     * @return string[] the blobs found
     */
    public static function register(string $manifest): array
    {
        $j = self::manifest($manifest);
        if ($j === null) { return []; }
        $m = str_replace('\\', '/', $manifest);
        $home = preg_match('#^(/home\d*/[^/]+)/#', $m, $h) ? $h[1] : self::siteOf($m, $j);
        $bases = array_filter([is_string($j['vault_abs'] ?? null) ? rtrim($j['vault_abs'], '/') : null, dirname($m),
                               is_string($j['vault_relpath'] ?? null) ? self::siteOf($m, $j) . '/' . trim($j['vault_relpath'], '/') : null]);
        $out = [];
        foreach (array_slice($j['files'], 0, self::ENTRIES_MAX) as $f) {
            $b = is_array($f) && is_string($f['backup_blob'] ?? null) ? str_replace('\\', '/', $f['backup_blob']) : '';
            if ($b === '' || strpos('/' . $b . '/', '/../') !== false) { continue; }
            foreach ($b[0] === '/' || preg_match('#^[A-Za-z]:/#', $b) ? [$b] : array_map(function ($x) use ($b) { return $x . '/' . ltrim($b, '/'); }, $bases) as $abs) {
                if (strpos($abs, $home . '/') === 0 && !is_link($abs) && is_file($abs)) {
                    self::$blobs[$abs] = $m; $out[] = $abs; break;
                }
            }
        }
        if (count(self::$blobs) > 5000) { self::$blobs = array_slice(self::$blobs, -2500, null, true); }
        return $out;
    }

    /**
     * The site root of a manifest: where its folder ends in vault_relpath, else
     * above wp-content, else the nearest folder up with wp-includes/ (8 up at
     * most), else the account's public_html.
     */
    private static function siteOf(string $p, ?array $j = null): string
    {
        $rel = trim((string) ($j['vault_relpath'] ?? ''), '/');
        if ($rel !== '' && strpos('/' . $rel . '/', '/../') === false && substr(dirname($p), -strlen('/' . $rel)) === '/' . $rel) {
            return substr(dirname($p), 0, -strlen('/' . $rel));
        }
        if (preg_match('#^(.*?)/wp-content/#', $p, $m)) { return $m[1]; }
        for ($d = dirname($p), $i = 0; $i < 8 && strlen($d) > 1; $d = dirname($d), $i++) {
            if (is_dir($d . '/wp-includes')) { return $d; }
        }
        if (preg_match('#^(/home\d*/[^/]+/public_html)/#', $p, $m)) { return $m[1]; }
        return dirname($p, 3);
    }

    /**
     * A manifest found by the walk: its blobs and the site files it changed.
     * @return array<int, array{file:string,name:string,severity:string,why:string,report_only?:bool}>
     */
    public static function related(string $manifest): array
    {
        $out = [];
        foreach (self::register($manifest) as $b) {
            $out[] = ['file' => $b, 'name' => 'vault_kit_file', 'severity' => 'critical',
                      'why'  => 'A backup the "vault" attack kit keeps, named in its manifest ' . $manifest];
        }
        $site = self::siteOf(str_replace('\\', '/', $manifest), self::manifest($manifest));
        return array_merge($out, self::targets($manifest, $site . '/wp-content/uploads'));
    }

    /** AppleDouble files read whole for the check; anything larger is judged as before. */
    public const APPLEDOUBLE_MAX = 1048576;

    /**
     * SERV-149: macOS metadata, not a payload. A zip made on a Mac carries
     * __MACOSX/.../._name.woff2 beside each font: an AppleDouble file of
     * about 550 bytes (00 05 16 07). The kit rule took nine on one site
     * because "._x.woff2" is a hidden file named as a font that is not one.
     *
     * Decided by content only, never by the ._ name or the __MACOSX folder,
     * which anyone can copy: a valid header (magic, version 2, an entry table
     * that fits, every entry inside the file) and no PHP anywhere in it. With
     * PHP, or a header that does not hold together, it is still taken.
     */
    public static function appleDoubleWithoutCode(string $p): bool
    {
        $size = @filesize($p);
        if ($size === false || $size < 26 || $size > self::APPLEDOUBLE_MAX) { return false; }
        $b = @file_get_contents($p, false, null, 0, self::APPLEDOUBLE_MAX);
        return is_string($b) && strlen($b) === (int) $size && self::appleDoubleBytes($b);
    }

    /** The content test of appleDoubleWithoutCode(), on bytes. */
    public static function appleDoubleBytes(string $b): bool
    {
        $len = strlen($b);
        if ($len < 26 || substr($b, 0, 8) !== "\x00\x05\x16\x07\x00\x02\x00\x00") { return false; }
        $n = unpack('n', substr($b, 24, 2))[1];
        if ($n < 1 || $n > 64 || 26 + 12 * $n > $len) { return false; }
        for ($i = 0; $i < $n; $i++) {
            $e = unpack('Nid/Noff/Nlen', substr($b, 26 + 12 * $i, 12));
            if ($e['id'] === 0 || $e['off'] < 26 + 12 * $n || $e['off'] + $e['len'] > $len) { return false; }
        }
        // No code anywhere: <?php, <?= or a short open tag.
        return !preg_match('/<\?(?:php|=|\s)/i', $b);
    }

    private static function isFont(string $p): bool
    {
        $h = @file_get_contents($p, false, null, 0, 4);
        return is_string($h) && in_array($h, self::FONT_MAGIC, true);
    }

    /**
     * Every kit file under one WordPress uploads folder, for the scanner.
     * Lists the uploads folder's own dot-entries only, then walks what it finds.
     * @return array<int, array{file:string,name:string,severity:string,why:string,report_only?:bool}>
     */
    public static function find(string $uploads): array
    {
        $uploads = rtrim(str_replace('\\', '/', $uploads), '/');
        $out = []; $seen = 0;
        $dh = @opendir($uploads);
        if ($dh === false) { return []; }
        $dots = [];
        while (($e = readdir($dh)) !== false && count($dots) < 200) {
            if ($e !== '.' && $e !== '..' && $e[0] === '.' && is_dir("$uploads/$e") && !is_link("$uploads/$e")) { $dots[] = $e; }
        }
        closedir($dh);
        foreach ($dots as $d) {
            foreach (self::walk("$uploads/$d", $seen) as $f) {
                $j = self::judge($f);
                if ($j !== null) { $out[] = ['file' => $f] + $j; }
            }
        }
        // What the manifests say the kit changed, still changed.
        foreach ($out as $o) {
            if ($o['name'] !== 'vault_kit_manifest' || basename($o['file']) !== 'manifest_latest.json') { continue; }
            foreach (self::targets($o['file'], $uploads) as $t) { $out[] = $t; }
        }
        return $out;
    }

    /** Site files the manifest names whose md5 is still the kit's post_md5. Report only. */
    public static function targets(string $manifest, string $uploads): array
    {
        $j = self::manifest($manifest);
        if ($j === null) { return []; }
        $site = preg_replace('#/wp-content/uploads$#', '', $uploads);
        $out = [];
        foreach (array_slice($j['files'], 0, self::ENTRIES_MAX) as $f) {
            if (!is_array($f) || !is_string($f['target'] ?? null) || !is_string($f['post_md5'] ?? null)) { continue; }
            $t = str_replace('\\', '/', $f['target']);
            $abs = $t !== '' && $t[0] === '/' ? $t : $site . '/' . ltrim($t, '/');
            // Only inside this site, never through ../, never a link.
            if (strpos($abs, '/../') !== false || strpos($abs, $site . '/') !== 0 || is_link($abs) || !is_file($abs)) { continue; }
            if (@filesize($abs) > 16777216) { continue; }
            if (strtolower((string) @md5_file($abs)) === strtolower($f['post_md5'])) {
                $out[] = ['file' => $abs, 'name' => 'vault_kit_target', 'severity' => 'high', 'report_only' => true,
                          'why'  => 'The "vault" attack kit changed this file (role ' . preg_replace('/[^a-z_]/', '', (string) ($f['role'] ?? '?'))
                                  . ') and it is still the kit\'s version. Left in place: the site may need it; '
                                  . 'restore it from the kit\'s pre_md5 backup or a clean copy'];
            }
        }
        return $out;
    }

    /** Files under $dir, depth and count bounded. */
    private static function walk(string $dir, int &$seen, int $depth = 0): array
    {
        $out = [];
        if ($depth > self::DEPTH_MAX || $seen >= self::WALK_MAX) { return $out; }
        $dh = @opendir($dir);
        if ($dh === false) { return $out; }
        while (($e = readdir($dh)) !== false && $seen < self::WALK_MAX) {
            if ($e === '.' || $e === '..') { continue; }
            $seen++;
            $p = "$dir/$e";
            if (is_link($p)) { continue; }
            if (is_dir($p)) { $out = array_merge($out, self::walk($p, $seen, $depth + 1)); }
            elseif (is_file($p)) { $out[] = $p; }
        }
        closedir($dh);
        return $out;
    }
}
