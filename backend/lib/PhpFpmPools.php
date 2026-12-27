<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/SiteInventory.php';   // SERV-137, now on the same branch

/**
 * PHP-FPM pools on plain Linux (SERV-140, spec 2026-12-18-linux-parity-php-fpm).
 *
 * On cPanel, PHP settings are per account; on a plain server the unit is the
 * FPM pool: one [section] in a pool file, run as one system user. This finds
 * the pools of the distribution and remi packages, reads the
 * php_admin_value / php_admin_flag (and php_value / php_flag) lines of each,
 * and changes one setting in one pool safely:
 *
 *   backup -> write -> `php-fpm -t` -> reload that service.
 *   Test fails: the original bytes go back, nothing is reloaded.
 *   Reload fails: the backup goes back, the reload is tried once more.
 *
 * A pool run as the web server's user (www-data, apache, nginx, nobody)
 * serves every site that uses it, so a change there needs confirm=true.
 * Mapping pools to sites waits for the plain-Linux site inventory (SERV-137);
 * until then a pool lists its user only.
 *
 * Config files only, at most MAX_FILES pool files, 1 MB each. cPanel's own
 * ea-php pools are not handled here (PHPHardening covers cPanel accounts).
 * SG_SYS_ROOT prefixes every system path in tests.
 */
class PhpFpmPools
{
    public const MAX_FILES = 500;
    public const MAX_BYTES = 1048576;
    public const SHARED_USERS = ['www-data', 'apache', 'nginx', 'nobody', 'http', 'wwwrun'];

    /** Settings a pool may be given, and whether each is a flag (on/off). */
    public const KEYS = [
        'disable_functions' => false, 'open_basedir' => false, 'error_log' => false,
        'upload_max_filesize' => false, 'post_max_size' => false, 'memory_limit' => false,
        'max_execution_time' => false, 'max_input_time' => false,
        'allow_url_fopen' => true, 'allow_url_include' => true, 'expose_php' => true,
        'display_errors' => true, 'display_startup_errors' => true, 'log_errors' => true,
        'file_uploads' => true, 'session.cookie_httponly' => true, 'session.cookie_secure' => true,
        'session.use_strict_mode' => true,
    ];

    /** @var (callable(string):array{out:string,code:int})|null */
    private static $runner = null;
    public static function setRunner(?callable $r): void { self::$runner = $r; }

    private static function root(): string { return rtrim((string) getenv('SG_SYS_ROOT'), '/'); }

    private static function sh(string $cmd): array
    {
        if (self::$runner !== null) { return (self::$runner)($cmd); }
        $o = []; $rc = 1;
        @exec($cmd . ' 2>&1', $o, $rc);
        return ['out' => implode("\n", $o), 'code' => $rc];
    }

    /**
     * Pool directories with the PHP they belong to: the binary to test with
     * and the service to reload.
     *
     * @return array<int,array{dir:string,version:string,family:string,fpm:string,service:string}>
     */
    public static function families(): array
    {
        $r = self::root();
        $out = [];
        // Debian/Ubuntu: /etc/php/8.2/fpm/pool.d, php-fpm8.2, php8.2-fpm
        foreach (glob($r . '/etc/php/*/fpm/pool.d', GLOB_ONLYDIR) ?: [] as $d) {
            $v = basename(dirname(dirname($d)));
            if (!preg_match('/^\d+\.\d+$/', $v)) { continue; }
            $out[] = ['dir' => $d, 'version' => $v, 'family' => 'debian',
                      'fpm' => '/usr/sbin/php-fpm' . $v, 'service' => 'php' . $v . '-fpm',
                      'ini' => $r . '/etc/php/' . $v . '/fpm/php.ini'];
        }
        // RHEL family, distribution PHP: /etc/php-fpm.d, php-fpm
        if (is_dir($r . '/etc/php-fpm.d')) {
            $out[] = ['dir' => $r . '/etc/php-fpm.d', 'version' => 'system', 'family' => 'rhel',
                      'fpm' => '/usr/sbin/php-fpm', 'service' => 'php-fpm', 'ini' => $r . '/etc/php.ini'];
        }
        // remi: /etc/opt/remi/php74/php-fpm.d, php74-php-fpm
        foreach (glob($r . '/etc/opt/remi/php*/php-fpm.d', GLOB_ONLYDIR) ?: [] as $d) {
            $tag = basename(dirname($d));
            if (!preg_match('/^php(\d)(\d+)$/', $tag, $m)) { continue; }
            $out[] = ['dir' => $d, 'version' => $m[1] . '.' . $m[2], 'family' => 'remi',
                      'fpm' => '/opt/remi/' . $tag . '/root/usr/sbin/php-fpm', 'service' => $tag . '-php-fpm',
                      'ini' => $r . '/etc/opt/remi/' . $tag . '/php.ini'];
        }
        return $out;
    }

    /**
     * Parse one pool file. null when it cannot be read or understood: such a
     * file is shown and never changed.
     *
     * @return array<string,array{user:string,settings:array<string,array{value:string,kind:string}>}>|null
     */
    public static function parse(string $src): ?array
    {
        $pools = [];
        $cur = null;
        foreach (preg_split('/\r?\n/', $src) as $l) {
            $t = trim($l);
            if ($t === '' || $t[0] === ';' || $t[0] === '#') { continue; }
            if (preg_match('/^\[([^\]]+)\]$/', $t, $m)) {
                $cur = $m[1];
                if ($cur === 'global') { $cur = null; continue; }
                $pools[$cur] = $pools[$cur] ?? ['user' => '', 'settings' => []];
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9_.\[\]-]+)\s*=\s*(.*)$/', $t, $m)) { return null; }
            if ($cur === null) { continue; }
            $k = $m[1];
            $v = trim(preg_replace('/\s;.*$/', '', $m[2]));
            $v = trim($v, '"\'');
            if ($k === 'user') { $pools[$cur]['user'] = $v; continue; }
            if ($k === 'listen') { $pools[$cur]['listen'] = $v; continue; }
            if (preg_match('/^(php_admin_value|php_admin_flag|php_value|php_flag)\[([^\]]+)\]$/', $k, $mm)) {
                // An admin line wins over a plain one, as in PHP-FPM.
                $had = $pools[$cur]['settings'][$mm[2]] ?? null;
                if ($had === null || strpos($had['kind'], 'admin') === false || strpos($mm[1], 'admin') !== false) {
                    $pools[$cur]['settings'][$mm[2]] = ['value' => $v, 'kind' => $mm[1]];
                }
            }
        }
        return $pools ?: null;
    }

    /**
     * Every pool found.
     *
     * @return array{pools:array,unreadable:array<string,string>,cut:bool}
     */
    public static function discover(): array
    {
        $out = ['pools' => [], 'unreadable' => [], 'cut' => false];
        $n = 0;
        foreach (self::families() as $fam) {
            foreach (glob($fam['dir'] . '/*.conf') ?: [] as $f) {
                if (++$n > self::MAX_FILES) { $out['cut'] = true; break 2; }
                if (is_link($f) || !is_file($f)) { continue; }
                $size = (int) @filesize($f);
                $src = $size <= self::MAX_BYTES ? @file_get_contents($f) : false;
                if ($src === false) { $out['unreadable'][$f] = $size > self::MAX_BYTES ? 'larger than 1 MB' : 'could not be read'; continue; }
                $p = self::parse($src);
                if ($p === null) { $out['unreadable'][$f] = 'could not be understood'; continue; }
                foreach ($p as $name => $pool) {
                    $out['pools'][] = $fam + ['file' => $f, 'pool' => $name, 'user' => $pool['user'], 'listen' => $pool['listen'] ?? '',
                                              'shared' => self::isShared($pool['user']), 'settings' => $pool['settings']];
                }
            }
        }
        return $out;
    }

    // ── Pools, their sites, and the same advice as a cPanel server (SERV-140) ──

    /**
     * PHP's own defaults for the settings the advice reads, used when neither
     * the pool nor php.ini sets one. Only values that are the same on PHP 7.4
     * to 8.x; the rest show as "PHP default (not read)".
     */
    public const PHP_DEFAULTS = [
        'expose_php' => '1', 'allow_url_fopen' => '1', 'allow_url_include' => '0', 'display_errors' => '1',
        'session.cookie_httponly' => '0', 'session.cookie_secure' => '0', 'session.use_strict_mode' => '0',
        'disable_functions' => '', 'open_basedir' => '', 'file_uploads' => '1',
    ];

    /** key => value from a php.ini (config file only, 1 MB). null when unreadable. */
    public static function iniValues(string $file): ?array
    {
        if (!is_file($file) || (int) @filesize($file) > self::MAX_BYTES) { return null; }
        $src = @file_get_contents($file);
        if ($src === false) { return null; }
        $out = [];
        foreach (preg_split('/\r?\n/', $src) as $l) {
            if (preg_match('/^\s*([A-Za-z0-9_.]+)\s*=\s*(.*?)\s*$/', $l, $m)) {
                $v = trim(preg_replace('/\s;.*$/', '', $m[2]));
                $out[$m[1]] = trim($v, '"\'');
            }
        }
        return $out;
    }

    /** One pool's values: the pool's line, else php.ini, else PHP's default. */
    public static function effective(array $pool, ?array $ini): array
    {
        $out = [];
        foreach (array_keys(self::KEYS) as $k) {
            if (isset($pool['settings'][$k])) {
                $out[$k] = ['value' => $pool['settings'][$k]['value'], 'source' => 'pool (' . $pool['settings'][$k]['kind'] . ')'];
            } elseif ($ini !== null && array_key_exists($k, $ini)) {
                $out[$k] = ['value' => $ini[$k], 'source' => 'php.ini'];
            } elseif (array_key_exists($k, self::PHP_DEFAULTS)) {
                $out[$k] = ['value' => self::PHP_DEFAULTS[$k], 'source' => 'PHP default'];
            } else {
                $out[$k] = ['value' => '', 'source' => 'PHP default (not read)'];
            }
        }
        return $out;
    }

    /**
     * Does a site's PHP handler (Apache SetHandler/ProxyPassMatch, nginx
     * fastcgi_pass, as SiteInventory recorded it) point at this listen address?
     */
    public static function handlerMatches(string $handler, string $listen): bool
    {
        $listen = trim($listen);
        if ($handler === '' || $listen === '') { return false; }
        if ($listen[0] === '/') {
            return (bool) preg_match('#(^|[\s:"\'])' . preg_quote($listen, '#') . '($|[\s|"\'])#', $handler);
        }
        if (preg_match('/^(?:(.*):)?(\d+)$/', $listen, $m)) {
            $host = trim($m[1] ?? '', '[]');
            $hosts = ($host === '' || $host === '*' || $host === '0.0.0.0' || $host === '::')
                ? ['127\.0\.0\.1', 'localhost', '\[?::1\]?'] : [preg_quote($host, '/')];
            if ($host === '127.0.0.1') { $hosts[] = 'localhost'; }
            return (bool) preg_match('/(^|[\/\s:])(?:' . implode('|', $hosts) . '):' . $m[2] . '(?!\d)/', $handler);
        }
        return false;
    }

    /** The site inventory (SERV-137), when this build has it. */
    private static function inventory(): bool
    {
        if (!class_exists('SiteInventory') && is_file(__DIR__ . '/SiteInventory.php')) { require_once __DIR__ . '/SiteInventory.php'; }
        return class_exists('SiteInventory');
    }

    /**
     * Everything the panel shows: each pool with its effective values, the
     * same advice PHPHardening gives a cPanel server, its sites and how many
     * users it serves; sites no pool could be tied to; files not read.
     */
    public static function overview(?array $sites = null): array
    {
        $cpanel = is_dir(self::root() . '/usr/local/cpanel');
        $d = self::discover();
        $invNote = '';
        if ($sites === null) {
            $sites = [];
            if (!self::inventory()) {
                $invNote = 'the site inventory is not in this build: pools are shown by user only';
            } else {
                try { $sites = SiteInventory::sites(); }
                catch (Throwable $e) { $invNote = 'the site inventory could not be read: ' . $e->getMessage(); }
            }
        }
        require_once __DIR__ . '/PHPHardening.php';
        $ph = new PHPHardening();
        $inis = [];
        $matched = [];
        $pools = [];
        foreach ($d['pools'] as $i => $p) {
            $ini = $p['ini'] ?? '';
            if (!array_key_exists($ini, $inis)) { $inis[$ini] = $ini !== '' ? self::iniValues($ini) : null; }
            $eff = self::effective($p, $inis[$ini]);
            $flat = array_map(function ($e) { return $e['value']; }, $eff);
            $mine = [];
            foreach ($sites as $j => $s) {
                $h = (string) ($s['php'] ?? '');
                if ($h !== '' && self::handlerMatches($h, (string) $p['listen'])) {
                    $mine[] = ['domain' => $s['domain'] ?? '', 'owner' => $s['owner'] ?? '', 'docroot' => $s['docroot'] ?? '', 'how' => 'handler'];
                    $matched[$j] = true;
                }
            }
            if (!$p['shared']) {
                foreach ($sites as $j => $s) {
                    if (empty($s['php']) && ($s['owner'] ?? '') === $p['user']) {
                        $mine[] = ['domain' => $s['domain'] ?? '', 'owner' => $s['owner'], 'docroot' => $s['docroot'] ?? '',
                                   'how' => 'owner (the site names no PHP handler)'];
                        $matched[$j] = true;
                    }
                }
            }
            $users = array_values(array_unique(array_filter(array_column($mine, 'owner'))));
            $pools[] = [
                'id' => $i, 'file' => $p['file'], 'pool' => $p['pool'], 'version' => $p['version'], 'family' => $p['family'],
                'service' => $p['service'], 'user' => $p['user'], 'listen' => $p['listen'], 'shared' => $p['shared'],
                'ini' => $ini, 'ini_read' => $inis[$ini] !== null,
                'settings' => $eff, 'recommendations' => $ph->recommendationsFor($flat, false),
                'sites' => $mine, 'users' => $users,
                'label' => $p['shared'] ? 'shared: applies to ' . count($users) . ' user' . (count($users) === 1 ? '' : 's') : '',
                'backup' => (string) (Database::setting('fpm_last_backup_' . sha1($p['file']), '') ?? '') !== '',
            ];
        }
        $unmapped = [];
        foreach ($sites as $j => $s) {
            if (isset($matched[$j])) { continue; }
            $unmapped[] = ['domain' => $s['domain'] ?? '', 'owner' => $s['owner'] ?? '', 'handler' => (string) ($s['php'] ?? ''),
                           'why' => empty($s['php']) ? 'no PHP handler in the site: mod_php or a server-wide handler, shared by every such site'
                                                     : 'its handler matches no pool found'];
        }
        return ['applies' => !$cpanel, 'pools' => $pools, 'unreadable' => $d['unreadable'], 'cut' => $d['cut'],
                'unmapped' => $unmapped, 'inventory' => $invNote];
    }

    public static function isShared(string $user): bool
    {
        return $user === '' || in_array($user, self::SHARED_USERS, true);
    }

    /** The file with $key set to $value in pool $pool, or null with $why. */
    public static function withSetting(string $src, string $pool, string $key, string $value, ?string &$why): ?string
    {
        if (!array_key_exists($key, self::KEYS)) { $why = 'not a setting this page changes'; return null; }
        if (preg_match('/[\r\n\0"]/', $value) || strlen($value) > 4096) { $why = 'the value has characters a pool file cannot hold'; return null; }
        $flag = self::KEYS[$key];
        if ($flag) {
            $v = strtolower($value);
            if (!in_array($v, ['on', 'off', '1', '0'], true)) { $why = $key . ' is on or off'; return null; }
            $value = in_array($v, ['on', '1'], true) ? 'on' : 'off';
        }
        $line = ($flag ? 'php_admin_flag[' : 'php_admin_value[') . $key . '] = ' . ($flag || $value === '' || preg_match('/^[\w.,\/:-]*$/', $value) ? $value : '"' . $value . '"');
        $nl = strpos($src, "\r\n") !== false ? "\r\n" : "\n";
        $lines = preg_split('/\r?\n/', $src);
        $in = false; $found = false; $last = null; $out = [];
        $re = '/^\s*php_(?:admin_)?(?:value|flag)\[' . preg_quote($key, '/') . '\]\s*=/';
        foreach ($lines as $i => $l) {
            $t = trim($l);
            if (preg_match('/^\[([^\]]+)\]$/', $t, $m)) {
                if ($in && !$found) { self::insertAfter($out, $last, $line); $found = true; }
                $in = $m[1] === $pool;
            }
            if ($in && preg_match($re, $l)) {
                if (!$found) { $out[] = $line; $found = true; }
                continue;                                     // a second line for the key goes
            }
            $out[] = $l;
            if ($in && $t !== '') { $last = count($out) - 1; }
        }
        if ($in && !$found) { self::insertAfter($out, $last, $line); $found = true; }
        if (!$found) { $why = 'pool [' . $pool . '] is not in this file'; return null; }
        return implode($nl, $out);
    }

    private static function insertAfter(array &$out, ?int $at, string $line): void
    {
        if ($at === null) { $out[] = $line; return; }
        array_splice($out, $at + 1, 0, [$line]);
    }

    private static function backupDir(): string
    {
        $d = (defined('SG_ROOT') ? SG_ROOT : sys_get_temp_dir()) . '/data/fpm-backups';
        if (!is_dir($d)) { @mkdir($d, 0700, true); }
        return $d;
    }

    /**
     * Change one setting in one pool (R3/R4).
     *
     * @return array{success:bool,message:string,backup?:string,shared?:bool}
     */
    public static function apply(string $file, string $pool, string $key, string $value, bool $confirm = false): array
    {
        $fam = self::familyOf($file);
        if ($fam === null) { return ['success' => false, 'message' => 'not a pool file this page manages']; }
        $src = @file_get_contents($file);
        if ($src === false || ($parsed = self::parse($src)) === null) {
            return ['success' => false, 'message' => 'the pool file could not be read or understood, so it was not changed'];
        }
        if (!isset($parsed[$pool])) { return ['success' => false, 'message' => 'pool [' . $pool . '] is not in ' . $file]; }
        $user = $parsed[$pool]['user'];
        if (self::isShared($user) && !$confirm) {
            return ['success' => false, 'shared' => true,
                    'message' => 'shared: pool [' . $pool . '] runs as ' . ($user !== '' ? $user : 'an unnamed user')
                               . ' and applies to every site using it. Confirm to change it'];
        }
        $why = '';
        $new = self::withSetting($src, $pool, $key, $value, $why);
        if ($new === null) { return ['success' => false, 'message' => 'not changed: ' . $why]; }
        if ($new === $src) { return ['success' => true, 'message' => 'already set']; }
        $bak = self::backupDir() . '/' . basename($file) . '.' . date('Ymd-His') . '.' . substr(sha1($src), 0, 8) . '.bak';
        if (@file_put_contents($bak, $src) !== strlen($src)) {
            return ['success' => false, 'message' => 'not changed: the backup could not be written'];
        }
        Database::setSetting('fpm_last_backup_' . sha1($file), $bak);
        $r = self::replace($file, $new, $src, $fam);
        $r['backup'] = $bak;
        if ($r['success']) { Logger::info("PhpFpmPools: {$file} [{$pool}] {$key} = {$value}; backup {$bak}"); }
        return $r;
    }

    /** Put back the last backup of $file, through the same test and reload. */
    public static function revert(string $file): array
    {
        $fam = self::familyOf($file);
        $bak = (string) (Database::setting('fpm_last_backup_' . sha1($file), '') ?? '');
        if ($fam === null || $bak === '' || !is_file($bak)) { return ['success' => false, 'message' => 'no backup of this pool file']; }
        $src = @file_get_contents($file);
        $old = (string) @file_get_contents($bak);
        if ($src === false) { return ['success' => false, 'message' => 'the pool file could not be read']; }
        $r = self::replace($file, $old, $src, $fam);
        if ($r['success']) { Database::setSetting('fpm_last_backup_' . sha1($file), ''); }
        return $r;
    }

    /** Write $new over $file (whose bytes are $old), test, reload; undo on failure. */
    private static function replace(string $file, string $new, string $old, array $fam): array
    {
        if (!self::write($file, $new)) { return ['success' => false, 'message' => 'not changed: the pool file could not be written']; }
        $t = self::sh(escapeshellarg($fam['fpm']) . ' -t');
        if ($t['code'] !== 0) {
            self::write($file, $old);
            $tail = implode(' ', array_slice(explode("\n", trim($t['out'])), -2));
            return ['success' => false, 'message' => 'not applied: ' . basename($fam['fpm']) . ' -t refused it (' . $tail . '); the file is as it was and nothing was reloaded'];
        }
        if (self::reload($fam['service'])) { return ['success' => true, 'message' => 'applied; ' . $fam['service'] . ' reloaded']; }
        self::write($file, $old);
        $again = self::reload($fam['service']);
        Logger::event('php_fpm_pool', 'high', '', $file, $fam['service'] . ' did not reload; the previous pool file was put back'
                      . ($again ? ' and reloaded' : ' and the reload failed again'));
        return ['success' => false, 'message' => $fam['service'] . ' could not be reloaded, so the previous file was put back'
                . ($again ? ' and reloaded' : '; reloading that failed too: check the service')];
    }

    private static function reload(string $service): bool
    {
        return self::sh('systemctl reload ' . escapeshellarg($service))['code'] === 0;
    }

    private static function write(string $file, string $bytes): bool
    {
        $tmp = dirname($file) . '/.' . basename($file) . '.' . getmypid() . '.tmp';   // not *.conf: never included
        if (@file_put_contents($tmp, $bytes) !== strlen($bytes)) { @unlink($tmp); return false; }
        $st = @stat($file);
        if ($st !== false) { @chmod($tmp, $st['mode'] & 0777); @chown($tmp, $st['uid']); @chgrp($tmp, $st['gid']); }
        if (!@rename($tmp, $file)) { @unlink($tmp); return false; }
        return true;
    }

    /** The family a pool file belongs to, or null when it is not under a known pool directory. */
    public static function familyOf(string $file): ?array
    {
        $real = realpath($file);
        if ($real === false || is_link($file) || substr($file, -5) !== '.conf') { return null; }
        foreach (self::families() as $fam) {
            $d = realpath($fam['dir']);
            if ($d !== false && dirname($real) === $d) { return $fam; }
        }
        return null;
    }
}
