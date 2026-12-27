<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';

/**
 * PHP-execution rules for WordPress sites (SERV-47, spec 2026-12-10 R9).
 *
 * The December reinfections ran PHP from wp-content/uploads/ and from image
 * folders inside sites. WordPress never needs PHP to run there. One Apache
 * include, in the directory EasyApache 4 keeps across rebuilds, denies
 * .php/.phtml/.phar in:
 *   (a) every WordPress install's wp-content/uploads/;
 *   (b) the install's other top-level folders and wp-content/<dir>/ (not
 *       plugins, themes, mu-plugins, languages, upgrade) that hold no PHP
 *       when the file is generated. A folder holding PHP is left alone and
 *       listed, because denying it could break a site.
 * No .htaccess is written. The file is only moved into place after Apache's
 * own config test accepted it, and only then is Apache restarted
 * (gracefully, at most once a day automatically). An untested file is never
 * used: when the test cannot run, nothing changes and that is said.
 *
 * Bounds: 500 installs, 200 folders per install, 20,000 entries per folder
 * checked for PHP, 300,000 entries and 300 s per run. A folder not fully
 * checked is treated as holding PHP (left alone, listed).
 */
class PhpExecHardening
{
    public const FILE          = 'serverscrub-php-exec.conf';
    public const MAX_INSTALLS  = 500;
    public const MAX_DIRS      = 200;
    public const DIR_ENTRIES   = 20000;
    public const RUN_ENTRIES   = 300000;
    public const RUN_SECS      = 300;
    public const PHP_RE        = '/\.(?:php[0-9]?|phtml|phar)$/i';
    public const KEEP_WPCONTENT = ['plugins', 'themes', 'mu-plugins', 'languages', 'upgrade', 'uploads'];
    public const KEEP_TOP       = ['wp-admin', 'wp-includes', 'wp-content', 'cgi-bin'];

    /** @var (callable(string):array{out:string,code:int})|null */
    private static $runner = null;
    /** @var string|null */
    private static $confDir = null;
    /** @var string|null */
    private static $server = null;
    /** @var string[]|null install paths, for tests */
    private static $installs = null;

    public static function setRunner(?callable $r): void { self::$runner = $r; }
    public static function setConfDir(?string $d): void { self::$confDir = $d; }
    public static function setServer(?string $s): void { self::$server = $s; }
    public static function setInstalls(?array $i): void { self::$installs = $i; }

    public static function confDir(): string
    {
        return rtrim(self::$confDir ?? (getenv('SG_APACHE_CONF_DIR') ?: '/etc/apache2/conf.d'), '/');
    }

    public static function path(): string { return self::confDir() . '/' . self::FILE; }

    public static function enabled(): bool
    {
        return (string) (Database::setting('harden_php_exec', '0') ?? '0') === '1';
    }

    private static function sh(string $cmd): array
    {
        if (self::$runner !== null) { return (self::$runner)($cmd); }
        $out = [];
        $code = 0;
        @exec($cmd . ' 2>&1', $out, $code);
        return ['out' => implode("\n", $out), 'code' => $code];
    }

    /** 'apache', or the name of what serves the sites instead (9.6). */
    public static function webServer(): string
    {
        if (self::$server !== null) { return self::$server; }
        if (is_file('/usr/local/lsws/bin/lshttpd') || is_file('/usr/local/lsws/bin/litespeed')) { return 'LiteSpeed'; }
        foreach (['/usr/sbin/httpd', '/usr/local/apache/bin/httpd', '/usr/sbin/apache2'] as $b) {
            if (is_file($b)) { return 'apache'; }
        }
        if (is_file('/usr/sbin/nginx')) { return 'nginx'; }
        return 'not found';
    }

    /** Install folders excluded by the operator (9.3). */
    public static function excluded(): array
    {
        $out = [];
        foreach (preg_split('/[\r\n,]+/', (string) (Database::setting('harden_php_exclude', '') ?? '')) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p !== '') { $out[$p] = true; }
        }
        return $out;
    }

    /** @return string[] */
    public static function installs(): array
    {
        if (self::$installs !== null) { return self::$installs; }
        $out = [];
        foreach (Database::fetchAll("SELECT install_path FROM cms_installs WHERE cms_type = 'wordpress' ORDER BY install_path LIMIT "
                                    . (self::MAX_INSTALLS + 1)) as $r) {
            $out[] = rtrim((string) $r['install_path'], '/');
        }
        return $out;
    }

    /** A path Apache will read literally inside double quotes. */
    public static function safePath(string $p): bool
    {
        return (bool) preg_match('#^(?:[A-Za-z]:)?/[A-Za-z0-9._@+~,=/ -]+$#', $p) && strpos($p, '/../') === false
            && substr($p, -3) !== '/..';
    }

    /**
     * Does $dir hold a PHP file? true, false, or null when it could not be
     * fully checked (cap reached or unreadable): treated as yes by the caller.
     */
    public static function holdsPhp(string $dir, int &$budget): ?bool
    {
        $stack = [$dir];
        $seen = 0;
        while ($stack) {
            $d = array_pop($stack);
            $h = @opendir($d);
            if ($h === false) { return null; }
            while (($e = readdir($h)) !== false) {
                if ($e === '.' || $e === '..') { continue; }
                if (++$seen > self::DIR_ENTRIES || --$budget < 0) { closedir($h); return null; }
                if (preg_match(self::PHP_RE, $e)) { closedir($h); return true; }
                $p = $d . '/' . $e;
                if (!is_link($p) && is_dir($p)) { $stack[] = $p; }
            }
            closedir($h);
        }
        return false;
    }

    /**
     * What the include would cover (9.2), and what it leaves out and why.
     *
     * @return array{covered:array<string,string>,skipped:array<string,string>,installs:int,incomplete:string}
     */
    public static function plan(): array
    {
        $t0 = microtime(true);
        $budget = self::RUN_ENTRIES;
        $out = ['covered' => [], 'skipped' => [], 'installs' => 0, 'incomplete' => ''];
        $ex = self::excluded();
        $all = self::installs();
        if (count($all) > self::MAX_INSTALLS) {
            $out['incomplete'] = 'more than ' . self::MAX_INSTALLS . ' WordPress installs; the rest are not covered';
            $all = array_slice($all, 0, self::MAX_INSTALLS);
        }
        $installSet = array_fill_keys($all, true);
        foreach ($all as $root) {
            if (microtime(true) - $t0 > self::RUN_SECS || $budget <= 0) {
                $out['incomplete'] = 'stopped at the ' . self::RUN_SECS . ' s or ' . self::RUN_ENTRIES . '-entry limit; later installs not covered';
                break;
            }
            if (isset($ex[$root])) { $out['skipped'][$root] = 'excluded in settings'; continue; }
            if (!is_dir($root) || is_link($root)) { $out['skipped'][$root] = 'install folder not found'; continue; }
            $out['installs']++;
            $up = $root . '/wp-content/uploads';
            if (is_dir($up) && !is_link($up)) {
                $out['covered'][$up] = 'uploads';
            }
            $cand = [];
            foreach ((array) @scandir($root) as $e) {
                if (!is_string($e) || $e === '.' || $e === '..' || in_array($e, self::KEEP_TOP, true)) { continue; }
                $cand[] = $root . '/' . $e;
            }
            foreach ((array) @scandir($root . '/wp-content') as $e) {
                if (!is_string($e) || $e === '.' || $e === '..' || in_array($e, self::KEEP_WPCONTENT, true)) { continue; }
                $cand[] = $root . '/wp-content/' . $e;
            }
            $n = 0;
            foreach ($cand as $d) {
                if (is_link($d) || !is_dir($d)) { continue; }
                if (++$n > self::MAX_DIRS) { $out['skipped'][$d] = 'more than ' . self::MAX_DIRS . ' folders in this install'; continue; }
                if (isset($installSet[$d]) || is_file($d . '/wp-config.php') || is_dir($d . '/wp-includes')) {
                    $out['skipped'][$d] = 'another WordPress install'; continue;
                }
                if (Prevent::isDocroot($d)) { $out['skipped'][$d] = 'document root of another site'; continue; }
                $php = self::holdsPhp($d, $budget);
                if ($php === null) { $out['skipped'][$d] = 'could not be fully checked for PHP'; continue; }
                if ($php) { $out['skipped'][$d] = 'holds PHP files today'; continue; }
                $out['covered'][$d] = 'no PHP';
            }
        }
        foreach ($out['covered'] as $d => $why) {
            if (!self::safePath($d)) { unset($out['covered'][$d]); $out['skipped'][$d] = 'name has characters Apache cannot be given safely'; }
        }
        ksort($out['covered']);
        ksort($out['skipped']);
        return $out;
    }

    /** The include file for a plan. No date in it, so "changed" means changed. */
    public static function render(array $plan): string
    {
        $o = "# ServerScrub: PHP-execution rules for WordPress sites (setting harden_php_exec).\n"
           . "# Generated; edits are overwritten. Turn the setting off to remove this file.\n";
        foreach ($plan['covered'] as $d => $why) {
            $o .= "<Directory \"" . $d . "\">\n"
                . "    <FilesMatch \"(?i)\\.(?:php[0-9]?|phtml|phar)$\">\n"
                . "        Require all denied\n"
                . "    </FilesMatch>\n"
                . "</Directory>\n";
        }
        return $o;
    }

    /**
     * Apache's config test of the running configuration plus $file.
     * @return array{ran:bool,ok:bool,output:string}
     */
    public static function configTest(string $file): array
    {
        foreach (['/usr/sbin/httpd', '/usr/local/apache/bin/httpd', '/usr/sbin/apachectl', 'httpd', 'apachectl'] as $bin) {
            $r = self::sh(escapeshellarg($bin) . ' -t -C ' . escapeshellarg('Include "' . $file . '"'));
            $out = trim($r['out']);
            if ($r['code'] === 127 || preg_match('/(No such file or directory|command not found|not found$)/i', $out)) { continue; }
            return ['ran' => true, 'ok' => $r['code'] === 0, 'output' => implode("\n", array_slice(explode("\n", $out), -5))];
        }
        return ['ran' => false, 'ok' => false, 'output' => 'no Apache config test could be run'];
    }

    private static function restart(bool $automatic, int $now): string
    {
        if ($automatic && $now - (int) (Database::setting('harden_php_restart_at', '0') ?? 0) < 86400) {
            return 'Apache was already restarted for this today; the change loads at its next restart';
        }
        foreach (['/scripts/restartsrv_httpd --graceful', '/usr/sbin/apachectl graceful', 'systemctl reload httpd'] as $c) {
            if (self::sh($c)['code'] === 0) {
                Database::setSetting('harden_php_restart_at', (string) $now);
                return 'Apache restarted gracefully';
            }
        }
        Logger::event('harden_php_exec', 'critical', '', self::path(), 'PHP-exec rules written but Apache could not be restarted; they are not in force yet');
        return 'Apache could not be restarted; the rules are not in force yet';
    }

    /**
     * One run (9.4-9.6). $force: an operator asked, so the daily limit on
     * runs does not apply.
     *
     * @return array{state:string,message:string,covered?:int,skipped?:int}
     */
    public static function apply(?int $now = null, bool $force = false): array
    {
        $now = $now ?? time();
        $file = self::path();
        if (!self::enabled()) {
            if (!is_file($file)) { return ['state' => 'off', 'message' => 'off']; }
            @unlink($file);
            if (is_file($file)) { return self::result('error', 'PHP-exec rules could not be removed from ' . $file); }
            return self::result('removed', 'PHP-exec rules removed; ' . self::restart(false, $now));
        }
        $srv = self::webServer();
        if ($srv !== 'apache') { return self::result('unsupported', 'PHP-exec hardening not applied: web server is ' . $srv); }

        // Once a day (9.5), or at once when the file is missing and no run
        // was made in the last day (just turned on).
        $last = (int) (Database::setting('harden_php_last_run', '0') ?? 0);
        if (!$force && $now - $last < 86400) { return ['state' => 'waiting', 'message' => 'checked within the last day']; }
        Database::setSetting('harden_php_last_run', (string) $now);

        $plan = self::plan();
        $body = self::render($plan);
        self::noteSkipped($plan['skipped']);
        $counts = ['covered' => count($plan['covered']), 'skipped' => count($plan['skipped'])];
        $tail = $plan['incomplete'] !== '' ? ' (' . $plan['incomplete'] . ')' : '';
        if (is_file($file) && (string) @file_get_contents($file) === $body) {
            return self::result('unchanged', 'PHP-exec rules unchanged: ' . $counts['covered'] . ' folder(s)' . $tail, $counts);
        }
        $dir = self::confDir();
        if (!is_dir($dir) || !is_writable($dir)) {
            return self::result('error', 'PHP-exec rules not applied: ' . $dir . ' is not writable', $counts);
        }
        // A name Apache's conf.d/*.conf include does not pick up.
        $tmp = $dir . '/.' . self::FILE . '.' . getmypid() . '.tmp';
        if (@file_put_contents($tmp, $body) !== strlen($body)) {
            @unlink($tmp);
            return self::result('error', 'PHP-exec rules not applied: could not write ' . $tmp, $counts);
        }
        $t = self::configTest($tmp);
        if (!$t['ok']) {
            @unlink($tmp);
            $why = $t['ran'] ? 'Apache rejected them: ' . $t['output'] : $t['output'];
            Logger::event('harden_php_exec', $t['ran'] ? 'critical' : 'high', '', $file,
                          'PHP-exec rules not applied, Apache unchanged: ' . $why);
            return self::result('error', 'PHP-exec rules not applied, Apache unchanged: ' . $why, $counts);
        }
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            return self::result('error', 'PHP-exec rules not applied: could not move them into ' . $file, $counts);
        }
        @chmod($file, 0644);
        return self::result('applied', 'PHP-exec rules for ' . $counts['covered'] . ' folder(s), '
                            . $counts['skipped'] . ' left out' . $tail . '; ' . self::restart(true, $now), $counts);
    }

    private static function result(string $state, string $msg, array $extra = []): array
    {
        Database::setSetting('harden_php_state', (string) json_encode(['state' => $state, 'message' => $msg, 'at' => time()] + $extra));
        if ($state === 'error') { Logger::warn('PhpExecHardening: ' . $msg); }
        return ['state' => $state, 'message' => $msg] + $extra;
    }

    /** Folders left out because they hold PHP: listed once each in the report (R5). */
    private static function noteSkipped(array $skipped): void
    {
        $was = json_decode((string) (Database::setting('harden_php_skipped', '[]') ?? '[]'), true) ?: [];
        $now = [];
        foreach ($skipped as $d => $why) {
            if ($why !== 'holds PHP files today') { continue; }
            $now[] = $d;
            if (!in_array($d, $was, true)) {
                Prevent::record(['kind' => 'harden_skip', 'path' => $d, 'rule' => 'harden_php_exec', 'action' => 'left alone',
                                 'status' => 'reported', 'detail' => 'PHP-exec rules not applied: this folder holds PHP files']);
            }
        }
        Database::setSetting('harden_php_skipped', (string) json_encode(array_slice($now, 0, 5000)));
    }

    /** `serverscrub harden-php preview` (9.7): what would be covered. Writes nothing. */
    public static function preview(): string
    {
        $srv = self::webServer();
        $plan = self::plan();
        $o = ($srv !== 'apache' ? "Not applied on this server: web server is {$srv}\n" : '')
           . 'Setting harden_php_exec: ' . (self::enabled() ? 'on' : 'off') . "\n"
           . 'Covered (' . count($plan['covered']) . "):\n";
        foreach ($plan['covered'] as $d => $why) { $o .= '  ' . $d . '  [' . $why . "]\n"; }
        $o .= 'Left out (' . count($plan['skipped']) . "):\n";
        foreach ($plan['skipped'] as $d => $why) { $o .= '  ' . $d . '  [' . $why . "]\n"; }
        if ($plan['incomplete'] !== '') { $o .= 'Incomplete: ' . $plan['incomplete'] . "\n"; }
        return $o . "\n" . self::render($plan);
    }
}
