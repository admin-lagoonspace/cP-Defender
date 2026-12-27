<?php
/**
 * PearLock — keep PEAR's command-line entry points out of reach of websites.
 *
 * Production, 3 Dec 2026: a theme's file include was pointed at pearcmd.php
 * (on every ea-php include path) and "config-create" wrote a web shell. PHP
 * running as a site's user cannot include a file it cannot read, so
 * pearcmd.php and peclcmd.php are kept root-owned and 0600: root's `pear` and
 * `pecl` still work, websites cannot include them.
 *
 * Re-applied by the scheduler (hourly) because a PHP package update puts the
 * files back 0644. A no-op where none of the files exists. Never follows a
 * symlink, never touches anything but these two names under ROOTS.
 */

class PearLock
{
    /** PEAR directories of EA4, CloudLinux alt-php and the system PHP. */
    public const ROOTS = [
        '/opt/cpanel/ea-php*/root/usr/share/pear',
        '/opt/alt/php*/usr/share/pear',
        '/opt/remi/php*/root/usr/share/pear',         // remi (SERV-140)
        '/usr/share/pear',
        '/usr/share/php',
    ];
    public const FILES = ['pearcmd.php', 'peclcmd.php'];
    /** Bound on what one run will look at: 2 names x this many directories. */
    public const MAX_DIRS = 64;

    /** Tests prefix every root with a sandbox. */
    private static string $base = '';
    public static function setBase(string $b): void { self::$base = rtrim($b, '/'); }

    /** @return string[] the files there are, never a symlink */
    public static function candidates(): array
    {
        $dirs = [];
        foreach (self::ROOTS as $r) {
            foreach (glob(self::$base . $r, GLOB_ONLYDIR) ?: [] as $d) {
                $dirs[$d] = true;
                if (count($dirs) >= self::MAX_DIRS) { break 2; }
            }
        }
        $out = [];
        foreach (array_keys($dirs) as $d) {
            foreach (self::FILES as $f) {
                $p = $d . '/' . $f;
                if (!is_link($p) && is_file($p)) { $out[] = $p; }
            }
        }
        return $out;
    }

    /**
     * Lock every candidate: owner root where we are root, mode 0600. What is
     * reported is read back from the file, not what was asked for.
     * @return array{found:int,locked:string[],already:int,failed:string[]}
     */
    public static function apply(): array
    {
        $r = ['found' => 0, 'locked' => [], 'already' => 0, 'failed' => []];
        $root = function_exists('posix_geteuid') && posix_geteuid() === 0;
        foreach (self::candidates() as $p) {
            $r['found']++;
            clearstatcache(true, $p);
            if (self::locked($p, $root)) { $r['already']++; continue; }
            if ($root && @fileowner($p) !== 0) { @chown($p, 0); @chgrp($p, 0); }
            @chmod($p, 0600);
            clearstatcache(true, $p);
            if (self::locked($p, $root)) { $r['locked'][] = $p; }
            else { $r['failed'][] = $p . ' (mode ' . sprintf('%04o', @fileperms($p) & 07777) . ', owner ' . @fileowner($p) . ')'; }
        }
        return $r;
    }

    private static function locked(string $p, bool $root): bool
    {
        $mode = @fileperms($p);
        if ($mode === false || ($mode & 0077) !== 0) { return false; }
        return !$root || @fileowner($p) === 0;
    }

    /** One line for the scheduler log. */
    public static function summary(array $r): string
    {
        if ($r['found'] === 0) { return 'pear lock: no pearcmd.php or peclcmd.php on this server, nothing to do'; }
        return 'pear lock: ' . $r['found'] . ' file(s), ' . count($r['locked']) . ' locked now, ' . $r['already'] . ' already locked'
             . ($r['failed'] ? ', FAILED: ' . implode('; ', $r['failed']) : '');
    }
}
