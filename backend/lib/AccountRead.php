<?php
/**
 * Reading a file that may be in an account's tree, as root, without being led
 * by a link the account swapped in after the scanner looked.
 *
 * Found by Shakaal 4 on 4.41.0 work (2026-12-15): an account swapped
 * /home/u1/public_html/race between a folder and a link to /root/secret while
 * root read it by name; the root-only /root/secret/s.txt was hashed and
 * recorded as the account's file. The scanner, the monitor and the core and
 * official-copy checks all read by name the same way.
 *
 * PHP can only open by name, so the file is checked AFTER it is open:
 *   - what is open (fstat) must be what the name leads to now, with every
 *     part of the name looked at afresh (realpath with the cache cleared);
 *   - a name in an account's home must lead into that same home;
 *   - a file with a second name in a home that is not the account's own is
 *     refused, as one can be made to stand for somebody else's file.
 * A link swapped in before the open and out again after it is caught by the
 * first check (the inode differs); one left in place by the second.
 *
 * Refused reads return false, as an unreadable file does, and are counted.
 * A developer's Windows machine has no owners and no links: there it reads.
 */

declare(strict_types=1);

class AccountRead
{
    /** @var int refused since the process started (tests, scan summaries) */
    public static $refused = 0;


    /**
     * The content of a file, at most $max bytes (-1: all of it), or false.
     * @return string|false
     */
    public static function contents(string $path, int $max = -1)
    {
        $h = self::open($path);
        if ($h === null) { return false; }
        $c = $max < 0 ? stream_get_contents($h) : stream_get_contents($h, $max);
        fclose($h);
        return $c;
    }

    /** @return string|false sha256 of the file that was opened and checked */
    public static function sha256(string $path)
    {
        $h = self::open($path);
        if ($h === null) { return false; }
        $ctx = hash_init('sha256');
        hash_update_stream($ctx, $h);
        fclose($h);
        return hash_final($ctx);
    }

    /** @return string|false any hash_algos() digest of the file that was opened and checked */
    public static function hash(string $algo, string $path)
    {
        $h = self::open($path);
        if ($h === null) { return false; }
        $ctx = hash_init($algo);
        hash_update_stream($ctx, $h);
        fclose($h);
        return hash_final($ctx);
    }

    /** @return string|false md5 of the file that was opened and checked (core release lists) */
    public static function md5(string $path)
    {
        $h = self::open($path);
        if ($h === null) { return false; }
        $ctx = hash_init('md5');
        hash_update_stream($ctx, $h);
        fclose($h);
        return hash_final($ctx);
    }

    /** @return resource|null an open, checked handle; null when refused or unreadable */
    public static function open(string $path)
    {
        $h = self::fopenBounded($path);
        if ($h === false) { return null; }
        if (DIRECTORY_SEPARATOR !== '/' || self::checked($h, $path)) { return $h; }
        fclose($h);
        self::$refused++;
        return null;
    }

    /**
     * Does the name, looked at afresh now, lead inside the tree it is in
     * (see tree())? Where only root can change the folders on the way, yes. For the scanner's walk: the
     * root it was given and every file it is about to hand on, in cPanel
     * mode as much as in the standalone panel.
     */
    public static function inTree(string $path): bool
    {
        if (DIRECTORY_SEPARATOR !== '/') { return true; }
        clearstatcache(true);
        $home = self::tree($path);
        if ($home === null) { return true; }
        $real = @realpath($path);
        return $real !== false && strpos($real . '/', $home[0] . '/') === 0;
    }

    /** Seconds an open may take: a name swapped for a FIFO blocks open() for ever. */
    private const OPEN_SECS = 3;
    /** @var bool|null SIGALRM interrupts a blocked open (CLI with pcntl) */
    private static $alarm = null;

    /**
     * fopen() that cannot hang. PHP has no O_NONBLOCK for a plain open, and an
     * account that swaps a scanned file for a FIFO would stop the scan inside
     * open(2) until somebody writes to it. A SIGALRM handler installed without
     * SA_RESTART makes that open fail with EINTR instead; the type is then
     * checked on what was opened. Without pcntl (the web SAPI) a plain fopen.
     *
     * @return resource|false
     */
    private static function fopenBounded(string $path)
    {
        if (self::$alarm === null) {
            self::$alarm = PHP_SAPI === 'cli' && function_exists('pcntl_signal') && function_exists('pcntl_alarm')
                && defined('SIGALRM') && pcntl_signal(SIGALRM, function () { }, false);
            if (self::$alarm && function_exists('pcntl_async_signals')) { pcntl_async_signals(true); }
        }
        if (self::$alarm) { pcntl_alarm(self::OPEN_SECS); }
        $h = @fopen($path, 'rb');
        if (self::$alarm) { pcntl_alarm(0); }
        return $h;
    }

    /** @param resource $h */
    private static function checked($h, string $path): bool
    {
        $open = @fstat($h);
        if (!is_array($open) || ($open['mode'] & 0170000) !== 0100000) { return false; }   // a regular file only
        clearstatcache(true);                     // every part of the name, afresh
        $real = @realpath($path);
        if ($real === false) { return false; }
        $now = @stat($real);
        if (!is_array($now) || $now['dev'] !== $open['dev'] || $now['ino'] !== $open['ino']) { return false; }
        $home = self::tree($path);
        if ($home !== null) {
            if (strpos($real . '/', $home[0] . '/') !== 0) { return false; }
            if ($open['nlink'] > 1 && $open['uid'] !== $home[1]) { return false; }
        }
        return true;
    }

    /** @var array<string,bool> folders only root can change, by name */
    private static $trusted = [];
    /** @var array<string,array{0:string,1:int}> first folder another user can change, by name */
    private static $trees = [];

    /**
     * The tree a path is in: the first folder on its way that a user other
     * than root can change -- one not root's own, or that others may write --
     * as [real path, owner uid]. Everything below it its owner can swap for a
     * link, so a name there must lead back inside it. null when every folder
     * on the way is root's own and nobody else's to write.
     *
     * Not only /home: Shakaal 4 (2026-12-15) swapped /var/www/html/race, owned
     * by apache, for a link to /root/secret and the scan read 202 root-only
     * files. A root-made link on the way is followed and its target judged
     * the same way; one made by anybody else is refused.
     *
     * @return array{0:string,1:int}|null
     */
    private static function tree(string $path, int $depth = 0): ?array
    {
        $no = ['/nonexistent-tree', -1];
        if ($depth > 8) { return $no; }
        $parts = array_values(array_filter(explode('/', dirname($path)), 'strlen'));
        $prefix = '';
        foreach ($parts as $i => $part) {
            $prefix .= '/' . $part;
            if (isset(self::$trusted[$prefix])) { continue; }
            if (isset(self::$trees[$prefix])) { return self::$trees[$prefix]; }
            $st = @lstat($prefix);
            if (!is_array($st)) { return $no; }
            $type = $st['mode'] & 0170000;
            if ($type === 0120000) {
                if ((int) $st['uid'] !== 0) { return $no; }
                $to = @realpath($prefix);
                if ($to === false) { return $no; }
                $rest = implode('/', array_slice($parts, $i + 1));
                return self::tree($to . '/' . ($rest === '' ? '' : $rest . '/') . basename($path), $depth + 1);
            }
            if ($type !== 0040000) { return $no; }
            if ((int) $st['uid'] === 0 && ($st['mode'] & 0022) === 0) {
                if (count(self::$trusted) > 8192) { self::$trusted = []; }
                self::$trusted[$prefix] = true;
                continue;
            }
            $real = @realpath($prefix);
            if ($real === false) { return $no; }
            if (count(self::$trees) > 4096) { self::$trees = []; }
            return self::$trees[$prefix] = [$real, (int) $st['uid']];
        }
        return null;
    }
}
