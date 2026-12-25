<?php
/**
 * GuardedDirIterator — a directory walk that knows which folder it opened.
 *
 * Shakaal, finding 22 (18 Dec 2026): an account loops
 * renameat2(RENAME_EXCHANGE) between a real folder holding shell.php and a
 * symlink. The walk decides on "a" (a folder, not a link), then opens "a" by
 * name -- and by then "a" is the link, so it lists the link's target. The
 * folder with the shell was missed in 327 of 400 walks; 23 of 400 walks
 * threw UnexpectedValueException. PHP cannot open a folder relative to a
 * handle (no openat), so instead, on Linux, each folder opened is checked
 * through /proc/self/fd: the handle the walk just got must be the folder it
 * meant, by real path. If it is not, the folder is opened again, up to
 * TRIES times; one it still cannot open is named in failures() so the scan
 * reads incomplete, never clean. Where /proc/self/fd is missing (Windows,
 * no procfs) it walks as RecursiveDirectoryIterator does.
 */

declare(strict_types=1);

class GuardedDirIterator extends RecursiveDirectoryIterator
{
    public const TRIES = 25;
    public const MAX_NAMED = 100;

    /** @var array<string,string> folder => why it could not be read, this walk */
    private static array $failed = [];
    private static int $failedCount = 0;
    /** The walk root as given, and as resolved. */
    private static string $root = '';
    private static string $rootReal = '';
    private static ?bool $procFd = null;

    /**
     * A path in one form: forward slashes, no "//", no "/./", no trailing
     * slash. String work only; ".." and links are left alone. SERV-203: a
     * walk root with a doubled slash gave children "a//b", /proc/self/fd gave
     * "a/b", and every folder below it was named "not walked", every night.
     */
    public static function norm(string $p): string
    {
        $p = str_replace('\\', '/', $p);
        $p = preg_replace('#/(?:\.?/)+#', '/', $p) ?? $p;
        if (substr($p, -2) === '/.') { $p = substr($p, 0, -2); }
        return $p === '/' ? '/' : (rtrim($p, '/') === '' ? '/' : rtrim($p, '/'));
    }

    /** Always opened by its normal form, so every path below it has one too (getChildren() comes here). */
    public function __construct(string $directory, int $flags = FilesystemIterator::KEY_AS_PATHNAME | FilesystemIterator::CURRENT_AS_FILEINFO)
    {
        parent::__construct(self::norm($directory), $flags);
    }

    /** Forget the failures counted so far (one account's walks). */
    public static function reset(): void
    {
        self::$failed = [];
        self::$failedCount = 0;
    }

    /** Start a walk of $root. */
    public static function begin(string $root): void
    {
        self::$root = self::norm($root);
        $r = @realpath(self::$root);
        self::$rootReal = $r === false ? self::$root : self::norm($r);
        if (self::$procFd === null) { self::$procFd = PHP_OS_FAMILY === 'Linux' && @is_dir('/proc/self/fd'); }
    }

    /** @return array{count:int,named:array<string,string>} */
    public static function failures(): array
    {
        return ['count' => self::$failedCount, 'named' => self::$failed];
    }

    /** lstat()s of a link before it is taken for a link (FLICKER_CHECKS of them, 2^-32 for a 50/50 swap). */
    public const FLICKER_CHECKS = 32;
    private static string $flickerPath = '';
    private static bool $flickerAns = false;

    /**
     * Is this "link" a folder being swapped with one? The listing names both
     * "a" and "b"; each is a link half the time, so a walk that looked once
     * at each skipped both as links in most walks (the larger part of the
     * 327 of 400). A real link stays a link through every look. Only where
     * the folder opened can be checked (/proc/self/fd): elsewhere a link is
     * never followed.
     */
    public static function flickers(string $path): bool
    {
        if (!self::$procFd) { return false; }
        $p = str_replace('\\', '/', $path);
        if ($p === self::$flickerPath) { return self::$flickerAns; }
        $ans = false;
        for ($i = 0; $i < self::FLICKER_CHECKS; $i++) {
            clearstatcache(true, $p);
            if (!@is_link($p)) { $ans = @is_dir($p); break; }
        }
        if ($ans) { self::unstable($p, 'swapped between a folder and a link during the scan'); }
        self::$flickerPath = $p;
        self::$flickerAns = $ans;
        return $ans;
    }

    #[\ReturnTypeWillChange]
    public function hasChildren($allowLinks = false)
    {
        if (parent::hasChildren($allowLinks)) { return true; }
        // It was a link (or not a folder) a moment ago; a folder now, or within
        // FLICKER_CHECKS looks, is one being swapped.
        $p = str_replace('\\', '/', $this->getPathname());
        if (self::$flickerPath === $p) { self::$flickerPath = ''; }
        return self::flickers($p);
    }

    /**
     * A check on a listed file, by name, that may meet the swap: tried up to
     * FLICKER_CHECKS times. A check that fails and then passes means its
     * folder changed under the walk; that folder is named.
     */
    public static function settle(string $path, callable $ok): bool
    {
        for ($i = 0; $i < self::FLICKER_CHECKS; $i++) {
            // A retry forgets every cached realpath: PHP caches "a" -> its
            // target for 120 s, and realpath() of a/shell.php would go on
            // resolving through the link the swap left there.
            if ($i > 0) { clearstatcache(true); } else { clearstatcache(true, $path); }
            if ($ok()) {
                if ($i > 0) { self::unstable(dirname(str_replace('\\', '/', $path)), 'swapped with a link during the scan'); }
                return true;
            }
            if ($i === 0 && !@file_exists(dirname($path))) { return false; }   // gone: nothing to wait for
        }
        return false;
    }

    /** Name a folder that changed under the walk; the account reads incomplete. */
    private static function unstable(string $dir, string $why): void
    {
        if (isset(self::$failed[$dir])) { return; }
        if (self::$failedCount++ < self::MAX_NAMED) { self::$failed[$dir] = $why; }
    }

    /** Tests: pretend /proc/self/fd is (not) there. */
    public static function useProcFd(?bool $on): void { self::$procFd = $on; }

    #[\ReturnTypeWillChange]
    public function getChildren()
    {
        $want = str_replace('\\', '/', $this->getPathname());
        $last = '';
        for ($i = 0; $i < self::TRIES; $i++) {
            // Fast path (Shakaal 28): the newest handles only, before and
            // after; reading every open handle twice made a walk 56 times
            // slower with 1,000 open. It can only confirm; anything else
            // falls back to the full comparison.
            $fast = $i === 0 && self::$procFd;
            $free = $fast ? self::freeSlot() : -1;
            $before = self::$procFd && !$fast ? self::fds() : [];
            try {
                $child = parent::getChildren();
            } catch (\UnexpectedValueException $e) {
                $last = $e->getMessage();
                continue;
            }
            if (!self::$procFd) { return $child; }
            if ($fast) {
                // The handle just opened takes the lowest free number. That
                // number was free a moment ago, so a link there that leads to
                // this folder is this open and nothing older.
                if (@readlink('/proc/self/fd/' . $free) === self::real($want)) { self::$hint = $free; return $child; }
                unset($child);
                continue;
            }
            $opened = self::openedSince($before);
            if ($opened === self::real($want)) { return $child; }
            unset($child);
            // Several new handles, or none: which folder was opened cannot be
            // told. Tried again, then not walked: never trusted unchecked
            // (Shakaal 29, 18 Dec 2026).
            if ($opened === null) { $last = 'which folder was opened could not be confirmed'; continue; }
            $last = 'the folder was swapped for a link while the scan opened it (it led to ' . $opened . ')';
            self::unstable($want, 'swapped with a link during the scan');
        }
        if (isset(self::$failed[$want])) { self::$failed[$want] = $last; throw new \UnexpectedValueException('not walked: ' . $want); }
        if (self::$failedCount++ < self::MAX_NAMED) { self::$failed[$want] = $last !== '' ? $last : 'could not be opened'; }
        throw new \UnexpectedValueException('not walked: ' . $want);
    }

    /** What $path should resolve to: the resolved root, plus the path below it. */
    private static function real(string $path): string
    {
        $path = self::norm($path);
        if (self::$root !== '' && strpos($path, self::$root . '/') === 0) { return self::$rootReal . substr($path, strlen(self::$root)); }
        return $path;
    }

    /**
     * Open handles and what each leads to. By target as well as number: the
     * handle scandir() itself used here is closed again, and the folder opened
     * next often gets its number.
     * @return array<string,string>
     */
    private static function fds(): array
    {
        $o = [];
        foreach ((array) @scandir('/proc/self/fd') as $n) {
            if (is_string($n) && ctype_digit($n)) { $o[$n] = (string) @readlink('/proc/self/fd/' . $n); }
        }
        return $o;
    }

    /** Where the last folder handle was: the next is usually there or one above. */
    private static int $hint = 3;

    /**
     * The lowest free handle number around the hint, found with a few
     * readlinks and no listing (Shakaal 28: listing /proc/self/fd, and reading
     * every handle, twice per folder made a walk 56 times slower with 1,000
     * open). A lower free number elsewhere only means the fast check fails
     * and the full comparison runs.
     */
    private static function freeSlot(): int
    {
        $open = function (int $k): bool { return @readlink('/proc/self/fd/' . $k) !== false; };
        $k = max(0, self::$hint);
        if ($open($k)) {
            for ($n = 0; $open($k) && $n < 65536; $n++) { $k++; }
        } else {
            while ($k > 0 && !$open($k - 1)) { $k--; }
        }
        return $k;
    }

    /** The one directory handle opened since $before, as its real path, or null. */
    private static function openedSince(array $before): ?string
    {
        $found = null;
        foreach (self::fds() as $n => $t) {
            if (isset($before[$n]) && $before[$n] === $t) { continue; }
            if (!is_string($t) || $t === '' || $t[0] !== '/' || strncmp($t, '/proc/', 6) === 0) { continue; }
            if (!@is_dir($t)) { if (substr($t, -10) === ' (deleted)') { return $t; } continue; }
            if ($found !== null) { return null; }
            $found = $t;
        }
        return $found;
    }
}
