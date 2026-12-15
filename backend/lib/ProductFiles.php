<?php
/**
 * ServerScrub's own files, known by their content.
 *
 * The scanner took its own files away: a copy of the package in an account
 * while it was being installed, and files of the running installation in a full
 * scan. Every package now carries the sha256 of each file in it, written when
 * it is built.
 *
 * By content and not by folder. Something dropped into our folder is judged
 * like anything else, and a file of ours that was changed is reported and left:
 * the product does not run without it.
 *
 * A checkout has no list, and then nothing is recognised.
 * Kept in step with product_file() and product_changed() in monitor.py.
 */
class ProductFiles
{
    /** Beside the data files, so every updater there ever was copies it. */
    public const LIST = 'backend/data/package-files.sha256';

    private static ?string $root = null;
    private static ?string $file = null;
    /** @var array{0:array<string,string>,1:array<string,bool>,2:array<string,bool>}|null path => sha, shas, names */
    private static ?array $list = null;

    /** DEVELOPMENT ONLY: another installation and its list. Nulls: the real one. */
    public static function use(?string $root, ?string $file): void
    {
        self::$root = $root === null ? null : str_replace('\\', '/', $root);
        self::$file = $file;
        self::$list = null;
    }

    private static function load(): array
    {
        if (self::$list !== null) { return self::$list; }
        self::$list = [[], [], []];
        $raw = (string) @file_get_contents(self::$file ?? dirname(__DIR__, 2) . '/' . self::LIST);
        preg_match_all('/^([0-9a-f]{64})  (\S.*?)\r?$/m', $raw, $m, PREG_SET_ORDER);
        foreach ($m as [, $sha, $path]) {
            self::$list[0][$path] = $sha;
            self::$list[1][$sha]  = true;
            self::$list[2][basename($path)] = true;
        }
        return self::$list;
    }

    /** Does a file of this version have this sha256? */
    public static function has(string $sha): bool { return isset(self::load()[1][$sha]); }

    /** Is this a file of ours, byte for byte, wherever it lies? */
    public static function is(string $path, string $content): bool
    {
        // The name first: nothing is hashed for any other file on the server.
        return isset(self::load()[2][basename(str_replace('\\', '/', $path))]) && self::has(hash('sha256', $content));
    }

    /** Is this a file of the running installation that is not as it was shipped? */
    public static function changed(string $path): bool
    {
        $root = (self::$root ?? str_replace('\\', '/', dirname(__DIR__, 2))) . '/';
        $path = str_replace('\\', '/', $path);
        if (strpos($path, $root) !== 0) { return false; }
        $want = self::load()[0][substr($path, strlen($root))] ?? null;
        return $want !== null && is_file($path) && @hash_file('sha256', $path) !== $want;
    }

    /**
     * Why a file of the running installation is not quarantined or deleted, not
     * even by hand: the panel and every command stop with it. Null for any
     * other file, one dropped into our folder included. Asked when somebody
     * acts on a file, so links and ".." in its folder are followed; a link to
     * our file that lies somewhere else is not ours.
     */
    public static function keep(string $path): ?string
    {
        $root  = self::$root ?? dirname(__DIR__, 2);
        $slash = function ($p): string { return rtrim(str_replace('\\', '/', (string) $p), '/'); };
        foreach ([$slash($path), $slash(@realpath(dirname($path))) . '/' . basename($path)] as $p) {
            foreach ([$slash($root), $slash(@realpath($root))] as $r) {
                if ($p === '' || $r === '' || strpos($p, $r . '/') !== 0) { continue; }
                if (!isset(self::load()[0][substr($p, strlen($r) + 1)])) { continue; }
                return 'this file belongs to ServerScrub itself, and the panel and every command stop working without it. '
                     . 'To put the original back, update ServerScrub or install the same version again: ' . $path;
            }
        }
        return null;
    }

    /** The finding for such a file. */
    public static function finding(): array
    {
        return ['name' => 'product_file_changed', 'severity' => 'high', 'report_only' => true,
                'why'  => 'A file of ServerScrub itself is not as it was shipped. Left in place, because the product does not '
                        . 'run without it. If nobody here changed it, install the same version again and look for how it was done'];
    }
}
