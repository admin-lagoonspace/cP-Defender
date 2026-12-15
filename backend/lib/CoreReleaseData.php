<?php

/**
 * The list of WordPress releases that ships with the product: which files each
 * release since 5.0 has, and their content (SERV-84). Reads one file and makes
 * no request. Apart from CoreReleases, which also asks wordpress.org, because
 * the rules in Heuristics.php need this half and must load without the rest.
 */

declare(strict_types=1);

require_once __DIR__ . '/Logger.php';

class CoreReleaseData
{
    private static ?array $data = null;
    private static ?array $names = null;

    private static function data(): array
    {
        if (self::$data === null) {
            $f = getenv('SG_CORE_RELEASES') ?: dirname(__DIR__) . '/data/wp-core-releases.json';
            $j = json_decode((string) @file_get_contents($f), true);
            $ok = is_array($j) && isset($j['v'], $j['s'], $j['f']);
            if (!$ok) { Logger::error('The list of WordPress releases could not be read: ' . $f); }
            self::$data = $ok ? $j : ['v' => [], 's' => [], 'f' => []];
        }
        return self::$data;
    }

    public static function reset(): void { self::$data = null; self::$names = null; }

    public static function bundled(string $version): bool { return in_array($version, self::data()['v'], true); }

    /** Does any bundled release have a file with this content, at any path? */
    public static function has(string $md5): bool
    {
        if (strlen($md5) !== 32) { return false; }
        foreach (self::data()['f'] as $line) { if (strpos($line, $md5 . ':') !== false) { return true; } }
        return false;
    }

    /** Does any bundled release have a file of this name, in any folder? */
    public static function named(string $base): bool
    {
        if (self::$names === null) {
            self::$names = [];
            foreach (array_keys(self::data()['f']) as $rel) { self::$names[strtolower(basename((string) $rel))] = true; }
        }
        return isset(self::$names[$base]);
    }

    /** Does any bundled release have a file at this path? */
    public static function ships(string $rel): bool { return isset(self::data()['f'][$rel]); }

    /** Does this bundled release have a file at this path? */
    public static function inRelease(string $rel, string $version): bool
    {
        foreach (explode(' ', self::data()['f'][$rel] ?? '') as $one) {
            if (in_array($version, self::of($rel, substr($one, 0, 32)), true)) { return true; }
        }
        return false;
    }

    /**
     * Releases that ship exactly this content at this path, oldest first.
     * Makes no request.
     *
     * @return string[]
     */
    public static function of(string $rel, string $md5): array
    {
        $d = self::data();
        $at = strlen($md5) === 32 ? strpos($d['f'][$rel] ?? '', $md5 . ':') : false;
        if ($at === false) { return []; }
        $out = [];
        $s = $d['s'][(int) substr($d['f'][$rel], $at + 33, 8)] ?? [];
        for ($i = 0; $i + 1 < count($s); $i += 2) {
            for ($n = $s[$i]; $n <= $s[$i + 1]; $n++) { $out[] = $d['v'][$n]; }
        }
        return $out;
    }

    /** of(), for content in which version.php may carry a locale's line. @return string[] */
    public static function ofContent(string $rel, string $bytes): array
    {
        $r = self::of($rel, md5($bytes));
        if (!$r && $rel === 'wp-includes/version.php') {
            $r = self::of($rel, md5((string) preg_replace('/\n\$wp_local_package = \'[A-Za-z_]{2,12}\';\n\z/', '', $bytes)));
        }
        return $r;
    }

    /** rel => md5 of one bundled release (en_US), or null. */
    public static function sums(string $version): ?array
    {
        $d = self::data();
        $i = array_search($version, $d['v'], true);
        if ($i === false) { return null; }
        $in = [];
        foreach ($d['s'] as $k => $s) {
            for ($n = 0; $n + 1 < count($s); $n += 2) {
                if ($i >= $s[$n] && $i <= $s[$n + 1]) { $in[$k] = true; break; }
            }
        }
        $out = [];
        foreach ($d['f'] as $rel => $line) {
            foreach (explode(' ', $line) as $one) {
                if (isset($in[(int) substr($one, 33)])) { $out[$rel] = substr($one, 0, 32); break; }
            }
        }
        return $out;
    }
}
