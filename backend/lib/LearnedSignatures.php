<?php
/**
 * What ServerScrub has learned from malware it confirmed itself.
 *
 * Every attack used to need a person to read the files and write a rule. This
 * keeps a fingerprint of each confirmed file instead, so the next copy is found
 * without anyone doing that:
 *
 *   exact    sha256 of the file. Finds identical copies anywhere on the server.
 *   variant  sha256 of the code's shape: variable names, strings and numbers
 *            blanked out. Finds the same shell re-dropped with fresh random
 *            names, which is how the 117 shells of December 2026 differed.
 *   ioc      a host a confirmed loader fetched code from. Finds the next file
 *            that talks to it.
 *
 * Kept in one file, database/learned-signatures.json, which the scanner and the
 * real-time monitor both read and an operator can read too.
 *
 * Safety brakes, because a mistake here repeats itself:
 *   - Learns only from critical findings, never from its own learned matches.
 *   - A learned match is reported as `medium`, so policy quarantines it with a
 *     copy kept; it is never deleted outright on the strength of a fingerprint.
 *   - Marking a finding "not malware" forgets every fingerprint taken from it.
 *   - Short files and short code shapes are not learned: too generic to trust.
 *
 * The shape function is duplicated in backend/daemon/monitor.py and must stay
 * byte-for-byte equivalent; tests/test_learned_signatures.py checks that.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

class LearnedSignatures
{
    const MAX_ENTRIES   = 5000;
    const MIN_FILE      = 200;
    const MIN_SHAPE     = 120;
    const MATCH_SEV     = 'medium';

    /** Hosts too common to be evidence of anything. */
    const BENIGN_HOSTS = '/(?:^|\.)(?:wordpress\.org|w\.org|wp\.com|php\.net|joomla\.org|w3\.org|'
        . 'google\.com|googleapis\.com|gstatic\.com|cloudflare\.com|github\.com|githubusercontent\.com|'
        . 'jquery\.com|gravatar\.com|schema\.org|facebook\.com|twitter\.com|youtube\.com|'
        . 'example\.com|localhost)$/i';

    /** Extensions that look like a TLD in a string but are file names. */
    const NOT_TLD = '/\.(?:php\d?|phtml|js|css|html?|txt|json|xml|png|jpe?g|gif|svg|ico|ini|log|zip|gz|tar|sql|bak|md|lock)$/i';

    private static ?array $cache = null;
    private static int $cacheMtime = -1;

    public static function file(): string
    {
        return defined('SG_LEARNED_FILE') ? SG_LEARNED_FILE : SG_ROOT . '/database/learned-signatures.json';
    }

    /** The code's shape: what is left when the names an attacker randomises are blanked. */
    public static function shape(string $data): string
    {
        $d = substr($data, 0, 65536);
        $i = strpos($d, '?>');
        if ($i !== false) { $d = substr($d, 0, $i); }
        $d = preg_replace("/'(?:[^'\\\\]|\\\\.)*'/s", 'S', $d) ?? '';
        $d = preg_replace('/"(?:[^"\\\\]|\\\\.)*"/s', 'S', $d) ?? '';
        $d = preg_replace('/\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*/', '$', $d) ?? '';
        $d = preg_replace('/\b[0-9]+\b/', 'N', $d) ?? '';
        $d = preg_replace('/\s+/', '', $d) ?? '';
        return substr($d, 0, 4096);
    }

    /** Hosts a loader-like file talks to. Empty unless it both fetches and evals. */
    public static function hosts(string $data): array
    {
        if (!preg_match('/eval\s*\(/i', $data)) { return []; }
        if (!preg_match('/curl_exec\s*\(|file_get_contents\s*\(|fopen\s*\(/i', $data)) { return []; }
        preg_match_all('/[\'"](?:https?:\/\/)?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,24})(?:[\/:][^\'"]*)?[\'"]/i',
                       $data, $m);
        $out = [];
        foreach ($m[1] as $h) {
            $h = strtolower($h);
            if (preg_match(self::NOT_TLD, $h) || preg_match(self::BENIGN_HOSTS, $h)) { continue; }
            $out[$h] = true;
        }
        return array_keys($out);
    }

    /** @return array<int,array> */
    public static function all(): array
    {
        $f = self::file();
        clearstatcache(true, $f);
        $mt = is_file($f) ? (int) filemtime($f) : 0;
        if (self::$cache !== null && $mt === self::$cacheMtime) { return self::$cache; }
        $rows = $mt ? json_decode((string) @file_get_contents($f), true) : [];
        self::$cache = is_array($rows) ? $rows : [];
        self::$cacheMtime = $mt;
        return self::$cache;
    }

    /**
     * Learn from a file confirmed as malware. Returns the fingerprints added.
     * Call while the file is still readable: before it is quarantined or deleted.
     */
    public static function learn(string $path, string $threatName, string $why = ''): array
    {
        if (strpos($threatName, 'SG.Learned.') === 0) { return []; }
        if (!is_file($path) || is_link($path)) { return []; }
        $size = (int) @filesize($path);
        if ($size < self::MIN_FILE || $size > SCAN_MAX_SIZE) { return []; }
        $data = @file_get_contents($path);
        if ($data === false) { return []; }

        $new = [['kind' => 'exact', 'value' => hash('sha256', $data)]];
        $shape = self::shape($data);
        if (strlen($shape) >= self::MIN_SHAPE) {
            $new[] = ['kind' => 'variant', 'value' => hash('sha256', $shape)];
        }
        foreach (self::hosts($data) as $h) { $new[] = ['kind' => 'ioc', 'value' => $h]; }

        $source = hash('sha256', $data);
        return self::update(function (array $rows) use ($new, $threatName, $path, $why, $source) {
            $have = [];
            foreach ($rows as $r) { $have[$r['kind'] . ':' . $r['value']] = true; }
            $added = [];
            foreach ($new as $n) {
                if (isset($have[$n['kind'] . ':' . $n['value']])) { continue; }
                $rows[] = $n + ['from' => $threatName, 'example' => $path, 'why' => $why,
                                'source_sha256' => $source, 'learned_at' => gmdate('c')];
                $added[] = $n;
            }
            if (count($rows) > self::MAX_ENTRIES) { $rows = array_slice($rows, -self::MAX_ENTRIES); }
            return [$rows, $added];
        });
    }

    /** Forget every fingerprint taken from the file with this sha256. Returns how many. */
    public static function forget(string $sourceSha256): int
    {
        $sourceSha256 = strtolower(trim($sourceSha256));
        if ($sourceSha256 === '') { return 0; }
        return (int) self::update(function (array $rows) use ($sourceSha256) {
            $keep = array_values(array_filter($rows,
                fn($r) => ($r['source_sha256'] ?? '') !== $sourceSha256));
            return [$keep, count($rows) - count($keep)];
        });
    }

    /**
     * Does this content match something learned? Null when not.
     * @return array{name:string,severity:string,why:string}|null
     */
    public static function match(string $data): ?array
    {
        $rows = self::all();
        if (!$rows) { return null; }
        $exact = $variant = $ioc = [];
        foreach ($rows as $r) {
            if ($r['kind'] === 'exact')   { $exact[$r['value']]   = $r; }
            if ($r['kind'] === 'variant') { $variant[$r['value']] = $r; }
            if ($r['kind'] === 'ioc')     { $ioc[$r['value']]     = $r; }
        }
        $sha = hash('sha256', $data);
        if (isset($exact[$sha])) { return self::hit('exact', $exact[$sha]); }
        $shape = self::shape($data);
        if (strlen($shape) >= self::MIN_SHAPE && isset($variant[$k = hash('sha256', $shape)])) {
            return self::hit('variant', $variant[$k]);
        }
        foreach ($ioc as $host => $r) {
            if (stripos($data, (string) $host) !== false
                && preg_match('/[\'"\/.]' . preg_quote((string) $host, '/') . '[\'"\/:]/i', $data)) {
                return self::hit('ioc', $r);
            }
        }
        return null;
    }

    private static function hit(string $kind, array $r): array
    {
        $what = ['exact' => 'an identical copy of', 'variant' => 'the same code, renamed, as',
                 'ioc' => 'talks to ' . $r['value'] . ', the server used by'][$kind];
        $base = preg_replace('/[^A-Za-z0-9_.-]/', '_', (string) ($r['from'] ?? 'unknown'));
        return [
            'name'     => 'SG.Learned.' . $kind . '.' . $base,
            'severity' => self::MATCH_SEV,
            'why'      => 'This is ' . $what . ' malware ServerScrub confirmed earlier ('
                        . ($r['from'] ?? '?') . ', first seen at ' . ($r['example'] ?? '?') . ')',
        ];
    }

    /** Read, change and write the file under a lock. $fn returns [rows, result]. */
    private static function update(callable $fn)
    {
        $f = self::file();
        $dir = dirname($f);
        if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
        $lock = @fopen($f . '.lock', 'c');
        if ($lock) { flock($lock, LOCK_EX); }
        try {
            self::$cache = null;
            $rows = is_file($f) ? json_decode((string) @file_get_contents($f), true) : [];
            [$rows, $result] = $fn(is_array($rows) ? $rows : []);
            $tmp = $f . '.' . getmypid() . '.tmp';
            if (@file_put_contents($tmp, json_encode(array_values($rows),
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) !== false) {
                @chmod($tmp, 0600);
                @rename($tmp, $f);
            } else {
                Logger::error('LearnedSignatures: could not write ' . $f);
            }
            self::$cache = null;
            return $result;
        } finally {
            if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
        }
    }
}
