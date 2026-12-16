<?php
/**
 * A product's own file, known by its exact bytes at its own place.
 *
 * 4.40.3 quarantined WP Toolkit's mu-plugin LoginProcessor.php (6 sites,
 * auth_cookie_in_dropin) and WPForms' uploads/wpforms/cache/index.php (4
 * sites, php_in_uploads). The first fix excused them by folder and by shape,
 * and both were holes: a login back door under mu-plugins/wp-toolkit/ was only
 * reported, and three upload shells written as "header(...)" passed as a 404
 * stub. A folder or a shape says nothing about what a file does; a sha256 of
 * the file the product writes says exactly one thing.
 *
 * An entry in backend/data/withdrawn-false-positives.json with "exempt" set:
 *   - exempt "none": these bytes at this place are not a finding of that rule;
 *     exempt "report": they are reported and left in place;
 *   - "place" (a regex on the path) is required: the same bytes anywhere else
 *     are judged as any file is;
 *   - learned fingerprints never match these bytes and are never taken from
 *     them (LearnedSignatures), wherever they lie: a fingerprint of a product
 *     file is always our mistake.
 * An entry without "exempt" (the self_healing_dropper list) only drives the
 * withdrawal of what was learned (RuleWithdrawal); it excuses nothing.
 *
 * Kept in step with genuine_for() in monitor.py.
 */

declare(strict_types=1);

class GenuineFiles
{
    /** @var array<string,array<string,array{exempt:string,why:string,place:string}>> */
    private static array $cache = [];
    private static string $key = '';

    public static function dataFile(): string
    {
        return defined('SG_WITHDRAWN_FP_FILE') ? SG_WITHDRAWN_FP_FILE
             : dirname(__DIR__) . '/data/withdrawn-false-positives.json';
    }

    /** rule => sha256 => entry, re-read when the list changes. */
    private static function all(): array
    {
        $f = self::dataFile();
        clearstatcache(true, $f);
        $k = $f . '|' . (int) @filemtime($f) . '|' . (int) @filesize($f);
        if ($k === self::$key) { return self::$cache; }
        $d = json_decode((string) @file_get_contents($f), true);
        $out = [];
        foreach (is_array($d) ? $d : [] as $rule => $v) {
            if (!is_array($v)) { continue; }
            foreach ((array) ($v['files'] ?? []) as $e) {
                $sha = strtolower((string) ($e['sha256'] ?? ''));
                $ex = (string) ($e['exempt'] ?? '');
                $place = (string) ($e['place'] ?? '');
                if (!preg_match('/^[a-f0-9]{64}$/', $sha) || !in_array($ex, ['none', 'report'], true)
                    || $place === '' || @preg_match($place, '') === false) { continue; }
                $out[(string) $rule][$sha] = ['exempt' => $ex, 'why' => (string) ($e['why'] ?? ''), 'place' => $place];
            }
        }
        self::$key = $k;
        return self::$cache = $out;
    }

    /** The rule a finding name comes from: SG.Learned.<kind>.SG.WP.<rule>.recurring -> <rule>. */
    public static function rule(string $name): string
    {
        $n = preg_replace('/^SG\.Learned\.[a-z]+\./', '', $name) ?? $name;
        return preg_replace('/^SG\.WP\.|(?:\.recurring)+$/D', '', $n) ?? $n;
    }

    /** The entry when these bytes, at this path, are the listed product file for this finding's rule. */
    public static function forRule(string $name, string $path, string $sha): ?array
    {
        $e = self::all()[self::rule($name)][strtolower($sha)] ?? null;
        if ($e === null) { return null; }
        return preg_match($e['place'], str_replace('\\', '/', $path)) === 1 ? $e : null;
    }

    /** Are these bytes a listed product file, for any rule, at any place? */
    public static function known(string $sha): bool
    {
        $sha = strtolower($sha);
        foreach (self::all() as $files) { if (isset($files[$sha])) { return true; } }
        return false;
    }

    /** Why a finding of this name on the file at $path is left alone, or null. Reads the file (capped). */
    public static function excuse(string $name, string $path, int $cap = 4194304): ?string
    {
        if (!self::all() || !is_file($path) || is_link($path) || (int) @filesize($path) > $cap) { return null; }
        $sha = (string) @hash_file('sha256', $path);
        if ($sha === '') { return null; }
        if (($e = self::forRule($name, $path, $sha)) !== null) {
            return 'the product\'s own file, byte for byte (sha256 ' . substr($sha, 0, 12) . ' on the shipped list): ' . $e['why'];
        }
        if (strpos($name, 'SG.Learned.') === 0 && self::known($sha)) {
            return 'a fingerprint learned from a product\'s own file (sha256 ' . substr($sha, 0, 12) . ' on the shipped list)';
        }
        return null;
    }
}
