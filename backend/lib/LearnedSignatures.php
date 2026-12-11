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
    const MIN_SHAPE     = 80;
    const MAX_SHAPE_INPUT = 524288;
    const MATCH_SEV     = 'medium';

    /** Hosts too common to be evidence of anything. */
    const BENIGN_HOSTS = '/(?:^|\.)(?:wordpress\.org|w\.org|wp\.com|php\.net|joomla\.org|w3\.org|'
        . 'google\.com|googleapis\.com|gstatic\.com|cloudflare\.com|github\.com|githubusercontent\.com|'
        . 'jquery\.com|gravatar\.com|schema\.org|facebook\.com|twitter\.com|youtube\.com|'
        . 'example\.com|localhost)$/i';

    /** Extensions that look like a TLD in a string but are file names. */
    const NOT_TLD = '/\.(?:php\d?|phtml|js|css|html?|txt|json|xml|png|jpe?g|gif|svg|ico|ini|log|zip|gz|tar|sql|bak|md|lock)$/i';

    /** Two-letter country codes, and the generic TLDs malware is actually hosted on. */
    const REAL_TLD = '/\.(?:[a-z]{2}|com|net|org|info|biz|xyz|top|sbs|site|online|shop|club|live|store|tech|space|icu|cfd|click|link|pro|app|dev|cloud|fun|win|vip|monster|buzz|rest|bond|lol)$/i';

    private static ?array $cache = null;
    private static bool $seedWarned = false;
    private static string $cacheKey = '';

    public static function file(): string
    {
        return defined('SG_LEARNED_FILE') ? SG_LEARNED_FILE : SG_ROOT . '/database/learned-signatures.json';
    }

    /** The code's shape: what is left when the names an attacker randomises are blanked. */
    /**
     * The code's shape: what is left when the names an attacker randomises are
     * blanked. Covers the WHOLE file, so malware appended to a legitimate file
     * gives a shape that file alone never has; it stops at a "?>" only when what
     * follows is a packed binary payload, which differs from copy to copy.
     */
    public static function shape(string $data): string
    {
        if (strlen($data) > self::MAX_SHAPE_INPUT) { return ''; }
        $d = $data;
        for ($i = strpos($d, '?>'); $i !== false; $i = strpos($d, '?>', $i + 2)) {
            if (self::binaryAfter($d, $i + 2)) { $d = substr($d, 0, $i); break; }
        }
        foreach ([["/'(?:[^'\\\\]++|\\\\.)*+'/s", 'S'], ['/"(?:[^"\\\\]++|\\\\.)*+"/s', 'S'],
                  ['/\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*/', '$'],
                  ['/\b[0-9]+\b/', 'N'], ['/\s+/', '']] as [$re, $to]) {
            $d = preg_replace($re, $to, $d);
            if ($d === null) { return ''; }
        }
        return $d;
    }

    /** Is what follows mostly bytes no source file contains? */
    private static function binaryAfter(string $d, int $at): bool
    {
        $chunk = substr($d, $at, 512);
        if ($chunk === '' || $chunk === false) { return false; }
        $bad = preg_match_all('/[^\x09\x0a\x0d\x20-\x7e]/', $chunk);
        return $bad * 10 >= strlen($chunk) * 3;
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
            if (!preg_match(self::REAL_TLD, $h)) { continue; }
            $out[$h] = true;
        }
        return array_keys($out);
    }

    /** @return array<int,array> */
    /** Fingerprints shipped with the release, learned from earlier incidents. */
    public static function seedFile(): string
    {
        return defined('SG_LEARNED_SEED') ? SG_LEARNED_SEED : SG_ROOT . '/backend/data/learned-seed.json';
    }

    private static function readJson(string $f): array
    {
        if (!is_file($f)) { return []; }
        $rows = json_decode((string) @file_get_contents($f), true);
        return is_array($rows) ? $rows : [];
    }

    /**
     * Everything this server knows: what it learned itself, plus what shipped
     * with the release, minus anything an operator said is not malware. Those
     * verdicts are kept here as "forgotten" rows, so a fingerprint the release
     * ships again next time stays forgotten on this server.
     */
    public static function all(): array
    {
        $f = self::file();
        $sf = self::seedFile();
        clearstatcache(true, $f);
        clearstatcache(true, $sf);
        $key = (is_file($f) ? filemtime($f) : 0) . ':' . (is_file($sf) ? filemtime($sf) : 0);
        if (self::$cache !== null && $key === self::$cacheKey) { return self::$cache; }

        $deadSrc = $deadVal = $deadShape = $have = $out = [];
        foreach (self::readJson($f) as $r) {
            if (($r['kind'] ?? '') === 'forgotten') {
                if (!empty($r['source_sha256'])) { $deadSrc[$r['source_sha256']] = true; }
                if (!empty($r['value']))         { $deadVal[$r['value']] = true; }
                if (!empty($r['source_shape']))  { $deadShape[$r['source_shape']] = true; }
                continue;
            }
            $out[] = $r;
            $have[($r['kind'] ?? '') . ':' . ($r['value'] ?? '')] = true;
        }
        $seed = self::readJson($sf);
        if (!$seed && !self::$seedWarned) {
            // Not fatal: the built-in rules and this server's own file still
            // run. Said once per process, not once per file scanned.
            self::$seedWarned = true;
            try {
                Logger::warn('LearnedSignatures: shipped fingerprints ' . $sf
                           . (is_file($sf) ? ' could not be parsed' : ' are missing')
                           . '; scanning without them');
            } catch (\Throwable $e) { /* logging must not stop a scan */ }
        }
        foreach ($seed as $r) {
            if (!is_array($r)) { continue; }
            if (!in_array($r['kind'] ?? '', ['exact', 'variant', 'ioc'], true)) { continue; }
            $k = $r['kind'] . ':' . ($r['value'] ?? '');
            if (isset($have[$k]) || isset($deadVal[$k])
                || isset($deadSrc[$r['source_sha256'] ?? ''])
                || isset($deadShape[$r['source_shape'] ?? ''])) { continue; }
            $out[] = $r + ['seed' => true];
            $have[$k] = true;
        }
        self::$cacheKey = $key;
        self::$generation++;
        return self::$cache = $out;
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
        $shapeHash = strlen($shape) >= self::MIN_SHAPE ? hash('sha256', $shape) : '';
        $byOperator = strpos($threatName, 'operator:') === 0;
        return self::update(function (array $rows) use ($new, $threatName, $path, $why, $source, $shapeHash, $byOperator) {
            $have = [];
            foreach ($rows as $i => $r) { $have[($r['kind'] ?? '') . ':' . ($r['value'] ?? '')] = $i; }
            $added = [];
            foreach ($new as $n) {
                $k = $n['kind'] . ':' . $n['value'];
                if (isset($have[$k])) {
                    // Already learned -- usually by the scanner, from its own
                    // finding. An operator teaching a file with the same
                    // fingerprint makes the row theirs: RuleWithdrawal never
                    // removes an operator's fingerprint, and before this an
                    // operator teaching an auto-learned file recorded nothing
                    // at all. The row is re-pointed at the TAUGHT file: left
                    // on its old source, a shared IOC host made the operator
                    // the owner of a known false positive's whole source, and
                    // withdrawal kept all of it (24 Wordfence files flagged).
                    $i = $have[$k];
                    if ($byOperator && strpos((string) ($rows[$i]['from'] ?? ''), 'operator:') !== 0) {
                        $rows[$i]['from'] = $threatName;
                        $rows[$i]['why'] = $why;
                        $rows[$i]['example'] = $path;
                        $rows[$i]['source_sha256'] = $source;
                        $rows[$i]['source_shape'] = $shapeHash;
                        $rows[$i]['taught_at'] = gmdate('c');
                        $added[] = $n;
                    }
                    continue;
                }
                $rows[] = $n + ['from' => $threatName, 'example' => $path, 'why' => $why,
                                'source_sha256' => $source, 'source_shape' => $shapeHash,
                                'learned_at' => gmdate('c')];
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
        $shipped = count(array_filter(self::all(),
            fn($r) => !empty($r['seed']) && ($r['source_sha256'] ?? '') === $sourceSha256));
        return $shipped + (int) self::update(function (array $rows) use ($sourceSha256) {
            $keep = array_values(array_filter($rows,
                fn($r) => ($r['source_sha256'] ?? '') !== $sourceSha256));
            $n = count($rows) - count($keep);
            $keep[] = ['kind' => 'forgotten', 'source_sha256' => $sourceSha256, 'at' => gmdate('c')];
            return [$keep, $n];
        });
    }

    /**
     * Forget every fingerprint taken from these source files, except ones an
     * operator taught by hand. Used by RuleWithdrawal when a rule that taught
     * them is corrected. Returns how many rows were removed.
     *
     * @param string[] $sourceSha256s
     */
    public static function forgetSources(array $sourceSha256s): int
    {
        $dead = [];
        foreach ($sourceSha256s as $s) {
            $s = strtolower(trim((string) $s));
            if ($s !== '') { $dead[$s] = true; }
        }
        if (!$dead) { return 0; }
        return (int) self::update(function (array $rows) use ($dead) {
            $keep = array_values(array_filter($rows, fn($r) =>
                ($r['kind'] ?? '') === 'forgotten'
                || !isset($dead[strtolower((string) ($r['source_sha256'] ?? ''))])
                || strpos((string) ($r['from'] ?? ''), 'operator:') === 0
                || (string) ($r['why'] ?? '') === 'taught by an operator'));
            $n = count($rows) - count($keep);
            $at = gmdate('c');
            foreach (array_keys($dead) as $src) {
                $keep[] = ['kind' => 'forgotten', 'source_sha256' => $src, 'at' => $at];
            }
            return [$keep, $n];
        });
    }

    /**
     * Forget whatever this content matches, and everything else taken from the
     * same sources. Used when an operator says a file is not malware: the
     * cleared file is often a renamed copy, whose own sha256 was never learned.
     */
    public static function forgetMatching(string $data): int
    {
        $sources = [];
        $values  = [];
        $shipped = 0;
        $sha   = hash('sha256', $data);
        $shape = self::shape($data);
        $var   = strlen($shape) >= self::MIN_SHAPE ? hash('sha256', $shape) : '';
        foreach (self::all() as $r) {
            $hit = ($r['kind'] === 'exact' && $r['value'] === $sha)
                || ($r['kind'] === 'variant' && $var !== '' && $r['value'] === $var)
                || ($r['kind'] === 'ioc' && self::mentions($data, (string) $r['value']));
            if ($hit) {
                if (!empty($r['seed'])) { $shipped++; }
                $values[($r['kind'] ?? '') . ':' . ($r['value'] ?? '')] = true;
                if (!empty($r['source_sha256'])) { $sources[$r['source_sha256']] = true; }
            }
        }
        if (!$values && $var === '') { return 0; }
        return $shipped + (int) self::update(function (array $rows) use ($sources, $values, $var) {
            // Also every copy learned with the same shape: the operator has
            // said this code is not malware, whichever copy taught it.
            $keep = array_values(array_filter($rows, fn($r) =>
                !isset($values[($r['kind'] ?? '') . ':' . ($r['value'] ?? '')])
                && !isset($sources[$r['source_sha256'] ?? ''])
                && !($var !== '' && ($r['source_shape'] ?? '') === $var)));
            $n = count($rows) - count($keep);
            $at = gmdate('c');
            foreach (array_keys($sources) as $src) {
                $keep[] = ['kind' => 'forgotten', 'source_sha256' => $src, 'at' => $at];
            }
            foreach (array_keys($values) as $v) {
                $keep[] = ['kind' => 'forgotten', 'value' => $v, 'at' => $at];
            }
            if ($var !== '') { $keep[] = ['kind' => 'forgotten', 'source_shape' => $var, 'at' => $at]; }
            return [$keep, $n];
        });
    }

    private static function mentions(string $data, string $host): bool
    {
        return $host !== '' && stripos($data, $host) !== false
            && (bool) preg_match('/[\'"\/.]' . preg_quote($host, '/') . '[\'"\/:]/i', $data);
    }

    /**
     * Does this content match something learned? Null when not. $withoutSources
     * (sha256 => true) answers as if those sources had been forgotten.
     * @return array{name:string,severity:string,why:string}|null
     */
    public static function match(string $data, array $withoutSources = []): ?array
    {
        if (!$withoutSources) {
            // The common case: SERV-39's cached index, built once per load.
            $ix = self::index();
            if (!$ix['exact'] && !$ix['variant'] && !$ix['ioc']) { return null; }
            [$exact, $variant, $ioc] = [$ix['exact'], $ix['variant'], $ix['ioc']];
        } else {
            $rows = self::all();
            if (!$rows) { return null; }
            $exact = $variant = $ioc = [];
            foreach ($rows as $r) {
                // As if forgetSources($withoutSources) had run: their rows gone,
                // an operator's kept. RuleWithdrawal's plan, before the write.
                if ($withoutSources && isset($withoutSources[strtolower((string) ($r['source_sha256'] ?? ''))])
                    && strpos((string) ($r['from'] ?? ''), 'operator:') !== 0
                    && (string) ($r['why'] ?? '') !== 'taught by an operator') { continue; }
                if ($r['kind'] === 'exact')   { $exact[$r['value']]   = $r; }
                if ($r['kind'] === 'variant') { $variant[$r['value']] = $r; }
                if ($r['kind'] === 'ioc')     { $ioc[$r['value']]     = $r; }
            }
        }
        $sha = hash('sha256', $data);
        if (isset($exact[$sha])) { return self::hit('exact', $exact[$sha]); }
        $shape = self::shape($data);
        if (strlen($shape) >= self::MIN_SHAPE && isset($variant[$k = hash('sha256', $shape)])) {
            return self::hit('variant', $variant[$k]);
        }
        foreach ($ioc as $host => $r) {
            if (self::mentions($data, (string) $host)) {
                return self::hit('ioc', $r);
            }
        }
        return null;
    }

    /**
     * Exact (sha256) match only. For files where the shape and the hosts mean
     * nothing -- a php.ini, an .htaccess -- and for the ClamAV walk, which
     * would otherwise pay for a shape of every PHP file twice over.
     */
    public static function matchExact(string $data): ?array
    {
        $exact = self::index()['exact'];
        if (!$exact) { return null; }
        $sha = hash('sha256', $data);
        return isset($exact[$sha]) ? self::hit('exact', $exact[$sha]) : null;
    }

    private static ?array $index = null;
    private static int $indexGen = -1;
    /** Bumped every time all() is rebuilt, so the index cannot outlive it. */
    private static int $generation = 0;

    /**
     * all(), keyed by kind and value, built once per change of the files.
     *
     * match() used to rebuild these three maps from every row for every file
     * it was asked about. At 164 rows nobody noticed; at the ~900 the kit
     * fingerprints bring, over a 100,000-file scan, it is ninety million
     * array writes spent re-deriving the same answer.
     *
     * @return array{exact:array,variant:array,ioc:array}
     */
    private static function index(): array
    {
        $rows = self::all();
        if (self::$index !== null && self::$indexGen === self::$generation) { return self::$index; }
        $ix = ['exact' => [], 'variant' => [], 'ioc' => []];
        foreach ($rows as $r) {
            $k = $r['kind'] ?? '';
            if (isset($ix[$k]) && isset($r['value'])) { $ix[$k][(string) $r['value']] = $r; }
        }
        self::$indexGen = self::$generation;
        return self::$index = $ix;
    }

    private static function hit(string $kind, array $r): array
    {
        $what = ['exact' => 'an identical copy of', 'variant' => 'the same code, renamed, as',
                 'ioc' => 'talks to ' . $r['value'] . ', the server used by'][$kind];
        $from = (string) ($r['from'] ?? 'unknown');
        $base = preg_replace('/[^A-Za-z0-9_.-]/', '_', $from);
        // Where it came from, in words. A row this server learned names the
        // path it learned from; a shipped row says what it was taken from.
        // Shipped rows used to read "first seen at ?", which told an operator
        // deciding whether to trust a deletion nothing at all.
        $ex = trim((string) ($r['example'] ?? ''));
        $where = $ex === '' ? '' : (strpos($ex, '/') === 0 ? ', first seen at ' . $ex : ', from ' . $ex);
        return [
            'name'     => 'SG.Learned.' . $kind . '.' . $base,
            'severity' => self::MATCH_SEV,
            'why'      => 'This is ' . $what . ' malware ServerScrub confirmed earlier ('
                        . $from . $where . ')',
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
