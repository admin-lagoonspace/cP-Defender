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
 *            that talks to it, and only reports it: one shell full of links
 *            taught t.me, gitlab.com and "site.com", and the last of these took
 *            a genuine plugin file away in the middle of an update.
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

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/WeakPatterns.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/PhpFlow.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/GenuineFiles.php';

class LearnedSignatures
{
    const MAX_ENTRIES   = 5000;
    const MIN_FILE      = 200;
    const MIN_SHAPE     = 80;
    const MAX_SHAPE_INPUT = 524288;
    /** "?>" after which binary data is looked for. */
    private const MAX_TAGS = 4096;
    const MATCH_SEV     = 'medium';

    /** What every finding made from a web address is called. */
    const ADDRESS = 'SG.Learned.ioc.';
    /** Why such a finding never acts. */
    const ADDRESS_WHY = 'all that was seen is a web address that a malware file also had. Genuine software can have the same link, '
        . 'so the file stays until something else in it is found';
    /** Endings with a second part: yoursite.co.uk. */
    const TWO_PART = ['co' => 1, 'com' => 1, 'org' => 1, 'net' => 1, 'gov' => 1, 'ac' => 1, 'edu' => 1];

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
        for ($i = strpos($d, '?>'), $n = 0; $i !== false && $n < self::MAX_TAGS; $i = strpos($d, '?>', $i + 2), $n++) {
            if (self::binaryAfter($d, $i + 2)) { $d = substr($d, 0, $i); break; }
        }
        // A quote that never closes: no later one does either. Tried again from
        // each of them, 100 KB of "\ took 29 seconds.
        foreach ([["/'(?:[^'\\\\]++|\\\\.)*+(?:'|\\\\?\z(*COMMIT)(*F))/s", 'S'], ['/"(?:[^"\\\\]++|\\\\.)*+(?:"|\\\\?\z(*COMMIT)(*F))/s', 'S'],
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

    /** @var array{hosts:array<string,int>,placeholders:array<string,int>}|null */
    private static ?array $common = null;

    /**
     * Is this an address everybody uses, or a placeholder like site.com? One
     * list for both engines, backend/data/common-hosts.json. If it cannot be
     * read every host is: nothing is learned or matched without it.
     */
    public static function common(string $host): bool
    {
        if (self::$common === null) {
            $f = dirname(__DIR__) . '/data/common-hosts.json';
            $j = json_decode((string) @file_get_contents($f), true);
            $ok = !empty($j['hosts']) && !empty($j['placeholders']);
            if (!$ok) { Logger::error('LearnedSignatures: cannot read ' . $f . '; no web address is learned or matched'); }
            self::$common = ['hosts' => $ok ? array_flip($j['hosts']) : [], 'placeholders' => $ok ? array_flip($j['placeholders']) : []];
        }
        if (!self::$common['hosts']) { return true; }
        $p = explode('.', strtolower(trim($host, '. ')));
        $n = count($p);
        for ($i = 0; $i < $n; $i++) { if (isset(self::$common['hosts'][implode('.', array_slice($p, $i))])) { return true; } }
        $at = $n >= 3 && strlen($p[$n - 1]) === 2 && isset(self::TWO_PART[$p[$n - 2]]) ? $n - 3 : $n - 2;
        return isset(self::$common['placeholders'][$p[max(0, $at)]]);
    }

    /** Hosts a loader-like file talks to. Empty unless it both fetches and evals. */
    public static function hosts(string $data): array
    {
        if (!preg_match(PhpFlow::fast('/eval\s*\(/i', $data), $data)) { return []; }
        if (!preg_match(PhpFlow::fast('/curl_exec\s*\(|file_get_contents\s*\(|fopen\s*\(/i', $data), $data)) { return []; }
        PhpFlow::all('/[\'"](?:https?:\/\/)?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,24})(?:[\/:][^\'"]*)?[\'"]/i',
                       $data, $m);
        $out = [];
        foreach ($m[1] as $h) {
            $h = strtolower($h);
            if (preg_match(self::NOT_TLD, $h) || self::common($h)) { continue; }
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
        // "It is encoded" is true of genuine files too (SERV-85).
        if (strpos($threatName, 'SG.Learned.') === 0 || WeakPatterns::is($threatName)) { return []; }
        if (!is_file($path) || is_link($path)) { return []; }
        $size = (int) @filesize($path);
        if ($size < self::MIN_FILE || $size > SCAN_MAX_SIZE) { return []; }
        $data = AccountRead::contents($path);
        if ($data === false) { return []; }
        // WordPress's own file, whatever rule matched it. Learned once, it is
        // taken wherever it lies, long after the rule is corrected.
        if (strpos($threatName, 'operator:') !== 0 && CoreReleaseData::has(md5($data))) { return []; }
        // A product's own file on the shipped list, or bytes an operator has
        // marked not malware at any path (a restore does that): never a
        // fingerprint, or the mistake is repeated on every other account.
        if (strpos($threatName, 'operator:') !== 0 && (GenuineFiles::known(hash('sha256', $data)) || self::cleared(hash('sha256', $data)))) { return []; }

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
                // A shared link says nothing about the malware it was read in.
                if ($r['kind'] !== 'ioc' && !empty($r['source_sha256'])) { $sources[$r['source_sha256']] = true; }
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
                if (self::ignored($r)) { continue; }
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
        // A product's own file on the shipped list (GenuineFiles): whatever
        // was learned, these bytes are not it. 4.40.3 learned WP Toolkit's
        // sign-in and took it on every site, also after a restore.
        if (GenuineFiles::known($sha)) { return null; }
        if (isset($exact[$sha])) { return self::hit('exact', $exact[$sha]); }
        // Shape and web addresses: of what can run, not of data behind a hard stop.
        $data = WeakPatterns::code($data);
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

    /** Has an operator marked these bytes not malware, at any path? A failed lookup is a no. */
    private static function cleared(string $sha): bool
    {
        try {
            return (bool) Database::fetchOne("SELECT 1 FROM file_verdicts WHERE sha256 = ? AND verdict = 'not_malware' LIMIT 1", [$sha]);
        } catch (\Throwable $e) {
            return false;
        }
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
        return isset($exact[$sha]) && !GenuineFiles::known($sha) ? self::hit('exact', $exact[$sha]) : null;
    }

    /**
     * Every exact sha256 matchExact() would act on, for Mail Shield's export
     * (SERV-115). Same filter as matchExact: forgotten, weak and genuine rows
     * are left out, so a fingerprint an operator forgot disappears from the
     * mail path on the next export too.
     *
     * @return string[]
     */
    public static function exactHashes(): array
    {
        $out = [];
        foreach (array_keys(self::index()['exact']) as $sha) {
            $sha = strtolower((string) $sha);
            if (preg_match('/^[a-f0-9]{64}$/', $sha) && !GenuineFiles::known($sha)) { $out[] = $sha; }
        }
        sort($out);
        return $out;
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
            if (isset($ix[$k]) && isset($r['value']) && !self::ignored($r)) { $ix[$k][(string) $r['value']] = $r; }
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

    /** Never matched: learned from a weak finding, or an address everybody uses. */
    private static function ignored(array $r): bool
    {
        return self::weakRow($r) || (($r['kind'] ?? '') === 'ioc' && self::common((string) ($r['value'] ?? '')));
    }

    /** Learned by this server from a finding that only saw encoding: see forgetWeak(). */
    private static function weakRow(array $r): bool
    {
        return empty($r['seed']) && (string) ($r['why'] ?? '') !== 'taught by an operator' && WeakPatterns::is((string) ($r['from'] ?? ''));
    }

    /**
     * Remove every fingerprint this server learned from a weak finding. An
     * operator's and the shipped ones stay. A file that cannot be read as a
     * list is not touched: throws, and the next update tries again.
     */
    public static function forgetWeak(): int
    {
        $n = 0;
        foreach (self::ownRows() as $r) { $n += is_array($r) && self::weakRow($r) ? 1 : 0; }
        if ($n === 0) { return 0; }
        return (int) self::update(function (array $rows) {
            $keep = array_values(array_filter($rows, fn($r) => !is_array($r) || !self::weakRow($r)));
            return [$keep, count($rows) - count($keep)];
        });
    }

    /** This server's rows. Throws when the file is there and is no list: it is then left as it is. */
    private static function ownRows(): array
    {
        $f = self::file();
        if (!is_file($f)) { return []; }
        $rows = json_decode((string) @file_get_contents($f), true);
        if (!is_array($rows)) {
            Logger::error('LearnedSignatures: ' . $f . ' is unreadable or damaged; left as it is');
            throw new \RuntimeException($f . ' is unreadable or damaged; left as it is');
        }
        return $rows;
    }

    /**
     * At every update: remove the addresses everybody uses that 4.40.2 and
     * older learned. The exact and variant fingerprints of the same malware
     * stay. Files quarantined for an address alone are marked, once, and do
     * not expire: they may be a plugin's own.
     * @return array{hosts:string[],marked:string[],error:string}
     */
    public static function withdrawHosts(): array
    {
        $out = ['hosts' => [], 'marked' => [], 'error' => ''];
        $dead = function ($r): bool { return is_array($r) && ($r['kind'] ?? '') === 'ioc' && self::common((string) ($r['value'] ?? '')); };
        try {
            foreach (self::ownRows() as $r) { if ($dead($r)) { $out['hosts'][] = (string) $r['value']; } }
            if ($out['hosts'] && self::$common['hosts']) {
                self::update(function (array $rows) use ($dead) {
                    return [array_values(array_filter($rows, function ($r) use ($dead) { return !$dead($r); })), 0];
                });
                Logger::info('Forgot ' . count($out['hosts']) . ' web address(es) learned from malware that anybody may use: '
                           . implode(', ', array_slice($out['hosts'], 0, 50)) . '. The fingerprints of the malware itself stay');
            }
            Database::runOnce('learned_addresses_reviewed:1', function () use (&$out) {
                foreach (Database::fetchAll("SELECT id, file_path FROM threats WHERE status='quarantined' AND threat_name LIKE ? ORDER BY id DESC LIMIT 2000", [self::ADDRESS . '%']) as $r) {
                    Database::query('UPDATE threats SET detail=?, quarantine_expires_at=NULL WHERE id=?',
                        ['Probably not malware: ' . self::ADDRESS_WHY . '. This one was quarantined by an earlier version. Check it, then restore or delete it; it does not expire', $r['id']]);
                    $out['marked'][] = (string) $r['file_path'];
                }
            });
            if ($out['marked']) {
                Logger::event('weak_quarantine_review', 'medium', '', '', count($out['marked']) . ' file(s) in quarantine were taken only because of '
                    . 'a web address in them, and may be genuine: ' . implode(', ', array_slice(array_unique($out['marked']), 0, 20)));
            }
        } catch (\Throwable $e) { $out['error'] = $e->getMessage(); }
        return $out;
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
