<?php
/**
 * Findings that rest on "this is encoded" and nothing else (SERV-85).
 *
 * Wordfence keeps its settings in wp-content/wflogs/*.php: a line that ends the
 * script, then its data, base64 included. The monitor quarantined one of those
 * files for a run of 500 base64 characters. Wordfence wrote it again, so it
 * became critical as ".recurring", and critical files are learned from: within
 * 40 seconds the genuine file was a fingerprint.
 *
 * Two answers, both mirrored in monitor.py:
 *   - code(): data after a hard stop is not judged as code, anywhere;
 *   - a weak finding never grows. It is never critical, never learned from, and
 *     after two quarantines in a day the file stays and an administrator is told;
 *   - inside a plugin or theme it never acts without another sign of malware:
 *     WooCommerce and others keep pictures and keys in their PHP files. A file
 *     that runs what it decodes has that other sign (HiddenRun);
 *   - so have the rules that describe what genuine login and backup plugins do
 *     (single): offline they took, and deleted, eight files of 13 such plugins.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/PhpFlow.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/HiddenRun.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/Signatures.php';
require_once __DIR__ . '/TwoSigns.php';
require_once __DIR__ . '/EncodedData.php';

class WeakPatterns
{
    /** The stop has to be within this much of the file. */
    public const STOP_HEAD = 4096;
    /** Wordfence's own data folder. */
    public const WFLOGS = '#/wp-content/wflogs/[^/]+$#D';
    /** Installed software, and where WordPress keeps it during an update. _P_SOFTWARE in monitor.py. */
    public const SOFTWARE = '#/wp-content/(?:plugins|themes|upgrade|upgrade-temp-backup)/#';
    /** A long text, a replacement table and a call by name: how themes carry templates, too. The monitor only reports it. */
    private const OBFUSCATED = '/^SG\.WP\.charmap_obfuscation(?:\.recurring)*$/D';
    /** Of Heuristics::signs(): the ones that are more than "packed" or "encoded". */
    private const OWN_SIGNS = ['asked' => 1, 'name' => 1, 'admin' => 1];
    /** Quarantines of one path in a day before the file is left alone. */
    public const MAX_A_DAY = 2;
    private const DATA_MAX = 1048576;

    /** @var array<string,array<string,true>>|null */
    private static ?array $lists = null;

    /** @return array<string,true> one of the two lists, which the monitor reads too */
    private static function list(string $which): array
    {
        if (self::$lists === null) {
            $f = dirname(__DIR__) . '/data/weak-patterns.json';
            $j = json_decode((string) @file_get_contents($f), true);
            if (!is_array($j['names'] ?? null) || !is_array($j['single'] ?? null)) { Logger::error('WeakPatterns: cannot read ' . $f . '; every pattern counts as strong'); }
            foreach (['names', 'single'] as $k) { self::$lists[$k] = array_fill_keys(array_map('strval', (array) ($j[$k] ?? [])), true); }
        }
        return self::$lists[$which];
    }

    /** @return array<string,true> */
    public static function names(): array { return self::list('names'); }

    /** @return array<string,true> rules genuine software meets as well: one sign, and no more */
    public static function singles(): array { return self::list('single'); }

    /** The rule of a finding if it is one of those, or null. */
    private static function single(string $threatName): ?string
    {
        $n = (string) preg_replace('/^(?:SG\.Learned\.(?:exact|variant)\.)+/', '', $threatName);
        return preg_match('/^SG\.(?:WP|RT|PHP)\.(\w+)(?:\.recurring)*$/D', $n, $m) === 1 && isset(self::singles()[$m[1]]) ? $m[1] : null;
    }

    /** In installed software, or at the place of a file WordPress ships? */
    private static function inProduct(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match(self::SOFTWARE, $p) === 1) { return true; }
        if (!preg_match('#^(.*)/(wp-(?:admin|includes)/.+|[^/]+\.php)$#D', $p, $m)) { return false; }
        return is_file($m[1] . '/wp-load.php') && is_dir($m[1] . '/wp-includes') && CoreReleaseData::ships($m[2]);
    }

    /**
     * Something against this file that the rule itself did not see: another
     * kind of sign, a rule or a pattern that acts and is not one of these
     * lists, or code that runs what it hides.
     */
    private static function second(string $path, string $c, string $rule): bool
    {
        $signs = Heuristics::signs($path, $c);
        if ($rule === 'admin_creator') { unset($signs['admin']); }
        if ($signs || HiddenRun::why(self::code($c)) !== null) { return true; }
        $h = Heuristics::evaluate($path, $c);
        foreach ($h === null ? [] : array_merge([$h['name']], $h['also']) as $n) {
            if (!isset(self::singles()[$n]) && $n !== 'eval_decoded_payload' && !in_array($n, Heuristics::reportOnlyRules(), true)
                && preg_match(self::OBFUSCATED, 'SG.WP.' . $n) !== 1) { return true; }
        }
        $code = self::code($c);
        // Encoded text is no sign by itself, but beside an administrator made
        // in code it is: inSoftware() acts on the same two the other way round.
        $also = $rule === 'admin_creator' ? [] : self::names();
        foreach (Signatures::activePatterns() as $n => $rx) {
            if (!isset(self::singles()[$n]) && !isset($also[$n]) && !in_array($n, Signatures::REPORT_ONLY, true) && @preg_match($rx, $code) === 1) { return true; }
        }
        // The old modifier runs its result; with a visitor's text in it, that text.
        return PhpFlow::near('/preg_replace\s*\(\s*([\'"]).{0,200}?\/[a-z]*e[a-z]*\1/is', 300, '/\$_(?:GET|POST|REQUEST|COOKIE)\b/i', $code);
    }

    /** Why a finding by one such rule is only reported here, or null. */
    public static function oneSign(string $path, string $threatName): ?string
    {
        $rule = self::single($threatName);
        if ($rule === null || !self::inProduct($path) || self::second($path, self::read($path), $rule)) { return null; }
        return 'Left in place: only one sign speaks against it (' . $rule . '), and it is part of a plugin, a theme or WordPress. Genuine login, backup, '
             . 'cache and SEO plugins do the same. Compare it with the original before you remove it';
    }

    /** Does this finding, or the fingerprint behind it, rest on a weak pattern? */
    public static function is(string $threatName): bool
    {
        $n = (string) preg_replace('/^(?:SG\.Learned\.(?:exact|variant|ioc)\.)+/', '', $threatName);
        return preg_match('/^SG\.(?:RT|PHP)\.(\w+)(?:\.recurring)*$/D', $n, $m) === 1 && isset(self::names()[$m[1]]);
    }

    private const GAP  = '(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|(?://|\#(?!\[))(?:(?!\?>)[^\r\n])*[\r\n])';
    private const PART = '(?:\'(?:[^\'\\\\]|\\\\.)*\'|"[^"$\\\\]*"|\d+)';

    /**
     * The part of a file PHP can run. All of it, unless the file opens with
     * nothing but an unconditional exit or die (no argument, or one plain
     * string or number) and __halt_compiler(): then only that. Anything
     * else before the stop, a call inside exit(), or a stop in a comment or a
     * string: the whole file.
     */
    public static function code(string $content): string
    {
        if (strncasecmp($content, '<?php', 5) !== 0) { return $content; }
        $head = substr($content, 0, self::STOP_HEAD);
        if (stripos($head, '__halt_compiler') === false) { return $content; }
        $g = self::GAP;
        $rx = "~\\A<\\?php(?=\\s|/|\\#)$g+(?:exit|die)$g*(?:\\($g*(?:" . self::PART . ")?$g*\\)$g*)?;$g*__halt_compiler\\s*\\(\\s*\\)\\s*(?:;\\s*(?:\\?>)?|\\?>)~is";
        return preg_match($rx, $head, $m) === 1 ? $m[0] : $content;
    }

    public static function inWflogs(string $path): bool
    {
        return preg_match(self::WFLOGS, str_replace('\\', '/', $path)) === 1;
    }

    /**
     * Does one round of decoding the data behind a hard stop give PHP code?
     * Not asked of Wordfence's own folder, which stores real attack requests.
     */
    public static function hidesCode(string $path, string $content): bool
    {
        $at = strlen(self::code($content));
        if ($at === strlen($content) || self::inWflogs($path)) { return false; }
        $data = substr($content, $at, self::DATA_MAX);
        $left = self::DATA_MAX;
        $php = function (string $s) use (&$left): bool {
            $left -= strlen($s);
            return PhpFlow::has('/<\?(?:php\b|=)|(?<![\w$])(?<!->|::)(?:eval|assert|system|shell_exec|passthru|exec)\s*\(\s*[\w$@\'"]|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i', $s);
        };
        // base64 wraps lines at 64 or 76 characters; hex is valid base64 as well, so it goes first.
        PhpFlow::all('~(?:[A-Za-z0-9+/]{32,}+[\r\n]*+)++[A-Za-z0-9+/]*+={0,2}~', $data, $m);
        foreach (array_slice($m[0], 0, 256) as $run) {
            $run = (string) preg_replace('/\s+/', '', $run);
            if ($left <= 0) { break; }
            if (ctype_xdigit($run) && $php((string) hex2bin(substr($run, 0, strlen($run) & ~1)))) { return true; }
            if ($php((string) base64_decode($run))) { return true; }
        }
        return false;
    }

    private static function onlyEncoded(string $threatName): bool
    {
        return self::is($threatName) || preg_match(self::OBFUSCATED, $threatName) === 1;
    }

    private static function read(string $path): string
    {
        return is_file($path) && !is_link($path) ? (string) @file_get_contents($path, false, null, 0, SCAN_MAX_SIZE) : '';
    }

    /** A finding for encoded text, in a file that also runs it: two signs, in an update's folder too. */
    public static function runs(string $path, string $threatName): bool
    {
        return self::onlyEncoded($threatName) && HiddenRun::why(self::code(self::read($path))) !== null;
    }

    /**
     * Why a weak finding in a plugin or theme is only reported, or null. Asked
     * after wordpress.org's lists, which withdraw the finding altogether.
     */
    public static function inSoftware(string $path, string $threatName): ?string
    {
        if (!self::onlyEncoded($threatName) || preg_match(self::SOFTWARE, str_replace('\\', '/', $path)) !== 1) { return null; }
        $c = self::read($path);
        return array_intersect_key(Heuristics::signs($path, $c), self::OWN_SIGNS) || HiddenRun::why(self::code($c)) !== null ? null
            : 'Left in place: all that was seen is that something in it is encoded, and it is part of a plugin or theme. Genuine ones '
            . 'keep pictures, fonts and keys that way';
    }

    /**
     * Why the policy must leave this weak finding's file where it is, or null.
     * Tells an administrator, once a day for one path, when something keeps
     * writing the file.
     */
    public static function leave(string $path, string $threatName): ?string
    {
        if (!self::is($threatName)) { return null; }
        if (self::inWflogs($path)) {
            return 'Wordfence keeps its own data in this folder, and all that was seen is that something is encoded';
        }
        $head = is_file($path) && !is_link($path) ? (string) @file_get_contents($path, false, null, 0, self::STOP_HEAD + 1) : '';
        if (self::code($head) !== $head) { return 'the file ends the script before its data, so nothing in it can run'; }
        $n = 0;
        foreach (Database::fetchAll("SELECT threat_name FROM threats WHERE file_path=? AND status IN ('quarantined','deleted')
                                      AND COALESCE(resolved_at, detected_at) >= CAST(? AS INTEGER) LIMIT 50", [$path, time() - 86400]) as $r) {
            $n += self::is((string) $r['threat_name']) ? 1 : 0;
        }
        if ($n < self::MAX_A_DAY) { return null; }
        $why = 'it was quarantined ' . $n . ' times in a day and something keeps writing it again. All that was seen is that '
             . 'something in it is encoded, so it stays; find out what writes it';
        if (!Database::fetchOne("SELECT id FROM security_events WHERE type='weak_file_returns' AND target=? AND timestamp>=? LIMIT 1",
                                [$path, time() - 86400])) {
            Logger::event('weak_file_returns', 'high', '', $path, 'Left in place: ' . $why);
        }
        return $why;
    }

    /**
     * SERV-209: why an encoded-string finding with no second sign is only
     * reported, or null. Asked after wordpress.org's lists, which withdraw a
     * plugin's own file altogether.
     */
    public static function encodedAlone(string $path, string $threatName): ?string
    {
        if (EncodedData::rule($threatName) === null || self::secondSign($path)) { return null; }
        return 'Left in place: all that was seen is a long encoded string, and nothing else in the file speaks against it: it does '
             . 'not run what it decodes. Site builders and plugins keep form definitions, pictures and keys that way';
    }

    /**
     * SERV-209: is there more against this file than an encoded string? It
     * runs what it decodes (HiddenRun), or one of TwoSigns' signs holds. An
     * unreadable file has none: it is reported, not moved.
     */
    public static function secondSign(string $path): bool
    {
        $c = self::read($path);
        if ($c === '') { return false; }
        return EncodedData::runs(self::code($c)) || TwoSigns::signs($path, $c) !== [];
    }

    /**
     * Once, at the first update to a version with this class: forget what was
     * learned from weak findings, and say on their rows why the files already
     * in quarantine are probably not malware. None is put back: Wordfence has
     * written newer ones since.
     * @return array{done:bool,forgotten:int,listed:string[],error:string}
     */
    public static function withdraw(): array
    {
        $out = ['done' => false, 'forgotten' => 0, 'listed' => [], 'error' => ''];
        $marker = 'weak_fingerprints_withdrawn:1';
        if (Database::onceDone($marker)) { $out['done'] = true; return $out; }
        $ran = Database::runOnce($marker, function () use (&$out) {
            try { $out['forgotten'] = LearnedSignatures::forgetWeak(); }
            catch (\Throwable $e) { $out['error'] = $e->getMessage(); throw $e; }
            $why = 'Probably not malware: quarantined only because something in it is encoded. If it belongs to Wordfence '
                 . '(wp-content/wflogs), Wordfence has written a new one since. Check it before you restore or delete it';
            foreach (Database::fetchAll("SELECT id, file_path, threat_name FROM threats WHERE status='quarantined'
                                          AND (threat_name LIKE 'SG.%.recurring' OR threat_name LIKE 'SG.Learned.%' OR file_path LIKE '%/wp-content/wflogs/%')
                                          ORDER BY id DESC LIMIT 2000") as $r) {
                if (!self::is((string) $r['threat_name'])) { continue; }
                Database::query('UPDATE threats SET detail=? WHERE id=?', [$why, $r['id']]);
                $out['listed'][] = (string) $r['file_path'];
            }
        });
        if (!$ran) { if ($out['error'] === '') { $out['error'] = 'the database step did not run'; } return $out; }
        Logger::info('Forgot ' . $out['forgotten'] . ' fingerprint(s) learned from weak patterns; '
                   . count($out['listed']) . ' quarantined file(s) marked for review');
        if ($out['listed']) {
            Logger::event('weak_quarantine_review', 'medium', '', '', count($out['listed']) . ' file(s) in quarantine were taken only because '
                . 'something in them is encoded, and may be genuine: ' . implode(', ', array_slice(array_unique($out['listed']), 0, 20)));
        }
        return $out;
    }
}
