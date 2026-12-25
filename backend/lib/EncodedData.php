<?php
/**
 * "Something in it is encoded" is not malware by itself (SERV-209).
 *
 * A site builder republished a static site; its contact-form handler carries
 * its form definitions as one base64 string of 182 KB, which decodes to JSON.
 * The monitor's long_b64 pattern quarantined it in the same second, and the
 * live contact form broke. Nothing in the file ran what it decoded.
 *
 * So, for the four rules that see only an encoded run (ENCODED):
 *   - blob(): every encoded run decodes to JSON, or goes straight to
 *     json_decode(), and nothing in the file can run code: no finding at all;
 *   - otherwise the finding is reported and never moves the file without a
 *     second sign (WeakPatterns::leave(), which asks HiddenRun and TwoSigns).
 * No allow-list by function or file name: an attacker copies names.
 * Mirrored by encoded_blob() and _ENC_SINK in backend/daemon/monitor.py.
 */

declare(strict_types=1);

require_once __DIR__ . '/PhpFlow.php';
require_once __DIR__ . '/HiddenRun.php';

class EncodedData
{
    /** The rules that only see an encoded run: monitor (long_b64, hex_str) and scan (long_base64, hex_string_long). */
    public const ENCODED = ['long_b64', 'hex_str', 'long_base64', 'hex_string_long'];
    /** Decoded per run, at most. */
    public const DECODE_MAX = 4194304;
    /** All JSON checks of one file together, at most. */
    public const JSON_MS = 50;
    /** Runs looked at per file. More than this and it is not called data. */
    public const RUNS_MAX = 32;

    private const B64 = '~[\'"]([A-Za-z0-9+/]{500,}+={0,2})[\'"]~';
    private const HEX = '~(?<![0-9a-fA-F])([0-9a-fA-F]{200,}+)(?![0-9a-fA-F])~';
    /** Anything that could run what it decodes. Wider than a second sign: here it only keeps the finding. */
    public const SINK = '~(?<![\w$>:])(?:eval|assert|create_function|call_user_func(?:_array)?|system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\('
                      . '|preg_replace\s*\(\s*([\'"]).{0,200}?/[a-z]*e[a-z]*\1'
                      . '|(?<![\w$>:])(?:include|require)(?:_once)?\b[^;]{0,200}\$'
                      . '|(?<![\w$>:&])\$\w+\s*\(~is';
    /** A callable taken from the request. */
    private const ASKED_CALL = '~(?<![\w$>:])(?:array_map|array_filter|array_walk(?:_recursive)?|array_reduce|u[ak]?sort|iterator_apply|register_shutdown_function|register_tick_function|set_error_handler|set_exception_handler|ob_start|forward_static_call(?:_array)?)\s*\([^;]{0,120}?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b~i';
    private const WRITES = '~(?<![\w$>:])(?:file_put_contents|fopen|copy|rename|move_uploaded_file)\s*\(\s*([^,;]{1,200}?)\s*,~i';
    private const LOADS = '~(?<![\w$>:])(?:include|require)(?:_once)?\b\s*\(?\s*([^;]{1,200}?)\s*\)?\s*;~i';
    /** PHP code in the decoded text. */
    private const PHP_IN = '~<\?(?:php\b|=)~i';
    private const TO_JSON = '~json_decode\s*\(\s*(?:base64_decode|hex2bin)\s*\(\s*[\'"]~i';

    /** The rule of a finding, if it is one of the four. */
    public static function rule(string $threatName): ?string
    {
        $n = (string) preg_replace('/^(?:SG\.Learned\.(?:exact|variant|ioc)\.)+/', '', $threatName);
        return preg_match('/^SG\.(?:RT|PHP)\.(\w+?)(?:\.recurring)*$/D', $n, $m) === 1 && in_array($m[1], self::ENCODED, true) ? $m[1] : null;
    }

    /** Could anything in this code run what it decodes? */
    public static function sink(string $code): bool
    {
        return PhpFlow::has(self::SINK, $code) || PhpFlow::has(self::ASKED_CALL, $code) || self::writesThenLoads($code);
    }

    /** Does it write a file and then include or require the same target? */
    public static function writesThenLoads(string $code): bool
    {
        if (PhpFlow::all(self::WRITES, $code, $w) === 0) { return false; }
        $norm = function (string $s): string { return strtolower((string) preg_replace('/\s+/', '', trim($s, " \t\r\n()"))); };
        $targets = array_flip(array_map($norm, $w[1]));
        PhpFlow::all(self::LOADS, $code, $l);
        foreach ($l[1] ?? [] as $x) {
            if (isset($targets[$norm($x)])) { return true; }
        }
        return false;
    }

    /**
     * Is every encoded run in this code data: JSON once decoded, or handed
     * straight to json_decode()? And nothing in the file can run code?
     * Unknown (too many runs, too slow, too big) is not data.
     */
    public static function blob(string $code): bool
    {
        try { return self::data($code); } catch (\Throwable $e) { return false; }
    }

    private static function data(string $code): bool
    {
        if (self::sink($code)) { return false; }
        $runs = [];
        foreach ([[self::B64, 'b'], [self::HEX, 'h']] as [$rx, $k]) {
            if (preg_match_all($rx, $code, $m, PREG_OFFSET_CAPTURE) === false) { return false; }
            foreach ($m[1] as [$s, $at]) { $runs[] = [$k, $s, (int) $at]; }
        }
        if (!$runs || count($runs) > self::RUNS_MAX) { return false; }
        $direct = PhpFlow::all(self::TO_JSON, $code, $d, PREG_OFFSET_CAPTURE) > 0 ? $d[0] : [];
        $t0 = microtime(true);
        foreach ($runs as [$k, $s, $at]) {
            if (strlen($s) > self::DECODE_MAX * 2) { return false; }
            // Hex is valid base64 too: such a run is judged once, as hex.
            if ($k === 'b' && ctype_xdigit(rtrim($s, '='))) { continue; }
            // A hex run inside another base64 run is part of that run.
            if ($k === 'h' && self::inside($runs, $at)) { continue; }
            $raw = $k === 'b' ? base64_decode($s, true) : @hex2bin(strlen($s) % 2 ? substr($s, 0, -1) : $s);
            // Handed straight to json_decode() it is data even if it does not parse; it is still read.
            if (!is_string($raw) || (!self::json($raw) && !self::handedToJson($direct, $at)) || self::holdsPhp($raw)) { return false; }
            if ((microtime(true) - $t0) * 1000 > self::JSON_MS) { return false; }
        }
        return true;
    }

    /** PHP code in the decoded text, also once JSON escapes are undone. */
    public static function holdsPhp(string $raw): bool
    {
        if (preg_match(self::PHP_IN, $raw) === 1) { return true; }
        $v = json_decode($raw, true);
        if ($v === null) { return false; }
        $flat = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        return is_string($flat) && preg_match(self::PHP_IN, $flat) === 1;
    }

    /** JSON with an object or list at the top; anything else is not called data. */
    public static function json(string $raw): bool
    {
        $raw = ltrim($raw, "\xEF\xBB\xBF \t\r\n");
        if ($raw === '' || ($raw[0] !== '{' && $raw[0] !== '[')) { return false; }
        json_decode($raw);
        return json_last_error() === JSON_ERROR_NONE;
    }

    /** Can HiddenRun see this code run what it decodes? */
    public static function runs(string $code): bool
    {
        return HiddenRun::why($code) !== null;
    }

    /** @param array<int,array{0:string,1:int}> $direct */
    private static function handedToJson(array $direct, int $at): bool
    {
        foreach ($direct as [$s, $o]) {
            if ($at === $o + strlen($s)) { return true; }
        }
        return false;
    }

    /** @param array<int,array{0:string,1:string,2:int}> $runs */
    private static function inside(array $runs, int $at): bool
    {
        foreach ($runs as [$k, $s, $o]) {
            if ($k === 'b' && !ctype_xdigit(rtrim($s, '=')) && $at >= $o && $at < $o + strlen($s)) { return true; }
        }
        return false;
    }
}
