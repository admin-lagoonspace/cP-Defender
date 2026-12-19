<?php
/**
 * TwoSigns — act on the SERV-86 rules only with two independent signs.
 *
 * A run over all sites (1,817,279 files) reported, and left live, files
 * confirmed as malware by hand the same day; the same rules also reported
 * genuine files (ManageWP worker, Backuply, Loginizer, NuSOAP, KiviCare and
 * others). "Act" removes genuine files, "report" leaves malware live. So for
 * these rules a finding acts only with two or more independent signs, at
 * least one of them about what the code does (A, B or C); one sign reports.
 *
 *   A  a request value reaches code or command execution
 *   B  code fetched from outside, or unpacked from encoded data, is executed
 *   C  the file rewrites another executable file that also rewrites it
 *   D  deliberate hiding: a name assembled through chr(), hex escapes or pieces
 *   E  a place no genuine code belongs: uploads, upgrade, maintenance
 *      leftovers, a theme's assets, a folder repeated inside itself
 *   F  disguise: a media name, or a WordPress-like root name WordPress
 *      does not ship
 *   G  the file does nothing else: no function or class of its own, little code
 *   H  wordpress.org's list for the exact version lacks the file ("could
 *      not be checked" never counts)
 *
 * Size, mode 444, random folder names and "packed" are never signs. Code
 * that checks a nonce, a capability or a secret before acting is report only
 * at most. A plugin's name or folder never excuses a file.
 *
 * Asked from Scanner::applyThreatPolicy(), which every engine goes through
 * (the monitor through `apply-policy`), so the decision is one for all.
 */

declare(strict_types=1);

require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/PhpFlow.php';

class TwoSigns
{
    /** The rules this applies to (SERV-86). */
    public const RULES = ['request_to_exec_oneliner', 'php_in_uploads', 'eval_in_repeated_dir', 'eval_in_twin_dir',
                          'remote_code_loader', 'packed_code_review', 'eval_decoded_payload',
                          'shell_self_tail_decompress', 'wp_root_typosquat',
                          // SERV-133: twin folder + missing from the list is one place sign and one list sign.
                          'php_in_twin_dir'];
    public const READ_MAX = 1048576;

    private const EXEC = '(?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|eval|assert|create_function|call_user_func(?:_array)?)';
    private const REQ  = '\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*[\'"]HTTP_';
    private const MEDIA = '/\.(?:jpe?g|png|gif|ico|bmp|webp|tiff?|mp3|m3u|mp4|wav|svg|pdf|woff2?|ttf)$/i';
    private const VERIFIED = '/(?<![\w$>:])(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can|hash_equals|openssl_verify|password_verify)\s*\(/i';

    public static function applies(string $rule): bool
    {
        return in_array(preg_replace('/^SG\.WP\.|\.recurring$/', '', $rule), self::RULES, true);
    }

    /**
     * The signs, letter => plain English.
     * @return array<string,string>
     */
    public static function signs(string $path, string $c): array
    {
        $p = str_replace('\\', '/', $path);
        $code = self::code($c);
        $s = [];
        $req = '(?:' . self::REQ . ')';
        // A: the request reaches execution, directly or as the function called.
        if (preg_match('/' . self::EXEC . '\s*\((?:[^;]{0,200}?)' . $req . '/i', $code)
            || preg_match('/(?:' . self::REQ . ')\s*\[[^\]]{1,80}\]\s*\(/i', $code)
            || preg_match('/(?<![\w>:])\$\w+\s*\(\s*' . $req . '/i', $code)
            || preg_match('/`[^`]{0,200}' . $req . '/i', $code)
            || preg_match('/(?:include|require)(?:_once)?\s*\(?\s*' . $req . '/i', $code)) {
            $s['A'] = 'a value from the web request reaches code or command execution';
        }
        // B: unpacked or fetched code is executed.
        if (preg_match('/(?:eval|assert)\s*\([^;]{0,300}?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|curl_exec|file_get_contents\s*\(\s*[\'"]https?:)/i', $code)
            || preg_match('/eval\s*\(\s*[\'"]\?>[\'"]\s*\./i', $code)
            || preg_match('/\$(\w+)\s*=\s*@?(?:curl_exec\s*\(|file_get_contents\s*\(\s*[\'"]?https?:|file_get_contents\s*\(\s*\$|stream_get_contents\s*\()[\s\S]{0,4000}?(?<![\w$>:])(?:eval|assert)\s*\(\s*(?:[\'"]\?>[\'"]\s*\.\s*)?\$\1\b/i', $code)
            || preg_match('/(?:include|require)(?:_once)?\s*\(?\s*(?:base64_decode|str_rot13|gzinflate)\s*\(/i', $code)) {
            $s['B'] = 'code fetched from outside or unpacked from encoded data is executed';
        }
        // D: names hidden through chr(), hex escapes or string pieces.
        if (preg_match('/chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(/i', $code)
            || preg_match('/["\'](?:\\\\x[0-9a-f]{2}){4,}["\']/i', $code)
            || preg_match('/strrev\s*\(\s*[\'"][a-z_]{4,}[\'"]\s*\)/i', $code)
            || preg_match('/\$\w+\s*=\s*[\'"][a-z_]{1,4}[\'"]\s*\.\s*[\'"][a-z_]{1,4}[\'"]\s*\.\s*[\'"][a-z_]{1,6}[\'"]\s*;[^;]{0,200}\$\w+\s*\(/i', $code)) {
            $s['D'] = 'a function name, request key or address is hidden (chr(), escapes or pieces)';
        }
        // E: where no genuine code belongs.
        if (preg_match('#/wp-content/(?:uploads|upgrade|upgrade-temp-backup|maintenance)/#i', $p)
            || preg_match('#/wp-content/themes/[^/]+/assets/#i', $p)
            || preg_match('#/([^/]+)/\1/(?:[^/]+/)*[^/]+$#', $p)) {
            $s['E'] = 'a place where no genuine code belongs';
        }
        // F: disguise.
        $base = strtolower(basename($p));
        if ((preg_match(self::MEDIA, $base) && strpos($c, '<?') !== false && !self::mediaHeader($c))
            || (preg_match('/^wp[\w.-]*\.php$/', $base) && !in_array($base, Heuristics::rootCoreNames(), true)
                && preg_match('#/public_html/[^/]+$#', $p))) {
            $s['F'] = 'disguised: a media or WordPress-like name it does not deserve';
        }
        // C: it rewrites another PHP file that rewrites it back (case 5).
        if (($partner = self::partner($p, $code)) !== null) {
            $s['C'] = 'it rewrites ' . $partner . ', which rewrites it back';
        }
        // H: the official list for this exact version is there and lacks it.
        if (class_exists('OfficialChecksums', false) && OfficialChecksums::inPackage($p) === false) {
            $s['H'] = 'wordpress.org\'s file list for this exact version does not have it';
        }
        // G: nothing else in it.
        $lean = preg_replace('/\s+/', '', $code);
        if ((isset($s['A']) || isset($s['B'])) && !preg_match('/\bfunction\s+&?\w+\s*\(|\bclass\s+\w+/i', $code)
            && strlen((string) $lean) <= 2048) {
            $s['G'] = 'it does nothing else: no function or class of its own';
        }
        return $s;
    }

    /**
     * @return array{act:bool,signs:array<string,string>,why:string}
     */
    public static function decide(string $path, ?string $content = null): array
    {
        if ($content === null) {
            $content = is_file($path) && !is_link($path) ? (string) @file_get_contents($path, false, null, 0, self::READ_MAX) : '';
        }
        if ($content === '') {
            return ['act' => false, 'signs' => [], 'why' => 'could not be fully checked (unreadable), so it was not moved'];
        }
        $s = self::signs($path, $content);
        $list = implode('; ', array_map(function ($k, $v) { return $k . ': ' . $v; }, array_keys($s), $s));
        if (preg_match(self::VERIFIED, self::code($content))) {
            return ['act' => false, 'signs' => $s, 'why' => 'the code checks a nonce, capability or secret first, so it is only reported. Signs: ' . ($list ?: 'none')];
        }
        $doing = array_intersect_key($s, ['A' => 1, 'B' => 1, 'C' => 1]);
        if (count($s) >= 2 && $doing) {
            $p = str_replace('\\', '/', $path);
            return ['act' => true, 'signs' => $s, 'why' => count($s) . ' independent signs: ' . $list,
                    'payload' => self::payload($p, self::code($content)),
                    'partner' => isset($s['C']) ? self::partner($p, self::code($content)) : null];
        }
        return ['act' => false, 'signs' => $s, 'why' => 'one sign is not enough to act on (' . ($list ?: 'none') . ')'];
    }

    // ── Case 2: the loader's payload ────────────────────────────────────────

    /**
     * The file a loader includes, worked out without running anything: a
     * literal name, or one decoded from base64/rot13 up to 3 times. Only the
     * loader's own folder is looked in (one file, first 1 MB).
     * @return array{state:string,path:string,why:string}|null null = no include to follow
     */
    public static function payload(string $p, string $code): ?array
    {
        if (!preg_match('/(?:include|require)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?((?:base64_decode|str_rot13)\s*\(\s*)?[\'"]([^\'"]{1,300})[\'"]/i', $code, $m)) {
            return null;
        }
        $name = $m[2];
        if ($m[1] !== '') {
            for ($i = 0; $i < 3; $i++) {
                $d = stripos($m[1], 'rot13') !== false ? str_rot13($name) : base64_decode($name, true);
                if (!is_string($d) || $d === '' || !preg_match('/^[\x20-\x7e]+$/', $d)) { break; }
                $name = $d;
                if (!preg_match('/^[A-Za-z0-9+\/=]{8,}$/', $name) || strpbrk($name, '.') !== false) { break; }
            }
        }
        $name = ltrim($name, '/');
        $dir = dirname($p);
        if ($name === '' || strpos($name, '..') !== false || strpos($name, '/') !== false) {
            return ['state' => 'outside', 'path' => $name, 'why' => 'the payload ' . $name . ' is outside the loader\'s folder: reported, not moved'];
        }
        $t = $dir . '/' . $name;
        if (!is_file($t) || is_link($t)) {
            return ['state' => 'missing', 'path' => $t, 'why' => 'the payload it loads, ' . $name . ', was not found'];
        }
        $c = (string) @file_get_contents($t, false, null, 0, self::READ_MAX);
        if (self::mediaHeader($c) && stripos($c, '<?php') === false) {
            return ['state' => 'media', 'path' => $t, 'why' => $name . ' is a genuine media file: reported, not moved'];
        }
        if (stripos($c, '<?') === false && !preg_match('/eval|base64_decode|gzinflate/i', $c)) {
            return ['state' => 'plain', 'path' => $t, 'why' => $name . ' holds no code: reported, not moved'];
        }
        return ['state' => 'found', 'path' => $t, 'why' => 'the payload it loads, ' . $name . ', is code: moved with it'];
    }

    // ── Sign C / case 5: two files that restore each other ──────────────────

    private const WRITE = '/(?:file_put_contents|copy|rename)\s*\(([^;]{0,400})/i';

    /** The other PHP file this one writes, when that file writes this one back. */
    public static function partner(string $p, string $code): ?string
    {
        if (!preg_match_all(self::WRITE, $code, $m)) { return null; }
        $root = self::siteRoot($p);
        $tried = 0;
        foreach ($m[1] as $args) {
            if (!preg_match_all('/[\'"]([^\'"]*?\/?([\w.-]+\.php))[\'"]/i', $args, $lit, PREG_SET_ORDER)) { continue; }
            foreach ($lit as $l) {
                foreach (self::candidates($p, $root, $l[1], $l[2]) as $t) {
                    if (++$tried > 25) { return null; }
                    if ($t === $p || !is_file($t) || is_link($t)) { continue; }
                    $tc = self::code((string) @file_get_contents($t, false, null, 0, self::READ_MAX));
                    if (preg_match_all(self::WRITE, $tc, $tm)) {
                        foreach ($tm[1] as $ta) {
                            if (stripos($ta, basename($p)) !== false) { return $t; }
                        }
                    }
                }
            }
        }
        return null;
    }

    /** Where a written name may be: as given, beside the writer, under the site, or a theme's functions.php. */
    private static function candidates(string $p, string $root, string $lit, string $base): array
    {
        $out = [];
        if ($lit !== '' && $lit[0] === '/' && strpos($lit, '/home') === 0) { $out[] = $lit; }
        $out[] = dirname($p) . '/' . ltrim($lit, '/');
        if ($root !== '') {
            $out[] = $root . '/' . ltrim($lit, '/');
            $out[] = $root . '/wp-content/' . ltrim($lit, '/');
            if (strtolower($base) === 'functions.php') {
                foreach (array_slice(glob($root . '/wp-content/themes/*/functions.php') ?: [], 0, 20) as $f) { $out[] = $f; }
            }
            if (preg_match('#/plugins/([^/]+/[^/]+\.php)$#', $lit, $pm)) { $out[] = $root . '/wp-content/plugins/' . $pm[1]; }
        }
        return array_values(array_unique($out));
    }

    private static function siteRoot(string $p): string
    {
        for ($d = dirname($p), $i = 0; $i < 8 && $d !== '/' && $d !== '.' && $d !== ''; $d = dirname($d), $i++) {
            if (is_dir($d . '/wp-content') && (is_file($d . '/wp-config.php') || is_file($d . '/wp-load.php'))) { return $d; }
        }
        return '';
    }

    /** Is this a theme's functions.php (never moved: the site goes down)? */
    public static function themeFunctions(string $p): bool
    {
        return (bool) preg_match('#/wp-content/themes/[^/]+/functions\.php$#i', str_replace('\\', '/', $p));
    }

    /** Code with comments blanked: a docblock runs nothing. */
    private static function code(string $c): string
    {
        $m = PhpFlow::masks($c);
        return $m === null ? $c : $m[0];
    }

    private static function mediaHeader(string $c): bool
    {
        foreach (["\xFF\xD8\xFF", "\x89PNG", 'GIF8', "\x00\x00\x01\x00", 'BM', 'RIFF', 'ID3', "\xFF\xFB", 'II*', 'MM*', '#EXTM3U', '%PDF', 'wOF', '<svg', '<?xml'] as $h) {
            if (strncmp($c, $h, strlen($h)) === 0) { return true; }
        }
        return false;
    }
}
