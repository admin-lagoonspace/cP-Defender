<?php
/**
 * Does a file RUN what it hides?
 *
 * Genuine plugins keep pictures, fonts, keys and templates encoded in their
 * PHP files, so that alone is never acted on (WeakPatterns). What they do not
 * do is decode a text and run it, or write the name of a command as a row of
 * character numbers and call it. This follows a value from where it is decoded
 * or assembled to where it is run, inside one function: a decoder in one
 * function and an a run in another have nothing to do with each other.
 *
 * Asked by the policy, so it answers for findings of the scan and the monitor
 * alike. A text check, never a run: nothing here decodes more than a name.
 */

declare(strict_types=1);

require_once __DIR__ . '/PhpFlow.php';

class HiddenRun
{
    private const SIZE_MAX = 1048576;
    private const SETS_MAX = 600;
    private const VAR    = '\$(?:GLOBALS\s*\[\s*[\'"]\w+[\'"]\s*\]|\w+)';
    /** Not a method, not a declaration, not "new $class(". */
    private const BARE   = '(?<![\w$>:&])(?<!new )(?<!new\s)';
    private const DECODE = '/(?<![\w$>:])(?:(?:base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt|str_rot13|strrev)\s*\(|chr\s*\(\s*hexdec\b)/i';
    private const PACK   = '/(?<![\w$>:])pack\s*\(\s*[\'"]H\*?[\'"]\s*,/i';
    /** A value changed sign by sign with a key. */
    private const XORED  = '/\$\w+\s*(?:\[[^\]]{1,40}\]|\{[^}]{1,40}\})\s*\^|\^\s*\$\w+\s*\[|chr\s*\([^;]{0,80}\^|\bord\s*\([^;]{0,80}\^/i';
    private const TABLE  = '/(?<![\w$>:])(?:strtr|str_replace)\s*\(/i';
    private const LONG   = '/[\'"][^\'"\s]{200}/';
    private const RUN    = '/(?<![\w$>:])(?:eval|assert|create_function)\s*\(/i';
    private const LOAD   = '/(?<![\w$>:])(?:include|require)(?:_once)?\b/i';
    private const ASKED  = '/\A\s*@?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*[\'"]HTTP_)/i';

    /** Names nobody has to hide. */
    private const NAMES = ['eval', 'assert', 'create_function', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'call_user_func',
                           'call_user_func_array'];
    /** Freemius, in many paid plugins, writes 'base64' . '_decode' for the theme review: what comes out is decoded, no more. */
    private const DECODERS = ['base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin', 'convert_uudecode', 'strrev'];

    /** In words that follow "it", or null. $content: the part of the file that can run. */
    public static function why(string $content): ?string
    {
        if (strlen($content) > self::SIZE_MAX || ($m = PhpFlow::masks($content)) === null) { return null; }
        [$txt, $code] = $m;
        foreach (self::parts($txt, $code) as [$t, $c]) {
            if (($w = self::part($t, $c)) !== null) { return $w; }
        }
        return null;
    }

    /** The file cut at each named function. @return array<int,array{0:string,1:string}> */
    private static function parts(string $txt, string $code): array
    {
        PhpFlow::all('/\bfunction\s+&?\s*\w+\s*\(/i', $code, $m, PREG_OFFSET_CAPTURE);
        $at = array_merge([0], array_column($m[0], 1), [strlen($code)]);
        $out = [];
        for ($i = 0; $i < count($at) - 1; $i++) {
            $out[] = [substr($txt, $at[$i], $at[$i + 1] - $at[$i]), substr($code, $at[$i], $at[$i + 1] - $at[$i])];
        }
        return $out;
    }

    private static function part(string $txt, string $code): ?string
    {
        $hidden = []; $direct = []; $named = []; $decoders = []; $sets = []; $opened = []; $written = [];
        $to = function (int $at) use ($txt, $code): string { return (string) substr($txt, $at, strcspn($code, ';', $at)); };
        // The same stretch with its strings emptied: "$a ^ $b" in a text is no calculation.
        $bare = function (string $s): string { return (PhpFlow::masks('<?php ' . $s) ?? ['', ''])[1]; };
        PhpFlow::all('/(' . self::VAR . ')\s*(?:\[[^\]]{0,60}\]\s*)?\.?=(?![=>])/', $txt, $m, PREG_OFFSET_CAPTURE);
        foreach (array_slice($m[1], 0, self::SETS_MAX) as $i => [$v, $at]) {
            if ($code[$at] !== '$') { continue; }
            $s = $to($m[0][$i][1] + strlen($m[0][$i][0]));
            $v = self::key($v);
            $n = strtolower((string) self::text($s));
            if (in_array($n, self::NAMES, true)) { $named[$v] = true; continue; }
            if (in_array($n, self::DECODERS, true)) { $decoders[$v] = true; continue; }
            // Obfuscators of sold code keep tables of harmless names.
            if ($n !== '' && preg_match('/\A[a-z_]\w*\z/', $n)) { continue; }
            if (preg_match(self::ASKED, $s)) { $named[$v] = true; continue; }
            if (preg_match('/\bfopen\s*\(\s*([^,]+),/i', $s, $f)) { $opened[$v] = self::same($f[1]); }
            $sets[] = [$v, $s];
        }
        $uses = function (string $s, array $set): bool {
            if (!$set || !PhpFlow::all('/' . self::VAR . '/', $s, $x)) { return false; }
            foreach ($x[0] as $v) { if (isset($set[self::key($v)])) { return true; } }
            return false;
        };
        $calls = function (string $s) use (&$named, &$decoders): bool {
            $any = $named + $decoders;
            if (!$any) { return false; }
            PhpFlow::all('/' . self::BARE . '(' . self::VAR . ')\s*\(/', $s, $x);
            foreach ($x[1] as $v) { if (isset($any[self::key($v)])) { return true; } }
            return false;
        };
        $decoded = function (string $s) use (&$hidden, $uses, $calls, $bare): bool {
            $b = $bare($s);
            return PhpFlow::has(self::DECODE, $b) || PhpFlow::has(self::XORED, $b) || PhpFlow::has(self::PACK, $s) || self::spelled($s) || $uses($s, $hidden) || $calls($s)
                || (PhpFlow::has(self::TABLE, $s) && PhpFlow::has(self::LONG, $s));
        };
        for ($n = 0; $n < 4; $n++) {
            $was = count($hidden);
            foreach ($sets as [$v, $s]) { if (!isset($hidden[$v]) && $decoded($s)) { $hidden[$v] = true; } }
            if (count($hidden) === $was) { break; }
        }
        // Decoded itself, not made of something decoded: that may be any value of a table.
        $all = $hidden; $hidden = [];
        foreach ($sets as [$v, $s]) {
            $copy = preg_match('/\A\s*' . self::VAR . '\s*\z/', $s) ? self::key($s) : null;
            if ($copy === null ? $decoded($s) : isset($direct[$copy])) { $direct[$v] = true; }
            if ($copy !== null && isset($named[$copy])) { $named[$v] = true; }
        }
        $hidden = $all;

        PhpFlow::all(self::RUN, $code, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[0] as [$call, $at]) {
            $s = $to($at + strlen($call));
            // An assertion of a comparison checks something; one of a bare variable runs it.
            if (stripos($call, 'assert') === 0 && !preg_match('/\A\s*(?:' . self::VAR . '\s*\)|@?\s*(?:' . implode('|', self::DECODERS) . '|pack)\s*\()/i', $s)) { continue; }
            if ($decoded($s)) { return 'runs code that it decodes'; }
        }
        PhpFlow::all('/' . self::BARE . '(' . self::VAR . ')\s*\(/', $txt, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[1] as [$v, $at]) {
            if ($code[$at] !== '$' || preg_match('/\b(?:function|new)\s+&?\s*\z/i', substr($code, max(0, $at - 20), min(20, $at)))) { continue; }
            if (isset($named[self::key($v)])) { return 'calls a function whose name it hides, or takes from a visitor'; }
            if (isset($direct[self::key($v)])) { return 'calls a function whose name it decodes'; }
        }

        // Decoded, written to a file, and that file loaded.
        PhpFlow::all('/(?<![\w$>:])(file_put_contents|fwrite|fputs)\s*\(/i', $code, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[1] as $i => [$fn, $at]) {
            $s = $to($m[0][$i][1] + strlen($m[0][$i][0]));
            if (strtolower($fn) !== 'file_put_contents') {
                if (preg_match('/\A\s*fopen\s*\(\s*([^,]+),[^)]*\)\s*,(.*)\z/is', $s, $f)) { $target = self::same($f[1]); $what = $f[2]; }
                elseif (preg_match('/\A\s*(\$\w+)\s*,(.*)\z/s', $s, $f) && isset($opened[self::key($f[1])])) { $target = $opened[self::key($f[1])]; $what = $f[2]; }
                else { continue; }
            } elseif (preg_match('/\A([^,]+),(.*)\z/s', $s, $f)) { $target = self::same($f[1]); $what = $f[2]; }
            else { continue; }
            if ($target !== '' && $decoded($what)) { $written[$target] = true; }
        }
        PhpFlow::all(self::LOAD, $code, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[0] as [$call, $at]) {
            $s = $to($at + strlen($call));
            if (isset($written[self::same($s)])) { return 'decodes a file and loads it'; }
        }
        return null;
    }

    /** A variable's name, $GLOBALS['a'] and "a" apart. */
    private static function key(string $v): string
    {
        return (string) preg_replace('/[\s\'"]+/', '', $v);
    }

    /** An expression, to compare it with another. */
    private static function same(string $s): string
    {
        $s = (string) preg_replace('/\s+|\A\s*\(|\)\s*\z/', '', str_replace('"', "'", $s));
        return trim($s, '()');
    }

    /** Readable text written as character codes, \x.. or chr(..): three signs of it or more. A byte order mark or a line end is none. */
    private static function spelled(string $s): bool
    {
        return PhpFlow::has('/"[^"]*(?:\\\\x[2-7][0-9a-f]){3}/i', $s)
            || PhpFlow::has('/(?:\bchr\s*\(\s*(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])\s*\)\s*\.?\s*){3}/i', $s);
    }

    /**
     * The text of an expression made of nothing but written-out pieces, if it
     * is not simply one plain string: 'cre'.'ate', strrev('..'), "\x..",
     * a row of chr(..). Null for anything else, and for what is no name.
     */
    private static function text(string $s): ?string
    {
        $s = trim($s);
        if ($s === '' || strlen($s) > 2000) { return null; }
        if (preg_match('/\A(base64_decode|hex2bin|str_rot13)\s*\(\s*([\'"])([\w+\/=]{1,200})\2\s*\)\z/i', $s, $m)) {
            $f = strtolower($m[1]);
            if ($f === 'hex2bin') { return ctype_xdigit($m[3]) && strlen($m[3]) % 2 === 0 ? (string) hex2bin($m[3]) : null; }
            return $f === 'str_rot13' ? str_rot13($m[3]) : (string) base64_decode($m[3]);
        }
        $rev = false;
        if (preg_match('/\Astrrev\s*\(\s*(.*)\)\z/is', $s, $m)) { $rev = true; $s = trim($m[1]); }
        $piece = '(?:\'[^\'\\\\]*\'|"(?:[^"\\\\$]|\\\\x[0-9a-fA-F]{1,2}|\\\\[0-7]{1,3})*"|chr\s*\(\s*\d{1,3}\s*\))';
        if (!preg_match('/\A' . $piece . '(?:\s*\.\s*' . $piece . ')*\z/i', $s)) { return null; }
        if (!$rev && preg_match('/\A([\'"])\w*\1\z/', $s)) { return null; }
        $out = '';
        preg_match_all('/' . $piece . '/i', $s, $m);
        foreach ($m[0] as $p) {
            if ($p[0] === "'") { $out .= substr($p, 1, -1); }
            elseif ($p[0] === '"') { $out .= stripcslashes(substr($p, 1, -1)); }
            else { $out .= chr((int) preg_replace('/\D+/', '', $p) % 256); }
        }
        return $rev ? strrev($out) : $out;
    }
}
