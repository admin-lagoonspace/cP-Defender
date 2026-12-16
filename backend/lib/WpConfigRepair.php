<?php

/**
 * wp-config.php: code after wp-settings.php (SERV-45 R4).
 *
 * The December 2026 reinfection appended upload stubs (`?bak=`) after the line
 * that loads WordPress. wp-config.php runs on every request, before every
 * plugin, so anything there is a backdoor on every page -- and nothing in the
 * product read what followed the require. The monitor reported that the file
 * changed, and no more.
 *
 * WordPress never puts anything after `require_once ABSPATH . 'wp-settings.php';`
 * -- the line itself says "That's all, stop editing!" above it. So: back up,
 * cut everything after that statement except comments and whitespace, prove
 * the result parses, and write it atomically keeping owner, group and mode
 * (including a deliberate 0400). Anything unusual is reported, not repaired.
 * Code BEFORE the require is out of scope: that is where defines belong.
 */

declare(strict_types=1);

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';

class WpConfigRepair
{
    /** Never read above this. A real wp-config.php is a few KB. */
    public const MAX_BYTES = 1048576;

    /**
     * The wp-config.php WordPress would load for this root: the root's own, or
     * the one a level above when the root has none and that directory is not
     * itself another install (it has no wp-settings.php).
     */
    public static function locate(string $wpRoot): ?string
    {
        $r = rtrim($wpRoot, '/');
        if (is_file($r . '/wp-config.php')) { return $r . '/wp-config.php'; }
        $up = dirname($r);
        if (is_file($up . '/wp-config.php') && !is_file($up . '/wp-settings.php')) { return $up . '/wp-config.php'; }
        return null;
    }

    /**
     * What follows the wp-settings.php require.
     *
     * @return array{state:string,keep?:string,why?:string}
     *   state: clean | tail | no_require | many_require
     *   keep:  the file with the tail cut (state 'tail' only)
     */
    public static function analyse(string $content): array
    {
        $toks = @token_get_all($content);
        $n = count($toks);
        $off = 0;
        $ends = [];
        $offsets = [];
        for ($i = 0; $i < $n; $i++) {
            $offsets[$i] = $off;
            $off += strlen(is_array($toks[$i]) ? $toks[$i][1] : $toks[$i]);
        }
        $offsets[$n] = $off;
        for ($i = 0; $i < $n; $i++) {
            $t = $toks[$i];
            if (!is_array($t) || !in_array($t[0], [T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE], true)) { continue; }
            $text = '';
            for ($j = $i + 1; $j < $n; $j++) {
                $u = $toks[$j];
                if ($u === ';' || (is_array($u) && $u[0] === T_CLOSE_TAG)) { break; }
                $text .= is_array($u) ? $u[1] : $u;
            }
            if (stripos($text, 'wp-settings.php') !== false) {
                // The statement ends at its ';' (or at a closing tag, which
                // ends a statement too and is kept as part of it).
                $ends[] = [$j, $j < $n && $toks[$j] === ';' ? $j + 1 : $j];
            }
            $i = $j;
        }
        if (!$ends)          { return ['state' => 'no_require', 'why' => 'the wp-settings.php require line is missing']; }
        if (count($ends) > 1) { return ['state' => 'many_require', 'why' => 'wp-settings.php is required more than once']; }

        $after = $ends[0][1];
        $code = false;
        $comments = '';
        for ($k = $after; $k < $n; $k++) {
            $t = $toks[$k];
            $id = is_array($t) ? $t[0] : null;
            if ($id === T_WHITESPACE || $id === T_CLOSE_TAG || $id === T_OPEN_TAG) { continue; }
            if ($id === T_COMMENT || $id === T_DOC_COMMENT) { $comments .= rtrim($t[1]) . "\n"; continue; }
            if ($id === T_INLINE_HTML && trim($t[1]) === '') { continue; }
            $code = true;
        }
        if (!$code) { return ['state' => 'clean']; }
        $keep = rtrim(substr($content, 0, $offsets[$after])) . "\n" . $comments;
        return ['state' => 'tail', 'keep' => $keep];
    }

    /** php -l on bytes, with the product's own PHP. True when it parses. */
    public static function lints(string $bytes): bool
    {
        $tmp = tempnam(sys_get_temp_dir(), 'sgwpc');
        if ($tmp === false || @file_put_contents($tmp, $bytes) === false) { return false; }
        $php = PHP_BINARY !== '' ? PHP_BINARY : 'php';
        $out = [];
        $rc = 1;
        @exec(escapeshellarg($php) . ' -n -l ' . escapeshellarg($tmp) . ' 2>&1', $out, $rc);
        @unlink($tmp);
        return $rc === 0;
    }

    /**
     * Check one wp-config.php, and repair it when "Stop reinfection
     * automatically" is on. Every outcome but 'clean' is one prevent_actions row.
     *
     * @return array{state:string,detail:string}
     */
    public static function check(string $path): array
    {
        $rec = function (string $action, string $status, string $detail, array $extra = []) use ($path): array {
            Prevent::record(['kind' => 'wpconfig_repair', 'path' => $path, 'rule' => 'wpconfig_tail',
                             'action' => $action, 'status' => $status, 'detail' => $detail] + $extra);
            return ['state' => $status, 'detail' => $detail];
        };
        if (is_link($path))  { return $rec('left in place', 'report', 'wp-config.php is a symbolic link; not repaired automatically'); }
        if (!is_file($path)) { return ['state' => 'missing', 'detail' => 'no such file']; }
        $size = @filesize($path);
        if ($size === false || $size > self::MAX_BYTES) { return $rec('left in place', 'report', 'too large to check'); }
        $c = AccountRead::contents($path);
        if ($c === false) { return $rec('left in place', 'failed', 'it could not be read'); }

        $a = self::analyse($c);
        if ($a['state'] === 'clean') { return ['state' => 'clean', 'detail' => '']; }
        if ($a['state'] !== 'tail') {
            // No require, or two: nothing about the file can be assumed. Said
            // only when it also has something suspicious to say: a site that
            // never had the line is not news every night.
            return $rec('left in place', 'report', $a['why'] . '; not repaired automatically');
        }

        // Owned by the account it sits in, or it is not ours to rewrite.
        [$home, $acct] = Prevent::homeOf($path);
        if ($acct === '') { return $rec('left in place', 'report', 'code after wp-settings.php, outside any account home; not repaired automatically'); }
        $hu = @fileowner($home);
        $fu = @fileowner($path);
        if ($hu === false || $fu === false || $hu !== $fu) {
            return $rec('left in place', 'report', 'code after wp-settings.php, but the file is not owned by the account; not repaired automatically');
        }
        if (!self::lints($a['keep'])) {
            return $rec('left in place', 'report', 'code after wp-settings.php, but the file without it does not pass php -l; review it by hand');
        }

        $on = Prevent::enabled();
        if ($on !== true) {
            return $rec('left in place', $on === null ? 'skipped' : 'report', 'code after wp-settings.php: '
                . ($on === null ? 'the auto_prevent setting could not be read' : 'Stop reinfection automatically is off'));
        }
        $b = Prevent::backup($path, 'wpconfig', 'code after wp-settings.php removed');
        if (!$b['ok']) { return $rec('not repaired', 'failed', (string) ($b['error'] ?? 'no backup')); }
        // The file changed between the read and the backup: start again next time.
        if (!hash_equals((string) $b['hash'], hash('sha256', $c))) {
            return $rec('not repaired', 'failed', 'the file changed while it was being checked', ['threat_id' => $b['threat_id']]);
        }
        if (!Prevent::atomicWrite($path, $a['keep'], null) || AccountRead::sha256($path) !== hash('sha256', $a['keep'])) {
            return $rec('not repaired', 'failed', 'the write failed or did not verify', ['threat_id' => $b['threat_id']]);
        }
        Logger::event('wpconfig_repaired', 'high', '', $path,
            'Code after wp-settings.php removed from wp-config.php; the previous file is kept as finding #' . $b['threat_id']);
        return $rec('code after wp-settings.php removed', 'done',
            'the previous file is kept as finding #' . $b['threat_id'],
            ['threat_id' => $b['threat_id'], 'new_hash' => hash('sha256', $a['keep'])]);
    }
}
