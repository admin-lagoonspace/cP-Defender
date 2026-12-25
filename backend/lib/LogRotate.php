<?php
/**
 * ServerScrub's own logs kept within their caps (SERV-197).
 *
 * Prod, 4.42.2: monitor.log was 134 MB and the logs folder 256 MB against a
 * monitor_log_max_mb of 50. The cap was read only by the panel's maintenance
 * action, which renamed monitor.log to a dated .old file: systemd kept
 * writing into the renamed file (it holds the handle, StandardOutput=append),
 * and no .old file was ever capped or deleted.
 *
 * Now every *.log directly in the logs folder has a cap: monitor.log
 * monitor_log_max_mb, the rest log_max_mb (default 20). A log over its cap has
 * its newest part (at most the cap) copied to <name>.1 and is then emptied in
 * place, so whoever holds it open keeps writing to it. At most KEEP copies per
 * log, legacy .old files included; all copies together stay within the sum of
 * the caps, so the folder stays within twice that; oldest go first. Nothing
 * outside the logs folder, and no link, is ever touched.
 *
 * Bounds: a stat per log; at most once a minute; a rotation reads only the
 * tail it keeps. A failure is one ERROR line and a panel warning, never a
 * crash: when the copy cannot be made the log is trimmed in place to its
 * newest part, which needs no extra disk.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

class LogRotate
{
    public const KEEP           = 3;
    public const DEFAULT_CAP_MB = 20;
    public const MIN_INTERVAL   = 60;
    private const CHUNK         = 1048576;

    /** Run unless a run was made in the last minute; $force (the maintenance action, tests) always runs. @return string[] */
    public static function run(bool $force = false, ?string $dir = null): array
    {
        $now = time();
        if (!$force && $now - (int) self::setting('log_rotate_last', '0') < self::MIN_INTERVAL) { return []; }
        self::store('log_rotate_last', (string) $now);
        $done = []; $errors = [];
        foreach ($dir !== null ? [rtrim($dir, '/')] : self::dirs() as $d) {
            if ($d === '' || !is_dir($d)) { continue; }
            self::runDir($d, $done, $errors);
        }
        self::report($errors);
        return $done;
    }

    /** The logs folder, and the one set in Storage when it is another (the monitor's stays where install put it). */
    private static function dirs(): array
    {
        $d = [defined('SG_LOGS') ? rtrim(SG_LOGS, '/') : ''];
        try { $d[] = rtrim((string) Database::storagePath('logs'), '/'); } catch (\Throwable $e) { }
        return array_values(array_unique(array_filter($d)));
    }

    private static function runDir(string $dir, array &$done, array &$errors): void
    {
        foreach (self::live($dir) as $f) {
            $cap = self::cap(basename($f));
            clearstatcache(true, $f);
            $size = @filesize($f);
            if ($size === false || $size <= $cap) { continue; }
            [$line, $err] = self::rotate($f, $size, $cap);
            $done[] = $line;
            if ($err !== '') { $errors[] = $err; }
        }
        foreach (self::capCopies($dir) as $line) { $done[] = $line; }
    }

    /** The cap in bytes for one log. */
    public static function cap(string $name): int
    {
        $mb = $name === 'monitor.log'
            ? (int) self::setting('monitor_log_max_mb', '50')
            : (int) self::setting('log_max_mb', (string) self::DEFAULT_CAP_MB);
        return max(1, min(5000, $mb > 0 ? $mb : self::DEFAULT_CAP_MB)) * 1048576;
    }

    /** For the panel: each log's size against its cap, and the last failure. */
    public static function status(?string $dir = null): array
    {
        $dir = rtrim($dir ?? (defined('SG_LOGS') ? SG_LOGS : ''), '/');
        $logs = [];
        foreach ($dir !== '' && is_dir($dir) ? self::live($dir) : [] as $f) {
            $logs[] = ['name' => basename($f), 'bytes' => (int) @filesize($f), 'cap' => self::cap(basename($f))];
        }
        usort($logs, function ($a, $b) { return $b['bytes'] <=> $a['bytes']; });
        return ['logs' => array_slice($logs, 0, 20), 'error' => (string) self::setting('log_rotate_error', '')];
    }

    /**
     * Logs ServerScrub writes, by name: the logs folder can be moved in
     * Storage, and one moved to a shared folder must not have other
     * software's logs rotated or deleted.
     */
    public const OURS = '/^(?:monitor|cron|update|web|scan-av|php-error|\d{4}-\d{2}-\d{2}|scan_\d+)\.log$/';

    /** Our *.log files directly in $dir: regular files, never links. */
    private static function live(string $dir): array
    {
        return array_values(array_filter(glob($dir . '/*.log') ?: [], function ($f) {
            return preg_match(self::OURS, basename($f)) === 1 && is_file($f) && !is_link($f);
        }));
    }

    /** @return array{0:string,1:string} what was done, and the error ('' when none) */
    private static function rotate(string $f, int $size, int $cap): array
    {
        $what = basename($f) . ': ' . self::mb($size) . ' over its ' . self::mb($cap) . ' cap';
        $in = @fopen($f, 'r+b');
        $who = basename($f);   // errors without sizes: the same failure is one ERROR line, not one a minute
        if ($in === false) { return ["$what, could not be opened", "$who could not be opened to rotate"]; }
        $tmp = $f . '.1.tmp';
        @unlink($tmp);
        $start = self::lineStart($in, $size - $cap);
        $ok = self::copyFrom($in, $start, $tmp);
        if ($ok) {
            for ($i = self::KEEP; $i > 1; $i--) {
                if (is_file($f . '.' . ($i - 1))) { @unlink($f . '.' . $i); @rename($f . '.' . ($i - 1), $f . '.' . $i); }
            }
            $ok = @rename($tmp, $f . '.1');
        }
        if ($ok) {
            @ftruncate($in, 0);
            @fclose($in);
            return ["$what, newest " . self::mb($size - $start) . ' kept in ' . basename($f) . '.1, emptied', ''];
        }
        @unlink($tmp);
        // No copy (disk full, a read-only folder): keep the newest part in place.
        $kept = self::trimInPlace($in, $start);
        @fclose($in);
        return $kept !== null
            ? ["$what, no copy could be made: trimmed in place to its newest " . self::mb($kept), "$who: no copy could be made, trimmed in place"]
            : ["$what, could not be rotated or trimmed", "$who: could not be rotated or trimmed"];
    }

    /** The first line start at or after $off (within 64 KB, else $off itself). */
    private static function lineStart($h, int $off): int
    {
        if ($off <= 0) { return 0; }
        if (@fseek($h, $off - 1) !== 0) { return $off; }
        $buf = (string) @fread($h, 65536);
        $nl = strpos($buf, "\n");
        return $nl === false ? $off : $off + $nl;
    }

    private static function copyFrom($in, int $start, string $dst): bool
    {
        $out = @fopen($dst, 'xb');
        if ($out === false || @fseek($in, $start) !== 0) { if ($out) { @fclose($out); } return false; }
        $ok = true;
        while (!feof($in)) {
            $b = @fread($in, self::CHUNK);
            if ($b === false) { $ok = false; break; }
            if ($b === '') { break; }
            if (@fwrite($out, $b) !== strlen($b)) { $ok = false; break; }
        }
        return @fclose($out) && $ok;
    }

    /** Move bytes [$start, EOF) to the front and cut the rest; no extra disk. @return int|null bytes kept */
    private static function trimInPlace($h, int $start): ?int
    {
        $r = $start; $w = 0;
        while (true) {
            if (@fseek($h, $r) !== 0) { return null; }
            $b = @fread($h, self::CHUNK);
            if ($b === false) { return null; }
            if ($b === '') { break; }
            if (@fseek($h, $w) !== 0 || @fwrite($h, $b) !== strlen($b)) { return null; }
            $r += strlen($b); $w += strlen($b);
        }
        return @ftruncate($h, $w) ? $w : null;
    }

    /**
     * Copies: <name>.1..N and the old panel's <name>.<date>.old. At most KEEP
     * per log, and all together within the sum of the live caps. Oldest first.
     */
    private static function capCopies(string $dir): array
    {
        $live = self::live($dir);
        $budget = 0;
        foreach ($live as $f) { $budget += self::cap(basename($f)); }
        $copies = [];
        foreach (glob($dir . '/*.log.*') ?: [] as $c) {
            if (!is_file($c) || is_link($c) || !preg_match('/^(.+\.log)\.(?:\d+|\d{8}-\d{6}\.old)$/', basename($c), $m)
                || preg_match(self::OURS, $m[1]) !== 1) { continue; }
            $copies[] = ['path' => $c, 'base' => $m[1], 'mtime' => (int) @filemtime($c), 'bytes' => (int) @filesize($c)];
        }
        usort($copies, function ($a, $b) { return $b['mtime'] <=> $a['mtime']; });   // newest first
        $done = []; $per = []; $total = 0;
        foreach ($copies as $c) {
            $per[$c['base']] = ($per[$c['base']] ?? 0) + 1;
            if ($per[$c['base']] <= self::KEEP && $total + $c['bytes'] <= $budget) { $total += $c['bytes']; continue; }
            if (dirname($c['path']) === $dir && @unlink($c['path'])) {
                $done[] = basename($c['path']) . ': old copy removed (' . self::mb($c['bytes']) . ')';
            }
        }
        return $done;
    }

    /** One ERROR line per new failure; the panel reads the setting. */
    private static function report(array $errors): void
    {
        $msg = $errors === [] ? '' : implode('; ', array_slice($errors, 0, 3));
        $was = (string) self::setting('log_rotate_error', '');
        if ($msg === $was) { return; }
        self::store('log_rotate_error', $msg);
        if ($msg !== '') { try { Logger::error('Log rotation: ' . $msg); } catch (\Throwable $e) { } }
    }

    private static function setting(string $k, string $d): string
    {
        try { return (string) Database::setting($k, $d); } catch (\Throwable $e) { return $d; }
    }

    private static function store(string $k, string $v): void
    {
        try { Database::setSetting($k, $v); } catch (\Throwable $e) { }
    }

    private static function mb(int $b): string
    {
        return $b >= 1048576 ? round($b / 1048576, 1) . ' MB' : round($b / 1024) . ' KB';
    }
}
