<?php
/**
 * Writing in an account's home, as that account.
 *
 * Reports, scan status, scan requests and .htaccess settings are written as the
 * account. A helper becomes the account first, proves it, and then does one
 * thing. What the account could not do, the helper cannot do either.
 *
 * The helper is Python because the daemon already requires it and because PHP
 * cannot be relied on here: posix and pcntl may be missing or disabled in the
 * PHP a panel runs under. All this needs from PHP is proc_open.
 *
 * There is no other way through this class. If the helper cannot run, or cannot
 * become the account, nothing is written, the caller is told, and it is logged
 * once per account per day.
 *
 * See backend/daemon/account_files.py.
 */

declare(strict_types=1);

if (!defined('SG_ROOT')) { die('Direct access denied'); }

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/UserReport.php';

class AccountFiles
{
    public const TIMEOUT = 10;
    /** An account whose write timed out is left alone this long; less after a
     *  short limit, which a busy server can exceed by itself. */
    private const BACKOFF = 21600;
    private const BACKOFF_SHORT = 600;
    /** Old notes are worth no more than this, whatever the number of accounts. */
    private const TIDY_SECS = 30;
    /** An operator is waiting for these, so they are always tried. */
    private const ALWAYS = ['read', 'replace', 'place'];

    private const PYTHON = ['/usr/bin/python3', '/usr/libexec/platform-python', '/usr/local/bin/python3'];

    /** @var string[]|null test seam: interpreters to try */
    public static $interpreters = null;
    private static $error = '';

    /** Why the last call failed, or ''. */
    public static function lastError(): string { return self::$error; }

    /** Put a file in ~/.serverscrub, 0600, replacing what was there. */
    public static function put(string $user, string $name, string $data, int $timeout = self::TIMEOUT): bool
    {
        return self::run('put', $user, $name, $data, $timeout) !== null;
    }

    /** Remove a file from ~/.serverscrub. Absent is success. */
    public static function remove(string $user, string $name): bool
    {
        return self::run('remove', $user, $name, '', self::TIMEOUT) !== null;
    }

    /** A regular file in ~/public_html: its contents, '' if absent, null if it could not be read. */
    public static function readPublic(string $user, string $name): ?string
    {
        $r = self::run('read', $user, $name, '', self::TIMEOUT);
        if ($r === null) { return null; }
        $d = base64_decode((string) ($r['data'] ?? ''), true);
        return $d === false ? null : $d;
    }

    /** Replace a file in ~/public_html, keeping its permissions. */
    public static function replacePublic(string $user, string $name, string $data): bool
    {
        return self::run('replace', $user, $name, $data, self::TIMEOUT) !== null;
    }

    /**
     * Write one file of a site, 0644, never through a link: every folder on the
     * way is opened by itself and must belong to the account.
     *
     * $user '' is for a site outside every account's home. $base is then the
     * site itself, and every folder must belong to the owner of that one.
     *
     * @param string $base   the account's home, or the site
     * @param string $site   the site, relative to $base, '' when it is $base
     * @param string $sha256 what stands there now, '' for nothing
     * @return string[]|null folders of the site made writable for it, relative
     *                       to $base; null when nothing was written
     */
    public static function place(string $user, string $base, string $site, string $rel, string $sha256, string $data): ?array
    {
        $depth = $site === '' ? 0 : substr_count($site, '/') + 1;
        $r = self::run('place', $user, '', $depth . "\0" . ($site === '' ? '' : $site . '/') . $rel . "\0" . $sha256 . "\0" . $data,
                       self::TIMEOUT, '644', $base);
        return $r === null ? null : (array) ($r['unlocked'] ?? []);
    }

    /**
     * Remove the notes older versions left beside a file, for these paths.
     *
     * One helper run per account, whatever the number of paths. Leaving one
     * behind is not an error.
     *
     * @param string[] $paths the original paths
     */
    public static function tidyNotes(array $paths): void
    {
        $by = [];
        foreach ($paths as $p) {
            $note = $p . '.serverscrub_removed';
            if (!is_link($note) && !file_exists($note)) { continue; }
            $user = self::accountFor($p, $home);
            if ($user !== null) { $by[$user][] = substr($note, strlen($home) + 1); }
        }
        $end = microtime(true) + self::TIDY_SECS;
        foreach ($by as $user => $rel) {
            if (microtime(true) > $end) { break; }
            self::run('tidy', (string) $user, '', implode("\0", array_slice($rel, 0, 5000)), self::TIMEOUT);
        }
    }

    private static function accountFor(string $path, ?string &$home = null): ?string
    {
        if (!preg_match('#^/home[0-9]*/([a-z0-9][a-z0-9_-]*)/#', $path, $m)) { return null; }
        $home = UserReport::homeDir($m[1]);
        return $home !== null && strpos($path, $home . '/') === 0 ? $m[1] : null;
    }

    /** @return array<string,mixed>|null */
    private static function run(string $op, string $user, string $name, string $data, int $timeout, string $mode = '600', string $base = ''): ?array
    {
        self::$error = '';
        try {
            $r = self::attempt($op, $user, $name, $data, $timeout, $mode, $base);
        } catch (Throwable $e) {
            $r = ['ok' => false, 'error' => $e->getMessage()];
        }
        if (!empty($r['ok'])) { return $r; }
        self::$error = (string) ($r['error'] ?? 'no answer');
        try {
            if (!empty($r['timeout'])) {
                self::mark('account_files_backoff', $user,
                    time() + ($timeout >= self::TIMEOUT ? self::BACKOFF : self::BACKOFF_SHORT));
            }
            self::logOnce($user, $op);
        } catch (Throwable $e) {
            @error_log('ServerScrub: ' . $user . ': ' . self::$error);
        }
        return null;
    }

    /** @return array<string,mixed> */
    private static function attempt(string $op, string $user, string $name, string $data, int $timeout, string $mode, string $base): array
    {
        $site = $op === 'place' && $user === '';
        if (!$site && !UserReport::validUsername($user)) { return ['ok' => false, 'error' => 'not an account name']; }
        $home = $site ? $base : UserReport::homeDir($user);
        if ($home === null) { return ['ok' => false, 'error' => 'no usable home directory']; }
        if (!in_array($op, self::ALWAYS, true)
            && (int) (self::load('account_files_backoff')[$user] ?? 0) > time()) {
            return ['ok' => false, 'error' => 'skipped: an earlier write for this account timed out'];
        }
        if (!function_exists('proc_open')) { return ['ok' => false, 'error' => 'proc_open is not available']; }
        $py = '';
        foreach (self::$interpreters ?? self::PYTHON as $p) {
            if (@is_executable($p)) { $py = $p; break; }
        }
        if ($py === '') { return ['ok' => false, 'error' => 'python3 was not found']; }

        // An argument list, so no shell; an environment of our own, so none of
        // ours; and stderr away, so nothing inherits a terminal.
        $proc = @proc_open(
            [$py, '-I', '-S', '-B', dirname(__DIR__) . '/daemon/account_files.py',
             $op, $user, $home, (string) $timeout, $name, $mode],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes, '/', ['PATH' => '/usr/bin:/bin', 'LC_ALL' => 'C']);
        if (!is_resource($proc)) { return ['ok' => false, 'error' => 'the helper could not be started']; }

        stream_set_blocking($pipes[0], false);
        stream_set_blocking($pipes[1], false);
        // The helper enforces the limit itself; this is for a helper that cannot.
        $end = microtime(true) + $timeout + 3;
        $out = '';
        $off = 0;
        $in  = true;
        $late = false;
        while (true) {
            if (microtime(true) >= $end) { $late = true; break; }
            if ($in && $off >= strlen($data)) { fclose($pipes[0]); $in = false; }
            $rd = [$pipes[1]];
            $wr = $in ? [$pipes[0]] : null;
            $ex = null;
            // False is usually a signal, which is not an answer.
            if (@stream_select($rd, $wr, $ex, 0, 200000) === false) { usleep(20000); continue; }
            if ($wr) {
                $n = @fwrite($pipes[0], substr($data, $off, 65536));
                if ($n === false) { fclose($pipes[0]); $in = false; } else { $off += $n; }
            }
            if ($rd) {
                $b = fread($pipes[1], 1 << 20);
                if (is_string($b) && $b !== '') { $out .= $b; }
                elseif (feof($pipes[1])) { break; }
            }
        }
        if ($in) { fclose($pipes[0]); }
        fclose($pipes[1]);
        if ($late) { @proc_terminate($proc, 9); }
        proc_close($proc);
        $r = json_decode($out, true);
        return is_array($r) ? $r
            : ['ok' => false, 'error' => $late ? 'timed out' : 'the helper gave no answer', 'timeout' => $late];
    }

    /** @return array<string,int> */
    private static function load(string $key): array
    {
        $l = json_decode((string) Database::setting($key, '{}'), true);
        return is_array($l) ? $l : [];
    }

    private static function mark(string $key, string $user, int $value): void
    {
        $l = self::load($key);
        $l[$user] = $value;
        $now = time();
        $l = array_filter($l, function ($v) use ($now) { return (int) $v > $now - 2 * 86400; });
        Database::setSetting($key, (string) json_encode(array_slice($l, -5000, null, true)));
    }

    private static function logOnce(string $user, string $op): void
    {
        if ((int) (self::load('account_files_noted')[$user] ?? 0) > time() - 86400) { return; }
        self::mark('account_files_noted', $user, time());
        Logger::warn('AccountFiles: ' . $op . ' for ' . substr((string) preg_replace('/[^A-Za-z0-9_-]/', '?', $user), 0, 64)
            . ' was not done: ' . self::$error);
    }
}
