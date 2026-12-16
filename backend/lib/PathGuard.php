<?php
/**
 * The one way a file is changed on behalf of a finding: moved, deleted,
 * written, chmodded or chowned.
 *
 * Found in testing 4.40.3, and true of 4.40.2: these named the file by its path,
 * as root. A folder on that path that an account had turned into a link was
 * followed, and a finding in one account moved, deleted or chmodded the files
 * of another account, or of root.
 *
 * PHP can only name a path, and what a path leads to can change between a look
 * and the action. So the work is done by daemon/pathguard.py, which opens the
 * path one part at a time without following a link, makes sure it is in the
 * home of the account it belongs to and not another account's file, and acts
 * on what it opened. A refusal leaves the file and the finding as they are, and
 * is logged. If the helper cannot run, nothing is done.
 *
 * A developer's Windows machine has no owners, no links and no root; there the
 * same actions are done by path.
 */

declare(strict_types=1);

require_once __DIR__ . '/Logger.php';

class PathGuard
{
    private const PYTHON = ['/usr/bin/python3', '/usr/libexec/platform-python', '/usr/local/bin/python3'];

    /** @var string[]|null test seam: interpreters to try */
    public static $interpreters = null;
    /** @var array|null [process, stdin, stdout] */
    private static $helper = null;
    /** @var array<string,bool> refusals logged by this process */
    private static $said = [];

    /** @return array{ok:bool,exists?:bool,uid?:int,gid?:int,mode?:int,size?:int,dev?:int,ino?:int,real?:string,error?:string} */
    public static function stat(string $path, bool $linkOk = false): array
    {
        return self::act('stat', $path, ['link_ok' => $linkOk]);
    }

    /** sha256 of a regular file, read from the descriptor the no-link walk opened. A link is not read. */
    public static function hash(string $path): array
    {
        return self::act('hash', $path, []);
    }

    /** Change the mode; with $from, only when it is that now. 'old' is the mode it had. */
    public static function chmod(string $path, int $mode, ?int $from = null): array
    {
        return self::act('chmod', $path, ['mode' => $mode, 'from' => $from]);
    }

    /** Remove a file, or with $linkOk the link that stands at $path. */
    public static function unlink(string $path, bool $linkOk = false): array
    {
        return self::act('unlink', $path, ['link_ok' => $linkOk]);
    }

    /** Copy the file to $dest, a new file of ours. 'sha256' is what was copied. */
    public static function copy(string $path, string $dest): array
    {
        return self::act('copy', $path, ['dest' => $dest]);
    }

    /** Move the file to $dest, a new name of ours; with $disable it is made 0000 first. */
    public static function move(string $path, string $dest, bool $disable): array
    {
        return self::act('move', $path, ['dest' => $dest, 'disable' => $disable]);
    }

    /**
     * Write $bytes over the file: a new file renamed over it, with the old one's
     * owner, or $uid/$gid when there was none. $sha256 '' means nothing may be
     * there now; null does not look.
     */
    public static function write(string $path, string $bytes, ?int $mode, ?int $uid = null, ?int $gid = null, ?string $sha256 = null): array
    {
        return self::act('write', $path, ['data' => base64_encode($bytes), 'mode' => $mode, 'uid' => $uid, 'gid' => $gid, 'sha256' => $sha256]);
    }

    /** Read-only (0555) folders between the file and $stop back to 0755. 'unlocked' names them. */
    public static function unlock(string $path, string $stop): array
    {
        return self::act('unlock', $path, ['stop' => $stop]);
    }

    /** Make a link at $path again. */
    public static function symlink(string $path, string $target, ?int $uid, ?int $gid): array
    {
        return self::act('symlink', $path, ['target' => $target, 'uid' => $uid, 'gid' => $gid]);
    }

    /** The account a path is said to belong to, when that is an account of this server. */
    private static function account(string $path): string
    {
        if (!preg_match('#^/(?:usr/)?home\d*/([a-z0-9][a-z0-9_.-]*)/#', $path, $m)) { return ''; }
        if (!function_exists('posix_getpwnam')) { return ''; }
        $pw = @posix_getpwnam($m[1]);
        return is_array($pw) && (int) $pw['uid'] >= 500 ? $m[1] : '';
    }

    private static function act(string $op, string $path, array $args): array
    {
        // A backslash is part of a file name on Linux.
        if (DIRECTORY_SEPARATOR !== '/') { return self::byPath($op, str_replace('\\', '/', $path), $args); }
        $req = ['op' => $op, 'path' => base64_encode($path), 'user' => self::account($path)] + $args;
        foreach (['dest', 'stop', 'target'] as $k) {
            if (isset($req[$k])) { $req[$k] = base64_encode((string) $req[$k]); }
        }
        $r = self::ask($req);
        // The change was made by another process: PHP's own stat cache has
        // not seen it, and is_link()/file_exists() would answer from before.
        if ($op !== 'stat') { clearstatcache(); }
        if (isset($r['real'])) { $r['real'] = (string) base64_decode((string) $r['real'], true); }
        if (isset($r['unlocked'])) { $r['unlocked'] = array_map(function ($u) { return (string) base64_decode((string) $u, true); }, (array) $r['unlocked']); }
        if (empty($r['ok'])) {
            $r['error'] = (string) ($r['error'] ?? 'no answer');
            if (!empty($r['refused']) && !isset(self::$said[$op . $path])) {
                self::$said[$op . $path] = true;
                Logger::warn('Refused to ' . $op . ' ' . $path . ': ' . $r['error']);
            }
        }
        return $r;
    }

    private static function ask(array $req): array
    {
        for ($try = 0; $try < 2; $try++) {
            if (self::$helper === null) {
                if (!function_exists('proc_open')) { return ['ok' => false, 'error' => 'proc_open is not available']; }
                $py = '';
                foreach (self::$interpreters ?? self::PYTHON as $p) {
                    if (@is_executable($p)) { $py = $p; break; }
                }
                if ($py === '') { return ['ok' => false, 'error' => 'python3 was not found, so nothing was changed']; }
                $proc = @proc_open([$py, '-I', '-S', '-B', dirname(__DIR__) . '/daemon/pathguard.py'],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
                    $pipes, '/', ['PATH' => '/usr/bin:/bin', 'LC_ALL' => 'C']);
                if (!is_resource($proc)) { return ['ok' => false, 'error' => 'the path helper could not be started']; }
                self::$helper = [$proc, $pipes[0], $pipes[1]];
            }
            $line = json_encode($req) . "\n";
            $r = @fwrite(self::$helper[1], $line) === strlen($line)
                ? json_decode((string) fgets(self::$helper[2]), true) : null;
            if (is_array($r)) { return $r; }
            self::end();
        }
        return ['ok' => false, 'error' => 'the path helper gave no answer'];
    }

    /** Stop the helper; the next call starts another. */
    public static function end(): void
    {
        if (self::$helper === null) { return; }
        [$proc, $in, $out] = self::$helper;
        self::$helper = null;
        @fclose($in);
        @fclose($out);
        @proc_close($proc);
    }

    /** The same, by path, where there is nothing to guard against. */
    private static function byPath(string $op, string $p, array $a): array
    {
        clearstatcache(true, $p);
        $st = @lstat($p);
        $info = is_array($st) ? ['exists' => true, 'uid' => (int) $st['uid'], 'gid' => (int) $st['gid'], 'mode' => $st['mode'] & 07777,
                                 'size' => (int) $st['size'], 'dev' => (int) $st['dev'], 'ino' => (int) $st['ino'], 'real' => $p]
                              : ['exists' => false, 'real' => $p];
        $fail = function () { return ['ok' => false, 'error' => (string) (error_get_last()['message'] ?? 'failed')]; };
        switch ($op) {
            case 'stat':
                return ['ok' => true] + $info;
            case 'hash':
                if (!is_array($st) || is_link($p) || !is_file($p)) { return ['ok' => false, 'error' => 'not a regular file']; }
                $h = @hash_file('sha256', $p);
                return $h === false ? $fail() : ['ok' => true, 'sha256' => $h] + $info;
            case 'chmod':
                if (!is_array($st)) { return ['ok' => false, 'error' => 'nothing to change the mode of']; }
                if ($a['from'] !== null && $info['mode'] !== $a['from']) { return ['ok' => true, 'changed' => false, 'old' => $info['mode']] + $info; }
                return @chmod($p, $a['mode']) ? ['ok' => true, 'changed' => true, 'old' => $info['mode']] + $info : $fail();
            case 'unlink':
                if (!is_array($st)) { return ['ok' => true, 'gone' => true]; }
                if (!@unlink($p)) { @chmod($p, 0600); if (!@unlink($p)) { return $fail(); } }
                return ['ok' => true, 'gone' => false] + $info;
            case 'copy':
                if (!@copy($p, $a['dest'])) { return $fail(); }
                return ['ok' => true, 'sha256' => (string) hash_file('sha256', $a['dest'])] + $info;
            case 'move':
                if (!is_array($st)) { return ['ok' => false, 'error' => 'not a regular file']; }
                if ($a['disable']) { @chmod($p, 0000); }
                if (@rename($p, $a['dest']) || (@copy($p, $a['dest']) && @unlink($p))) { return ['ok' => true, 'prev_mode' => $info['mode']] + $info; }
                $r = $fail();
                if ($a['disable']) { @chmod($p, $info['mode']); }
                return $r;
            case 'write':
                if ($a['sha256'] !== null && (is_array($st) ? (string) hash_file('sha256', $p) : '') !== $a['sha256']) {
                    return ['ok' => false, 'refused' => true, 'error' => $p . ' changed since it was judged'];
                }
                $tmp = dirname($p) . '/.sg-prevent-' . bin2hex(random_bytes(6)) . '.tmp';
                $bytes = (string) base64_decode($a['data']);
                if (@file_put_contents($tmp, $bytes) !== strlen($bytes)) { @unlink($tmp); return $fail(); }
                @chmod($tmp, $a['mode'] ?? (is_array($st) ? $info['mode'] : 0644));
                if (!@rename($tmp, $p)) { @chmod($p, 0644); if (!@rename($tmp, $p)) { @unlink($tmp); return $fail(); } }
                return ['ok' => true, 'written' => strlen($bytes)] + $info;
            case 'unlock':
                $done = [];
                $stop = rtrim($a['stop'], '/');
                for ($d = dirname($p), $i = 0; $i < 16 && strlen($d) >= strlen($stop); $i++, $d = dirname($d)) {
                    if ((@fileperms($d) & 0777) === 0555 && @chmod($d, 0755)) { $done[] = $d; }
                    if ($d === $stop) { break; }
                }
                return ['ok' => true, 'unlocked' => $done] + $info;
            case 'symlink':
                return @symlink($a['target'], $p) ? ['ok' => true, 'made' => true] : $fail();
        }
        return ['ok' => false, 'error' => 'unknown operation'];
    }
}
