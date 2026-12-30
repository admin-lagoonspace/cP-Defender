<?php
/**
 * Run an external command so that the caller ALWAYS gets control back.
 *
 * SERV-231. Mail Shield ran `exim -bh` under `/usr/bin/timeout 90` and read
 * its output with a blocking stream_get_contents(). On a production Exim the
 * command ignored SIGTERM, so timeout(1) signalled it and then waited for
 * ever; and anything that had inherited the pipe kept it open, so even a
 * dead command could not release the reader. The WHM request (php-cgi under
 * whostmgrd) did not return for 5.7 hours. The docker Exim exits on TERM,
 * which is why no test saw it.
 *
 * Three limits, each one enough on its own for the case it covers:
 *
 *   1. timeout -k 5 N: TERM at N seconds, KILL 5 seconds later. GNU timeout
 *      makes itself a process group leader (setpgid) and signals the whole
 *      group, so children forked by the command go with it.
 *   2. Our own deadline at N + KILL_AFTER + 1: if the process is still there,
 *      the group is sent SIGKILL from here (and the process itself).
 *   2b. From N-1 s every descendant is recorded, and on a timeout each one
 *      still alive is killed: Exim puts a ${run} child in a group of its own,
 *      which the group kill misses (found on testlinux, SERV-231).
 *   3. Pipes are read without blocking. Once the process has exited, or the
 *      hard deadline has passed, output is waited for at most DRAIN seconds:
 *      a daemon that escaped the group with the pipe open cannot hold us.
 *
 * Worst case the call returns after N + KILL_AFTER + 1 + DRAIN = N + 9 s
 * (half a second more for a process that survives SIGKILL, which is then
 * left and named in the note rather than waited for).
 *
 * Output above $maxBytes per stream is read and thrown away (a writer that
 * fills the pipe must not stall), and the result says it was truncated.
 */
final class BoundedRun
{
    /** Seconds between TERM and KILL. */
    public const KILL_AFTER = 5;
    /** Seconds to wait for the pipes after the process is gone. */
    public const DRAIN = 3;
    /** Bytes kept per stream; the rest is read and dropped. */
    public const MAX_BYTES = 1048576;

    /** Tests: force the no-timeout(1) path. */
    public static bool $noTimeoutBinary = false;

    public static function timeoutBin(): ?string
    {
        if (self::$noTimeoutBinary) { return null; }
        foreach (['/usr/bin/timeout', '/bin/timeout'] as $t) {
            if (@is_file($t) && @is_executable($t)) { return $t; }
        }
        return null;
    }

    /**
     * The shell prefix for a command that is started detached (nohup ... &)
     * and so cannot be read here: 'timeout -k 5 N ' or '' without timeout(1).
     */
    public static function prefix(int $seconds): string
    {
        $t = self::timeoutBin();
        return $t === null ? '' : escapeshellarg($t) . ' -k ' . self::KILL_AFTER . ' ' . max(1, $seconds) . ' ';
    }

    /**
     * @param string[] $argv
     * @return array{rc:int,out:string,err:string,timed_out:bool,truncated:bool,note:string,seconds:float}
     *         rc 124 = stopped at the limit (TERM), 137 = it had to be killed.
     */
    public static function argv(array $argv, int $seconds, string $stdin = '', int $maxBytes = self::MAX_BYTES): array
    {
        return self::start($argv, null, $seconds, $stdin, $maxBytes);
    }

    /** The same for a shell command line (pipes, redirections). */
    public static function shell(string $cmd, int $seconds, string $stdin = '', int $maxBytes = self::MAX_BYTES): array
    {
        // A Windows host (developer tests with .cmd stand-ins) has no /bin/sh:
        // proc_open() given a string runs it through cmd.exe. The product
        // itself runs on Linux only.
        if (DIRECTORY_SEPARATOR === '\\') { return self::start([$cmd], $cmd, $seconds, $stdin, $maxBytes); }
        return self::start(['/bin/sh', '-c', $cmd], null, $seconds, $stdin, $maxBytes);
    }

    private static function start(array $argv, ?string $line, int $seconds, string $stdin, int $maxBytes): array
    {
        $seconds = max(1, $seconds);
        $res = ['rc' => 127, 'out' => '', 'err' => '', 'timed_out' => false, 'truncated' => false, 'note' => '', 'seconds' => 0.0];
        $argv = array_values(array_map('strval', $argv));
        if (!$argv || !function_exists('proc_open')) { $res['note'] = 'could not start ' . ($argv[0] ?? 'nothing'); return $res; }
        $t = self::timeoutBin();
        $cmd = $line !== null ? $line
             : ($t !== null ? array_merge([$t, '-k', (string) self::KILL_AFTER, (string) $seconds], $argv) : $argv);

        $t0 = microtime(true);
        $p = @proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) { $res['note'] = 'could not start ' . $argv[0]; return $res; }
        $pid = (int) (proc_get_status($p)['pid'] ?? 0);
        $hard = $t0 + $seconds + self::KILL_AFTER + 1;
        $last = $hard + self::DRAIN;

        foreach ($pipes as $h) { stream_set_blocking($h, false); }
        $in = $stdin;
        $inOpen = true;
        if ($in === '') { @fclose($pipes[0]); $inOpen = false; }
        $open = [1 => $pipes[1], 2 => $pipes[2]];
        $buf = [1 => '', 2 => ''];
        $rc = null;
        $endedAt = 0.0;
        $killed = false;
        // Everything below it, from one second before the limit: a child that
        // left the group (Exim gives each ${run} child a group of its own,
        // seen on a real Exim 4.100 on AlmaLinux 8) is out of reach of the
        // group kill and, once its parent dies, of any tree walk.
        $watchFrom = $t0 + max(0, $seconds - 1);
        $seen = [];
        $reaped = false;

        while (true) {
            $now = microtime(true);
            if ($rc === null) {
                $st = proc_get_status($p);
                if (!$st['running']) {
                    // Only the first status after exit carries the code; proc_close() would say -1.
                    $rc = !empty($st['signaled']) ? 128 + (int) $st['termsig'] : (int) $st['exitcode'];
                    $endedAt = $now;
                    if ($inOpen) { @fclose($pipes[0]); $inOpen = false; }
                }
            }
            if ($rc === null && $now >= $watchFrom && $pid > 1) { self::descendants($pid, $seen); }
            if (!$reaped && ($killed || ($rc !== null && $t !== null && ($rc === 124 || $rc === 137)))) {
                self::killPids($seen);
                $reaped = true;
            }
            if (!$open && $rc !== null) { break; }
            if ($rc !== null && $now - $endedAt >= self::DRAIN) {
                $res['note'] = 'a process it started kept its output open; stopped reading after ' . self::DRAIN . ' s';
                break;
            }
            if ($rc === null && !$killed && $now >= $hard) {
                self::killGroup($p, $pid, $t !== null);
                $killed = true;
                $res['timed_out'] = true;
                $endedAt = $now;
            }
            if ($now >= $last) { break; }
            if ($killed && $rc === null && $now - $endedAt >= self::DRAIN) { break; }

            $r = array_values($open);
            $w = $inOpen ? [$pipes[0]] : [];
            $x = null;
            if (!$r && !$w) { usleep(50000); continue; }
            $n = @stream_select($r, $w, $x, 0, 200000);
            if ($n === false) { usleep(50000); continue; }
            if ($w) {
                $k = @fwrite($pipes[0], substr($in, 0, 65536));
                if ($k === false) { @fclose($pipes[0]); $inOpen = false; }        // it closed its stdin
                elseif ($k > 0) { $in = (string) substr($in, $k); }
                if ($inOpen && $in === '') { @fclose($pipes[0]); $inOpen = false; }
            }
            foreach ($r as $h) {
                $i = $h === $pipes[1] ? 1 : 2;
                $got = @fread($h, 65536);
                if ($got === false || ($got === '' && feof($h))) { @fclose($h); unset($open[$i]); continue; }
                $room = $maxBytes - strlen($buf[$i]);
                if (strlen($got) > $room) { $got = (string) substr($got, 0, max(0, $room)); $res['truncated'] = true; }
                $buf[$i] .= $got;
            }
        }
        if ($inOpen) { @fclose($pipes[0]); }
        foreach ($open as $h) { @fclose($h); }

        if ($rc === null) {
            // Past every limit and still there: kill it (again) and do not wait on it.
            if (!$killed) { self::killGroup($p, $pid, $t !== null); $res['timed_out'] = true; }
            for ($i = 0; $i < 5 && $rc === null; $i++) {
                $st = proc_get_status($p);
                if (!$st['running']) { $rc = !empty($st['signaled']) ? 128 + (int) $st['termsig'] : (int) $st['exitcode']; break; }
                usleep(100000);
            }
            if ($rc === null) {
                $rc = 137;
                $res['note'] = trim($res['note'] . '; process ' . $pid . ' did not die on SIGKILL', '; ');
                unset($p);                       // the destructor reaps without waiting
            }
        }
        if (isset($p) && is_resource($p)) { @proc_close($p); }

        if ($t !== null && ($rc === 124 || $rc === 137)) { $res['timed_out'] = true; }
        if ($res['timed_out'] && !$reaped) { self::killPids($seen); }
        if ($res['timed_out'] && $rc !== 137) { $rc = 124; }
        if ($res['truncated']) {
            $res['note'] = trim($res['note'] . '; output truncated at ' . $maxBytes . ' bytes', '; ');
        }
        $res['rc'] = (int) $rc;
        $res['out'] = $buf[1];
        $res['err'] = $buf[2];
        $res['seconds'] = microtime(true) - $t0;
        return $res;
    }


    /** What exec() would have put in its output array. */
    public static function lines(string $out): array
    {
        if ($out === '') { return []; }
        $l = explode("\n", $out);
        if (end($l) === '') { array_pop($l); }
        return array_map('rtrim', $l);
    }

    /**
     * SIGKILL the command's group. Only when timeout(1) started it: then the
     * group is timeout's own (it called setpgid), never ours. Without it the
     * command shares this process's group, so only the process is killed.
     */
    private static function killGroup($p, int $pid, bool $ownGroup): void
    {
        if ($pid > 1 && $ownGroup && self::pgid($pid) === $pid) {
            if (function_exists('posix_kill')) { @posix_kill(-$pid, 9); }
            else { @exec('kill -KILL -- -' . $pid . ' 2>/dev/null'); }
        }
        @proc_terminate($p, 9);
    }

    /**
     * Add every live descendant of $root to $seen (pid => start time, so a
     * reused pid is never killed). One pass over /proc; nothing off Linux.
     */
    private static function descendants(int $root, array &$seen): void
    {
        if (!is_dir('/proc/self')) { return; }
        $kids = [];
        $start = [];
        foreach ((array) @scandir('/proc') as $d) {
            if (!ctype_digit((string) $d)) { continue; }
            $s = self::stat((int) $d);
            if ($s === null) { continue; }
            $kids[(int) ($s[1] ?? 0)][] = (int) $d;
            $start[(int) $d] = (string) ($s[19] ?? '');
        }
        $todo = [$root];
        for ($i = 0; $i < count($todo) && $i < 5000; $i++) {
            foreach ($kids[$todo[$i]] ?? [] as $c) {
                if (!isset($seen[$c])) { $seen[$c] = $start[$c]; }
                $todo[] = $c;
            }
        }
    }

    /** SIGKILL the recorded descendants that are still the same processes. */
    private static function killPids(array $seen): void
    {
        $live = [];
        foreach ($seen as $pid => $st) {
            $s = self::stat((int) $pid);
            if ($s !== null && (string) ($s[19] ?? '') === (string) $st && ($s[0] ?? '') !== 'Z') { $live[] = (int) $pid; }
        }
        if (!$live) { return; }
        if (function_exists('posix_kill')) { foreach ($live as $q) { @posix_kill($q, 9); } }
        else { @exec('kill -KILL ' . implode(' ', $live) . ' 2>/dev/null'); }
    }

    /** /proc/<pid>/stat from the state field on (0 = state, 1 = ppid, 2 = pgid, 19 = start time). */
    private static function stat(int $pid): ?array
    {
        $s = (string) @file_get_contents('/proc/' . $pid . '/stat');
        $rp = strrpos($s, ')');
        return $rp === false ? null : explode(' ', substr($s, $rp + 2));
    }

    private static function pgid(int $pid): int
    {
        if (function_exists('posix_getpgid')) { return (int) @posix_getpgid($pid); }
        $stat = (string) @file_get_contents('/proc/' . $pid . '/stat');
        $rp = strrpos($stat, ')');
        if ($rp === false) { return 0; }
        $f = explode(' ', substr($stat, $rp + 2));
        return (int) ($f[2] ?? 0);
    }

    // ── SERV-260: background children must not inherit our descriptors ──
    //
    // A command started with `... &` through exec() inherits every open fd,
    // and PHP does not set close-on-exec on fopen()ed files. The scheduler's
    // flock on scheduler.lock is such an fd: the daily core check (up to
    // 45 min) held it, and every tick in that window logged "skipped: another
    // scheduler run is still going" and ran nothing. Every background launch
    // is exec(BoundedRun::shLine(<cmd> . closeFdSuffix() . ' &')). (Moved here
    // from Scanner, which has closed descriptors for scans since SERV-61.)
    //
    // Shakaal #21: POSIX sh takes ONE digit before ">&-". dash, /bin/sh on
    // Debian and Ubuntu and what exec() runs, read "10>&-" as the word "10"
    // plus ">&-" (close fd 1): the child got an extra argument and no
    // standard output. The scheduler has fds 10 and 11 open. So fds 3-9 are closed in
    // the line sh runs, and when any fd is 10 or above the launch is handed to
    // bash, which takes multi-digit descriptors.

    /** This process's open descriptors above stderr, from /proc (Linux); [] elsewhere. */
    public static function fdsAboveStderr(): array
    {
        $dir = '/proc/self/fd';
        if (!is_dir($dir)) { return []; }

        $out = [];
        foreach ((array) @scandir($dir) as $f) {
            if (!ctype_digit((string) $f)) { continue; }
            $n = (int) $f;
            // 0, 1 and 2 are the child's standard input, output and error and are
            // redirected explicitly by the caller.
            if ($n < 3) { continue; }
            $out[] = $n;
        }
        sort($out);
        return $out;
    }

    /** " 3>&- 4>&-" for the given (default: our own) descriptors; '' when none. Capped at 64. Any shell for 3-9; bash only for 10+. */
    public static function closeFdSuffix(?array $fds = null): string
    {
        $fds = $fds ?? self::fdsAboveStderr();
        $out = '';
        foreach (array_slice($fds, 0, 64) as $n) {
            $n = (int) $n;
            if ($n < 3) { continue; }
            $out .= ' ' . $n . '>&-';
        }
        return $out;
    }

    /** Test seam: the bash to use ('' = none). */
    public static $bash = null;

    /**
     * A shell line exec() can hand to /bin/sh on every distribution. A line
     * that closes a descriptor of 10 or more ("10>&-") is given to bash;
     * without bash those closes are dropped (logged), never mis-parsed.
     */
    public static function shLine(string $line): string
    {
        if (!preg_match_all('/\s(\d{2,})>&-/', $line, $m)) { return $line; }
        $bash = self::$bash ?? (is_executable('/bin/bash') ? '/bin/bash' : (is_executable('/usr/bin/bash') ? '/usr/bin/bash' : ''));
        if ($bash !== '') { return escapeshellarg($bash) . ' -c ' . escapeshellarg($line); }
        error_log('ServerScrub: no bash; descriptors ' . implode(',', $m[1]) . ' stay open in a background job');
        return (string) preg_replace('/\s\d{2,}>&-/', '', $line);
    }
}
