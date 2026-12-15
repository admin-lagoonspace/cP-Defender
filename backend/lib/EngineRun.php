<?php
/**
 * One run of clamscan or clamdscan over a list of files, read while it runs
 * (SERV-65).
 *
 * It used to be exec() and --infected: clean files printed nothing, so after a
 * time limit nobody could say which files had been done or which one was slow.
 * 200 files were thrown away for one. Both engines print a line per file the
 * moment it is done, so the answers are kept and the first file without one is
 * the one it was busy with.
 */

class EngineRun
{
    /** Seconds between the caller's turns, and so how fast a stop takes effect. */
    private const TURN = 3;

    /**
     * @param string        $cmd    without a redirection of its stderr
     * @param string[]      $files  what it is asked about
     * @param int           $limit  seconds in all
     * @param int           $quiet  seconds without one more answer. Counted from
     *                              the first answer on, or from the start with $talks
     * @param callable|null $turn   fn(int $answered): bool, false to stop
     * @return array{ok:array<string,bool>,found:array<string,string>,bad:array<string,string>,
     *               other:string[],rc:int,cut:bool,stopped:bool,talks:bool,seconds:float}
     */
    public static function run(string $cmd, array $files, int $limit, int $quiet, bool $talks = false, ?callable $turn = null): array
    {
        $out = ['ok' => [], 'found' => [], 'bad' => [], 'other' => [], 'rc' => -1, 'cut' => false,
                'stopped' => false, 'talks' => false, 'seconds' => 0.0];
        $t0 = $said = $turned = microtime(true);
        $p  = @proc_open('exec ' . $cmd . ' 2>&1', [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w']], $io);
        if (!is_resource($p)) { $out['other'][] = 'could not start it'; $out['rc'] = 127; return $out; }
        stream_set_blocking($io[1], false);
        $asked = array_fill_keys($files, true);
        $buf   = '';
        while (true) {
            $r = [$io[1]]; $w = $x = null;
            @stream_select($r, $w, $x, 1);
            $got  = (string) @fread($io[1], 262144);
            $buf .= $got;
            $now  = microtime(true);
            if ($got !== '' && ($cut = strrpos($buf, "\n")) !== false) {
                $before = self::answered($out);
                foreach (explode("\n", substr($buf, 0, $cut)) as $l) { self::line(rtrim($l, "\r"), $asked, $out); }
                $buf = (string) substr($buf, $cut + 1);
                if (self::answered($out) > $before) { $said = $now; }
            }
            if ($got === '' && feof($io[1])) { break; }
            if ($now - $t0 >= $limit || (($talks || $out['talks']) && $now - $said >= $quiet)) { $out['cut'] = true; }
            if (!$out['cut'] && $turn !== null && $now - $turned >= self::TURN) {
                $turned = $now;
                if (!$turn(count($out['ok']) + count($out['found']))) { $out['stopped'] = true; }
            }
            if ($out['cut'] || $out['stopped']) { self::end($p); break; }
        }
        if ($buf !== '') { self::line(rtrim($buf), $asked, $out); }
        @fclose($io[1]);
        $out['rc'] = proc_close($p);
        if ($out['rc'] === 124) { $out['cut'] = true; }              // timeout(1), the second line
        $out['seconds'] = microtime(true) - $t0;
        return $out;
    }

    private static function answered(array $out): int
    {
        return count($out['ok']) + count($out['found']) + count($out['bad']);
    }

    /** One line of either engine. Public for the tests. */
    public static function line(string $l, array $asked, array &$out): void
    {
        if ($l === '') { return; }
        // "ERROR: Can't access file /home/x/y" (clamdscan), "WARNING: /home/x/y: Can't access file" (clamscan)
        if (preg_match("#^(?:ERROR|WARNING): (?:Can't access file )?(/.+?)(?:: Can't access file)?$#s", $l, $m) && isset($asked[$m[1]])) {
            if (!isset($out['ok'][$m[1]]) && !isset($out['found'][$m[1]])) { $out['bad'][$m[1]] = "can't access file"; }
            return;
        }
        // "<path>: <answer>". A path may hold ": " itself, so every place it could end is tried.
        for ($i = strpos($l, ': '); $i !== false; $i = strpos($l, ': ', $i + 1)) {
            $f = substr($l, 0, $i);
            if (!isset($asked[$f])) { continue; }
            $a = trim(substr($l, $i + 2));
            if (preg_match('/^(.+)\s+FOUND$/', $a, $m)) {
                $out['found'][$f] = $m[1];
                unset($out['ok'][$f], $out['bad'][$f]);
                return;
            }
            if (isset($out['found'][$f])) { return; }
            if (preg_match("/\\bERROR$|^(?:Can't |Access denied|No such file|Not supported file type)/i", $a)) {
                $out['bad'][$f] = $a;
                return;
            }
            $out['ok'][$f] = true;                                   // OK, Empty file, Symbolic link, Excluded
            $out['talks']  = true;
            return;
        }
        $out['other'][] = $l;
    }

    /**
     * End it and everything it started. timeout(1) passes the signal on; with
     * cpulimit in front of it, it is not the process we know.
     *
     * @param resource $p
     */
    private static function end($p): void
    {
        $tree = self::below((int) (proc_get_status($p)['pid'] ?? 0));
        proc_terminate($p, 15);
        foreach ($tree as $one) { @posix_kill($one, 15); }
        for ($i = 0; $i < 30; $i++) {
            $left = array_filter($tree, function (int $q): bool { return is_dir('/proc/' . $q); });
            if (!$left && !proc_get_status($p)['running']) { return; }
            usleep(100000);
        }
        foreach ($tree as $one) { @posix_kill($one, 9); }
        proc_terminate($p, 9);
    }

    /** @return int[] every process below $pid */
    private static function below(int $pid): array
    {
        if ($pid <= 1 || !function_exists('posix_kill')) { return []; }
        $of = [];
        foreach ((array) @scandir('/proc') as $d) {
            if (!ctype_digit((string) $d)) { continue; }
            $s = (string) @file_get_contents('/proc/' . $d . '/stat');
            $e = strrpos($s, ')');
            if ($e !== false) { $of[(int) (explode(' ', substr($s, $e + 2))[1] ?? 0)][] = (int) $d; }
        }
        $all = []; $next = [$pid];
        while ($next && count($all) < 64) {
            foreach ($of[(int) array_shift($next)] ?? [] as $c) { $all[] = $c; $next[] = $c; }
        }
        return $all;
    }
}
