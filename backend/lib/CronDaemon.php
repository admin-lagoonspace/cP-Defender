<?php
/**
 * CronDaemon — a PHP daemon that a user crontab restarts every minute from a
 * hidden hex-named file (prod, 18 Dec 2026, SERV-126).
 *
 * Found live in one cPanel account and dormant in a second, with no record in
 * ServerScrub: ~/.<41 hex>, ~/.cache/.<41 hex> and /tmp/.<41 hex>, 123-144 KB
 * of PHP on ONE line, mode 555, started by `* * * * * /usr/local/bin/php
 * '<home>/.<hex>'`. It forks, calls setsid (reparents to PID 1) and runs
 * commands through proc_open/shell_exec; there is no eval. Missed because it
 * sits outside web roots, has no extension, and no fingerprint knew it.
 * Twelve droppers of the family are fingerprinted (learned-seed.json); the
 * next copy will have another hash, so the behaviour is judged too:
 *   cron_php_daemon         the file: PHP on a few lines over 50 KB with fork +
 *                           setsid + (proc_open or shell_exec), named as a
 *                           hidden hex file OR run by a crontab line.
 *                           Quarantined with a copy (critical).
 *   cron_php_daemon_review  the same shape with neither: reported only.
 *   cron_php_daemon_cron    the crontab line that runs php on a hidden hex
 *                           file under a home, /tmp or /var/tmp: reported,
 *                           never edited (high).
 *   cron_php_daemon_process a php process running such a file, parent PID 1:
 *                           reported with PID and owner, never killed (high).
 * Bounds: /var/spool/cron only, 1,000 files of 64 KB; one /proc pass of argv
 * per scan; 1 MB of a file. Unreadable crontabs or /proc: "not checked".
 * Mirrored by cron_daemon_*() in backend/daemon/monitor.py.
 */

declare(strict_types=1);

class CronDaemon
{
    public const SHAPE_MIN = 51200;      // bytes: the family is 123-144 KB
    /** Lines the shape may span (one in the family; split copies seen in testing). */
    public const SHAPE_LINES = 50;
    public const READ_MAX = 1048576;
    public const CRON_FILES = 1000;
    public const CRON_BYTES = 65536;
    public const RULES = ['cron_php_daemon'];
    public const REPORT = ['cron_php_daemon_review', 'cron_php_daemon_cron', 'cron_php_daemon_process'];

    /** A hidden file named by 16 or more hex characters. */
    public const HEXDOT = '/^\.[0-9a-f]{16,}$/i';
    /** Where the cron line's target may live. */
    // /dev/shm and /run/shm: world-writable tmpfs, where these usually run (Shakaal 26).
    private const PLACE = '#^(?:/home\d*/[^/]+/|/tmp/|/var/tmp/|/dev/shm/|/run/shm/)(?:[^/]+/)*\.[0-9a-f]{16,}$#i';
    private const CRON_LINE = '#\bphp(?:-cli)?[\d.]*\b[^\n]*?[\'"]?((?:/[^\s\'"/]+)*/\.[0-9a-f]{16,})[\'"]?#i';
    /** A relative target, maybe after `cd <dir> &&` (Shakaal 27): resolved from the crontab owner's home. */
    private const CRON_REL = '#(?:\bcd\s+[\'"]?([^\s\'";&|]+)[\'"]?\s*(?:&&|;)[^\n]*?)?\bphp(?:-cli)?[\d.]*\b[^\n]*?(?<=\s)[\'"]?((?:[^\s\'"/]+/)*\.[0-9a-f]{16,})[\'"]?(?=\s|$|;|&|>|\|)#i';
    /** A PHP binary, not PHP-FPM. */
    private const PHP_EXE = '/^(?:php|php-cli|php\d[\d.]*|ea-php\d+|lsphp)$/i';

    /** @var array<string,string> target path => crontab line that runs it */
    private static array $targets = [];

    public static function isHexDot(string $path): bool
    {
        return preg_match(self::HEXDOT, basename(str_replace('\\', '/', $path))) === 1;
    }

    /** The daemon's shape: a few lines of PHP over SHAPE_MIN with fork, setsid and a command runner. */
    public static function shape(string $c): bool
    {
        if (strlen($c) < self::SHAPE_MIN || strpos($c, '<?') === false) { return false; }
        // A few lines at most: the same payload split over lines (Shakaal 27).
        if (substr_count(rtrim($c, "\r\n"), "\n") > self::SHAPE_LINES) { return false; }
        $l = strtolower($c);
        return strpos($l, 'pcntl_fork') !== false && strpos($l, 'posix_setsid') !== false
            && (strpos($l, 'proc_open') !== false || strpos($l, 'shell_exec') !== false);
    }

    /**
     * One file. @return array{name:string,severity:string,why:string,report_only?:bool}|null
     */
    public static function judge(string $path, ?string $content = null): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (is_link($p) || !is_file($p)) { return null; }
        if ($content === null) {
            $sz = @filesize($p);
            if ($sz === false || $sz < self::SHAPE_MIN) { return null; }
            $content = (string) @file_get_contents($p, false, null, 0, self::READ_MAX);
        }
        if (!self::shape($content)) { return null; }
        $cron = self::$targets[$p] ?? null;
        if (self::isHexDot($p) || $cron !== null) {
            return ['name' => 'cron_php_daemon', 'severity' => 'critical',
                    'why'  => 'A PHP daemon on a few lines that forks, detaches and runs commands, '
                            . ($cron === null ? 'under a hidden hex name'
                               : (strpos($cron, 'running as PID') === 0 ? $cron . ' with parent PID 1'
                                  : 'started every minute by the crontab line "' . $cron . '"'))
                            . '. Look for its other copies (home, ~/.cache, /tmp) and the crontab line: remove them together'];
        }
        return ['name' => 'cron_php_daemon_review', 'severity' => 'high', 'report_only' => true,
                'why'  => 'Suspected: a PHP daemon on a few lines that forks, detaches and runs commands. Left for review'];
    }

    /**
     * Crontab lines that run php on a hidden hex file. Remembers the targets.
     * @param string[]|null $users only these crontabs (null: all)
     * @return array{checked:bool,hits:array<int,array{crontab:string,user:string,line:string,target:string}>}
     */
    public static function crontabs(?array $users = null, string $dir = ''): array
    {
        $dir = $dir !== '' ? $dir : (getenv('SG_CRON_SPOOL') ?: '/var/spool/cron');
        // No spool at all is no crontab to find; one that cannot be listed is not checked.
        if (!file_exists($dir)) { return ['checked' => true, 'hits' => []]; }
        $names = @scandir($dir);
        if ($names === false) { return ['checked' => false, 'hits' => []]; }
        $hits = []; $n = 0;
        foreach ($names as $u) {
            if ($u === '.' || $u === '..' || ($users !== null && !in_array($u, $users, true))) { continue; }
            if (++$n > self::CRON_FILES) { break; }
            $f = "$dir/$u";
            if (is_link($f) || !is_file($f)) { continue; }
            $txt = (string) @file_get_contents($f, false, null, 0, self::CRON_BYTES);
            foreach (preg_split('/\R/', $txt) ?: [] as $line) {
                $t = trim($line);
                if ($t === '' || $t[0] === '#') { continue; }
                $target = '';
                if (preg_match(self::CRON_LINE, $t, $m) && preg_match(self::PLACE, $m[1])) {
                    $target = $m[1];
                } elseif (preg_match(self::CRON_REL, $t, $m)) {
                    $home = '/home/' . $u;
                    $d = $m[1] === '' || $m[1] === '~' || $m[1] === '$HOME' ? $home
                       : (strpos($m[1], '~/') === 0 ? $home . substr($m[1], 1) : ($m[1][0] === '/' ? $m[1] : $home . '/' . $m[1]));
                    $cand = rtrim($d, '/') . '/' . $m[2];
                    if (preg_match(self::PLACE, $cand)) { $target = $cand; }
                }
                if ($target !== '') {
                    $hits[] = ['crontab' => $f, 'user' => $u, 'line' => substr($t, 0, 300), 'target' => $target];
                    self::$targets[$target] = substr($t, 0, 300);
                }
            }
        }
        if (count(self::$targets) > 5000) { self::$targets = array_slice(self::$targets, -2500, null, true); }
        return ['checked' => true, 'hits' => $hits];
    }

    /**
     * php processes running a hidden hex file in a home, /tmp or /var/tmp,
     * reparented to PID 1. One pass over /proc; argv only.
     * @return array{checked:bool,hits:array<int,array{pid:int,uid:int,target:string}>}
     */
    public static function processes(string $proc = ''): array
    {
        $proc = $proc !== '' ? $proc : (getenv('SG_PROC_ROOT') ?: '/proc');
        if (!file_exists($proc)) { return ['checked' => true, 'hits' => []]; }   // no procfs: Windows test runs
        $ids = @scandir($proc);
        if ($ids === false) { return ['checked' => false, 'hits' => []]; }
        $hits = [];
        foreach ($ids as $d) {
            if (!ctype_digit($d)) { continue; }
            $argv = explode("\0", rtrim((string) @file_get_contents("$proc/$d/cmdline", false, null, 0, 4096), "\0"));
            $t = ''; $renamed = false;
            if (count($argv) >= 2 && stripos(basename($argv[0]), 'php') !== false) {
                foreach (array_slice($argv, 1, 4) as $a) { if (preg_match(self::PLACE, $a)) { $t = $a; break; } }
            } elseif (stripos(basename($argv[0]), 'php') === false
                      && preg_match(self::PHP_EXE, basename((string) @readlink("$proc/$d/exe")))) {
                // Shakaal 27: cli_set_process_title() hid the file; the binary still shows.
                $cwd = (string) @readlink("$proc/$d/cwd");
                $t = $cwd !== '' ? $cwd : "$proc/$d";
                $renamed = true;
            }
            if ($t === '') { continue; }
            $st = (string) @file_get_contents("$proc/$d/stat", false, null, 0, 1024);
            $after = strrpos($st, ')');
            $f = $after === false ? [] : preg_split('/\s+/', trim(substr($st, $after + 1)));
            if ((int) ($f[1] ?? -1) !== 1) { continue; }
            $uid = -1;
            if (preg_match('/^Uid:\s+(\d+)/m', (string) @file_get_contents("$proc/$d/status", false, null, 0, 4096), $m)) { $uid = (int) $m[1]; }
            $hits[] = ['pid' => (int) $d, 'uid' => $uid, 'target' => $t, 'renamed' => $renamed,
                       'title' => $renamed ? substr(implode(' ', $argv), 0, 120) : ''];
            if (!$renamed) { self::$targets[$t] = self::$targets[$t] ?? 'running as PID ' . $d; }
        }
        return ['checked' => true, 'hits' => $hits];
    }

    /** Tests only. */
    public static function reset(): void { self::$targets = []; }
}
