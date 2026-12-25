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
 * Bounds: /var/spool/cron and Debian's /var/spool/cron/crontabs only, 1,000 files of 64 KB; one /proc pass of argv
 * per scan; 1 MB of a file. Unreadable crontabs or /proc: "not checked".
 * Mirrored by cron_daemon_*() in backend/daemon/monitor.py.
 */

declare(strict_types=1);

require_once __DIR__ . '/TrustedSoftware.php';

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
    /** A folder the family runs from: a home, /tmp, /var/tmp or a shm tmpfs. */
    private const PLACE_DIR = '#^(?:/home\d*/[^/]+|/tmp|/var/tmp|/dev/shm|/run/shm)(?:/.*)?$#';
    /** Entries read from a renamed process's folder when looking for the hidden hex file. */
    public const CWD_LIST_MAX = 5000;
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
     * Both layouts (SERV-162): RHEL keeps a user's crontab at <spool>/<user>,
     * Debian and Ubuntu at <spool>/crontabs/<user>. Only the first was read,
     * so on Debian nothing was read and the scan still said "checked".
     * A layout that cannot be listed, a crontab that cannot be read, or more
     * than CRON_FILES of them is named in not_checked, and checked is false.
     * @return array{checked:bool,not_checked:string[],hits:array<int,array{crontab:string,user:string,line:string,target:string}>}
     */
    public static function crontabs(?array $users = null, string $dir = ''): array
    {
        $dir = rtrim($dir !== '' ? $dir : (getenv('SG_CRON_SPOOL') ?: '/var/spool/cron'), '/');
        $hits = []; $n = 0; $miss = [];
        // No spool at all is no crontab to find; one that cannot be listed is not checked.
        foreach ([$dir, "$dir/crontabs"] as $layout) {
            if (!file_exists($layout)) { continue; }
            $names = is_dir($layout) ? @scandir($layout) : false;
            if ($names === false) { $miss[] = $layout; continue; }
            foreach ($names as $u) {
                if ($u === '.' || $u === '..' || ($users !== null && !in_array($u, $users, true))) { continue; }
                $f = "$layout/$u";
                if (is_link($f) || !is_file($f)) { continue; }
                if (++$n > self::CRON_FILES) { $miss[] = "$layout: more than " . self::CRON_FILES . ' crontabs'; break 2; }
                $txt = @file_get_contents($f, false, null, 0, self::CRON_BYTES);
                if ($txt === false) { $miss[] = $f; continue; }
                $hits = array_merge($hits, self::crontabHits($f, $u, $txt));
            }
        }
        if (count(self::$targets) > 5000) { self::$targets = array_slice(self::$targets, -2500, null, true); }
        return ['checked' => !$miss, 'not_checked' => $miss, 'hits' => $hits];
    }

    /** The lines of one crontab that run php on a hidden hex file. */
    private static function crontabHits(string $f, string $u, string $txt): array
    {
        $hits = [];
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
        return $hits;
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
                // SERV-165 / Shakaal 59: decided on what the attacker cannot fake,
                // never on a vendor's name or unit. JetBackup's jetbackup5d-main
                // (root, systemd, packaged php83 under its own folder) is none of these.
                $rawCwd = (string) @readlink("$proc/$d/cwd");
                $cwd    = preg_replace('/ \(deleted\)$/', '', $rawCwd);
                $uid0   = preg_match('/^Uid:\s+(\d+)/m', (string) @file_get_contents("$proc/$d/status", false, null, 0, 4096), $mu) ? (int) $mu[1] : -1;
                if (self::jetBackupProcess($uid0, $rawCwd, (string) @readlink("$proc/$d/exe"), $argv[0])) { continue; }
                if (!self::renamedSuspect($uid0, $rawCwd, (string) @readlink("$proc/$d/exe"))) { continue; }
                $t = $cwd !== '' ? $cwd : "$proc/$d";
                $renamed = true;
            }
            if ($t === '') { continue; }
            $st = (string) @file_get_contents("$proc/$d/stat", false, null, 0, 1024);
            $after = strrpos($st, ')');
            $f = $after === false ? [] : preg_split('/\s+/', trim(substr($st, $after + 1)));
            if ((int) ($f[1] ?? -1) !== 1) { continue; }
            if (self::vendorService($proc, (int) $d, (string) @readlink("$proc/$d/exe"))) { continue; }
            $uid = -1;
            if (preg_match('/^Uid:\s+(\d+)/m', (string) @file_get_contents("$proc/$d/status", false, null, 0, 4096), $m)) { $uid = (int) $m[1]; }
            $hits[] = ['pid' => (int) $d, 'uid' => $uid, 'target' => $t, 'renamed' => $renamed,
                       'title' => $renamed ? substr(implode(' ', $argv), 0, 120) : ''];
            if (!$renamed) { self::$targets[$t] = self::$targets[$t] ?? 'running as PID ' . $d; }
        }
        return ['checked' => true, 'hits' => $hits];
    }

    /**
     * A detached PHP process under a changed title is the family's when any of
     * these holds (none can be faked by naming a process like a vendor's):
     * it runs as an account rather than root (variants B-E in Shakaal 59 ran
     * as the cPanel user); its working folder is gone; its working folder or
     * its PHP binary is in a home, /tmp, /var/tmp or a shm tmpfs; or the
     * hidden hex file / a crontab target is where it works. A root daemon
     * working in its vendor's own folder (JetBackup) is none of these.
     */
    public static function renamedSuspect(int $uid, string $cwd, string $exe): bool
    {
        if ($uid !== 0) { return true; }                         // -1 (unknown) counts: not proven root
        if (substr($cwd, -10) === ' (deleted)') { return true; }
        $c = rtrim(preg_replace('/ \(deleted\)$/', '', $cwd), '/');
        if ($c !== '' && preg_match(self::PLACE_DIR, $c)) { return true; }
        $e = preg_replace('/ \(deleted\)$/', '', $exe);
        if ($e !== '' && (substr($exe, -10) === ' (deleted)' || preg_match(self::PLACE_DIR, dirname($e)))) { return true; }
        return $c !== '' && self::hexHome($c);
    }

    /**
     * SERV-205: the main process of a systemd service whose unit file lies in
     * /usr/lib/systemd/system and belongs to an installed package, running a
     * binary that is not deleted from a hosting vendor's own tree (JetBackup,
     * cPanel, CSF, Imunify, Softaculous). A unit file must be a package's: root
     * can write one. Anything systemd or the package database cannot answer
     * is not this, and is judged as before. vendor_service() in monitor.py.
     */
    public static function vendorService(string $proc, int $pid, string $exe): bool
    {
        if ($exe === '' || substr($exe, -10) === ' (deleted)' || !preg_match(TrustedSoftware::VENDOR_EXE, $exe)) { return false; }
        $cg = (string) @file_get_contents("$proc/$pid/cgroup", false, null, 0, 4096);
        if (!preg_match('#/system\.slice/(?:[^/\n]+\.slice/)*([^/\n]+\.service)$#m', $cg, $m)) { return false; }
        $s = TrustedSoftware::service($m[1]);
        if ($s === null || $s['pid'] !== $pid || dirname($s['unit']) !== '/usr/lib/systemd/system') { return false; }
        return TrustedSoftware::packaged($s['unit']) === true;
    }

    /** JetBackup's own process titles (prod: "jetbackup5d-main", "jetbackup5d-backup Account <user>"). */
    public const JETBACKUP_TITLE = '/^jetbackup\d*d(?:-[a-z]+)?(?:\s|$)/';

    /**
     * JetBackup's daemon or a backup job: root, under JetBackup's own title,
     * running a binary a JetBackup package owns that verifies unchanged, and
     * not in a deleted folder or beside the hidden hex file -- the family's
     * shapes, whatever runs them (Shakaal 62). A backup job works in the home
     * of the account it backs up, so a home folder alone is not a sign here.
     */
    public static function jetBackupProcess(int $uid, string $cwd, string $exe, string $title): bool
    {
        return preg_match(self::JETBACKUP_TITLE, $title) === 1
            && substr($cwd, -10) !== ' (deleted)'
            && !self::hexHome(rtrim($cwd, '/'))
            && TrustedSoftware::trustedProcess($uid, $exe);
    }

    /**
     * Is $dir where the family's renamed daemon works: a home/tmp/shm folder
     * holding a hidden hex-named file, or the folder of a crontab target?
     */
    public static function hexHome(string $dir): bool
    {
        $dir = rtrim($dir, '/');
        if (!preg_match(self::PLACE_DIR, $dir)) { return false; }
        foreach (array_keys(self::$targets) as $t) {
            if (dirname($t) === $dir) { return true; }
        }
        $h = @opendir($dir);
        if ($h === false) { return false; }
        $n = 0; $hit = false;
        while (($e = readdir($h)) !== false && $n++ < self::CWD_LIST_MAX) {
            if (preg_match(self::HEXDOT, $e) && is_file("$dir/$e") && !is_link("$dir/$e")) { $hit = true; break; }
        }
        closedir($h);
        return $hit;
    }

    /**
     * Does a process hit belong in a scan of these accounts?
     *
     * Shakaal 31 (18 Dec 2026): a per-account scan kept only processes whose
     * file sat in a scanned home or whose owner was a scanned account, so
     * `php /dev/shm/.<hex>` run by root, parent PID 1, was in the full scan
     * and in no account's quick scan. A process outside every home and owned
     * by root, a system user or an owner that cannot be named belongs to no
     * account, so every scan that looks reports it. Another account's file or
     * another account's process stays out: one customer's scan must not name
     * a second customer.
     *
     * @param string[]|null $users scanned accounts (null: the whole server)
     * @param callable(int):?array $owner uid => ['name'=>..,'dir'=>..] or null
     */
    public static function inScope(array $hit, ?array $users, callable $owner): bool
    {
        if ($users === null) { return true; }
        $target = str_replace('\\', '/', (string) $hit['target']);
        $pw = (int) $hit['uid'] >= 0 ? $owner((int) $hit['uid']) : null;
        $name = (string) ($pw['name'] ?? '');
        if (preg_match('#^/home\d*/([^/]+)(/|$)#', $target, $m)) {
            return in_array($m[1], $users, true) || in_array($name, $users, true);
        }
        if ($name !== '' && in_array($name, $users, true)) { return true; }
        if ((int) $hit['uid'] === 0) { return true; }
        // Owned by another account (its home is under /home*): that account's scan reports it.
        return !($pw && preg_match('#^/home\d*/[^/]+/?$#', str_replace('\\', '/', (string) ($pw['dir'] ?? ''))));
    }

    /** Tests only. */
    public static function reset(): void { self::$targets = []; }
}
