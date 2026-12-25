<?php
/**
 * Where MySQL / MariaDB keep their live data, so the scan does not read it
 * (SERV-210).
 *
 * Prod, 24 Dec 2026: the full /home scan walked /home/mysql, the datadir in
 * my.cnf, and the file-type pass read live InnoDB .ibd files. Scan 12711
 * crawled at 21 KB/s for more than 15 hours: IO on live databases of a shared
 * host, for files no rule can judge. Nothing in the scanner knew the folder.
 *
 * Found, once per scan, from:
 *   - my.cnf and what it includes (!include, !includedir), at most
 *     MAX_FILES files of at most MAX_BYTES each;
 *   - `mysqld --print-defaults` / `mariadbd --print-defaults`;
 *   - the running server's datadir, when it answers within 2 s;
 *   - /var/lib/mysql, always, so an unreadable my.cnf still skips it.
 * A folder in no config is taken for one ("guessed") only on proof an
 * account cannot fake (looksLikeOne), checked only near the top of a walk.
 *
 * Inside a datadir only names are looked at (inspectNames): no file is opened.
 */
class MySQLDatadir
{
    public const MAX_FILES   = 50;
    public const MAX_BYTES   = 1048576;
    public const MAX_ENTRIES = 10000;
    public const WAIT        = 2.0;
    public const DEFAULT_DIR = '/var/lib/mysql';
    /** Names PHP or a shell would run. */
    public const RUNNABLE    = ['php', 'phtml', 'phar', 'sh', 'pl', 'py', 'cgi'];

    /** Test hooks: config files to start from, and the two commands' output. */
    public static ?array $cnfRoots = null;
    /** @var callable|null fn(): string, the --print-defaults output */
    public static $printDefaults = null;
    /** @var callable|null fn(): string, the server's answer to SELECT @@datadir */
    public static $serverDatadir = null;
    public static ?string $defaultDir = null;

    /**
     * @return array<string,string> datadir (normalised, no trailing slash) => where it came from
     */
    public static function discover(): array
    {
        $found = [];
        $add = function (string $p, string $src) use (&$found): void {
            $p = trim($p, " \t\"'");
            if ($p === '' || !preg_match('#^(?:[A-Za-z]:)?/#', str_replace('\\', '/', $p))) { return; }   // absolute only
            $n = self::norm($p);
            if ($n === '/' || preg_match('#^[A-Za-z]:$#', $n)) { return; }   // never the whole filesystem
            if (!isset($found[$n])) { $found[$n] = $src; }
            $r = @realpath($n);
            if ($r !== false) {
                $r = self::norm($r);
                if ($r !== '/' && !isset($found[$r])) { $found[$r] = $src; }
            }
        };
        foreach (self::fromConfig() as [$dir, $file]) { $add($dir, $file); }
        foreach (self::argsDatadir(self::printDefaults()) as $dir) { $add($dir, '--print-defaults'); }
        $live = trim(self::serverDatadir());
        if ($live !== '') { $add($live, 'the running server'); }
        $add(self::$defaultDir ?? self::DEFAULT_DIR, 'default');
        return $found;
    }

    /** One form for a path: forward slashes, no "//" or "/./", no trailing slash. */
    public static function norm(string $p): string
    {
        $p = str_replace('\\', '/', $p);
        $p = preg_replace('#/(?:\.?/)+#', '/', $p) ?? $p;
        if (substr($p, -2) === '/.') { $p = substr($p, 0, -2); }
        $p = rtrim($p, '/');
        return $p === '' ? '/' : $p;
    }

    /**
     * datadir lines from my.cnf and its includes, server groups only.
     * @return array<int,array{0:string,1:string}> [dir, file]
     */
    public static function fromConfig(): array
    {
        $queue = self::$cnfRoots ?? ['/etc/my.cnf', '/etc/mysql/my.cnf', '/usr/etc/my.cnf'];
        $seen = []; $out = []; $read = 0;
        while ($queue && $read < self::MAX_FILES) {
            $f = array_shift($queue);
            $key = @realpath($f) ?: $f;
            if (isset($seen[$key]) || !is_file($f) || !is_readable($f)) { continue; }
            $seen[$key] = true;
            $read++;
            $txt = (string) @file_get_contents($f, false, null, 0, self::MAX_BYTES);
            $group = '';
            foreach (preg_split('/\r?\n/', $txt) as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#' || $line[0] === ';') { continue; }
                if (preg_match('/^!include\s+(.+)$/', $line, $m)) { $queue[] = trim($m[1]); continue; }
                if (preg_match('/^!includedir\s+(.+)$/', $line, $m)) {
                    $d = rtrim(trim($m[1]), '/');
                    $list = glob($d . '/*.cnf') ?: [];
                    sort($list);
                    foreach ($list as $c) { $queue[] = $c; }
                    continue;
                }
                if (preg_match('/^\[([^\]]+)\]/', $line, $m)) { $group = strtolower(trim($m[1])); continue; }
                if (!preg_match('/^(mysqld|mysqld_safe|mysqld-[\d.]+|mariadb|mariadbd|mariadb-[\d.]+|server)$/', $group)) { continue; }
                if (preg_match('/^datadir\s*=\s*(.+)$/i', $line, $m)) {
                    $v = preg_replace('/\s+#.*$/', '', trim($m[1]));
                    $out[] = [(string) $v, $f];
                }
            }
        }
        return $out;
    }

    /** --datadir=... values in a --print-defaults answer. @return string[] */
    public static function argsDatadir(string $out): array
    {
        preg_match_all('/--datadir=("[^"]*"|\S+)/', $out, $m);
        return array_map(function ($v) { return trim($v, '"'); }, $m[1] ?? []);
    }

    private static function printDefaults(): string
    {
        if (self::$printDefaults !== null) { return (string) (self::$printDefaults)(); }
        $o = '';
        foreach (['/usr/sbin/mysqld', '/usr/sbin/mariadbd', '/usr/libexec/mysqld', '/usr/bin/mysqld', '/usr/bin/mariadbd'] as $b) {
            if (is_file($b) && is_executable($b)) { $o .= self::run([$b, '--print-defaults']) . "\n"; }
        }
        return $o;
    }

    private static function serverDatadir(): string
    {
        if (self::$serverDatadir !== null) { return (string) (self::$serverDatadir)(); }
        foreach (['/usr/bin/mysql', '/usr/bin/mariadb', '/usr/local/bin/mysql'] as $b) {
            if (is_file($b) && is_executable($b)) {
                $o = trim(self::run([$b, '--connect-timeout=2', '-NBe', 'SELECT @@datadir']));
                if ($o !== '' && $o[0] === '/' && strpos($o, "\n") === false) { return $o; }
                return '';
            }
        }
        return '';
    }

    /** A command's output, or '' when it does not finish within WAIT seconds. */
    private static function run(array $cmd): string
    {
        if (!function_exists('proc_open')) { return ''; }
        $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($p)) { return ''; }
        stream_set_blocking($pipes[1], false);
        $out = ''; $end = microtime(true) + self::WAIT;
        while (microtime(true) < $end) {
            $r = [$pipes[1]]; $w = null; $e = null;
            if (@stream_select($r, $w, $e, 0, 100000) > 0) {
                $b = fread($pipes[1], 65536);
                if ($b === '' || $b === false) { if (feof($pipes[1])) { break; } } else { $out .= $b; }
                if (strlen($out) > self::MAX_BYTES) { break; }
            }
            if (!proc_get_status($p)['running'] && feof($pipes[1])) { break; }
        }
        $done = !proc_get_status($p)['running'];
        if (!$done) { @proc_terminate($p, 9); $out = ''; }
        @fclose($pipes[1]);
        @proc_close($p);
        return $out;
    }

    /**
     * Is this folder, in no config, a database server's data folder? Only
     * with proof an account cannot make: the folder and its InnoDB files
     * belong to the mysql user, the files hold data, no folder on the way is
     * an account's or writable by others, and it is in no account's home. A
     * folder in an account's home is walked as usual, whatever it holds; a
     * datadir set in my.cnf is not guessed and is skipped wherever it is.
     */
    public static function looksLikeOne(string $dir, ?int $uid = null): bool
    {
        if (DIRECTORY_SEPARATOR !== '/') { return false; }
        $uid = $uid ?? self::mysqlUid();
        if ($uid === null || $uid === 0) { return false; }
        $dir = self::norm($dir);
        if (!self::ownedBy($dir, $uid, 0040000) || self::inAccountHome($dir)) { return false; }
        // Every folder above it: root's or mysql's, and not writable by others.
        $up = $dir;
        while (($up = dirname($up)) !== '/' && $up !== '.' && $up !== '') {
            $st = @lstat($up);
            if (!is_array($st) || ($st['mode'] & 0170000) !== 0040000) { return false; }
            if (!in_array((int) $st['uid'], [0, $uid], true) || ($st['mode'] & 0002) !== 0) { return false; }
        }
        if (self::ownedBy($dir . '/ibdata1', $uid, 0100000, true)) { return true; }
        if (!self::ownedBy($dir . '/mysql', $uid, 0040000)) { return false; }
        foreach (array_slice(glob($dir . '/*.ibd', GLOB_NOSORT) ?: [], 0, 20) as $f) {
            if (self::ownedBy($f, $uid, 0100000, true)) { return true; }
        }
        return false;
    }

    /** lstat: of this type (never a link), owned by $uid, and not empty if asked. */
    private static function ownedBy(string $p, int $uid, int $type, bool $data = false): bool
    {
        $st = @lstat($p);
        return is_array($st) && ($st['mode'] & 0170000) === $type && (int) $st['uid'] === $uid
            && (!$data || (int) $st['size'] > 0);
    }

    /** Inside the home of any account (a login user, uid 1000 and up, or 500 and up on old systems)? */
    public static function inAccountHome(string $dir): bool
    {
        static $homes = null;
        if ($homes === null) {
            $homes = [];
            $lines = @file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [];
            foreach (array_slice($lines, 0, 20000) as $l) {
                $c = explode(':', $l);
                if (count($c) < 6 || (int) $c[2] < 500 || (int) $c[2] === 65534 || $c[0] === 'mysql') { continue; }
                $h = self::norm((string) $c[5]);
                if ($h !== '/' && $h !== '') { $homes[] = $h; }
            }
        }
        foreach ($homes as $h) {
            if ($dir === $h || strpos($dir, $h . '/') === 0) { return true; }
        }
        return false;
    }

    /** The mysql user's uid, or null when there is none. */
    public static function mysqlUid(): ?int
    {
        if (function_exists('posix_getpwnam')) {
            $u = @posix_getpwnam('mysql');
            return is_array($u) ? (int) $u['uid'] : null;
        }
        foreach (@file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
            $c = explode(':', $l);
            if (($c[0] ?? '') === 'mysql' && isset($c[2])) { return (int) $c[2]; }
        }
        return null;
    }

    /**
     * Names only, never contents: entries PHP or a shell would run, or not
     * owned by the mysql user. One readdir per folder, links never followed,
     * at most MAX_ENTRIES entries looked at.
     *
     * @return array{odd: array<int,array{path:string,why:string}>, looked:int, capped:bool}
     */
    public static function inspectNames(string $dir, ?int $uid): array
    {
        $odd = []; $looked = 0; $stack = [$dir];
        while ($stack) {
            $d = array_pop($stack);
            $h = @opendir($d);
            if ($h === false) { continue; }
            while (($n = readdir($h)) !== false) {
                if ($n === '.' || $n === '..') { continue; }
                if (++$looked > self::MAX_ENTRIES) { closedir($h); return ['odd' => $odd, 'looked' => self::MAX_ENTRIES, 'capped' => true]; }
                $p = $d . '/' . $n;
                $st = @lstat($p);
                if ($st === false) { continue; }
                $type = $st['mode'] & 0170000;
                if ($type === 0040000) { $stack[] = $p; continue; }   // a real folder; a link to one is never entered
                $ext = strtolower((string) pathinfo($n, PATHINFO_EXTENSION));
                if (in_array($ext, self::RUNNABLE, true)) {
                    $odd[] = ['path' => $p, 'why' => 'a name PHP or a shell would run'];
                } elseif ($uid !== null && $type === 0100000 && (int) $st['uid'] !== $uid) {
                    $odd[] = ['path' => $p, 'why' => 'not owned by the mysql user (uid ' . (int) $st['uid'] . ')'];
                }
            }
            closedir($h);
        }
        return ['odd' => $odd, 'looked' => $looked, 'capped' => false];
    }
}
