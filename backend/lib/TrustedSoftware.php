<?php
/**
 * JetBackup, built in as trusted: its real files are never flagged, recorded
 * or quarantined.
 *
 * SERV-165 (prod, 18 Dec 2026): JetBackup 5's own daemon -- root, systemd unit
 * /usr/lib/systemd/system/jetbackup5d.service, running its packaged php
 * (/usr/local/jetapps/var/lib/php83/bin/php, rpm jetphp83) under the title
 * "jetbackup5d-main" -- was reported as the hidden PHP cron daemon. Backup
 * jobs show as "jetbackup5d-backup Account <user>" from the same binary while
 * they work through an account. The user's rule: JetBackup's files are never
 * flagged; it is the server's backup engine.
 *
 * Trust rests on what an attacker cannot borrow (Shakaal 62: b0b704d trusted
 * by name and folder, so /etc/cron.d/jetbackup-miner, /usr/local/bin/jetbackupx
 * and any file planted under /usr/local/jetapps were never reported):
 *   - a file that a JetBackup package (rpm/dpkg name starting "jet") owns AND
 *     that verifies unchanged against it (rpm -V / dpkg -V);
 *   - a process run as root whose /proc/PID/exe is such a file, unless it
 *     works in a deleted folder or beside the hidden hex file (CronDaemon);
 *   - the folders JetBackup's own API lists: destinations of type Local
 *     (listDestinations), and workspace_path / downloads_path from its general
 *     settings only. Each must be owned by root all the way up and must not
 *     be a top-level, home-root or temp folder.
 * Anything else in a JetBackup-looking place -- unpackaged files under
 * /usr/local/jetapps included -- is scanned like any other file.
 *
 * Built in, not a setting, so no scan-exclusion mistake can remove it. A file
 * a JetBackup package owns that no longer matches the package is reported and
 * never moved.
 *
 * Kept in step with trusted_*() in monitor.py.
 */
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

class TrustedSoftware
{
    /** JetBackup's packages: jetbackup5-cpanel, jetphp83, jetmongod, jetapps-*. */
    public const PACKAGE = '/^jet[a-z0-9]/i';
    /** No package owns a file here, so no package lookup is spent on it. */
    private const NEVER_PACKAGED = '#^/(?:home\d*|tmp|var/tmp|dev/shm|run/shm|proc)(?:/|$)#';
    /** Setting holding the folders read from JetBackup: {"ts":..,"dirs":[..]}. A cache, never the rule. */
    public const CACHE_KEY = 'trusted_jetbackup_dirs';
    public const REFRESH = 86400;
    /** Folders taken from JetBackup's answer, at most. */
    public const DIRS_MAX = 64;
    /** Seconds any one jetbackup5api / rpm / dpkg call may take. */
    public const RUN_TIMEOUT = 60;

    /** DEVELOPMENT ONLY: callable(string[] $argv): array{0:int,1:string} (exit code, stdout). */
    public static $runner = null;
    /** DEVELOPMENT ONLY: folders as if read from JetBackup (skips the database and jetbackup5api). */
    public static ?array $dirsOverride = null;

    /** @var array<string,array<string,bool>> package => files whose digest changed */
    private static array $pkgChanged = [];
    /** @var array<string,string> path => owning JetBackup package ('' none) */
    private static array $owner = [];
    /** @var array<string,bool> paths whose owner could not be read: the package database failed */
    private static array $unknown = [];
    /** @var array<string,?array{pid:int,unit:string}> systemd unit => MainPID and unit file, null when not known */
    private static array $units = [];
    private static ?array $dirs = null;
    /** JetBackup's own tree: where its daemon runs from. */
    public const JETAPPS = '/usr/local/jetapps/';
    /** Seconds a systemctl or package query may take for the vendor check (SERV-205). */
    public const QUICK = 2;
    /** Units looked up per run, at most. */
    public const UNITS_MAX = 50;
    /** Vendor trees a packaged service may run from (SERV-205). */
    public const VENDOR_EXE = '#^(?:/usr/local/jetapps/|/usr/local/cpanel/|/usr/local/csf/|/usr/sbin/(?:lfd|csf)$|/usr/bin/imunify[^/]*$|/opt/imunify[^/]*/|/usr/local/softaculous/)#';

    /** Why this path is real JetBackup, or null. */
    public static function covers(string $path): ?string
    {
        $p = self::norm($path);
        if ($p === '') { return null; }
        foreach (self::dirs() as $d) {
            if (self::under($p, $d)) { return 'a folder JetBackup lists as a local backup, workspace or download folder (' . $d . ')'; }
        }
        $pkg = self::package($p);
        if ($pkg !== '' && !self::changed($p, $pkg)) { return 'a file of JetBackup\'s package ' . self::pkgName($pkg) . ', unchanged'; }
        return null;
    }

    /** Silence a finding on this path? */
    public static function silent(string $path): bool
    {
        return self::covers($path) !== null;
    }

    /** A JetBackup package file that no longer matches its package: reported, never moved. */
    public static function modified(string $path): bool
    {
        $p = self::norm($path);
        $pkg = $p === '' ? '' : self::package($p);
        return $pkg !== '' && self::changed($p, $pkg);
    }

    /**
     * Never moved or deleted, not even by hand: real JetBackup, and a JetBackup
     * package file that was changed (reported, left for a human).
     */
    public static function keep(string $path): ?string
    {
        $why = self::covers($path);
        if ($why === null && self::modified($path)) {
            $why = 'a file of JetBackup\'s package that no longer matches the package; reported, never moved';
        }
        return $why === null ? null : 'JetBackup is the backup engine and is trusted: ' . $why . ': ' . $path;
    }

    /** Root, running a binary a JetBackup package owns and that verifies unchanged. */
    public static function trustedProcess(int $uid, string $exe): bool
    {
        if ($uid !== 0 || substr($exe, -10) === ' (deleted)') { return false; }
        $e = self::norm($exe);
        if ($e === '') { return false; }
        $pkg = self::package($e);
        if ($pkg === '' && isset(self::$unknown[$e]) && strpos($e, self::JETAPPS) === 0) {
            // SERV-205: the package database could not answer (prod, 20-24 Dec:
            // DB_RUNRECOVERY). Unknown is not "owned by nobody": JetBackup's own
            // binary in its own tree is not flagged for it.
            Logger::warn('JetBackup process ' . $e . ': the package check failed (package database), not flagged; vendor check not possible');
            return true;
        }
        return $pkg !== '' && !self::changed($e, $pkg);
    }

    /** Could the owner of this path not be read (package database failing)? */
    public static function ownerUnknown(string $path): bool
    {
        $p = self::norm($path);
        if ($p === '') { return false; }
        self::package($p);
        return isset(self::$unknown[$p]);
    }

    /**
     * Does any installed package own this file? true, false, or null when
     * rpm and dpkg cannot say (missing, failing or slow). SERV-205.
     */
    public static function packaged(string $path): ?bool
    {
        $p = self::norm($path);
        if ($p === '') { return false; }
        [$rc, $out] = self::run(['rpm', '-qf', '--qf', '%{NAME}\n', $p], self::QUICK, true);
        if ($rc !== 127) { return self::rpmOwned($rc, $out); }
        [$rc, $out] = self::run(['dpkg', '-S', $p], self::QUICK);
        if ($rc === 0) { return trim($out) !== ''; }
        return $rc === 1 ? false : null;
    }

    /**
     * rpm -qf, its errors included: owned, not owned, or null for a database
     * that failed. A broken database (prod, 20-24 Dec: BDB DB_RUNRECOVERY)
     * makes rpm print "is not owned by any package" for every file, exit 1:
     * only its "error:" lines tell the two apart.
     */
    private static function rpmOwned(int $rc, string $out): ?bool
    {
        if (preg_match('/^error:|\brpmdb\b|\bBDB\d|cannot open .*(?:database|index)/mi', $out)) { return null; }
        if ($rc === 0) { return trim($out) !== ''; }
        if ($rc === 1) { return false; }                // "is not owned by any package"
        return null;
    }

    /**
     * A systemd service's MainPID and unit file: one systemctl call per unit,
     * cached for the run, at most UNITS_MAX. Null when systemd cannot say.
     * @return ?array{pid:int,unit:string}
     */
    public static function service(string $unit): ?array
    {
        if (!preg_match('/^[A-Za-z0-9@_.:-]{1,120}\.service$/D', $unit)) { return null; }
        if (array_key_exists($unit, self::$units)) { return self::$units[$unit]; }
        if (count(self::$units) >= self::UNITS_MAX) { return null; }
        [$rc, $out] = self::run(['systemctl', 'show', '-p', 'MainPID', '-p', 'FragmentPath', $unit], self::QUICK);
        $r = null;
        if ($rc === 0 && preg_match('/^MainPID=(\d+)$/m', $out, $a) && preg_match('/^FragmentPath=(.*)$/m', $out, $b)) {
            $r = ['pid' => (int) $a[1], 'unit' => trim($b[1])];
        }
        return self::$units[$unit] = $r;
    }

    /**
     * No cron line is trusted for what it names (Shakaal 62: a root line
     * running "/usr/local/jetapps/usr/bin/php -r <decoded payload>"
     * hid behind it). Kept, always false, so nothing that asks gets a yes.
     */
    public static function trustedCronLine(string $line, string $user): bool
    {
        return false;
    }

    /** rpm -V / dpkg -V output: files whose digest (third flag, "5") differs. */
    public static function parseVerify(string $out): array
    {
        $changed = [];
        foreach (preg_split('/\R/', $out) ?: [] as $l) {
            if (preg_match('#^([SM5DLUGTPV.?]{8,9})\s+(?:[cdglr]\s+)?(/.*)$#', rtrim($l), $m) && $m[1][2] === '5') {
                $changed[self::norm($m[2])] = true;
            }
        }
        return $changed;
    }

    /** Folders read from JetBackup (cached a day), each one checked by acceptable(). */
    public static function dirs(): array
    {
        if (self::$dirsOverride !== null) { return self::$dirsOverride; }
        if (self::$dirs !== null) { return self::$dirs; }
        self::$dirs = [];
        try {
            $raw = json_decode((string) Database::setting(self::CACHE_KEY, ''), true);
            $have = is_array($raw) && is_array($raw['dirs'] ?? null) ? $raw['dirs'] : [];
            if ((int) ($raw['ts'] ?? 0) > time() - self::REFRESH) {
                return self::$dirs = array_values(array_filter($have, 'is_string'));
            }
            [$rc1, $d] = self::run(['jetbackup5api', '-F', 'listDestinations', '-O', 'json']);
            [$rc2, $s] = self::run(['jetbackup5api', '-F', 'getSettingsGeneral', '-O', 'json']);
            if ($rc1 === 127 && $rc2 === 127) {         // no JetBackup 5: nothing to trust by folder
                Database::setSetting(self::CACHE_KEY, (string) json_encode(['ts' => time(), 'dirs' => []]));
                return self::$dirs;
            }
            if ($rc1 !== 0 && $rc2 !== 0) { return self::$dirs = $have; }   // could not ask: keep what was known
            $got = array_values(array_filter(array_unique(array_merge(
                $rc1 === 0 ? self::parseDestinations($d) : [], $rc2 === 0 ? self::parseSettings($s) : [])),
                [self::class, 'acceptable']));
            $got = array_slice($got, 0, self::DIRS_MAX);
            Database::setSetting(self::CACHE_KEY, (string) json_encode(['ts' => time(), 'dirs' => $got]));
            return self::$dirs = $got;
        } catch (\Throwable $e) {
            return self::$dirs;
        }
    }

    /**
     * listDestinations: options.path of each destination of type Local, read
     * from the destinations list only. A remote destination's path or any
     * other key is never taken.
     * @return string[]
     */
    public static function parseDestinations(string $raw): array
    {
        $j = json_decode($raw, true);
        $list = is_array($j) ? ($j['data']['destinations'] ?? $j['destinations'] ?? null) : null;
        if (!is_array($list)) { return []; }
        $out = [];
        foreach (array_slice($list, 0, self::DIRS_MAX) as $d) {
            if (is_array($d) && is_string($d['type'] ?? null) && strcasecmp($d['type'], 'local') === 0
                && is_string($d['options']['path'] ?? null)) {
                $out[] = self::norm($d['options']['path']);
            }
        }
        return array_values(array_unique(array_filter($out, function ($p) { return $p !== ''; })));
    }

    /** Both readers on one answer; each takes only its own keys. @return string[] */
    public static function parseApi(string $raw): array
    {
        return array_values(array_unique(array_merge(self::parseDestinations($raw), self::parseSettings($raw))));
    }

    /**
     * getSettingsGeneral: workspace_path and downloads_path, at the top of its
     * data only.
     * @return string[]
     */
    public static function parseSettings(string $raw): array
    {
        $j = json_decode($raw, true);
        $data = is_array($j) ? ($j['data'] ?? $j) : null;
        if (!is_array($data)) { return []; }
        $out = [];
        foreach (['workspace_path', 'downloads_path'] as $k) {
            if (is_string($data[$k] ?? null)) { $out[] = self::norm($data[$k]); }
        }
        return array_values(array_unique(array_filter($out, function ($p) { return $p !== ''; })));
    }

    /**
     * A folder from JetBackup is trusted only where no account can write: root
     * owns it and every folder above it, none is world-writable, and it is not
     * a top-level folder, a home root, a temp folder or a system folder.
     */
    public static function acceptable(string $dir): bool
    {
        $d = self::norm($dir);
        if ($d === '' || $d === '/') { return false; }
        if (preg_match('#^/(?:bin|boot|dev|etc|lib|lib64|opt|proc|root|run|sbin|srv|sys|tmp|usr|var|mnt|media|home\d*)$#', $d)) { return false; }
        if (preg_match('#^/(?:tmp|var/tmp|dev|run|proc|sys|etc|usr/local/cpanel)(?:/|$)#', $d)) { return false; }
        if (!is_dir($d)) { return false; }
        for ($p = $d; $p !== '/' && $p !== '' && $p !== '.'; $p = dirname($p)) {
            $o = @fileowner($p); $m = @fileperms($p);
            if ($o !== 0 || $m === false || ($m & 0002)) { return false; }
        }
        return true;
    }

    /** Tests only. */
    public static function reset(): void
    {
        self::$pkgChanged = []; self::$owner = []; self::$dirs = null; self::$unknown = []; self::$units = [];
        self::$runner = null; self::$dirsOverride = null;
    }

    /** The JetBackup package that owns $p ('' none, or not a JetBackup package). rpm, else dpkg. */
    private static function package(string $p): string
    {
        if (preg_match(self::NEVER_PACKAGED, $p)) { return ''; }
        if (array_key_exists($p, self::$owner)) { return self::$owner[$p]; }
        $pkg = '';
        [$rc, $out] = self::run(['rpm', '-qf', '--qf', '%{NAME}\n', $p], self::RUN_TIMEOUT, true);
        if ($rc !== 127 && self::rpmOwned($rc, $out) === null) { self::$unknown[$p] = true; $rc = -1; }
        if ($rc === 0) {
            foreach (preg_split('/\R/', trim($out)) ?: [] as $n) {
                if (preg_match(self::PACKAGE, trim($n))) { $pkg = trim($n); break; }
            }
        } elseif ($rc === 127) {
            [$rc, $out] = self::run(['dpkg', '-S', $p]);
            if ($rc !== 0 && $rc !== 1) { self::$unknown[$p] = true; }
            if ($rc === 0 && preg_match('/^([^:]+):\s/', $out, $m)) {
                foreach (preg_split('/,\s*/', $m[1]) ?: [] as $n) {
                    $n = trim(explode(':', $n)[0]);
                    if (preg_match(self::PACKAGE, $n)) { $pkg = 'deb:' . $n; break; }
                }
            }
        }
        if (count(self::$owner) > 5000) { self::$owner = []; self::$unknown = []; }
        return self::$owner[$p] = $pkg;
    }

    private static function changed(string $p, string $pkg): bool
    {
        if (!isset(self::$pkgChanged[$pkg])) {
            [, $out] = strpos($pkg, 'deb:') === 0 ? self::run(['dpkg', '-V', substr($pkg, 4)]) : self::run(['rpm', '-V', $pkg]);
            self::$pkgChanged[$pkg] = self::parseVerify($out);
        }
        return isset(self::$pkgChanged[$pkg][$p]);
    }

    private static function pkgName(string $pkg): string
    {
        return strpos($pkg, 'deb:') === 0 ? substr($pkg, 4) : $pkg;
    }

    private static function under(string $p, string $root): bool
    {
        $root = rtrim($root, '/');
        return $root !== '' && ($p === $root || strpos($p, $root . '/') === 0);
    }

    /** Absolute, "/" separated, with "." / ".." / "//" folded. '' for a relative path. */
    private static function norm(string $p): string
    {
        $p = str_replace('\\', '/', $p);
        if ($p === '' || $p[0] !== '/') { return ''; }
        $out = [];
        foreach (explode('/', $p) as $s) {
            if ($s === '' || $s === '.') { continue; }
            if ($s === '..') { array_pop($out); continue; }
            $out[] = $s;
        }
        return '/' . implode('/', $out);
    }

    /** @return array{0:int,1:string} exit code (127: not installed) and stdout. */
    private static function run(array $argv, int $timeout = self::RUN_TIMEOUT, bool $errors = false): array
    {
        if (self::$runner !== null) { return (self::$runner)($argv); }
        if (DIRECTORY_SEPARATOR === '\\' || !function_exists('exec')) { return [127, '']; }
        $cmd = 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin timeout ' . $timeout . ' '
             . implode(' ', array_map('escapeshellarg', $argv)) . ($errors ? ' 2>&1' : ' 2>/dev/null');
        $o = []; $rc = 0;
        @exec($cmd, $o, $rc);
        return [(int) $rc, implode("\n", $o)];
    }
}
