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
require_once __DIR__ . '/NetworkGuard.php';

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

    /*
     * SERV-211: JetBackup's files as they were when the package database last
     * answered, by hash. While rpm cannot say who owns a file (prod's rpmdb has
     * failed since 20 Dec), any root binary under /usr/local/jetapps/ was
     * trusted, so it was a place to hide. Now it is trusted only if it matches
     * this list; with no list yet, it is trusted as before, with a warning.
     */
    public const KNOWN_HEADER   = '# serverscrub jetbackup known-good v1';
    public const KNOWN_MAX      = 20000;          // files recorded
    public const KNOWN_FILE_MAX = 268435456;      // 256 MB: a larger file is not hashed
    public const KNOWN_BYTES    = 2147483648;     // 2 GB hashed per recording
    /** Tests only: where the list is, and JetBackup's tree. */
    public static ?string $knownFile = null;
    public static ?string $jetappsRoot = null;
    /** @var array{at:int,complete:bool,sha:array<string,string>}|null */
    private static ?array $known = null;
    private static string $knownStamp = '';
    /** @var array<string,string> "path|size|mtime|ino" => sha256 */
    private static array $exeSha = [];
    /** JetBackup's own tree: where its daemon runs from. */
    public const JETAPPS = '/usr/local/jetapps/';
    /** Seconds a systemctl or package query may take for the vendor check (SERV-205). */
    public const QUICK = 2;
    /** Units looked up per run, at most. */
    public const UNITS_MAX = 50;
    /** Vendor trees a packaged service may run from (SERV-205). */
    public const VENDOR_EXE = '#^(?:/usr/local/jetapps/|/usr/local/cpanel/|/usr/local/csf/|/usr/sbin/(?:lfd|csf)$|/usr/bin/imunify[^/]*$|/opt/imunify[^/]*/|/usr/local/softaculous/)#';
    /** @var string[]|null */
    private static ?array $addresses = null;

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
        if ($pkg === '' && isset(self::$unknown[$e]) && strpos($e, self::$jetappsRoot ?? self::JETAPPS) === 0) {
            // SERV-205: the package database could not answer (prod, 20-24 Dec:
            // DB_RUNRECOVERY). Unknown is not "owned by nobody". SERV-211: the
            // binary must then match JetBackup's files as last recorded.
            $k = self::knownMatch($e);
            if ($k === true) { return true; }
            if ($k === false) {
                Logger::warn('JetBackup process ' . $e . ': the package check failed and the file does not match JetBackup\'s recorded files; not trusted');
                return false;
            }
            Logger::warn('JetBackup process ' . $e . ': the package check failed (package database) and no record of JetBackup\'s files exists yet; not flagged');
            return true;
        }
        return $pkg !== '' && !self::changed($e, $pkg);
    }

    /**
     * Does $path match JetBackup's recorded files? true: same hash; false: a
     * different hash, or absent from a complete list; null: no list, or an
     * incomplete one without it (cannot tell).
     */
    public static function knownMatch(string $path): ?bool
    {
        $p = self::norm($path);
        $k = self::knownList();
        if ($p === '' || $k === null) { return null; }
        if (!isset($k['sha'][$p])) { return $k['complete'] ? false : null; }
        $sha = self::fileSha($p);
        return $sha !== '' && hash_equals($k['sha'][$p], $sha);
    }

    /**
     * Record JetBackup's package files, while the package database answers:
     * every regular file of a jet* package under /usr/local/jetapps/ that
     * verifies unchanged. A failing database leaves the last list in place.
     * Bounded: KNOWN_MAX files, KNOWN_FILE_MAX each, KNOWN_BYTES in all.
     *
     * @return array{ok:bool,why:string,files:int,complete:bool}
     */
    public static function recordKnown(): array
    {
        $no = function (string $why): array { return ['ok' => false, 'why' => $why, 'files' => 0, 'complete' => false]; };
        [$rc, $out] = self::run(['rpm', '-qa', '--qf', '%{NAME}\n'], self::RUN_TIMEOUT, true);
        $deb = false;
        if ($rc === 127) {
            [$rc, $out] = self::run(['dpkg-query', '-W', '-f', '${Package}\n']);
            $deb = true;
            if ($rc === 127) { return $no('no package manager'); }
        }
        if ($rc !== 0 || (!$deb && preg_match('/^error:|\brpmdb\b|\bBDB\d|cannot open .*(?:database|index)/mi', $out))) {
            return $no('the package database did not answer; the last record is kept');
        }
        $pkgs = [];
        foreach (preg_split('/\R/', trim($out)) ?: [] as $n) {
            $n = trim($n);
            if ($n !== '' && preg_match(self::PACKAGE, $n)) { $pkgs[$n] = true; }
        }
        if (!$pkgs) { return $no('no JetBackup package installed'); }
        $sha = []; $bytes = 0; $complete = true;
        foreach (array_slice(array_keys($pkgs), 0, 20) as $n) {
            $pkg = $deb ? 'deb:' . $n : $n;
            [$lrc, $list] = $deb ? self::run(['dpkg', '-L', $n]) : self::run(['rpm', '-ql', $n]);
            if ($lrc !== 0) { return $no('the file list of ' . $n . ' could not be read; the last record is kept'); }
            foreach (preg_split('/\R/', trim($list)) ?: [] as $f) {
                $f = self::norm(trim($f));
                if ($f === '' || strpos($f, self::$jetappsRoot ?? self::JETAPPS) !== 0 || isset($sha[$f])) { continue; }
                $st = @lstat($f);
                if (!is_array($st) || ($st['mode'] & 0170000) !== 0100000) { continue; }
                if (self::changed($f, $pkg)) { continue; }                 // not as packaged: never recorded
                if (count($sha) >= self::KNOWN_MAX || $st['size'] > self::KNOWN_FILE_MAX
                    || $bytes + $st['size'] > self::KNOWN_BYTES) { $complete = false; continue; }
                $h = (string) @hash_file('sha256', $f);
                if ($h === '') { $complete = false; continue; }
                $sha[$f] = $h; $bytes += (int) $st['size'];
            }
        }
        if (count($pkgs) > 20) { $complete = false; }
        $lines = [self::KNOWN_HEADER . ' complete=' . ($complete ? 1 : 0) . ' at=' . time()];
        foreach ($sha as $f => $h) { $lines[] = $h . '  ' . $f; }
        $file = self::knownPath();
        $tmp = $file . '.tmp' . getmypid();
        $old = umask(077);
        $okw = @file_put_contents($tmp, implode("\n", $lines) . "\n") !== false && @chmod($tmp, 0600) && @rename($tmp, $file);
        umask($old);
        if (!$okw) { @unlink($tmp); return $no('could not write ' . $file); }
        self::$known = null; self::$knownStamp = '';
        return ['ok' => true, 'why' => '', 'files' => count($sha), 'complete' => $complete];
    }

    private static function knownPath(): string
    {
        return self::$knownFile ?? (dirname(defined('SG_DB') ? SG_DB : '/usr/local/serverscrub/database/x') . '/jetbackup-known.sha256');
    }

    /** The recorded list, re-read when the file changes; null when there is none or it is not ours. */
    private static function knownList(): ?array
    {
        $f = self::knownPath();
        clearstatcache(true, $f);
        $st = @stat($f);
        if (!is_array($st)) { self::$known = null; self::$knownStamp = ''; return null; }
        // Written by root, readable by root only: a list anybody else could edit proves nothing.
        if (DIRECTORY_SEPARATOR === '/' && ((int) $st['uid'] !== 0 || ($st['mode'] & 0022) !== 0)) { return null; }
        $stamp = $st['size'] . '|' . $st['mtime'] . '|' . $st['ino'];
        if (self::$known !== null && $stamp === self::$knownStamp) { return self::$known; }
        $txt = (string) @file_get_contents($f, false, null, 0, 16777216);
        $lines = preg_split('/\R/', $txt) ?: [];
        if (strpos((string) ($lines[0] ?? ''), self::KNOWN_HEADER) !== 0) { return null; }
        $k = ['complete' => strpos($lines[0], ' complete=1') !== false, 'sha' => []];
        foreach (array_slice($lines, 1, self::KNOWN_MAX) as $l) {
            if (preg_match('#^([0-9a-f]{64})  (/.+)$#', $l, $m)) { $k['sha'][$m[2]] = $m[1]; }
        }
        self::$known = $k; self::$knownStamp = $stamp;
        return $k;
    }

    private static function fileSha(string $p): string
    {
        $st = @stat($p);
        if (!is_array($st) || $st['size'] > self::KNOWN_FILE_MAX) { return ''; }
        $key = $p . '|' . $st['size'] . '|' . $st['mtime'] . '|' . $st['ino'];
        if (!isset(self::$exeSha[$key])) {
            if (count(self::$exeSha) > 2000) { self::$exeSha = []; }
            self::$exeSha[$key] = (string) @hash_file('sha256', $p);
        }
        return self::$exeSha[$key];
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

    /** Setting: {"ts":..,"api":[ip..],"seen":{ip:last}}. */
    public const ADDR_KEY = 'trusted_jetbackup_addresses';
    public const ADDR_KEEP = 2592000;
    public const ADDR_MAX  = 500;
    /** DEVELOPMENT ONLY: another /proc and JetBackup root; host => ips. */
    public static string $sysRoot = '';
    public static $resolver = null;

    /**
     * Addresses JetBackup on this server works with, found without anybody
     * listing them (SERV-183): the hosts of its remote destinations, asked of
     * JetBackup once a day, and every address a JetBackup process (or a
     * program it started: ssh, rsync) is connected to now, kept 30 days.
     * No detector may block them.
     *
     * A process counts when root runs it from /usr/local/jetapps, a root-owned
     * folder no account can write to. The result only ever prevents a block.
     * @return string[]
     */
    public static function serviceAddresses(): array
    {
        if (self::$addresses !== null) { return self::$addresses; }
        self::$addresses = [];
        if (!is_dir(self::$sysRoot . '/usr/local/jetapps')) { return []; }
        try {
            $raw = json_decode((string) Database::setting(self::ADDR_KEY, ''), true);
            $c = ['ts' => (int) ($raw['ts'] ?? 0), 'api' => (array) ($raw['api'] ?? []), 'seen' => (array) ($raw['seen'] ?? [])];
            $was = $c; $now = time();
            if ($c['ts'] <= $now - self::REFRESH) {
                [$rc, $d] = self::run(['jetbackup5api', '-F', 'listDestinations', '-O', 'json']);
                if ($rc === 0) {
                    $ips = [];
                    foreach (self::parseHosts($d) as $h) {
                        if (filter_var($h, FILTER_VALIDATE_IP) !== false) { $ips[] = $h; continue; }
                        foreach (self::$resolver !== null ? (self::$resolver)($h) : (@gethostbynamel($h) ?: []) as $ip) { $ips[] = $ip; }
                    }
                    // A failed lookup keeps the last answer rather than emptying it.
                    if ($ips !== [] || self::parseHosts($d) === []) { $c['api'] = array_values(array_unique($ips)); }
                }
                $c['ts'] = $now;
            }
            foreach (self::peers() as $ip) {
                if ((int) ($c['seen'][$ip] ?? 0) < $now - 3600) { $c['seen'][$ip] = $now; }
            }
            $c['seen'] = array_filter($c['seen'], function ($t) use ($now) { return (int) $t > $now - self::ADDR_KEEP; });
            arsort($c['seen']);
            $c['seen'] = array_slice($c['seen'], 0, self::ADDR_MAX, true);
            if ($c != $was) { Database::setSetting(self::ADDR_KEY, (string) json_encode($c)); }
            self::$addresses = array_values(array_unique(array_merge(
                array_map('strval', $c['api']), array_map('strval', array_keys($c['seen'])))));
        } catch (\Throwable $e) { /* what was found so far */ }
        return self::$addresses;
    }

    /** Hosts named in the options of JetBackup's destinations that are not local. @return string[] */
    public static function parseHosts(string $raw): array
    {
        $j = json_decode($raw, true);
        $list = is_array($j) ? ($j['data']['destinations'] ?? $j['destinations'] ?? null) : null;
        $out = [];
        foreach (is_array($list) ? array_slice($list, 0, self::DIRS_MAX) : [] as $d) {
            if (!is_array($d) || strcasecmp((string) ($d['type'] ?? ''), 'local') === 0 || !is_array($d['options'] ?? null)) { continue; }
            foreach ($d['options'] as $k => $v) {
                if (!is_string($v) || !preg_match('/host|server|endpoint|address/i', (string) $k)) { continue; }
                $h = preg_match('#^[a-z][a-z0-9+.-]*://([^/:]+)#i', $v, $m) ? $m[1] : (string) preg_replace('/:\d+$/', '', trim($v));
                if (filter_var($h, FILTER_VALIDATE_IP) !== false || preg_match('/^(?=.*[a-z])[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i', $h)) { $out[] = $h; }
            }
        }
        return array_values(array_unique($out));
    }

    /** Remote addresses of the sockets JetBackup's processes hold now. @return string[] */
    private static function peers(): array
    {
        $proc = self::$sysRoot . '/proc';
        $parent = []; $jet = [];
        foreach (array_slice(array_filter((array) @scandir($proc), 'ctype_digit'), 0, 20000) as $pid) {
            $st = (string) @file_get_contents("$proc/$pid/stat", false, null, 0, 512);
            if (!preg_match('/^\d+ \(.*\) \S (\d+)/s', $st, $m)) { continue; }
            $parent[$pid] = $m[1];
            $exe = self::$sysRoot === '' ? (string) @readlink("$proc/$pid/exe") : trim((string) @file_get_contents("$proc/$pid/exe"));
            if (strpos($exe, '/usr/local/jetapps/') === 0 && (self::$sysRoot !== '' || @fileowner("$proc/$pid") === 0)) { $jet[$pid] = true; }
        }
        if ($jet === []) { return []; }
        $ino = [];
        foreach ($parent as $pid => $_) {
            for ($p = $pid, $i = 0; $i < 8 && isset($parent[$p]) && !isset($jet[$p]); $i++) { $p = $parent[$p]; }
            if (!isset($jet[$p])) { continue; }
            foreach (array_slice((array) @scandir("$proc/$pid/fd"), 0, 4096) as $fd) {
                $l = self::$sysRoot === '' ? (string) @readlink("$proc/$pid/fd/$fd") : (string) @file_get_contents("$proc/$pid/fd/$fd");
                if (preg_match('/^socket:\[(\d+)\]/', $l, $m)) { $ino[$m[1]] = true; }
            }
        }
        $out = [];
        foreach (['tcp', 'tcp6'] as $f) {
            foreach (NetworkGuard::procNet($f, $proc . '/net/' . $f) as $r) {
                if (!isset($ino[$r['inode'] ?? ''])) { continue; }
                $ip = $r['remote_ip'];
                if (stripos($ip, '::ffff:') === 0 && strpos($ip, '.') !== false) { $ip = substr($ip, 7); }
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) { $out[$ip] = true; }
            }
        }
        return array_map('strval', array_keys($out));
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
        self::$knownFile = null; self::$jetappsRoot = null; self::$known = null; self::$knownStamp = ''; self::$exeSha = [];
        self::$addresses = null; self::$sysRoot = ''; self::$resolver = null;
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
