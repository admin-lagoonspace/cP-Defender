<?php
/**
 * ServerScrub -- a ClamAV daemon of our own, for the length of a scan (SERV-62).
 *
 * WHY
 * ---
 * 4.40.1 made scans fast by handing files to the server's clamd. On cPanel
 * that clamd belongs to the mail system and is set up for mail. One production
 * host had `PhishingSignatures no`, so the scanner correctly refused it -- it
 * would have missed phishing pages clamscan finds -- and stayed on clamscan at
 * about 4,000 files an hour. Asking the operator to edit the mail system's
 * config is not an answer, and a shared daemon can never be held to our CPU
 * limit without holding mail to it too.
 *
 * So the scanner starts its own, with clamscan's settings, under a kernel CPU
 * quota, and it goes away when the last scan does.
 *
 * WHAT KEEPS IT AWAY FROM THE MAIL SYSTEM
 * ---------------------------------------
 *   - It has its own unit, config, socket, PID file and log.
 *   - It is stopped ONLY by unit name, through systemd. Nothing in here sends
 *     a signal to a pid or matches a process by name.
 *   - It runs from a private copy of the clamd binary under another name, so
 *     its comm, command line and /proc/<pid>/exe all say serverscrub-av. A
 *     service check or restart that looks for "clamd" by any of the three
 *     finds the mail daemon or nothing.
 *
 * WHAT STOPS IT
 * -------------
 * A lease: every worker using the daemon holds a shared flock. The supervisor
 * in the unit (backend/daemon/scan-av.sh) stops the daemon once nobody holds
 * it. The kernel releases a flock when a process dies, so kill -9 of a worker
 * is the same as a tidy finish. reapIdle() is the second line, for a
 * supervisor that is itself stuck.
 *
 * Everything here fails towards "not used, and here is why". The caller then
 * takes the next engine.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

class OwnClamd
{
    public const UNIT = 'serverscrub-scanav.service';
    /** Process name. Must not contain "clamd": see the header. 15 characters at most. */
    public const PROC_NAME = 'serverscrub-av';
    /** RuntimeDirectory= of the unit: systemd makes it 0700 and removes it on stop. */
    private const RUN_NAME = 'serverscrub-scanav';

    /** Free memory needed before one is started, in kB: 3 GB. */
    public const MIN_AVAILABLE_KB = 3145728;
    /** The daemon's kernel memory limit: 2.5 GB. An overrun kills it, not a customer. */
    public const MEMORY_MAX = 2684354560;
    /** From the first attempt to PONG. At a low quota, loading takes minutes. */
    public const START_SECONDS = 600;
    private const PING_SECONDS = 5;
    /** systemctl may be slow on a loaded host. It may not hold up the heartbeat. */
    private const STATE_SECONDS = 10;

    /**
     * Options the config cannot do without. If the clamd binary does not know
     * one of them we cannot say what it would scan, so it is not used.
     */
    private const REQUIRED = ['LocalSocketMode', 'MaxFileSize', 'MaxScanSize',
                              'PhishingSignatures', 'PhishingScanURLs', 'ScanArchive'];

    /** The shared flock this process holds while it uses the daemon. @var resource|null */
    private static $lease = null;

    /* Where things are. Replaced only by tests. */
    private static $procDir   = '/proc';
    private static $cgroupDir = '/sys/fs/cgroup';
    private static $runBase   = '/run';
    private static $binDirs   = ['/usr/bin/', '/bin/', '/usr/sbin/', '/sbin/'];
    /** How long a unit that has not ended may be without its runtime directory. */
    private static $runDirGrace = 60;

    /** DEVELOPMENT ONLY: point the kernel's view somewhere else. */
    public static function setRoots(string $proc, string $cgroup, string $run): void
    {
        self::$procDir = $proc; self::$cgroupDir = $cgroup; self::$runBase = $run;
    }

    public static function runDir(): string { return self::$runBase . '/' . self::RUN_NAME; }
    public static function socket(): string { return self::runDir() . '/av.sock'; }

    /**
     * Config, binary copy, lease and temp files.
     *
     * Beside the database, which is 0700 root, and NOT under SG_TMP: that can
     * be /tmp/serverscrub, where any account could have created the directory
     * first, and root executes a file from here.
     */
    public static function workDir(): string { return dirname(SG_DB) . '/scan-av'; }

    /* ══ Using it ═══════════════════════════════════════════════════════════ */

    /**
     * Join the running daemon, or start one when $mayStart.
     *
     * $tick is called about once a second while waiting. It returns false to
     * give up -- the scan was cancelled -- and is where the caller keeps the
     * job's heartbeat going: the stall watchdog would otherwise see ten silent
     * minutes.
     *
     * @return array{ok:bool,conf:?string,socket:?string,pct:?int,reason:string}
     */
    public static function acquire(string $clamscan, bool $mayStart, string $notStarting, callable $tick): array
    {
        $no = function (string $why): array {
            self::release();
            return ['ok' => false, 'conf' => null, 'socket' => null, 'pct' => null, 'reason' => $why];
        };
        if (Database::setting('scan_own_clamd', '1') !== '1') {
            return $no('switched off (scan_own_clamd)');
        }
        $why = self::hostProblem();
        if ($why !== null) { return $no($why); }
        $bin = self::clamdBin($clamscan);
        if ($bin === null) { return $no('no clamd binary found'); }

        // Nothing running and not allowed to start: leave no trace of asking.
        if (!$mayStart && !file_exists(self::socket())) { return $no($notStarting); }

        $work = self::workDir();
        if (!self::privateDir($work) || !self::privateDir($work . '/tmp')) {
            return $no('cannot use ' . $work . ' (it must be a directory only root can write)');
        }
        $deadline = time() + self::START_SECONDS;
        $conf     = self::configText($bin, self::databaseDir($clamscan));
        if ($conf === null) { return $no('cannot tell which options ' . $bin . ' supports'); }
        $stamp = sha1(implode('|', [realpath($bin) ?: $bin, (string) @filemtime($bin),
                                    (string) @filesize($bin), $conf]));
        $pct   = self::wantedPct();

        if (!self::takeLease($deadline, $tick)) { return $no('the previous one was still stopping'); }

        $joined = self::join($stamp, $pct, $mayStart);
        if ($joined !== null) { return $joined['ok'] ? $joined : $no($joined['reason']); }
        if (!$mayStart) { return $no($notStarting); }

        // One starter at a time, or two jobs would each load a database.
        $lock = @fopen($work . '/start.lock', 'ce');
        if ($lock === false) { return $no('cannot open the start lock'); }
        while (!flock($lock, LOCK_EX | LOCK_NB)) {
            if (time() >= $deadline) { return $no('another scan was still starting one'); }
            if (!$tick()) { return $no('the scan was stopped while waiting'); }
            sleep(1);
        }
        try {
            $joined = self::join($stamp, $pct, true);
            if ($joined !== null) { return $joined['ok'] ? $joined : $no($joined['reason']); }

            // Whatever is left over goes first, so its memory counts as free.
            self::stopUnit();
            $why = self::memoryProblem()
                ?? self::start($bin, $clamscan, $conf, $stamp, $pct, $deadline, $tick);
            if ($why !== null) {
                self::stopUnit();
                return $no($why);
            }
            return self::ready($pct);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Done with it. The supervisor stops the daemon once nobody else holds a lease. */
    public static function release(): void
    {
        if (self::$lease !== null) {
            @flock(self::$lease, LOCK_UN);
            @fclose(self::$lease);
            self::$lease = null;
        }
    }

    /**
     * A batch failed on it. Stopped if it no longer answers; if it does, the
     * fault was with the batch, and another job may be using it happily.
     */
    public static function failed(): void
    {
        if (is_dir(self::runDir())
            && self::talk(self::socket(), 'PING', self::PING_SECONDS) !== 'PONG') { self::stopUnit(); }
        self::release();
    }

    /**
     * Stop a daemon no scan holds a lease on. Cheap when there is none: one
     * stat. Safe at any moment, because a starter takes its lease before it
     * starts anything. Returns true when one was stopped.
     */
    public static function reapIdle(): bool
    {
        if (self::$lease !== null || !is_dir(self::runDir())) { return false; }
        $fh = @fopen(self::workDir() . '/lease', 'ce');
        if ($fh === false) { return false; }
        $idle = flock($fh, LOCK_EX | LOCK_NB);
        if ($idle) {
            Logger::info('Stopping the scan daemon: no scan is using it');
            self::stopUnit();
            flock($fh, LOCK_UN);
        }
        fclose($fh);
        return $idle;
    }

    /**
     * The CPU limit the running daemon is REALLY under, from the kernel.
     *
     * @return array{running:bool,known:bool,pct:?int,memory:?int}
     */
    public static function inForce(): array
    {
        $pid = (int) @file_get_contents(self::runDir() . '/av.pid');
        if ($pid <= 1 || !is_dir(self::$procDir . '/' . $pid)) {
            return ['running' => false, 'known' => false, 'pct' => null, 'memory' => null];
        }
        return ['running' => true] + self::cgroupLimits($pid);
    }

    /* ══ What it needs ══════════════════════════════════════════════════════ */

    /** Why this host cannot run one, or null. */
    private static function hostProblem(): ?string
    {
        if (DIRECTORY_SEPARATOR !== '/') { return 'not a Linux host'; }
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) { return 'not running as root'; }
        // sd_booted(3): this directory exists exactly when systemd is PID 1.
        if (!is_dir(self::$runBase . '/systemd/system')) { return 'no systemd, so no CPU quota or memory limit'; }
        foreach (['systemd-run', 'systemctl', 'flock', 'bash'] as $t) {
            if (self::tool($t) === null) { return $t . ' not found'; }
        }
        return null;
    }

    private static function tool(string $name): ?string
    {
        foreach (self::$binDirs as $d) {
            if (is_executable($d . $name)) { return $d . $name; }
        }
        return null;
    }

    /** The clamd that belongs to $clamscan first, so both are the same ClamAV. */
    public static function clamdBin(string $clamscan): ?string
    {
        $stored = (string) Database::setting('clamd_path', '');
        if ($stored !== '' && is_executable($stored)) { return $stored; }
        $base = dirname($clamscan, 2);
        foreach ([$base . '/sbin/clamd', $base . '/bin/clamd',
                  '/usr/local/cpanel/3rdparty/sbin/clamd', '/usr/local/cpanel/3rdparty/bin/clamd',
                  '/usr/sbin/clamd', '/usr/bin/clamd',
                  '/usr/local/sbin/clamd', '/usr/local/bin/clamd'] as $p) {
            if (is_executable($p)) { return $p; }
        }
        return null;
    }

    /** "2.1 GB free, needs 3 GB", or null when there is enough. Rounded DOWN. */
    public static function memoryProblem(): ?string
    {
        $need = (self::MIN_AVAILABLE_KB / 1048576) . ' GB';
        $raw  = (string) @file_get_contents(self::$procDir . '/meminfo');
        if (!preg_match('/^MemAvailable:\s+(\d+) kB/m', $raw, $m)) {
            return 'free memory could not be read, needs ' . $need;
        }
        if ((int) $m[1] >= self::MIN_AVAILABLE_KB) { return null; }
        return sprintf('%.1f GB free, needs %s', floor((int) $m[1] / 1048576 * 10) / 10, $need);
    }

    /** cpu_limit_percent as a quota, or null for no quota (cap off, or 100). */
    private static function wantedPct(): ?int
    {
        if (Database::setting('scan_cpu_hard_cap', '1') !== '1') { return null; }
        $pct = max(10, min(100, (int) (Database::setting('cpu_limit_percent') ?? 50)));
        return $pct >= 100 ? null : $pct;
    }

    /**
     * The daemon's config: what the product's clamscan command scans.
     *
     * Every switch that decides WHETHER something is scanned is written out,
     * because that is what differed on the host this was built for. The
     * numeric limits clamscan is not given either (recursion, files, embedded
     * PE, PCRE and the rest) are deliberately left out: both programs take
     * them from the same compiled table, start() refuses a daemon whose
     * version is not clamscan's, and numbers copied from one ClamAV version
     * would be wrong on the next.
     *
     * ClamAV refuses to start on an option it does not know, and the list
     * grew over the years (ScanOneNote is 1.x). The option names are string
     * constants in the binary, so the binary is asked. Null when it does not
     * answer for the ones that matter.
     */
    public static function configText(string $bin, ?string $dbDir): ?string
    {
        $raw = (string) @file_get_contents($bin, false, null, 0, 33554432);
        $has = function (string $opt) use ($raw): bool { return strpos($raw, $opt . "\0") !== false; };
        foreach (self::REQUIRED as $opt) { if (!$has($opt)) { return null; } }

        $want = [
            'Foreground' => 'yes',
            'LogFile' => self::logFile(), 'LogFileMaxSize' => '1M', 'LogTime' => 'yes',
            'PidFile' => self::runDir() . '/av.pid',
            'LocalSocket' => self::socket(), 'LocalSocketMode' => '600', 'FixStaleSocket' => 'yes',
            'TemporaryDirectory' => self::workDir() . '/tmp',
            'MaxThreads' => '4', 'ExitOnOOM' => 'yes',
            // New signatures are noticed within half an hour, and the old set is
            // dropped before the new one is loaded: two would not fit the limit.
            'SelfCheck' => '1800', 'ConcurrentDatabaseReload' => 'no',
            // --max-filesize=50M --max-scansize=200M, as scanBatch() passes.
            'MaxFileSize' => '50M', 'MaxScanSize' => '200M',
            'PhishingSignatures' => 'yes', 'PhishingScanURLs' => 'yes',
            'HeuristicAlerts' => 'yes', 'HeuristicScanPrecedence' => 'no',
            'Bytecode' => 'yes', 'OfficialDatabaseOnly' => 'no',
            'DetectPUA' => 'no', 'StructuredDataDetection' => 'no', 'ScanPartialMessages' => 'no',
        ];
        foreach (['Archive', 'PE', 'ELF', 'OLE2', 'PDF', 'SWF', 'XMLDOCS', 'HWP3', 'HTML',
                  'Mail', 'OneNote', 'Image', 'ImageFuzzyHash'] as $t) { $want['Scan' . $t] = 'yes'; }
        foreach (['BrokenExecutables', 'BrokenMedia', 'Encrypted', 'EncryptedArchive', 'EncryptedDoc',
                  'OLE2Macros', 'PhishingSSLMismatch', 'PhishingCloak', 'PartitionIntersection',
                  'ExceedsMax'] as $t) { $want['Alert' . $t] = 'no'; }

        $out = "# Written by ServerScrub for each start. Edits here are lost.\n"
             . "# This is the file scanner's own daemon, not the mail system's.\n";
        foreach ($want as $k => $v) { if ($has($k)) { $out .= "{$k} {$v}\n"; } }
        if ($dbDir !== null) { $out .= "DatabaseDirectory {$dbDir}\n"; }
        return $out;
    }

    private static function logFile(): string { return SG_LOGS . '/scan-av.log'; }

    /**
     * The signature directory clamscan uses, when it can be established.
     *
     * clamscan is run without --database, so it reads freshclam.conf's
     * DatabaseDirectory and then its compiled default; clamconf prints that
     * answer. Left out when it cannot say, and then the version check in
     * start() is what decides.
     */
    private static function databaseDir(string $clamscan): ?string
    {
        $cc = dirname($clamscan) . '/clamconf';
        if (!is_executable($cc)) { return null; }
        $out = [];
        @exec('timeout 20 ' . escapeshellarg($cc) . ' 2>/dev/null', $out);
        return preg_match('#^Database directory:\s*(/\S+)\s*$#m', implode("\n", $out), $m) && is_dir($m[1])
             ? rtrim($m[1], '/') : null;
    }

    /** 0700, root's, and not a symlink. Created when missing. */
    private static function privateDir(string $d): bool
    {
        if (is_link($d) || (!is_dir($d) && !@mkdir($d, 0700, true))) { return false; }
        clearstatcache(true, $d);
        return @fileowner($d) === 0 && @chmod($d, 0700);
    }

    /* ══ Lease and lifecycle ════════════════════════════════════════════════ */

    /**
     * Take the shared lease. Held exclusively only by a supervisor shutting
     * its daemon down, which takes seconds.
     *
     * 'e' is close-on-exec, and it matters: without it every client this
     * worker starts would hold the lease too, and one left behind by a killed
     * worker would keep the daemon alive.
     */
    private static function takeLease(int $deadline, callable $tick): bool
    {
        if (self::$lease !== null) { return true; }
        $fh = @fopen(self::workDir() . '/lease', 'ce');
        if ($fh === false) { return false; }
        $until = min($deadline, time() + 45);
        while (!flock($fh, LOCK_SH | LOCK_NB)) {
            if (time() >= $until || !$tick()) { fclose($fh); return false; }
            sleep(1);
        }
        self::$lease = $fh;
        return true;
    }

    /** Is this process the only one using the daemon? Keeps the lease either way. */
    private static function alone(): bool
    {
        if (self::$lease === null) { return false; }
        $alone = flock(self::$lease, LOCK_EX | LOCK_NB);
        // A failed conversion may have dropped the shared lock, so take it again.
        flock(self::$lease, LOCK_SH);
        return $alone;
    }

    /**
     * Use the daemon that is already running.
     *
     * Null: there is none worth keeping, so start one. ok=false: there is one
     * that cannot be used and must not be stopped, because another scan is on it.
     */
    private static function join(string $stamp, ?int $pct, bool $mayStart): ?array
    {
        $bad = function (string $why): ?array {
            return self::alone() ? null : ['ok' => false, 'reason' => 'the running one ' . $why . ' and is in use'];
        };
        clearstatcache();
        if (!file_exists(self::socket())) { return null; }
        $st = json_decode((string) @file_get_contents(self::runDir() . '/state.json'), true);
        // No state yet: the scan that started it has not finished checking it.
        if (!is_array($st)) { return null; }
        if (self::talk(self::socket(), 'PING', self::PING_SECONDS) !== 'PONG') { return $bad('does not answer'); }
        if (($st['stamp'] ?? '') !== $stamp) { return $bad('has other settings'); }
        $had = $st['pct'] ?? null;
        // A changed CPU limit applies at the next start. With nobody else on
        // it, that is now; otherwise the value in force is what is reported.
        if ($mayStart && $had !== $pct && self::alone()) { return null; }
        $f = self::inForce();
        if (!$f['known'] || $f['pct'] !== $had) { return $bad('is not under its CPU limit'); }
        return self::ready($had);
    }

    private static function ready(?int $pct): array
    {
        return ['ok' => true, 'conf' => self::workDir() . '/client.conf',
                'socket' => self::socket(), 'pct' => $pct, 'reason' => ''];
    }

    /** Start it and prove what it is running under. Null when ready, else why not. */
    private static function start(string $bin, string $clamscan, string $conf, string $stamp,
                                  ?int $pct, int $deadline, callable $tick): ?string
    {
        $work = self::workDir();
        $exe  = $work . '/' . self::PROC_NAME;

        @unlink($exe);
        if (!@copy($bin, $exe) || !@chmod($exe, 0700)) { return 'could not copy ' . $bin . ' to ' . $work; }
        // The client gets its own small file: it only needs the socket, and an
        // older clamdscan would refuse options it does not know.
        if (@file_put_contents($work . '/av.conf', $conf) === false
            || @file_put_contents($work . '/client.conf', 'LocalSocket ' . self::socket() . "\n") === false) {
            return 'could not write its config';
        }
        @file_put_contents(self::logFile(), '');

        $cmd = self::unitCommand($exe, $pct);
        $out = []; $rc = 0;
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) { return 'systemd would not start it: ' . substr(trim(implode(' ', $out)), 0, 160); }

        $noDirSince = null;
        while (true) {
            clearstatcache();
            if (file_exists(self::socket())
                && self::talk(self::socket(), 'PING', self::PING_SECONDS) === 'PONG') { break; }
            // systemd says whether it ended, not the runtime directory. systemd-run
            // returns once the process is forked, and that process makes the
            // directory: on a loaded host it was not there yet in 12 of 142 starts,
            // and a healthy daemon was stopped for it.
            if (self::unitEnded()) { return 'it exited while starting: ' . self::lastLogError(); }
            // Second line, for a systemctl that gives no answer.
            clearstatcache();
            if (is_dir(self::runDir())) {
                $noDirSince = null;
            } else {
                $noDirSince = $noDirSince ?? microtime(true);
                if (microtime(true) - $noDirSince >= self::$runDirGrace) {
                    return 'its runtime directory was missing for ' . self::$runDirGrace . ' s: ' . self::lastLogError();
                }
            }
            if (time() >= $deadline) { return 'no answer within ' . self::START_SECONDS . ' s of starting'; }
            if (!$tick()) { return 'the scan was stopped while it was loading'; }
            sleep(1);
        }

        $f = self::inForce();
        if (!$f['known']) { return 'its CPU limit could not be confirmed'; }
        if ($f['pct'] !== $pct) {
            return 'the kernel shows a CPU limit of ' . ($f['pct'] ?? 'no') . '%, not ' . ($pct ?? 'no') . '%';
        }
        if ($f['memory'] === null || $f['memory'] > self::MEMORY_MAX) { return 'its memory limit is not in force'; }

        // "ClamAV 1.4.7/28208/date": the program version and the signature
        // database version. Equal means both read the same signatures with the
        // same engine, whichever directory each thinks is the default.
        $v   = [];
        @exec('timeout 60 ' . escapeshellarg($clamscan) . ' --version 2>/dev/null', $v);
        $cs  = self::versionPair((string) ($v[0] ?? ''));
        $own = self::versionPair((string) self::talk(self::socket(), 'VERSION', self::PING_SECONDS));
        if ($cs === null || $own !== $cs) {
            return 'its version or signatures (' . ($own ?? 'unknown') . ') are not those of clamscan ('
                 . ($cs ?? 'unknown') . ')';
        }
        if (@file_put_contents(self::runDir() . '/state.json',
                               json_encode(['stamp' => $stamp, 'pct' => $pct])) === false) {
            return 'could not record its state';
        }
        return null;
    }

    /**
     * The systemd-run line. A SERVICE unit, not the scope clamscan gets: it
     * must outlive the process that started it when another scan is using it,
     * and die with everything in it when stopped.
     */
    private static function unitCommand(string $exe, ?int $pct): string
    {
        $work  = self::workDir();
        $props = [
            'MemoryMax=' . self::MEMORY_MAX, 'MemorySwapMax=0', 'CPUWeight=10', 'IOWeight=10',
            'Nice=' . (int) round(19 * (1.0 - ($pct ?? 100) / 100.0)),
            'IOSchedulingClass=idle', 'OOMScoreAdjust=500',
            'RuntimeDirectory=' . self::RUN_NAME, 'RuntimeDirectoryMode=0700', 'UMask=0077',
            'KillMode=control-group', 'TimeoutStopSec=10',
            'ExecStopPost=/bin/sh -c "rm -rf ' . $work . '/tmp/*"',
        ];
        if ($pct !== null) { $props[] = 'CPUQuota=' . $pct . '%'; }
        $cmd = escapeshellarg((string) self::tool('systemd-run')) . ' --quiet --collect --unit=' . self::UNIT
             . ' --description=' . escapeshellarg('ServerScrub file scan engine (runs only during a scan)');
        foreach ($props as $p) { $cmd .= ' -p ' . escapeshellarg($p); }
        foreach ([(string) self::tool('bash'), dirname(__DIR__) . '/daemon/scan-av.sh', $exe,
                  $work . '/av.conf', $work . '/lease', self::runDir()] as $a) { $cmd .= ' ' . escapeshellarg($a); }
        return $cmd;
    }

    /** "ClamAV 1.4.7/28208/Fri ..." as "1.4.7/28208", or null without both parts. */
    public static function versionPair(string $v): ?string
    {
        return preg_match('#^ClamAV\s+([^/\s]+)/(\d+)#', trim($v), $m) ? $m[1] . '/' . $m[2] : null;
    }

    private static function lastLogError(): string
    {
        $last = '';
        foreach (explode("\n", (string) @file_get_contents(self::logFile(), false, null, 0, 65536)) as $l) {
            if (stripos($l, 'ERROR') !== false) { $last = $l; }
        }
        return $last === '' ? 'no error logged' : substr(trim($last), 0, 160);
    }

    /**
     * Does systemd say our unit has ended, or is ending?
     *
     * A unit started with --collect is forgotten when it ends, and an unknown
     * unit is "inactive". False when systemctl gives no answer: that is not
     * evidence of anything, and the caller has its own time limits.
     */
    private static function unitEnded(): bool
    {
        $sc = self::tool('systemctl');
        if ($sc === null) { return false; }
        $out = [];
        @exec('timeout ' . self::STATE_SECONDS . ' ' . escapeshellarg($sc) . ' show -p ActiveState '
              . self::UNIT . ' 2>/dev/null', $out);
        return in_array(trim((string) ($out[0] ?? '')),
                        ['ActiveState=inactive', 'ActiveState=failed', 'ActiveState=deactivating'], true);
    }

    /** Stop OUR unit, by name. The only way anything in the product stops it. */
    private static function stopUnit(): void
    {
        $sc = self::tool('systemctl');
        if ($sc === null) { return; }
        $q = escapeshellarg($sc);
        // Bounded: TimeoutStopSec=10 is followed by SIGKILL.
        @exec("timeout 30 {$q} stop " . self::UNIT . " 2>/dev/null; {$q} reset-failed " . self::UNIT . ' 2>/dev/null');
        clearstatcache();
    }

    /* ══ The kernel's answer ════════════════════════════════════════════════ */

    /**
     * CPU quota and memory limit of the cgroup holding $pid.
     *
     * Read from the kernel rather than from what was asked of systemd, and by
     * the pid of the process doing the scanning. Both hierarchies: AlmaLinux 8
     * is v1 by default, 9 is v2. known=false whenever a file is missing or
     * unreadable -- never "no limit".
     *
     * @return array{known:bool,pct:?int,memory:?int}
     */
    public static function cgroupLimits(int $pid): array
    {
        $un  = ['known' => false, 'pct' => null, 'memory' => null];
        $raw = (string) @file_get_contents(self::$procDir . '/' . $pid . '/cgroup');
        $v1  = []; $v2 = null;
        foreach (explode("\n", trim($raw)) as $l) {
            $p = explode(':', $l, 3);
            if (count($p) !== 3) { continue; }
            if ($p[0] === '0' && $p[1] === '') { $v2 = $p[2]; continue; }
            foreach (explode(',', $p[1]) as $c) { $v1[$c] = [$p[1], $p[2]]; }
        }
        $read = function (string $path): ?string {
            $s = @file_get_contents(self::$cgroupDir . '/' . $path);
            return $s === false ? null : trim($s);
        };

        if (isset($v1['cpu'])) {
            $get = function (string $ctl, string $file) use ($v1, $read): ?string {
                if (!isset($v1[$ctl])) { return null; }
                [$mount, $path] = $v1[$ctl];
                return $read($mount . $path . '/' . $file) ?? $read($ctl . $path . '/' . $file);
            };
            $quota  = $get('cpu', 'cpu.cfs_quota_us');
            $period = $get('cpu', 'cpu.cfs_period_us');
            $mem    = $get('memory', 'memory.limit_in_bytes');
        } elseif ($v2 !== null) {
            $cpu = $read(ltrim($v2, '/') . '/cpu.max');
            if ($cpu === null || strpos($cpu, ' ') === false) { return $un; }
            [$quota, $period] = explode(' ', $cpu, 2);
            if ($quota === 'max') { $quota = '-1'; }
            $mem = $read(ltrim($v2, '/') . '/memory.max');
        } else {
            return $un;
        }
        if ($quota === null || $period === null || !is_numeric($quota) || (int) $period <= 0) { return $un; }
        return ['known'  => true,
                'pct'    => (int) $quota < 0 ? null : (int) round((int) $quota / (int) $period * 100),
                'memory' => $mem !== null && ctype_digit($mem) ? (int) $mem : null];
    }

    /**
     * One request/response on a clamd socket, bounded by $timeout seconds.
     * Null on any failure -- connect, write, read or timeout.
     */
    public static function talk(string $socket, string $command, int $timeout): ?string
    {
        $errno = 0; $errstr = '';
        $s = @stream_socket_client('unix://' . $socket, $errno, $errstr, $timeout);
        if ($s === false) { return null; }
        stream_set_timeout($s, $timeout);
        $reply = null;
        if (@fwrite($s, 'z' . $command . "\0") !== false) {
            $r    = @fread($s, 512);
            $meta = stream_get_meta_data($s);
            if ($r !== false && $r !== '' && empty($meta['timed_out'])) {
                $reply = rtrim($r, "\0\r\n");
            }
        }
        fclose($s);
        return $reply;
    }
}
