<?php
/* Pulls in what it uses, rather than trusting the caller to have done
 * it. UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/BoundedRun.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/PharRead.php';
require_once __DIR__ . '/PhpFlow.php';
require_once __DIR__ . '/Signatures.php';
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/SignatureFeeds.php';
require_once __DIR__ . '/RealTimeMonitor.php';
require_once __DIR__ . '/UserReport.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * ServerScrub — Malware Scanner Module
 * ClamAV + custom signature-based scanning
 */

// Required HERE, not left to each caller. Scanner.php is bootstrapped by the
// API, the CLI, two cron entry points and a dozen tests; a class it needs that
// only the API remembered to require would fatal in all the others. Pulling its
// own dependencies in makes the file safe to include from anywhere.
require_once __DIR__ . '/Verdicts.php';
require_once __DIR__ . '/HtaccessClean.php';
require_once __DIR__ . '/ThreatStore.php';
require_once __DIR__ . '/HtaccessGuard.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/WeakPatterns.php';
require_once __DIR__ . '/EncodedData.php';
// The bound on destructive action at scale. Consulted before anything is
// quarantined, disabled or deleted.
require_once __DIR__ . '/MassDetection.php';
// The only place a quarantined file is deleted or dated.
require_once __DIR__ . '/Quarantine.php';
require_once __DIR__ . '/QuarantineRestore.php';
require_once __DIR__ . '/OfficialChecksums.php';
require_once __DIR__ . '/ProductFiles.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/ToolkitFolder.php';
require_once __DIR__ . '/LinkWatch.php';
require_once __DIR__ . '/EngineRun.php';
require_once __DIR__ . '/SlowFiles.php';
require_once __DIR__ . '/AccountFiles.php';
require_once __DIR__ . '/PathGuard.php';
// The scanner's own clamd, for the length of a scan.
require_once __DIR__ . '/OwnClamd.php';
require_once __DIR__ . '/ServerSweep.php';
require_once __DIR__ . '/GenuineFiles.php';
require_once __DIR__ . '/VaultKit.php';
require_once __DIR__ . '/CronDaemon.php';
require_once __DIR__ . '/GuardedDirIterator.php';
require_once __DIR__ . '/MySQLDatadir.php';
require_once __DIR__ . '/TwoSigns.php';
require_once __DIR__ . '/HtaccessClean.php';
require_once __DIR__ . '/TrustedSoftware.php';
require_once __DIR__ . '/NginxCache.php';
require_once __DIR__ . '/SiteInventory.php';

class Scanner {

    private array $customSignatures = [];
    private array $phpPatterns      = [];

    public function __construct() {
        $this->loadSignatures();
        // Patterns come from the database now, so a feed can add to them and
        // a false positive can be switched off without shipping a release.
        // Signatures::activePatterns() falls back to the mirror file and then
        // to its BUILTIN array, which is this list, moved there verbatim --
        // there is no state in which the scanner runs with no patterns, since
        // that failure is indistinguishable from a clean server.
        $this->phpPatterns = Signatures::activePatterns();
    }

    private function loadSignatures(): void {
        $sigFile = SIG_DIR . '/custom.sig';
        if (file_exists($sigFile)) {
            $lines = file($sigFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                if ((strpos($line, '#') === 0)) continue;
                $parts = explode(':', $line, 3);
                if (count($parts) === 3) {
                    $this->customSignatures[] = [
                        'name'    => $parts[0],
                        'type'    => $parts[1],
                        'pattern' => $parts[2],
                    ];
                }
            }
        }
    }

    /**
     * CPU limit → Linux nice value (0–19).
     * 100 % CPU → nice 0 (normal),  10 % CPU → nice 19 (lowest priority).
     */
    private static function getCpuNice(): int {
        $pct = max(10, min(100, (int) (Database::setting('cpu_limit_percent') ?? 50)));
        return (int) round(19 * (1.0 - $pct / 100.0));
    }

    /**
     * A command prefix that actually CAPS CPU, rather than deprioritising it.
     *
     * WHY nice WAS NOT ENOUGH
     * -----------------------
     * `nice` sets scheduling priority. It decides who yields when processes
     * COMPETE; it does not cap anything. On a box with an idle core, a
     * nice-19 clamscan takes that core to ~100% and is behaving correctly.
     * Observed on the production server:
     *
     *   PID 781423 root 39 19 1136888 983912 R 97.0 1.6 0:13.26 clamscan
     *
     * nice 19 -- the floor -- and 97% CPU, with 44.8% of the machine idle.
     * scan_max_concurrent was already 1, so there was no second scan to
     * reduce. Both of the levers the product had were already at their stops,
     * and the honest conclusion is that neither of them is a ceiling.
     *
     * A ceiling needs the kernel to enforce it, which means a cgroup CPU
     * quota. systemd-run puts the command in a transient scope with one:
     * CPUQuota=50% is half of ONE core, enforced whether the machine is busy
     * or idle.
     *
     * WHY THIS IS BEST-EFFORT AND NOT A HARD DEPENDENCY
     * -------------------------------------------------
     * A prefix that fails takes the whole scan with it, and the failure modes
     * are environmental: no systemd (containers), not root, a cgroup hierarchy
     * that refuses the property. So the prefix is PROVEN by running
     * /bin/true under it once, and the result is cached in settings. A box
     * where that probe fails keeps the previous behaviour -- slower scans are
     * a tradeoff, no scans is a regression.
     *
     * Returns '' when nothing is available, in which case nice is all there is
     * and the panel says so rather than claiming a ceiling that is not there.
     */
    private static ?string $cpuCapPrefix = null;

    public static function cpuCapPrefix(): string
    {
        if (self::$cpuCapPrefix !== null) { return self::$cpuCapPrefix; }

        if (Database::setting('scan_cpu_hard_cap', '1') !== '1') {
            self::$cpuCapPrefix = '';
            Database::setSetting('scan_cpu_cap_mode', 'off');
            return '';
        }

        $pct = max(10, min(100, (int) (Database::setting('cpu_limit_percent') ?? 50)));

        // A quota of 100% is a full core, which is what an unrestricted scan
        // already takes. Writing a scope for it would be cost with no effect.
        if ($pct >= 100) {
            self::$cpuCapPrefix = '';
            Database::setSetting('scan_cpu_cap_mode', 'nice');
            return '';
        }

        $mode  = 'nice';
        $found = '';

        // Cached probe result, so a scan does not pay for this per batch.
        $cached = (string) Database::setting('scan_cpu_cap_probe', '');
        // 'cpulimit' without the -i is the answer an older version cached, for a
        // command line that could not run. It is asked again.
        if ($cached === 'systemd-run' || $cached === 'cpulimit-i' || $cached === 'none') {
            $probe = $cached;
        } else {
            $probe = self::probeCpuCap();
            Database::setSetting('scan_cpu_cap_probe', $probe);
        }

        if ($probe === 'systemd-run') {
            // CPUWeight/IOWeight also drop this below everything else when the
            // machine IS contended -- the job nice was doing -- so the quota
            // adds a ceiling without giving up the yielding.
            $found = sprintf(
                'systemd-run --scope --quiet --collect'
                . ' -p CPUQuota=%d%% -p CPUWeight=10 -p IOWeight=10 --',
                $pct
            );
            $mode = 'quota';
        } elseif ($probe === 'cpulimit-i') {
            $bin = self::which('cpulimit');
            if ($bin !== null) {
                // -i, or only timeout(1) is limited and clamscan under it is not.
                $found = sprintf('%s -l %d -i --', escapeshellarg($bin), $pct);
                $mode  = 'cpulimit';
            }
        }

        Database::setSetting('scan_cpu_cap_mode', $mode);
        self::$cpuCapPrefix = $found;
        return $found;
    }

    /**
     * Which capping mechanism this box will actually accept.
     *
     * Proven by running it, not inferred from the binary existing. systemd-run
     * is present on every systemd host and still fails without root or with a
     * cgroup hierarchy that will not take CPUQuota, and a prefix that fails is
     * a scan that does not run.
     */
    private static function probeCpuCap(): string
    {
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
            // A quota scope needs privileges this process does not have.
            return 'none';
        }

        $sr = self::which('systemd-run');
        if ($sr !== null) {
            $rc = BoundedRun::shell(escapeshellarg($sr) . ' --scope --quiet --collect'
                . ' -p CPUQuota=50% -p CPUWeight=10 -- /bin/true 2>/dev/null', 20)['rc'];
            if ($rc === 0) { return 'systemd-run'; }
        }

        // Run, like systemd-run above. This used to check only that the file was
        // there, and passed it -f, which EPEL's cpulimit rejects: it printed its
        // usage and exited 1, clamscan never ran, and every batch counted as
        // scanned and clean (SERV-62).
        $cl = self::which('cpulimit');
        if ($cl !== null) {
            $rc = BoundedRun::shell(escapeshellarg($cl) . ' -l 50 -i -- /bin/true >/dev/null 2>&1', 20)['rc'];
            if ($rc === 0) { return 'cpulimit-i'; }
        }

        return 'none';
    }

    /** First executable match for a bare command name, or null. */
    private static function which(string $name): ?string
    {
        foreach (['/usr/bin/', '/bin/', '/usr/local/bin/', '/usr/sbin/', '/sbin/'] as $dir) {
            if (is_executable($dir . $name)) { return $dir . $name; }
        }
        return null;
    }

    /**
     * Build the nice/ionice prefix for external commands.
     * Uses idle I/O class (-c3) so scans never starve interactive I/O.
     */
    private static function nicePrefix(): string {
        $nice = self::getCpuNice();
        // ionice may not be available on all systems; ignore if missing
        return "nice -n{$nice} ionice -c3 2>/dev/null || nice -n{$nice}";
    }

    /**
     * Start a new scan job
     */
    /**
     * How long a job may sit with no worker pid recorded before it is presumed
     * dead. The worker writes its pid as its first act, so this only has to
     * cover process startup.
     */
    private const WORKER_GRACE = 120;

    /** Findings handled in one request. The panel says the same number. */
    private const BULK_MAX = 500;

    /**
     * Candidate rows one reconciliation pass will look at.
     *
     * A bound rather than a convenience: this runs on a server with 132
     * accounts, from the scheduler every fifteen minutes and from the Scanner
     * page on every load. Fifty in-progress rows is already a broken server;
     * the rest are picked up by the next pass.
     */
    private const REAP_MAX = 50;

    /** Where the process table lives. Replaced only by tests. */
    private static $procDir = '/proc';

    /**
     * Point process inspection somewhere else.
     *
     * DEVELOPMENT ONLY, and the same seam as setCpanelUsersDir(). Liveness
     * here is decided from /proc, which the developer's machine does not have,
     * so without this the pid-identity rule could only ever be asserted on
     * source text -- which is exactly how the pid-reuse hole survived a test
     * that checked pid 2147483646, a pid that cannot exist on any platform.
     */
    public static function setProcDir(string $dir): void { self::$procDir = $dir; }

    /** The process table directory in use. */
    public static function procDir(): string { return self::$procDir; }

    /** How many times the process table has been enumerated this process. */
    public static function procScanCount(): int { return self::$procScans; }

    private static $procScans = 0;

    /**
     * One look at the process table, reused for a whole reconciliation pass.
     *
     * Enumerating /proc per candidate row is how a cheap check becomes an
     * expensive one on a busy host: the scheduler pass would walk several
     * thousand process directories once per stuck job. One snapshot answers
     * every question a pass asks -- does this pid exist at all, and is it a
     * scan worker, and whose.
     *
     * Metadata only: cmdline, and the state out of stat for a pid with no
     * cmdline. Nothing under /home. Cached for 5 seconds because liveScans()
     * and activeScan() both reconcile and a single API request calls both.
     *
     * IT CARRIES THE TIME IT WAS TAKEN, and that is not decoration. A snapshot
     * is evidence about one instant. Using one from before a job existed to
     * conclude that the job's worker is absent is how the scheduler came to
     * mark its own healthy, just-started scan 'interrupted' -- see judgeJob()
     * and reapStaleJobs(), which both refuse to act on evidence older than the
     * thing being judged.
     *
     * @return array{available:bool,at:int,pids:array<int,bool>,workers:array<int,int>,reason:string}
     */
    public static function procSnapshot(bool $fresh = false): array
    {
        static $snap = null;
        static $at   = 0;
        if (!$fresh && $snap !== null && (time() - $at) < 5) { return $snap; }

        $dir = self::$procDir;
        $at  = time();
        if (!is_dir($dir)) {
            // Not "everything is dead". Nothing can be judged by identity
            // here, and a wrong "dead" verdict kills a scan that is working.
            return $snap = ['available' => false, 'at' => $at, 'pids' => [],
                            'workers'   => [],
                            'reason'    => 'the process table (' . $dir . ') is not'
                                         . ' readable on this host, so a worker'
                                         . ' cannot be identified'];
        }

        self::$procScans++;
        $self    = getmypid();
        $pids    = [];
        $workers = [];
        foreach (glob($dir . '/[0-9]*') ?: [] as $d) {
            $pid = (int) basename($d);
            if ($pid <= 1) { continue; }

            $raw = @file_get_contents($d . '/cmdline');
            $cmd = ($raw === false || $raw === '') ? '' : str_replace("\0", ' ', $raw);

            // A zombie is not a process, it is a death certificate waiting to
            // be collected: it holds the pid until its parent waits on it, has
            // an empty cmdline, and cannot be signalled. Counting it as
            // present made stopScan() report "the worker process would not
            // die" about a worker that had died correctly, and made a
            // reconcile blame "another process" for a pid that was still the
            // same worker -- which is the one sentence that is supposed to
            // identify pid reuse. Only pids with no cmdline are checked, so
            // this costs a stat read for zombies and kernel threads, not for
            // every process on the host.
            if ($cmd === '' && self::pidIsZombie($pid)) { continue; }

            $pids[$pid] = true;
            if ($pid === $self || $cmd === '') { continue; }

            if (strpos($cmd, 'backend/cron/scan.php') === false) { continue; }

            // Parsed, not prefix-matched. strpos($cmd, '--job-id=124') is also
            // true for the worker of job 1247, which would adopt one job's
            // worker onto another job's row.
            $workers[$pid] = preg_match('/--job-id=(\d+)/', $cmd, $m) ? (int) $m[1] : 0;
        }
        return $snap = ['available' => true, 'at' => $at, 'pids' => $pids,
                        'workers' => $workers, 'reason' => ''];
    }

    /**
     * Has this pid exited and not yet been waited on?
     *
     * Field 3 of /proc/<pid>/stat is the state letter; the command in field 2
     * can contain spaces and parentheses, so it is parsed from the LAST
     * closing parenthesis, the same way pgidOf() does it.
     */
    private static function pidIsZombie(int $pid): bool
    {
        $stat = @file_get_contents(self::procDir() . '/' . $pid . '/stat');
        if ($stat === false || $stat === '') { return false; }
        $tail = substr($stat, strrpos($stat, ')') + 2);
        return substr($tail, 0, 1) === 'Z';
    }

    /**
     * Scan worker processes that are genuinely running, found in /proc.
     *
     * The database is not the authority on what is executing. Workers started
     * before 3.30.1 never recorded a pid, because the column did not exist
     * then -- so after an upgrade there can be a worker happily scanning that
     * no row can identify. /proc is the only honest answer to "what is running
     * right now".
     *
     * @param int|null   $jobId restrict to the worker for one job
     * @param array|null $snap  a procSnapshot() to read instead of /proc, so a
     *                          reconciliation pass enumerates it exactly once
     * @return int[] pids
     */
    public static function scanWorkerPids(?int $jobId = null, ?array $snap = null): array
    {
        $snap = $snap !== null ? $snap : self::procSnapshot();
        if (!$snap['available']) { return []; }

        $pids = [];
        foreach ($snap['workers'] as $pid => $forJob) {
            // '--job-id=' is matched by procSnapshot() on the whole number, so
            // job 124 no longer claims the worker of job 1247.
            if ($jobId !== null && $forJob !== $jobId) { continue; }
            $pids[] = (int) $pid;
        }
        sort($pids);
        return $pids;
    }

    /**
     * Is this /proc comm one of the ClamAV clients a scan worker spawns?
     *
     * clamscan, or clamdscan since SERV-52. 'clamdscan' does not contain
     * 'clamscan' -- there is a d in the middle -- so the old substring test
     * would have left every clamd-path client unseen by both reapers. The
     * daemon itself is 'clamd' and matches neither, which is the point: the
     * scanner never signals clamd. Nor does 'serverscrub-av', our own daemon,
     * match: OwnClamd stops that one, by unit name and nothing else. Callers
     * still restrict by parent or by
     * process group, so cPanel's own mail-side clients are never touched.
     */
    public static function isClamClient(string $comm): bool
    {
        $c = trim($comm);
        return $c === 'clamdscan' || strpos($c, 'clamscan') !== false;
    }

    /** Direct children of the given pids that are clamscan or clamdscan. */
    private static function clamscanChildrenOf(array $parentPids): array
    {
        $kids = [];
        if (!$parentPids || !is_dir(self::procDir())) { return $kids; }
        $parents = array_flip($parentPids);

        foreach (glob(self::procDir() . '/[0-9]*') ?: [] as $dir) {
            $pid  = (int) basename($dir);
            $comm = @file_get_contents($dir . '/comm');
            if ($comm === false || !self::isClamClient($comm)) { continue; }

            $stat = @file_get_contents($dir . '/stat');
            if ($stat === false) { continue; }
            // Field 4 is ppid; the command in field 2 may contain spaces, so
            // parse from the closing parenthesis.
            $tail = substr($stat, strrpos($stat, ')') + 2);
            $f    = explode(' ', $tail);
            if (isset($f[1]) && isset($parents[(int) $f[1]])) {
                $kids[] = $pid;
            }
        }
        return $kids;
    }

    /**
     * Kill scan workers that are running regardless of what the database says,
     * and the clamscan processes they have spawned.
     *
     * Reported as "even if i kill them individually they are spawned
     * immediately". That is the worker doing its job: it forks one clamscan
     * per batch, so killing a clamscan simply ends that batch and the worker
     * starts the next one. The worker is what has to go.
     *
     * Order matters, and is the whole of this method:
     *   1. Note each worker's clamscan children FIRST -- once the worker dies
     *      they are reparented to init and the link is lost.
     *   2. Kill the workers, so nothing can spawn a replacement.
     *   3. Kill the children noted in step 1.
     *
     * Doing it the other way round is what makes clamscan look immortal.
     */
    public static function killRunawayScans(): array
    {
        $workers = self::scanWorkerPids();
        if (!$workers) {
            return ['workers' => [], 'clamscans' => []];
        }

        // Step 1 -- before anything dies.
        $children = self::clamscanChildrenOf($workers);

        // Step 2 -- the workers.
        foreach ($workers as $pid) {
            function_exists('posix_kill') ? @posix_kill($pid, 15)
                                          : @exec('kill -TERM ' . $pid . ' 2>/dev/null');
        }
        usleep(500000);
        foreach ($workers as $pid) {
            if (self::processAlive($pid)) {
                function_exists('posix_kill') ? @posix_kill($pid, 9)
                                              : @exec('kill -KILL ' . $pid . ' 2>/dev/null');
            }
        }

        // Step 3 -- the clamscans they left behind. Only the ones noted above:
        // cPanel runs its own clamscan for mail and it must not be touched.
        $killed = [];
        foreach ($children as $pid) {
            if (!self::processAlive($pid)) { continue; }
            function_exists('posix_kill') ? @posix_kill($pid, 15)
                                          : @exec('kill -TERM ' . $pid . ' 2>/dev/null');
            $killed[] = $pid;
        }
        usleep(300000);
        foreach ($killed as $pid) {
            if (self::processAlive($pid)) {
                function_exists('posix_kill') ? @posix_kill($pid, 9)
                                              : @exec('kill -KILL ' . $pid . ' 2>/dev/null');
            }
        }

        Logger::warn('Killed ' . count($workers) . ' runaway scan worker(s) and '
                   . count($killed) . ' clamscan process(es): workers '
                   . implode(', ', $workers));

        return ['workers' => $workers, 'clamscans' => $killed];
    }

    /**
     * How long ONE clamscan invocation may run before that batch is abandoned.
     *
     * The single definition, because the stall watchdog has to know it: see
     * stallTimeout(). One was found holding 13 minutes of CPU and 1.3GB of RSS
     * on a single file, and while it does the worker is blocked and reports no
     * progress at all.
     */
    public static function batchTimeout(): int
    {
        return max(60, min(3600,
            (int) (Database::setting('scan_batch_timeout', '600') ?? 600)));
    }

    /**
     * How long a job may report no progress before it is not working.
     *
     * COUPLED TO THE BATCH TIMEOUT ON PURPOSE. progress_at is only written
     * when a batch COMPLETES, so the longest a healthy worker can legitimately
     * be silent is one batch. The two settings were clamped independently --
     * scan_batch_timeout 60..3600, this one 300..86400 -- so a legal pair
     * (batch 3600 against the default stall of 1800, or the documented minimum
     * stall of 300 against the default batch of 600) had the watchdog killing
     * a scan that was working through one slow archive. That is precisely the
     * outcome the spec put out of scope: a cap that silently destroys coverage
     * is worse than a long scan.
     *
     * So the floor is three batches: long enough that three consecutive
     * timeouts are not a slow file, short enough to still catch a wedge.
     * Clamped above at a day, or the watchdog outlives the schedule it exists
     * to protect.
     */
    public static function stallTimeout(): int
    {
        $n     = (int) (Database::setting('scan_stall_timeout', '1800') ?? 1800);
        $floor = max(300, 3 * self::batchTimeout());
        return max($floor, min(86400, $n));
    }

    /**
     * When this job last reported anything.
     *
     * progress_at is written per batch. NULL means the migration has not run
     * or the worker has not finished a batch yet, and started_at is then the
     * honest answer: nothing has been reported since it began.
     */
    public static function heartbeatOf(array $job): int
    {
        $beat = (int) ($job['progress_at'] ?? 0);
        return $beat > 0 ? $beat : (int) ($job['started_at'] ?? 0);
    }

    /**
     * Is a scan asleep on purpose, waiting out a backup?
     *
     * THE FLAG HAS NO OWNER, so it is checked against the machine rather than
     * trusted. waitOutBackup() writes '1' and used to clear it only on its
     * normal resume path: a worker cancelled while waiting, or one that gave
     * up after scan_backup_max_wait (four hours), left it set for ever. From
     * then on every identity-confirmed worker was judged 'paused' however long
     * it had been silent -- the stall rule switched off permanently -- and the
     * Scanner page reported a backup that backupRunning() said was not
     * running. Both halves are the kind of claim this product is not allowed
     * to make.
     *
     * waitOutBackup() now clears it on every exit; this is the second line of
     * defence, for a flag left behind by a worker that was killed outright.
     * The process check only runs when the flag is set, which on a healthy
     * server is never.
     */
    public static function pausedForBackup(): bool
    {
        if ((Database::setting('scan_paused_for_backup', '0') ?? '0') !== '1') {
            return false;
        }
        // FRESH, because this call decides whether to REVOKE a pause. A
        // 30-second-old "no backup" is enough to throw away a pause that is
        // genuinely in force -- the worker is then judged stalled, and the
        // reconcile stops a scan that was deliberately waiting. The cost is
        // one process-table read, and only when the flag is set.
        if (self::backupRunning(true)) { return true; }

        Database::setSetting('scan_paused_for_backup', '0');
        Logger::info('scan_paused_for_backup was set with no backup running - '
                   . 'cleared; it was exempting every scan from the stall timer');
        return false;
    }

    /**
     * What is true about this job's worker, and the evidence for it.
     *
     * THE PID ALONE PROVES NOTHING. This used to be `is_dir('/proc/<pid>')`:
     * it asked whether SOME process holds that number, never whether it is
     * this job's scan worker. On a host with 132 accounts the pid space wraps
     * in hours, so a dead worker's number is reused by a php-fpm child or a
     * cron and the job reads as alive for ever -- which is how a scan row sat
     * at 'running' for 57 hours while the daily schedule refused to start,
     * every fifteen minutes, in silence.
     *
     * Identity is established the way scanWorkerPids() has always established
     * it: /proc/<pid>/cmdline naming backend/cron/scan.php and this job's id.
     *
     * Verdicts, and what the pass does with each:
     *   alive   leave it: the recorded pid IS this job's worker, and moving
     *   paused  leave it: asleep for a backup; waiting is not stalling
     *   adopt   record the worker found under another pid, leave it running
     *   stalled stop the worker, then close the row out as interrupted
     *   dead    close the row out as interrupted
     *   unknown leave it: liveness could not be established, and a wrong
     *           "dead" verdict kills a scan that is working
     *
     * NO NEGATIVE VERDICT IS FORMED FROM EVIDENCE OLDER THAN THE JOB. The
     * snapshot is shared across a pass and cached for seconds, and the
     * scheduler is one process that runs for minutes: it reconciled at the top
     * of a tick, the scan task then started a scan, and a later task in the
     * same tick reconciled again from the cached snapshot -- which predated
     * the worker. The row was rewritten to 'interrupted', 'worker pid <n> is
     * gone', while pid <n> was running that exact job; the worker was orphaned
     * with no row to find it, and liveScans() returning 0 let a SECOND
     * concurrent sweep start on a 132-account host. Two rules stop it: a
     * startup grace for a recorded pid as well as a missing one, and a refusal
     * to judge a job against a snapshot taken before it settled.
     *
     * @param array|null $snap one procSnapshot() shared by the whole pass
     * @return array{verdict:string,pid:int,reason:string}
     */
    public static function judgeJob(array $job, ?array $snap = null, ?int $now = null): array
    {
        $snap = $snap !== null ? $snap : self::procSnapshot();
        $now  = $now !== null ? $now : time();
        $id   = (int) ($job['id'] ?? 0);
        $pid  = (int) ($job['worker_pid'] ?? 0);
        $born = (int) ($job['started_at'] ?? 0);
        // When this job stops being "starting up": the worker writes its pid
        // as its first act, so after the grace window a recorded pid that no
        // process holds is a worker that died.
        $settled = $born > 0 ? $born + self::WORKER_GRACE : 0;
        $snapAt  = (int) ($snap['at'] ?? 0);

        // A worker for this job running under some OTHER pid is the one thing
        // that must never be called dead: marking a live worker interrupted
        // makes the scan invisible while it carries on forking a clamscan per
        // batch. Looked for first, and from the shared snapshot.
        $adopt = 0;
        if ($snap['available']) {
            foreach ($snap['workers'] as $wpid => $forJob) {
                if ($forJob === $id && (int) $wpid !== $pid) { $adopt = (int) $wpid; break; }
            }
        }

        if ($pid <= 1) {
            // Nothing recorded. Either it has not started yet, or it died
            // before it could write one -- age is what separates the two.
            if ($born > 0 && ($now - $born) < self::WORKER_GRACE) {
                return ['verdict' => 'alive', 'pid' => 0,
                        'reason'  => 'started ' . ($now - $born) . 's ago, inside the '
                                   . self::WORKER_GRACE . 's startup grace'];
            }
            if ($adopt > 0) {
                return ['verdict' => 'adopt', 'pid' => $adopt,
                        'reason'  => 'no pid recorded, but worker ' . $adopt
                                   . ' is running this job'];
            }
            return ['verdict' => 'dead', 'pid' => 0,
                    'reason'  => 'no pid recorded within ' . self::WORKER_GRACE
                               . 's of starting'];
        }

        // A pid IS recorded from here on.
        //
        // Still starting. The worker records its pid as its first act, but the
        // row exists before the process does, and a snapshot taken in between
        // sees neither.
        if ($born > 0 && ($now - $born) < self::WORKER_GRACE) {
            return ['verdict' => 'alive', 'pid' => $pid,
                    'reason'  => 'started ' . ($now - $born) . 's ago, inside the '
                               . self::WORKER_GRACE . 's startup grace'];
        }

        // The evidence is older than the thing it is being used to judge, so
        // it cannot show that this worker is absent -- it can only show that
        // the worker had not started yet. reapStaleJobs() answers this by
        // taking a fresh look before it acts on anything.
        if ($snapAt > 0 && $settled > 0 && $snapAt < $settled) {
            return ['verdict' => 'unknown', 'pid' => $pid,
                    'reason'  => 'the process table was last read '
                               . max(0, $now - $snapAt) . 's ago, before this job'
                               . ' had a worker, so it cannot show the worker is gone'];
        }

        if (!$snap['available']) {
            // Identity needs the process table. Absence is still absence
            // though: a pid nothing holds at all cannot be running this scan,
            // and refusing to reap that case would leave every non-Linux
            // install blocked by a row nothing can close.
            if (self::processAlive($pid)) {
                return ['verdict' => 'unknown', 'pid' => $pid,
                        'reason'  => 'worker pid ' . $pid . ' exists but '
                                   . $snap['reason']];
            }
            return ['verdict' => 'dead', 'pid' => $pid,
                    'reason'  => 'worker pid ' . $pid . ' is gone'];
        }

        $mine = array_key_exists($pid, $snap['workers']) ? $snap['workers'][$pid] : null;

        if ($mine === 0) {
            // A scan worker whose cmdline does not name a job -- a truncated
            // read, or a worker from a build that did not pass --job-id. Not
            // provably ours and not provably anyone else's.
            return ['verdict' => 'unknown', 'pid' => $pid,
                    'reason'  => 'worker pid ' . $pid . ' is a scan worker whose'
                               . ' command line does not name a job'];
        }

        if ($mine !== $id) {
            if ($adopt > 0) {
                return ['verdict' => 'adopt', 'pid' => $adopt,
                        'reason'  => 'recorded pid ' . $pid . ' is not this job;'
                                   . ' worker ' . $adopt . ' is'];
            }
            // The production mechanism, named in the row so that the next
            // occurrence does not need anybody to be asked.
            return ['verdict' => 'dead', 'pid' => $pid,
                    'reason'  => 'worker pid ' . $pid . ' is gone'
                               . (isset($snap['pids'][$pid])
                                  ? ' (that pid now belongs to another process)' : '')];
        }

        // Identity confirmed from here: this pid is this job's worker.
        if (self::pausedForBackup()) {
            return ['verdict' => 'paused', 'pid' => $pid,
                    'reason'  => 'paused while a backup runs, so the stall timer'
                               . ' does not apply'];
        }

        $beat  = self::heartbeatOf($job);
        $limit = self::stallTimeout();
        $idle  = $beat > 0 ? ($now - $beat) : 0;
        if ($beat > 0 && $idle > $limit) {
            return ['verdict' => 'stalled', 'pid' => $pid,
                    'reason'  => 'no progress for ' . (int) floor($idle / 60)
                               . 'm (last file at ' . gmdate('Y-m-d H:i:s', $beat)
                               . 'Z); worker ' . $pid . ' stopped'];
        }

        return ['verdict' => 'alive', 'pid' => $pid,
                'reason'  => 'worker ' . $pid . ' is this job and reported '
                           . $idle . 's ago'];
    }

    /** Is the worker recorded on this job still alive? */
    public static function jobWorkerAlive(array $job): bool
    {
        $v = self::judgeJob($job);
        // 'unknown' counts as alive for this predicate on purpose: every
        // caller uses it to decide whether to leave a job alone, and an
        // unjudgeable job is left alone.
        return in_array($v['verdict'], ['alive', 'paused', 'adopt', 'unknown'], true);
    }

    /** Detail of the reconciliation pass just run. */
    public static function lastReapPass(): array { return self::$lastPass; }

    private static $lastPass = ['available' => true, 'reason' => '', 'candidates' => 0,
                                'examined' => 0, 'reaped' => 0, 'adopted' => 0,
                                'left' => 0, 'unknown' => 0, 'jobs' => [], 'error' => ''];

    /**
     * Close out jobs whose worker is gone, or alive but no longer working.
     *
     * A worker that is killed, or dies on an out-of-memory, never reaches the
     * code that sets a final status -- so its row sits at 'running' for ever.
     * This existed and was being called from five places, and it was returning
     * ZERO on the server that needed it, because the liveness predicate under
     * it could not tell a reused pid from a live worker. See judgeJob().
     *
     * Bounded: at most REAP_MAX rows, and exactly one look at the process
     * table, shared by every candidate. Nothing under /home is touched.
     *
     * Per-job detail is in lastReapPass(), for the CLI and the scheduler. The
     * return value stays the number of jobs closed out, which is what every
     * existing caller reads.
     */
    public static function reapStaleJobs(?int $limit = null): int
    {
        $max      = $limit !== null ? max(1, min(self::REAP_MAX, $limit)) : self::REAP_MAX;
        $rows     = self::reapCandidates($max);
        $snap     = self::procSnapshot();
        $now      = time();
        $verdicts = self::judgeAll($rows, $snap, $now);

        /* NOTHING IS WRITTEN FROM A SNAPSHOT THAT IS ABOUT TO CHANGE SOMETHING.
         *
         * The scheduler reconciled at the top of a tick, started the daily
         * scan, and a later task in the same tick reconciled again from the
         * cached snapshot -- which predated the worker. It marked its own
         * healthy scan 'interrupted' with 'worker pid <n> is gone' while that
         * pid was running that job, orphaned the worker, and then let a SECOND
         * concurrent sweep start because liveScans() read 0.
         *
         * So the cheap cached snapshot decides only whether there is anything
         * to do. If there is, the rows are read again -- a heartbeat may have
         * moved in between -- and judged again from a fresh look at /proc. Two
         * enumerations in the worst case, one when nothing is wrong, which is
         * every pass on a healthy server. */
        if (self::passWouldAct($verdicts)) {
            $snap     = self::procSnapshot(true);
            $now      = time();
            $rows     = self::reapCandidates($max);
            $verdicts = self::judgeAll($rows, $snap, $now);
        }

        $n = 0; $adopted = 0; $left = 0; $unknown = 0; $detail = []; $err = '';

        foreach ($rows as $job) {
            $id  = (int) $job['id'];
            $v   = $verdicts[$id];
            $act = 'left alone';
            try {
                if ($v['verdict'] === 'adopt') {
                    $found = self::scanWorkerPids((int) $job['id'], $snap);
                    $pid   = $found ? $found[0] : (int) $v['pid'];
                    Database::query(
                        'UPDATE scan_jobs SET worker_pid=?, worker_pgid=? WHERE id=?',
                        [$pid, self::pgidOf($pid), $id]
                    );
                    Logger::info('Scan job ' . $id . ' '
                               . 'adopted the running worker ' . $pid);
                    $act = 'adopted worker ' . $pid;
                    $adopted++;
                } elseif ($v['verdict'] === 'dead' || $v['verdict'] === 'stalled') {
                    $why = $v['verdict'] === 'stalled'
                         ? self::stopWedgedWorker($job, $v['reason'])
                         : $v['reason'];
                    Database::query(
                        "UPDATE scan_jobs SET status='interrupted', finished_at=?,"
                      . ' stop_reason=? WHERE id=?',
                        [$now, $why, $id]
                    );
                    // Otherwise the customer's page shows a scan still running
                    // that nothing is working on, forever.
                    self::publishUserStatus($id);
                    self::announceReap($job, $why);
                    $v['reason'] = $why;
                    $act = 'marked interrupted';
                    $n++;
                } elseif ($v['verdict'] === 'unknown') {
                    $unknown++;
                } else {
                    $left++;
                }
            } catch (Throwable $e) {
                // A partially reconciled set is acceptable; a crash that takes
                // the scheduler tick down with it is not.
                $err = $e->getMessage();
                Logger::error('Scan reconcile aborted on job ' . $id . ': ' . $err);
                break;
            }

            $detail[] = ['id'      => $id,
                         'path'    => (string) ($job['scan_path'] ?? ''),
                         'status'  => (string) ($job['status'] ?? ''),
                         'verdict' => $v['verdict'],
                         'reason'  => $v['reason'],
                         'action'  => $act];
        }

        self::$lastPass = ['available' => $snap['available'], 'reason' => $snap['reason'],
                           'candidates' => count($rows), 'examined' => count($detail),
                           'reaped' => $n, 'adopted' => $adopted, 'left' => $left,
                           'unknown' => $unknown, 'jobs' => $detail, 'error' => $err];

        if (!$snap['available'] && $rows) {
            // Once per pass, not once per row.
            Logger::warn('Scan reconcile: ' . $snap['reason'] . ' - ' . count($rows)
                       . ' in-progress job(s) left as they are');
        }

        // A scan daemon whose supervisor is stuck. Normally it has stopped
        // itself long before this; with none running this is one stat.
        OwnClamd::reapIdle();
        return $n;
    }

    /** The in-progress rows one pass may look at, oldest first and bounded. */
    private static function reapCandidates(int $max): array
    {
        return Database::fetchAll(
            "SELECT * FROM scan_jobs WHERE status IN ('running','pending','cancelling')
              ORDER BY id ASC LIMIT " . (int) $max
        );
    }

    /**
     * Judge every candidate from the one snapshot, writing nothing.
     *
     * @return array<int,array> verdict per job id
     */
    private static function judgeAll(array $rows, array $snap, int $now): array
    {
        $out = [];
        foreach ($rows as $job) {
            $out[(int) $job['id']] = self::judgeJob($job, $snap, $now);
        }
        return $out;
    }

    /** Would any of these verdicts change a row, a setting or a process? */
    private static function passWouldAct(array $verdicts): bool
    {
        foreach ($verdicts as $v) {
            if (!in_array($v['verdict'], ['alive', 'paused', 'unknown'], true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Stop a worker that is alive but has stopped working, through the one
     * path that also reaches the clamscan it spawned.
     *
     * A row that cannot be made true by killing is still made honest: if the
     * process survives, the reason says so rather than reporting a clean stop.
     */
    private static function stopWedgedWorker(array $job, string $reason): string
    {
        $r = self::stopScan((int) $job['id'], $reason);
        if (!empty($r['success']) && empty($r['worker_gone'])) {
            return $reason . '; the worker process would not die';
        }
        return $reason;
    }

    /**
     * Say that a reconciliation happened, somewhere an operator will see it.
     *
     * Two days of this happening in silence is what made the incident
     * undiagnosable, so it goes in the log AND on the dashboard, not only into
     * the row on the Scanner page.
     */
    private static function announceReap(array $job, string $reason): void
    {
        $id   = (int) $job['id'];
        $path = substr((string) ($job['scan_path'] ?? ''), 0, 255);
        Logger::warn('Scan job ' . $id . ' had no live worker - marked interrupted: '
                   . $reason);
        try {
            Logger::event('scan_reconciled', 'warning', '',
                $path !== '' ? $path : 'scan job ' . $id,
                'Scan job ' . $id . ' was still recorded as running and is not: '
              . $reason . '. Partial results are kept; the next scheduled scan'
              . ' starts a fresh one.');
        } catch (Throwable $e) {
            // The row is already honest. Failing to also announce it must not
            // undo that.
            Logger::error('Scan reconcile could not record a security event: '
                        . $e->getMessage());
        }
    }

    /**
     * How many scans may run at once. One, unless an operator changes it.
     *
     * Clamped to 4, and raising it is not a throughput control. Each clamscan
     * loads the entire ClamAV signature database into its own memory --
     * observed at 650MB to 1.3GB per process -- so a second concurrent scan
     * buys a second copy of that database and two processes contending for the
     * same disks. It does not halve the time; it is how a server ends up with
     * six of them and no CPU left.
     */
    public static function maxConcurrent(): int
    {
        $n = (int) (Database::setting('scan_max_concurrent', '1') ?? 1);
        return max(1, min(4, $n));
    }

    /**
     * Record that the scheduled scan was refused, and what was in the way.
     *
     * The scheduler's refusal is the correct outcome -- two clamscans on a
     * live host is the incident the cap exists to prevent -- but it is also
     * not a run, so the task stays due and tries again in fifteen minutes.
     * That happened every quarter of an hour for two days on the production
     * server and the only trace was one line in a cron log, which is what made
     * "why has the daily scan not run" unanswerable from the panel.
     *
     * Settings rather than a table: one fact, overwritten, read by the Scanner
     * page.
     */
    public static function recordScheduleRefusal(string $reason, ?array $blocker = null): void
    {
        $blocker = $blocker !== null ? $blocker : self::runningJob();
        Database::setSetting('scan_schedule_refused_at', (string) time());
        Database::setSetting('scan_schedule_refused_why', $reason);
        Database::setSetting('scan_schedule_refused_job',
            (string) (int) ($blocker['id'] ?? 0));
        Database::setSetting('scan_schedule_refused_job_started',
            (string) (int) ($blocker['started_at'] ?? 0));
    }

    /** Forget the last refusal. Called when a scheduled scan does start. */
    public static function clearScheduleRefusal(): void
    {
        Database::setSetting('scan_schedule_refused_at', '0');
        Database::setSetting('scan_schedule_refused_why', '');
        Database::setSetting('scan_schedule_refused_job', '0');
        Database::setSetting('scan_schedule_refused_job_started', '0');
    }

    /**
     * The last time the scheduled scan could not start, or null.
     *
     * The age of the blocking job is computed here rather than stored: a
     * stored age is wrong the second after it is written, and "running for
     * 57h" is the number that tells an operator this is not a scan.
     *
     * AND THE JOB IS CHECKED, not assumed. The first version read four
     * settings and computed the age without ever asking whether that job was
     * still in progress -- so the moment a reconcile pass closed the blocking
     * row out, the Scanner page went on stating in the present tense that a
     * job was "in progress for 2d 9h", with the age still counting up, for a
     * job that had been marked interrupted or did not exist at all. That is
     * the same class of false claim this whole change exists to remove, and
     * with scan_schedule off nothing would ever have corrected it.
     *
     * job_live says whether the blockage is still real; job_status is what the
     * row says now, '' when the row has gone. job_age is 0 unless the job is
     * genuinely still in progress, so there is no age to misread.
     */
    public static function scheduleRefusal(): ?array
    {
        $at = (int) (Database::setting('scan_schedule_refused_at', '0') ?? 0);
        if ($at <= 0) { return null; }

        $jobId   = (int) (Database::setting('scan_schedule_refused_job', '0') ?? 0);
        $jobBorn = (int) (Database::setting('scan_schedule_refused_job_started', '0') ?? 0);

        $status = '';
        $live    = false;
        if ($jobId > 0) {
            $row = Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$jobId]);
            $status = (string) ($row['status'] ?? '');
            $live   = in_array($status, ['running', 'pending', 'cancelling'], true);
        }

        return [
            'at'          => $at,
            'ago'         => max(0, time() - $at),
            'reason'      => (string) (Database::setting('scan_schedule_refused_why', '') ?? ''),
            'job'         => $jobId,
            'job_live'    => $live,
            'job_status'  => $status,
            'job_started' => $jobBorn,
            'job_age'     => ($live && $jobBorn > 0) ? max(0, time() - $jobBorn) : 0,
        ];
    }

    /** Every scan genuinely in progress. Stale rows are cleared first. */
    public static function liveScans(): array
    {
        self::reapStaleJobs();
        return Database::fetchAll(
            "SELECT * FROM scan_jobs WHERE status IN ('running','pending','cancelling')
              ORDER BY id ASC"
        );
    }

    /**
     * The scan genuinely in progress, if any. Stale rows are cleared first, so
     * this never reports a scan that died days ago.
     */
    public static function activeScan(): ?array
    {
        self::reapStaleJobs();
        $row = Database::fetchOne(
            "SELECT * FROM scan_jobs WHERE status IN ('running','pending','cancelling')
              ORDER BY id DESC LIMIT 1"
        );
        return $row ?: null;
    }

    /**
     * Stop every running scan and clean up after it.
     *
     * stopScan() takes one job. When several have stacked up -- which is how
     * six clamscan processes came to be running at once -- stopping them one
     * at a time means finding six job ids first. This is the cleanup path:
     * used by the installer, the CLI, and the dashboard.
     */
    public static function stopAllScans(string $reason = ''): array
    {
        $stopped = [];
        $failed  = [];
        foreach (self::liveScans() as $job) {
            $r = self::stopScan((int) $job['id'], $reason);
            if (!empty($r['success'])) { $stopped[] = (int) $job['id']; }
            else { $failed[] = (int) $job['id']; }
        }

        // Anything the stopped workers left behind.
        $killed = self::reapOrphanClamscans();

        // And anything still executing that no row accounts for. Without this,
        // a worker the database has lost track of keeps scanning and keeps
        // replacing every clamscan that is killed.
        $runaway = self::killRunawayScans();

        if ($stopped || $killed) {
            Logger::info('Stopped ' . count($stopped) . ' scan(s), killed '
                       . count($killed) . ' leftover clamscan process(es)');
        }
        $totalClam = count($killed) + count($runaway['clamscans']);
        return [
            'success'  => empty($failed),
            'stopped'  => $stopped,
            'failed'   => $failed,
            'killed'   => $totalClam,
            'runaways' => count($runaway['workers']),
            'message'  => 'Stopped ' . count($stopped) . ' scan(s), killed '
                        . count($runaway['workers']) . ' untracked worker(s) and '
                        . $totalClam . ' clamscan process(es)',
        ];
    }

    /**
     * Kill clamscan processes left behind by workers that are gone.
     *
     * Deliberately narrow: ONLY processes whose process group matches a
     * scan_jobs row whose worker is dead. cPanel runs its own clamscan for
     * mail, and a reaper that matched on the process name alone would kill
     * that too -- silently breaking mail scanning on every cPanel server this
     * ships to.
     */
    public static function reapOrphanClamscans(): array
    {
        $killed = [];
        // Through procDir() like every other process read in this file: this
        // is the one function here that SIGNALS processes, so it was the worst
        // possible one for the test seam not to reach.
        if (!is_dir(self::procDir())) { return $killed; }

        $deadGroups = [];
        foreach (Database::fetchAll(
            "SELECT worker_pid, worker_pgid FROM scan_jobs
              WHERE worker_pgid IS NOT NULL AND worker_pgid > 1"
        ) as $row) {
            $pgid = (int) $row['worker_pgid'];
            $pid  = (int) $row['worker_pid'];
            // A group whose worker is still alive is a running scan, not an
            // orphan. Leave it entirely alone.
            if ($pid > 1 && self::processAlive($pid)) { continue; }
            $deadGroups[$pgid] = true;
        }
        if (!$deadGroups) { return $killed; }

        foreach (array_keys($deadGroups) as $pgid) {
            foreach (self::clamscanPidsForGroup((int) $pgid) as $pid) {
                if (function_exists('posix_kill')) { @posix_kill($pid, 15); }
                else { @exec('kill -TERM ' . $pid . ' 2>/dev/null'); }
                $killed[] = $pid;
            }
        }
        if ($killed) {
            Logger::warn('Reaped ' . count($killed) . ' orphaned clamscan process(es): '
                       . implode(', ', $killed));
        }
        return $killed;
    }

    /**
     * Start a scan -- at most one at a time.
     *
     * There was no guard here at all. Every call inserted a job and spawned a
     * detached worker, so each one added a clamscan to the server. The UI's
     * Start button, the CLI and the scheduler all landed here, and the
     * scheduler called this once PER CONFIGURED PATH, in a loop, launching
     * them all in parallel.
     *
     * Concurrency is not a tuning question for this particular program: every
     * clamscan process loads the whole ClamAV signature database into its own
     * memory, which is most of a gigabyte each. Six of them is six copies of
     * the same database and six processes competing for the same disks, which
     * is strictly worse than one scan that finishes sooner.
     */
    /**
     * Where cPanel's account list is.
     *
     * Overridable for the same reason as WAFInstaller::setConfDir(): without
     * it, every assertion about account discovery could only be written
     * against a machine with NO /var/cpanel, and inverted on a machine that
     * had one. Seven assertions in tests/test_scan_types.php did exactly
     * that -- they passed on a developer's laptop and failed on anything
     * shaped like a cPanel server, which is the only shape that matters,
     * leaving the bounding of a "quick" scan unverified where it counts. A
     * quick scan that silently walks all 132 home directories is the fault
     * those assertions exist to catch.
     */
    private static ?string $cpUsersDir = null;

    public static function setCpanelUsersDir(?string $dir): void
    {
        self::$cpUsersDir = $dir;
        SiteInventory::setCpanelUsersDir($dir);
    }

    /** Where cPanel's account files are; the inventory owns the answer (SERV-137). */
    public static function cpanelUsersDir(): string
    {
        return SiteInventory::cpanelUsersDir();
    }

    /**
     * The accounts on this server.
     *
     * cPanel keeps one file per account (read by SiteInventory), which is the
     * authoritative list. Without cPanel -- a plain Linux box, or a container
     * -- fall back to home directories that look like user accounts. Either
     * way the result is what an operator recognises as "an account", which is
     * what a custom scan has to be able to offer them.
     */
    public static function listAccounts(): array
    {
        $out = [];

        // SERV-137: cPanel's account list, or on plain Linux the owners of
        // the web server's sites, from the one inventory.
        if (SiteInventory::source() !== 'homes') {
            foreach (array_keys(SiteInventory::get()['accounts']) as $f) {
                $f = (string) $f;
                // cPanel: a home under the scan roots, exactly as before. Plain
                // Linux: a site owner's home may live elsewhere (passwd).
                $home = self::homeFor($f) ?? (SiteInventory::source() === 'vhosts' ? (SiteInventory::accounts()[$f] ?? null) : null);
                if ($home !== null) { $out[$f] = $home; }
            }
        }

        if (!$out) {
            // No cPanel. Home directories one level under the configured scan
            // roots, skipping our own and anything that is not a real user.
            foreach (self::scanRoots() as $root) {
                foreach ((array) @scandir($root) as $f) {
                    if ($f === '.' || $f === '..') { continue; }
                    if (strpos($f, '.') === 0) { continue; }   // .serverscrub and friends
                    $dir = $root . '/' . $f;
                    if (!is_dir($dir) || is_link($dir)) { continue; }
                    $out[$f] = $dir;
                }
            }
        }

        ksort($out);

        $rows = [];
        foreach ($out as $user => $home) {
            $docroot = $home . '/public_html';
            if (!is_dir($docroot)) {
                // Plain Linux: the account's first site, wherever it lives.
                $s = SiteInventory::sitesOf((string) $user)[0]['docroot'] ?? null;
                $docroot = $s !== null ? (string) $s : $docroot;
            }
            $rows[] = [
                'user'    => (string) $user,
                'home'    => $home,
                'docroot' => is_dir($docroot) ? $docroot : null,
                'has_web' => is_dir($docroot),
            ];
        }
        return $rows;
    }

    /** Where an account's files live, if that directory exists. */
    private static function homeFor(string $user): ?string
    {
        foreach (self::scanRoots() as $root) {
            if (is_dir($root . '/' . $user)) { return $root . '/' . $user; }
        }
        $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($user) : false;
        if (is_array($pw) && !empty($pw['dir']) && is_dir($pw['dir'])) {
            return rtrim($pw['dir'], '/');
        }
        return null;
    }

    /** The configured scan roots, which is where accounts are looked for. */
    private static function scanRoots(): array
    {
        $raw = (string) (Database::setting('scan_paths', '/home') ?? '/home');
        $out = [];
        foreach (explode(',', $raw) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p !== '' && is_dir($p)) { $out[] = $p; }
        }
        return $out ?: ['/home'];
    }

    /**
     * Turn a scan type into the paths the scan will actually walk.
     *
     * Until 4.2.1 the type was written to the database and never read again:
     * Quick, Full and Custom walked byte-for-byte the same tree and took the
     * same time. Three options that do the same thing are worse than one
     * option, because the operator believes they chose something.
     *
     *   quick  - all account home directories, including mail, with
     *            per-account time and file limits (see QUICK_MAX_FILES). It
     *            was every account's web root until 4.37.11; the April 2026
     *            dropper lived in ~/.cache, which no web-root scan reaches.
     *   full   - the configured roots, entire.
     *   custom - the accounts the operator picked.
     *
     * Quick falls back to the full roots when no account can be found, and
     * says so. Scanning nothing would be the worst possible answer to "scan my
     * server"; silently scanning everything under the word "quick" is the
     * second worst.
     */
    public static function resolveScanPaths(string $type, string $path = ''): array
    {
        $given = array_values(array_filter(array_map(
            function ($p) { return rtrim(trim($p), '/'); },
            explode(',', $path)
        ), function ($p) { return $p !== ''; }));

        switch ($type) {
            case 'quick': {
                // The whole home, with or without a public_html: an account
                // that serves nothing can still be where the dropper lives.
                $homes = [];
                foreach (self::listAccounts() as $a) {
                    if (!empty($a['home'])) { $homes[] = rtrim($a['home'], '/'); }
                }

                /* THE PATH GIVEN IS THE SCOPE. A customer's scan arrives here
                 * as startScan($home, 'quick', ...) from UserScanRequest, and
                 * this branch used to ignore $path whenever any account
                 * existed -- one customer's "scan my account" became a walk
                 * of every account on the server, every mailbox included.
                 * So each given path is kept as it is, unless it is a ROOT
                 * that holds accounts (the scheduler, WHM and the CLI pass
                 * the scan roots, e.g. /home); only then is it expanded to
                 * the account homes under it. */
                if ($given && $homes) {
                    $out = [];
                    foreach ($given as $g) {
                        $under = [];
                        foreach ($homes as $h) {
                            if ($h === $g || strpos($g . '/', $h . '/') === 0) {
                                $under = null;          // an account, or inside one
                                break;
                            }
                            if (strpos($h, $g . '/') === 0) { $under[] = $h; }
                        }
                        if ($under) {
                            foreach ($under as $h) { $out[] = $h; }
                        } else {
                            $out[] = $g;
                        }
                    }
                    $out = array_values(array_unique($out));
                    $nh  = count(array_intersect($out, $homes));
                    // Every configured root given (the scheduler): sites
                    // outside them are part of the server too (plain Linux).
                    if (!array_diff(self::scanRoots(), $given)) {
                        $extra = SiteInventory::extraRoots($out);
                        if ($extra) {
                            return ['paths' => array_merge($out, $extra),
                                    'note'  => $nh . ' home dir(s), ' . count($extra) . ' site root(s) outside the scan paths'];
                        }
                    }
                    return ['paths' => $out,
                            'note'  => $nh === count($out) ? $nh . ' home dir(s)'
                                                           : count($out) . ' path(s)'];
                }

                if ($homes) {
                    // Plain Linux: every site root outside the homes too (/var/www/site, /srv/site).
                    $extra = SiteInventory::extraRoots($homes);
                    return ['paths' => array_merge($homes, $extra),
                            'note'  => count($homes) . ' home dir(s)' . ($extra ? ', ' . count($extra) . ' site root(s)' : '')];
                }
                $fall = $given ?: self::scanRoots();
                if (!$given || !array_diff(self::scanRoots(), $given)) {
                    $fall = array_merge($fall, SiteInventory::extraRoots($fall));
                }
                return ['paths' => $fall,
                        'note'  => 'no accounts found, scanning in full'];
            }

            case 'custom': {
                // The caller passes account homes it got from listAccounts().
                // Anything that is not a real directory is dropped here rather
                // than handed to the worker to fail on later.
                $ok = array_values(array_filter($given, 'is_dir'));
                if (!$ok) {
                    return ['paths' => [], 'note' => 'no valid accounts selected'];
                }
                return ['paths' => $ok, 'note' => count($ok) . ' account(s)'];
            }

            case 'full':
            default: {
                $fall = $given ?: self::scanRoots();
                // A whole-server scan (nothing given, or every configured
                // root given -- the scheduler and the panel pass them) also
                // walks the sites outside those roots on plain Linux. A scan
                // of one chosen folder stays that folder.
                if (!$given || !array_diff(self::scanRoots(), $given)) {
                    $extra = SiteInventory::extraRoots($fall);
                    if ($extra) {
                        return ['paths' => array_merge($fall, $extra), 'note' => 'full, ' . count($extra) . ' site root(s) outside the scan paths'];
                    }
                }
                return ['paths' => $fall, 'note' => 'full'];
            }
        }
    }

    /**
     * @param bool $ignoreBackup Start even if a backup is running, and do not
     *        pause for one that starts later. For a scan a human is waiting on
     *        -- a cPanel customer pressing "Scan my account" -- where "come
     *        back in four hours" is not an answer. One account's quick scan is
     *        a far smaller claim on the disks than the server-wide sweep this
     *        gate was written for.
     * @param string $requestedBy Who asked. Either a cPanel account name, or
     *        one of the reserved markers '@schedule', '@operator', '@cli'.
     *        Progress is published into an ACCOUNT's home so their page can
     *        show it, and only that account may cancel it.
     *
     *        The '@' prefix cannot collide with a cPanel username --
     *        UserReport::validUsername() requires an alphanumeric first
     *        character -- so a marker can never be mistaken for an account,
     *        and an account can never name itself '@schedule' to borrow its
     *        privileges. Empty means an older row, from before this was
     *        recorded.
     */
    /**
     * Every descriptor this process has open above stderr, on Linux.
     *
     * ── WHY THIS EXISTS: THE 8 NOV OUTAGE OF CUSTOMER SCANS ──────────────────
     *
     * UserScanRequest::lock() takes an flock on /tmp/serverscrub/user-scans.lock
     * and deliberately keeps the handle open, because closing it drops the
     * lock. Then the pickup calls startScan(), which spawns scan.php detached
     * through the shell -- AND THE CHILD INHERITS THAT OPEN DESCRIPTOR, and
     * with it the lock. The pickup exits; the lock lives as long as the scan.
     *
     * On the production server, established with fuser and ps rather than
     * inferred:
     *
     *     $ fuser -v /tmp/serverscrub/user-scans.lock
     *     root 2223916 F.... php          <- the pickup, long gone
     *     root 3824534 F.... sh
     *     root 3824535 F.... timeout
     *     root 3824536 F.... clamscan     <- holding a lock it knows nothing about
     *
     * The nightly sweep started Sun 02:00 and was still running 2 days 11
     * hours later, so every customer scan request on a 132-account server had
     * been refused, silently, since Sunday. The lock's lifetime had become the
     * SCAN's lifetime instead of the pickup's.
     *
     * PHP has no portable way to open a stream close-on-exec: fopen() has no
     * 'e' mode and the stream layer does not expose the fd. What it does have
     * is the shell, which every spawn here goes through -- so the descriptors
     * are closed in the child by the shell itself, with `N>&-`, which works
     * identically on 7.4 and 8.5 because it is not PHP doing it.
     *
     * Linux only, deliberately: /proc is how a process can enumerate its own
     * descriptors, the product runs on AlmaLinux, and on a host without /proc
     * this returns nothing and the command is unchanged. The one platform that
     * matters is the one where it works.
     *
     * @return int[] ascending, 0/1/2 excluded
     */
    public static function fdsAboveStderr(): array
    {
        $dir = '/proc/self/fd';
        if (!is_dir($dir)) { return []; }

        $out = [];
        foreach ((array) @scandir($dir) as $f) {
            if (!ctype_digit((string) $f)) { continue; }
            $n = (int) $f;
            // 0, 1 and 2 are the child's stdin/stdout/stderr and are
            // redirected explicitly by the caller.
            if ($n < 3) { continue; }
            $out[] = $n;
        }
        sort($out);
        return $out;
    }

    /**
     * Shell redirections that close inherited descriptors in the child.
     *
     * Returns '' when there is nothing to close, so the command is untouched
     * on a host where the descriptors cannot be enumerated.
     *
     * Capped at 64: a process holding more than that has a different problem,
     * and an unbounded list would be appended to a command line.
     *
     * @param int[]|null $fds for tests; defaults to this process's own
     */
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

    public function startScan(string $path = '/home', string $type = 'quick',
                              bool $ignoreBackup = false,
                              string $requestedBy = ''): int {
        // The type decides what gets walked. Resolved here, at the one place
        // every caller goes through -- the GUI, the scheduler and the CLI --
        // so all three mean the same thing by "quick".
        $res = self::resolveScanPaths($type, $path);
        if (!$res['paths']) {
            throw new RuntimeException('Nothing to scan: ' . $res['note']);
        }
        $path = implode(',', $res['paths']);

        $live = self::liveScans();
        $max  = self::maxConcurrent();
        if (count($live) >= $max) {
            $ids = implode(', ', array_map(fn($j) => $j['id'], $live));
            throw new RuntimeException(
                'Already running ' . count($live) . ' of a maximum ' . $max
                . ' scan(s) (job ' . $ids . '). Stop one before starting another,'
                . ' or raise scan_max_concurrent.'
            );
        }

        // Starting a scan into a running backup is the same mistake as not
        // pausing one: two processes reading the whole filesystem at once.
        //
        // Off by default since 4.31.2. The code default matches the seeded
        // one deliberately -- they disagreed on an install whose settings row
        // was missing, and the fallback is the value that then applies.
        if (!$ignoreBackup
            && (Database::setting('scan_pause_on_backup', '0') ?? '0') === '1') {
            $backups = self::backupRunning();
            if ($backups) {
                throw new RuntimeException(
                    'A backup is running (' . implode(', ', $backups) . '). '
                    . 'Scanning now would compete with it for the same disks. '
                    . 'The scheduled scan will run once it has finished.'
                );
            }
        }

        // Anything left over from a worker that died takes CPU from the scan
        // about to start.
        self::reapOrphanClamscans();

        $row = [
            'scan_type'     => $type,
            'status'        => 'running',
            'started_at'    => time(),
            'scan_path'     => $path,
            'ignore_backup' => $ignoreBackup ? 1 : 0,
            'requested_by'  => $requestedBy,
        ];
        // Set at creation, so the stall timer measures from the moment the job
        // existed rather than treating a brand new job as having never
        // reported. Omitted entirely where the migration has not run, because
        // naming a column that does not exist fails the whole insert.
        if (self::hasHeartbeatColumn()) { $row['progress_at'] = time(); }
        $jobId = Database::insert('scan_jobs', $row);

        // Publish immediately. The worker is spawned below and may take a few
        // seconds to record anything; without this the customer's page shows
        // "queued" while the scan is already running, which is the confusion
        // this whole mechanism exists to remove.
        self::publishUserStatus($jobId);
        Logger::info("Scan job {$jobId}: {$type} ({$res['note']}) on " . $path);

        // Write job file so cron can pick it up
        if (!is_dir(SG_TMP)) mkdir(SG_TMP, 0750, true);
        file_put_contents(SG_TMP . '/current_job.json', json_encode([
            'id'   => $jobId,
            'path' => $path,
            'type' => $type,
        ]));

        // Launch async via background process with CPU throttling
        $nice = self::getCpuNice();
        /* The close-list is what stops this child inheriting the caller's
         * open descriptors -- including UserScanRequest's pickup lock, which
         * it held for two and a half days on the production server because
         * clamscan had a copy of the descriptor. See fdsAboveStderr(). */
        $cmd  = sprintf(
            'nice -n%d %s %s/backend/cron/scan.php --job-id=%d --path=%s > %s/scan_%d.log 2>&1%s &',
            $nice,
            escapeshellarg(self::phpBinary()),
            SG_ROOT,
            $jobId,
            escapeshellarg($path),
            SG_LOGS,
            $jobId,
            self::closeFdSuffix()
        );
        exec($cmd);

        return $jobId;
    }

    /**
     * Run ClamAV scan on a path (synchronous, used by cron)
     */
    /**
     * Resolve the clamscan binary.
     *
     * The CLAMSCAN_BIN constant is /usr/bin/clamscan, but cPanel ships ClamAV at
     * /usr/local/cpanel/3rdparty/bin/clamscan. The installer detects the real
     * location and stores it in the clamscan_path setting — which this used to
     * ignore, so on every cPanel server ClamAV was installed and then silently
     * never used, with scans quietly falling back to the pattern engine.
     */
    public static function clamscanBin(): ?string {
        $stored = (string)Database::setting('clamscan_path', '');
        if ($stored !== '' && is_executable($stored)) { return $stored; }
        if (is_executable(CLAMSCAN_BIN)) { return CLAMSCAN_BIN; }
        foreach (['/usr/bin/clamscan', '/usr/local/bin/clamscan',
                  '/usr/local/cpanel/3rdparty/bin/clamscan', '/opt/clamav/bin/clamscan'] as $p) {
            if (is_executable($p)) { return $p; }
        }
        return null;
    }

    /* ══ Scan engine: clamd when it is reachable (SERV-52) ══════════════════
     *
     * Measured on a production host, a full /home scan ran at about 1.5
     * files/s. Every batch started a new clamscan, and every clamscan loads
     * the whole signature database -- around a gigabyte, tens of seconds --
     * before it reads a single file. A clamd with that database already in
     * memory was running on the same host and nothing used it.
     *
     * The rule for choosing it is the house rule: clamd is used only when
     * every reason it might scan LESS than clamscan has been ruled out. Any
     * doubt -- no binary, no config, no socket, no PONG, smaller limits, a
     * file type switched off, an exclusion -- means clamscan, exactly as in
     * 4.40.0, and the reason is logged.
     *
     * Since SERV-62 there are three engines, tried in this order: our own
     * clamd (OwnClamd, started for the scan, with clamscan's settings and the
     * CPU limit), the server's shared clamd under the rule above, clamscan.
     */

    /** What the clamscan path passes on its command line. clamd must not be below it. */
    private const CLAM_MAX_FILESIZE = 52428800;    // --max-filesize=50M
    private const CLAM_MAX_SCANSIZE = 209715200;   // --max-scansize=200M
    /** clamscan passes neither of these, so it runs on the compiled defaults. */
    private const CLAM_MAX_RECURSION = 17;
    private const CLAM_MAX_FILES     = 10000;
    /** The liveness probe: once per job, never per batch. */
    private const CLAMD_PROBE_SECONDS = 5;
    /** --multiscan on the clamd path. Decided by the docker parity run; see CHANGELOG. */
    private const CLAMD_MULTISCAN = false;

    /** Where clamd.conf is looked for, in order. Replaced only by tests. */
    private static $clamdConfPaths = [
        '/usr/local/cpanel/3rdparty/etc/clamd.conf',
        '/etc/clamd.d/scan.conf',
        '/etc/clamd.conf',
    ];

    /** DEVELOPMENT ONLY: point the clamd.conf search somewhere else. */
    public static function setClamdConfPaths(array $paths): void { self::$clamdConfPaths = $paths; }

    /**
     * The engine for the job this instance is running.
     *
     * 'kind' is own | shared | clamscan. 'settled' means it will not be chosen
     * again for this job; a job that has not shown it is big enough for our own
     * clamd is not settled yet.
     *
     * @var array{job:int,engine:string,bin:?string,conf:?string,socket:?string,multiscan:bool,reason:string}|null
     */
    private $engine = null;

    /** Files handed to an engine or waiting to be, for job $sizeJob. */
    private $jobFiles = 0;
    private $sizeJob = 0;
    /** @var array{files:int,bytes:int} Dovecot mdbox storage of the current account not given to ClamAV */
    private $mailSkipped = ['files' => 0, 'bytes' => 0];
    /** @var array{job:int,bytes:int} bytes handed to the engine so far in this job, for the panel */
    private static $bytesDone = ['job' => 0, 'bytes' => 0];

    /**
     * A Dovecot mdbox storage file: <home>/mail/.../storage/m.<n>.
     *
     * Each is a container of many messages, rotated at about 10 MB, and cPanel
     * stores every mailbox this way. A quick sweep spent most of its hours
     * handing these to ClamAV, 10 MB at a time, for a web server's malware
     * scan: web shells, droppers and injected PHP do not live in mail storage,
     * and Exim's own scanning is the place for attachments. Skipped unless
     * scan_mail_storage is 'scan'; every skipped file and byte is counted and
     * logged per account, so the scan never implies it read them. Our own
     * rules still see the path (kitCheck runs first).
     */
    public static function isMailStorage(string $path): bool
    {
        return preg_match('#/mail/(?:[^/]+/){0,4}storage/m\.\d+$#', str_replace('\\', '/', $path)) === 1;
    }

    /** Whether mdbox storage goes to ClamAV. Default 'skip'; 'scan' restores the old behaviour. */
    public static function scansMailStorage(): bool
    {
        return Database::setting('scan_mail_storage', 'skip') === 'scan';
    }

    /** @return array{job:int,bytes:int} */
    public static function bytesDone(): array { return self::$bytesDone; }

    /** Seconds this job spent waiting for a daemon to load. Not scanning time. */
    private $engineWaited = 0.0;

    /**
     * Files the last batch actually got a result for, from either engine.
     * A batch abandoned by timeout(1) returns a result only for the files it
     * printed FOUND for; the rest are not scanned and are not counted.
     */
    private $batchScanned = 0;

    /** Files of this job that have no result yet. Tried again when the job ends. */
    private $unscannedFiles = 0;

    /* ── One slow file (SERV-65) ── */
    /** A batch ends at scan_batch_size files or at this many bytes. */
    private const BATCH_BYTES   = 268435456;
    /** A group of a batch that was cut off gets 30 s plus 1 s per MB, at most this. */
    private const GROUP_SECS    = 120;
    /** Taking one batch apart may last this long; then the scan goes on. */
    private const SPLIT_SECS    = 900;
    /** clamscan reads all signatures before its first file. Not the file's fault. */
    private const LOAD_SECS     = 90;
    /** The second try at the end of the job, all files together. */
    private const LATE_SECS     = 7200;
    /** On clamscan because no daemon answered: ask again after this. */
    private const ENGINE_RETRY  = 600;
    /** Our own daemon was started again this often within ENGINE_REST: left alone as long. */
    private const ENGINE_STARTS = 3;
    private const ENGINE_REST   = 3600;

    /** @var array<string,array{why:string,secs:float,alone:bool,acct:string}> for the end of the job */
    private $late = [];
    /** @var array<string,int> account => files not even kept in that list */
    private $lateMore = [];
    /** @var string the account being walked, for the line about files not scanned */
    private $acctNow = '';
    /** @var int[] when our own daemon was started again in this job */
    private $restarts = [];
    /** @var array<string,string>|null files that slowed earlier scans */
    private $slowKnown = null;
    /** @var array<string,bool> engine binaries that print a line per file */
    private $talks = [];
    /** @var array{0:int,1:int}|null files and threats before the running batch */
    private $progress = null;
    /** @var array how fast this process's job goes, see speed() */
    private static $speed = [];

    /** @var string|null the file the rules are reading now, for closeAfterFatal() */
    private static $reading = null;
    /** @var int the job told which checks do not run beside ClamAV */
    private $saidNotRun = 0;
    /** @var int files of the current path the rules could not judge (SERV-72) */
    private $uncheckedFiles = 0;
    /** @var string[] the first few of them, for the job's reason */
    private $uncheckedNames = [];
    /** Files of one path named in the log; the rest are only counted. */
    private const UNCHECKED_LOG = 20;

    /**
     * A file the rules could not judge: unreadable, over the size limit, or a
     * rule that failed on it. Counted, so the job's reason says the account
     * was not fully checked. A file that is simply gone is not one of these.
     */
    private function noteUnchecked(string $file, string $why): void
    {
        clearstatcache(true, $file);
        if (!@file_exists($file) && !@is_link($file)) { return; }
        $this->uncheckedFiles++;
        if (count($this->uncheckedNames) < 2) {
            $f = str_replace(DIRECTORY_SEPARATOR, '/', $file);
            $this->uncheckedNames[] = $this->walkRoot !== '' && strpos($f, $this->walkRoot . '/') === 0
                ? substr($f, strlen($this->walkRoot) + 1) : $f;
        }
        if ($this->uncheckedFiles <= self::UNCHECKED_LOG) {
            Logger::warn('Not fully checked by the rules: ' . $file . ' -- ' . $why);
        }
    }

    /** Count the file when a rule failed on it and no other rule acted. */
    private function noteRuleErrors(string $file, ?array $h): void
    {
        $e = Heuristics::unchecked();
        if ($e && ($h === null || !empty($h['report_only']))) { $this->noteUnchecked($file, implode('; ', $e)); }
    }

    /** A file's content for the rules, or null (and counted) when it cannot be had. */
    private function readForRules(string $file): ?string
    {
        $size = @filesize($file);
        if ($size !== false && $size > SCAN_MAX_SIZE) {
            $this->noteUnchecked($file, 'over the ' . SCAN_MAX_SIZE . '-byte limit');
            return null;
        }
        $content = $size === false ? false : AccountRead::contents($file);
        if ($content === false) { $this->noteUnchecked($file, 'it could not be read'); return null; }
        return $content;
    }

    /**
     * Called as the scan process dies of an error PHP cannot catch, memory
     * above all. Without it the job stayed "running" until the watchdog found
     * it, and nobody was told which file did it or that the rest was not read.
     */
    /**
     * The end of a scan job, for scan.php: status, count, reason, the
     * customer's page, the cron log.
     *
     * Each write is retried while the database is locked (Database::busyRetry).
     * Job 12706 read all of /home in 12 hours and then lost all of this to
     * "database is locked" at the 16:00 cron tick: its findings were saved, one
     * by one, while it read, but it ended as 'error', with no reason, no count
     * and no 'incomplete' list. A failure names the step that failed.
     *
     * @param string[] $incomplete accounts not fully scanned
     */
    public static function finishJob(int $jobId, array $threats, array $incomplete, int $pathCount, int $ms): void
    {
        $step = ''; $saved = false;
        $try = function (string $what, callable $fn) use (&$step) {
            $step = $what;
            return Database::busyRetry($fn);
        };
        try {
            // files_scanned is written incrementally by the scan itself. It used to be
            // overwritten here with countFiles($scanPath) -- a fresh directory walk
            // performed AFTER the scan, which counted what was present rather than what
            // was examined, and only ever appeared once the job had already finished.
            $files = (int) ($try('file count', function () use ($jobId) {
                return Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$jobId]); })['files_scanned'] ?? 0);

            // A cancelled scan stops mid-way and returns what it found so far. Writing
            // 'done' over that would report a partial scan as a complete one.
            // 'halted' is still read for the rows an earlier build wrote. A quick scan
            // that hit a bound, or could not open an account, has not looked at
            // everything: finalStatus() writes 'incomplete' with the reason.
            $row = $try('status', function () use ($jobId) { return Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$jobId]); });
            [$endStatus, $why] = self::finalStatus((string) ($row['status'] ?? ''), $incomplete, $pathCount);
            if ($why !== '') {
                $try('reason', function () use ($why, $jobId) {
                    Database::query('UPDATE scan_jobs SET stop_reason=? WHERE id=?', [$why, $jobId]); });
                Logger::warn("scan.php: job $jobId $why");
            }

            // threats_found comes from the TABLE, not from this process's count:
            // job 12457 recorded 32,003 of 154,323. The rows are the fact.
            $try('final status', function () use ($jobId, $endStatus, $threats) {
                $found = (int) (Database::fetchOne(
                    'SELECT COUNT(*) AS c FROM threats WHERE scan_job_id=?', [$jobId])['c'] ?? count($threats));
                Database::query('UPDATE scan_jobs SET status=?,finished_at=?,threats_found=? WHERE id=?',
                                [$endStatus, time(), $found, $jobId]);
            });
            $saved = true;
            $try('last scan time', function () { Database::setSetting('last_scan', (string) time()); });

            // Tell the customer's page it has finished, rather than leave it on
            // "running" until the next report a quarter of an hour later.
            $try('customer page', function () use ($jobId) { self::publishUserStatus($jobId); });

            $msg = count($threats) . " threat(s) found in $files files";
            Logger::info("scan.php: Job $jobId done -- $msg ({$ms}ms)");
            $try('cron log', function () use ($jobId, $msg, $ms) {
                Database::insert('cron_log', ['job_name' => "scan_$jobId", 'status' => 'ok',
                                              'message' => $msg, 'duration_ms' => $ms, 'ran_at' => time()]); });
        } catch (Throwable $e) {
            // Once the status is saved the scan has ended as it should: a lost
            // log line must not turn it into 'error'.
            if ($saved) { Logger::error("scan.php: Job $jobId: could not save the $step -- " . $e->getMessage()); return; }
            throw new RuntimeException("while saving the $step: " . $e->getMessage(), 0, $e);
        }
    }

    /**
     * A scan job that ended on an exception: 'error', and why, in the row.
     * The reason is added to one already there (an 'incomplete' list).
     */
    public static function failJob(int $jobId, Throwable $e, int $ms): void
    {
        $why = 'the scan ended on an error: ' . substr($e->getMessage(), 0, 300);
        Logger::error("scan.php: Job $jobId failed -- " . $e->getMessage());
        try {
            Database::busyRetry(function () use ($jobId, $why) {
                Database::query("UPDATE scan_jobs SET status='error', finished_at=?,
                                 stop_reason = CASE WHEN COALESCE(stop_reason,'') = '' THEN ? ELSE stop_reason || '; ' || ? END WHERE id=?",
                                [time(), $why, $why, $jobId]);
            });
            // A failure is still an answer. Leaving the page on "running" is not.
            Database::busyRetry(function () use ($jobId) { self::publishUserStatus($jobId); });
            Database::busyRetry(function () use ($jobId, $e, $ms) {
                Database::insert('cron_log', ['job_name' => "scan_$jobId", 'status' => 'error',
                                              'message' => $e->getMessage(), 'duration_ms' => $ms, 'ran_at' => time()]); });
        } catch (Throwable $x) {
            Logger::error("scan.php: Job $jobId: could not record the failure either -- " . $x->getMessage());
        }
    }

    public static function closeAfterFatal(int $jobId, ?array $err): bool
    {
        if (!$err || !in_array((int) ($err['type'] ?? 0), [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true)) {
            return false;
        }
        @ini_set('memory_limit', '-1');
        $why = 'the scan stopped on an error and the remaining files were not scanned: '
             . substr((string) ($err['message'] ?? ''), 0, 200)
             . (self::$reading !== null ? ' (while reading ' . self::$reading . ')' : '');
        Logger::error("Scan job {$jobId}: {$why}");
        $n = Database::query("UPDATE scan_jobs SET status='error', finished_at=?, stop_reason=? WHERE id=? AND status='running'",
                             [time(), $why, $jobId])->rowCount();
        if ($n > 0) { self::publishUserStatus($jobId); }
        return $n > 0;
    }

    /**
     * Resolve clamdscan the way clamscanBin() resolves clamscan: the
     * clamdscan_path setting, then cPanel's 3rdparty copy, then the usual
     * system locations.
     */
    public static function clamdscanBin(): ?string
    {
        $stored = (string) Database::setting('clamdscan_path', '');
        if ($stored !== '' && is_executable($stored)) { return $stored; }
        foreach (['/usr/local/cpanel/3rdparty/bin/clamdscan', '/usr/bin/clamdscan',
                  '/usr/local/bin/clamdscan'] as $p) {
            if (is_executable($p)) { return $p; }
        }
        return null;
    }

    /**
     * clamd.conf as key => value. Keys clamd allows more than once
     * (ExcludePath) come back as a list. Comments and blank lines dropped.
     *
     * @return array<string,string|string[]>
     */
    public static function parseClamdConf(string $text): array
    {
        $out = [];
        foreach (preg_split('/\r?\n/', $text) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') { continue; }
            $parts = preg_split('/\s+/', $line, 2);
            $key   = $parts[0];
            $val   = isset($parts[1]) ? trim($parts[1], " \t\"'") : '';
            if ($key === 'ExcludePath') { $out[$key][] = $val; continue; }
            $out[$key] = $val;
        }
        return $out;
    }

    /**
     * A clamd size value in bytes: "50M", "100K", "2G", "1048576". 0 means
     * no limit, as in ClamAV. Null for anything unreadable.
     */
    public static function clamSize(string $v): ?int
    {
        if (!preg_match('/^\s*(\d+)\s*([kKmMgG]?)[bB]?\s*$/', $v, $m)) { return null; }
        $n = (int) $m[1];
        switch (strtolower($m[2])) {
            case 'k': return $n * 1024;
            case 'm': return $n * 1048576;
            case 'g': return $n * 1073741824;
        }
        return $n;
    }

    /**
     * ClamAV's compiled-in limits for a daemon version string.
     *
     * Checked with `clamconf` on the docker image's ClamAV 1.4.7: a config
     * that omits them gets MaxFileSize 100M, MaxScanSize 400M, MaxRecursion
     * 17, MaxFiles 10000. Older ClamAV shipped 25M / 100M. Only 1.0 and
     * later -- the LTS line cPanel ships -- is credited with the larger
     * values; anything older or unreadable gets the old, smaller ones, so a
     * daemon whose defaults cannot be established is never assumed to be at
     * least as thorough as clamscan, and is not used.
     *
     * @return array{MaxFileSize:int,MaxScanSize:int,MaxRecursion:int,MaxFiles:int}
     */
    public static function clamdDefaultLimits(string $version): array
    {
        $new = false;
        if (preg_match('/ClamAV\s+(\d+)\.(\d+)/', $version, $m)) {
            $new = (int) $m[1] >= 1;
        }
        return [
            'MaxFileSize'  => $new ? 104857600 : 26214400,
            'MaxScanSize'  => $new ? 419430400 : 104857600,
            'MaxRecursion' => self::CLAM_MAX_RECURSION,
            'MaxFiles'     => self::CLAM_MAX_FILES,
        ];
    }

    /**
     * Why this clamd would scan less than clamscan does, or null if it would not.
     *
     * Limits first (spec requirement 4): a smaller MaxFileSize means a file
     * clamscan reads is skipped by clamd and reported as nothing at all.
     * Then the settings that make clamd skip content outright -- a file type
     * switched off, an ExcludePath -- and DetectPUA, which clamscan does not
     * enable and which would make the two engines disagree in the other
     * direction. Each is a silent difference in results, which is what the
     * request said must not happen.
     *
     * @param array<string,string|string[]> $conf
     */
    public static function clamdScanProblem(array $conf, string $version): ?string
    {
        $def  = self::clamdDefaultLimits($version);
        $need = [
            'MaxFileSize'  => self::CLAM_MAX_FILESIZE,
            'MaxScanSize'  => self::CLAM_MAX_SCANSIZE,
            'MaxRecursion' => self::CLAM_MAX_RECURSION,
            'MaxFiles'     => self::CLAM_MAX_FILES,
        ];
        foreach ($need as $key => $min) {
            if (isset($conf[$key]) && is_string($conf[$key])) {
                $have = $key === 'MaxRecursion' || $key === 'MaxFiles'
                      ? (preg_match('/^\s*\d+\s*$/', $conf[$key]) ? (int) $conf[$key] : null)
                      : self::clamSize($conf[$key]);
                if ($have === null) { return "clamd {$key} '{$conf[$key]}' unreadable"; }
            } else {
                $have = $def[$key];
            }
            // 0 is "no limit" in ClamAV, which is never below ours.
            if ($have !== 0 && $have < $min) {
                return "clamd {$key} {$have} below the clamscan limit {$min}";
            }
        }
        foreach (['ScanArchive', 'ScanPE', 'ScanELF', 'ScanOLE2', 'ScanPDF', 'ScanSWF',
                  'ScanXMLDOCS', 'ScanHWP3', 'ScanHTML', 'ScanMail', 'Bytecode',
                  // PhishingScanURLs was not checked in 4.40.1. With it off a mail file
                  // with a spoofed link, which clamscan reports, came back clean.
                  'PhishingSignatures', 'PhishingScanURLs', 'HeuristicAlerts',
                  'AlgorithmicDetection'] as $key) {
            if (isset($conf[$key]) && is_string($conf[$key])
                && in_array(strtolower($conf[$key]), ['no', 'false', 'off', '0'], true)) {
                return "clamd {$key} is off, clamscan scans it";
            }
        }
        if (!empty($conf['ExcludePath'])) {
            return 'clamd has ExcludePath set, clamscan excludes nothing';
        }
        if (isset($conf['DetectPUA']) && is_string($conf['DetectPUA'])
            && in_array(strtolower($conf['DetectPUA']), ['yes', 'true', 'on', '1'], true)) {
            return 'clamd DetectPUA is on, clamscan runs without it';
        }
        return null;
    }

    /**
     * Can this scan use the server's SHARED clamd, and if not, why not.
     *
     * Read-only towards it: its config is read, and it is sent PING and
     * VERSION. Nothing here or anywhere else writes that config, signals that
     * daemon or changes its priority -- it checks the server's mail.
     *
     * A raw PING on the socket rather than `clamdscan --ping`: --ping only
     * exists from ClamAV 0.103, and the socket answers the same question on
     * every version. VERSION comes from the DAEMON, because it is the
     * daemon's compiled defaults that apply to anything its config omits.
     *
     * @return array{engine:string,bin:?string,conf:?string,socket:?string,multiscan:bool,reason:string}
     */
    public static function selectScanEngine(): array
    {
        $no = function (string $why): array {
            return ['engine' => 'clamscan', 'bin' => null, 'conf' => null, 'socket' => null,
                    'multiscan' => false, 'reason' => $why];
        };

        $bin = self::clamdscanBin();
        if ($bin === null) { return $no('no clamdscan binary'); }

        $conf = null;
        foreach (self::$clamdConfPaths as $p) {
            if (is_file($p) && is_readable($p)) { $conf = $p; break; }
        }
        if ($conf === null) { return $no('no clamd config file'); }

        $c = self::parseClamdConf((string) @file_get_contents($conf, false, null, 0, 262144));
        // --fdpass needs a local socket; a TCP-only clamd cannot take a descriptor.
        $socket = isset($c['LocalSocket']) && is_string($c['LocalSocket']) ? $c['LocalSocket'] : '';
        if ($socket === '') { return $no('clamd config ' . $conf . ' names no LocalSocket'); }
        if (!file_exists($socket)) { return $no('clamd socket ' . $socket . ' does not exist'); }

        $pong = OwnClamd::talk($socket, 'PING', self::CLAMD_PROBE_SECONDS);
        if ($pong !== 'PONG') { return $no('clamd ping failed'); }

        if (!self::clamdscanUsable($bin)) { return $no('clamdscan lacks --fdpass or --file-list'); }

        $version = (string) OwnClamd::talk($socket, 'VERSION', self::CLAMD_PROBE_SECONDS);
        $problem = self::clamdScanProblem($c, $version);
        if ($problem !== null) { return $no($problem); }

        return ['engine' => 'clamd', 'bin' => $bin, 'conf' => $conf, 'socket' => $socket,
                'multiscan' => self::CLAMD_MULTISCAN, 'reason' => ''];
    }

    /** Can this clamdscan pass descriptors and read a file list? */
    private static function clamdscanUsable(string $bin): bool
    {
        $r = BoundedRun::argv([$bin, '--help'], self::CLAMD_PROBE_SECONDS);
        $help = $r['out'] . $r['err'];
        return strpos($help, '--fdpass') !== false && strpos($help, '--file-list') !== false;
    }

    /**
     * The engine for $jobId: our own clamd, then the shared one, then clamscan.
     *
     * $large says the job has shown more than two batches of files. Until then
     * our own clamd is used if it is already running, but not started: loading
     * a gigabyte of signatures for a few hundred files costs more than it
     * saves. The choice is made at most twice per job -- once small, once
     * large -- and each is logged.
     */
    private function scanEngine(int $jobId, bool $large): array
    {
        if ($this->engine !== null && $this->engine['job'] === $jobId
            && (!$large || !empty($this->engine['settled']))) { return $this->engine; }

        $cli   = self::clamdscanBin();
        $small = 'only ' . $this->jobFiles . ' file(s), not started for a scan this small';
        $t0    = microtime(true);
        $beat  = time();
        $tick  = function () use ($jobId, &$beat): bool {
            if (time() - $beat >= 30) { $beat = time(); self::heartbeat($jobId); }
            return !self::isCancelled($jobId);
        };
        if ($cli === null) {
            $own = ['ok' => false, 'reason' => 'no clamdscan binary'];
        } elseif (!self::clamdscanUsable($cli)) {
            $own = ['ok' => false, 'reason' => 'clamdscan lacks --fdpass or --file-list'];
        } else {
            $own = OwnClamd::acquire((string) self::clamscanBin(), $large, $small, $tick);
        }
        // The time limits bound the walk. Waiting for signatures to load is not
        // walking, and at a low CPU limit it could use up an account's share.
        $waited = microtime(true) - $t0;
        $this->engineWaited += $waited;
        if ($this->walkBound !== null) {
            $this->walkBound['deadline']  += $waited;
            $this->walkBound['sweep_end'] += $waited;
        }

        $shared = self::selectScanEngine();
        if ($own['ok']) {
            $e = ['engine' => 'clamd', 'kind' => 'own', 'bin' => $cli, 'conf' => $own['conf'],
                  'socket' => $own['socket'], 'multiscan' => false, 'pct' => $own['pct'], 'max' => $own['max'] ?? null, 'reason' => '',
                  'shared' => $shared['engine'] === 'clamd' ? 'a CPU limit cannot cover it' : $shared['reason']];
        } elseif ($shared['engine'] === 'clamd') {
            $e = $shared + ['kind' => 'shared', 'own' => $own['reason']];
        } else {
            $e = $shared;
            $e['kind']   = 'clamscan';
            $e['reason'] = 'own clamd: ' . $own['reason'] . '; shared clamd: ' . self::shortReason($shared['reason']);
        }
        $e['job']     = $jobId;
        $e['settled'] = $large || $own['ok'];
        $this->engine = $e;
        Logger::info("Scan job {$jobId}: " . self::engineLine($e));
        self::recordEngine($jobId, $e);
        return $e;
    }

    /** "clamd PhishingSignatures is off, clamscan scans it" as "PhishingSignatures is off". */
    private static function shortReason(string $why): string
    {
        return (string) preg_replace(['/^clamd (?=[A-Z])/', '/, clamscan scans it$/'], '', $why);
    }

    /**
     * The log line. One of:
     *   scan engine: own clamd (cpu limit 30% of one core; shared clamd not used: why)
     *   scan engine: shared clamd (socket /x; cpu limit not applied; own clamd: why)
     *   scan engine: clamscan (own clamd: why; shared clamd: why)
     */
    public static function engineLine(array $e): string
    {
        if ($e['engine'] !== 'clamd') { return 'scan engine: clamscan (' . $e['reason'] . ')'; }
        if (($e['kind'] ?? 'shared') === 'own') {
            return 'scan engine: own clamd ('
                 . ($e['pct'] === null ? 'no cpu limit' : 'cpu limit ' . $e['pct'] . '% of one core'
                    . (($e['max'] ?? 0) > $e['pct'] ? ', up to ' . $e['max'] . '% when the server is quiet' : ''))
                 . '; shared clamd not used: ' . self::shortReason((string) ($e['shared'] ?? '')) . ')';
        }
        return 'scan engine: shared clamd (socket ' . $e['socket'] . ($e['multiscan'] ? ', multiscan' : '')
             . '; cpu limit not applied' . (isset($e['own']) ? '; own clamd: ' . $e['own'] : '') . ')';
    }

    /**
     * Note on the job what is scanning it and what limits that process, for the
     * panel. The panel used to show the host's cap mechanism whatever was doing
     * the work, and said "In force" over an uncapped shared clamd.
     */
    private static function recordEngine(int $jobId, array $e): void
    {
        self::$speed['why'] = (string) ($e['fell'] ?? '');
        $kind = $e['kind'] ?? 'clamscan';
        if ($kind === 'own') {
            $cap = $e['pct'] === null ? 'none' : 'quota';
            $pct = $e['pct'];
        } elseif ($kind === 'shared') {
            $cap = 'none'; $pct = null;
        } elseif ($kind === 'pattern') {
            $cap = 'nice'; $pct = null;
        } else {
            self::cpuCapPrefix();
            $cap = (string) Database::setting('scan_cpu_cap_mode', 'nice');
            $pct = max(10, min(100, (int) (Database::setting('cpu_limit_percent') ?? 50)));
        }
        try {
            Database::query('UPDATE scan_jobs SET scan_engine = ? WHERE id = ?',
                            [json_encode(['kind' => $kind, 'cap' => $cap, 'pct' => $pct, 'max' => $kind === 'own' ? ($e['max'] ?? null) : null, 'since' => time(),
                                          'why' => (string) ($e['fell'] ?? '')]), $jobId]);
        } catch (Throwable $x) {
            // Before the migration: the panel says it does not know.
        }
    }

    /**
     * What is limiting the scans running now, or the last one, for the panel.
     *
     * For our own clamd the limit is read back from the kernel each time, so a
     * daemon that died or lost its quota is reported as unknown and never as
     * limited. 'cap' is quota | cpulimit | nice | off | none | unknown.
     *
     * @return array{running:bool,scans:array<int,array{job:int,kind:string,cap:string,pct:?int}>}
     */
    public static function engineReport(): array
    {
        $out = ['running' => false, 'scans' => []];
        try {
            $busy = Database::fetchOne("SELECT id FROM scan_jobs
                                         WHERE status IN ('running','pending','cancelling') LIMIT 1");
            $rows = $busy ? self::liveScans() : [];
            $out['running'] = (bool) $rows;
            if (!$rows) {
                $rows = Database::fetchAll("SELECT * FROM scan_jobs WHERE status
                    NOT IN ('running','pending','cancelling','skipped') ORDER BY id DESC LIMIT 1");
            }
        } catch (Throwable $e) {
            return $out;
        }
        foreach ($rows as $r) {
            $e   = json_decode((string) ($r['scan_engine'] ?? ''), true);
            $one = ['job'  => (int) $r['id'],
                    'kind' => is_array($e) ? (string) ($e['kind'] ?? 'unknown') : 'unknown',
                    'cap'  => is_array($e) ? (string) ($e['cap'] ?? 'unknown') : 'unknown',
                    'pct'  => is_array($e) && isset($e['pct']) ? (int) $e['pct'] : null,
                    'max'  => is_array($e) && isset($e['max']) ? (int) $e['max'] : null,
                    'since'     => is_array($e) ? (int) ($e['since'] ?? 0) : 0,
                    'files'     => (int) ($r['files_scanned'] ?? 0),
                    'unscanned' => (int) ($r['files_unscanned'] ?? 0),
                    'paused'    => $out['running'] && Database::setting('scan_paused_for_backup', '0') === '1',
                    'speed'     => json_decode((string) ($r['scan_speed'] ?? ''), true) ?: null];
            if ($out['running'] && $one['kind'] === 'own') {
                $f = OwnClamd::inForce();
                $one['cap'] = !$f['known'] ? 'unknown' : ($f['pct'] === null ? 'none' : 'quota');
                $one['pct'] = $f['pct'];
            }
            $out['scans'][] = $one;
        }
        return $out;
    }

    /** Say the worker is alive without touching the counters. */
    private static function heartbeat(int $jobId): void
    {
        if (!self::hasHeartbeatColumn()) { return; }
        Database::query('UPDATE scan_jobs SET progress_at = ? WHERE id = ?', [time(), $jobId]);
    }

    /**
     * A PHP binary that certainly exists.
     *
     * The scan worker was launched with a bare `php`, which relies on PATH. The
     * API runs under cpsrvd, whose environment is not a login shell, and on
     * cPanel the `php` that PATH resolves to may not be an EasyApache build at
     * all. PHP_BINARY is whatever is running this code right now, so it is the
     * one interpreter guaranteed to work.
     */
    public static function phpBinary(): string
    {
        // PHP_BINARY is whatever is executing right now -- and under cpsrvd that
        // is php-cgi, which REFUSES to run a script handed to it on the command
        // line ("Security Alert! The PHP CGI cannot be accessed directly")
        // unless REDIRECT_STATUS is set. So the background scan was launched
        // with an interpreter that exited immediately, the job row stayed at
        // zero, and the scan appeared to do nothing at all.
        //
        // Fixing the bare `php` in 3.20.0 replaced "might not be on PATH" with
        // "is definitely the wrong SAPI". A CLI binary is what a worker needs.
        $candidates = [];

        if (defined('PHP_BINARY') && PHP_BINARY !== '') {
            $base = basename(PHP_BINARY);
            if (strpos($base, 'cgi') === false && strpos($base, 'fpm') === false) {
                $candidates[] = PHP_BINARY;              // already a CLI binary
            } else {
                // The CLI build usually sits beside the CGI one.
                $candidates[] = preg_replace('/-?(cgi|fpm)$/', '', PHP_BINARY);
                $candidates[] = dirname(PHP_BINARY) . '/php';
            }
        }

        $candidates = array_merge($candidates, [
            '/usr/local/cpanel/3rdparty/bin/php',
            '/opt/cpanel/ea-php83/root/usr/bin/php',
            '/opt/cpanel/ea-php82/root/usr/bin/php',
            '/opt/cpanel/ea-php81/root/usr/bin/php',
            '/usr/bin/php',
            '/usr/local/bin/php',
        ]);
        // SERV-140: plain Linux names PHP by version (Debian /usr/bin/php8.2)
        // or under remi; newest first. Bounded by the glob of one directory.
        $ver = array_filter(array_merge(glob('/usr/bin/php[0-9]*') ?: [], glob('/opt/remi/php*/root/usr/bin/php') ?: []),
                            function ($p) { return !preg_match('/(?:cgi|fpm)$/', $p); });
        rsort($ver);
        $candidates = array_merge($candidates, array_slice($ver, 0, 20));

        foreach ($candidates as $cand) {
            if ($cand !== '' && is_executable($cand) && self::isCliBinary($cand)) {
                return $cand;
            }
        }
        return 'php';
    }

    /**
     * Does this binary run scripts as CLI?
     *
     * Asked rather than assumed from the filename: /usr/bin/php is a CGI build
     * on some cPanel servers, and a worker launched with it dies on the first
     * line with no output anyone reads.
     */
    private static function isCliBinary(string $bin): bool
    {
        $out = BoundedRun::lines(BoundedRun::shell(escapeshellarg($bin) . ' -r "echo PHP_SAPI;" 2>/dev/null', 15)['out']);
        return trim($out[0] ?? '') === 'cli';
    }

    /** True when a signature database exists — clamscan is unusable without one. */
    public static function clamSignaturesPresent(): bool {
        foreach (['/var/lib/clamav', '/usr/local/share/clamav', '/usr/share/clamav',
                  '/usr/local/cpanel/3rdparty/share/clamav'] as $d) {
            foreach (['main.cvd', 'main.cld', 'daily.cvd', 'daily.cld'] as $f) {
                if (is_file($d . '/' . $f)) { return true; }
            }
        }
        return false;
    }

    /** Seconds between status files while a scan is running. */
    private const STATUS_EVERY = 5;

    /**
     * Write progress to the job row.
     *
     * files_scanned was only written once, at the very end of the scan, and
     * even then it was countFiles() re-walking the directory afterwards rather
     * than a count of what had been examined. So the UI read 0 for the entire
     * duration of a scan and the dashboard stayed empty — reported as "I ran a
     * scan and nothing updated".
     *
     * Cheap enough to call every batch: one UPDATE against a single row.
     */
    public static function recordProgress(int $jobId, int $filesScanned, int $threatsFound): void
    {
        if ($jobId <= 0) { return; }
        self::speed($jobId, $filesScanned);
        // The heartbeat rides along with the counters: the same statement, the
        // same cadence, no extra write. Without it a worker that is ALIVE and
        // no longer working cannot be told from one that is scanning, which is
        // the other half of a row that sat at 'running' for 57 hours.
        if (self::hasHeartbeatColumn()) {
            Database::query(
                'UPDATE scan_jobs SET files_scanned = ?, threats_found = ?,'
              . ' progress_at = ? WHERE id = ?',
                [$filesScanned, $threatsFound, time(), $jobId]
            );
        } else {
            // Migration has not run on this install. The counters still have
            // to be written; judgeJob() falls back to started_at.
            Database::query(
                'UPDATE scan_jobs SET files_scanned = ?, threats_found = ? WHERE id = ?',
                [$filesScanned, $threatsFound, $jobId]
            );
        }
        // Called every batch, and publishing starts a process. Every state
        // change is published where it happens; this is only the counters.
        static $last = [];
        if (time() - ($last[$jobId] ?? 0) >= self::STATUS_EVERY) {
            $last = [$jobId => time()];
            self::publishUserStatus($jobId);
        }
    }

    /**
     * Does scan_jobs carry the heartbeat column yet?
     *
     * Asked once per process, from a PRAGMA. An install whose migration has
     * not run must not fatal on every batch -- the scan is the important
     * thing, and the pid-identity rule still works without a heartbeat.
     */
    private static function hasHeartbeatColumn(): bool
    {
        static $has = null;
        if ($has !== null) { return $has; }
        $has = false;
        try {
            foreach (Database::fetchAll('PRAGMA table_info(scan_jobs)') as $col) {
                if (($col['name'] ?? '') === 'progress_at') { $has = true; break; }
            }
        } catch (Throwable $e) {
            $has = false;
        }
        return $has;
    }

    /**
     * Mirror a job's state into the requesting account's home.
     *
     * The customer's cPanel page is a different process running as a different
     * user, and the database directory is 0700 root -- deliberately, because a
     * page every hosting customer can load must not be able to reach the whole
     * server's security data. So the one job they are entitled to see has to be
     * handed to them, and a file in their own home is the only channel that
     * does not widen anything.
     *
     * Reported as: press the button, the page says "Queued", and it says that
     * for as long as you leave it there -- while the scan runs and finishes.
     *
     * Does nothing for a server-initiated scan. There is nobody to tell, and
     * writing one account's view of a server-wide sweep into their home would
     * leak the existence of work done for everyone else.
     */
    public static function publishUserStatus(int $jobId): ?string
    {
        if ($jobId <= 0) { return null; }

        $job = Database::fetchOne(
            'SELECT id,status,scan_type,files_scanned,threats_found,'
          . 'started_at,finished_at,requested_by FROM scan_jobs WHERE id=?', [$jobId]);
        if (!$job) { return null; }

        $user = trim((string) ($job['requested_by'] ?? ''));
        // '' is an older row; '@…' is the scheduler, an operator or the CLI.
        // Neither is an account with a home to publish into.
        if ($user === '' || $user[0] === '@') { return null; }

        if (!class_exists('UserReport')) {
            $lib = SG_ROOT . '/backend/lib/UserReport.php';
            if (!is_file($lib)) { return null; }
            require_once $lib;
        }

        $json = json_encode([
            'job'           => (int) $job['id'],
            'status'        => (string) $job['status'],
            'scan_type'     => (string) $job['scan_type'],
            'files_scanned' => (int) $job['files_scanned'],
            'threats_found' => (int) $job['threats_found'],
            'started_at'    => (int) $job['started_at'],
            'finished_at'   => (int) $job['finished_at'],
            // When this was written, so the page can tell a scan that is
            // working from one whose worker died without saying so.
            'updated_at'    => time(),
        ], JSON_UNESCAPED_SLASHES);
        if ($json === false) { return null; }

        // A short limit: a scan must not wait on this.
        return UserReport::writeInHome($user, 'scan-status.json', $json, null, 3);
    }

    /**
     * Directories that are never worth scanning.
     *
     * Nothing a CUSTOMER owns is on this list. Until 4.37.11 it also pruned
     * 'node_modules', '.git', '.svn', 'cache' and '.cache' by name, at every
     * depth, for every scan type. The April 2026 qTox dropper sat at
     * /home/accto/.cache/.<41 hex> -- inside a directory this list
     * told every scan, full included, never to open. A name is not a reason to
     * trust a directory: an attacker picks the name. What stays is either
     * not customer content at all (kernel pseudo-filesystems, bind-mounted
     * copies, snapshots) or ours.
     */
    private const SCAN_SKIP_DIRS = [
        'proc', 'sys', 'dev',
        // THE BIND-MOUNTED COPIES. Absent here until 4.29.8, while
        // getPhpFiles() had pruned them for a long time -- two walks over the
        // same tree with two different ideas of what to skip.
        //
        // cPanel jailshell bind-mounts a copy of the filesystem under
        // /home/virtfs for EVERY account, so walking /home here scanned every
        // customer's files once per account: on this server, 118 times over.
        // It is why a /home scan ran for fifteen hours and reported 121
        // threats, and why the one finding in the database had the path
        // /home/virtfs/... -- attributed to an "account" called virtfs, which
        // does not exist, so it appeared on nobody's page and could not be
        // acted on by anyone.
        'virtfs', '.snapshot', '.zfs', '.trash', '.cagefs',
        // Our own working directories, by name as well as by resolved path.
        //
        // The path check below is the precise one, but it depends on the
        // quarantine_dir setting still pointing where the files actually are.
        // On a server that has been renamed, or had quarantine moved and the
        // setting left behind, that assumption breaks and the scan walks
        // straight back into its own quarantine. Skipping these names costs
        // nothing -- they are ours -- and holds when the setting does not.
        '.serverscrub', '.sentinel-gate',
    ];

    /* QUICK-SCAN BOUNDS. Per account, plus one for the whole run.
     *
     * Quick covers every account's entire home directory -- mail, backups and
     * all -- so what keeps it quicker than full is that no single account can
     * take the night. The last full scan took 57h41m; a daily schedule needs a
     * sweep that ends. These figures are estimates, not measurements: Maildir
     * stores one file per message, so a mail-heavy account may hit the file
     * limit. An account that hits ANY bound is reported as incomplete and the
     * job ends 'incomplete', never 'done' -- a capped walk has not looked at
     * everything and must not be shown as clean. Full and custom scans are
     * not bounded. */
    public const QUICK_MAX_FILES       = 1000000; // files walked per account
    public const QUICK_MAX_DEPTH       = 25;      // directory levels below $HOME
    public const QUICK_ACCOUNT_SECONDS = 3600;    // wall-clock per account
    public const QUICK_SWEEP_SECONDS   = 72000;   // wall-clock for the whole run (20h)

    /** Test hook, as setCpanelUsersDir(): lets a fixture trip a bound in seconds. */
    private static ?array $quickBoundsOverride = null;

    public static function setQuickBounds(?array $b): void { self::$quickBoundsOverride = $b; }

    /** @return array{files:int,depth:int,account_seconds:int,sweep_seconds:int} */
    public static function quickBounds(): array
    {
        $d = [
            'files'           => self::QUICK_MAX_FILES,
            'depth'           => self::QUICK_MAX_DEPTH,
            'account_seconds' => self::QUICK_ACCOUNT_SECONDS,
            'sweep_seconds'   => self::QUICK_SWEEP_SECONDS,
        ];
        return self::$quickBoundsOverride ? array_merge($d, self::$quickBoundsOverride) : $d;
    }

    /** The bound on the walk in progress; null means unbounded (full, custom). */
    private ?array $walkBound = null;

    /** Which bound the current walk hit, '' while none has. */
    private string $boundHit = '';

    /* EVERY SCAN TYPE IS BOUNDED IN DEPTH. Full, custom and per-user scans had
     * no bound at all, so a chain of directories as deep as the filesystem
     * allows was walked to the bottom, twice. 64 levels is far below anything
     * a real site needs and far above anything one has. Quick keeps 25. */
    public const FULL_MAX_DEPTH = 64;

    /* ANOMALOUS DIRECTORY TREES. The web-shell kit of December 2026 left one
     * account with about 1,000,000 empty nested directories under a fake
     * "well-known". Files are what the walk bounds counted, so a million
     * directories cost a quick scan its whole hour and a full scan walked every
     * one of them. A subtree is cut once this many directories have been walked
     * in it with fewer than one regular file per ANOMALY_MIN_FILES_PER of them.
     * The cut is reported as a finding and the job is incomplete: a tree that
     * was not walked is never shown as clean. */
    public const ANOMALY_MIN_DIRS      = 10000;
    public const ANOMALY_MIN_FILES_PER = 100;
    /** Files of its own that keep a directory from being cut in place of its junk child. */
    public const ANOMALY_KEEP_FILES    = 10;

    /** Test hook, as setQuickBounds(): lets a fixture trip the cut with a few dozen directories. */
    private static ?array $anomalyOverride = null;

    public static function setAnomalyBounds(?array $b): void { self::$anomalyOverride = $b; }

    /** @return array{dirs:int,files_per:int,keep:int} */
    public static function anomalyBounds(): array
    {
        $d = ['dirs' => self::ANOMALY_MIN_DIRS, 'files_per' => self::ANOMALY_MIN_FILES_PER,
              'keep' => self::ANOMALY_KEEP_FILES];
        return self::$anomalyOverride ? array_merge($d, self::$anomalyOverride) : $d;
    }

    /** Root of the walk in progress, for every scan type. '' outside runPaths(). */
    private string $walkRoot = '';

    /** Depth limit of the walk in progress; 0 means none (outside runPaths()). */
    private int $walkDepth = 0;

    /**
     * Counters for the walk in progress: one frame per directory open on the
     * path from the root, each holding the directories and files walked in it
     * so far (a closed child's counts are folded into its parent). O(depth).
     *
     * @var array<int,array{path:string,dirs:int,files:int}>
     */
    private array $anomStack = [];

    /** anomalyBounds(), read once per walk. */
    private ?array $anomB = null;

    /** The subtree being skipped after a cut, '' when none. */
    private string $anomCut = '';

    /** Cuts made in the current path's walk: path => directories walked before the cut. */
    private array $anomalyCuts = [];

    /** Is the walk's root an account's home (every type but custom)? */
    private bool $walkRootIsHome = false;

    /** A recognised cache directory being walked uncounted, '' when none. */
    private string $anomSkip = '';

    /** Directories already read for files of their own: path => bool. Per walk, bounded. */
    private array $anomOwn = [];
    private const ANOMALY_OWN_CACHE_MAX = 4096;
    /** Entries read from one directory when looking for files of its own. */
    private const ANOMALY_PEEK_MAX = 2000;

    /* Page caches a plugin builds and purges: thousands of directories, often
     * nearly empty after a purge. Walked and scanned as before, but not counted:
     * a legit purged cache made every scan of its account incomplete, and its
     * directories, folded upward, made its parents look like junk. */
    private const ANOMALY_CACHE_RE =
        '#/(?:wp-content/(?:cache|litespeed|wpo-cache|et-cache|w3tc-cache|uploads/cache)|lscache)$#';

    /** Test hook: where cPanel keeps per-domain userdata (documentroot lines). */
    private static ?string $userdataDir = null;
    private static ?array $docrootSet = null;
    private static ?array $docrootAbove = null;

    public static function setUserdataDir(?string $dir): void
    {
        self::$userdataDir = $dir;
        SiteInventory::setUserdataDir($dir);
        self::$docrootSet  = null;
        self::$docrootAbove = null;
    }

    /** Directory depth of $p below the walk's root ($HOME/a is 1). */
    private function depthBelowRoot(string $p): int
    {
        $root = $this->walkRoot !== '' ? $this->walkRoot : (string) ($this->walkBound['root'] ?? '');
        $rel  = ltrim(substr(str_replace(DIRECTORY_SEPARATOR, '/', $p), strlen($root)), '/');
        return $rel === '' ? 0 : substr_count($rel, '/') + 1;
    }

    /**
     * May the bounded walk take one more file? $n is how many it has taken.
     * Records the bound and answers false the moment one is exceeded.
     */
    private function boundAllowsAnother(int $n): bool
    {
        if ($this->walkBound === null) { return true; }
        $b = $this->walkBound;
        if ($n >= $b['files']) {
            $this->boundHit = 'file limit ' . $b['files'] . ' reached';
            return false;
        }
        if (microtime(true) >= $b['deadline']) {
            $this->boundHit = $b['deadline'] >= $b['sweep_end']
                ? 'whole-run time limit ' . $b['sweep_seconds'] . 's reached'
                : 'time limit ' . $b['account_seconds'] . 's reached';
            return false;
        }
        return true;
    }

    /** Should the bounded walk prune this directory for depth? Records it if so. */
    private function boundPrunesDir(string $dir): bool
    {
        $limit = $this->walkBound !== null ? (int) $this->walkBound['depth'] : $this->walkDepth;
        if ($limit <= 0) { return false; }
        if ($this->depthBelowRoot($dir) <= $limit) { return false; }
        // An EMPTY directory past the limit hides nothing, so it does not make
        // the account incomplete. One readdir of that directory, no deeper.
        $hidesSomething = true;
        try {
            $hidesSomething = (new FilesystemIterator($dir))->valid();
        } catch (Exception $e) {
            $hidesSomething = true;   // could not tell: assume it does
        }
        if ($hidesSomething && $this->boundHit === '') {
            $this->boundHit = 'depth limit ' . $limit . ' reached';
        }
        return true;
    }

    /** Start the anomaly counters for one walk of $root. */
    private function anomalyBegin(string $root): void
    {
        $this->anomStack = [['path' => rtrim(str_replace(DIRECTORY_SEPARATOR, '/', $root), '/'),
                             'dirs' => 0, 'files' => 0, 'own' => 0]];
        $this->anomCut   = '';
        $this->anomSkip  = '';
        $this->anomOwn   = [];
        $this->anomB     = self::anomalyBounds();
    }

    /**
     * Count one entry the walk is about to take, and say whether to take it.
     *
     * Called from both walks' filters, for every entry they would otherwise
     * admit. False only for entries inside a subtree that has been cut.
     *
     * WHERE THE CUT LANDS. The first version cut the highest anomalous
     * directory that was not a home, docroot or the root. Its counts are only
     * what has been walked SO FAR, so when the junk was walked first the cut
     * landed on whatever held it -- wp-content, ~/tmp, ~/sites, an images/
     * with a few files -- and every plugin, theme or addon docroot under it
     * that the walk had not reached yet went unscanned, while the finding told
     * the operator wp-content was junk. Now the cut is the TOPMOST directory
     * that is sparse in what was walked AND may be cut (anomalyCuttable):
     * never the scan root, a home, a directory directly in a home, a docroot
     * or anything above one, public_html, wp-content or its plugins, themes,
     * uploads and mu-plugins, nor a directory with a non-empty file of its own.
     * Those are walked on; the junk root below them is what is cut. The cut
     * subtree's counts leave its ancestors with it, so the rest of the account
     * goes on being scanned in full whatever order readdir returns.
     *
     * Recognised page caches (ANOMALY_CACHE_RE) are walked and scanned but not
     * counted at all.
     */
    private function anomalyAdmits(SplFileInfo $current): bool
    {
        if (!$this->anomStack) { return true; }
        $p = str_replace(DIRECTORY_SEPARATOR, '/', $current->getPathname());

        if ($this->anomCut !== '') {
            if (strncmp($p, $this->anomCut . '/', strlen($this->anomCut) + 1) === 0) { return false; }
            $this->anomCut = '';
        }
        if ($this->anomSkip !== '') {
            if (strncmp($p, $this->anomSkip . '/', strlen($this->anomSkip) + 1) === 0) { return true; }
            $this->anomSkip = '';
        }

        // Close every directory the walk has left: fold its counts upward.
        $slash  = strrpos($p, '/');
        $parent = $slash === false ? '' : substr($p, 0, $slash);
        while (count($this->anomStack) > 1 && end($this->anomStack)['path'] !== $parent) {
            $done = array_pop($this->anomStack);
            $top  = count($this->anomStack) - 1;
            $this->anomStack[$top]['dirs']  += $done['dirs'];
            $this->anomStack[$top]['files'] += $done['files'];
        }
        $top = count($this->anomStack) - 1;

        if (!$current->isDir() || $current->isLink()) {
            if ($current->isFile() && !$current->isLink()) {
                $this->anomStack[$top]['files']++;
                if ($current->getSize() > 0) { $this->anomStack[$top]['own']++; }
            }
            return true;
        }

        if (preg_match(self::ANOMALY_CACHE_RE, $p)) {
            $this->anomSkip = $p;
            return true;
        }

        $this->anomStack[$top]['dirs']++;
        $cut = $this->anomalyCutAt($p);
        if ($cut < 0) {
            $this->anomStack[] = ['path' => $p, 'dirs' => 0, 'files' => 0, 'own' => 0];
            return true;
        }

        $at     = $this->anomStack[$cut]['path'];
        $walked = 0;
        foreach (array_slice($this->anomStack, $cut) as $f) { $walked += $f['dirs']; }
        // Dropped, not folded: what was walked in the cut tree is reported
        // with the cut, and must not make its parent look anomalous next.
        $this->anomStack = array_slice($this->anomStack, 0, $cut);
        $this->anomCut   = $at;
        if (!isset($this->anomalyCuts[$at])) { $this->anomalyCuts[$at] = $walked; }
        Logger::warn("Scanner: directory tree cut at {$at} after {$walked} directories with almost no files");
        // The entry in hand is inside the cut subtree, whose root is an ancestor.
        return false;
    }

    /** Index of the frame to cut at, or -1. $entering is the directory being admitted. */
    private function anomalyCutAt(string $entering): int
    {
        $n   = count($this->anomStack);
        $tot = [];
        $d = $f = 0;
        for ($i = $n - 1; $i >= 0; $i--) {
            $d += $this->anomStack[$i]['dirs'];
            $f += $this->anomStack[$i]['files'];
            $tot[$i] = [$d, $f];
        }
        $b = $this->anomB ?? ($this->anomB = self::anomalyBounds());
        if ($tot[0][0] < $b['dirs']) { return -1; }   // the common case, O(depth)

        $junky = function (int $i) use ($tot, $b): bool {
            return $tot[$i][0] >= $b['dirs'] && $tot[$i][1] * $b['files_per'] < $tot[$i][0]
                && $this->anomalyCuttable($i);
        };
        // Top-down: the first sparse directory that may be cut. Then down to
        // the junk root itself: past a directory with a real subdirectory
        // beside the one being walked (assets/{css,js,well-known}: css and js
        // are walked whatever order readdir gives). A directory holding nothing
        // but junk (~/tmp with only well-known in it) is the junk root: cutting
        // it hides nothing.
        for ($i = 0; $i < $n; $i++) {
            if ($tot[$i][0] < $b['dirs']) { return -1; }   // nor anything below it
            if (!$junky($i)) { continue; }
            for ($j = $i; ; $j++) {
                $child = $j + 1 < $n ? $this->anomStack[$j + 1]['path'] : $entering;
                $down  = $j + 1 < $n && $junky($j + 1);
                $subs  = $this->anomalySubdirs($this->anomStack[$j]['path']);
                if ($subs === null || $this->anomalyHasRealSibling($subs, $child)) {
                    if ($down) { continue; }
                    return -1;   // the junk below has not grown enough to cut on its own yet
                }
                return $j;
            }
        }
        return -1;
    }

    /** Subdirectories looked at beside the one being walked, at most. More: not cut here. */
    private const ANOMALY_SIBLINGS_MAX = 64;
    /** Entries one sibling is probed for a file before it is taken for junk. */
    private const ANOMALY_PROBE_MAX = 500;
    /** Entries without a file before a sibling counts as junk. Fewer: an empty or
     *  near-empty folder (css/ after its only shell was removed) is not junk, and
     *  must not make its parent look like the junk root. */
    private const ANOMALY_JUNK_MIN = 100;

    /**
     * Subdirectories of $dir (not symlinks), null when it cannot be read. Cached.
     * At most ANOMALY_SIBLINGS_MAX + 1 of them, from the first ANOMALY_PEEK_MAX
     * entries: a sample. A junk root with a thousand junk children must still
     * be cuttable; a real folder shows a real subdirectory in its first 65
     * unless it holds 65 junk trees first, which is the kit's own doing.
     */
    private function anomalySubdirs(string $dir): ?array
    {
        $key = "subs|" . $dir;
        if (array_key_exists($key, $this->anomOwn)) { return $this->anomOwn[$key]; }
        if (count($this->anomOwn) >= self::ANOMALY_OWN_CACHE_MAX) { $this->anomOwn = []; }
        $out = [];
        try {
            $k = 0;
            foreach (new FilesystemIterator($dir, FilesystemIterator::SKIP_DOTS) as $e) {
                if (++$k > self::ANOMALY_PEEK_MAX) { break; }
                if ($e->isDir() && !$e->isLink()) {
                    $out[] = str_replace(DIRECTORY_SEPARATOR, '/', $e->getPathname());
                    if (count($out) > self::ANOMALY_SIBLINGS_MAX) { break; }
                }
            }
        } catch (\Throwable $e) {
            $out = null;
        }
        return $this->anomOwn[$key] = $out;
    }

    /** Is any of $subs other than $child a directory with real content? */
    private function anomalyHasRealSibling(array $subs, string $child): bool
    {
        foreach ($subs as $s) {
            if ($s === $child) { continue; }
            if (!$this->anomalyJunkLike($s)) { return true; }
        }
        return false;
    }

    /**
     * Does $dir look like junk: no non-empty regular file in the first
     * ANOMALY_PROBE_MAX entries of a breadth-first look? css/ and js/ answer
     * no on their first entry; a junk tree answers yes after 500 empty
     * directories. Unreadable answers no: never cut what might hold content.
     */
    private function anomalyJunkLike(string $dir): bool
    {
        $key = "junk|" . $dir;
        if (isset($this->anomOwn[$key])) { return $this->anomOwn[$key]; }
        if (count($this->anomOwn) >= self::ANOMALY_OWN_CACHE_MAX) { $this->anomOwn = []; }
        $queue = [$dir];
        $seen  = 0;
        $junk  = true;
        try {
            while ($queue && $seen < self::ANOMALY_PROBE_MAX) {
                foreach (new FilesystemIterator(array_shift($queue), FilesystemIterator::SKIP_DOTS) as $e) {
                    if (++$seen >= self::ANOMALY_PROBE_MAX) { break; }
                    if ($e->isLink()) { continue; }
                    if ($e->isFile() && $e->getSize() > 0) { $junk = false; break 2; }
                    if ($e->isDir()) { $queue[] = $e->getPathname(); }
                }
            }
        } catch (\Throwable $e) {
            $junk = false;
        }
        // Scaled with the threshold so a test-sized tree behaves as a real one.
        $b   = $this->anomB ?? ($this->anomB = self::anomalyBounds());
        $min = max(1, min(self::ANOMALY_JUNK_MIN, intdiv((int) $b['dirs'], 100)));
        return $this->anomOwn[$key] = $junk && $seen >= $min;
    }

    /** May the directory in frame $i be cut? See anomalyAdmits(). */
    private function anomalyCuttable(int $i): bool
    {
        $p = $this->anomStack[$i]['path'];
        if ($i === 0 || $p === $this->walkRoot) { return false; }
        if ($this->anomalyIsHome($p)) { return false; }
        $slash = strrpos($p, '/');
        $name  = $slash === false ? $p : substr($p, $slash + 1);
        // A directory directly in a home MAY be cut: ~/well-known full of junk
        // filled the monitor's whole watch cap when it could not. ~/tmp or
        // ~/sites holding junk beside real content is protected by the
        // real-sibling rule in anomalyCutAt(), an addon's parent by the docroot rule.
        if ($name === 'public_html') { return false; }
        if (preg_match('#/wp-content(?:/(?:plugins|themes|uploads|mu-plugins))?$#', $p)) { return false; }
        if (isset(self::docrootsAndAbove()[$p])) { return false; }
        // A non-empty file of its own, walked or not yet: images/ keeps its images.
        if ($this->anomStack[$i]['own'] > 0) { return false; }
        return !$this->anomalyHasOwnFile($p);
    }

    private function anomalyIsHome(string $p): bool
    {
        if ($this->walkRootIsHome && $p === $this->walkRoot) { return true; }
        return (bool) preg_match('#^/(?:usr/)?home\d*/[^/]+$#', $p);
    }

    /**
     * Does $dir hold a non-empty regular file directly? One bounded readdir,
     * remembered for the walk: a directory refused once is not read again on
     * each of the thousands of entries that follow. More entries than
     * ANOMALY_PEEK_MAX counts as yes -- not cut, its children may be.
     */
    private function anomalyHasOwnFile(string $dir): bool
    {
        if (isset($this->anomOwn[$dir])) { return $this->anomOwn[$dir]; }
        if (count($this->anomOwn) >= self::ANOMALY_OWN_CACHE_MAX) { $this->anomOwn = []; }
        $has = false;
        try {
            $k = 0;
            foreach (new FilesystemIterator($dir, FilesystemIterator::SKIP_DOTS) as $e) {
                if (++$k > self::ANOMALY_PEEK_MAX) { $has = true; break; }
                if ($e->isFile() && !$e->isLink() && $e->getSize() > 0) { $has = true; break; }
            }
        } catch (\Throwable $e) {
            $has = true;   // could not tell: do not cut what may hold content
        }
        return $this->anomOwn[$dir] = $has;
    }

    /** Every docroot and every directory above one. @return array<string,true> */
    private static function docrootsAndAbove(): array
    {
        if (self::$docrootAbove !== null) { return self::$docrootAbove; }
        $out = [];
        foreach (array_keys(self::docroots()) as $d) {
            for ($p = $d; $p !== '' && $p !== '/' && !isset($out[$p]); $p = (string) substr($p, 0, (int) strrpos($p, '/'))) {
                $out[$p] = true;
                if (strpos($p, '/') === false) { break; }
            }
        }
        return self::$docrootAbove = $out;
    }

    /**
     * Every site's document root, from the inventory (cPanel's userdata, or
     * the web server's vhosts: SERV-137). Read once per process and only
     * when a cut is being placed, which is rare.
     *
     * @return array<string,true>
     */
    private static function docroots(): array
    {
        if (self::$docrootSet !== null) { return self::$docrootSet; }
        return self::$docrootSet = SiteInventory::docroots();
    }

    /**
     * Walk every path of one job, bounding each account when the type is quick.
     *
     * Moved here from cron/scan.php so the bounds can be exercised on a real
     * tree. Returns the threats and one line per account that was NOT fully
     * scanned -- capped, missing, unreadable, or never reached. A non-empty
     * list means the job is incomplete, whatever it found.
     *
     * @param string[] $paths
     * @return array{threats:array,incomplete:string[]}
     */
    public function runPaths(array $paths, int $jobId, string $type): array
    {
        $bounded  = $type === 'quick';
        $b        = self::quickBounds();
        $sweepEnd = microtime(true) + $b['sweep_seconds'];
        $threats  = [];
        $short    = [];
        $paths    = array_values($paths);
        $cutSeen  = [];
        // What the kit's random-directory rule has read about directories is
        // remembered for this job only.
        Heuristics::resetKitCache();
        $this->engineWaited = 0.0;
        $this->waiting = $this->early = $this->packages = [];
        $this->late = $this->lateMore = $this->restarts = [];
        $this->unscannedFiles = 0;
        $this->slowKnown = null;
        self::$speed = [];
        $this->jobType = $type;
        $this->notScanned = ['stats' => 0, 'mail_skipped' => 0, 'mail_big' => 0, 'mail_code' => 0, 'mail_head_only' => 0];
        $this->mailForce = [];
        $this->datadirs = null;            // SERV-210: found again for each scan
        $this->datadirDone = [];
        $this->datadirRootReal = [];
        $this->datadirJob = $jobId;

        // SERV-126: crontab lines and detached php processes, once per job,
        // before the walk, so the walk knows which files cron runs.
        $short = array_merge($short, $this->cronDaemonSweep($paths, $jobId, $threats));
        self::withdrawInertGuards();

        try {
        foreach ($paths as $i => $one) {
            // One form for every log line, record and comparison (SERV-203).
            $one = GuardedDirIterator::norm((string) $one);
            $acct = basename(rtrim($one, '/'));
            $until = $sweepEnd + $this->engineWaited;
            if ($bounded && microtime(true) >= $until) {
                // One line per account, so the count in the job's reason is a
                // count of accounts.
                $left = count($paths) - $i;
                foreach (array_slice($paths, $i) as $rest) {
                    $short[] = basename(rtrim($rest, '/')) . ': not reached, whole-run time limit '
                             . $b['sweep_seconds'] . 's reached';
                }
                Logger::warn("Scan job {$jobId}: whole-run time limit {$b['sweep_seconds']}s"
                           . " reached, {$left} account(s) not scanned");
                break;
            }
            // 'files' (SERV-47): single files, each judged by the same engines
            // and policy as a scan. Everything else walks folders only.
            $isFile = $type === 'files' && is_file($one) && !is_link($one);
            if ((!is_dir($one) && !$isFile) || !is_readable($one)) {
                Logger::warn("Scan job {$jobId} skipping missing or unreadable path {$one}");
                if ($bounded) { $short[] = $acct . ': home directory missing or unreadable'; }
                continue;
            }

            $this->boundHit    = '';
            $this->walkRoot    = rtrim(str_replace(DIRECTORY_SEPARATOR, '/', $one), '/');
            $this->walkDepth   = $bounded ? (int) $b['depth'] : self::FULL_MAX_DEPTH;
            // Every type but custom walks one account's home per path.
            $this->walkRootIsHome = $type !== 'custom' && $type !== 'files';
            $this->anomalyCuts = [];
            $this->walkBound = $bounded ? [
                'root'            => rtrim(str_replace(DIRECTORY_SEPARATOR, '/', $one), '/'),
                'files'           => (int) $b['files'],
                'depth'           => (int) $b['depth'],
                'account_seconds' => (int) $b['account_seconds'],
                'sweep_seconds'   => (int) $b['sweep_seconds'],
                'sweep_end'       => $until,
                'deadline'        => min(microtime(true) + $b['account_seconds'], $until),
            ] : null;
            $this->acctNow = $acct;
            $this->mailSkipped = ['files' => 0, 'bytes' => 0];
            $this->uncheckedFiles = 0;
            $this->uncheckedNames = [];
            $this->toolkitJob = $jobId;
            $this->toolkitNew = [];
            $this->links = 0;
            GuardedDirIterator::reset();
            try {
                // A scan of the folder itself, or of something in it.
                if (ToolkitFolder::of($one) !== null) { $this->toolkitSeen((string) ToolkitFolder::of($one)); }
                $this->vaultSeen(rtrim($one, '/'));
                $threats = array_merge($threats, $this->runClamScan($one, $jobId));
                $threats = array_merge($threats, $this->toolkitNew);
            } finally {
                $this->toolkitJob = null;
                $this->walkBound = null;
                $this->walkRoot  = '';
                $this->walkDepth = 0;
                $this->anomStack = [];
                $this->anomCut   = '';
                $this->anomSkip  = '';
                $this->walkRootIsHome = false;
                $this->walkPass  = 0;
            }
            if ($this->links > LinkWatch::MAX_LINKS) {
                $short[] = $acct . ': ' . ($this->links - LinkWatch::MAX_LINKS) . ' link(s) not checked, more than ' . LinkWatch::MAX_LINKS . ' in this account';
            }
            $gf = GuardedDirIterator::failures();
            if ($gf['count'] > 0) {
                $names = array_slice(array_keys($gf['named']), 0, 2);
                $short[] = $acct . ': ' . $gf['count'] . ' folder(s) not walked (' . implode(', ', $names)
                         . ($gf['count'] > count($names) ? ', ...' : '') . '): changed or unreadable during the scan';
                foreach ($gf['named'] as $dir => $why) { Logger::warn("Scan job {$jobId}: {$dir} not walked: {$why}"); }
            }
            if ($this->boundHit !== '') {
                $short[] = $acct . ': ' . $this->boundHit;
                Logger::warn("Scan job {$jobId}: account {$acct} incomplete -- {$this->boundHit}");
                $this->boundHit = '';
            }
            if ($this->mailSkipped['files'] > 0) {
                // Declared scope, not a failure: the job is not made incomplete
                // by it, but the log says exactly what ClamAV did not read.
                Logger::info("Scan job {$jobId}: account {$acct}: " . $this->mailSkipped['files']
                           . ' mail storage file(s), ' . (int) round($this->mailSkipped['bytes'] / 1048576)
                           . ' MB, not given to ClamAV (scan_mail_storage=skip)');
                $this->mailSkipped = ['files' => 0, 'bytes' => 0];
            }
            if ($this->uncheckedFiles > 0) {
                $short[] = $acct . ': ' . $this->uncheckedFiles . ' file(s) not fully checked by the rules ('
                         . implode(', ', $this->uncheckedNames)
                         . ($this->uncheckedFiles > count($this->uncheckedNames) ? ', ...' : '') . ')';
                Logger::warn("Scan job {$jobId}: account {$acct}: {$this->uncheckedFiles} file(s) not fully checked by the rules");
                $this->uncheckedFiles = 0;
            }
            // A cut tree was not walked, so the account is not clean: one line
            // per cut in the job's reason, and one finding per cut per job.
            foreach ($this->anomalyCuts as $at => $walked) {
                $short[] = $acct . ': directory tree cut at ' . $at . ' after ' . $walked
                         . ' directories with almost no files';
                if (isset($cutSeen[$at])) { continue; }
                $cutSeen[$at] = true;
                $t = $this->recordAnomaly((string) $at, (int) $walked, $jobId);
                if ($t !== null) { $threats[] = $t; }
            }
            $this->anomalyCuts = [];

            // Stopping must take effect between paths as well as between batches.
            if (self::isCancelled($jobId)) {
                Logger::info("Scan job {$jobId} cancelled, skipping remaining path(s)");
                break;
            }
        }
        // Files no engine finished get one more try, and are then named. An
        // account that has one is not clean (SERV-52).
        [$more, $lines] = $this->lateFiles($jobId, $bounded ? $sweepEnd + $this->engineWaited : null);
        $threats = array_merge($threats, $more);
        $short   = array_merge($short, $lines);
        } finally {
            // However it ended. A worker that is killed instead never gets here,
            // and the kernel drops its lease for it.
            OwnClamd::release();
        }
        if ($this->waiting) { Logger::info('Scan job ' . $jobId . ': ' . count($this->waiting) . ' finding(s) in packages being unpacked wait for them'); }
        [$late, $left] = $this->judgeWaiting($jobId);
        if ($left > 0) { $short[] = $left . ' file(s) of a plugin or theme being unpacked were not judged'; }
        self::saveNotScanned($jobId, $this->notScanned);
        return ['threats' => array_merge($threats, $late), 'incomplete' => $short];
    }

    // ── SERV-210: live MySQL / MariaDB data folders ─────────────────────────
    // Prod, 24 Dec 2026: a /home scan read /home/mysql's .ibd files for 15
    // hours at 21 KB/s. A datadir is not walked; it is named once in the log
    // and the "Not scanned" list (the job is not incomplete for it), and only
    // its entries' names and owners are looked at.
    private ?array $datadirs = null;
    private array $datadirDone = [];
    private array $datadirRootReal = [];
    private ?int $datadirJob = null;
    /** Guessing by ibdata1 costs a stat per folder, so only this near the top of a walk. */
    private const DATADIR_GUESS_DEPTH = 3;

    /**
     * Is $dir (met while walking $root) a datadir or inside one? Records it
     * the first time. $isRoot: $dir is the walk's own root.
     */
    private function datadirPrune(string $dir, string $root, bool $isRoot = false): bool
    {
        $hit = $this->datadirOf($dir, $root, $isRoot);
        if ($hit === null) { return false; }
        [$dd, $src] = $hit;
        if (!isset($this->datadirDone[$dd])) {
            $this->datadirDone[$dd] = true;
            $label = $dd . ($src === 'guessed' ? ' (guessed: InnoDB files owned by the mysql user)' : '');
            $this->notScanned['mysql'][] = $label;
            Logger::info('Scan job ' . (int) $this->datadirJob . ': MySQL data folder ' . $label . ': not read (live database files)');
            $this->datadirNames($dd);
        }
        return true;
    }

    /** @return array{0:string,1:string}|null [datadir, source] */
    private function datadirOf(string $dir, string $root, bool $isRoot): ?array
    {
        if ($this->datadirs === null) {
            try { $this->datadirs = MySQLDatadir::discover(); }
            catch (\Throwable $e) { $this->datadirs = [MySQLDatadir::DEFAULT_DIR => 'default']; }
        }
        $d = MySQLDatadir::norm($dir);
        $r = MySQLDatadir::norm($root);
        // The same folder by its resolved name: the root is resolved once, the
        // folders below it by string, so no lookup per folder.
        $cands = [$d];
        if (!isset($this->datadirRootReal[$r])) {
            $rr = @realpath($r);
            $this->datadirRootReal[$r] = $rr !== false ? MySQLDatadir::norm($rr) : $r;
        }
        $real = $this->datadirRootReal[$r];
        if ($real !== $r && ($d === $r || strpos($d, $r . '/') === 0)) { $cands[] = $real . substr($d, strlen($r)); }
        if ($isRoot && ($rr = @realpath($d)) !== false) { $cands[] = MySQLDatadir::norm($rr); }
        foreach ($cands as $c) {
            foreach ($this->datadirs as $dd => $src) {
                if ($c === $dd || strpos($c, $dd . '/') === 0) { return [$c === $dd ? $d : $dd, $src]; }
            }
        }
        $depth = $d === $r ? 0 : ($r === '/' ? substr_count($d, '/') : substr_count(substr($d, strlen($r)), '/'));
        if ($depth <= self::DATADIR_GUESS_DEPTH && MySQLDatadir::looksLikeOne($d)) {
            $this->datadirs[$d] = 'guessed';
            return [$d, 'guessed'];
        }
        return null;
    }

    /** Names only: runnable names or files not owned by mysql, high, report only. */
    private function datadirNames(string $dd): void
    {
        $r = MySQLDatadir::inspectNames($dd, MySQLDatadir::mysqlUid());
        if ($r['capped']) { Logger::warn('MySQL data folder ' . $dd . ': names checked for the first ' . MySQLDatadir::MAX_ENTRIES . ' entries only'); }
        if ($this->datadirJob === null || $this->datadirJob <= 0) { return; }
        foreach (array_slice($r['odd'], 0, 200) as $o) {
            $why = 'Inside the MySQL data folder ' . $dd . ': ' . $o['why'] . '. Database servers do not put such files '
                 . 'there; the April 2026 attack did. The file was not opened; look at it and remove it if it is not yours';
            try {
            $id = ThreatStore::record([
                '_no_read'     => true,
                'scan_job_id'  => $this->datadirJob,
                'file_path'    => $o['path'],
                'threat_name'  => 'SG.MySQL.foreign_file_in_datadir',
                'threat_type'  => 'anomaly',
                'severity'     => 'high',
                'hash'         => null,
                'size'         => 0,
                'status'       => 'active',
                'cpanel_user'  => self::getCpanelUser($o['path']),
                'detail'       => $why,
                'action_taken' => 'flagged: report only (inside a live database folder, not read)',
            ]);
            } catch (\Throwable $e) {
                Logger::warn('MySQL data folder ' . $dd . ': could not record ' . $o['path'] . ': ' . $e->getMessage());
                continue;
            }
            if ($id === null) { continue; }
            Logger::event('malware_detected', 'high', '', $o['path'], 'File in the MySQL data folder: ' . $o['path'] . ' - ' . $o['why']);
            $this->toolkitNew[] = ['id' => $id, 'file' => $o['path'], 'name' => 'SG.MySQL.foreign_file_in_datadir', 'why' => $why];
        }
    }

    /**
     * Report a directory tree the walk cut. Medium, report only: the tree is
     * directories, nothing in it is moved or deleted, and the operator decides.
     */
    private function recordAnomaly(string $dir, int $walked, int $jobId): ?array
    {
        $name = 'SG.Anomaly.empty_dir_tree';
        $why  = 'At least ' . self::anomalyBounds()['dirs'] . ' nested directories with almost no files ('
              . $walked . ' walked before the scan stopped descending). Nothing below this point '
              . 'was scanned. The web-shell kit of December 2026 left a tree like this under a fake '
              . '"well-known"; look at it and remove it if it is not yours';
        $id = ThreatStore::record([
            'scan_job_id'  => $jobId,
            'file_path'    => $dir,
            'threat_name'  => $name,
            'threat_type'  => 'anomaly',
            'severity'     => 'medium',
            'hash'         => null,
            'size'         => 0,
            'status'       => 'active',
            'cpanel_user'  => self::getCpanelUser($dir),
            'detail'       => $why,
            'action_taken' => 'flagged: report only (directory tree, not scanned below this point)',
        ]);
        if ($id === null) { return null; }
        Logger::event('malware_detected', 'medium', '', $dir,
                      'Suspicious directory tree: ' . $dir . ' - ' . $why);
        return ['id' => $id, 'file' => $dir, 'name' => $name, 'why' => $why];
    }

    /**
     * The status a finished job is written with, and why.
     *
     * 'done' is what the dashboard and the customer's page render as Clean.
     * A job with any account not fully scanned is 'incomplete' instead; a
     * cancelled or halted one keeps that status, which already says partial.
     *
     * @param string[] $incomplete from runPaths()
     * @return array{0:string,1:string} [status, stop_reason]
     */
    public static function finalStatus(string $current, array $incomplete, int $pathCount): array
    {
        if ($current === 'halted') { return ['halted', '']; }
        if (in_array($current, ['cancelling', 'cancelled'], true)) { return ['cancelled', '']; }
        if (!$incomplete) { return ['done', '']; }
        // Accounts, not lines: one account with three trees cut gives three
        // lines and read "3 of 1 home dir(s) incomplete". Every line starts
        // "<account>: ".
        $accts = [];
        foreach ($incomplete as $line) {
            $p = strpos((string) $line, ': ');
            $accts[$p === false ? (string) $line : substr((string) $line, 0, $p)] = true;
        }
        $why = count($accts) . ' of ' . $pathCount . ' home dir(s) incomplete: '
             . implode('; ', $incomplete);
        if (strlen($why) > 900) { $why = substr($why, 0, 897) . '...'; }
        return ['incomplete', $why];
    }

    /**
     * Every regular file under $path, lazily.
     *
     * A generator so a scan of /home does not build a list of every file on the
     * server in memory before examining any of them.
     *
     * @return Generator<string>
     */
    private function walkFiles(string $path): Generator
    {
        $path = GuardedDirIterator::norm($path);
        if (!$this->rootInTree($path)) { return; }
        if ($this->datadirPrune($path, $path, true)) { return; }   // SERV-210
        if (is_file($path)) { yield $path; return; }
        if (!is_dir($path)) { return; }

        // SERV-128: a folder swapped for a link while it is opened is opened
        // again, and one that cannot be is named, never silently skipped.
        GuardedDirIterator::begin($path);
        $dirIt = new GuardedDirIterator(
            $path,
            FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
        );
        // The quarantine directory, resolved now rather than per entry.
        //
        // Quarantined files ARE malware, so a scan that walks into quarantine
        // detects every one of them again, records a fresh threat for each,
        // and then quarantines the quarantined file. The default location is
        // under the install directory, but it is configurable -- and pointing
        // it at /home/.serverscrub/quarantine, which is sensible for disk
        // reasons, puts it directly inside the default scan path. The result
        // is a log that fills with re-detections of files already dealt with
        // and a quarantine that grows every night.
        $quarReal = @realpath(Database::storagePath('quarantine'));

        $cb = function ($current) use ($quarReal, $path) {
            if (!$this->inPass($current, $path)) { return false; }
            // A link, unless it is a folder being swapped with one (SERV-128).
            if ($current->isLink() && !GuardedDirIterator::flickers($current->getPathname())) { $this->linkSeen($current->getPathname()); return false; }   // symlink loops
            if ($current->isDir()) {
                if ($this->prunedName($current->getPathname())) {
                    return false;
                }
                // SERV-210: a live MySQL data folder is not read, its names only checked.
                if (!$current->isLink() && $this->datadirPrune($current->getPathname(), $path)) { return false; }
                if ($this->boundPrunesDir($current->getPathname())) { return false; }
                $this->toolkitSeen($current->getPathname());
                $this->vaultSeen($current->getPathname());
                // Built-in and operator exclusions, as the rules' walk has
                // them: this walk feeds ClamAV and ignored both, so cPanel
                // logs and stats were quarantined (prod, 16 Dec 2026).
                if (Heuristics::isExcluded($current->getPathname() . '/') || Heuristics::markedNoScan($current->getPathname())) { return false; }
                // Compared by resolved path, not by name: the directory is
                // configurable and may be called anything.
                if ($quarReal !== false) {
                    $here = @realpath($current->getPathname());
                    if ($here !== false && $here === $quarReal) { return false; }
                }
                return $this->anomalyAdmits($current);
            }
            if (strcasecmp($current->getFilename(), '.htaccess') === 0) { $this->cgiSeen($current->getPathname()); }
            // A .quarantine file outside the directory is still ours, and
            // re-detecting it helps nobody.
            if (substr($current->getFilename(), -11) === '.quarantine') { return false; }
            if (Heuristics::statsData($current->getPathname(), $this->walkRootIsHome ? $this->walkRoot : '')) {
                $this->notScanned['stats']++;
                return false;
            }
            if (Heuristics::isExcluded($current->getPathname())) { return false; }
            return $this->anomalyAdmits($current);
        };
        $filter = new RecursiveCallbackFilterIterator($dirIt, $cb);
        $this->anomalyBegin($path);

        $n = 0;
        foreach ($this->passes($path) as $pass) {
        $this->walkPass = $pass;
        if ($pass > 1) {
            $filter = new RecursiveCallbackFilterIterator(new GuardedDirIterator(
                $path, FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO), $cb);
        }
        foreach (new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY,
                                               RecursiveIteratorIterator::CATCH_GET_CHILD) as $file) {
            $fp = $file->getPathname();
            // Listed, so it was there: checked by name, which a swap can defeat once (SERV-128).
            if (!GuardedDirIterator::settle($fp, function () use ($fp) { return @is_file($fp); })) { continue; }
            // A quick scan's per-account bound. Stops the walk, and the hit is
            // recorded so the account is reported incomplete, not clean.
            if (!$this->boundAllowsAnother($n)) { $this->boundInMail(); return; }
            $n++;
            if ($this->quickMailSkips($file->getPathname())) { continue; }
            if ($this->vaultFileSeen($file->getPathname())) { continue; }
            if (!GuardedDirIterator::settle($fp, function () use ($fp) { return AccountRead::inTree($fp); })) { $this->outOfTree($fp); continue; }
            yield $fp;
        }
        }
        $this->walkPass = 0;
    }

    /* SERV-129: WHAT A WALK OF AN ACCOUNT HOME TAKES, AND IN WHAT ORDER.
     *
     * The user asked that quick "check every single file within each cpanel
     * account and not just public html". It already walked whole homes; what
     * it did not do was look in ~/.trash (pruned by name), at programs in the
     * logs and stats folders (excluded outright since 16 Dec), or reach
     * ~/ root folders before a mail-heavy account used up the file bound. */

    /** 0: one pass. 1 public_html, 2 the rest of ~, 3 ~/mail -- when the walk is of an account home. */
    private $walkPass = 0;
    /** @var array{stats:int,mail_skipped:int,mail_big:int,mail_code:int} what this job left unread, by kind */
    private $notScanned = ['stats' => 0, 'mail_skipped' => 0, 'mail_big' => 0, 'mail_code' => 0, 'mail_head_only' => 0];
    /** @var array<string,bool> mail files that go to the engine although mail storage is skipped */
    private $mailForce = [];

    /** @return int[] */
    private function passes(string $path): array
    {
        return $this->walkRootIsHome && $this->walkRoot !== ''
            && rtrim(str_replace(DIRECTORY_SEPARATOR, '/', $path), '/') === $this->walkRoot ? [1, 2, 3] : [0];
    }

    /** Does this entry belong to the current pass? Only the top level of the home is sorted. */
    private function inPass(SplFileInfo $c, string $root): bool
    {
        if ($this->walkPass === 0) { return true; }
        $p = str_replace(DIRECTORY_SEPARATOR, '/', $c->getPathname());
        if (substr($p, 0, strrpos($p, '/')) !== rtrim(str_replace(DIRECTORY_SEPARATOR, '/', $root), '/')) { return true; }
        $n = $c->getFilename();
        return ($n === 'public_html' ? 1 : ($n === 'mail' ? 3 : 2)) === $this->walkPass;
    }

    /** The bound was hit in the mail pass: say so, mail being what went unread. */
    private function boundInMail(): void
    {
        if ($this->walkPass === 3 && $this->boundHit !== '' && strpos($this->boundHit, 'mail attachments') === false) {
            $this->boundHit .= ' (mail attachments not fully checked)';
        }
    }

    /**
     * A folder pruned by name. ~/.trash is not: cPanel File Manager's trash
     * is where a deleted shell goes, and it is walked, report only. A .trash
     * anywhere else still is.
     */
    private function prunedName(string $dir): bool
    {
        $d = str_replace(DIRECTORY_SEPARATOR, '/', $dir);
        if (!in_array(strtolower(basename($d)), self::SCAN_SKIP_DIRS, true)) { return false; }
        return !($this->walkRootIsHome && $this->walkRoot !== '' && $d === $this->walkRoot . '/.trash');
    }

    /** Extensions that run (SERV-129 R4a): Windows, Office macros, server. Last extension, case-insensitive. */
    public const MAIL_CODE_EXT = ['exe', 'scr', 'com', 'bat', 'cmd', 'pif', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta',
        'ps1', 'psm1', 'msi', 'msp', 'jar', 'lnk', 'cpl', 'dll', 'reg', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm',
        'php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'pht', 'phar', 'sh', 'bash', 'pl', 'py', 'cgi', 'so',
        // Containers and pages that carry code or phishing (Shakaal 30).
        'zip', 'rar', '7z', 'iso', 'img', 'vhd', 'vhdx', 'html', 'htm', 'shtml', 'xhtml', 'svg', 'one', 'chm'];
    /** Attachment names are looked for in this much of a message (was 64 KB: a 70 KB part first hid them). */
    public const MAIL_HEAD = 1048576;
    public const MAIL_MAX  = 26214400;

    /**
     * Quick only (R4a): mail is out, except code. A message goes to the engine
     * when its first 64 KB name an attachment on MAIL_CODE_EXT; a message over
     * 25 MB is counted as not examined; any other file under ~/mail goes by
     * its name, or by an ELF or #! start when it has no extension. True: skip.
     */
    private function quickMailSkips(string $file): bool
    {
        if ($this->walkBound === null || !$this->walkRootIsHome || $this->walkRoot === '') { return false; }
        $p = str_replace(DIRECTORY_SEPARATOR, '/', $file);
        if (strpos($p, $this->walkRoot . '/mail/') !== 0) { return false; }
        $b = basename($p);
        $dot = strrpos($b, '.');
        // A name that runs code is read wherever it sits under ~/mail: no message is called x.php.
        if ($dot !== false && $dot > 0 && in_array(strtolower(substr($b, $dot + 1)), self::MAIL_CODE_EXT, true)) { return false; }
        if (in_array(basename(dirname($p)), ['cur', 'new', 'tmp'], true) || self::isMailStorage($p)) {
            $sz = (int) @filesize($p);
            if ($sz > self::MAIL_MAX) { $this->notScanned['mail_big']++; return true; }
            $head = (string) @file_get_contents($p, false, null, 0, self::MAIL_HEAD);
            if ($sz > self::MAIL_HEAD) { $this->notScanned['mail_head_only']++; }
            if (self::mailCodeAttachment($head) !== null) {
                $this->mailForce[$p] = true;
                $this->notScanned['mail_code']++;
                return false;
            }
            $this->notScanned['mail_skipped']++;
            return true;
        }
        if (($dot === false || $dot === 0) && Heuristics::runnableShape($p)) { return false; }
        $this->notScanned['mail_skipped']++;
        return true;
    }

    /** RFC 2047 encoded words (=?UTF-8?B?...?= and ?Q?) decoded, the rest kept (Shakaal 30). */
    public static function mimeWords(string $s): string
    {
        return (string) preg_replace_callback('/=\?[^?\s]+\?([BQ])\?([^?\s]*)\?=/i', function ($m) {
            if (strtoupper($m[1]) === 'B') { $d = base64_decode($m[2], true); return $d === false ? $m[0] : $d; }
            return quoted_printable_decode(str_replace('_', ' ', $m[2]));
        }, preg_replace('/\?=\s+=\?/', '?==?', $s));
    }

    /** The first attachment name in a message head whose last extension runs code, or null. */
    public static function mailCodeAttachment(string $head): ?string
    {
        if (!preg_match_all('/\b(?:file)?name\*?(?:\d\*?)?\s*=\s*(?:"([^"\r\n]{1,255})"|([^\s;"]{1,255}))/i', $head, $m, PREG_SET_ORDER)) { return null; }
        foreach ($m as $one) {
            $n = trim(($one[1] ?? '') !== '' ? $one[1] : ($one[2] ?? ''));
            if (preg_match('/^[\w-]+\'[\w-]*\'/', $n)) { $n = rawurldecode((string) preg_replace('/^[\w-]+\'[\w-]*\'/', '', $n)); }   // RFC 2231 charset'lang'
            $n = self::mimeWords($n);
            $dot = strrpos($n, '.');
            if ($dot !== false && in_array(strtolower(rtrim(substr($n, $dot + 1), '?= ')), self::MAIL_CODE_EXT, true)) { return $n; }
        }
        return null;
    }

    /**
     * Why a finding at this place is reported and not acted on, or null
     * (SERV-129): ~/.trash, programs in the logs and stats folders, and, in
     * a quick scan, mail.
     */
    public function placeLeftInPlace(string $path): ?string
    {
        $p = str_replace(DIRECTORY_SEPARATOR, '/', $path);
        // Relative to the home being walked when there is one; else by /home*/<user>/.
        $rel = $this->walkRootIsHome && $this->walkRoot !== '' && strpos($p, $this->walkRoot . '/') === 0
             ? substr($p, strlen($this->walkRoot) + 1)
             : (preg_match('#^/home\d*/[^/]+/(.*)$#', $p, $r) ? $r[1] : null);
        if ($rel === null) { return null; }
        if (strpos($rel, '.trash/') === 0) { return "in the account's trash"; }
        if (preg_match(Heuristics::STATS_REL, $rel)) { return 'found in a logs/stats folder'; }
        if ($this->jobType === 'quick' && preg_match('#^mail/(?:([^/.][^/]*)/([^/.][^/]*)/)?#', $rel, $m)) {
            return 'mail attachment, mailbox ' . (isset($m[2]) && $m[2] !== '' ? $m[2] . '@' . $m[1] : 'of the account');
        }
        return null;
    }

    /** The scan type of the job this instance runs. */
    private $jobType = '';

    /** Store what the job left unread, by kind, for the panel's "Not scanned" list (R8). */
    private static function saveNotScanned(int $jobId, array $n): void
    {
        if ($jobId <= 0) { return; }
        try {
            Database::query('UPDATE scan_jobs SET not_scanned=? WHERE id=?', [json_encode($n), $jobId]);
        } catch (\Throwable $e) {
            Logger::warn('Scan job ' . $jobId . ': could not store what was not scanned: ' . $e->getMessage());
        }
    }

    /**
     * The "Not scanned" list of a finished job: the built-in exclusions, then
     * what this job counted. Lines, in the panel's words.
     * @return string[]
     */
    public static function notScannedList(?string $json): array
    {
        $out = Heuristics::builtinExclusions();
        $n = json_decode((string) $json, true);
        if (!is_array($n)) { return $out; }
        if (($n['stats'] ?? 0) > 0) { $out[] = (int) $n['stats'] . ' log or stats file(s) skipped as data'; }
        if (($n['mail_skipped'] ?? 0) > 0) { $out[] = (int) $n['mail_skipped'] . ' mail file(s) without an attachment that can run code (quick)'; }
        if (($n['mail_big'] ?? 0) > 0) { $out[] = (int) $n['mail_big'] . ' mail message(s) over 25 MB not examined (quick)'; }
        foreach (array_slice((array) ($n['mysql'] ?? []), 0, 20) as $d) {
            $out[] = 'MySQL data folder ' . (string) $d . ': not read (live database files)';
        }
        if (($n['mail_head_only'] ?? 0) > 0) { $out[] = (int) $n['mail_head_only'] . ' mail message(s) over 1 MB: attachments looked for in the first 1 MB only (quick)'; }
        return $out;
    }

    /**
     * A scan root that an account's link leads out of its tree -- /home/u/x
     * -> /etc -- is not walked, in either mode, and is reported (Shakaal 4,
     * 2026-12-15: cPanel mode scanned 263 files of /etc through such a link).
     */
    private function rootInTree(string $path): bool
    {
        if (AccountRead::inTree($path)) { return true; }
        Logger::warn('Scanner: ' . $path . ' was not scanned: it leads out of its account\'s tree through a link');
        if (@is_link($path)) { $this->linkSeen($path); }
        $this->noteUnchecked($path, "it leads out of the account's tree through a link, so it was not scanned");
        return false;
    }

    /**
     * A file the walk listed whose name no longer leads inside its home: a
     * folder on the way was swapped for a link after it was listed. Skipped,
     * and reported once per folder by the folder's (the account's) name, never
     * by the names of what it led to.
     */
    private function outOfTree(string $file): void
    {
        $dir = dirname($file);
        if (isset($this->outOfTreeDirs[$dir])) { return; }
        if (count($this->outOfTreeDirs) >= 100) { return; }
        $this->outOfTreeDirs[$dir] = true;
        Logger::warn('Scanner: files listed under ' . $dir . ' were skipped: the folder now leads out of its account\'s tree');
        $this->noteUnchecked($dir, "the folder was swapped for a link out of the account's tree during the scan");
    }

    /** @var array<string,bool> folders reported by outOfTree() in this scan */
    private $outOfTreeDirs = [];

    /**
     * Why this clamscan run is no answer for its batch, or '' when it is one.
     *
     * 0 is clean and 1 is "found", so 1 without a FOUND line is some other
     * program's 1. 2 is an error, which is normal for a file that vanished --
     * clamscan names it -- and means nothing was read when no file is named:
     * a broken or missing signature database.
     */
    public static function clamscanFailure(array $output, int $rc): string
    {
        if ($rc === 0 || $rc === 124) { return ''; }
        $named = false;
        foreach ($output as $l) {
            if (preg_match('/^.+:\s+.+\s+FOUND$/', $l)) { return $rc <= 2 ? '' : 'exit ' . $rc; }
            if (preg_match('#^(WARNING: |ERROR: )?/.+: #', $l)) { $named = true; }
        }
        if ($rc === 2 && $named) { return ''; }
        $first = '';
        foreach ($output as $l) { if (trim($l) !== '') { $first = substr(trim($l), 0, 160); break; } }
        return 'exit ' . $rc . ($first === '' ? '' : ': ' . $first);
    }

    /**
     * One batch on whichever engine this job is using.
     *
     * No file is lost to another one (SERV-65), and none is called clean
     * without an answer (SERV-52). What the engine answered before it was cut
     * off is kept. The file it was busy with is tried alone, the others go on,
     * and if it cannot be told which one that was the group is halved. Then the
     * next batch goes to the same daemon as before.
     *
     * It used to be: any error, and the rest of the job on clamscan. One batch
     * over 600 s cost a job of 575,000 files four fifths of its speed.
     *
     * @param string[] $files
     */
    private function scanBatchOnEngine(string $bin, array $files, int $jobId): array
    {
        $this->batchScanned = 0;
        $this->engineAgain($jobId);
        if ($this->slowKnown === null) { $this->slowKnown = SlowFiles::known(); }
        $queue = [];
        if ($this->slowKnown) {
            foreach ($files as $n => $f) {
                if (!isset($this->slowKnown[$f]) || !SlowFiles::unchanged($f, $this->slowKnown[$f])) { continue; }
                $queue[] = [$f];
                unset($files[$n]);
            }
        }
        if ($files) { array_unshift($queue, array_values($files)); }
        return $this->answerAll($bin, $queue, $jobId, false);
    }

    /**
     * Ask the engine about every group in $queue until each file has an answer
     * or has failed on its own.
     *
     * @param array<int,string[]> $queue
     * @param bool $last the try at the end of the job: what fails now is named
     */
    private function answerAll(string $bin, array $queue, int $jobId, bool $last): array
    {
        $threats = [];
        $first   = !$last;                 // the whole batch, at the batch's own limit
        $t0      = null;                   // when it was first cut off
        $downs   = 0;
        $halves  = function (array $g): array { return array_chunk($g, (int) max(1, ceil(count($g) / 2))); };
        while ($queue) {
            $g = array_shift($queue);
            if ($t0 !== null) {
                $now = microtime(true);
                if (!self::waitOutBackup($jobId)) { $this->putOff(array_merge($g, ...$queue), 'the scan was paused and not resumed'); break; }
                $t0   += microtime(true) - $now;
                $bound = $this->walkBound !== null ? min($this->walkBound['deadline'], $this->walkBound['sweep_end']) : INF;
                if (microtime(true) - $t0 > self::SPLIT_SECS || microtime(true) > $bound) {
                    $left = array_merge($g, ...$queue);
                    Logger::warn("Scan job {$jobId}: taking a batch apart took " . (int) (microtime(true) - $t0)
                               . ' s; ' . count($left) . ' file(s) of it wait for the end of the scan');
                    $this->putOff($left, 'the batch took too long');
                    break;
                }
            }
            // Every branch below ends, for a stubborn file, in a run of its own,
            // seconds each with clamscan. A file that is gone, or that no longer
            // leads inside its tree, is not given one -- checked here, at the
            // moment of asking, whatever path put it back in the queue -- and no
            // scan spends more than a bounded number of runs on single files
            // (Shakaal 4: a flickering folder, 25 of 385 files in 5 min).
            $g = $this->stillAskable($g);
            if (!$g) { continue; }
            $single = count($g) === 1;
            if ($single && !$first && ++$this->singleRuns > self::singleRunsMax()) {
                $this->giveUp($jobId, $g[0], 'more than ' . self::singleRunsMax()
                            . ' files of this scan needed an engine run of their own', 0.0, $last);
                continue;
            }
            $limit  = $single ? self::fileTimeout() : ($first ? self::batchTimeout() : self::groupTimeout($g));
            // Only an untroubled batch goes over several connections. Once one was
            // cut off, the first file without an answer must be the slow one.
            $r = $this->ask($bin, $g, $jobId, $limit, $first && $t0 === null);
            $first  = false;
            foreach ($r['found'] as $f => $name) {
                // Null means the operator already cleared these exact bytes.
                $rec = $this->recordThreat((string) $f, $name, $jobId);
                if ($rec !== null) { $threats[] = $rec; }
            }
            $this->batchScanned += $r['done'];
            if ($this->progress !== null) {
                self::recordProgress($jobId, $this->progress[0] + $this->batchScanned, $this->progress[1] + count($threats));
            }
            if ($r['stopped']) { break; }
            $left = $r['left'];
            if (!$left) { continue; }
            if ($r['error'] === '') {                                // it ran to its end and could not read some
                if ($single) {
                    $this->giveUp($jobId, $left[0], $r['bad'][$left[0]] ?? 'no answer from the engine', $r['seconds'], $last);
                } else {
                    // One engine run per file is seconds each with clamscan. A file
                    // that is gone, or whose folder now leads out of its tree, is
                    // not asked about again: an account swapping a folder made 200
                    // such files take over 7 minutes (Shakaal 4, 2026-12-15).
                    foreach ($left as $f) {
                        clearstatcache(true);
                        if (!@file_exists($f)) { continue; }
                        if (!AccountRead::inTree($f)) { $this->outOfTree($f); continue; }
                        $queue[] = [$f];
                    }
                }
                $t0 = $t0 ?? microtime(true);
                continue;
            }

            // Cut off, or it broke. Is it the file, or the engine?
            if ($t0 === null) {
                $t0 = microtime(true);
                if (!$single) {
                    Logger::warn("Scan job {$jobId}: {$r['error']}, {$r['done']} of " . count($g)
                               . ' file(s) done; the others are tried in smaller groups');
                }
            }
            if ($this->engineWell($bin, $jobId)) {
                if ($single) {
                    $this->giveUp($jobId, $left[0], $r['cut'] ? 'time limit' : 'engine error: ' . $r['error'], $r['seconds'], $last);
                } elseif ($r['done'] > 0 && count($left) > 1 && empty($this->engine['multiscan'])) {
                    // It was busy with the first one left. The others go first,
                    // so the count moves on and nobody takes the scan for dead.
                    array_unshift($queue, array_slice($left, 1));
                    $queue[] = [$left[0]];
                } else {
                    array_unshift($queue, ...$halves($left));
                }
                continue;
            }
            if (self::isCancelled($jobId)) { break; }
            if (!$this->engineDown($jobId, $r['error'], count($left))) {
                // clamscan cannot do an empty file either. Nothing here is the files' fault.
                $this->putOff(array_merge($left, ...$queue), $r['error'], $last ? $jobId : 0);
                break;
            }
            // Not this group's fault, so it goes again as it is. Twice, and it may be.
            if (++$downs === 1) {
                array_unshift($queue, $left);
            } elseif ($single) {
                $this->giveUp($jobId, $left[0], 'the engine stopped on it', $r['seconds'], $last);
            } else {
                array_unshift($queue, ...$halves($left));
            }
        }
        return $threats;
    }

    /** @var int engine runs this scan spent on a single file */
    private $singleRuns = 0;

    /** Single-file engine runs one scan may spend (scan_single_runs_max). */
    public static function singleRunsMax(): int
    {
        return max(5, min(5000, (int) (Database::setting('scan_single_runs_max', '50') ?? 50)));
    }

    /** @param string[] $g @return string[] the files still there and still inside their tree */
    private function stillAskable(array $g): array
    {
        $keep = [];
        foreach ($g as $f) {
            clearstatcache(true);
            if (!@file_exists($f)) { continue; }
            if (!AccountRead::inTree($f)) { $this->outOfTree($f); continue; }
            $keep[] = $f;
        }
        return $keep;
    }

    /** Seconds for one file tried on its own. */
    public static function fileTimeout(): int
    {
        return max(30, min(600, (int) (Database::setting('scan_file_timeout', '120') ?? 120)));
    }

    private static function groupTimeout(array $files): int
    {
        $mb = 0;
        foreach ($files as $f) { $mb += min(self::CLAM_MAX_FILESIZE, (int) @filesize($f)) / 1048576; }
        return (int) min(self::GROUP_SECS, 30 + $mb);
    }

    /** It failed alone: once more at the end of the job, and then it is named. */
    private function giveUp(int $jobId, string $file, string $why, float $secs, bool $last): void
    {
        if ($why === 'time limit') { SlowFiles::slowed($file, $jobId); }
        if ($last) { SlowFiles::missed($jobId, $file, $why, $secs); }
        Logger::warn("Scan job {$jobId}: " . ($last ? 'not scanned: ' : 'tried alone and not finished: ') . $file . ' ('
                   . $why . ', ' . (int) round($secs) . ' s, ' . (int) @filesize($file) . ' bytes)');
        $this->later($file, $why, $secs, true);
    }

    /** Not tried alone. $named: the last try, so they are named now. */
    private function putOff(array $files, string $why, int $named = 0): void
    {
        foreach ($files as $f) {
            if ($named > 0) { SlowFiles::missed($named, $f, $why, 0.0); }
            $this->later($f, $why, 0.0, false);
        }
    }

    private function later(string $file, string $why, float $secs, bool $alone): void
    {
        $this->unscannedFiles++;
        if (count($this->late) < SlowFiles::KEPT) {
            $this->late[$file] = ['why' => $why, 'secs' => $secs, 'alone' => $alone, 'acct' => $this->acctNow];
        } else {
            $this->lateMore[$this->acctNow] = ($this->lateMore[$this->acctNow] ?? 0) + 1;
        }
    }

    /**
     * The end of the job: files that were put off go in batches as before, the
     * ones that failed alone are tried alone once more.
     *
     * @return array{0:array,1:string[]} findings, and one line per account with files not scanned
     */
    private function lateFiles(int $jobId, ?float $until): array
    {
        $bin     = self::clamscanBin();
        $threats = [];
        if ($this->late && $bin !== null && !self::isCancelled($jobId)) {
            $end = min(microtime(true) + self::LATE_SECS, $until ?? INF);
            Logger::info("Scan job {$jobId}: " . $this->unscannedFiles . ' file(s) without a result are tried again');
            $row  = Database::fetchOne('SELECT files_scanned, threats_found FROM scan_jobs WHERE id=?', [$jobId]);
            $base = [(int) ($row['files_scanned'] ?? 0), (int) ($row['threats_found'] ?? 0)];
            foreach ([false, true] as $alone) {
                $todo = array_filter($this->late, function (array $l) use ($alone): bool { return $l['alone'] === $alone; });
                foreach (array_chunk($todo, $alone ? 1 : 200, true) as $some) {
                    if (microtime(true) >= $end || self::isCancelled($jobId)) { break 2; }
                    foreach ($some as $f => $l) {
                        unset($this->late[$f]);
                        $this->unscannedFiles--;
                        $this->acctNow = $l['acct'];
                    }
                    $this->batchScanned = 0;
                    $this->progress     = [$base[0], $base[1] + count($threats)];
                    $this->engineAgain($jobId);
                    $some = array_values(array_filter(array_map('strval', array_keys($some)), 'is_file'));
                    if ($some) { $threats = array_merge($threats, $this->answerAll($bin, [$some], $jobId, $alone)); }
                    $base[0] += $this->batchScanned;
                }
            }
            $this->progress = null;
            self::recordProgress($jobId, $base[0], $base[1] + count($threats));
        }

        // Named here too when they were never reached a second time.
        $per = $this->lateMore;
        $had = array_column(SlowFiles::of($jobId), 'why', 'path');
        foreach ($this->late as $f => $l) {
            $per[$l['acct']] = ($per[$l['acct']] ?? 0) + 1;
            if (!isset($had[$f])) { SlowFiles::missed($jobId, (string) $f, $l['why'], $l['secs']); }
        }
        $n = array_sum($per);
        if ($n > 0) { Database::query('UPDATE scan_jobs SET files_unscanned=? WHERE id=?', [$n, $jobId]); }
        $lines = [];
        foreach ($per as $acct => $k) {
            $lines[] = $acct . ': ' . $k . ' file(s) not scanned';
            Logger::warn("Scan job {$jobId}: account {$acct} incomplete -- {$k} file(s) not scanned");
        }
        return [$threats, $lines];
    }

    /**
     * Ask the engine in use about these files, once.
     *
     * clamd goes through clamdscan. --fdpass: clamd runs as an unprivileged
     * user that cannot open customer files. With it, this (root) process opens
     * each file and passes the descriptor, so clamd reads exactly what clamscan
     * would have read. --stream is NOT used: it is capped by StreamMaxLength
     * and would change what is scanned.
     *
     * The CPU quota wraps clamscan only. Around clamdscan it would cap a thin
     * client and not the daemon doing the work. Our own daemon has the quota on
     * itself; the shared one has none, and the log and the panel say so. Its
     * configuration and priority are never touched.
     *
     * $wide: over several connections when the limit allows more than one core.
     * clamd reads one file at a time per connection, and clamdscan --multiscan
     * has no effect with a file list.
     *
     * @param string[] $files
     * @return array{found:array<string,string>,done:int,left:string[],bad:array<string,string>,
     *               error:string,cut:bool,stopped:bool,seconds:float}
     */
    private function ask(string $bin, array $files, int $jobId, int $limit, bool $wide = false): array
    {
        $out   = ['found' => [], 'done' => 0, 'left' => [], 'bad' => [], 'error' => '', 'cut' => false,
                  'stopped' => false, 'seconds' => 0.0];
        $e     = $this->engine;
        $clamd = $e !== null && $e['job'] === $jobId && $e['engine'] === 'clamd';
        if ($clamd) {
            // Same size cap as clamscan's --max-filesize=50M. clamd's MaxFileSize
            // may be larger, and a 51 MB file was flagged by clamd and skipped
            // by clamscan in the parity probe.
            $n     = count($files);
            $files = array_values(array_filter($files, function ($f) {
                $sz = @filesize($f);
                return $sz === false || $sz <= self::CLAM_MAX_FILESIZE;
            }));
            $out['done'] = $n - count($files);
            if (!$files) { return $out; }
        }

        $own = $clamd && ($e['kind'] ?? '') === 'own' && isset($e['pct']);
        if ($own) { OwnClamd::pace((int) $e['pct']); }
        $n     = $own && $wide ? max(1, min(OwnClamd::streams(), intdiv(count($files), 10))) : 1;
        $parts = [];
        foreach ($files as $i => $f) { $parts[$i % $n][] = $f; }

        // The engine is given descriptors, never names (engine_fds.py): a name
        // an account can change after this look is not opened by ClamAV.
        // Shakaal 4, 2026-12-15: clamscan read root's EICAR through a folder
        // swapped for a link. Its answers name /dev/fd/N; $byTok maps back.
        $fdw = self::fdWrapper();
        if ($fdw === null) {
            $out['left']  = $files;
            $out['error'] = 'python3 was not found, and ClamAV is not given files by name';
            return $out;
        }
        $byTok = []; $asked = []; $bases = []; $k = 0;
        ksort($parts);
        foreach ($parts as $pi => $part) {
            $bases[$pi] = self::FD_BASE + $k;
            foreach ($part as $f) { $t = '/dev/fd/' . (self::FD_BASE + $k++); $byTok[$t] = $f; $asked[] = $t; }
        }
        // Each engine run is also given the EICAR test file (engine_fds.py).
        // Shakaal 4, 6d290d5: a one-line #! wrapper around clamdscan was handed
        // /dev/fd/N, answered OK without reading, and the job ended "done, 0
        // threats" with EICAR in it. An answer set without FOUND for the test
        // file is not used, whatever the client is.
        $canary = [];
        if ($fdw !== '') {
            foreach (array_keys($parts) as $i => $pi) { $canary[$pi] = self::FD_BASE + $k + ($clamd ? $i : 0); }
            foreach (array_unique($canary) as $c) { $asked[] = '/dev/fd/' . $c; }
        }
        $skip = $fdw !== '' ? tempnam(sys_get_temp_dir(), 'sg-skip-') : '';

        // A list keeps the command line short. NUL-separated for the wrapper,
        // so a name with a line break in it is one name.
        $lists = []; $what = [];
        foreach ($parts as $pi => $part) {
            if ($fdw === '' && count($files) === 1 && strpos($files[0], "\n") !== false) { $what[$pi] = escapeshellarg($files[0]); break; }
            $list = tempnam(sys_get_temp_dir(), 'sg-scan-');
            if ($list !== false) { $lists[] = $list; }
            $body = $fdw !== '' ? implode("\0", $part) . "\0" : implode("\n", $part) . "\n";
            if ($list === false || $skip === false || file_put_contents($list, $body) === false) {
                foreach ($lists as $l) { @unlink($l); }
                if (is_string($skip) && $skip !== '') { @unlink($skip); }
                $out['left']  = $files;
                $out['error'] = 'could not write the file list';
                return $out;
            }
            $what[$pi] = '--file-list=' . escapeshellarg($list);
        }

        // timeout(1) stays as the second line: it outlives this process.
        if ($clamd) {
            $exe = (string) $e['bin'];
            // clamdscan cannot be handed descriptors (with --fdpass or --stream
            // it answers OK for /dev/fd/N unread), and neither can a wrapper
            // script around it: engine_fds.py's own client sends them to the
            // socket, always. clamdscan itself is only probed (clamdscanUsable).
            $ones = [];
            foreach ($what as $pi => $w) {
                $ones[$pi] = $fdw !== ''
                    ? sprintf('%s scan --skipped %s --base %d --canary %d -- clamdc --socket=%s --config-file=%s %s', $fdw,
                              escapeshellarg($skip), $bases[$pi], $canary[$pi], escapeshellarg((string) $e['socket']),
                              escapeshellarg((string) $e['conf']), $w)
                    : sprintf('%s --config-file=%s --fdpass%s --no-summary %s', escapeshellarg($exe),
                              escapeshellarg((string) $e['conf']), $e['multiscan'] ? ' --multiscan' : '', $w);
            }
            if ($n > 1) {
                // All at once, and the worst exit code of them. The lists are removed
                // here as well: a stopped scan's worker is killed and cannot do it.
                // Each connection under its own limit as well: one that is cut
                // off ends with 124 by itself, and the others keep their answers.
                $sh = 'p=; r=0; ';
                foreach ($ones as $o) { $sh .= 'timeout ' . (int) $limit . ' ' . $o . ' & p="$p $!"; '; }
                $ones = ['sh -c ' . escapeshellarg($sh . 'for i in $p; do wait $i; c=$?; [ $c -le $r ] || r=$c; done; rm -f '
                                       . implode(' ', array_map('escapeshellarg', $lists)) . '; exit $r')];
            }
            $cmd = sprintf('timeout %d nice -n%d ionice -c3 %s', $limit, self::getCpuNice(), reset($ones));
        } else {
            // The quota goes OUTSIDE timeout, so timeout and clamscan are both
            // inside the capped scope. nice and ionice stay: the quota is the
            // ceiling, nice is what makes this yield on a contended machine.
            $exe    = $bin;
            $limit += self::LOAD_SECS;
            $cap    = self::cpuCapPrefix();
            $pre    = $fdw !== '' ? sprintf('%s scan --skipped %s --base %d --canary %d -- ', $fdw, escapeshellarg($skip),
                                            self::FD_BASE, reset($canary)) : '';
            $cmd    = sprintf('%stimeout %d nice -n%d ionice -c3 %s%s --no-summary --max-filesize=50M --max-scansize=200M %s',
                              $cap === '' ? '' : $cap . ' ', $limit, self::getCpuNice(), $pre, escapeshellarg($bin), reset($what));
        }

        $beat = time();
        $turn = function (int $answered) use ($jobId, &$beat, $own, $e): bool {
            if ($own) { OwnClamd::pace((int) $e['pct']); }
            if (time() - $beat >= 20) {
                $beat = time();
                if ($this->progress !== null) {
                    self::recordProgress($jobId, $this->progress[0] + $this->batchScanned + $answered, $this->progress[1]);
                } else {
                    self::heartbeat($jobId);
                }
            }
            return !self::isCancelled($jobId);
        };
        $r = EngineRun::run($cmd, $fdw !== '' ? $asked : $files, $limit, self::fileTimeout(), $clamd && isset($this->talks[$exe]), $turn);
        foreach ($lists as $l) { @unlink($l); }
        if ($r['talks']) { $this->talks[$exe] = true; }
        $skipped = [];
        $unseen  = false;
        if ($fdw !== '') {
            foreach (['ok', 'found', 'bad'] as $key) {
                $named = [];
                foreach ($r[$key] as $t => $v) { $named[$byTok[$t] ?? $t] = $v; }
                $r[$key] = $named;
            }
            $r['other'] = array_map(function ($l) use ($byTok) { return strtr($l, $byTok); }, $r['other']);
            foreach (explode("\0", (string) @file_get_contents($skip)) as $f) {
                if ($f === '') { continue; }
                $skipped[$f] = true;
                clearstatcache(true);
                if (@file_exists($f) || @is_link($f)) { $this->outOfTree($f); }
            }
            @unlink($skip);
            // The test file: wanted from every run that was given a file at all.
            // Without it no "OK" of that run is believed. Its findings are kept:
            // a detection is never a false clean, and is checked again when
            // recorded (notTheirs). The test file goes first, so a run cut off
            // later has already shown that it reads.
            foreach ($parts as $pi => $part) {
                $tok = '/dev/fd/' . $canary[$pi];
                $given = count(array_filter($part, function ($f) use ($skipped) { return !isset($skipped[$f]); }));
                if ($given && !isset($r['found'][$tok]) && !$r['stopped']) { $unseen = true; }
            }
            foreach (array_unique($canary) as $c) {
                unset($r['found']['/dev/fd/' . $c], $r['ok']['/dev/fd/' . $c], $r['bad']['/dev/fd/' . $c]);
                $r['other'] = array_values(array_filter($r['other'], function ($l) use ($c) { return strpos($l, '/dev/fd/' . $c . ':') !== 0; }));
            }
            // Exit 1 is "found": the test file alone does not make it so.
            if (!$unseen && $r['rc'] === 1 && !$r['found']) { $r['rc'] = 0; }
            if ($unseen) { $r['ok'] = []; $r['bad'] = []; }
        }

        $out['found']   = $r['found'];
        $out['seconds'] = $r['seconds'];
        $out['stopped'] = $r['stopped'];
        $out['cut']     = $r['cut'];
        if ($r['cut']) {
            $out['error'] = ($clamd ? 'clamd' : 'clamscan') . ' batch timed out after ' . (int) round($r['seconds']) . 's';
        } elseif (!$r['stopped']) {
            // Exit 2 is normal for a file that vanished or cannot be read, when
            // the engine names it. Without a file named it read nothing at all.
            $lines = $r['other'];
            foreach ($r['found'] as $f => $name) { $lines[] = "{$f}: {$name} FOUND"; }
            $rc = $r['rc'] === 2 && $r['bad'] ? 0 : $r['rc'];
            $out['error'] = $clamd ? self::parseDaemonOutput($lines, $rc)['error'] : self::clamscanFailure($lines, $rc);
        }
        if ($unseen && $out['error'] === '' && !$r['stopped']) {
            $out['error'] = ($clamd ? 'clamd' : 'clamscan') . ' did not report the EICAR test file it was given with the files: '
                          . 'it did not read what it was handed, or its database has no EICAR signature; no file of this run is called clean';
            Logger::warn("Scan job {$jobId}: " . $out['error']);
        }
        // It ran to its end. One that prints only what it finds has answered
        // for the rest by that.
        $whole = !$unseen && !$r['cut'] && !$r['stopped'] && $out['error'] === '' && (!$r['talks'] || count($files) === 1);
        foreach ($files as $f) {
            if (isset($skipped[$f])) { $out['done']++; continue; }        // refused or gone: reported, not asked again
            if (isset($r['ok'][$f]) || isset($r['found'][$f])) { $out['done']++; continue; }
            if (isset($r['bad'][$f])) { $out['bad'][$f] = $r['bad'][$f]; }
            elseif ($whole) { $out['done']++; continue; }
            clearstatcache(true, $f);
            if (file_exists($f) || is_link($f)) { $out['left'][] = $f; }     // gone: nothing to scan
        }
        return $out;
    }

    /** First descriptor engine_fds.py hands ClamAV; its own files open below it. */
    private const FD_BASE = 64;

    /**
     * The command that opens and checks each file and gives ClamAV the
     * descriptor: '' on a machine without links or owners (Windows, the
     * developer's), null when python3 is missing (then nothing is scanned by
     * name either).
     */
    private static function fdWrapper(): ?string
    {
        if (DIRECTORY_SEPARATOR !== '/') { return ''; }
        foreach (['/usr/bin/python3', '/usr/libexec/platform-python', '/usr/local/bin/python3'] as $py) {
            if (@is_executable($py)) {
                return escapeshellarg($py) . ' -I -S -B ' . escapeshellarg(dirname(__DIR__) . '/daemon/engine_fds.py');
            }
        }
        return null;
    }

    /**
     * Can the engine do one small file? That tells a slow file from a daemon
     * that hangs, and from one that answers PING and finishes nothing.
     */
    private function engineWell(string $bin, int $jobId): bool
    {
        $e = $this->engine;
        if ($e !== null && ($e['kind'] ?? '') === 'own' && OwnClamd::talk((string) $e['socket'], 'PING', 5) !== 'PONG') { return false; }
        $f = tempnam(sys_get_temp_dir(), 'sg-well-');
        if ($f === false) { return false; }
        // Never the same twice: clamd remembers clean files.
        file_put_contents($f, 'ServerScrub engine check ' . uniqid('', true) . "\n");
        $r = $this->ask($bin, [$f], $jobId, 30);
        @unlink($f);
        return $r['error'] === '' && $r['done'] === 1;
    }

    /**
     * The daemon did not do it. Ours is started again, up to three times an
     * hour; a shared one is never touched by us. Without one clamscan takes
     * over, and the daemon is asked for again later.
     *
     * @return bool false when clamscan itself is what failed
     */
    private function engineDown(int $jobId, string $why, int $again): bool
    {
        $e = $this->engine;
        if ($e === null || $e['engine'] !== 'clamd') { return false; }
        $own  = ($e['kind'] ?? '') === 'own';
        $name = $own ? 'own clamd' : 'clamd';
        $wait = self::ENGINE_RETRY;
        $said = 'clamd batch error: ' . $why;
        if ($own) {
            OwnClamd::failed(true);
            $this->restarts = array_filter($this->restarts, function (int $t): bool { return $t > time() - self::ENGINE_REST; });
            if (count($this->restarts) < self::ENGINE_STARTS) {
                $this->restarts[] = time();
                Logger::warn("Scan job {$jobId}: scan engine: own clamd is started again after batch error ({$why})");
                $this->engine = null;
                $n = $this->scanEngine($jobId, true);
                if ($n['engine'] === 'clamd') { self::$speed['restarted'] = time(); return true; }
                $said .= '; ' . $n['reason'];
            } else {
                $wait  = self::ENGINE_REST;
                $said .= '; it was started again ' . self::ENGINE_STARTS . ' times within an hour';
            }
        }
        $this->engine = ['job' => $jobId, 'engine' => 'clamscan', 'kind' => 'clamscan', 'bin' => null, 'conf' => null,
                         'socket' => null, 'multiscan' => false, 'settled' => true, 'reason' => $said, 'fell' => $said,
                         'retry_at' => time() + $wait];
        self::recordEngine($jobId, $this->engine);
        Logger::warn("Scan job {$jobId}: scan engine: {$name} -> clamscan after batch error ({$why}); re-scanning {$again} file(s)."
                   . ' A daemon is tried again in ' . (int) ($wait / 60) . ' minutes');
        return true;
    }

    /** On clamscan since a daemon failed, and long enough: try for a daemon again. */
    private function engineAgain(int $jobId): void
    {
        $e = $this->engine;
        if ($e === null || $e['job'] !== $jobId || !isset($e['retry_at']) || time() < $e['retry_at']) { return; }
        $this->engine = null;
        $n = $this->scanEngine($jobId, true);
        if ($n['engine'] === 'clamd') { return; }
        $this->engine['retry_at'] = time() + self::ENGINE_RETRY;
        $this->engine['fell']     = $n['reason'];
        self::recordEngine($jobId, $this->engine);
    }

    /**
     * How fast the job goes, noted once a minute, and whether that is much
     * slower than it was. A scan at a fifth of its speed looked like any other
     * for hours. Time spent waiting for a backup does not count.
     */
    private static function speed(int $jobId, int $files): void
    {
        $now = time();
        $sp  = &self::$speed;
        if (($sp['job'] ?? 0) !== $jobId) {
            $sp = ['job' => $jobId, 't0' => $now, 'n0' => $files, 's' => [[$now, $files]], 'warned' => false]
                + array_intersect_key($sp, ['why' => 1, 'mb' => 1]);
            return;
        }
        $last = end($sp['s']);
        if ($now - $last[0] < 60) { return; }
        $sp['s'][] = [$now, $files];
        $j = self::speedOf($sp['s'], $sp['t0'], $sp['n0'], $now, $files);
        while (count($sp['s']) > 2 && $sp['s'][1][0] <= $now - 900) { array_shift($sp['s']); }

        $why = (string) ($sp['why'] ?? '');
        $j['warn'] = '';
        if ($why !== '') {
            $j['warn'] = 'a slower scan engine is in use (' . $why . ')';
        } elseif ($j['slow']) {
            $j['warn'] = $now - (int) ($sp['restarted'] ?? 0) < 1800 ? 'the scan engine was started again'
                       : ((int) ($sp['mb'] ?? 0) >= 128 ? 'one batch contains very large files' : 'reason not known');
        }
        if ($j['warn'] !== '' && !$sp['warned']) {
            $sp['warned'] = true;
            Logger::event('scan_slow', 'medium', '', '', "Scan job {$jobId} is slower than it was: " . $j['warn']);
        }
        try {
            // Bytes as well as files: one 10 MB mail file and one 2 KB PHP file
            // were the same "1 file" and the rate meant nothing.
            $mb = self::$bytesDone['job'] === $jobId ? (int) round(self::$bytesDone['bytes'] / 1048576) : 0;
            Database::query('UPDATE scan_jobs SET scan_speed=? WHERE id=?', [json_encode($j + ['at' => $now, 'mb_done' => $mb]), $jobId]);
        } catch (\Throwable $x) {
            // Before the migration: the panel shows no speed.
        }
    }

    /**
     * Files an hour over the last 10 minutes and the whole job, and whether the
     * last 15 minutes were under half of everything before them.
     *
     * @param array<int,array{0:int,1:int}> $s [time, files], oldest first
     * @return array{rate10:int,rate:int,slow:bool}
     */
    public static function speedOf(array $s, int $t0, int $n0, int $now, int $files): array
    {
        $at = function (int $ago) use ($s, $now): array {
            $x = $s[0];
            foreach ($s as $y) { if ($y[0] <= $now - $ago) { $x = $y; } }
            return $x;
        };
        $per = function (array $a) use ($now, $files): float {
            return $now > $a[0] ? ($files - $a[1]) * 3600 / ($now - $a[0]) : 0.0;
        };
        $q   = $at(900);
        // Before that the job must have run long enough to have a usual speed.
        $was = $q[0] - $t0 >= 600 && $now - $q[0] >= 900 ? ($q[1] - $n0) * 3600 / ($q[0] - $t0) : 0.0;
        return ['rate10' => (int) round($per($at(600))), 'rate' => (int) round($per([$t0, $n0])),
                'slow' => $was > 0 && $per($q) < $was / 2];
    }

    /**
     * Read clamdscan's output: FOUND lines, and whether the batch is trustworthy.
     *
     * An error is: exit 2 or any other exit outside 0/1/124, a line about the
     * connection or socket, or an ERROR line for a file that still exists.
     * An ERROR for a file that is gone is not one -- it was deleted between
     * the walk and the scan, and clamscan would not have read it either;
     * failing the engine over on every churned cache file would put a busy
     * server back on clamscan for no gain.
     *
     * @param string[] $output
     * @return array{found:array<int,array{0:string,1:string}>,error:string}
     */
    public static function parseDaemonOutput(array $output, int $rc): array
    {
        $found = [];
        $error = '';
        $fileErrors = 0;
        $goneErrors = 0;
        foreach ($output as $line) {
            $line = rtrim($line);
            if (preg_match('/^(.+):\s+(.+)\s+FOUND$/', $line, $m)) {
                $found[] = [$m[1], $m[2]];
                continue;
            }
            // clamdscan 1.4.x, --fdpass, for a path it cannot open:
            //   "ERROR: Can't access file /home/x/gone.php"
            // Seen in docker for every file deleted between walk and scan. It
            // made one churned cache file push the whole job to clamscan.
            if (preg_match("#^ERROR: Can't access file (/.+)$#", $line, $m)
                || preg_match('#^(/.+?):\s+(.*)\s+ERROR$#', $line, $m)) {
                if (file_exists($m[1]) || is_link($m[1])) {
                    $fileErrors++;
                    if ($error === '') { $error = 'could not scan ' . $m[1] . ': ' . ($m[2] ?? "can't access file"); }
                } else {
                    $goneErrors++;
                }
                continue;
            }
            if (stripos($line, 'ERROR') !== false || stripos($line, 'connect') !== false
                || stripos($line, 'socket') !== false) {
                if ($error === '') { $error = substr($line, 0, 200); }
            }
        }
        if ($error === '' && $rc !== 0 && $rc !== 1 && $rc !== 124) {
            // Exit 2 explained entirely by vanished files is the one benign case.
            if (!($rc === 2 && $goneErrors > 0 && $fileErrors === 0)) {
                $error = 'clamdscan exit ' . $rc;
            }
        }
        return ['found' => $found, 'error' => $error];
    }

    /**
     * Persist one ClamAV detection and report it.
     *
     * Returns null when a not-malware verdict covers this file's current
     * contents: the file was still scanned and still matched, but the operator
     * has already judged these bytes and we do not re-ask.
     */
    /**
     * The engine named this file by its path, and read it by that path. If
     * the name no longer leads to a file in the same tree -- an account's link
     * swapped in -- what was read may have been root's, and nothing is
     * recorded against the account's name. Logged, never silent.
     */
    private static function notTheirs(string $filePath): bool
    {
        if (!file_exists($filePath)) { return false; }
        $before = AccountRead::$refused;
        $h = AccountRead::open($filePath);
        if ($h !== null) { fclose($h); return false; }
        if (AccountRead::$refused === $before) { return false; }   // unreadable, not refused
        Logger::warn('Scanner: a finding for ' . $filePath . ' was not recorded: the name does not lead to a file of that tree');
        return true;
    }

    private function recordThreat(string $filePath, string $threatName, int $jobId): ?array
    {
        if ($this->hold($filePath, $threatName, function () use ($filePath, $threatName, $jobId) {
            return $this->recordThreat($filePath, $threatName, $jobId);
        })) { return null; }
        // wordpress.org's own file in its own place: no finding at all.
        if (OfficialChecksums::ownPlace($filePath)) { return null; }
        if (self::notTheirs($filePath)) { return null; }
        $threatId = ThreatStore::record([
            'scan_job_id'  => $jobId,
            'file_path'    => $filePath,
            'threat_name'  => $threatName,
            'threat_type'  => $this->classifyThreat($threatName),
            'severity'     => $this->getSeverity($threatName),
            'hash'         => file_exists($filePath) ? AccountRead::sha256($filePath) : null,
            'size'         => file_exists($filePath) ? filesize($filePath) : 0,
            'status'       => 'active',
            'cpanel_user'  => self::getCpanelUser($filePath),
        ]);

        if ($threatId === null) { return null; }

        // A flagged .htaccess raises its own event, once per content, so for
        // that name this one waits for the result. finally: an error in the
        // policy must not cost the alert.
        $alerted = !HtaccessGuard::covers($filePath);
        if ($alerted) {
            Logger::event('malware_detected', $this->getSeverity($threatName), '',
                          $filePath, "Malware detected: {$threatName}");
        }
        try {
            $r = $this->applyThreatPolicy($filePath, $threatId, $this->getSeverity($threatName),
                                          $threatName, $jobId);
            $alerted = $alerted || !empty($r['alerted']);
        } finally {
            if (!$alerted) {
                Logger::event('malware_detected', $this->getSeverity($threatName), '',
                              $filePath, "Malware detected: {$threatName}");
            }
        }

        return ['id' => $threatId, 'file' => $filePath, 'name' => $threatName];
    }

    public function runClamScan(string $path, int $jobId): array {
        $bin = self::clamscanBin();
        // No binary, or a binary with no signature database — clamscan would
        // either be missing or error out on every file. The pattern engine needs
        // no database, so it is the correct fallback in both cases.
        if ($bin === null || !self::clamSignaturesPresent()) {
            self::recordEngine($jobId, ['kind' => 'pattern']);
            return $this->runPatternScan($path, $jobId);
        }

        // Batched rather than one recursive invocation. A single clamscan over
        // /home reports nothing until it finishes — which for a real account is
        // many minutes of a UI showing "Files: 0" and a progress bar that could
        // not move. Batching gives a real, rising count.
        $batchSize = max(25, min(1000, (int) (Database::setting('scan_batch_size', '200') ?? 200)));

        // The engine is decided for the whole job, not per path (SERV-52): a
        // server-wide sweep calls this once per account. But our own clamd is
        // only started for a job of more than two batches (SERV-62), and how big
        // a job is, is known only by walking it. So files are held, up to two
        // batches, until this path ends or the job has shown its size. No second
        // walk to count them.
        if ($this->sizeJob !== $jobId) { $this->sizeJob = $jobId; $this->jobFiles = 0; }
        $largeAt = 2 * $batchSize;
        if ($this->saidNotRun !== $jobId) {
            $this->saidNotRun = $jobId;
            Logger::info("Scan job {$jobId}: ClamAV and every built-in rule are used; learned variants,"
                       . ' learned addresses, the flat patterns and custom patterns are not, with ClamAV present');
        }

        $threats = [];
        $batch   = [];
        $scanned = 0;
        $mailToo = self::scansMailStorage();

        /* CUMULATIVE ACROSS PATHS, not per path.
         *
         * A server-wide sweep is called once per account web root -- about 120
         * of them on the production box -- and both of these counters were
         * local to one call, so each path's progress write overwrote the
         * previous one with its own total. Job 12457 therefore reported
         * threats_found = 32,003, the FIRST account's share, while the threats
         * table held 154,323 rows for it: the one number an operator would
         * look at understated the incident five-fold, and files_scanned went
         * DOWN every time a smaller account started.
         *
         * The base is read once per path, not per batch. */
        $base = Database::fetchOne(
            'SELECT files_scanned, threats_found FROM scan_jobs WHERE id=?', [$jobId]);
        $baseFiles   = (int) ($base['files_scanned'] ?? 0);
        $baseThreats = (int) ($base['threats_found'] ?? 0);

        foreach ($this->walkFiles($path) as $file) {
            // Our own rules and the learned exact match run in this walk too.
            // With ClamAV installed the pattern engine never runs at all, so
            // on such a server nothing else would ever ask them.
            self::$reading = $file;
            try {
                $k = $this->kitCheck($file, $jobId);
            } catch (\Throwable $e) {
                $this->noteUnchecked($file, $e->getMessage());
                $k = null;
            }
            if ($k !== null) {
                $threats[] = $k;
                if (!is_file($file)) { continue; }   // removed: nothing left for clamscan
            }
            if (!$mailToo && self::isMailStorage($file) && !isset($this->mailForce[str_replace(DIRECTORY_SEPARATOR, '/', $file)])) {
                $this->mailSkipped['files']++;
                $this->mailSkipped['bytes'] += (int) @filesize($file);
                continue;
            }
            $batch[] = $file;
            $this->jobFiles++;
            if (count($batch) < $batchSize) { continue; }
            if ($this->jobFiles <= $largeAt && count($batch) < $largeAt) { continue; }
            if ($this->jobFiles > $largeAt) {
                $this->scanEngine($jobId, true);
            } elseif ($this->engine === null || $this->engine['job'] !== $jobId) {
                // Exactly two batches so far. One more file decides it.
                continue;
            }

            while (count($batch) >= $batchSize) {
                if (!$this->flushBatch($bin, $batch, $batchSize, $jobId, $threats, $scanned,
                                       $baseFiles, $baseThreats)) {
                    return $threats;
                }
            }
        }

        if ($batch) { $this->scanEngine($jobId, $this->jobFiles > $largeAt); }
        while ($batch) {
            if (!$this->flushBatch($bin, $batch, $batchSize, $jobId, $threats, $scanned,
                                   $baseFiles, $baseThreats)) {
                return $threats;
            }
        }

        self::recordProgress($jobId, $baseFiles + $scanned, $baseThreats + count($threats));
        return $threats;
    }

    /**
     * Scan the first $size files of $batch and take them off it. False when the
     * job must stop. $threats and $scanned are the path's running totals.
     */
    private function flushBatch(string $bin, array &$batch, int $size, int $jobId, array &$threats,
                                int &$scanned, int $baseFiles, int $baseThreats): bool
    {
        // Before the batch as well as after it: the job may have been stopped
        // while a daemon was loading, which can take minutes.
        if (self::isCancelled($jobId)) {
            Logger::info("Scan job {$jobId} cancelled after {$scanned} file(s)");
            self::recordProgress($jobId, $baseFiles + $scanned, $baseThreats + count($threats));
            return false;
        }

        // Or at 256 MB: 1.8 GB of mail in 200 files ran past every time limit.
        // A file over the engine's own limit is not read, so it weighs nothing.
        $bytes = 0;
        foreach (array_slice($batch, 0, $size) as $n => $f) {
            $b = (int) @filesize($f);
            if ($b > self::CLAM_MAX_FILESIZE) { $b = 0; }
            if ($n > 0 && $bytes + $b > self::BATCH_BYTES) { $size = $n; break; }
            $bytes += $b;
        }
        self::$speed['mb'] = (int) ($bytes / 1048576);
        if (self::$bytesDone['job'] !== $jobId) { self::$bytesDone = ['job' => $jobId, 'bytes' => 0]; }
        self::$bytesDone['bytes'] += $bytes;
        $this->progress = [$baseFiles + $scanned, $baseThreats + count($threats)];
        $threats  = array_merge($threats, $this->scanBatchOnEngine($bin, array_splice($batch, 0, $size), $jobId));
        $this->progress = null;
        $scanned += $this->batchScanned;
        self::recordProgress($jobId, $baseFiles + $scanned, $baseThreats + count($threats));

        // Stop between batches when asked.
        //
        // This is the graceful half of stopping a scan: the signal sent to
        // the process group is the forceful half. Checking here means a
        // stop leaves the database consistent and the partial results
        // recorded, rather than relying on a SIGKILL landing somewhere
        // harmless.
        if (self::isCancelled($jobId)) {
            Logger::info("Scan job {$jobId} cancelled after {$scanned} file(s)");
            return false;
        }

        // Stand down while a backup runs. Between batches, so the check is
        // cheap and the scan never stops mid-clamscan.
        return self::waitOutBackup($jobId);
    }


    /**
     * Pattern-based PHP scanner (fallback when ClamAV not installed)
     */
    public function runPatternScan(string $path, int $jobId): array {
        $threats = [];
        $scanned = 0;

        // Cumulative across paths, for the same reason as runClamScan(): a
        // sweep calls this once per account and both counters were local to
        // one call, so each path overwrote the last one's totals.
        $base = Database::fetchOne(
            'SELECT files_scanned, threats_found FROM scan_jobs WHERE id=?', [$jobId]);
        $baseFiles   = (int) ($base['files_scanned'] ?? 0);
        $baseThreats = (int) ($base['threats_found'] ?? 0);

        foreach ($this->getPhpFiles($path) as $file) {
            // Counted before the size check: the file WAS examined and skipped,
            // and a progress counter that stalls on a directory of large files
            // looks identical to a dead scan.
            $scanned++;
            if ($scanned % 100 === 0) {
                self::recordProgress($jobId, $baseFiles + $scanned, $baseThreats + count($threats));
            }

            self::$reading = $file;
            try {
                if (Heuristics::disguiseName($file)) {
                    $t = $this->disguiseCheck($file, $jobId);
                    if ($t !== null) { $threats[] = $t; }
                    continue;
                }
                $content = $this->readForRules($file);
                if ($content === null) { continue; }
                // SERV-226: a .phar is judged by its stub (or, when it is plain
                // PHP, by all of it) from here on, exactly as a .php file; the
                // code inside a real archive only reports.
                $pharNote = null;
                $before = count($threats);
                if (PharRead::isPharName($file)) {
                    [$content, $pharNote] = $this->pharPrepare($file, $content, $jobId, $threats);
                }

                // An extensionless file is admitted for the learned exact match and
                // nothing else (SERV-45 R1.1): the December list holds payloads
                // with no extension, and no PHP rule was written for them.
                if (Heuristics::exactOnlyName($file, strlen($content))) {
                    $l = LearnedSignatures::matchExact($content);
                    if ($l !== null) {
                        $t = $this->recordLearned($file, $l, $jobId);
                        if ($t !== null) { $threats[] = $t; }
                    }
                    continue;
                }

                // A php.ini or .htaccess is admitted for the kit's rules and the
                // learned exact match, and for nothing else: the flat patterns and
                // custom signatures were written for PHP and never see these.
                if (Heuristics::kitConfigName($file) !== null) {
                    $k = $this->kitInspect($file, $content, $jobId, false);
                    if ($k !== null) { $threats[] = $k; }
                    continue;
                }

                // A file wordpress.org publishes, byte for byte, for the installed
                // version of its plugin or of core is not a heuristic finding: a
                // production dry run found 1,392 high/critical hits on exactly
                // such files (Elementor, WooCommerce, Jetpack...). Fingerprints
                // still apply. No list (offline, budget, premium plugin): scanned
                // as before.
                if (OfficialChecksums::verify($file, $content) !== null) {
                    $l = self::officialFingerprint(LearnedSignatures::matchExact($content));
                    if ($l !== null) {
                        $t = $this->recordLearned($file, $l, $jobId);
                        if ($t !== null) { $threats[] = $t; }
                    }
                    continue;
                }

                if (ProductFiles::changed($file)) {
                    $t = $this->recordReportOnly($file, ProductFiles::finding(), $jobId);
                    if ($t !== null) { $threats[] = $t; }
                    continue;
                }

                // Heuristics run FIRST, and a hit ends this file.
                //
                // The flat patterns below ask one question per rule: "does this
                // regex appear?" Every file that mattered during the October 2026
                // incident answered no to all of them -- an upload shell whose
                // only tell was hash_equals() sitting next to move_uploaded_file,
                // a 456-byte mu-plugin of entirely ordinary WordPress calls that
                // logged anyone in from a query string, and a persistence loader
                // living in wp-content/db.php. Those need a conjunction of
                // conditions and a path, which is what Heuristics evaluates.
                //
                // First, not last, because when both fire the heuristic says
                // something the operator can act on ("an authenticated
                // arbitrary-file-upload shell") where the flat pattern says
                // "long_base64".
                $h = Heuristics::evaluate($file, $content);
                $this->noteRuleErrors($file, $h);
                if ($h !== null && empty($h['report_only'])) {
                    // The learned fingerprints are still asked, so the record can
                    // name both when both match; the heuristic stays first.
                    $t = $this->recordHeuristic($file, $h, $jobId, LearnedSignatures::match($content));
                    if ($t !== null) { $threats[] = $t; }
                    continue;
                }
                if ($h !== null && !$this->hold($file, 'SG.WP.' . $h['name'], function () use ($file, $h, $jobId) {
                    return $this->recordReportOnly($file, $h, $jobId);
                })) {
                    $threatId = ThreatStore::record([
                        'scan_job_id' => $jobId,
                        'file_path'   => $file,
                        'threat_name' => 'SG.WP.' . $h['name'],
                        'threat_type' => 'backdoor',
                        'severity'    => $h['severity'],
                        'hash'        => AccountRead::sha256($file),
                        'size'        => filesize($file),
                        'status'      => 'active',
                        'cpanel_user' => self::getCpanelUser($file),
                        // Why, in words, stored with the finding. A threat row
                        // reading "SG.WP.auth_cookie_in_dropin" tells an operator
                        // nothing they can act on; the sentence tells them what
                        // the file does and why its location condemns it.
                        'detail'      => $h['why'],
                    ]);
                    // Cleared by an operator verdict. `continue`, not `break`: the
                    // heuristic is done with this file either way, and the pattern
                    // loop below would otherwise re-report the same cleared bytes
                    // under a different signature name.
                    if ($threatId === null) { continue; }
                    $threats[] = [
                        'id'   => $threatId,
                        'file' => $file,
                        'name' => $h['name'],
                        'why'  => $h['why'],
                        'also' => $h['also'],
                    ];
                    Logger::warn(sprintf('Heuristic %s (%s) on %s -- %s',
                        $h['name'], $h['severity'], $file, $h['why']));
                    if (!empty($h['report_only'])) {
                        // Content rules (injected SEO): an alert, never an automatic
                        // removal. A page about a gambling crackdown reads the same
                        // as a doorway page to a regex; a person decides.
                        Database::query('UPDATE threats SET action_taken=? WHERE id=?',
                                        [self::FLAGGED_ONLY, $threatId]);
                        Logger::event('malware_detected', $h['severity'], '', $file,
                                      'Suspected ' . $h['name'] . ' - left in place for review: ' . $h['why']);
                        // NOT the end of this file: a backdoor appended to a gambling
                        // page must still be caught by the learned fingerprints and
                        // the patterns below, or a gambling title becomes a shield.
                    }
                }

                // Fingerprints of malware this server confirmed before. After the
                // heuristics, which name what a file does; before the flat
                // patterns, which only name a regex.
                // A web address alone only reports, so it must not end the file
                // before the patterns that act have been asked.
                $l = LearnedSignatures::match($content);
                if ($l !== null && strpos($l['name'], LearnedSignatures::ADDRESS) !== 0) {
                    $t = $this->recordLearned($file, $l, $jobId);
                    if ($t !== null) { $threats[] = $t; }
                    continue;
                }

                $flat = false;
                $content = WeakPatterns::code($content);
                foreach ($this->flatOrder() as $sigName => $pattern) {
                    if (preg_match(PhpFlow::fast($pattern, $content), $content)) {
                        // SERV-209: a JSON blob in a file that cannot run code is data, not a finding.
                        if (EncodedData::rule("SG.PHP.$sigName") !== null && EncodedData::blob($content)) { continue; }
                        $flat = true;
                        $only = in_array($sigName, Signatures::REPORT_ONLY, true);
                        // A report-only rule has already put this file on the list,
                        // and "it is encoded" is no reason to do more (SERV-85).
                        if (($only || WeakPatterns::is("SG.PHP.$sigName")) && $h !== null) { break; }
                        $t = $this->recordFlat($file, (string) $sigName, $only, $jobId);
                        if ($t !== null) { $threats[] = $t; }
                        break; // One match per file is enough
                    }
                }

                // Also check custom signatures
                foreach ($this->customSignatures as $sig) {
                    if ($sig['type'] === 'regex' && preg_match($sig['pattern'], $content)) {
                        $flat = true;
                        $cid = ThreatStore::record([
                            'scan_job_id' => $jobId,
                            'file_path'   => $file,
                            'threat_name' => $sig['name'],
                            'threat_type' => 'custom',
                            'severity'    => 'high',
                            'hash'        => AccountRead::sha256($file),
                            'size'        => filesize($file),
                            'status'      => 'active',
                        ]);
                        if ($cid !== null && OfficialChecksums::updateCopy($file)) {
                            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                                            [self::FLAGGED_ONLY, self::UPDATE_COPY_WHY, $cid]);
                        }
                    }
                }

                if (!$flat && $l !== null) {
                    $t = $this->recordLearned($file, $l, $jobId);
                    if ($t !== null) { $threats[] = $t; }
                } elseif (!$flat && $h === null) {
                    $t = $this->reportForeignOwner($file, $jobId);
                    if ($t !== null) { $threats[] = $t; }
                }
            } catch (\Throwable $e) {
                $this->noteUnchecked($file, $e->getMessage());
            } finally {
                // SERV-226: a .phar that could not be read as an archive was
                // judged on its first 64 KB; whatever was found says so.
                if (isset($pharNote) && $pharNote !== null) {
                    $this->pharNoteOn(array_slice($threats, $before ?? 0), $pharNote);
                    $pharNote = null;
                }
            }
        }


        self::recordProgress($jobId, $baseFiles + $scanned, $baseThreats + count($threats));
        return $threats;
    }

    /** Record a match of one flat pattern and apply the policy to it. */
    private function recordFlat(string $file, string $sigName, bool $only, int $jobId): ?array
    {
        $name = "SG.PHP.$sigName";
        if ($this->hold($file, $name, function () use ($file, $sigName, $only, $jobId) {
            return $this->recordFlat($file, $sigName, $only, $jobId);
        })) { return null; }
        $sev = $this->getSeverityFromSig($sigName);
        $threatId = ThreatStore::record([
            'scan_job_id' => $jobId,
            'file_path'   => $file,
            'threat_name' => $name,
            'threat_type' => $this->classifySigName($sigName),
            'severity'    => $sev,
            'hash'        => AccountRead::sha256($file),
            'size'        => filesize($file),
            'status'      => 'active',
            'cpanel_user' => self::getCpanelUser($file),
        ]);
        // Cleared by an operator verdict.
        if ($threatId === null) { return null; }
        if ($only) {
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                            [self::FLAGGED_ONLY, self::GENUINE_TOO_WHY, $threatId]);
            Logger::event('malware_detected', $sev, '', $file, "Suspected $sigName - left in place for review: " . self::GENUINE_TOO_WHY);
        } else {
            // Severity decides: delete outright, or quarantine with a deadline.
            $this->applyThreatPolicy($file, $threatId, $sev, $name, $jobId);
        }
        return ['id' => $threatId, 'file' => $file, 'name' => $sigName];
    }

    /**
     * Our own rules, for one file of the ClamAV walk. Null when the file is
     * not one they read or nothing was found.
     *
     * The same files the scan reads without ClamAV, and the same rules: until
     * SERV-73 this ran two of the 28 rows of Heuristics::rules(), so on every
     * server with ClamAV the rest were never asked. Everything else on the
     * disk costs a string comparison and one stat.
     */
    private function kitCheck(string $file, int $jobId): ?array
    {
        $size = @filesize($file);
        if ($size === false) { $this->noteUnchecked($file, 'it could not be read'); return null; }
        if ($size <= 0) { return null; }
        if (Heuristics::exactOnlyName($file, $size)) {
            // Extensionless, up to 1 MiB: the learned exact match alone (SERV-45 R1.1).
            if (Heuristics::isExcluded($file) || ($content = $this->readForRules($file)) === null) { return null; }
            $l = LearnedSignatures::matchExact($content);
            return $l !== null ? $this->recordLearned($file, $l, $jobId) : null;
        }
        if (Heuristics::disguiseName($file)) { return $this->disguiseCheck($file, $jobId); }
        if (!Heuristics::shouldInspect($file, $size)) {
            if ($size > SCAN_MAX_SIZE && Heuristics::isPhpName($file) && !Heuristics::isExcluded($file)) {
                $this->noteUnchecked($file, 'over the ' . SCAN_MAX_SIZE . '-byte limit');
            }
            return null;
        }
        $content = $this->readForRules($file);
        if ($content === null) { return null; }
        $inner = [];
        $pharNote = null;
        if (PharRead::isPharName($file)) {
            [$content, $pharNote] = $this->pharPrepare($file, $content, $jobId, $inner);
        }
        $t = $this->kitInspect($file, $content, $jobId, true)
            ?? (Heuristics::kitConfigName($file) !== null ? null : $this->reportForeignOwner($file, $jobId));
        if ($pharNote !== null && $t !== null) { $this->pharNoteOn([$t], $pharNote); }
        return $t ?? ($inner[0] ?? null);
    }

    /**
     * SERV-226: what the rules read of a .phar, and the note for its finding.
     *
     * Plain PHP with a .phar name: all of it, as a .php. A real archive: its
     * stub, which is what runs, and each code file inside it, judged here; a
     * match inside is recorded on the archive as report only (SERV-56). An
     * archive that cannot be read: its first 64 KB, with a note saying so.
     * Past PharRead's bounds the archive is named in the not-read list.
     *
     * @return array{0:string,1:?string}
     */
    private function pharPrepare(string $file, string $content, int $jobId, array &$threats): array
    {
        $ph = PharRead::read($content);
        if ($ph['kind'] === 'text') { return [$content, null]; }
        if ($ph['kind'] === 'broken') {
            $this->noteUnchecked($file, $ph['why']);
            return [$ph['stub'], 'Read as PHP text: this .phar ' . $ph['why'] . ', so only its first '
                                 . PharRead::BROKEN_HEAD . ' bytes were judged'];
        }
        if (!$ph['complete']) { $this->noteUnchecked($file, $ph['why']); }
        foreach ($ph['entries'] as [$name, $data]) {
            $v = $this->pharEntryVerdict($file . '/' . $name, $data);
            if ($v === null) { continue; }
            $t = $this->recordPharInside($file, $name, $v, $jobId);
            if ($t !== null) { $threats[] = $t; }
            break;   // one finding per file, as everywhere else
        }
        return [$ph['stub'], null];
    }

    /**
     * The rules for one file inside an archive: the learned fingerprints, the
     * heuristics that act, the flat patterns that act (less ARCHIVE_QUIET) and
     * the operator's custom signatures. Nothing is recorded here.
     *
     * @return array{name:string,severity:string,why:string}|null
     */
    private function pharEntryVerdict(string $path, string $content): ?array
    {
        if (($l = LearnedSignatures::matchExact($content)) !== null) {
            return ['name' => (string) $l['name'], 'severity' => (string) ($l['severity'] ?? 'high'), 'why' => 'a known malware fingerprint'];
        }
        $h = Heuristics::evaluate($path, $content);
        if ($h !== null && empty($h['report_only'])) {
            return ['name' => 'SG.WP.' . $h['name'], 'severity' => (string) $h['severity'], 'why' => (string) $h['why']];
        }
        $l = LearnedSignatures::match($content);
        if ($l !== null && strpos((string) $l['name'], LearnedSignatures::ADDRESS) !== 0) {
            return ['name' => (string) $l['name'], 'severity' => (string) ($l['severity'] ?? 'high'), 'why' => 'a known malware fingerprint'];
        }
        // The flat shell patterns too (Shakaal #26: c99, reverse-shell and
        // fsockopen shells inside a phar were silent). Not the ones that only
        // report anyway, and not ARCHIVE_QUIET: stdin_exec is what wp-cli.phar
        // and phpunit.phar's own proc_open() helpers match, and a CLI tool
        // packed as a phar runs subprocesses by design. Everything here only
        // reports; the stub, which runs, gets every rule.
        $code = WeakPatterns::code($content);
        foreach ($this->flatOrder() as $sigName => $pattern) {
            $sigName = (string) $sigName;
            if (in_array($sigName, self::ARCHIVE_QUIET, true) || in_array($sigName, Signatures::REPORT_ONLY, true)
                || WeakPatterns::is("SG.PHP.$sigName")) { continue; }
            if (!preg_match(PhpFlow::fast($pattern, $code), $code)) { continue; }
            if (EncodedData::rule("SG.PHP.$sigName") !== null && EncodedData::blob($code)) { continue; }
            return ['name' => "SG.PHP.$sigName", 'severity' => $this->getSeverityFromSig($sigName), 'why' => 'the ' . $sigName . ' pattern'];
        }
        foreach ($this->customSignatures as $sig) {
            if ($sig['type'] === 'regex' && preg_match($sig['pattern'], $code)) {
                return ['name' => (string) $sig['name'], 'severity' => 'high', 'why' => 'a custom signature'];
            }
        }
        return null;
    }

    /** Flat patterns not asked inside a .phar: genuine packed CLI tools match them (see pharEntryVerdict). */
    public const ARCHIVE_QUIET = ['stdin_exec'];

    /** A match inside a .phar archive: recorded on the archive, reported, never moved (SERV-56). */
    private function recordPharInside(string $file, string $entry, array $v, int $jobId): ?array
    {
        $why = 'Reported, not moved: ' . $v['why'] . ' in ' . $entry . ' inside this .phar archive. Nothing inside an '
             . 'archive runs from where it is (its stub, which does run, was judged separately), so it was left for '
             . 'you to decide: open the archive, or remove it if nothing on the site uses it';
        $threatId = ThreatStore::record([
            'scan_job_id' => $jobId,
            'file_path'   => $file,
            'threat_name' => $v['name'],
            'threat_type' => 'backdoor',
            'severity'    => $v['severity'],
            'hash'        => AccountRead::sha256($file),
            'size'        => @filesize($file),
            'status'      => 'active',
            'cpanel_user' => self::getCpanelUser($file),
            'detail'      => $why,
        ]);
        if ($threatId === null) { return null; }
        Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, $why, $threatId]);
        Logger::event('malware_detected', $v['severity'], '', $file, 'Suspected ' . $v['name'] . ' - left in place for review: ' . $why);
        return ['id' => $threatId, 'file' => $file, 'name' => $v['name'], 'why' => $why];
    }

    /** Add the .phar read note to the findings just recorded for that file. */
    private function pharNoteOn(array $found, string $note): void
    {
        foreach ($found as $t) {
            $id = (int) ($t['id'] ?? 0);
            if ($id <= 0) { continue; }
            $was = (string) (Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$id])['detail'] ?? '');
            if (strpos($was, $note) !== false) { continue; }
            Database::query('UPDATE threats SET detail=? WHERE id=?', [trim($was === '' ? $note : $was . '. ' . $note), $id]);
        }
    }

    /** PHP in a file named as an image (SERV-75). 512 bytes of a real one, then nothing more. */
    private function disguiseCheck(string $file, int $jobId): ?array
    {
        $c = Heuristics::disguisedPhp($file);
        if ($c === false) { $this->noteUnchecked($file, 'it could not be read'); return null; }
        if ($c === null || Heuristics::isExcluded($file)) { return null; }
        return $this->kitInspect($file, $c, $jobId, true);
    }

    /**
     * Every rule, then the learned exact match; the first that may act is
     * recorded and the other is named with it. $clamWalk: a scan that uses
     * ClamAV, where the rows outside Heuristics::CLAM_ACTING only report.
     */
    private function kitInspect(string $file, string $content, int $jobId, bool $clamWalk): ?array
    {
        if (ProductFiles::changed($file)) { return $this->recordReportOnly($file, ProductFiles::finding(), $jobId); }
        $l = LearnedSignatures::matchExact($content);
        // wordpress.org's own file for this version: fingerprints only.
        if (OfficialChecksums::verify($file, $content) !== null) {
            $l = self::officialFingerprint($l);
            return $l !== null ? $this->recordLearned($file, $l, $jobId) : null;
        }
        $h = Heuristics::evaluate($file, $content, $clamWalk);
        $this->noteRuleErrors($file, $h);
        if ($h !== null && empty($h['report_only'])) {
            return $this->recordHeuristic($file, $h, $jobId, $l);
        }
        if ($l !== null) { return $this->recordLearned($file, $l, $jobId); }
        // A report-only rule (SERV-45 1.4 name only, 1.5b, 1.10) is a finding
        // in this walk too, left in place, as runPatternScan() records it.
        return $h !== null ? $this->recordReportOnly($file, $h, $jobId) : null;
    }

    /** Job whose walk is running, the toolkit folders it has judged, and what was found in them. */
    private ?int $toolkitJob = null;
    private array $toolkitDone = [];
    private array $toolkitNew  = [];

    /** An .htaccess the walk meets: if it has scripts run, its folder may be a toolkit's under any name (SERV-88). */
    private function cgiSeen(string $file): void
    {
        $d = ToolkitFolder::runsCgi($file);
        if ($d !== null && !ToolkitFolder::isTop($d)) { $this->toolkitSeen($d, true); }
    }

    /** A directory the walk is about to enter: is it the hacker toolkit's? Once per job. */
    private function toolkitSeen(string $dir, bool $cgi = false): void
    {
        if ($this->toolkitJob === null || (!$cgi && !ToolkitFolder::isTop($dir))) { return; }
        $k = $this->toolkitJob . ' ' . $dir;
        if (isset($this->toolkitDone[$k])) { return; }
        $this->toolkitDone[$k] = true;
        try {
            $this->toolkitNew = array_merge($this->toolkitNew, $this->toolkitCheck($dir, $this->toolkitJob)['threats']);
        } catch (\Throwable $e) {
            $this->noteUnchecked($dir, $e->getMessage());
        }
    }

    /** wp-content/uploads folders already searched for the vault kit, this job. */
    private array $vaultDone = [];

    /**
     * The walk passes a wp-content/uploads folder: look in its hidden folders
     * for the "vault" kit (VaultKit). The walk itself may never reach them --
     * .json, .zip and .ttc are not files the rules read.
     */
    private function vaultSeen(string $dir): void
    {
        $d = str_replace('\\', '/', $dir);
        if ($this->toolkitJob === null || substr($d, -19) !== '/wp-content/uploads') { return; }
        $k = $this->toolkitJob . ' ' . $d;
        if (isset($this->vaultDone[$k])) { return; }
        $this->vaultDone[$k] = true;
        try {
            $this->toolkitNew = array_merge($this->toolkitNew, $this->vaultCheck($d, $this->toolkitJob));
        } catch (\Throwable $e) {
            $this->noteUnchecked($dir, $e->getMessage());
        }
    }

    /**
     * Any file the walk passes, wherever it is (17 Dec 2026: the kit on a
     * second site lived in var/cache/, runtime/cache/ and cache/, not uploads).
     * Only paths with a dot-folder or dot-name are asked; once per job.
     */
    /** @return bool the file is the kit's and was dealt with: the walk passes over it */
    private function vaultFileSeen(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        if ($this->toolkitJob === null || !VaultKit::mayBeKit($p)) { return false; }
        if (isset($this->vaultFiles[$p])) { return true; }
        try {
            $j = VaultKit::judge($p);
            if ($j === null && CronDaemon::isHexDot($p)) { $j = CronDaemon::judge($p); }
            if ($j === null) { return false; }
            $all = [['file' => $p] + $j];
            if ($j['name'] === 'vault_kit_manifest') { $all = array_merge($all, VaultKit::related($p)); }
            if ($j['name'] === 'entry_registry') { $all = array_merge($all, VaultKit::registryRelated($p)); }
            $this->toolkitNew = array_merge($this->toolkitNew, $this->vaultRecord($all, $this->toolkitJob));
            clearstatcache(true, $path);
            return true;
        } catch (\Throwable $e) {
            $this->noteUnchecked($path, $e->getMessage());
            return false;
        }
    }

    /** @var array<string,bool> kit files recorded in this job */
    private array $vaultFiles = [];

    /**
     * SERV-126: report the crontab lines that run php on a hidden hex file and
     * the detached php processes running one; never edited, never killed.
     * Only the crontabs of the accounts scanned, when every path is a home.
     * @return string[] lines for the job's "incomplete" reason
     */
    /**
     * Open twin-folder reviews of guard files that run nothing are withdrawn
     * (SERV-132): 4.41.2 flagged revslider's and Redux's "Silence is golden"
     * index.php files, and the rule no longer does. Judged on the file as it
     * is now; up to 500 a scan. Returns how many.
     */
    public static function withdrawInertGuards(): int
    {
        $n = 0;
        foreach (Database::fetchAll("SELECT id, file_path FROM threats WHERE status='active'
                                       AND threat_name LIKE '%php_in_twin_dir_review' ORDER BY id LIMIT 500") as $r) {
            $p = (string) $r['file_path'];
            if (!is_file($p) || is_link($p) || (int) @filesize($p) > Heuristics::GUARD_MAX) { continue; }
            $c = AccountRead::contents($p);
            if (!is_string($c) || !Heuristics::inertGuard($c)) { continue; }
            Database::query("UPDATE threats SET status='resolved', resolved_at=?, action_taken=?, detail=? WHERE id=?",
                            [time(), 'withdrawn', 'Withdrawn: a guard file that runs nothing (comments and at most exit), not a review case', (int) $r['id']]);
            $n++;
        }
        return $n;
    }

    private function cronDaemonSweep(array $paths, int $jobId, array &$threats): array
    {
        $users = [];
        foreach ($paths as $p) {
            if (!preg_match('#^/home\d*/([^/]+)/?$#', str_replace('\\', '/', (string) $p), $m)) { $users = null; break; }
            $users[] = $m[1];
        }
        $short = [];
        $c = CronDaemon::crontabs($users);
        if (!$c['checked']) { $short[] = 'crontabs: not checked (' . implode(', ', array_slice($c['not_checked'] ?? ['spool unreadable'], 0, 5)) . ')'; }
        foreach ($c['hits'] as $h) {
            $t = $this->recordReportOnly($h['crontab'], ['name' => 'cron_php_daemon_cron', 'severity' => 'high',
                'why' => 'The crontab of ' . $h['user'] . ' runs PHP on a hidden hex-named file every time it fires: "' . $h['line']
                       . '". Runs ' . $h['target'] . '. Remove the line together with every copy of the file; the line was not changed'], $jobId);
            if ($t !== null) { $threats[] = $t; }
        }
        $pr = CronDaemon::processes();
        if (!$pr['checked']) { $short[] = 'processes: not checked (/proc unreadable)'; }
        $pwOf = function (int $uid): ?array {
            if (!function_exists('posix_getpwuid')) { return $uid === 0 ? ['name' => 'root', 'dir' => '/root'] : null; }
            $p = @posix_getpwuid($uid);
            return is_array($p) ? $p : null;
        };
        foreach ($pr['hits'] as $h) {
            // Shakaal 31: a root-run /dev/shm daemon belongs to no account, so a quick scan reports it too.
            if (!CronDaemon::inScope($h, $users, $pwOf)) { continue; }
            $own = (string) ($pwOf((int) $h['uid'])['name'] ?? $h['uid']);
            $t = $this->recordReportOnly($h['target'], ['name' => 'cron_php_daemon_process', 'severity' => 'high',
                // Keyed on the place, not bytes, so "not malware" holds (SERV-165).
                'hash' => Verdicts::processHash('SG.WP.cron_php_daemon_process', $h['target']),
                'why' => !empty($h['renamed'])
                    ? 'A PHP process, PID ' . $h['pid'] . ' (owner ' . $own . '), detached to PID 1 and running under a changed name ("'
                      . $h['title'] . '"), working in this folder. Not stopped: find its file and crontab line first'
                    : 'PHP is running this hidden hex-named file as PID ' . $h['pid'] . ' (owner ' . $own
                       . '), detached to PID 1. Not stopped: stop it after removing its crontab line and copies'], $jobId);
            if ($t !== null) { $threats[] = $t; }
        }
        return $short;
    }

    /** Record (and so act on) every vault-kit file under one uploads folder. */
    public function vaultCheck(string $uploads, int $jobId = 0): array
    {
        $out = $this->vaultRecord(VaultKit::find($uploads), $jobId);
        return $out;
    }

    /** Record kit files, each once per job: the kit's own quarantined, what it changed reported. */
    private function vaultRecord(array $found, int $jobId): array
    {
        $out = [];
        foreach ($found as $f) {
            if (isset($this->vaultFiles[$f['file']]) || Heuristics::isExcluded($f['file'])) { continue; }
            $this->vaultFiles[$f['file']] = true;
            $h = ['name' => $f['name'], 'severity' => $f['severity'], 'why' => $f['why']];
            $t = !empty($f['report_only']) ? $this->recordReportOnly($f['file'], $h, $jobId)
                                           : $this->recordHeuristic($f['file'], $h, $jobId);
            if ($t !== null) { $out[] = $t; }
        }
        if ($out && strpos((string) $found[0]['name'], 'vault_kit') === 0) {
            $where = dirname((string) $found[0]['file']);
            Logger::event('vault_kit', 'critical', '', $where, 'The "vault" attack kit found near ' . $where
                          . ': ' . count($out) . ' file(s). Its own files are quarantined with a copy kept; its archives and the files it changed are reported, not moved.');
        }
        return $out;
    }

    /** Links read in this account, for this job. */
    private int $links = 0;
    private array $linksDone = [];

    /** A link the walk passes over: does it lead out of the account (SERV-88)? Read, never followed. */
    private function linkSeen(string $path): void
    {
        if ($this->toolkitJob === null || isset($this->linksDone[$path])) { return; }
        if ($this->links++ >= LinkWatch::MAX_LINKS) { return; }
        try {
            $t = $this->linkCheck($path, $this->toolkitJob);
            if ($t !== null) { $this->linksDone[$path] = true; $this->toolkitNew[] = $t; }
        } catch (\Throwable $e) {
            $this->noteUnchecked($path, $e->getMessage());
        }
    }

    /** Report one link that leads out of its account. The monitor calls it through `serverscrub link-check`. */
    public function linkCheck(string $path, int $jobId = 0): ?array
    {
        $l = LinkWatch::judge($path);
        if ($l === null) { return null; }
        $hash = LinkWatch::hash($l['text']);
        // Seen by the monitor, or by an earlier scan, and still there: one row.
        $old = Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND hash=? AND status='active' LIMIT 1", [$path, $hash]);
        if ($old) { return ['id' => (int) $old['id'], 'file' => $path, 'name' => $l['rule'], 'why' => $l['why']]; }
        $t = $this->recordReportOnly($path, ['name' => $l['rule'], 'severity' => $l['severity'], 'why' => $l['why'], 'hash' => $hash], $jobId);
        if ($t !== null && $l['rule'] === LinkWatch::RULE && strpos($path, '/') !== false
            && ToolkitFolder::byContent(dirname($path))) { $this->toolkitCheck(dirname($path), $jobId); }
        return $t;
    }

    /**
     * Judge one toolkit folder (SERV-76): one finding for the folder, which is
     * never moved; its scripts and the copied settings files in it quarantined
     * with a copy; one alert for the administrator. Called by both walks and,
     * for a folder that appears between scans, by the live monitor through
     * `serverscrub toolkit-check`.
     *
     * @return array{dir:string,threats:array<int,array>,configs:int,scripts:int}
     */
    public function toolkitCheck(string $dir, int $jobId = 0): array
    {
        $dir = rtrim(str_replace('\\', '/', $dir), '/');
        $out = ['dir' => $dir, 'threats' => [], 'configs' => 0, 'scripts' => 0];
        $named = ToolkitFolder::isTop($dir);
        if (is_link($dir) || !is_dir($dir) || Heuristics::isExcluded($dir . '/')
            // Any other name, RIMURU included, is nothing without what a toolkit keeps in it (SERV-88).
            || (!ToolkitFolder::certain($dir) && !ToolkitFolder::byContent($dir))) { return $out; }
        $user = self::getCpanelUser($dir);
        $home = preg_match('#^(/home\d*/[^/]+)/#', $dir, $m) ? $m[1] : '';
        $x = ToolkitFolder::examine($dir, $home);
        $out['configs'] = count($x['configs']); $out['scripts'] = count($x['scripts']);
        if ($x['unread'] > 0) { $this->noteUnchecked($dir, $x['unread'] . ' entries could not be read'); }

        $why = ($named ? 'The working folder of a hacker toolkit (ALFA or one like it), known by its name. It holds '
                       : 'A folder that looks like a hacker toolkit\'s: command scripts in a web folder, with the server told to run them or a link to outside this account. It holds ')
             . ($x['more'] ? 'more than ' . $x['files'] . ' files or folders too deep to check' : $x['files'] . ' file(s)') . ': '
             . $out['scripts'] . ' script(s) and ' . $out['configs'] . ' copied settings file(s) with a database password';
        if ($x['links'] > 0) {
            $why .= ', and ' . $x['links'] . ' link(s), ' . $x['out'] . ' of them to outside this account. The links were not followed';
        }
        $why .= '. The folder itself is left for review; somebody had control of this account when it was made';
        // Seen by the monitor, or by an earlier scan, and still there: one row and one alert.
        $old = $named ? null : Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND threat_name='SG.WP.attack_toolkit_dir' AND status='active' LIMIT 1", [$dir]);
        if ($old) {
            Database::query('UPDATE threats SET detail=? WHERE id=?', [$why, (int) $old['id']]);
            $out['threats'][] = ['id' => (int) $old['id'], 'file' => $dir, 'name' => 'attack_toolkit_dir', 'why' => $why];
            return $out;
        }
        $t = $this->recordReportOnly($dir, ['name' => 'attack_toolkit_dir', 'severity' => 'high', 'why' => $why], $jobId);
        if ($t !== null) { $out['threats'][] = $t; }

        // Known by its content only: its files are judged by theirs.
        foreach (!$named ? [] : [['configs', 'copied_site_config', 'A copy of a site\'s settings file with its database password, kept in the ALFA hacker '
                                                  . 'toolkit\'s folder. That password is known to the attacker: change it'],
                  ['scripts', 'attack_toolkit_file', 'A script kept in the ALFA hacker toolkit\'s own folder']] as [$k, $rule, $say]) {
            foreach ($x[$k] as $f) {
                if (Heuristics::isExcluded($f)) { continue; }
                $t = $this->recordHeuristic($f, ['name' => $rule, 'severity' => 'critical', 'why' => $say], $jobId);
                if ($t !== null) { $out['threats'][] = $t; }
            }
        }

        // One alert, with numbers and no names: whose settings they are is in
        // the file names, which the administrator can read in the findings.
        $say = 'Hacker toolkit folder found'
             . ($out['configs'] > 0 ? '. It holds ' . $out['configs'] . ' copied settings file(s) of sites on this server. '
                                    . 'Change those database passwords: the attacker has them' : '')
             . ($x['out'] > 0 ? '. ' . $x['out'] . ' link(s) in it point to outside this account' : '') . '.';
        Logger::event('attack_toolkit', $out['configs'] > 0 ? 'critical' : 'high', '', $dir, $say);
        Prevent::record(['kind' => 'quarantine', 'path' => $dir, 'cpanel_user' => $user, 'rule' => 'attack_toolkit_dir',
                         'action' => 'left in place', 'status' => 'report', 'detail' => $say]);
        return $out;
    }

    /** Foreign-owner rows written per scan for one pair of accounts. */
    private const FOREIGN_MAX = 25;
    private static ?array $homeUids = null;
    private static array $foreignSeen = [];

    /**
     * PHP in one customer's home that belongs to ANOTHER customer account.
     *
     * Returns that account's name, or null. Root, nobody and every system user
     * are null: panels, backups and mod_php write files as those all day. An
     * account is known by the uid that owns its home, so a uid with no home is
     * not an account, and a uid with two homes names nobody.
     */
    public static function foreignOwner(string $file): ?string
    {
        if (self::$homeUids === null) {
            self::$homeUids = [];
            foreach (self::listAccounts() as $a) {
                $uid = (int) @fileowner($a['home']);
                if ($uid < 500 || $uid >= 65534) { continue; }   // root, nobody, system users
                self::$homeUids[$uid] = isset(self::$homeUids[$uid]) ? '' : $a['home'];
            }
        }
        $uid = @fileowner($file);
        if ($uid === false || empty(self::$homeUids[$uid]) || is_link($file)) { return null; }
        $f = str_replace('\\', '/', $file);
        if (strpos($f, rtrim(self::$homeUids[$uid], '/') . '/') === 0) { return null; }
        foreach (self::$homeUids as $u => $home) {
            if ($u !== $uid && $home !== '' && strpos($f, rtrim($home, '/') . '/') === 0) {
                return basename(self::$homeUids[$uid]);
            }
        }
        return null;
    }

    public static function resetForeignOwner(): void { self::$homeUids = null; self::$foreignSeen = []; }

    /** Report a file foreignOwner() names; only asked when nothing else was found in it. */
    private function reportForeignOwner(string $file, int $jobId): ?array
    {
        if (!Heuristics::isPhpName($file)) { return null; }
        $who = self::foreignOwner($file);
        if ($who === null) { return null; }
        $content = AccountRead::contents($file);
        if ($content === false || OfficialChecksums::verify($file, $content) !== null) { return null; }
        $pair = $jobId . ' ' . $who . ' ' . self::getCpanelUser($file);
        $n = self::$foreignSeen[$pair] = (self::$foreignSeen[$pair] ?? 0) + 1;
        if ($n > self::FOREIGN_MAX) {
            if ($n === self::FOREIGN_MAX + 1) {
                Logger::warn('More than ' . self::FOREIGN_MAX . ' PHP files under ' . dirname($file) . ' belong to account '
                           . $who . '; the rest of them are not listed in this scan');
            }
            return null;
        }
        return $this->recordReportOnly($file, ['name' => 'foreign_owner_php', 'severity' => 'medium',
            'why' => 'This PHP file is in one customer\'s home but belongs to another account (' . $who . '). '
                   . 'One site may have written into another; nothing was found in the file itself'], $jobId);
    }

    /** Record a report-only heuristic finding: flagged, alerted, never acted on. */
    private function recordReportOnly(string $file, array $h, int $jobId): ?array
    {
        if ($this->hold($file, 'SG.WP.' . $h['name'], function () use ($file, $h, $jobId) {
            return $this->recordReportOnly($file, $h, $jobId);
        })) { return null; }
        if (($place = $this->placeLeftInPlace($file)) !== null) { $h['why'] = 'Left in place (' . $place . '): ' . $h['why']; }
        $threatId = ThreatStore::record([
            'scan_job_id' => $jobId ?: null,
            'file_path'   => $file,
            'threat_name' => 'SG.WP.' . $h['name'],
            'threat_type' => 'backdoor',
            'severity'    => $h['severity'],
            // A link brings its own: hashing it would read what it points to.
            'hash'        => $h['hash'] ?? (AccountRead::sha256($file) ?: null),
            'size'        => isset($h['hash']) ? 0 : (int) @filesize($file),
            'status'      => 'active',
            'cpanel_user' => self::getCpanelUser($file),
            'detail'      => $h['why'],
        ]);
        if ($threatId === null) { return null; }
        Database::query('UPDATE threats SET action_taken=? WHERE id=?', [self::FLAGGED_ONLY, $threatId]);
        Logger::event('malware_detected', $h['severity'], '', $file,
                      'Suspected ' . $h['name'] . ' - left in place for review: ' . $h['why']);
        return ['id' => $threatId, 'file' => $file, 'name' => $h['name'], 'why' => $h['why']];
    }

    /**
     * Record a heuristic finding and apply the policy to it.
     *
     * The policy is now told the finding's name and job. It was not, so the
     * mass bound -- counted per job and per signature -- never applied to a
     * heuristic, and a .htaccess decision had no signature to judge.
     */
    private function recordHeuristic(string $file, array $h, int $jobId, ?array $learned = null): ?array
    {
        $name   = 'SG.WP.' . $h['name'];
        if ($this->hold($file, $name, function () use ($file, $h, $jobId, $learned) {
            return $this->recordHeuristic($file, $h, $jobId, $learned);
        })) { return null; }
        $also   = (array) ($h['also'] ?? []);
        $detail = $h['why'];
        if ($learned !== null) {
            $also[]  = $learned['name'];
            $detail .= '. Also ' . $learned['name'] . ': ' . $learned['why'];
        }
        $threatId = ThreatStore::record([
            'scan_job_id' => $jobId ?: null,
            'file_path'   => $file,
            'threat_name' => $name,
            'threat_type' => 'backdoor',
            'severity'    => $h['severity'],
            'hash'        => AccountRead::sha256($file) ?: null,
            'size'        => (int) @filesize($file),
            'status'      => 'active',
            'cpanel_user' => self::getCpanelUser($file),
            // Why, in words, stored with the finding. A threat row reading
            // "SG.WP.auth_cookie_in_dropin" tells an operator nothing they can
            // act on; the sentence tells them what the file does.
            'detail'      => $detail,
        ]);
        // Cleared by an operator verdict: the file is done with either way.
        if ($threatId === null) { return null; }
        Logger::warn(sprintf('Heuristic %s (%s) on %s -- %s', $h['name'], $h['severity'], $file, $detail));
        $this->applyThreatPolicy($file, $threatId, $h['severity'], $name, $jobId);
        return ['id' => $threatId, 'file' => $file, 'name' => $h['name'], 'why' => $h['why'], 'also' => $also];
    }

    /** Record a learned-fingerprint finding and apply the policy to it. */
    private function recordLearned(string $file, array $l, int $jobId): ?array
    {
        if ($this->hold($file, $l['name'], function () use ($file, $l, $jobId) {
            return $this->recordLearned($file, $l, $jobId);
        })) { return null; }
        $threatId = ThreatStore::record([
            'scan_job_id' => $jobId,
            'file_path'   => $file,
            'threat_name' => $l['name'],
            'threat_type' => 'malware',
            'severity'    => $l['severity'],
            'hash'        => AccountRead::sha256($file) ?: null,
            'size'        => (int) @filesize($file),
            'status'      => 'active',
            'cpanel_user' => self::getCpanelUser($file),
            'detail'      => $l['why'],
        ]);
        if ($threatId === null) { return null; }
        Logger::warn(sprintf('Learned match %s on %s -- %s', $l['name'], $file, $l['why']));
        $this->applyThreatPolicy($file, $threatId, $l['severity'], $l['name'], $jobId);
        return ['id' => $threatId, 'file' => $file, 'name' => $l['name'], 'why' => $l['why']];
    }

    /**
     * Files worth reading under $path.
     *
     * A GENERATOR, not an array. The old version collected every path before
     * examining any of them; on a server with 503 WordPress installs under one
     * /home that is hundreds of thousands of strings held in memory before the
     * first file is read, and the scan looks hung while the list is built.
     *
     * TWO CHANGES OF SUBSTANCE:
     *
     * 1. The hardcoded PHP-extension filter is gone. It meant a file was only
     *    ever examined if it was named *.php, and the persistence framework
     *    found on this server in October 2026 stashed an encrypted copy of
     *    itself at wp-content/uploads/.<64 hex>.cache -- no PHP extension, so
     *    invisible to every scan this product had ever run. What gets read is
     *    now decided by Heuristics::shouldInspect(), which still takes PHP by
     *    extension but also allows the three WordPress drop-in names wherever
     *    they appear and hidden hex-named blobs under wp-content. It stays
     *    bounded: this does not become "read every file on the server".
     *
     * 2. /home/virtfs is pruned. cPanel jailshell bind-mounts a copy of the
     *    filesystem there for EVERY account, so walking it makes the cost
     *    multiplicative -- on this server, 118 times over. An unbounded walk
     *    of /home pushed load past 35 during the incident. Snapshot and
     *    CageFS trees are pruned for the same reason, and symlinks are never
     *    followed, because one link into / turns a per-account scan into a
     *    whole-filesystem scan.
     */
    private function getPhpFiles(string $path): Generator {
        $path = GuardedDirIterator::norm($path);
        if ($this->datadirPrune($path, $path, true)) { return; }   // SERV-210
        // Built from SCAN_SKIP_DIRS so the two walks cannot disagree again.
        // They already had: this regex pruned virtfs and walkFiles() did not,
        // and the walk that fed ClamAV was the one without it.
        $prune = '#(?:^|/)(?:'
               . implode('|', array_map(
                     static function (string $d): string { return preg_quote($d, '#'); },
                     array_diff(self::SCAN_SKIP_DIRS, ['.trash'])))
               . ')(?:/|$)#i';
        try {
            // Depth is pruned here, not filtered after the fact, so a quick
            // scan's depth bound actually saves the walk.
            GuardedDirIterator::begin($path);
            $dirs = new RecursiveCallbackFilterIterator(
                new GuardedDirIterator(
                    $path,
                    FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
                ),
                $cb = function ($current) use ($path) {
                    if (!$this->inPass($current, $path)) { return false; }
                    if ($current->isDir() && !$current->isLink() && $this->datadirPrune($current->getPathname(), $path)) { return false; }
                    if ($current->isDir() && !$current->isLink()
                        && ($this->boundPrunesDir($current->getPathname()) || Heuristics::markedNoScan($current->getPathname())
                            || (strcasecmp($current->getFilename(), '.trash') === 0 && $this->prunedName($current->getPathname())))) {
                        return false;
                    }
                    if ($current->isDir() && !$current->isLink()
                        && !Heuristics::isExcluded($current->getPathname() . '/')) {
                        $this->toolkitSeen($current->getPathname());
                        $this->vaultSeen($current->getPathname());
                    }
                    if (strcasecmp($current->getFilename(), '.htaccess') === 0) { $this->cgiSeen($current->getPathname()); }
                    return $this->anomalyAdmits($current);
                }
            );
            if (!$this->rootInTree($path)) { return; }
            $this->anomalyBegin($path);
            $n = 0;
            foreach ($this->passes($path) as $pass) {
            $this->walkPass = $pass;
            $it = new RecursiveIteratorIterator(
                $pass > 1 ? new RecursiveCallbackFilterIterator(new GuardedDirIterator($path,
                    FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO), $cb) : $dirs,
                RecursiveIteratorIterator::LEAVES_ONLY,
                RecursiveIteratorIterator::CATCH_GET_CHILD
            );
            foreach ($it as $file) {
                $p = str_replace(DIRECTORY_SEPARATOR, '/', $file->getPathname());
                if (preg_match($prune, $p)) continue;
                if ($file->isLink()) { $this->linkSeen($p); continue; }
                if (!GuardedDirIterator::settle($p, function () use ($p) { return @is_file($p) && !@is_link($p); })) continue;
                // Counted as walked, not as inspected: the walk is the cost.
                if (!$this->boundAllowsAnother($n)) { $this->boundInMail(); $this->walkPass = 0; return; }
                $n++;
                if (Heuristics::statsData($p, $this->walkRootIsHome ? $this->walkRoot : '')) { $this->notScanned['stats']++; continue; }
                if ($this->quickMailSkips($p)) { continue; }
                // The kit is taken out here, mid-walk: a file it moved has no
                // size any more, and getSize() would throw and end the walk.
                if ($this->vaultFileSeen($p)) { continue; }

                // Extensionless files ride along for the exact fingerprint
                // only (SERV-45 R1.1); runPatternScan() routes them there.
                $sz = (int) @filesize($p);   // by name: getSize() throws on a file a swap hid
                if (Heuristics::shouldInspect($p, $sz) || Heuristics::exactOnlyName($p, $sz)
                    || ($sz > 0 && Heuristics::disguiseName($p))) {
                    if (!GuardedDirIterator::settle($p, function () use ($p) { return AccountRead::inTree($p); })) { $this->outOfTree($p); continue; }
                    yield $p;
                }
            }
            }
        } catch (Exception $e) {
            Logger::error("Scanner: cannot read $path - " . $e->getMessage());
        } finally {
            $this->walkPass = 0;
        }
    }

    /**
     * Move an infected file into quarantine.
     *
     * Returns a RESULT, not a bool. The route used to send ['success' => false]
     * with nothing else, so every failure reached the user as "there seems to be
     * some issue accessing files" with nothing to act on.
     *
     * The failure itself was rename(): it cannot cross a filesystem boundary. On
     * a hosting server /home is very often a separate volume from /usr/local, so
     * quarantine failed with EXDEV on precisely the files it exists to handle.
     * copy+unlink does work across devices, and is tried only after rename has
     * had its chance, because rename is atomic and cheaper.
     *
     * @return array{success:bool,error?:string,dest?:string}
     */
    // ── Threat policy ────────────────────────────────────────────────────────
    //
    // What happens to an infected file depends on how bad it is:
    //
    //   high / critical  disable, then delete outright
    //   medium           disable, quarantine, delete after 5 days
    //   low              disable, quarantine, delete after 7 days
    //
    // counted from when it was quarantined, never longer than the global
    // retention period, and never at all while that is 0. See Quarantine.php.
    //
    // ON DELETING WITHOUT A COPY: a high-severity detection is removed with no
    // way back, so a false positive destroys a customer's file permanently.
    // That is the configured behaviour and it is what was asked for, but it is
    // the sharpest edge in this product -- so the path, size and SHA-256 are
    // written to the log and to the threat record first. That does not restore
    // the file; it does mean an operator can see exactly what was taken and
    // from where. `policy_high_action` can be set to 'quarantine' to give high
    // severity the same grace as the others.

    /** Days a file of this severity may sit in quarantine. 0 means delete now. */
    public static function policyDaysFor(string $severity): int
    {
        switch (strtolower($severity)) {
            case 'critical':
            case 'high':
                return (Database::setting('policy_high_action', 'delete') ?? 'delete') === 'delete'
                    ? 0
                    : self::policyClamp('policy_medium_days', 5);
            case 'medium':
                return self::policyClamp('policy_medium_days', 5);
            default:
                return self::policyClamp('policy_low_days', 7);
        }
    }

    private static function policyClamp(string $key, int $fallback): int
    {
        // An explicit 0 is a policy: delete at once. Blank, words and negatives
        // used to cast to the same 0 and delete customers' files on a typo.
        $raw = trim((string) (Database::setting($key, (string) $fallback) ?? $fallback));
        $n   = Quarantine::validDays($raw) ? (int) $raw : $fallback;
        // Never longer than the global retention: a per-severity deadline that
        // outlived the sweep would promise a grace period it does not get.
        // Retention 0 (or unusable) sets no limit at all; it used to clamp
        // every severity to one day.
        $r = Quarantine::retention();
        return $r['valid'] && $r['days'] > 0 ? min($r['days'], $n) : $n;
    }

    /**
     * Make a file inert before acting on it.
     *
     * Between detection and the move there is a window in which the file is
     * still executable by the web server. Removing every permission bit closes
     * it. The previous mode is returned so it can be put back if what follows
     * fails -- leaving a customer with an unreadable file AND the malware still
     * present would be the worst of both.
     */
    /**
     * Is this finding a REPORT, never something to act on? Returns why, or null.
     *
     * SG.Anomaly.empty_dir_tree names a directory the scan stopped walking.
     * Nothing below it was scanned, so nothing below it is known to be
     * malware. The first version of it offered Quarantine and Delete in the
     * row, let bulk actions and contain-active act on it, and quarantine() --
     * written for files -- moved the whole tree into quarantine, where restore
     * brought it back mode 0600 and the CLI said it was "not on disk". A
     * directory is never quarantined, disabled or deleted from here, whatever
     * the finding is called: a human looks at it.
     */
    public static function reportOnlyFinding(string $threatName, string $path): ?string
    {
        if (strpos($threatName, 'SG.Anomaly.') === 0) {
            return 'report only: this finding is about a directory tree the scan stopped '
                 . 'walking, not a file known to be malware. Review it by hand: ' . $path;
        }
        if ($path !== '' && @is_dir($path) && !@is_link($path)) {
            return 'report only: ' . $path . ' is a directory. Directories are never '
                 . 'quarantined, disabled or deleted from here; review it by hand.';
        }
        return null;
    }

    /**
     * Was this found by a rule that only reports? Returns why, or null.
     *
     * Asked wherever the product acts ON ITS OWN: the policy, the apply-policy
     * and contain-active commands, and a quarantine with a policy severity. It
     * is not asked for an operator's own Quarantine or Delete: "a person
     * decides" has to leave the person a way to decide, and a file that is not
     * a directory can be moved and put back.
     */
    public static function reviewOnlyFinding(string $threatName): ?string
    {
        if (strpos($threatName, LearnedSignatures::ADDRESS) === 0) { return 'report only: ' . LearnedSignatures::ADDRESS_WHY; }
        if (!preg_match('/^SG\.WP\.(\w+?)(?:\.recurring)?$/D', $threatName, $m)
            || !in_array($m[1], Heuristics::reportOnlyRules(), true)) { return null; }
        return 'report only: ' . $m[1] . ' describes code that genuine plugins also contain, '
             . 'so it is never acted on automatically. Read the file, then decide.';
    }

    /** The action_taken prefix of a finding that was only reported. The monitor writes it too. */
    public const FLAGGED_ONLY = 'flagged: report only';

    /** Archive names, also set aside or rotated (.zip.bak, .tar.gz.1). monitor.py's _ARCHIVE is the same. */
    private const ARCHIVE_RX = '/\.(?:tar|tgz|tbz2?|txz|gz|bz2|xz|zst|lz4|lzma|zip|7z|rar|jpa|wpress|daf)(?:\.(?:bak|old|orig|copy|save|part|\d{1,3}))?$/iD';

    /**
     * Why a finding on this archive is reported and not acted on, or null.
     * Whichever rule it is (the user's decision, 18 Dec 2026, SERV-56): the
     * archive is data, often a customer's whole account, and nothing in it
     * runs from there. Until 4.42.3 our own rules (SG.*) still acted. A PHP
     * script that only has an archive's name is not an archive: our rules act.
     */
    public static function archiveLeftInPlace(string $path, string $name): ?string
    {
        if (!preg_match(self::ARCHIVE_RX, $path)) { return null; }
        if (strpos($name, 'SG.') === 0 && is_file($path)
            && strncmp(ltrim((string) AccountRead::contents($path, 64), "\xEF\xBB\xBF \t\r\n"), '<?', 2) === 0) { return null; }
        return 'an archive (' . basename($path) . ') with a match inside it. Nothing in an archive runs from where it is, '
             . 'and it may be a customer\'s whole backup, so it was not moved: look inside it and decide';
    }

    /** Does the name say archive? For a file no longer where it was found (quarantine). */
    public static function isArchiveName(string $path): bool
    {
        return preg_match(self::ARCHIVE_RX, $path) === 1;
    }

    /** archiveLeftInPlace(), written on the finding: reported, not moved, and what the rule saw. */
    private static function archiveStop(string $path, int $threatId, string $name): ?string
    {
        if (($why = self::archiveLeftInPlace($path, $name)) === null) { return null; }
        $was = trim((string) (Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$threatId])['detail'] ?? ''));
        if (strpos($was, 'Reported, not moved') !== 0) {
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                [self::FLAGGED_ONLY, 'Reported, not moved: ' . $why . ($was !== '' ? '. Found: ' . $was : ''), $threatId]);
        }
        return $why;
    }

    /** Why a pattern of Signatures::REPORT_ONLY does not act (SERV-83). */
    private const GENUINE_TOO_WHY = 'Suspected: decodes hidden code and runs it. Web shells do this, and so do encoded modules of '
                                  . 'commercial software, so it is left for review. Nothing else in the file is known to be malware';

    /** The flat patterns: the strong, those that only report, then the weak. One match ends a file. */
    private function flatOrder(): array
    {
        $p = $this->phpPatterns;
        $late = array_flip(Signatures::REPORT_ONLY) + WeakPatterns::names();
        return array_diff_key($p, $late) + array_intersect_key($p, array_flip(Signatures::REPORT_ONLY)) + $p;
    }

    /** Why one sign is not enough in a package wordpress.org has no list for (SERV-77). */
    private const UPDATE_COPY_WHY = 'Suspected on one sign only, in a folder WordPress uses while it updates a plugin or theme, and '
                                  . 'wordpress.org has no list to compare it with. Genuine plugins have such files too, and moving '
                                  . 'one would break the update or its rollback';

    /** Was this row recorded as report only, whatever its rule does elsewhere? Why, or null. */
    public static function flaggedOnly(int $threatId): ?string
    {
        if ($threatId <= 0) { return null; }
        $row = Database::fetchOne('SELECT action_taken FROM threats WHERE id=?', [$threatId]);
        return strpos((string) ($row['action_taken'] ?? ''), self::FLAGGED_ONLY) === 0
            ? 'report only: this rule does not act on its own where it was found. Read the file, then decide.' : null;
    }

    private static function aboutLink(int $threatId): bool
    {
        $row = $threatId > 0 ? Database::fetchOne('SELECT threat_name FROM threats WHERE id=?', [$threatId]) : null;
        return $row && LinkWatch::isFinding((string) $row['threat_name']);
    }

    /** reportOnlyFinding() for a threat id, reading its name from the row. */
    private static function reportOnlyThreat(int $threatId, string $path): ?string
    {
        $name = '';
        if ($threatId > 0) {
            $row  = Database::fetchOne('SELECT threat_name FROM threats WHERE id=?', [$threatId]);
            $name = (string) ($row['threat_name'] ?? '');
        }
        return self::reportOnlyFinding($name, $path);
    }

    public static function disableFile(string $filePath): ?int
    {
        // chmod follows a link: it would change what the link points to, / included.
        if (is_link($filePath) || !file_exists($filePath)) { return null; }
        // chmod 0000 on a directory locks the account out of everything in it.
        if (is_dir($filePath) && !is_link($filePath)) { return null; }
        $r = PathGuard::chmod($filePath, 0000);
        self::$guardError = empty($r['ok']) ? (string) $r['error'] : '';
        return !empty($r['ok']) ? ((int) $r['old'] & 0777) : null;
    }

    /** Why the last disableFile() did nothing, or ''. */
    private static $guardError = '';

    /**
     * Make a file inert and leave it there.
     *
     * The difference from disableFile() is that this one is an answer, not a
     * step: the mode that was taken away is recorded against the threat so
     * the file can be put back exactly as it was found.
     *
     * Honest about what it is: the account still owns the file and can chmod
     * it back, so this contains an accident better than it contains an
     * attacker who still has a shell. For a confirmed compromise, quarantine
     * moves it somewhere the account cannot reach at all.
     */
    public function disableInfected(string $filePath, int $threatId, string $why): array
    {
        if (!file_exists($filePath)) {
            return ['action' => 'none', 'reason' => 'file is already gone'];
        }
        $mode = self::disableFile($filePath);
        if ($mode === null && self::$guardError !== '') {
            return ['action' => 'failed', 'error' => 'not disabled: ' . self::$guardError];
        }

        // Verify, rather than trust chmod's return. A file on a filesystem
        // mounted without permission support would report success and stay
        // executable, which is the one outcome this must never claim.
        clearstatcache(true, $filePath);
        $now = @fileperms($filePath);
        if ($now !== false && ($now & 0777) !== 0) {
            self::restoreMode($filePath, $mode);
            return ['action' => 'failed',
                    'error'  => 'could not remove permissions (filesystem may not support it)'];
        }

        Database::query(
            "UPDATE threats SET status='disabled', action_taken=?, prev_mode=?, resolved_at=?
              WHERE id=?",
            ['disabled in place (' . $why . ')', $mode, time(), $threatId]
        );
        Logger::info('Disabled ' . $filePath . ' in place (' . $why . ')');
        return ['action' => 'disabled', 'previous_mode' => $mode];
    }

    /**
     * Put a disabled file back as it was.
     *
     * The counterpart that makes disabling safe to choose. Without it the
     * "reversible" action is only reversible by someone who knows what the
     * permissions used to be.
     */
    public static function reEnable(int $threatId): array
    {
        $t = Database::fetchOne('SELECT file_path, prev_mode, status FROM threats WHERE id=?',
                                [$threatId]);
        if (!$t) { return ['success' => false, 'error' => 'no such threat']; }
        if (($t['status'] ?? '') !== 'disabled') {
            return ['success' => false, 'error' => 'that threat is not disabled'];
        }
        $path = (string) $t['file_path'];
        if (!file_exists($path)) { return ['success' => false, 'error' => 'file is gone']; }

        // 0644 only when nothing was recorded: better a sane default than
        // leaving the file unreadable because the column predates this.
        $mode = $t['prev_mode'] !== null ? (int) $t['prev_mode'] : 0644;
        $r = PathGuard::chmod($path, $mode);
        if (empty($r['ok'])) { return ['success' => false, 'error' => 'Not re-enabled: ' . $r['error']]; }
        Database::query(
            "UPDATE threats SET status='active', action_taken=?, resolved_at=NULL WHERE id=?",
            ['re-enabled by an operator', $threatId]
        );
        Logger::warn('Re-enabled ' . $path . ' - it is executable again and still flagged');
        return ['success' => true, 'mode' => $mode];
    }

    /** Put back a mode captured by disableFile(). */
    public static function restoreMode(string $filePath, ?int $mode): void
    {
        if ($mode !== null && file_exists($filePath)) { PathGuard::chmod($filePath, $mode); }
    }

    /**
     * Delete an infected file, recording what was destroyed.
     *
     * The record is the only thing left afterwards, so it is written before
     * the file is removed rather than after.
     */
    public function deleteInfected(string $filePath, int $threatId, string $why,
                                   ?array $meta = null): array
    {
        // A copy of this finding in quarantine: the row is how it is found, so
        // it must not be closed as 'deleted' on account of the live file. Not
        // one that merely has its name, or the finding would never be closed.
        if (($ro = self::reportOnlyThreat($threatId, $filePath)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not deleted: ' . $ro];
        }

        $held = $this->heldCopies($threatId);

        if (!file_exists($filePath)) {
            if ($held) { return ['success' => true, 'already_gone' => true, 'held' => true]; }
            Database::query(
                "UPDATE threats SET status='deleted', action_taken='delete', resolved_at=? WHERE id=?",
                [time(), $threatId]
            );
            return ['success' => true, 'already_gone' => true];
        }

        // Taken before the file was made unreadable, where the caller had the
        // chance. Hashing a file after chmod 0000 only works because root can
        // read anything -- relying on that would mean no hash at all whenever
        // this runs as anyone else.
        $size = $meta['size'] ?? (int) @filesize($filePath);
        $hash = $meta['hash'] ?? (AccountRead::sha256($filePath) ?: '');

        Logger::warn("Deleting infected file (threat {$threatId}, {$why}): {$filePath} "
                   . "[{$size} bytes, sha256 {$hash}]");

        // Never through a link, and only in the account the file belongs to.
        $u = PathGuard::unlink($filePath);
        if (empty($u['ok'])) {
            return ['success' => false, 'refused' => !empty($u['refused']),
                    'error' => 'Could not delete ' . $filePath . ' (' . $u['error'] . ').'
                             . (empty($u['refused']) ? ' ' . self::permissionHint($filePath) : '')];
        }

        // What was destroyed is in the log above, the finding and the event
        // below. Nothing is left in the account's directory.
        if (!$held) {
            Database::query(
                "UPDATE threats SET status='deleted', action_taken='delete',
                                    resolved_at=?, hash=COALESCE(NULLIF(hash,''), ?) WHERE id=?",
                [time(), $hash, $threatId]
            );
        }
        Database::insert('security_events', [
            'type'        => 'malware_deleted',
            'severity'    => 'high',
            'target'      => $filePath,
            'description' => 'Infected file deleted (' . $why . '), ' . $size
                           . ' bytes, sha256 ' . substr($hash, 0, 16),
        ]);
        return ['success' => true, 'bytes' => $size, 'sha256' => $hash];
    }

    /** Does quarantine hold, or may it hold, a copy that is this finding's? */
    private function heldCopies(int $threatId): bool
    {
        $row = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$threatId]);
        return $row ? Quarantine::mayBeHeld($row) : false;
    }

    /**
     * A learned exact match that may stand against a file byte-identical to
     * wordpress.org's release, or null. A fingerprint this server learned
     * from one of its own heuristic findings ("SG.Learned.exact.SG.WP.x") may
     * not: SERV-46 retest R1 found the monitor, before it could check
     * checksums, deleting official plugin files and learning them, after
     * which the scan quarantined every other copy. Shipped incident hashes
     * and operator-taught ones still apply.
     */
    public static function officialFingerprint(?array $l): ?array
    {
        if ($l === null) { return null; }
        return strpos((string) ($l['name'] ?? ''), 'SG.Learned.exact.SG.') === 0 ? null : $l;
    }

    /**
     * Is this one of wordpress.org's own files, as it is now? Then what the
     * policy returns, or null to go on (SERV-77). In its own place the finding
     * is withdrawn; anywhere else it stays on the list and the file is left. A
     * shipped or taught fingerprint that matches one is itself the fault: the
     * administrator is told, once for each file and fingerprint.
     */
    private static function officialStop(string $path, int $threatId, string $name): ?array
    {
        if (!is_file($path) || is_link($path) || (int) @filesize($path) > SCAN_MAX_SIZE) { return null; }
        $c = AccountRead::contents($path);
        if ($c === false || $c === '') { return null; }
        $off = OfficialChecksums::verify($path, $c, true);
        if ($off === null && OfficialChecksums::anywhere($path, $c) === null) { return null; }
        $taught = strpos($name, 'SG.Learned.') === 0 && strpos($name, 'SG.Learned.exact.SG.') !== 0;
        if ($off !== null && !$taught) {
            Database::query('DELETE FROM threats WHERE id=?', [$threatId]);
            Logger::info('Not acted on: ' . $path . ' is byte-identical to wordpress.org (' . $off
                       . '); the ' . $name . ' finding was withdrawn');
            return ['action' => 'none', 'reason' => 'byte-identical to wordpress.org (' . $off . ')'];
        }
        $why = $off !== null ? 'This is wordpress.org\'s own file, byte for byte (' . $off . ')'
             : 'This is byte for byte a file that wordpress.org publishes, in a place where it is not part of an installed plugin';
        if ($taught) {
            $why .= '. The fingerprint ' . $name . ' that matched it is wrong: please report it to us';
            $msg = 'Wrong fingerprint: ' . $name . ' matches a genuine wordpress.org file. The file was left alone';
            if (!Database::fetchOne('SELECT id FROM security_events WHERE type=? AND target=? AND description=? LIMIT 1',
                                    ['faulty_fingerprint', $path, $msg])) {
                Logger::event('faulty_fingerprint', 'critical', '', $path, $msg);
            }
        }
        Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, 'Left in place: ' . $why, $threatId]);
        return ['action' => 'flagged', 'report_only' => true, 'reason' => $why];
    }

    /**
     * Is this file, as it is now, an exact copy of malware a person confirmed:
     * taught by an administrator, or shipped with the product? Not of something
     * a rule named, which is as right as the rule.
     */
    private static function confirmedMalware(string $path, string $name): bool
    {
        $ok = function (string $n): bool { return strpos($n, 'SG.Learned.exact.') === 0 && strpos($n, 'SG.Learned.exact.SG.') !== 0; };
        if (!$ok($name) || is_link($path) || !is_file($path)) { return false; }
        $c = AccountRead::contents($path, SCAN_MAX_SIZE + 1);
        return is_string($c) && strlen($c) <= SCAN_MAX_SIZE && $ok((string) (LearnedSignatures::match($c)['name'] ?? ''));
    }

    /** Kit configuration and toolkit files are known for what and where they are: no package excuses them. */
    private static function judgedAnywhere(string $path, string $name): bool
    {
        return strpos($name, 'SG.Learned.exact.') === 0 || Heuristics::kitConfigName($path) !== null
            || in_array(Prevent::indicatorRule($name), Heuristics::NEVER_LEARN, true);
    }

    /**
     * Why a finding in a package of a WordPress update is only reported, or
     * null to go on (SERV-77). With wordpress.org's list to compare with, a
     * file that differs is judged like any other. Without one (a paid plugin,
     * a theme, no connection) one sign is what genuine paid plugins have too.
     */
    private function packageStop(string $path, string $name): ?string
    {
        if (self::judgedAnywhere($path, $name) || ($k = OfficialChecksums::package($path)) === null) { return null; }
        if (isset($this->early[$path])) {
            return 'The plugin or theme this file is part of was still being written when it was looked at; the next scan judges it';
        }
        if (!$k['update'] || OfficialChecksums::packageListed($k) || WeakPatterns::runs($path, $name)) { return null; }
        return count(Heuristics::signs($path, (string) AccountRead::contents($path, SCAN_MAX_SIZE))) >= 2 ? null : self::UPDATE_COPY_WHY;
    }

    /**
     * Put a finding off until the package its file is part of is complete
     * (SERV-77)? A plugin's version is in its main file, which may be written
     * last: until then its own files cannot be told from planted ones, and
     * WooCommerce lost one in the middle of an installation. $again records
     * the finding; judgeWaiting() calls it. Only a scan that comes back does
     * this; the monitor waits by itself, in hold().
     */
    private function hold(string $file, string $name, callable $again): bool
    {
        if ($this->waiting === null || self::judgedAnywhere($file, $name)) { return false; }
        $k = OfficialChecksums::package($file);
        if ($k === null) { return false; }
        $c = $this->packages[$k['dir']] ?? null;
        if ($c === null || microtime(true) - $c[0] > 5) {
            $c = $this->packages[$k['dir']] = [microtime(true), OfficialChecksums::packageReady($k)];
        }
        if ($c[1]) { return false; }
        if (count($this->waiting) >= self::WAITING_MAX) { $this->early[$file] = true; return false; }
        $this->waiting[] = [$k, $file, (string) AccountRead::sha256($file), $again];
        return true;
    }

    /** At most this many findings wait in one scan; the rest are reported. */
    private const WAITING_MAX = 2000;
    /** @var array<int,array>|null findings put off, null when nobody comes back for them */
    private ?array $waiting = null;
    /** @var array<string,bool> files found when no more could wait */
    private array $early = [];
    /** @var array<string,array{0:float,1:bool}> package folder => when asked, was it ready */
    private array $packages = [];

    /**
     * Judge what hold() put off, as each package becomes ready. The scan has
     * nothing else left to do. A file that has gone, or is not the one that
     * was found any more, is dropped: the monitor and the next scan read it.
     *
     * @return array{0:array<int,array>,1:int} the findings, and how many were not judged
     */
    private function judgeWaiting(int $jobId): array
    {
        $todo = $this->waiting ?? [];
        $this->waiting = null;
        $out = [];
        $from = time();
        while ($todo) {
            $ready = [];
            foreach ($todo as $i => [$k, $file, $sha, $again]) {
                $d = $k['dir'];
                $ready[$d] = $ready[$d] ?? (!is_dir($d) || time() - $from >= $k['max'] || OfficialChecksums::packageReady($k));
                if (!$ready[$d]) { continue; }
                unset($todo[$i]);
                if (!is_file($file) || AccountRead::sha256($file) !== $sha || OfficialChecksums::ownPlace($file)) { continue; }
                $t = $again();
                if ($t !== null) { $out[] = $t; }
            }
            if (!$todo) { break; }
            if (self::isCancelled($jobId)) { break; }
            if (self::hasHeartbeatColumn()) { Database::query('UPDATE scan_jobs SET progress_at=? WHERE id=?', [time(), $jobId]); }
            sleep(2);
        }
        return [$out, count($todo)];
    }

    /**
     * Act on a detected threat according to its severity.
     *
     * This replaced three identical copies of "if auto_quarantine is on,
     * quarantine it", which treated a webshell and a suspicious comment
     * exactly alike.
     */
    public function applyThreatPolicy(string $filePath, int $threatId, string $severity,
                                      string $threatName = '', int $jobId = 0): array
    {
        // Before learning too: a directory has no content to fingerprint.
        $name = $threatName !== '' ? $threatName
              : (string) (Database::fetchOne('SELECT threat_name FROM threats WHERE id=?',
                                             [$threatId])['threat_name'] ?? '');
        if (($ro = self::reportOnlyFinding($name, $filePath) ?? (TwoSigns::applies($name) ? null : self::reviewOnlyFinding($name))) !== null) {
            if (strpos($name, LearnedSignatures::ADDRESS) === 0) {
                Database::query('UPDATE threats SET action_taken=? WHERE id=?', [self::FLAGGED_ONLY, $threatId]);
            }
            return ['action' => 'flagged', 'report_only' => true, 'reason' => $ro];
        }
        $threatName = $name;
        // JetBackup is trusted: only a changed package file gets this far, and it stays.
        if (($ro = TrustedSoftware::keep($filePath)) !== null) {
            Database::query('UPDATE threats SET action_taken=? WHERE id=?', [self::FLAGGED_ONLY, $threatId]);
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $ro];
        }
        // SERV-129: trash, logs/stats and (quick) mail are reported, never moved.
        if (($place = $this->placeLeftInPlace($filePath)) !== null) {
            $d = (string) (Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$threatId])['detail'] ?? '');
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                [self::FLAGGED_ONLY, 'Left in place (' . $place . ')' . ($d !== '' ? ': ' . $d : ''), $threatId]);
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $place];
        }
        // A product's own file at its own place, found by any engine, now or
        // before this build. Byte for byte (GenuineFiles), and any learned fingerprint on those
        // bytes: 4.40.3 learned WP Toolkit's sign-in and went on taking it as
        // SG.Learned.exact.SG.WP.auth_cookie_in_dropin.
        if (($ro = GenuineFiles::excuse($name, $filePath)) !== null) {
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, 'Left in place: ' . $ro, $threatId]);
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $ro];
        }
        // An operator's not-malware verdict holds for every engine and every
        // path to this point (prod, 16 Dec 2026: a file restored with
        // `quarantine restore --apply` was taken again by the daily ClamAV
        // scan an hour later). ThreatStore::record() already refuses such a
        // row; this is the same rule where something acts.
        if (is_file($filePath) && !is_link($filePath)) {
            $sha = (string) AccountRead::sha256($filePath);
            $v = $sha !== '' ? Verdicts::covering($filePath, $sha) : null;
            $m = $sha !== '' && $v === null ? Verdicts::markedFinding($filePath, $sha) : null;
            if ($v !== null || $m !== null) {
                Database::query("UPDATE threats SET status='not_malware', action_taken=?, detail=? WHERE id=?",
                    [self::FLAGGED_ONLY, 'Left in place: an operator marked these bytes not malware ('
                     . ($v !== null ? 'verdict #' . (int) $v['id'] : 'finding #' . $m) . ')', $threatId]);
                return ['action' => 'none', 'report_only' => true, 'reason' => 'marked not malware by an operator'];
            }
        }
        // A whole archive is never moved for something inside it: cPanel's
        // backup-*.tar.gz holds a customer's entire account, and the daily
        // scan quarantined them for one hit within (prod, 16 Dec 2026).
        if (($ro = self::archiveStop($filePath, $threatId, $name)) !== null) {
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $ro];
        }
        // SERV-86: one sign reports, two act -- judged here on the file as it
        // is now, so the scans and the monitor (apply-policy) agree.
        if (TwoSigns::applies($name)) {
            $d = TwoSigns::decide($filePath);
            if (!$d['act']) {
                // SERV-133: the monitor's twin-folder find, when an earlier
                // official version shipped the file, says so (the scan names it
                // php_in_twin_dir_leftover itself).
                $old = preg_replace('/^SG\.WP\.|\.recurring$/', '', $name) === 'php_in_twin_dir'
                    ? OfficialChecksums::inEarlierPackage($filePath) : null;
                if ($old !== null) {
                    $d['why'] = 'left over from an older version: version ' . $old . ' of this plugin shipped this file. ' . $d['why'];
                    Database::query("UPDATE threats SET severity='low' WHERE id=?", [$threatId]);
                }
                Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                    [self::FLAGGED_ONLY, 'Left in place: ' . $d['why'], $threatId]);
                return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $d['why']];
            }
            Database::query('UPDATE threats SET detail=? WHERE id=?', ['Signs: ' . $d['why'], $threatId]);
            // Requirement 21: a list-only run moves nothing and lists what it would act on.
            if ((string) (Database::setting('two_signs_list_only', '0') ?? '0') === '1') {
                Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?',
                    [self::FLAGGED_ONLY, 'List only, not moved: would act. Signs: ' . $d['why'], $threatId]);
                return ['action' => 'flagged', 'report_only' => true, 'reason' => 'list only: would act'];
            }
            // Case 5: a theme's functions.php in the pair is never moved (the
            // site goes down) and repairing it from the official theme is not
            // built: neither half is touched, one critical alert names both.
            $pair = $d['partner'] ?? null;
            if ($pair !== null && (TwoSigns::themeFunctions($filePath) || TwoSigns::themeFunctions($pair))) {
                $why = 'Left in place: ' . $filePath . ' and ' . $pair . ' rewrite each other. Cleaning one half only brings it back, '
                     . 'and a theme\'s functions.php cannot be moved without taking the site down. Repair both by hand. Signs: ' . $d['why'];
                Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, $why, $threatId]);
                if (!Database::fetchOne("SELECT id FROM security_events WHERE type='self_restoring_pair' AND target=? AND timestamp>?", [$filePath, time() - 86400])) {
                    Logger::event('self_restoring_pair', 'critical', '', $filePath, $why);
                }
                return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: files that restore each other, alert sent'];
            }
            $two = $d;
        }
        // Recorded as report only where it was found, by a rule that acts
        // elsewhere (SERV-73). contain-active must not act on it afterwards.
        if (($ro = self::flaggedOnly($threatId)) !== null) {
            return ['action' => 'flagged', 'report_only' => true, 'reason' => $ro];
        }
        // "It is encoded", and nothing more (SERV-85).
        if (($ro = WeakPatterns::leave($filePath, $threatName)) !== null) {
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, 'Left in place: ' . $ro, $threatId]);
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $ro];
        }

        // Wordpress.org's own file is never acted on or learned from, whatever
        // matched it and wherever it lies (SERV-77). Asked of the file as it
        // is now: an update may have replaced it since it was judged.
        if (($r = self::officialStop($filePath, $threatId, $threatName)) !== null) { return $r; }
        $ro = ProductFiles::changed($filePath) ? 'Left in place: ' . ProductFiles::finding()['why'] : null;
        if (($ro = $ro ?? WeakPatterns::inSoftware($filePath, $threatName) ?? WeakPatterns::encodedAlone($filePath, $threatName) ?? WeakPatterns::oneSign($filePath, $threatName) ?? $this->packageStop($filePath, $threatName)) !== null) {
            Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [self::FLAGGED_ONLY, $ro, $threatId]);
            return ['action' => 'flagged', 'report_only' => true, 'reason' => 'report only: ' . $ro];
        }

        // Learn first, while the file can still be read: a critical finding is
        // fingerprinted so the next copy, or a renamed variant of it, is found
        // without anyone writing a rule. See LearnedSignatures for the brakes.
        if (strtolower($severity) === 'critical' && !in_array(Prevent::indicatorRule($threatName), Heuristics::NEVER_LEARN, true)) {
            if ($threatName === '') {
                $threatName = (string) (Database::fetchOne('SELECT threat_name FROM threats WHERE id=?',
                                                           [$threatId])['threat_name'] ?? '');
            }
            try {
                $added = LearnedSignatures::learn($filePath, $threatName);
                if ($added) {
                    Logger::info('Learned ' . count($added) . ' fingerprint(s) from ' . $threatName
                               . ' at ' . $filePath);
                }
            } catch (\Throwable $e) {
                Logger::error('Learning from ' . $filePath . ' failed: ' . $e->getMessage());
            }
        }

        // A file WordPress signs people in with: the site needs it.
        $this->loginGone = null;
        if (preg_match(Heuristics::LOGIN_CORE, $filePath) && !SignatureFeeds::isReportOnly($threatName)
            && ($r = $this->loginFilePolicy($filePath, $threatId, $severity, $threatName, $jobId)) !== null) {
            return $r;
        }

        /* THE DECEMBER INDICATORS (SERV-45) have their own policy: quarantined
         * whatever auto_quarantine says, never deleted whatever
         * policy_high_action says, and every outcome is written where the
         * operator can see it. See applyPreventPolicy(). */
        if (Prevent::isIndicator($threatName)) {
            $r = $this->applyPreventPolicy($filePath, $threatId, $severity, $threatName, $jobId);
            // Off: reported (R0.5), and the finding gets exactly the policy it
            // had before SERV-45 -- auto_quarantine and policy_high_action
            // decide, as they did. Turning this off must not make a server
            // with auto-quarantine on do less than it used to.
            if (empty($r['fall_through'])) { return $r; }
        }

        /* A KIT php.ini THAT ALSO HOLDS THE CUSTOMER'S OWN SETTINGS stays. The
         * kit's six lines alone are removed like any high finding; the same
         * lines added to a php.ini the customer wrote are flagged, alerted and
         * left, because removing the file removes their settings too. Read
         * again here, on the file as it is now, for the scanner and the
         * real-time monitor alike. */
        if (strpos($threatName, 'SG.WP.kit_php_ini') === 0) {
            $keep = Heuristics::kitPhpIniKeep($filePath);
            if ($keep !== null) { return self::flagKitPhpIni($filePath, $threatId, $threatName, $keep); }
        }

        /* THE BOUND ON DESTRUCTIVE ACTION AT SCALE.
         *
         * Before anything is moved, disabled or deleted. On 10 Nov one
         * third-party signature quarantined 154,323 customer files across
         * twelve accounts over 59 hours, and nothing stopped it or said so.
         * Past the bound the finding is FLAGGED and left in place, and an
         * operator is told at critical severity -- see MassDetection.
         *
         * THE SCAN IS NOT STOPPED. It was, in the first version of this, and
         * that would have halted the 30 Apr ransomware scan at its 500th
         * ransom note and left ~153,800 real ransomware files on disk. The
         * scan must go on finding; only the destroying stops. */
        if ($jobId <= 0 && $threatId > 0) {
            $jr = Database::fetchOne('SELECT scan_job_id FROM threats WHERE id=?', [$threatId]);
            $jobId = (int) ($jr['scan_job_id'] ?? 0);
        }
        $bound = MassDetection::allow($jobId, $threatName);
        if (!$bound['act']) {
            Database::query(
                "UPDATE threats SET action_taken=? WHERE id=?",
                ['flagged: mass detection bound (' . $bound['limit']
                 . ' from one signature'
                 . ($bound['verdict'] !== '' ? ', ' . $bound['verdict'] : '') . ')',
                 $threatId]
            );
            return ['action' => 'flagged', 'reason' => $bound['reason']];
        }

        // A third-party feed does not get to touch a customer's files until
        // somebody has seen what it finds on THIS server.
        //
        // These rules are written by other people for other environments. One
        // that is merely noisy on a workstation takes a working website down
        // here, on every account at once, and the first anyone hears of it is
        // the customer. So a feed arrives in report mode and is promoted by
        // hand -- per feed, because they differ wildly in precision.
        if ($threatName !== '' && SignatureFeeds::isReportOnly($threatName)) {
            return ['action' => 'none',
                    'reason' => 'reported only: the feed that matched is not promoted yet'];
        }

        if ((Database::setting('auto_quarantine', '0') ?? '0') !== '1') {
            return ['action' => 'none', 'reason' => 'auto-quarantine is off'];
        }

        $htaccess = HtaccessGuard::covers($filePath);
        if ($htaccess) {
            $flagged = HtaccessGuard::decide($filePath, $threatId, $threatName);
            if ($flagged !== null) { return $flagged; }
        }

        // Disabling as an END state, not just a step on the way to deleting.
        //
        // Asked for directly, and it is the right default for anything short
        // of certainty: the file stops executing immediately, nothing is
        // destroyed, and a false positive costs one chmod to undo instead of
        // a restore from backup. It is weaker containment than quarantine --
        // the account owns the file and can put the bit back -- so it is
        // offered, not imposed.
        $feed = $threatName !== '' ? SignatureFeeds::feedFor($threatName) : null;
        if ($feed !== null && SignatureFeeds::action($feed) === 'disable') {
            return $this->disableInfected($filePath, $threatId, 'feed ' . $feed);
        }

        $days = self::policyDaysFor($severity);
        // "Delete" needs proof, and no rule is proof: a genuine login page with
        // a captcha check was deleted for good. Everything else is taken away
        // with a copy, whatever the severity says and however often it returns.
        if ($days === 0 && ($htaccess || TwoSigns::applies($threatName) || !self::confirmedMalware($filePath, $threatName))) {
            $days = max(1, self::policyClamp('policy_medium_days', 5));
        }

        // Recorded while the file is still readable. For a delete this is the
        // only trace that will remain of it.
        $meta = is_file($filePath)
            ? ['size' => (int) @filesize($filePath),
               'hash' => AccountRead::sha256($filePath) ?: '']
            : null;

        /* Owner and mode, recorded BEFORE anything is touched.
         *
         * Nothing recorded these, so when 154,323 files were quarantined from
         * one false-positive signature on 10 Nov there was no way to put them
         * back as the customer's files rather than root's. The restore can
         * infer the owner from the directory, which is right in a customer's
         * home and a guess everywhere else; this makes it exact for anything
         * quarantined from now on.
         *
         * quarantine() now records the same three columns itself, so that the
         * Quarantine button gets them too. This is deliberately kept: the
         * delete branch below never reaches quarantine(), and for a delete this
         * record is the only trace of what the file was. This one runs while
         * the file still has its real mode, unless it was disabled before:
         * then it has 0000, and the mode recorded at that time is kept. */
        $st = @stat($filePath);
        if (is_array($st)) {
            Database::query(
                'UPDATE threats SET orig_uid=?, orig_gid=?, prev_mode=COALESCE(?,prev_mode) WHERE id=?',
                [(int) $st['uid'], (int) $st['gid'], ((int) $st['mode'] & 07777) ?: null, $threatId]
            );
        }

        // Asked again at the last moment: an update can have written it just now.
        if (($r = self::officialStop($filePath, $threatId, $threatName)) !== null) { return $r; }

        // Inert first, whatever happens next.
        $mode = self::disableFile($filePath);

        if ($days === 0) {
            $r = $this->deleteInfected($filePath, $threatId, $severity . ' severity', $meta);
            if (empty($r['success'])) {
                // Could not delete: put the file back as it was rather than
                // leave it unreadable and still infected.
                self::restoreMode($filePath, $mode);
                return ['action' => 'failed', 'error' => $r['error'] ?? 'delete failed'];
            }
            return ['action' => 'deleted'];
        }

        $r = $this->quarantine($filePath, $threatId, $severity);
        if (empty($r['success'])) {
            self::restoreMode($filePath, $mode);
            return ['action' => 'failed', 'error' => $r['error'] ?? 'quarantine failed'];
        }
        if (isset($two)) { $this->moveCompanions($filePath, $threatId, $severity, $two); }
        if ($this->loginGone !== null) { Database::query('UPDATE threats SET detail=? WHERE id=?', [$this->loginGone, $threatId]); }
        // expires_at is null when retention is 0 or unusable: kept.
        return ['action' => 'quarantined', 'days' => $days, 'expires_at' => $r['expires_at'] ?? null];
    }

    /**
     * SERV-86 cases 2 and 5: the loader's payload, or the other half of a
     * pair that restores itself, goes with the file just quarantined: its own
     * finding, a recoverable copy, never deleted. What is not moved is said
     * on the loader's finding.
     */
    private function moveCompanions(string $filePath, int $threatId, string $severity, array $two): void
    {
        $note = [];
        $go = [];
        $pl = $two['payload'] ?? null;
        if (is_array($pl)) {
            if ($pl['state'] === 'found') { $go[] = [$pl['path'], 'SG.WP.loader_payload', 'the payload loaded by ' . $filePath]; }
            else { $note[] = $pl['why']; }
        }
        if (!empty($two['partner'])) { $go[] = [$two['partner'], 'SG.WP.self_restoring_pair', 'the other half of a pair with ' . $filePath . ': they rewrite each other']; }
        foreach ($go as [$p, $rule, $what]) {
            if (!is_file($p) || is_link($p)) { $note[] = basename($p) . ' was gone before it could be moved'; continue; }
            $tid = ThreatStore::record(['scan_job_id' => null, 'file_path' => $p, 'threat_name' => $rule, 'threat_type' => 'backdoor',
                'severity' => $severity, 'hash' => AccountRead::sha256($p) ?: null, 'size' => (int) @filesize($p), 'status' => 'active',
                'cpanel_user' => Prevent::account($p), 'detail' => ucfirst($what) . ' (finding #' . $threatId . ')']);
            if ($tid === null) { $note[] = basename($p) . ' was marked not malware by an operator: left'; continue; }
            $q = $this->quarantine($p, (int) $tid, $severity);
            $note[] = !empty($q['success']) ? basename($p) . ' moved with it (finding #' . (int) $tid . ')'
                                            : basename($p) . ' was NOT moved: ' . ($q['error'] ?? 'quarantine failed');
        }
        if ($note) {
            $row = Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$threatId]);
            Database::query('UPDATE threats SET detail=? WHERE id=?', [trim((string) ($row['detail'] ?? '') . '. ' . implode('; ', $note)), $threatId]);
        }
    }

    /** What to say when the ordinary policy takes the login page away. */
    private ?string $loginGone = null;

    /**
     * A finding on one of WordPress's own sign-in files, whichever rule it is.
     *
     * With "Stop reinfection automatically" on, the official file is put back
     * (CoreIntegrity, which also does this in its own check). Where that
     * cannot be done: wp-login.php goes to quarantine by the ordinary policy,
     * so the site runs and nobody can sign in, and the finding says so.
     * wp-includes/user.php and pluggable.php stay: without them no page of the
     * site loads. The core check tries those again while it cannot reach
     * wordpress.org. Null: the ordinary policy decides.
     */
    private function loginFilePolicy(string $path, int $threatId, string $severity, string $name, int $jobId): ?array
    {
        preg_match(Heuristics::LOGIN_CORE, $path, $m);
        $rel  = ltrim($m[0], '/');
        $root = rtrim(substr($path, 0, -strlen($rel)), '/');
        $row  = Database::fetchOne('SELECT hash, detail FROM threats WHERE id=?', [$threatId]);
        // The monitor records its findings without a text.
        $what = rtrim((string) ($row['detail'] ?? ''), '. ');
        $what = ($what !== '' ? $what : (strpos($name, 'SG.WP.login_password_stealer') === 0 ? Heuristics::STEALER_WHY
                                         : 'Found in one of the files WordPress signs people in with')) . '. ';
        $say  = function (string $more) use ($what, $threatId): void {
            Database::query('UPDATE threats SET detail=? WHERE id=?', [rtrim($what . $more), $threatId]);
        };
        $ours = is_file($root . '/wp-load.php') && is_dir($root . '/wp-includes');
        if (!$ours) { $say(''); return null; }
        $on = Prevent::enabled() === true;
        $r = ['release' => '', 'backup' => null, 'error' => 'Stop reinfection automatically is off'];
        if ($on) {
            $sha = strtolower(trim((string) ($row['hash'] ?? ''))) ?: (string) AccountRead::sha256($path);
            $r = CoreIntegrity::putBack($root, $rel, $sha);
            if ($r['backup'] !== null) {
                $say('');
                Database::query("UPDATE threats SET status='resolved', resolved_at=?, action_taken=? WHERE id=?",
                                [time(), 'restored: the official file of WordPress ' . $r['release'] . ' was put back; what was there is kept as finding #'
                                 . $r['backup'], $threatId]);
                Logger::event('prevent_restored', 'critical', '', $path, $name . ' in ' . $rel . ': replaced with the official file of WordPress '
                              . $r['release'] . '. Change the passwords of everybody who signed in there');
                return ['action' => 'restored'];
            }
        } else {
            $r['release'] = (string) (CoreIntegrity::versionOf($root)['version'] ?? '');
        }
        $how = 'put ' . $rel . ' of WordPress ' . ($r['release'] !== '' ? $r['release'] : '(the version of this site)')
             . ' in its place, from the official download on wordpress.org';
        if ($rel !== 'wp-login.php') {
            $say('Left in place, because no page of the site loads without it. It was not replaced automatically (' . $r['error'] . '): ' . $how . ' as soon as you can');
            Database::query('UPDATE threats SET action_taken=? WHERE id=?', ['flagged: left in place, the site needs this file: ' . $r['error'], $threatId]);
            Logger::event('malware_detected', 'critical', '', $path, $name . ' in ' . $rel . ' was left in place, the site does not load without it: ' . $how);
            return ['action' => 'flagged', 'alerted' => true, 'reason' => 'the site does not load without this file: ' . $r['error']];
        }
        $gone = 'Nobody can sign in to this site until its login page is back; visitors see the site as before. It was not replaced automatically ('
              . $r['error'] . '): ' . $how;
        if (!$on || !Prevent::isIndicator($name)) {
            $say('Without this file nobody can sign in to the site. If it is taken away, ' . $how);
            $this->loginGone = $what . $gone;
            return null;
        }
        $done = $this->applyPreventPolicy($path, $threatId, $severity, $name, $jobId);
        clearstatcache(true, $path);
        $say(file_exists($path) ? 'It was not replaced automatically (' . $r['error'] . '): ' . $how : $gone);
        return $done;
    }

    /**
     * Contain a SERV-45 indicator (R0). Quarantine only, never delete; a
     * setting that cannot be read means no action; the mass bound applies
     * except to screened exact hashes and whole-file lock .htaccess (R1.12);
     * a .htaccess is moved only when it is the lock kit and nothing else, and
     * a lock over a plugin's own .htaccess is replaced with the official file. Every outcome is one prevent_actions
     * row, and a failure is recorded as a failure with its reason.
     */
    private function applyPreventPolicy(string $filePath, int $threatId, string $severity,
                                        string $threatName, int $jobId): array
    {
        $rule = (string) Prevent::indicatorRule($threatName);
        $base = ['kind' => 'quarantine', 'path' => $filePath, 'rule' => $rule, 'threat_id' => $threatId];
        $leave = function (string $why, string $status = 'report') use ($base, $threatId): array {
            Database::query('UPDATE threats SET action_taken=? WHERE id=?',
                            [($status === 'failed' ? 'failed: ' : 'flagged: ') . $why, $threatId]);
            Prevent::record($base + ['action' => 'left in place', 'status' => $status, 'detail' => $why]);
            return $status === 'failed'
                ? ['action' => 'failed', 'error' => $why, 'reason' => $why]
                : ['action' => $status === 'report' ? 'flagged' : 'none', 'reason' => $why];
        };

        $on = Prevent::enabled();
        if ($on === null) {
            return $leave('the auto_prevent setting could not be read, so nothing was changed', 'skipped');
        }
        if (!$on) {
            Prevent::record($base + ['action' => 'reported', 'status' => 'report',
                                     'detail' => 'Stop reinfection automatically is off: the ordinary policy applies']);
            return ['fall_through' => true];
        }

        if ($rule === 'kit_php_ini' && ($keep = Heuristics::kitPhpIniKeep($filePath)) !== null) {
            Prevent::record($base + ['action' => 'left in place', 'status' => 'report', 'detail' => $keep]);
            return self::flagKitPhpIni($filePath, $threatId, $threatName, $keep);
        }

        if (!Prevent::massExempt($threatName)) {
            if ($jobId <= 0 && $threatId > 0) {
                $jr = Database::fetchOne('SELECT scan_job_id FROM threats WHERE id=?', [$threatId]);
                $jobId = (int) ($jr['scan_job_id'] ?? 0);
            }
            $bound = MassDetection::allow($jobId, $threatName);
            if (!$bound['act']) {
                return $leave('mass detection bound (' . $bound['limit'] . ' from one signature'
                    . ($bound['verdict'] !== '' ? ', ' . $bound['verdict'] : '') . ')', 'skipped');
            }
        }

        // A lock written over a plugin's OWN .htaccess (akismet 5.7.2 on
        // production): put wordpress.org's file back rather than leave the
        // plugin with none. No verified official copy: contained below as any
        // other lock.
        if (basename($filePath) === '.htaccess' && ($s = OfficialChecksums::shipped($filePath)) !== null) {
            $done = $this->restoreOfficialHtaccess($filePath, $threatId, $s, $base, $leave);
            if ($done !== null) { return $done; }
        }

        if (HtaccessGuard::covers($filePath)) {
            $row  = Database::fetchOne('SELECT hash FROM threats WHERE id=?', [$threatId]);
            $keep = Prevent::htaccessKeep($filePath, $rule, strtolower(trim((string) ($row['hash'] ?? ''))));
            // SERV-81: the lock beside the owner's rules: remove only the lock.
            if ($keep !== null && $rule === 'lock_htaccess' && strpos($keep, 'also holds rules') !== false
                && ($c = HtaccessClean::handle($filePath, $threatId, $jobId)) !== null) {
                if (($c['action'] ?? '') === 'cleaned') { return $c; }
                $keep .= '. ' . $c['reason'];
            }
            if ($keep !== null) {
                Logger::event('malware_detected', 'high', '', $filePath,
                    'Malware detected: ' . $threatName . ' - .htaccess left in place (' . $keep . ')');
                $r = $leave('.htaccess left in place: ' . $keep);
                $r['alerted'] = true;
                return $r;
            }
        }

        if (($p = Prevent::storeProblem()) !== null) {
            return $leave('not quarantined: ' . $p, 'failed');
        }
        if (!file_exists($filePath) && !is_link($filePath)) {
            return $leave('not quarantined: the file is no longer on disk', 'failed');
        }

        Prevent::unlockParents($filePath, 'its quarantine');
        $r = $this->quarantine($filePath, $threatId, $severity);
        if (empty($r['success'])) {
            return $leave('quarantine failed: ' . ($r['error'] ?? 'unknown reason'), 'failed');
        }
        Prevent::record($base + ['action' => 'quarantined', 'status' => 'done',
                                 'detail' => 'quarantined by Stop reinfection automatically (' . $rule . ')']);
        return ['action' => 'quarantined', 'expires_at' => $r['expires_at'] ?? null];
    }

    /**
     * Replace an indicator .htaccess at a path a plugin ships with the
     * official file for the installed version. The bytes found are kept as a
     * backup finding first (undo puts them back). Null: no verified official
     * copy, or the file is not as detected -- the caller's ordinary handling
     * decides, and says why.
     */
    private function restoreOfficialHtaccess(string $path, int $threatId, array $s, array $base, callable $leave): ?array
    {
        if (is_link($path) || !is_file($path)) { return null; }
        $size = @filesize($path);
        if ($size === false || $size > Heuristics::KIT_CONFIG_MAX) { return null; }
        $now = AccountRead::sha256($path);
        if ($now === false) { return null; }
        $row = Database::fetchOne('SELECT hash FROM threats WHERE id=?', [$threatId]);
        $rec = strtolower(trim((string) ($row['hash'] ?? '')));
        if ($rec !== '' && !hash_equals($rec, $now)) { return null; }
        $bytes = OfficialChecksums::officialBytes($s);
        if ($bytes === null) { return null; }
        $src = 'wordpress.org ' . $s['slug'] . ' ' . $s['version'];
        $b = Prevent::backup($path, 'htaccess', '.htaccess replaced with the official ' . $src . ' copy');
        if (!$b['ok']) { return $leave('not restored: ' . ($b['error'] ?? 'no backup'), 'failed'); }
        Prevent::unlockParents($path, 'the official restore');
        if (!Prevent::atomicWrite($path, $bytes, 0644) || !in_array(AccountRead::sha256($path), $s['sha256'], true)) {
            Prevent::record(['kind' => 'official_restore', 'path' => $path, 'rule' => $base['rule'],
                             'action' => 'not restored', 'status' => 'failed',
                             'detail' => 'the write failed or did not verify', 'threat_id' => $b['threat_id']]);
            Database::query('UPDATE threats SET action_taken=? WHERE id=?',
                            ['failed: the official ' . $src . ' .htaccess could not be written', $threatId]);
            return ['action' => 'failed', 'error' => 'official restore failed', 'reason' => 'official restore failed'];
        }
        Database::query("UPDATE threats SET status='resolved', action_taken=? WHERE id=?",
                        ['restored: the official ' . $src . ' .htaccess was written back; what was there is kept as finding #'
                         . $b['threat_id'], $threatId]);
        Prevent::record(['kind' => 'official_restore', 'path' => $path, 'rule' => $base['rule'],
                         'action' => 'restored from ' . $src, 'status' => 'done',
                         'detail' => 'the lock is kept as finding #' . $b['threat_id'],
                         'threat_id' => $b['threat_id'], 'new_hash' => hash('sha256', $bytes)]);
        Logger::event('prevent_restored', 'high', '', $path,
                      'Lock .htaccess replaced with the official ' . $src . ' file');
        return ['action' => 'restored'];
    }

    /** How action_taken begins on a kit php.ini left in place. */
    public const KIT_INI_FLAG = 'flagged: php.ini left in place';

    /**
     * Leave a kit php.ini where it is, say why on the row, and raise a high
     * event -- once per path, signature and content, as HtaccessGuard does, so
     * a nightly scan does not re-alert the same file every night.
     */
    private static function flagKitPhpIni(string $path, int $threatId, string $name, string $why): array
    {
        $row  = Database::fetchOne('SELECT hash FROM threats WHERE id=?', [$threatId]);
        $hash = strtolower(trim((string) ($row['hash'] ?? '')));
        $known = $hash !== '' && Database::fetchOne(
            'SELECT id FROM threats WHERE file_path=? AND threat_name=? AND LOWER(hash)=?
               AND action_taken LIKE ? AND id<>? LIMIT 1',
            [$path, $name, $hash, self::KIT_INI_FLAG . '%', $threatId]);
        if (!$known) {
            Logger::event('malware_detected', 'high', '', $path,
                'Malware detected: ' . $name . ' - php.ini left in place (' . $why
                . '); review it and act on it individually');
        }
        Database::query('UPDATE threats SET action_taken=? WHERE id=?',
                        [self::KIT_INI_FLAG . ' (' . $why . ')', $threatId]);
        return ['action' => 'flagged', 'alerted' => true, 'reason' => 'php.ini left in place: ' . $why];
    }

    /** Delete what is due, date what is not, retire what is finished. @see Quarantine */
    public static function sweepQuarantine(): array
    {
        return Quarantine::sweep();
    }

    /**
     * @param string|null $autoSeverity set by the automatic policy, whose
     *        deadlines differ by severity; null for an operator's own decision
     */
    public function quarantine(string $filePath, int $threatId, ?string $autoSeverity = null): array {
        if (self::aboutLink($threatId)) {
            return $autoSeverity !== null ? ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: a link is only reported'] : LinkWatch::remove($threatId);
        }
        if (!file_exists($filePath)) {
            return ['success' => false,
                    'error' => 'The file is no longer on disk: ' . $filePath];
        }
        if (($ro = ProductFiles::keep($filePath)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: ' . $ro];
        }
        if (($ro = TrustedSoftware::keep($filePath)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: ' . $ro];
        }
        if (($ro = self::reportOnlyThreat($threatId, $filePath)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: ' . $ro];
        }
        if ($autoSeverity !== null && $threatId > 0) {
            $row = Database::fetchOne('SELECT threat_name FROM threats WHERE id=?', [$threatId]);
            $rn = (string) ($row['threat_name'] ?? '');
            if (($ro = self::archiveStop($filePath, $threatId, $rn)) !== null) {
                return ['success' => false, 'report_only' => true, 'error' => 'Reported, not moved: ' . $ro];
            }
            // SERV-86: these rules are judged by their signs, not by name.
            $ro = TwoSigns::applies($rn)
                ? (TwoSigns::decide($filePath)['act'] ? null : 'report only: one sign is not enough to act on')
                : self::reviewOnlyFinding($rn);
            if (($ro = $ro ?? self::flaggedOnly($threatId)) !== null) {
                return ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: ' . $ro];
            }
            // Not asked for an operator's own Quarantine button.
            if (($r = self::officialStop($filePath, $threatId, (string) ($row['threat_name'] ?? ''))) !== null) {
                return ['success' => false, 'report_only' => true, 'error' => 'Not quarantined: ' . $r['reason']];
            }
        }
        // chmod and a cross-filesystem move would act on the link's target, and
        // so would the owner and mode recorded for the restore.
        if (is_link($filePath)) {
            return ['success' => false,
                    'error' => 'Not quarantined: this ' . (HtaccessGuard::covers($filePath) ? '.htaccess' : 'file')
                             . ' is a symbolic link: ' . $filePath];
        }

        $qDir = Database::storagePath('quarantine') . '/' . date('Y-m-d');
        if (!is_dir($qDir) && !@mkdir($qDir, 0700, true) && !is_dir($qDir)) {
            return ['success' => false,
                    'error' => 'Could not create the quarantine directory ' . $qDir
                             . ' (' . self::lastError() . ')'];
        }
        if (!is_writable($qDir)) {
            return ['success' => false,
                    'error' => 'The quarantine directory is not writable: ' . $qDir];
        }

        $dest  = $qDir . '/' . basename($filePath) . '_' . $threatId . '.quarantine';
        $bytes = (int) filesize($filePath);

        // rename() and copy() both overwrite. The same finding quarantined
        // twice in a day -- the file came back -- destroyed the first copy.
        if (file_exists($dest) || is_link($dest)) {
            $aside = $qDir . '/' . basename($filePath) . '_' . $threatId . '.earlier-'
                   . bin2hex(random_bytes(4)) . '.quarantine';
            if (!@rename($dest, $aside)) {
                return ['success' => false,
                        'error' => 'An earlier quarantined copy is already at ' . $dest
                                 . ' and could not be set aside (' . self::lastError() . ').'];
            }
            Logger::warn('Quarantine: kept an earlier copy of threat ' . $threatId . ' as ' . $aside);
        }

        // Never fill the volume we are writing to. Quarantine moving files onto
        // the root partition filled / on a live server and took the machine
        // down with it -- a security tool must not be the thing that causes the
        // outage. Refusing to quarantine leaves the file in place and says so,
        // which is recoverable; a full disk is not.
        $free  = @disk_free_space($qDir);
        $total = @disk_total_space($qDir);
        if ($free !== false && $total !== false && $total > 0) {
            $freeAfter = $free - $bytes;
            if ($freeAfter < 0 || ($freeAfter / $total) < 0.05) {
                return ['success' => false,
                        'error' => 'Refusing to quarantine: the volume holding '
                                 . $qDir . ' would drop below 5% free ('
                                 . self::human((int) $free) . ' free, file is '
                                 . self::human($bytes) . '). Free some space, or '
                                 . 'point quarantine_dir at a larger volume.'];
            }
        }

        // Record who owned it, then make it inert -- both BEFORE the move.
        //
        // These two used to live in handleByPolicy() instead, which meant the
        // automatic path had them and the Quarantine button did not. Doing them
        // here covers every caller, because the file being moved does not care
        // which of them asked.
        //
        // Why identity first: orig_uid/orig_gid/prev_mode are what let a
        // restore put the file back as the customer's file rather than root's.
        // Without them QuarantineRestore infers the owner from the destination
        // directory and falls back to mode 0644 -- which is the state the
        // 154,323 files from job 12457 came back in, and the reason these
        // columns exist. A file quarantined by hand deserves the same record as
        // one quarantined by policy.
        //
        // COALESCE, so a caller that already recorded them (handleByPolicy
        // still does, before it disables the file) keeps the mode it captured
        // while the file still had one. And a mode of 0000 is never written as
        // prev_mode: 0000 is this scanner's own doing, and restoring a file to
        // it would hand the customer back something unreadable.
        // Opened without following a link, in the account it belongs to; the
        // same helper does the move below on what it opened. A refusal leaves
        // the file and the finding as they are.
        $g = PathGuard::stat($filePath);
        if (empty($g['ok']) || empty($g['exists'])) {
            return ['success' => false, 'refused' => !empty($g['refused']),
                    'error' => 'Not quarantined: ' . ($g['error'] ?? 'the file is no longer there')];
        }
        $st = $g;
        if (is_array($st)) {
            $recMode = ((int) $st['mode']) & 07777;
            // It has its own mode, so it is as its owner left it. What this
            // finding recorded an earlier time, before a restore, is old.
            if ($recMode !== 0) {
                Database::query('UPDATE threats SET orig_uid=NULL, orig_gid=NULL, prev_mode=NULL WHERE id=?', [$threatId]);
            } else {
                // Disabled, perhaps by another finding: that one has the mode.
                Database::query("UPDATE threats SET prev_mode=(SELECT t.prev_mode FROM threats t WHERE t.file_path=?
                        AND t.status='disabled' AND t.prev_mode > 0 ORDER BY t.id DESC LIMIT 1)
                      WHERE id=? AND COALESCE(prev_mode, 0) = 0", [$filePath, $threatId]);
            }
            Database::query(
                'UPDATE threats SET orig_uid=COALESCE(orig_uid,?), orig_gid=COALESCE(orig_gid,?),
                        prev_mode=COALESCE(prev_mode,?) WHERE id=?',
                [(int) $st['uid'], (int) $st['gid'],
                 ($recMode !== 0 ? $recMode : null), $threatId]
            );
        }

        // Where it really is: the path the helper reached, through no link but
        // one an administrator made.
        $real = (string) ($g['real'] ?? '') ?: null;

        // Inert first, then moved, both by the helper on the file it opened:
        // between detection and the move the file is still executable by the
        // web server, and a webshell's best moment is the one where it knows
        // it is being removed. If the move fails the mode goes back -- an
        // unreadable file that is still infected is the worst of both outcomes.
        $m = PathGuard::move($filePath, $dest, true);
        if (empty($m['ok'])) {
            return ['success' => false, 'refused' => !empty($m['refused']),
                    'error' => !empty($m['refused']) ? 'Not quarantined: ' . $m['error']
                             : 'Could not move the file into quarantine (' . $m['error'] . '). ' . self::permissionHint($filePath)];
        }
        $moved = true;

        // 0600, and VERIFIED rather than trusted.
        //
        // disableInfected() already re-stats after its chmod, because a
        // filesystem mounted without permission support reports success and
        // leaves the file as it was -- "the one outcome this must never claim".
        // The same reasoning applies here and was not applied. Containment does
        // not depend on it (the dated directory is 0700 and root-owned), so a
        // failure here is logged rather than unwound: the file IS quarantined,
        // and putting it back to get its bits right would be the worse trade.
        @chmod($dest, 0600);
        clearstatcache(true, $dest);
        $destMode = @fileperms($dest);
        if ($destMode !== false && ($destMode & 0777) !== 0600) {
            Logger::warn('Quarantined ' . $dest . ' but its mode is '
                       . decoct($destMode & 0777) . ', not 600 (filesystem may not '
                       . 'support permissions). It is contained by the 0700 '
                       . 'quarantine directory, not by its own bits.');
        }

        NginxCache::note($filePath);      // or visitors get the page it made from the cache

        // Status, path, time and deadline in one statement. They were written
        // apart, or not at all, and every early deletion came from that.
        $at  = Quarantine::now();
        $exp = null;
        $why = '';
        try {
            $det = Database::fetchOne('SELECT detected_at, threat_name FROM threats WHERE id=?', [$threatId]);
            $bad = Quarantine::problemWithNow($at, (int) ($det['detected_at'] ?? 0));
            $exp = $bad === '' ? Quarantine::deadline($at, $autoSeverity, (string) ($det['threat_name'] ?? ''), $filePath) : null;
            $n = Database::query(
                "UPDATE threats SET status='quarantined', action_taken='quarantine', resolved_at=?,
                        quarantined_at=?, quarantine_path=?, quarantine_expires_at=?,
                        quarantine_state=?, quarantine_note=?, quarantine_hash=?, orig_real=?,
                        restore_refused=NULL WHERE id=?",
                [$at, $bad === '' ? $at : null, $dest, $exp, $bad === '' ? 'known' : 'unknown',
                 $bad === '' ? null : $bad, @hash_file('sha256', $dest) ?: null, $real, $threatId]
            )->rowCount();
            if ($bad !== '') { Logger::warn('Quarantine: threat ' . $threatId . ' is kept with no deadline: ' . $bad); }
            if ($n !== 1) { $why = 'there is no finding ' . $threatId; }
        } catch (Throwable $e) {
            $why = $e->getMessage();
        }
        if ($why !== '') {
            // Contained, but with no record of when: it is kept as unknown.
            @error_log('ServerScrub: ' . $filePath . ' was moved to ' . $dest
                       . ' but that could not be recorded: ' . $why);
            return ['success' => false, 'dest' => $dest,
                    'error' => 'The file was moved into quarantine at ' . $dest . ', but that '
                             . 'could not be recorded (' . $why . '). It will not be deleted '
                             . 'automatically.'];
        }
        Logger::info("Quarantined threat {$threatId}: {$filePath} -> {$dest}");
        return ['success' => true, 'dest' => $dest, 'expires_at' => $exp];
    }

    /** Bytes as something a human reads without counting digits. */
    private static function human(int $bytes): string {
        $units = ['B', 'KB', 'MB', 'GB', 'TB'];
        $i = 0;
        $n = (float) $bytes;
        while ($n >= 1024 && $i < count($units) - 1) { $n /= 1024; $i++; }
        return round($n, $n < 10 && $i > 0 ? 1 : 0) . ' ' . $units[$i];
    }

    /**
     * Is a backup running? Cached, because the batch loop asks constantly.
     *
     * The pause added in 3.30.0 lives inside the real-time monitor daemon and
     * suspends ITS scanning. A malware scan is a different process entirely
     * and knew nothing about any of it -- so during a backup the monitor sat
     * politely idle at 1% CPU while clamscan ran flat out at 58% in
     * uninterruptible I/O wait, competing with rsync for the same disks. The
     * quiet half of the product was suspended and the loud half was not.
     *
     * @param bool $fresh ignore the 30s cache. Used where the answer has to
     *        be current: the wait loop, pausedForBackup() -- which uses it to
     *        decide whether to revoke a pause, and must not do that from a
     *        stale reading -- and a test that has just changed what the
     *        process table says.
     */
    public static function backupRunning(bool $fresh = false): array
    {
        static $cachedAt = 0;
        static $cached   = [];

        if (!$fresh && (time() - $cachedAt) < 30) { return $cached; }

        if (!class_exists('RealTimeMonitor')) {
            $lib = SG_ROOT . '/backend/lib/RealTimeMonitor.php';
            if (is_file($lib)) { require_once $lib; }
        }
        $cached   = class_exists('RealTimeMonitor')
            ? RealTimeMonitor::backupProcesses(self::procDir())
            : [];
        $cachedAt = time();
        return $cached;
    }

    /**
     * Was this job started with the backup gate waived?
     *
     * Cached per job: waitOutBackup() asks once per batch, and the answer was
     * fixed when the job was inserted.
     */
    public static function ignoresBackup(int $jobId): bool
    {
        static $seen = [];
        if (array_key_exists($jobId, $seen)) { return $seen[$jobId]; }

        $row = Database::fetchOne('SELECT ignore_backup FROM scan_jobs WHERE id=?', [$jobId]);
        return $seen[$jobId] = ((int) ($row['ignore_backup'] ?? 0)) === 1;
    }

    /**
     * The cPanel account that asked for this scan, or '' if the server did.
     *
     * The authorisation check for a customer cancelling a scan. It is a
     * string comparison against the row rather than a guess from the scan
     * path, because /home/bob is a prefix of /home/bobby and "the scan covers
     * your directory" is not the same claim as "you started it".
     */
    public static function jobOwner(int $jobId): string
    {
        $row = Database::fetchOne('SELECT requested_by FROM scan_jobs WHERE id=?', [$jobId]);
        return trim((string) ($row['requested_by'] ?? ''));
    }

    /** The live job this account started, if any. */
    public static function liveJobFor(string $user): ?array
    {
        // A marker is not an account. Refused explicitly so that a caller
        // passing one through -- from a page, say -- cannot match the
        // server's own scans.
        if ($user === '' || $user[0] === '@') { return null; }
        return Database::fetchOne(
            "SELECT * FROM scan_jobs
              WHERE requested_by = ? AND status IN ('running','pending','cancelling')
           ORDER BY id DESC LIMIT 1", [$user]) ?: null;
    }

    /**
     * Hold the scan while a backup runs.
     *
     * Waiting rather than aborting: the scan resumes and finishes, and a
     * sleeping worker costs one idle process. It holds its lock slot while it
     * waits, which is correct -- a second scan starting because this one is
     * politely asleep would defeat the point.
     *
     * Returns false when the scan should give up: the wait cap was reached, or
     * the job was cancelled while waiting.
     */
    private static function waitOutBackup(int $jobId): bool
    {
        // Off by default since 4.31.2: waiting out a backup window longer
        // than scan_backup_max_wait abandons the rest of the scan, so on a
        // server with long backups the gate cost whole nights of coverage.
        if ((Database::setting('scan_pause_on_backup', '0') ?? '0') !== '1') {
            return true;
        }
        $running = self::backupRunning();
        if (!$running) { return true; }

        // Asked for by hand: run through it. The query sits behind the check
        // above, so a server with no backup running never pays for it.
        if (self::ignoresBackup($jobId)) {
            Logger::info("Scan job {$jobId}: backup in progress ("
                       . implode(', ', $running) . '), continuing anyway '
                       . '-- this scan was requested by hand');
            return true;
        }

        $maxWait = max(60, min(86400,
            (int) (Database::setting('scan_backup_max_wait', '14400') ?? 14400)));
        $waited  = 0;
        $logged  = false;

        // EVERY exit from here clears the flag, not just the resume path.
        //
        // The two early returns below left it at '1', and nothing else owns
        // it: a scan cancelled while waiting, or one that gave up after
        // scan_backup_max_wait, switched the stall watchdog off for every scan
        // that followed and left the panel reporting a backup that had
        // finished four hours earlier. See endBackupPause().
        while ($running) {
            if (self::isCancelled($jobId)) { self::endBackupPause($logged); return false; }
            if ($waited >= $maxWait) {
                Logger::warn("Scan job {$jobId}: backup still running after {$waited}s; "
                           . 'deferring the rest of this scan');
                self::endBackupPause($logged);
                return false;
            }
            if (!$logged) {
                Logger::info("Scan job {$jobId}: pausing, backup in progress ("
                           . implode(', ', $running) . ')');
                Database::setSetting('scan_paused_for_backup', '1');
                $logged = true;
            }
            sleep(30);
            $waited += 30;
            // Freshly, which this comment has claimed since before there was a
            // way to ask for it: a cached answer here means waiting up to 30
            // seconds past the end of a backup, and the loop has just slept
            // for 30 anyway.
            $running = self::backupRunning(true);
        }

        if ($logged) {
            foreach (self::$speed['s'] ?? [] as $n => $x) { self::$speed['s'][$n][0] += $waited; }
            if (isset(self::$speed['t0'])) { self::$speed['t0'] += $waited; }
            Logger::info("Scan job {$jobId}: backup finished after {$waited}s, resuming");
            Database::setSetting('scan_paused_for_backup', '0');
        }
        return true;
    }

    /**
     * Give up the backup pause this worker took.
     *
     * Called from every exit of waitOutBackup(), not only the one where the
     * backup finished. The flag it clears has no other owner: left at '1' by a
     * worker that was cancelled or that hit scan_backup_max_wait, it exempted
     * every later scan from the stall timer and had the Scanner page reporting
     * a backup that was long over. pausedForBackup() checks the machine as
     * well, for a worker killed outright, but this is where the state is
     * supposed to be given back.
     */
    private static function endBackupPause(bool $logged): void
    {
        if (!$logged) { return; }
        Database::setSetting('scan_paused_for_backup', '0');
    }

    /** True once a stop has been requested for this job. */
    public static function isCancelled(int $jobId): bool
    {
        $row = Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$jobId]);
        $status = $row['status'] ?? '';

        // Anything that is not still in progress means stop.
        //
        // This used to accept only 'cancelling' and 'cancelled', which left a
        // gap wide enough to hide a runaway in: reapStaleJobs() marks a job
        // 'interrupted', the worker did not recognise that as a stop, and so
        // it carried on scanning and forking a clamscan per batch -- while the
        // row it belonged to no longer showed as running, so nothing could
        // find it. A deleted row means stop too.
        return $status === '' || !in_array($status, ['running', 'pending'], true);
    }

    /** The scan currently running, if any. */
    public static function runningJob(): ?array
    {
        return Database::fetchOne(
            "SELECT * FROM scan_jobs WHERE status IN ('running','pending','cancelling')
              ORDER BY id DESC LIMIT 1"
        );
    }

    /**
     * Stop a running scan, and the clamscan it has spawned.
     *
     * Reported as "the stop button is not stopping clamscan". It was not: the
     * real-time monitor's Stop button stops the monitor daemon, which never
     * runs clamscan -- it uses its own pattern engine. clamscan belongs to a
     * SCAN, and there was no way to stop a scan at all. Once started it ran to
     * completion whatever the operator did.
     *
     * Stopping is done twice over, because either half alone is unreliable:
     *
     *   1. The job is marked 'cancelling', which the batch loop checks. A scan
     *      that reaches that check exits cleanly with its partial results
     *      recorded.
     *   2. The worker's process GROUP is signalled, which reaches the clamscan
     *      it is currently blocked on. Signalling the worker alone leaves that
     *      clamscan running -- it would finish the batch it was given, which on
     *      a large file can take a while.
     */
    /** The reason a Stop in the panel records. A sweep stopped so is not
     *  started again the same day (ServerSweep): the operator meant it. */
    const STOP_BY_OPERATOR = 'stopped by the operator in the panel';

    public static function stopScan(?int $jobId = null, string $reason = ''): array
    {
        $job = $jobId !== null
            ? Database::fetchOne('SELECT * FROM scan_jobs WHERE id=?', [$jobId])
            : self::runningJob();

        if (!$job) {
            return ['success' => false, 'error' => 'No scan is running', 'code' => 404];
        }
        if (in_array($job['status'], ['done', 'incomplete', 'error', 'cancelled'], true)) {
            return ['success' => false,
                    'error'   => 'That scan has already finished (' . $job['status'] . ')',
                    'code'    => 409];
        }

        $id = (int) $job['id'];
        Database::query(
            "UPDATE scan_jobs SET status='cancelling' WHERE id=?", [$id]
        );

        $pgid   = (int) ($job['worker_pgid'] ?? 0);
        $pid    = (int) ($job['worker_pid'] ?? 0);
        $signalled = false;

        // Negative PID means "the whole process group" to kill(2), which is how
        // the clamscan children are reached.
        if ($pgid > 1) {
            $signalled = self::signalGroup($pgid, 'TERM');
        } elseif ($pid > 1) {
            // Older rows have no pgid. The worker alone is better than nothing,
            // and the batch check will still stop the loop.
            @exec('kill -TERM ' . $pid . ' 2>/dev/null');
            $signalled = true;
        }

        // Give it a moment to exit on its own before insisting.
        $gone = false;
        for ($i = 0; $i < 10; $i++) {
            usleep(200000);
            if (!self::processAlive($pid)) { $gone = true; break; }
        }
        if (!$gone && $pgid > 1) {
            self::signalGroup($pgid, 'KILL');
            usleep(300000);
            $gone = !self::processAlive($pid);
        }

        Database::query(
            "UPDATE scan_jobs SET status='cancelled', finished_at=?, stop_reason=? WHERE id=?",
            [time(), $reason !== '' ? $reason : 'stopped by request', $id]
        );
        self::publishUserStatus($id);

        // The clients themselves (SERV-79). Every batch runs under timeout(1),
        // which moves itself and the client into a process group of its own,
        // so the group signal above never reached them: the worker died and
        // clamscan ran on, at its CPU share, until timeout's 600 s ran out.
        // They are still in the worker's SESSION, which is how
        // clamscanPidsForGroup() finds them; cPanel's mail-side clients are
        // in neither. Killing the client ends cpulimit and timeout with it.
        $stragglers = self::clamscanPidsForGroup($pgid);
        foreach (['TERM' => 15, 'KILL' => 9] as $name => $num) {
            if (!$stragglers) { break; }
            foreach ($stragglers as $cpid) {
                function_exists('posix_kill') ? @posix_kill($cpid, $num)
                                              : @exec('kill -' . $name . ' ' . (int) $cpid . ' 2>/dev/null');
            }
            for ($i = 0; $i < 10 && $stragglers; $i++) {
                usleep(100000);
                $stragglers = array_values(array_filter($stragglers, function (int $p): bool { return self::processAlive($p); }));
            }
        }
        // Whatever survived a KILL is said out loud, not reported as a clean stop.

        Logger::info("Scan job {$id} stopped by request"
                   . ($signalled ? ' (process group ' . $pgid . ' signalled)' : '')
                   . ($stragglers ? ' - ' . count($stragglers) . ' clamscan process(es) still present' : ''));

        return [
            'success'    => true,
            'job_id'     => $id,
            'signalled'  => $signalled,
            'worker_gone'=> $gone,
            'stragglers' => count($stragglers),
            'message'    => $gone
                ? 'Scan stopped.'
                : 'Scan marked cancelled; the worker did not exit and was killed.',
        ];
    }

    private static function signalGroup(int $pgid, string $sig): bool
    {
        if ($pgid <= 1) { return false; }
        // posix_kill with a negative PID signals the group; the shell fallback
        // exists because posix is not compiled in everywhere.
        if (function_exists('posix_kill')) {
            $map = ['TERM' => 15, 'KILL' => 9];
            return @posix_kill(-$pgid, $map[$sig] ?? 15);
        }
        @exec('kill -' . $sig . ' -- -' . $pgid . ' 2>/dev/null', $o, $rc);
        return $rc === 0;
    }

    /** The process group of a pid, or 0. */
    private static function pgidOf(int $pid): int
    {
        $stat = @file_get_contents(self::procDir() . '/' . $pid . '/stat');
        if ($stat === false) { return 0; }
        $tail = substr($stat, strrpos($stat, ')') + 2);
        $f    = explode(' ', $tail);
        return isset($f[2]) ? (int) $f[2] : 0;
    }

    /**
     * Is this pid a process that is still executing?
     *
     * A zombie is NOT: it has exited and is holding its pid until its parent
     * waits on it, and no signal will reach it. Counting one as alive made
     * stopScan() report that a worker "would not die" when it had died
     * correctly, and on a host whose init does not reap promptly that is every
     * stop.
     *
     * Where there is no /proc this falls back to posix_kill($pid, 0), which is
     * also false on EPERM -- so a process owned by another uid reads as
     * absent. Worker, scheduler, CLI and panel all run as root, so that is
     * latent rather than live, and judgeJob() never turns an unverifiable pid
     * into a 'dead' verdict on its own.
     */
    private static function processAlive(int $pid): bool
    {
        if ($pid <= 1) { return false; }
        if (is_dir(self::procDir())) {
            return is_dir(self::procDir() . '/' . $pid) && !self::pidIsZombie($pid);
        }
        if (function_exists('posix_kill')) { return @posix_kill($pid, 0); }
        @exec('kill -0 ' . $pid . ' 2>/dev/null', $o, $rc);
        return $rc === 0;
    }

    /** clamscan or clamdscan processes still in the given process group. */
    private static function clamscanPidsForGroup(int $pgid): array
    {
        $pids = [];
        if ($pgid <= 1 || !is_dir(self::procDir())) { return $pids; }
        foreach (glob(self::procDir() . '/[0-9]*') ?: [] as $dir) {
            $pid  = (int) basename($dir);
            $comm = @file_get_contents($dir . '/comm');
            if ($comm === false || !self::isClamClient($comm)) {
                continue;
            }
            $stat = @file_get_contents($dir . '/stat');
            if ($stat === false) { continue; }
            // Field 5 is the process group id, field 6 the session; the
            // command name in field 2 can contain spaces, so parse from the
            // closing parenthesis.
            //
            // The SESSION as well as the group. Every batch runs under
            // timeout(1), and GNU timeout calls setpgid(0, 0) so it can signal
            // its own group -- so the client it starts is in timeout's group,
            // never the worker's, and matching the group alone found nothing
            // (seen in docker for SERV-52: worker pgid 1, clamdscan pgid 8).
            // The worker is a session leader (posix_setsid in scan.php), so
            // its pgid is also its session id, and timeout does not leave the
            // session. A client of cPanel's mail side is in neither.
            $tail = substr($stat, strrpos($stat, ')') + 2);
            $f    = explode(' ', $tail);
            if ((isset($f[2]) && (int) $f[2] === $pgid)
                || (isset($f[3]) && (int) $f[3] === $pgid)) {
                $pids[] = $pid;
            }
        }
        return $pids;
    }

    /**
     * Quarantine directories that are not the current one, but are ours.
     *
     * The default quarantine path is derived from the product name, so the
     * rename moved where the product LOOKS without moving a single file: a
     * server that had several hundred files in /home/.sentinel-gate/quarantine
     * reported `files: 0` at /home/.serverscrub/quarantine while the threat
     * rows still pointed at the old location. The sweep follows each row's
     * recorded path and so still deals with those, but anything whose record
     * has been retired is left on disk with nothing left to find it. The same
     * happens whenever an operator relocates quarantine.
     *
     * Directories that exist and carry one of our names, and any directory
     * quarantine_dir used to point at. Nothing is deleted for being in one:
     * Quarantine.php deletes only what a finding accounts for.
     */
    public static function legacyQuarantineDirs(): array {
        $active = @realpath(Database::storagePath('quarantine'));

        $candidates = [SG_ROOT . '/quarantine', '/usr/local/sentinel-gate/quarantine'];
        foreach (['/home', '/var'] as $vol) {
            foreach (['.serverscrub', '.sentinel-gate'] as $name) {
                $candidates[] = $vol . '/' . $name . '/quarantine';
            }
        }
        $candidates = array_merge($candidates, Quarantine::knownDirs());

        $out = [];
        foreach ($candidates as $c) {
            if (!is_dir($c)) { continue; }
            $real = @realpath($c);
            if ($real === false || $real === $active) { continue; }
            $out[$real] = true;              // de-duplicated by resolved path
        }
        return array_keys($out);
    }

    /**
     * @param int|null $days an age an operator typed; null for the normal rule
     * @return array<string,mixed>
     */
    public static function pruneQuarantine(?int $days = null): array {
        $r = Quarantine::prune($days);
        return $r + ['removed' => $r['expired'], 'bytes' => $r['expired_bytes']];
    }

    /**
     * Relocate quarantine to another volume.
     *
     * Files are MOVED, never dropped: they are evidence, and one of them may be
     * a customer's only copy of something. If a file cannot be moved it is left
     * where it is and reported, rather than the whole operation being abandoned
     * half-done with no record of what went where.
     *
     * @return array{success:bool,error?:string,moved?:int,failed?:int,from?:string,to?:string}
     */
    public static function moveQuarantine(string $dest): array
    {
        $dest = rtrim(trim($dest), '/');

        // The point is to reject a RELATIVE path, which would resolve against
        // whatever the working directory happens to be. A drive-letter form is
        // accepted so this is reachable from a test on a developer machine; on
        // the servers this runs on only the leading slash ever matches.
        //
        // Written out rather than as a regex: in a single-quoted PHP string the
        // character class [\\/] collapses to [\/], where the backslash escapes
        // the slash and the class matches only "/" -- so the drive-letter form
        // was silently rejected. Two layers of escaping to express one
        // character is not worth it here.
        $absolute = $dest !== '' && (
            $dest[0] === '/'
            || (strlen($dest) > 2 && ctype_alpha($dest[0]) && $dest[1] === ':'
                && ($dest[2] === '/' || $dest[2] === '\\'))
        );
        if (!$absolute) {
            return ['success' => false, 'error' => 'Give an absolute path.'];
        }

        // A quarantine directory is a NAMED SUBDIRECTORY, never the top of a
        // volume. /home passed every check below it -- absolute, exists,
        // writable -- and so became a legal value for quarantine_dir, after
        // which update.sh's hardening step ran `chmod -R 700 /home`. On a
        // cPanel box /home/virtfs bind-mounts the filesystem for every account,
        // so that walk is multiplied by the account count and re-enters /usr
        // and /etc through the mounts: it does not finish, and on the way it
        // sets 700 on customer public_html directories. An installer that
        // appears to hang is the mild symptom.
        //
        // Refused here, at the only place that writes the setting, so the
        // value cannot exist to be walked later. update.sh refuses to walk one
        // as well -- a server that already holds a bad value got it from the
        // version before this one.
        $depth = count(array_filter(explode('/', str_replace('\\', '/', $dest)), 'strlen'));
        if ($depth < 2) {
            return ['success' => false,
                    'error' => $dest . ' is a whole volume, not a quarantine '
                             . 'directory. Give it a subdirectory, e.g. '
                             . rtrim($dest, '/') . '/.serverscrub/quarantine'];
        }
        if (preg_match('#^/home/virtfs(/|$)#', $dest)) {
            return ['success' => false,
                    'error' => '/home/virtfs is cPanel\'s per-account bind-mount '
                             . 'tree, not storage. Quarantine cannot live there.'];
        }
        foreach (['/proc', '/sys', '/dev'] as $_virt) {
            if ($dest === $_virt || strpos($dest, $_virt . '/') === 0) {
                return ['success' => false,
                        'error' => $dest . ' is not real storage.'];
            }
        }

        $from = Database::storagePath('quarantine');
        if ($dest === rtrim($from, '/')) {
            return ['success' => false, 'error' => 'Quarantine is already at ' . $dest];
        }

        if (!is_dir($dest) && !@mkdir($dest, 0700, true) && !is_dir($dest)) {
            return ['success' => false,
                    'error' => 'Could not create ' . $dest . ' (' . self::lastError() . ')'];
        }
        if (!is_writable($dest)) {
            return ['success' => false, 'error' => $dest . ' is not writable.'];
        }

        // Not while a sweep is looking, and known from here on: if this stops
        // halfway, what it has already moved is still ours.
        if (!Quarantine::lock()) {
            return ['success' => false, 'error' => 'A quarantine clean-up is running. Try again shortly.'];
        }
        try {
            $r = self::moveQuarantineLocked($from, $dest);
        } finally {
            Quarantine::unlock();
        }
        Quarantine::totals(true);
        return $r;
    }

    private static function moveQuarantineLocked(string $from, string $dest): array
    {
        $moved  = 0;
        $failed = 0;
        $errors = [];
        $paths  = [];
        Quarantine::rememberDir($dest);
        $flush = function () use (&$paths) {
            if (!$paths) { return; }
            $db = Database::get();
            try {
                $db->exec('BEGIN IMMEDIATE');
                foreach ($paths as [$old, $new]) {
                    Database::query('UPDATE threats SET quarantine_path=? WHERE quarantine_path=?', [$new, $old]);
                }
                $db->exec('COMMIT');
            } catch (Throwable $e) {
                try { $db->exec('ROLLBACK'); } catch (Throwable $ignored) { }
                // Not fatal: every lookup also tries the file's own name.
                Logger::warn('Quarantine move: paths not updated (' . $e->getMessage() . ')');
            }
            $paths = [];
        };

        if (is_dir($from)) {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($from, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::SELF_FIRST
            );

            foreach ($it as $entry) {
                $rel    = substr($entry->getPathname(), strlen($from) + 1);
                $target = $dest . '/' . $rel;

                if ($entry->isDir()) {
                    if (!is_dir($target)) { @mkdir($target, 0700, true); }
                    continue;
                }

                // The marker names the directory it is in; the new one gets its own.
                if ($entry->getFilename() === Quarantine::MARKER) { continue; }
                // Never over something already there: it is evidence too, and
                // this used to overwrite it, or unlink it as a "partial copy".
                if (file_exists($target) || is_link($target)) {
                    $failed++;
                    if (count($errors) < 5) { $errors[] = $rel . ': already exists at the destination'; }
                    continue;
                }

                // rename first; fall back to copy for a cross-device move,
                // which is the entire reason anyone runs this command.
                $ok = @rename($entry->getPathname(), $target);
                if (!$ok && @copy($entry->getPathname(), $target)
                    && (int) filesize($target) === (int) $entry->getSize()
                    && @unlink($entry->getPathname())) {
                    $ok = true;
                }
                if ($ok) {
                    $moved++;
                    $paths[] = [$from . '/' . $rel, $target];
                    if (count($paths) >= 500) { $flush(); }
                    continue;
                }
                @unlink($target);              // discard a partial copy
                $failed++;
                if (count($errors) < 5) {
                    $errors[] = $rel . ': ' . self::lastError();
                }
            }

            $flush();

            // Tidy up the now-empty tree, leaving anything that still holds a file.
            $tidy = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($from, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($tidy as $entry) {
                if ($entry->isDir()) { @rmdir($entry->getPathname()); }
            }
        }

        Database::setSetting('quarantine_dir', $dest);
        if ($failed === 0) { Quarantine::forgetDir($from); }
        Logger::info("Quarantine relocated: {$from} -> {$dest} ({$moved} moved, {$failed} failed)");

        return [
            'success' => $failed === 0,
            'from'    => $from,
            'to'      => $dest,
            'moved'   => $moved,
            'failed'  => $failed,
            'errors'  => $errors,
            'note'    => $failed > 0
                ? 'Files that could not be moved were left where they are; nothing was deleted.'
                : 'New quarantines will be written to ' . $dest,
        ];
    }

    /**
     * How much quarantine holds, and where. Counted at most once a day.
     *
     * Directories quarantine used to use are included: `quarantine status`
     * once answered "files: 0" about a new empty directory on a server holding
     * two hundred quarantined files in the old one.
     */
    public static function quarantineUsage(bool $fresh = false): array {
        $dir    = Database::storagePath('quarantine');
        $t      = Quarantine::totals($fresh);
        $legacy = [];
        $lFiles = 0;
        $lBytes = 0;
        foreach ($t['legacy'] as $old => $x) {
            $legacy[] = ['dir' => $old, 'files' => $x['files'], 'bytes' => $x['bytes'],
                         'human' => self::human($x['bytes'])];
            $lFiles += $x['files'];
            $lBytes += $x['bytes'];
        }

        $free  = @disk_free_space($dir);
        $total = @disk_total_space($dir);
        $pct   = ($free !== false && $total) ? round($free / $total * 100, 1) : null;
        $r     = Quarantine::retention();
        $h     = Quarantine::health();
        return [
            'dir'         => $dir,
            'legacy_dirs'  => $legacy,
            'legacy_files' => $lFiles,
            'legacy_bytes' => $lBytes,
            'legacy_human' => self::human($lBytes),
            'files'       => $t['active']['files'],
            'bytes'       => $t['active']['bytes'],
            'human'       => self::human($t['active']['bytes']),
            'counted_at'  => $t['at'],
            'partial'     => $t['partial'],
            'with_deadline' => $t['deadline'],
            'no_deadline'   => $t['no_deadline'],
            'unknown'       => $t['unknown'] + ['human' => self::human($t['unknown']['bytes']),
                                                'reasons' => $t['reasons']],
            'next_cleanup'  => Quarantine::nextCleanup(),
            'last_sweep'    => Quarantine::lastSweep(),
            'available'     => $h['ok'],
            'unavailable_reason' => $h['reason'],
            'free'        => $free === false ? null : (int) $free,
            'free_human'  => $free === false ? 'unknown' : self::human((int) $free),
            'free_percent' => $pct,
            'low_space'   => $pct !== null && $pct < 10.0,
            'held_human'  => self::human($t['active']['bytes'] + $lBytes),
            'on_root'     => strpos($dir, '/usr/local') === 0,
            'retention_days'  => $r['days'],
            'retention_valid' => $r['valid'],
            'retention_raw'   => $r['raw'],
        ];
    }

    /** The last PHP error message, so a filesystem failure can be reported. */
    private static function lastError(): string {
        $e   = error_get_last();
        $msg = (string) ($e['message'] ?? '');
        // Strip the "function(args): " prefix PHP prepends; it adds nothing here.
        $msg = (string) preg_replace('/^[a-z_]+\\([^)]*\\):\\s*/i', '', $msg);
        return $msg !== '' ? $msg : 'no further detail from the filesystem';
    }

    /**
     * Why a file might refuse to move, in terms someone can act on.
     *
     * The immutable attribute is the one that looks like a permissions problem
     * and is not: root itself cannot unlink such a file, and attackers set it
     * deliberately to make a payload hard to remove.
     */
    private static function permissionHint(string $path): string {
        $bits = [];
        $dir  = dirname($path);
        if (!is_writable($dir)) {
            $bits[] = 'the containing directory ' . $dir . ' is not writable';
        }
        $out = BoundedRun::lines(BoundedRun::shell('lsattr -d ' . escapeshellarg($path) . ' 2>/dev/null', 10)['out']);
        if (!empty($out[0])) {
            $flags = explode(' ', trim($out[0]))[0];
            if (strpos($flags, 'i') !== false) {
                $bits[] = 'the file is marked immutable (chattr +i) — clear it with: '
                        . 'chattr -i ' . escapeshellarg($path);
            }
        }
        return $bits ? 'Likely cause: ' . implode('; ', $bits) . '.' : '';
    }

    public function restoreFromQuarantine(int $threatId): bool {
        return QuarantineRestore::byId($threatId)['success'];
    }

    /**
     * Delete an infected file.
     *
     * The row used to be marked 'deleted' whether or not unlink() succeeded, so
     * the dashboard could report malware removed while it sat untouched on disk.
     * For a security product that is the worst kind of wrong answer, and the @
     * in front of unlink meant nobody ever saw why it had failed.
     *
     * @return array{success:bool,error?:string,note?:string}
     */
    public function deleteThreat(int $threatId): array {
        // The link goes, not what it leads to, and it can be put back.
        if (self::aboutLink($threatId)) { return LinkWatch::remove($threatId); }
        $threat = Database::fetchOne("SELECT * FROM threats WHERE id = ?", [$threatId]);
        if (!$threat) {
            return ['success' => false, 'error' => 'Threat ' . $threatId . ' not found.'];
        }

        $path = (string) $threat['file_path'];

        if (($ro = self::reportOnlyFinding((string) ($threat['threat_name'] ?? ''), $path)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not deleted: ' . $ro];
        }

        // A quarantined finding IS its quarantined copy. This used to see the
        // original gone, mark the row deleted and leave the copy behind -- or,
        // if something was at the original path again, delete that instead.
        $c = Quarantine::copiesOf($threat);
        $isQ = in_array($threat['status'] ?? '', ['quarantined', 'quarantine'], true);
        $live = file_exists($path);
        if ($isQ || ($c['deletable'] && !$live && ($threat['status'] ?? '') === 'active')) {
            return $this->deleteQuarantinedCopy($threat, $c);
        }
        if ($c['files']) {
            return ['success' => false,
                    'error' => 'Quarantine still holds a file for this finding, at '
                             . $c['files'][0] . ', although the finding says '
                             . ($threat['status'] ?? '') . '. Nothing was deleted.'
                             . ($live ? ' The file at ' . $path . ' can be quarantined.' : '')];
        }
        // Nothing found is not the same as nothing there.
        $why = Quarantine::unaccounted($threat);
        if ($why === '' && $c['unsure'] && (!$live || Quarantine::mayBeHeld($threat))) {
            $why = 'quarantine holds ' . $c['unsure'][0] . ', which cannot be told apart from its copy';
        }
        if ($why === '' && !$live && !$c['complete']) { $why = 'a quarantine directory could not be read'; }
        if ($why !== '') {
            return ['success' => false,
                    'error' => 'Where the quarantined copy of this finding is cannot be established ('
                             . $why . '), so nothing was deleted and the finding was left as it is.'];
        }

        if (!$live) {
            // Genuinely handled, so record it — but say so rather than implying
            // this call is what removed it.
            Database::query(
                "UPDATE threats SET status='deleted', action_taken='delete', resolved_at=? WHERE id=?",
                [time(), $threatId]
            );
            return ['success' => true, 'note' => 'The file was already gone.'];
        }
        if (($ro = ProductFiles::keep($path)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not deleted: ' . $ro];
        }
        if (($ro = TrustedSoftware::keep($path)) !== null) {
            return ['success' => false, 'report_only' => true, 'error' => 'Not deleted: ' . $ro];
        }

        $u = PathGuard::unlink($path);
        if (empty($u['ok'])) {
            $err = (string) $u['error'];
            Logger::error("Delete failed for threat {$threatId} ({$path}): {$err}");
            return ['success' => false,
                    'error' => 'Could not delete ' . $path . ' (' . $err . '). '
                             . self::permissionHint($path)];
        }

        Database::query(
            "UPDATE threats SET status='deleted', action_taken='delete', resolved_at=? WHERE id=?",
            [time(), $threatId]
        );
        Logger::info("Deleted threat {$threatId}: {$path}");
        NginxCache::note($path);
        return ['success' => true];
    }

    /** @param array{files:string[],complete:bool} $c */
    private function deleteQuarantinedCopy(array $threat, array $c): array
    {
        $id  = (int) $threat['id'];
        $all = array_merge($c['files'], $c['unsure']);
        if (count($all) > 1) {
            return ['success' => false,
                    'error' => 'Quarantine holds more than one file for this finding, so none was '
                             . 'deleted: ' . implode(', ', array_slice($all, 0, 3))];
        }
        if ($c['unsure']) {
            return ['success' => false,
                    'error' => 'Quarantine holds ' . $c['unsure'][0] . ', but neither its record nor its '
                             . 'hash shows it is this finding\'s, so nothing was deleted.'];
        }
        if ($c['files'] && !$c['deletable']) {
            return ['success' => false,
                    'error' => 'Quarantine holds ' . $c['files'][0] . ', which matches this finding but is not '
                             . 'where it was recorded, so nothing was deleted.'];
        }
        if (!$c['files']) {
            $why = Quarantine::unaccounted($threat);
            if ($why !== '') {
                return ['success' => false,
                        'error' => 'The quarantined copy cannot be looked for (' . $why
                                 . '), so the finding was left as it is.'];
            }
        } else {
            $why = Quarantine::remove($c['files'][0]);
            if ($why !== '') {
                Logger::error("Delete failed for quarantined threat {$id}: {$why}");
                return ['success' => false, 'error' => 'Could not delete the quarantined copy '
                        . $c['files'][0] . ': ' . $why];
            }
        }
        Database::query(
            "UPDATE threats SET status='deleted', action_taken='delete', resolved_at=?,
                    quarantine_note=NULL WHERE id=?", [time(), $id]);
        Quarantine::forgetTotals();
        Logger::info("Deleted the quarantined copy of threat {$id}");
        return ['success' => true, 'note' => $c['files']
            ? 'The quarantined copy was deleted. Anything at the original path was left alone.'
            : 'The quarantined copy was already gone.'];
    }

    /**
     * Read an infected file for INSPECTION ONLY.
     *
     * Nothing here executes, includes or evaluates the file: it is read with
     * file_get_contents and returned as data. The caller renders it escaped, so
     * a payload containing markup cannot act inside the dashboard either.
     *
     * @return array{success:bool,error?:string,content?:string,size?:int,
     *               truncated?:bool,sha256?:string,path?:string,binary?:bool}
     */
    public function viewThreat(int $threatId, int $maxBytes = 262144): array {
        $threat = Database::fetchOne("SELECT * FROM threats WHERE id = ?", [$threatId]);
        if (!$threat) {
            return ['success' => false, 'error' => 'Threat ' . $threatId . ' not found.'];
        }

        $path = (string) $threat['file_path'];

        // A quarantined file lives under the quarantine directory now.
        if (!file_exists($path) && ($threat['status'] ?? '') === 'quarantined') {
            $c = Quarantine::copiesOf($threat);
            if ($c['files']) { $path = $c['files'][0]; }
        }

        if (!file_exists($path)) {
            return ['success' => false, 'error' => 'The file is no longer on disk: ' . $path];
        }
        if (!is_readable($path)) {
            return ['success' => false,
                    'error' => 'The file is not readable. ' . self::permissionHint($path)];
        }

        $size = (int) filesize($path);
        $data = (string) AccountRead::contents($path, $maxBytes);

        if ($data === '' && $size > 0) {
            return ['success' => false,
                    'error' => 'Could not read the file (' . self::lastError() . ')'];
        }

        // Binary content is not worth rendering as text and can carry terminal
        // escapes. Describe it instead of dumping it.
        $binary = strpos(substr($data, 0, 8000), chr(0)) !== false;

        return [
            'success'   => true,
            'path'      => $path,
            'size'      => $size,
            'binary'    => $binary,
            'sha256'    => (string) (AccountRead::sha256($path) ?: ''),
            'content'   => $binary ? '' : $data,
            'truncated' => !$binary && $size > $maxBytes,
        ];
    }

    /**
     * Apply one action to many threats.
     *
     * Each is attempted independently: one file that cannot be removed must not
     * stop the rest, and the caller needs to know which ones failed and why
     * rather than a single pass/fail for the whole batch.
     *
     * @param int[] $ids
     * @return array{success:bool,ok:int,failed:int,results:array}
     */
    public function bulkAction(array $ids, string $action): array {
        if (($no = self::tooMany($ids)) !== null) { return $no; }
        if (!in_array($action, ['quarantine', 'delete'], true)) {
            return ['success' => false, 'ok' => 0, 'failed' => 0, 'results' => [],
                    'error' => 'Unknown action: ' . $action];
        }

        $results = [];
        $ok      = 0;
        $failed  = 0;
        $archives = 0;

        foreach (array_unique(array_map('intval', $ids)) as $id) {
            if ($id <= 0) { continue; }

            $at = Database::fetchOne('SELECT file_path, threat_name FROM threats WHERE id = ?', [$id]);
            $ro = $at ? self::reportOnlyFinding((string) $at['threat_name'], (string) $at['file_path'])
                      : null;
            if ($ro !== null) {
                $r = ['success' => false, 'report_only' => true, 'error' => 'Skipped: ' . $ro];
            } elseif ($at && self::archiveLeftInPlace((string) $at['file_path'], (string) $at['threat_name']) !== null) {
                // Not one of many (SERV-173): counted apart, neither done nor
                // failed. Its own row's buttons still act on it.
                $archives++;
                $results[] = ['id' => $id, 'success' => false, 'report_only' => true, 'archive' => true,
                              'error' => 'Skipped: an archive (' . basename((string) $at['file_path']) . ') may be a customer\'s whole backup. Act on it from its own row'];
                continue;
            } elseif ($at && HtaccessGuard::covers((string) $at['file_path'])) {
                $r = ['success' => false,
                      'error' => 'Skipped: .htaccess controls the whole site. Act on it '
                               . 'individually: ' . $at['file_path']];
            } elseif ($action === 'delete') {
                $r = $this->deleteThreat($id);
            } else {
                $threat = Database::fetchOne("SELECT * FROM threats WHERE id = ?", [$id]);
                $r = $threat
                    ? $this->quarantine((string) $threat['file_path'], $id)
                    : ['success' => false, 'error' => 'Threat ' . $id . ' not found.'];
            }

            if (!empty($r['success'])) { $ok++; } else { $failed++; }
            $results[] = ['id' => $id] + $r;
        }

        return [
            'success' => $failed === 0 && $ok > 0,
            'ok'      => $ok,
            'failed'  => $failed,
            'skipped_archives' => $archives,
            'results' => $results,
        ] + ($ok + $failed > 0 ? [] : ['error' => $archives > 0
            ? 'Nothing was done: skipped ' . $archives . ' archive(s). An archive may be a whole backup; act on it from its own row.'
            : 'Nothing was done: none of these findings exists.']);
    }

    /**
     * The answer for more findings than one request handles, or null. A
     * runaway selection must not hold the request open for ever, and doing the
     * first 500 without a word left the operator believing all were done.
     */
    public static function tooMany(array $ids): ?array
    {
        $n = count(array_unique(array_map('intval', $ids)));
        return $n <= self::BULK_MAX ? null
            : ['success' => false, 'ok' => 0, 'failed' => 0, 'results' => [],
               'error' => 'Nothing was done. ' . $n . ' findings are selected, and at most ' . self::BULK_MAX . ' can be handled at a time.'];
    }

    /**
     * What a scan is actually covering, in the operator's terms.
     *
     * The job row has always carried scan_path, and the progress card has
     * always ignored it: a custom scan of three accounts looked exactly like a
     * full scan of the server, so the one thing worth knowing while a scan
     * runs -- what it is working on -- was the one thing not shown.
     *
     * Paths are mapped back to account names where they correspond to an
     * account's home or document root, because "alice" is what the operator
     * picked, not /home/alice/public_html.
     */
    public static function describeTarget(string $type, string $path): array
    {
        $paths = array_values(array_filter(array_map('trim', explode(',', $path))));

        $byPath = [];
        foreach (self::listAccounts() as $a) {
            $byPath[rtrim($a['home'], '/')] = $a['user'];
            if (!empty($a['docroot'])) { $byPath[rtrim($a['docroot'], '/')] = $a['user']; }
        }

        $names = [];
        foreach ($paths as $one) {
            $key = rtrim($one, '/');
            $names[] = $byPath[$key] ?? $key;
        }
        $names = array_values(array_unique($names));

        // Labelled with the paths themselves, not the account names.
        //
        // An earlier version showed "alice", on the reasoning that an account
        // name is what the operator picked. The operator asked for the path:
        // /home/alice/public_html says which account AND which part of it is
        // being walked, and on a server where quick and full scans cover
        // different trees that second half is the information that matters.
        $n = count($paths);
        if ($n === 0) {
            $label = 'nothing';
        } elseif ($n <= 3) {
            $label = implode(', ', $paths);
        } else {
            // Past three, paths are long enough to swamp the card. The count
            // carries the rest and the full list stays in the tooltip.
            $label = implode(', ', array_slice($paths, 0, 3))
                   . ' and ' . ($n - 3) . ' more';
        }

        return [
            'type'    => $type,
            'label'   => $label,
            'names'   => $names,
            'count'   => $n,
            'paths'   => $paths,
        ];
    }

    public function getScanStatus(int $jobId): array {
        $job = Database::fetchOne("SELECT * FROM scan_jobs WHERE id = ?", [$jobId]);
        if (!$job) return ['error' => 'Job not found'];

        $threats = Database::fetchAll(
            "SELECT * FROM threats WHERE scan_job_id = ? ORDER BY detected_at DESC",
            [$jobId]
        );

        return [
            'job'     => $job,
            'threats' => $threats,
            // Described server-side so the progress card, the log line and
            // anything else all name the target the same way.
            'target'  => self::describeTarget(
                (string) ($job['scan_type'] ?? ''), (string) ($job['scan_path'] ?? '')),
            // The worker's own output, named exactly. A message telling an
            // operator to check logs/scanner.log sent them to a file that has
            // never existed: startScan() redirects each worker to
            // logs/scan_<job>.log.
            'log'     => 'logs/scan_' . (int) $jobId . '.log',
            'paused'  => Database::setting('scan_paused_for_backup', '0') === '1',
        ];
    }

    public function getStats(?int $now = null): array {
        // SERV-81 R33: open lock rows for one .htaccess are one threat, as
        // in the threats list and its count. The dashboard tile and the
        // sidebar badge (both from `active` here) counted every row, so they
        // said 4 where the list showed 2.
        $one      = HtaccessClean::DUP_HIDE;
        $total    = Database::fetchOne("SELECT COUNT(*) as c FROM threats WHERE $one")['c'];
        $active   = Database::fetchOne("SELECT COUNT(*) as c FROM threats WHERE status='active' AND $one")['c'];
        $quarant  = Database::fetchOne("SELECT COUNT(*) as c FROM threats WHERE status='quarantined'")['c'];
        $lastScan = Database::fetchOne("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 1");
        $byType   = Database::fetchAll(
            "SELECT threat_type, COUNT(*) as count FROM threats WHERE status='active' AND $one GROUP BY threat_type"
        );

        /* ── WHAT THE LAST SCAN ITSELF FOUND ─────────────────────────────────
         *
         * `active`, `quarantined` and `deleted` above are the state of the
         * threat table NOW, across every scan ever run. The dashboard card
         * presents its four figures under "Scanned / Clean / Quarantined /
         * Deleted" beside "Last scan: 5m ago", which reads as four facts about
         * that scan — and it was mixing the two: all-time counts subtracted
         * from one scan's file count, so the card said "1,339 Clean" with a
         * threat open and listed in the panel below it.
         *
         * Two different questions, two sets of numbers, named for which is
         * which. Three indexed counts against one job id, not a table scan. */
        // The last scan that FINISHED. The newest row can be one still
        // running, and its counts are where it has got to, not what it found:
        // a folder scan under way put "0 Scanned 0 Clean" on the card. What
        // is running is in scan_card, with its own figures.
        $lastStats = null;
        $lastEnded = Database::fetchOne("SELECT * FROM scan_jobs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1");
        if ($lastEnded) {
            $jid = (int) $lastEnded['id'];
            $c = static function (string $status) use ($jid): int {
                $r = Database::fetchOne(
                    "SELECT COUNT(*) AS c FROM threats WHERE scan_job_id = ? AND status = ?",
                    [$jid, $status]
                );
                return (int) ($r['c'] ?? 0);
            };
            $files  = (int) ($lastEnded['files_scanned'] ?? 0);
            $found  = (int) ($lastEnded['threats_found'] ?? 0);
            $lastStats = [
                'job_id'        => $jid,
                'files_scanned' => $files,
                'threats_found' => $found,
                // Files examined that produced no finding in THAT scan. Not
                // "clean files on the server": nothing here knows that.
                'clean'         => max(0, $files - $found),
                // Files it did not reach are in no figure; the tile says so.
                'incomplete'    => (string) ($lastEnded['status'] ?? '') === 'incomplete',
                'quarantined'   => $c('quarantined'),
                'deleted'       => $c('deleted'),
                'still_active'  => $c('active'),
            ];
        }

        $now = $now ?? time();
        $pi  = self::protectionInputs((int) $active, $lastScan ?: null, $now);
        return [
            'total_threats'  => (int) $total,
            'active'         => (int) $active,
            'quarantined'    => (int) $quarant,
            'deleted'        => (int) Database::fetchOne(
                "SELECT COUNT(*) as c FROM threats WHERE status='deleted'")['c'],
            'last_scan'      => $lastScan,
            'by_type'        => $byType,
            'files_scanned'  => (int) ($lastScan['files_scanned'] ?? 0),
            // null, not 0, when no scan has ever run: "no scan" and "a scan
            // that found nothing" are different answers and the card has to be
            // able to tell them apart.
            'last_scan_stats' => $lastStats,
            // What is running, the last complete server scan or why there
            // is none, and when the next one runs.
            'scan_card'       => ServerSweep::card($pi['last_done_scan'], $now),
        ] + $pi;
    }

    /** How many `done` jobs getStats() will look back through for one that
     *  covered the whole server. Customer scans outnumber scheduled ones on a
     *  busy server, so the newest done job is often not server-wide. */
    const PROTECTED_LOOKBACK = 25;

    /** Green lasts this long after the last complete server-wide scan: a
     *  weekly schedule plus a day of slack. */
    const PROTECTED_MAX_AGE = 691200;

    /**
     * The three extra figures the dashboard's "Protected" decision needs, and
     * the decision itself.
     *
     * Green used to mean "the newest job row has no open threats", whatever
     * happened to that job: a scan cancelled by our own updater, failed or
     * interrupted still painted "Protected / The last scan finished and
     * nothing is open". And while any scan ran, the newest row had no
     * finished_at, so a server scanned hundreds of times read "Not yet
     * scanned".
     *
     * @return array{last_finished_scan:?array,last_done_scan:?array,protection:array}
     */
    private static function protectionInputs(int $active, ?array $lastScan, int $now): array
    {
        $finished = Database::fetchOne(
            "SELECT * FROM scan_jobs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1"
        ) ?: null;

        $done  = null;
        $homes = null;      // listed only if a job's path does not settle it
        $rows  = Database::fetchAll(
            "SELECT * FROM scan_jobs WHERE status='done' AND finished_at IS NOT NULL
              ORDER BY id DESC LIMIT " . (int) self::PROTECTED_LOOKBACK
        );
        foreach ($rows as $r) {
            if (self::isServerWideJob($r, $homes)) {
                $done = [
                    'id'          => (int) $r['id'],
                    'finished_at' => (int) $r['finished_at'],
                    'scan_type'   => (string) $r['scan_type'],
                    'scan_path'   => (string) $r['scan_path'],
                    'age_secs'    => $now - (int) $r['finished_at'],
                ];
                break;
            }
        }

        return [
            'last_finished_scan' => $finished,
            'last_done_scan'     => $done,
            'protection'         => self::protectionStatus($active, $lastScan, $finished, $done, $now),
        ];
    }

    /**
     * Did this job set out to scan the whole server?
     *
     * A customer's one-account scan finishing must not turn the server's
     * dashboard green. The job row does not record "all accounts" as such --
     * a quick scan of /home is stored as the list of homes it expanded to --
     * so this takes the strictest reading the row allows:
     *
     *   - requested by a customer (anything but '', '@schedule', '@operator',
     *     '@cli'):
     *     never, whatever its path;
     *   - otherwise only if its paths cover every account home on the server
     *     NOW (or, with no accounts, include a configured scan root or '/').
     *     An account added since the scan therefore drops it out of green
     *     until the next sweep includes that account.
     *
     * @param array      $job   a scan_jobs row
     * @param array|null $homes account homes; null = list them when needed
     *                          (by reference, so a caller looping over jobs
     *                          lists accounts once)
     */
    public static function isServerWideJob(array $job, ?array &$homes = null): bool
    {
        $by = trim((string) ($job['requested_by'] ?? ''));
        if (!in_array($by, ['', '@schedule', '@operator', '@cli'], true)) { return false; }

        $paths = [];
        foreach (explode(',', (string) ($job['scan_path'] ?? '')) as $p) {
            $p = trim($p);
            if ($p === '') { continue; }
            $paths[] = rtrim($p, '/');           // '/' becomes '' = everything
        }
        if (!$paths) { return false; }
        if (in_array('', $paths, true)) { return true; }

        if ($homes === null) {
            $homes = [];
            foreach (self::listAccounts() as $a) {
                if (!empty($a['home'])) { $homes[] = rtrim((string) $a['home'], '/'); }
            }
        }
        if (!$homes) {
            return (bool) array_intersect($paths, self::scanRoots());
        }
        foreach ($homes as $h) {
            $covered = false;
            foreach ($paths as $p) {
                if ($h === $p || strpos($h, $p . '/') === 0) { $covered = true; break; }
            }
            if (!$covered) { return false; }
        }
        return true;
    }

    /**
     * The dashboard's one protection decision: the card and the topbar pill
     * both render this, so they cannot disagree.
     *
     * Pure: every input is passed in, so tests can drive each case.
     *
     * @param int        $active       open threats
     * @param array|null $lastScan     newest job, any status (may be running)
     * @param array|null $lastFinished newest job with finished_at, any status
     * @param array|null $lastDone     newest server-wide `done` job, with age_secs
     * @return array{state:string,text:string,title:string,card:string,badge:string}
     */
    public static function protectionStatus(int $active, ?array $lastScan,
                                            ?array $lastFinished, ?array $lastDone,
                                            int $now): array
    {
        $out = function (string $state, string $text, string $title,
                         string $card, string $badge): array {
            return ['state' => $state, 'text' => $text, 'title' => $title,
                    'card' => $card, 'badge' => $badge];
        };
        $running = $lastScan && empty($lastScan['finished_at'])
                && in_array((string) ($lastScan['status'] ?? ''),
                            ['running', 'pending', 'cancelling'], true);

        if ($active > 0) {
            return $out('threat', $active . ' threat' . ($active > 1 ? 's' : '') . ' open',
                        'Open threats across every scan. Scanner > Threats lists them.',
                        $active . ' Active Threat' . ($active > 1 ? 's' : ''), 'Threats Found');
        }
        if (!$lastFinished) {
            return $out('never', 'Not yet scanned',
                        $running ? 'First scan in progress.'
                                 : 'Nothing has been scanned on this server yet, so there is '
                                 . 'nothing to report either way.',
                        'Not yet scanned', $running ? 'Scanning' : 'No scan yet');
        }

        $fStatus = (string) ($lastFinished['status'] ?? '');
        if ($fStatus === 'incomplete') {
            // SERV-55, decided 18 Dec 2026: amber, never green (clean) or red
            // (failed), with how many files and why.
            [$n, $why, $floor] = self::incompleteSummary((string) ($lastFinished['stop_reason'] ?? ''));
            return $out('partial', 'Last scan incomplete',
                        'Not every file was checked, so this is neither clean nor a failure. '
                        . ($why !== '' ? 'Why: ' . $why . '. ' : '') . 'The Scan Log lists each account.',
                        $n > 0 ? 'Incomplete: ' . ($floor ? 'at least ' : '') . $n . ' file'
                                 . ($n > 1 ? 's' : '') . ' not checked'
                               : 'Incomplete: not every file checked', 'Incomplete');
        }

        // A future or unparsable finished_at does not count as recent.
        $age    = $lastDone ? (int) ($lastDone['age_secs'] ?? -1) : -1;
        $recent = $lastDone && $age >= 0 && $age <= self::PROTECTED_MAX_AGE
               && (int) ($lastDone['finished_at'] ?? 0) > 0;
        $notFinished = !in_array($fStatus, ['done', 'incomplete'], true);
        $why = function (array $j): string {
            $r = trim((string) ($j['stop_reason'] ?? ''));
            return (string) ($j['status'] ?? 'unknown') . ($r !== '' ? ' (' . $r . ')' : '');
        };

        if ($recent) {
            $sameJob = (int) ($lastFinished['id'] ?? 0) === (int) $lastDone['id'];
            if ($sameJob && !$running) {
                $title = 'The last scan finished and nothing is open.';
            } else {
                $title = 'No open threats as of the complete server scan '
                       . self::ageText($age) . '.';
                if ((int) ($lastFinished['id'] ?? 0) > (int) $lastDone['id']) {
                    $title .= $notFinished
                        ? ' A later scan was ' . $why($lastFinished) . '.'
                        : ' A later scan of part of the server also finished.';
                }
                if ($running) { $title .= ' A scan is running now.'; }
            }
            return $out('clean', 'No open threats', $title, 'Protected', 'Protected');
        }

        $lastComplete = $lastDone
            ? 'The last complete server scan was ' . self::ageText(max(0, $age)) . '.'
            : 'No complete server scan on record.';

        if ($notFinished) {
            return $out('partial', 'Last scan did not finish',
                        'The last scan ended ' . $why($lastFinished) . '. ' . $lastComplete,
                        'Last scan did not finish', 'Not finished');
        }
        if ($lastDone && $age >= 0) {
            $days = (int) floor($age / 86400);
            return $out('partial', 'Last complete scan ' . $days . ' days ago',
                        'Green needs a complete server scan within the last 8 days. '
                        . $lastComplete,
                        'Last complete scan ' . $days . ' days ago', 'Out of date');
        }
        // Finished `done` jobs exist, but none covered the whole server.
        return $out('partial', 'No complete server scan',
                    'Only scans of part of the server have finished. ' . $lastComplete,
                    'No complete server scan', 'Partial');
    }

    /**
     * Files counted as not checked in an incomplete job's stop_reason, the
     * reason in short, and whether the count is only a floor. Caps, time
     * limits, depth and links have no count, so when any account's reason
     * has none the number is "at least" (finding 34: "file limit 50000
     * reached; beta: 3 file(s)" read as "3 files not checked").
     * @return array{0:int,1:string,2:bool}
     */
    public static function incompleteSummary(string $reason): array
    {
        $n = 0;
        if (preg_match_all('/(\d+) file\(s\)/', $reason, $m)) { $n = (int) array_sum(array_map('intval', $m[1])); }
        $why = trim((string) preg_replace('/^\d+ of \d+ home dir\(s\) incomplete:\s*/', '', $reason));
        $floor = false;
        foreach (preg_split('/;\s*/', $why) ?: [] as $part) {
            if (trim($part) !== '' && !preg_match('/\d+ file\(s\)/', $part)) { $floor = true; }
        }
        if (strlen($why) > 300) { $why = substr($why, 0, 297) . '...'; }
        return [$n, $why, $floor];
    }

    private static function ageText(int $secs): string
    {
        if ($secs < 3600)  { return max(1, (int) floor($secs / 60)) . 'm ago'; }
        if ($secs < 86400) { return (int) floor($secs / 3600) . 'h ago'; }
        $d = (int) floor($secs / 86400);
        return $d . ' day' . ($d === 1 ? '' : 's') . ' ago';
    }

    /**
     * Determine which cPanel account owns a file path.
     * /home/USERNAME/... → USERNAME
     * Falls back to posix file owner, then 'unknown'.
     */
    public static function getCpanelUser(string $filePath): string {
        // Most common: /home/<user>/...
        if (preg_match('#^/home/([^/]+)/#', $filePath, $m)) {
            return $m[1];
        }
        // /usr/home/<user>/...
        if (preg_match('#^/usr/home/([^/]+)/#', $filePath, $m)) {
            return $m[1];
        }
        // Fallback: file owner via posix
        if (file_exists($filePath) && function_exists('posix_getpwuid')) {
            $info = @posix_getpwuid(@fileowner($filePath));
            if ($info && isset($info['name'])) return $info['name'];
        }
        return 'system';
    }

    private function classifyThreat(string $name): string {
        $n = strtolower($name);
        if ((strpos($n, 'backdoor') !== false))    return 'backdoor';
        if ((strpos($n, 'malware') !== false))     return 'malware';
        if ((strpos($n, 'trojan') !== false))      return 'trojan';
        if ((strpos($n, 'phishing') !== false))    return 'phishing';
        if ((strpos($n, 'miner') !== false))       return 'cryptominer';
        if ((strpos($n, 'shell') !== false))       return 'webshell';
        if ((strpos($n, 'spam') !== false))        return 'spam';
        return 'malware';
    }

    private function classifySigName(string $sig): string {
        if ((strpos($sig, 'shell') !== false))     return 'webshell';
        if ((strpos($sig, 'eval') !== false))      return 'obfuscated';
        if ((strpos($sig, 'miner') !== false))     return 'cryptominer';
        if ((strpos($sig, 'spam') !== false))      return 'spam';
        if ((strpos($sig, 'backdoor') !== false))  return 'backdoor';
        return 'suspicious';
    }

    private function getSeverity(string $name): string {
        $n = strtolower($name);
        if ((strpos($n, 'critical') !== false) || (strpos($n, 'backdoor') !== false) || (strpos($n, 'shell') !== false)) return 'critical';
        if ((strpos($n, 'trojan') !== false) || (strpos($n, 'malware') !== false)) return 'high';
        if ((strpos($n, 'phishing') !== false) || (strpos($n, 'miner') !== false)) return 'medium';
        return 'low';
    }

    private function getSeverityFromSig(string $sig): string {
        $critical = ['c99_shell', 'backdoor_connect', 'reverse_shell', 'stdin_exec'];
        $high     = ['eval_base64', 'eval_gzinflate', 'system_shell', 'assert_base64'];
        if (in_array($sig, $critical)) return 'critical';
        if (in_array($sig, $high))     return 'high';
        return 'medium';
    }

    public function updateSignatures(): array {
        // Update ClamAV signatures
        $clamResult = '';
        if (file_exists(FRESHCLAM_BIN)) {
            $r = BoundedRun::shell(FRESHCLAM_BIN . ' 2>&1', 900);     // SERV-243: a stuck mirror held the request
            $out = BoundedRun::lines($r['out']);
            $code = $r['rc'];
            $clamResult = implode("\n", $out);
        }

        // And the third-party databases ClamAV loads alongside its own.
        //
        // freshclam alone is what this product ran on, weekly, and ClamAV
        // is weak on precisely the thing that matters here: PHP webshells
        // in a customer's docroot. These arrive in report mode and are
        // promoted by hand -- see SignatureFeeds.
        $feeds = ['success' => false, 'error' => 'not attempted'];
        try {
            $feeds = SignatureFeeds::update();
        } catch (Throwable $e) {
            // A feed being unreachable must not make the whole signature
            // update report failure: ClamAV's own database still updated.
            $feeds = ['success' => false, 'error' => $e->getMessage()];
            Logger::warn('Signature feeds: ' . $e->getMessage());
        }

        // Our own pattern set, mirrored to disk after every run so the
        // file beside the database is never older than the database.
        try {
            Signatures::seedIfEmpty();
            Signatures::export();
        } catch (Throwable $e) {
            Logger::warn('Signatures: could not mirror - ' . $e->getMessage());
        }

        Database::setSetting('clam_db_update', (string) time());
        return ['success' => true, 'clam' => $clamResult, 'feeds' => $feeds];
    }
}
