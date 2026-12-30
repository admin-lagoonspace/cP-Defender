<?php
/**
 * What is in quarantine, since when, and when it may go.
 *
 * WHY THIS EXISTS
 * ---------------
 * Quarantined files were deleted by mtime. quarantine() moves with rename(),
 * which keeps mtime, so on one filesystem a file last changed more than seven
 * days ago was deleted by the first sweep after it was quarantined -- while
 * the panel promised seven days. On another filesystem copy() made a new mtime
 * and the same file survived. The account owner sets mtime, so he chose when
 * his evidence went. Meanwhile findings quarantined by the button recorded
 * neither a path nor a time, so their rows were retired with the file still on
 * disk and nothing left to find it by.
 *
 * THE RULE, IN ONE PLACE
 * ----------------------
 * Nothing in here deletes a file unless ALL of these hold:
 *
 *   - a row with status 'quarantined' and quarantine_state 'known';
 *   - a recorded quarantined_at, not in the future and not before detection;
 *   - a deadline recorded for it, later than that, and passed (or, for
 *     `quarantine prune N`, an age in days an operator typed);
 *   - a clock that has not jumped since the last clean-up, see clockProblem();
 *   - only one copy under the finding's name;
 *   - a regular file, not a symlink, at the recorded path or under the exact
 *     name this product gave it, resolving inside a quarantine directory;
 *   - retention set to a whole number above zero, and the quarantine
 *     directory recognisably mounted.
 *
 * Anything missing, unreadable or ambiguous keeps the file. A row written by
 * an older version has quarantine_state NULL and so cannot be deleted by this
 * code at all until reconcile() has dated it -- which is why it does not matter
 * whether a sweep or the installer reaches the new code first.
 */

declare(strict_types=1);

if (!defined('SG_ROOT')) { die('Direct access denied'); }

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/GenuineQuarantine.php';
require_once __DIR__ . '/Schedule.php';

class Quarantine
{
    public const DEFAULT_DAYS = 7;
    public const MAX_DAYS     = 3650;
    public const GRACE_DAYS   = 7;
    public const CONFIRM_RUNS = 3;
    public const CONFIRM_SECS = 40 * 3600;
    private const CLOCK_SLACK = 3600;
    public const MARKER     = '.serverscrub-quarantine';

    /** Bounds per run. A test may lower one through $limits. */
    private const BOUNDS = [
        'page'       => 500,          // under sqlite 3.26's 999 bound parameters
        'rows'       => 20000,        // rows considered for deletion
        'secs'       => 120,
        'rmdir'      => 400,          // empty dated directories removed
        'files'      => 200000,       // directory entries read
        'dirs'       => 20000,
        'entries'    => 2000000,      // names read while looking for second copies
        'hash_files' => 20000,
        'hash_bytes' => 2147483648,
        'log_lines'  => 100,
    ];

    /** @var array<string,int> test seam */
    public static $limits = [];
    /** @var (callable():int)|null test seam */
    public static $clock = null;
    /** @var (callable(string):bool)|null test seam for an unlink that fails */
    public static $unlinker = null;

    /** @var resource|null */
    private static $lockFh = null;
    private static $lockDepth = 0;
    /** Directory lists, remembered only while the lock is held. @var array<string,mixed> */
    private static $memo = [];

    public static function now(): int
    {
        return self::$clock !== null ? (int) (self::$clock)() : time();
    }

    private static function bound(string $k): int
    {
        return (int) (self::$limits[$k] ?? self::BOUNDS[$k]);
    }

    // ── The clock ────────────────────────────────────────────────────────────

    /** How far the clock may move between clean-ups. Less than the shortest default deadline. */
    private static function maxGap(): int
    {
        return Database::setting('quarantine_clean_schedule', 'daily') === 'weekly' ? 10 * 86400 : 3 * 86400;
    }

    /** The time of the last clean-up whose clock was accepted, or of the upgrade, or 0. */
    private static function trustedClock(): int
    {
        $c = json_decode((string) Database::setting('quarantine_clock', ''), true);
        $at = is_array($c) ? (int) ($c['at'] ?? 0) : 0;
        return $at > 0 ? $at : (int) Database::setting('quarantine_upgrade_at', '0');
    }

    /**
     * Why the clock is not believed, or ''.
     *
     * One clean-up under a clock 60 days ahead deletes everything held. So a
     * clock that has moved more than maxGap() since the last accepted clean-up,
     * or back by more than an hour, deletes, dates and retires nothing.
     *
     * A server really off for months looks the same. It resumes when CONFIRM_RUNS
     * clean-ups agree with each other -- each later than the one before and
     * within maxGap() of it -- over at least CONFIRM_SECS. Three daily runs do it;
     * pressing the button three times in a minute does not.
     *
     * @param bool $count this is a clean-up, and is recorded as one
     */
    private static function clockProblem(bool $count): string
    {
        $base = self::trustedClock();
        $now  = self::now();
        $gap  = self::maxGap();
        $step = $now - $base;
        $save = function (array $c) { Database::setSetting('quarantine_clock', (string) json_encode($c)); };
        if ($base <= 0 || ($step >= -self::CLOCK_SLACK && $step <= $gap)) {
            if ($count) { $save(['at' => $now]); }
            return '';
        }
        $c = json_decode((string) Database::setting('quarantine_clock', ''), true);
        $p = is_array($c) && is_array($c['pending'] ?? null) ? $c['pending'] : [];
        $n = (int) ($p['n'] ?? 0);
        if ($count) {
            $since = $now - (int) ($p['last'] ?? 0);
            $p = $n > 0 && $since >= 0 && $since <= $gap
                ? ['first' => (int) $p['first'], 'last' => $now, 'n' => $n + 1]
                : ['first' => $now, 'last' => $now, 'n' => 1];
            $n = $p['n'];
            if ($n >= self::CONFIRM_RUNS && $now - $p['first'] >= self::CONFIRM_SECS) {
                Logger::warn('Quarantine: clean-up resumed. The last one was ' . round($step / 86400, 1)
                    . ' days earlier; ' . $n . ' clean-ups since agree on the date, so it is accepted.');
                $save(['at' => $now]);
                return '';
            }
            $save(['at' => is_array($c) ? (int) ($c['at'] ?? 0) : 0, 'pending' => $p]);
        }
        // SERV-216: a forward step is usually clean-up paused or the server
        // off, not a wrong clock, and the old "the clock has moved forward 12
        // days" read as a fault after a pause. Same safety, plainer words.
        $wait = 'Clean-up resumes by itself once ' . self::CONFIRM_RUNS
              . ' runs agree on the date over two days (' . $n . ' so far)';
        if ($step < 0) {
            return 'the clock has moved back ' . round(-$step / 86400, 1) . ' days since the last clean-up ('
                 . date('Y-m-d H:i', $base) . '), so nothing was deleted or retired. If the clock is right, '
                 . lcfirst($wait);
        }
        return 'the last clean-up was ' . round($step / 86400, 1) . ' days ago (' . date('Y-m-d H:i', $base)
             . '), longer than the schedule allows. That is normal after clean-up was paused or the server was '
             . 'off, but a clock set ahead looks the same, so nothing was deleted or retired yet. ' . $wait;
    }

    /**
     * Why a recorded quarantine time cannot be true, or ''.
     *
     * @param int $floor a moment the quarantine must have come after, or 0
     */
    private static function badTime(int $at, int $detected, int $floor = 0): string
    {
        if ($at <= 0) { return 'no reliable quarantine time'; }
        if ($at > self::now()) { return 'its quarantine time is in the future'; }
        if ($at < $detected) { return 'its quarantine time is before it was detected'; }
        if ($at < $floor) { return 'its quarantine time is before an earlier clean-up'; }
        return '';
    }

    /**
     * Why $at cannot be written down for a quarantine happening now, or ''.
     *
     * A server that boots in 2020 and is corrected a minute later would
     * otherwise record a deadline six years past.
     */
    public static function problemWithNow(int $at, int $detected): string
    {
        return self::badTime($at, $detected, max((int) Database::setting('quarantine_upgrade_at', '0'),
                                                 self::trustedClock() - self::CLOCK_SLACK));
    }

    // ── Settings ─────────────────────────────────────────────────────────────

    /**
     * How long a quarantined file is kept.
     *
     * 0 means "never delete automatically". Blank, words, negatives and
     * anything above ten years are INVALID, not zero and not a number: casting
     * them to int is how a blank setting came to mean "delete everything".
     *
     * @return array{days:int,valid:bool,raw:string}
     */
    public static function retention(): array
    {
        $raw = Database::setting('quarantine_retention_days', (string) self::DEFAULT_DAYS);
        $raw = $raw === null ? (string) self::DEFAULT_DAYS : trim($raw);
        if (!self::validDays($raw)) { return ['days' => 0, 'valid' => false, 'raw' => $raw]; }
        return ['days' => (int) $raw, 'valid' => true, 'raw' => $raw];
    }

    public static function validDays(string $raw): bool
    {
        return preg_match('/^\d{1,4}$/D', $raw) === 1 && (int) $raw <= self::MAX_DAYS;
    }

    /**
     * When a file quarantined at $at may be deleted, or null for never.
     *
     * quarantine_retention_days is the time a file is kept. Until 4.42.4 an
     * automatic quarantine of a high or critical finding was given
     * policy_medium_days instead (5), whatever the retention said: with 3650
     * days set, a customer's whole account archive was deleted after five.
     * Now a severity shortens it only where its policy_<severity>_action is
     * explicitly 'delete' (medium and low). For high and critical,
     * policy_high_action=delete acts on the live file; what is in quarantine
     * was spared on purpose and keeps the full time.
     *
     * An archive, or anything a rule only reports, gets no deadline at all.
     *
     * @param string|null $autoSeverity the severity, for automatic quarantine;
     *                                  null for an operator's own decision
     * @param string      $path         where the file was found
     */
    public static function deadline(int $at, ?string $autoSeverity, string $threatName = '', string $path = ''): ?int
    {
        $r = self::retention();
        if (!$r['valid'] || $r['days'] === 0) { return null; }
        // Taken by 4.40.2 or older for a web address alone: perhaps a plugin's own file.
        if (strpos($threatName, LearnedSignatures::ADDRESS) === 0) { return null; }
        if (self::neverDue($threatName, $path) !== '') { return null; }
        $days = $r['days'];
        if ($autoSeverity !== null) {
            $p = self::severityDays($autoSeverity);
            // 0 is "delete now", a decision about a live file. It never means
            // a file already in quarantine is due at once.
            if ($p > 0) { $days = min($days, $p); }
        }
        // What "Stop reinfection automatically" moved or backed up is kept at
        // least 30 days, whatever the general expiry (SERV-45 R0.4): nobody
        // chose these actions, so the way back has to outlast a week away.
        if ($threatName !== '' && Prevent::keptLonger($threatName)) {
            $days = max($days, Prevent::RETAIN_DAYS);
        }
        return $at + ($days * 86400);
    }

    /** Days a severity's policy shortens the retention to, or 0 for not at all. */
    private static function severityDays(string $severity): int
    {
        $s = strtolower($severity);
        if ($s === 'critical' || $s === 'high') { return 0; }
        $key = $s === 'medium' ? 'medium' : 'low';
        if (trim((string) (Database::setting('policy_' . $key . '_action', '') ?? '')) !== 'delete') { return 0; }
        return Scanner::policyDaysFor($s);
    }

    /** Why a quarantined file is never deleted on a deadline, or ''. */
    public static function neverDue(string $threatName, string $path): string
    {
        if ($path !== '' && Scanner::isArchiveName($path)) { return 'an archive'; }
        if ($threatName !== '' && Scanner::reviewOnlyFinding($threatName) !== null) { return 'a report-only finding'; }
        if ($threatName !== '' && $path !== '' && strpos($threatName, 'SG.Anomaly.') === 0) { return 'a report-only finding'; }
        return '';
    }

    /**
     * Once, after the upgrade to 4.42.4: the deadlines of what is already held,
     * under the rule above. A deadline is only ever moved later or removed,
     * never brought forward, and a file without one keeps none.
     *
     * @return array{seen:int,later:int,removed:int}|null null when it had run before
     */
    public static function redateHeld(): ?array
    {
        $out = ['seen' => 0, 'later' => 0, 'removed' => 0];
        $ran = Database::runOnce('quarantine_redated_4424', function () use (&$out) {
            $rows = Database::fetchAll("SELECT id, severity, threat_name, file_path, quarantined_at, quarantine_expires_at
                                          FROM threats WHERE status='quarantined' AND quarantine_expires_at IS NOT NULL");
            foreach ($rows as $r) {
                $out['seen']++;
                $old = (int) $r['quarantine_expires_at'];
                $new = self::deadline((int) $r['quarantined_at'], (string) ($r['severity'] ?? 'low'),
                                      (string) ($r['threat_name'] ?? ''), (string) ($r['file_path'] ?? ''));
                if ($new === null) {
                    Database::query('UPDATE threats SET quarantine_expires_at=NULL WHERE id=?', [(int) $r['id']]);
                    $out['removed']++;
                } elseif ($new > $old) {
                    Database::query('UPDATE threats SET quarantine_expires_at=? WHERE id=?', [$new, (int) $r['id']]);
                    $out['later']++;
                }
            }
        });
        if (!$ran) { return null; }
        if ($out['later'] || $out['removed']) {
            Logger::warn('Quarantine: deadlines redone under the 4.42.4 rule for ' . $out['seen'] . ' held file(s): '
                . $out['later'] . ' kept longer, ' . $out['removed'] . ' no longer deleted on a deadline (archives, report-only)');
        }
        return $out;
    }

    // ── Where ────────────────────────────────────────────────────────────────

    /** @return string[] every quarantine directory we know of, the active one first */
    public static function roots(): array
    {
        if (self::$lockDepth > 0 && isset(self::$memo['roots'])) { return self::$memo['roots']; }
        $out = [];
        $a = @realpath(Database::storagePath('quarantine'));
        if ($a !== false) { $out[] = self::norm($a); }
        foreach (Scanner::legacyQuarantineDirs() as $d) { $out[] = self::norm($d); }
        $out = array_values(array_unique($out));
        if (self::$lockDepth > 0) { self::$memo['roots'] = $out; }
        return $out;
    }

    /**
     * Directories quarantine has been in, remembered when the setting changes.
     *
     * Files left behind by a change of quarantine_dir are still quarantined.
     *
     * @return string[]
     */
    public static function knownDirs(): array
    {
        $l = json_decode((string) Database::setting('quarantine_known_dirs', '[]'), true);
        $out = [];
        foreach (is_array($l) ? $l : [] as $d) {
            if (is_string($d) && self::plausibleRoot($d)) { $out[] = $d; }
        }
        return $out;
    }

    public static function rememberDir(string $dir): void
    {
        $dir = rtrim(self::norm(trim($dir)), '/');
        if (!self::plausibleRoot($dir)) { return; }
        $l = self::knownDirs();
        if (in_array($dir, $l, true)) { return; }
        $l[] = $dir;
        Database::setSetting('quarantine_known_dirs',
            (string) json_encode(array_slice($l, -50), JSON_UNESCAPED_SLASHES));
    }

    /** A named subdirectory, never the top of a volume: /home is not quarantine. */
    private static function plausibleRoot(string $d): bool
    {
        $n = rtrim(self::norm($d), '/');
        if ($n === '' || preg_match('#^/home/virtfs(/|$)#', $n)) { return false; }
        if (preg_match('#^/(proc|sys|dev)(/|$)#', $n)) { return false; }
        return count(array_filter(explode('/', $n), 'strlen')) >= 2;
    }

    private static function norm(string $p): string
    {
        return str_replace('\\', '/', $p);
    }

    /** A regular file, not a link, whose real location is inside a quarantine directory. */
    public static function isOurs(string $path): bool
    {
        clearstatcache(true, $path);
        if ($path === '' || is_link($path) || !is_file($path)) { return false; }
        $dir = @realpath(dirname($path));
        if ($dir === false) { return false; }
        $dir = self::norm($dir);
        foreach (self::roots() as $root) {
            if ($dir === $root || strpos($dir . '/', $root . '/') === 0) { return true; }
        }
        return false;
    }

    public static function nameFor(array $row): string
    {
        return basename((string) ($row['file_path'] ?? '')) . '_'
             . (int) ($row['id'] ?? 0) . '.quarantine';
    }

    private static function idFromName(string $name): int
    {
        return preg_match('/_(\d{1,18})(?:\.earlier-[0-9a-f]{8})?\.quarantine$/D', $name, $m) ? (int) $m[1] : 0;
    }

    /** This row's copy, or one quarantine() set aside when the file came back. */
    private static function isNameOf(array $row, string $name): bool
    {
        return preg_replace('/\.earlier-[0-9a-f]{8}\.quarantine$/D', '.quarantine', $name) === self::nameFor($row);
    }

    private static function isDated(string $dir): bool
    {
        return preg_match('/^\d{4}-\d\d-\d\d$/D', $dir) === 1;
    }

    /**
     * The file this row may be deleted through: its recorded path, or where a
     * move of the whole quarantine put it -- the same name under the same dated
     * directory, and then only if the bytes match the stored hash. Null when
     * missing OR when more than one answers: an ambiguous file is kept.
     */
    private static function locateForDeletion(array $row): ?string
    {
        $p = trim((string) ($row['quarantine_path'] ?? ''));
        $name = self::nameFor($row);
        if ($p !== '' && basename(self::norm($p)) === $name && self::isOurs($p)) { return $p; }
        $day  = self::recordedDay($row);
        $hits = [];
        foreach ($day === '' ? [] : self::roots() as $root) {
            $c = $root . '/' . $day . '/' . $name;
            if (self::isOurs($c)) { $hits[] = $c; }
        }
        return count($hits) === 1 && self::hashSays($row, $hits[0]) === true ? $hits[0] : null;
    }

    /**
     * The dated directory in this row's recorded path, or ''.
     *
     * Not the day of quarantined_at, nor a day either side of it: after a
     * reinstall those hold the previous install's files, under the same names.
     */
    private static function recordedDay(array $row): string
    {
        $d = basename(dirname(self::norm(trim((string) ($row['quarantine_path'] ?? '')))));
        return self::isDated($d) ? $d : '';
    }

    /** Do this file's bytes match the row's stored hash? null when that cannot be told. */
    private static function hashSays(array $row, string $file): ?bool
    {
        $want = strtolower(trim((string) (($row['quarantine_hash'] ?? '') ?: ($row['hash'] ?? ''))));
        $algo = [32 => 'md5', 40 => 'sha1', 64 => 'sha256'][strlen($want)] ?? '';
        if ($algo === '' || (int) @filesize($file) > self::bound('hash_bytes')) { return null; }
        $got = strtolower((string) (AccountRead::hash($algo, $file) ?: ''));
        return $got === '' ? null : hash_equals($want, $got);
    }

    /** Has this finding been quarantined, so far as its row says? */
    private static function everQuarantined(array $row): bool
    {
        $s = (string) ($row['status'] ?? '');
        if ($s === 'restored') { return false; }
        return in_array($s, ['quarantined', 'quarantine', 'archived'], true)
            || trim((string) ($row['quarantine_path'] ?? '')) !== '' || (int) ($row['quarantined_at'] ?? 0) > 0
            || in_array((string) ($row['action_taken'] ?? ''), ['quarantine', 'expired', 'pruned'], true);
    }

    /**
     * The quarantined copies that belong to this finding.
     *
     * The name is not enough: ids restart after a reinstall, and the kept
     * quarantine then holds another customer's index.php_1.quarantine. A copy
     * is this finding's if it is at the recorded path or its bytes match the
     * stored hash. Same name and neither: 'unsure' -- unless the finding was
     * never quarantined and the hash says otherwise, when it is nothing to do
     * with it.
     *
     * 'deletable' is narrower: at the recorded path, or matching the hash under
     * the same dated directory elsewhere. A set-aside copy never is.
     *
     * @return array{files:string[],deletable:string[],unsure:string[],complete:bool}
     *         complete=false means a directory could not be read, so "none" is
     *         not an answer
     */
    public static function copiesOf(array $row): array
    {
        $name = self::nameFor($row);
        $day  = self::recordedDay($row);
        $cand = [];
        $rec  = '';
        $p    = trim((string) ($row['quarantine_path'] ?? ''));
        if ($p !== '' && self::isOurs($p)) {
            $rec = self::norm((string) realpath(dirname($p))) . '/' . basename($p);
            $cand[$rec] = true;
        }
        $dirs = self::dirs();
        $complete = $dirs['complete'];
        foreach ($dirs['dirs'] as [$root, $dir]) {
            $at = $root . ($dir === '' ? '' : '/' . $dir);
            if (self::isOurs($at . '/' . $name)) { $cand[$at . '/' . $name] = true; }
            if ($day === '' || $dir !== $day) { continue; }
            $h = @opendir($at);
            if ($h === false) { $complete = false; continue; }
            while (($e = readdir($h)) !== false) {
                if ($e !== $name && substr($e, -11) === '.quarantine' && self::isNameOf($row, $e)
                    && self::isOurs($at . '/' . $e)) { $cand[$at . '/' . $e] = true; }
            }
            closedir($h);
        }
        $out  = ['files' => [], 'deletable' => [], 'unsure' => [], 'complete' => $complete];
        $ever = self::everQuarantined($row);
        foreach (array_keys($cand) as $c) {
            $c = (string) $c;
            $own = basename($c) === $name;
            $there = $day !== '' && basename(dirname($c)) === $day;
            $says = $c === $rec ? true : self::hashSays($row, $c);
            if ($says === true) {
                $out['files'][] = $c;
                if ($own && ($c === $rec || $there)) { $out['deletable'][] = $c; }
            } elseif ($says === null || $ever || $there) {
                $out['unsure'][] = $c;
            }
        }
        return $out;
    }

    /** Must this finding be left open, on account of a copy that is or may be held? */
    public static function mayBeHeld(array $row): bool
    {
        $c = self::copiesOf($row);
        if ($c['files'] || !$c['complete']) { return true; }
        if ($c['unsure'] && trim((string) ($row['quarantine_path'] ?? '')) !== '') { return true; }
        return self::everQuarantined($row) && ($c['unsure'] || self::unaccounted($row) !== '');
    }

    /**
     * Why "no copy was found" does not mean there is none, or ''.
     *
     * The directory the row names must be provably the one ServerScrub wrote
     * to: mounted, and carrying its marker. A row with no path could be in any
     * of them.
     */
    public static function unaccounted(array $row): string
    {
        if (!self::everQuarantined($row)) { return ''; }
        $h = self::health();
        if (!$h['ok']) { return $h['reason']; }
        if (!self::dirs()['complete']) { return 'a quarantine directory could not be read'; }
        return self::unverified($row, self::markedRoots());
    }

    /** Every directory carrying a marker => why it cannot be relied on, or ''. @return array<string,string> */
    private static function markedRoots(): array
    {
        $out = [];
        foreach (array_keys(self::markers()) as $r) { $out[(string) $r] = self::markerProblem((string) $r, false); }
        return $out;
    }

    /** @param array<string,string> $roots from markedRoots() */
    private static function unverified(array $row, array $roots): string
    {
        $p = trim((string) ($row['quarantine_path'] ?? ''));
        if ($p !== '') {
            // Through any symlink above it, whether or not it is still there.
            $head = dirname($p);
            $tail = '';
            while (($real = @realpath($head)) === false && dirname($head) !== $head) {
                $tail = '/' . basename($head) . $tail;
                $head = dirname($head);
            }
            $at   = rtrim(self::norm((string) $real), '/') . $tail . '/';
            $mine = [];
            foreach ($roots as $r => $why) {
                if (strpos($at, $r . '/') === 0) { $mine[$r] = $why; }
            }
            if (!$mine) { return self::norm(dirname($p)) . ' is not a directory ServerScrub can check'; }
            $roots = $mine;
        }
        foreach ($roots as $why) { if ($why !== '') { return $why; } }
        return '';
    }

    /**
     * The quarantine directories and their immediate subdirectories.
     *
     * @return array{dirs:array<int,array{0:string,1:string}>,complete:bool}
     */
    private static function dirs(): array
    {
        if (self::$lockDepth > 0 && isset(self::$memo['dirs'])) { return self::$memo['dirs']; }
        $out = [];
        $complete = true;
        foreach (self::roots() as $root) {
            $out[] = [$root, ''];
            $h = @opendir($root);
            if ($h === false) { $complete = false; continue; }
            $subs = [];
            while (($e = readdir($h)) !== false) {
                if ($e === '.' || $e === '..') { continue; }
                $p = $root . '/' . $e;
                if (is_link($p) || !is_dir($p)) { continue; }
                if (count($out) + count($subs) >= self::bound('dirs')) { $complete = false; break; }
                $subs[] = $e;
            }
            closedir($h);
            sort($subs, SORT_STRING);
            foreach ($subs as $s) { $out[] = [$root, $s]; }
        }
        $r = ['dirs' => $out, 'complete' => $complete];
        if (self::$lockDepth > 0) { self::$memo['dirs'] = $r; }
        return $r;
    }

    /** @return array{names:string[],complete:bool,capped:bool} */
    private static function filesIn(string $path, int $max): array
    {
        $h = @opendir($path);
        if ($h === false) { return ['names' => [], 'complete' => false, 'capped' => false]; }
        $names = [];
        $complete = true;
        while (($e = readdir($h)) !== false) {
            if ($e === '.' || $e === '..' || $e === self::MARKER) { continue; }
            if (is_dir($path . '/' . $e) && !is_link($path . '/' . $e)) { continue; }
            if (count($names) >= $max) { $complete = false; break; }
            $names[] = $e;
        }
        closedir($h);
        return ['names' => $names, 'complete' => $complete, 'capped' => !$complete];
    }

    // ── Is the directory really there? ───────────────────────────────────────

    /**
     * An unmounted volume must not look like "every file has gone".
     *
     * A marker file is left in the active directory, and its id remembered. A
     * directory that should carry it and does not is treated as absent.
     * storagePath() re-creates a missing directory, so "it exists" says nothing.
     *
     * @return array{ok:bool,reason:string}
     */
    public static function health(): array
    {
        $dir = Database::storagePath('quarantine');
        clearstatcache(true, $dir);
        $real = @realpath($dir);
        if ($real === false || !is_dir($real)) {
            return ['ok' => false, 'reason' => 'the quarantine directory ' . $dir . ' does not exist'];
        }
        $h = @opendir($real);
        if ($h === false) {
            return ['ok' => false, 'reason' => 'the quarantine directory ' . $dir . ' cannot be read'];
        }
        closedir($h);

        $why = self::markerProblem(self::norm($real), true);
        return ['ok' => $why === '', 'reason' => $why];
    }

    /** Marker ids by directory. @return array<string,array{id:string,seen:int}> */
    private static function markers(): array
    {
        $l = json_decode((string) Database::setting('quarantine_dir_id', ''), true);
        $out = [];
        foreach (is_array($l) ? $l : [] as $dir => $m) {
            if (is_array($m) && !empty($m['id'])) {
                $out[(string) $dir] = ['id' => (string) $m['id'], 'seen' => (int) ($m['seen'] ?? 0)];
            }
        }
        return $out;
    }

    private static function saveMarkers(array $m): void
    {
        Database::setSetting('quarantine_dir_id',
            (string) json_encode(array_slice($m, -60, null, true), JSON_UNESCAPED_SLASHES));
    }

    /**
     * Why this directory is not provably the one we have been using, or ''.
     *
     * Files in it are not proof: something quarantined while the volume was
     * unmounted lands in the empty mount point. Without the marker it takes a
     * file that was recorded before the marker was last seen.
     */
    private static function markerProblem(string $real, bool $active): string
    {
        clearstatcache();
        if (!is_dir($real)) { return 'the quarantine directory ' . $real . ' does not exist'; }
        $all  = self::markers();
        $want = $all[$real] ?? null;
        $file = $real . '/' . self::MARKER;
        $have = is_file($file) && !is_link($file) ? trim((string) @file_get_contents($file)) : '';
        $now  = self::now();
        if ($want !== null && $have !== '' && $have === $want['id']) {
            // Not moved on while the clock is doubted: 'seen' is evidence.
            if (($now - $want['seen'] > 600 || $now < $want['seen']) && self::clockProblem(false) === '') {
                $all[$real]['seen'] = $now;
                self::saveMarkers($all);
            }
            return '';
        }
        $holds = self::holdsAnything($real);
        if ($want !== null) {
            if (!$holds) {
                return 'the quarantine directory ' . $real . ' is empty and its marker is missing'
                     . ' — is its volume mounted?';
            }
            if (!self::holdsOlderThan($real, $want['seen'])) {
                return 'the quarantine directory ' . $real . ' has lost its marker, and files recorded'
                     . ' before that are not in it — is its volume mounted?';
            }
        } elseif (!$holds) {
            if (!$active) { return 'the quarantine directory ' . $real . ' is empty'; }
            $expect = Database::fetchOne(
                "SELECT COUNT(*) AS c FROM threats WHERE status IN ('quarantined','quarantine')");
            if ((int) ($expect['c'] ?? 0) > 0) {
                return 'the quarantine directory ' . $real . ' is empty and findings say it should not be'
                     . ' — is its volume mounted?';
            }
        }
        $id = $want !== null ? $want['id']
            : (preg_match('/^[0-9a-f]{32}$/D', $have) ? $have : bin2hex(random_bytes(16)));
        if (@file_put_contents($file, $id . "\n") === false) {
            return 'the quarantine directory ' . $real . ' is not writable';
        }
        @chmod($file, 0600);
        unset($all[$real]);
        $all[$real] = ['id' => $id, 'seen' => $now];
        self::saveMarkers($all);
        return '';
    }

    /**
     * A file recorded as quarantined here by $seen is here, or no finding
     * anywhere is missing its file.
     *
     * "None was recorded by then" proves nothing: a file quarantined after the
     * marker was last seen, and before the unmount, is on the volume.
     */
    private static function holdsOlderThan(string $real, int $seen): bool
    {
        $rows = Database::fetchAll("SELECT quarantine_path AS p, quarantine_state AS s, quarantined_at AS at
            FROM threats WHERE status IN ('quarantined','quarantine','archived')
                OR (COALESCE(quarantine_path, '') <> '' AND status NOT IN ('deleted','restored'))
            ORDER BY id LIMIT 1001");
        $missing = count($rows) > 1000;
        foreach ($rows as $r) {
            $p = (string) $r['p'];
            if (!self::isOurs($p)) { $missing = true; continue; }
            if ($r['s'] === 'known' && (int) $r['at'] > 0 && (int) $r['at'] <= $seen
                && strpos(self::norm((string) realpath(dirname($p))) . '/', $real . '/') === 0) { return true; }
        }
        return !$missing;
    }

    /** Files left where older versions, or an earlier setting, put them: mark it, so its absence is noticed. */
    private static function markOthers(): void
    {
        foreach (array_slice(self::roots(), 1) as $r) {
            if (!isset(self::markers()[$r]) && self::holdsAnything($r)) { self::markerProblem($r, false); }
        }
    }

    /** Everything has been moved out of $dir, so nothing is expected there again. */
    public static function forgetDir(string $dir): void
    {
        $real = @realpath($dir);
        if ($real === false) { return; }
        $real = self::norm($real);
        $all  = self::markers();
        $file = $real . '/' . self::MARKER;
        if (isset($all[$real]) && is_file($file) && !is_link($file)
            && trim((string) @file_get_contents($file)) === $all[$real]['id'] && !self::holdsAnything($real)) {
            unset($all[$real]);
            self::saveMarkers($all);
            @unlink($file);
        }
    }

    private static function holdsAnything(string $root): bool
    {
        foreach (array_merge([$root], @glob($root . '/????-??-??', GLOB_ONLYDIR | GLOB_NOSORT) ?: []) as $d) {
            $h = @opendir($d);
            if ($h === false) { continue; }
            while (($e = readdir($h)) !== false) {
                if (substr($e, -11) === '.quarantine') { closedir($h); return true; }
            }
            closedir($h);
        }
        return false;
    }

    // ── One at a time ────────────────────────────────────────────────────────

    /** False when another process is sweeping, pruning or moving. */
    public static function lock(): bool
    {
        if (self::$lockDepth > 0) { self::$lockDepth++; return true; }
        $fh = @fopen(dirname(SG_DB) . '/quarantine.lock', 'c');
        if ($fh === false) { return false; }
        if (!flock($fh, LOCK_EX | LOCK_NB)) { fclose($fh); return false; }
        self::$lockFh = $fh;
        self::$lockDepth = 1;
        self::$memo = [];
        return true;
    }

    public static function unlock(): void
    {
        if (self::$lockDepth <= 0) { return; }
        if (--self::$lockDepth === 0 && self::$lockFh !== null) {
            flock(self::$lockFh, LOCK_UN);
            fclose(self::$lockFh);
            self::$lockFh = null;
            self::$memo = [];
        }
    }

    /** Run $work inside one transaction, or throw with nothing changed. */
    private static function tx(callable $work): void
    {
        $db = Database::get();
        $db->exec('BEGIN IMMEDIATE');
        try {
            $work();
            $db->exec('COMMIT');
        } catch (Throwable $e) {
            try { $db->exec('ROLLBACK'); } catch (Throwable $ignored) { }
            throw $e;
        }
    }

    // ── The sweep ────────────────────────────────────────────────────────────

    /** @return array<string,mixed> */
    public static function sweep(): array
    {
        $out = self::emptyResult();
        if (!self::lock()) {
            $out['error'] = 'another quarantine clean-up or move is running';
            return $out;
        }
        try {
            $h = self::health();
            if (!$h['ok']) {
                $out['error'] = $h['reason'];
                Logger::warn('Quarantine sweep: ' . $h['reason'] . '. Nothing was deleted or retired.');
            } elseif (($why = self::clockProblem(true)) !== '') {
                $out['error'] = $why;
                Logger::warn('Quarantine sweep: ' . $why . '.');
            } else {
                self::markOthers();
                self::redateHeld();
                $out['reconcile'] = self::reconcile();
                $out = self::deleteDue(null, $out);
                $out = self::retire($out);
                $out['dirs_removed'] = self::removeEmptyDirs();
            }
        } catch (Throwable $e) {
            // Locked, read-only, or worse. Whatever was not finished is still
            // on disk and still says quarantined.
            $out['error'] = 'stopped: ' . $e->getMessage();
            @error_log('ServerScrub: quarantine sweep ' . $out['error']);
        }
        try {
            Database::setSetting('quarantine_last_sweep', (string) json_encode([
                'at' => self::now(), 'deleted' => $out['expired'], 'left' => $out['left'],
                'stopped' => $out['stopped'], 'error' => $out['error'],
                'failed' => $out['failed']]));
            if ($out['deleted_paths']) {
                $p = $out['deleted_paths'];
                Logger::warn('Quarantine sweep: ' . count($p) . ' quarantined file(s) DELETED for good at their deadline: '
                    . implode(', ', array_slice($p, 0, 50)) . (count($p) > 50 ? ', and ' . (count($p) - 50) . ' more' : ''));
            }
            if ($out['records_retired'] > 0) {
                Logger::warn('Quarantine sweep: ' . $out['records_retired'] . ' dealt-with finding(s) older than '
                    . self::findingDays() . ' days removed from the list (threat_retention_days)');
            }
            if ($out['expired'] > 0 || $out['records_retired'] > 0 || $out['failed'] > 0) {
                Logger::info('Quarantine sweep: ' . $out['expired'] . ' deleted at their deadline, '
                    . $out['failed'] . ' could not be deleted, ' . $out['records_retired']
                    . ' resolved record(s) retired'
                    . ($out['stopped'] !== '' ? '; stopped at its ' . $out['stopped'] . ' limit with '
                        . $out['left'] . ' left' : ''));
            }
        } catch (Throwable $e) {
            if ($out['error'] === '') { $out['error'] = 'stopped: ' . $e->getMessage(); }
        } finally {
            self::recount();
            self::unlock();
        }
        return $out;
    }

    /** After a clean-up the panel must not show the numbers from before it. */
    private static function recount(): void
    {
        try { self::$memo = []; self::totals(true); } catch (Throwable $e) { self::forgetTotals(); }
    }

    /** The next page load counts again. Cheaper than counting after each deletion. */
    public static function forgetTotals(): void
    {
        try { Database::setSetting('quarantine_totals', ''); } catch (Throwable $e) { }
    }

    /**
     * Delete by age on an operator's word: `quarantine prune N`.
     *
     * Recorded quarantine time only. With no number it is the sweep's own rule.
     *
     * @return array<string,mixed>
     */
    public static function prune(?int $days): array
    {
        $out = self::emptyResult();
        if ($days !== null && $days <= 0) { return $out; }
        if (!self::lock()) {
            $out['error'] = 'another quarantine clean-up or move is running';
            return $out;
        }
        try {
            $h = self::health();
            if (!$h['ok']) { $out['error'] = $h['reason']; return $out; }
            $why = self::clockProblem(false);
            if ($why !== '') { $out['error'] = $why; return $out; }
            $out['reconcile'] = self::reconcile();
            $out = self::deleteDue($days, $out);
            return $out;
        } catch (Throwable $e) {
            $out['error'] = 'stopped: ' . $e->getMessage();
            return $out;
        } finally {
            self::recount();
            self::unlock();
        }
    }

    private static function emptyResult(): array
    {
        return ['expired' => 0, 'expired_bytes' => 0, 'failed' => 0, 'missing' => 0,
                'kept_unknown' => 0, 'refused' => 0, 'records_retired' => 0, 'dirs_removed' => 0,
                'left' => 0, 'stopped' => '', 'error' => '', 'retention_invalid' => false,
                'reconcile' => null, 'deleted_paths' => [],
                // Kept for callers of the old shape. Nothing goes by age any more.
                'aged_out' => 0, 'aged_bytes' => 0, 'legacy_removed' => 0, 'reconciled' => 0,
                'kept' => 0];
    }

    /** @param array<string,mixed> $out */
    private static function deleteDue(?int $days, array $out): array
    {
        $now = self::now();
        if ($days === null) {
            $r = self::retention();
            if (!$r['valid']) {
                $out['retention_invalid'] = true;
                Logger::warn('Quarantine: quarantine_retention_days is "' . mb_substr($r['raw'], 0, 40)
                    . '", which is not a whole number from 0 to ' . self::MAX_DAYS
                    . '. Nothing is deleted automatically until it is corrected.');
                return $out;
            }
            if ($r['days'] === 0) { return $out; }
        }

        $due = "status='quarantined' AND quarantine_state='known'
                AND quarantined_at IS NOT NULL AND quarantined_at > 0
                AND quarantined_at <= CAST(? AS INTEGER)
                AND quarantined_at >= CAST(COALESCE(detected_at, 0) AS INTEGER)
                AND restore_refused IS NULL AND ";
        // Somebody wants these back and could not have them. They stay until
        // they are restored, or deleted one by one.
        $out['refused'] = (int) (Database::fetchOne(
            "SELECT COUNT(*) AS c FROM threats WHERE status='quarantined' AND restore_refused IS NOT NULL")['c'] ?? 0);
        $args = [$now];
        if ($days === null) {
            $due .= 'quarantine_expires_at IS NOT NULL AND quarantine_expires_at > quarantined_at
                     AND quarantine_expires_at <= CAST(? AS INTEGER)';
            $args[] = $now;
        } else {
            $due .= 'quarantined_at <= CAST(? AS INTEGER)';
            $args[] = $now - ($days * 86400);
        }

        $start  = microtime(true);
        $cursor = $days === null ? (int) Database::setting('quarantine_sweep_cursor', '0') : 0;
        $seen   = 0;
        $ended  = false;
        $names  = self::namesHeld(Database::fetchAll(
            "SELECT id FROM threats WHERE $due AND id > ? ORDER BY id LIMIT " . self::bound('rows'),
            array_merge($args, [$cursor])));
        if ($names === null) {
            $out['error'] = 'the quarantine directories could not be listed completely, so nothing was deleted';
            Logger::warn('Quarantine: ' . $out['error'] . '.');
            return $out;
        }
        while (true) {
            if ($seen >= self::bound('rows')) { $out['stopped'] = 'row'; break; }
            if (microtime(true) - $start >= self::bound('secs')) { $out['stopped'] = 'time'; break; }
            $want = min(self::bound('page'), self::bound('rows') - $seen);
            $rows = Database::fetchAll(
                "SELECT id, file_path, quarantine_path, quarantined_at, quarantine_note, hash, quarantine_hash, status, detail, threat_name
                   FROM threats WHERE $due AND id > ? ORDER BY id LIMIT " . $want,
                array_merge($args, [$cursor]));
            if (!$rows) { $ended = true; break; }
            $seen += count($rows);

            // Intent first, in the database. If it cannot be written, nothing
            // is unlinked. If we die after the unlink, the intent is how the
            // next run knows the file went by our hand and not by accident.
            $todo = [];
            $gone = [];
            $many = [];
            $own  = [];
            $spare = [];
            foreach ($rows as $row) {
                // An archive or a report-only finding is never deleted on a
                // deadline, whatever an older version recorded for it.
                if ($days === null && self::neverDue((string) ($row['threat_name'] ?? ''), (string) ($row['file_path'] ?? '')) !== '') {
                    $spare[] = (int) $row['id'];
                    continue;
                }
                // Closing this finding for one copy would lose track of the other.
                $mine = array_filter($names[(int) $row['id']] ?? [], function ($n) use ($row) {
                    return self::isNameOf($row, $n);
                });
                if (count($mine) > 1) { $many[(int) $row['id']] = 'more than one copy is held for this finding'; continue; }
                $f = self::locateForDeletion($row);
                if ($f !== null) {
                    // An official file, or the only copy of one a live WordPress
                    // lacks, has no deadline: ms-functions.php of a running site
                    // was deleted here after five days.
                    $say = microtime(true) - $start < self::bound('secs') ? GenuineQuarantine::keep($row, $f) : '';
                    if ($say === null) { $todo[(int) $row['id']] = $f; }
                    elseif ($say !== '') { $own[(int) $row['id']] = [$say, $row]; }
                    continue;
                }
                if (($row['quarantine_note'] ?? '') === 'deleting') {
                    $c = self::copiesOf($row);
                    if ($c['complete'] && !$c['files'] && !$c['unsure'] && self::unaccounted($row) === '') {
                        $gone[] = (int) $row['id'];
                        continue;
                    }
                }
                // A copy has its name, but nothing shows it is this finding's.
                if ($mine) {
                    $many[(int) $row['id']] = 'not at its recorded path, and the copy with its name does not match it';
                    continue;
                }
                $out['missing']++;
            }
            self::tx(function () use (&$todo, $due, $args, $gone, $many, $own, $spare, $now, &$out) {
                foreach ($spare as $id) {
                    Database::query('UPDATE threats SET quarantine_expires_at=NULL WHERE id=?', [$id]);
                }
                foreach ($own as $id => [$say]) {
                    Database::query('UPDATE threats SET quarantine_expires_at=NULL, quarantine_note=NULL, detail=? WHERE id=?', [$say, $id]);
                }
                foreach ($many as $id => $note) {
                    $out['kept_unknown'] += Database::query(
                        "UPDATE threats SET quarantine_state='unknown', quarantine_note=? WHERE id=? AND $due",
                        array_merge([$note, $id], $args))->rowCount();
                }
                foreach (array_keys($todo) as $id) {
                    $n = Database::query(
                        "UPDATE threats SET quarantine_note='deleting' WHERE id=? AND $due",
                        array_merge([$id], $args))->rowCount();
                    if ($n !== 1) { unset($todo[$id]); }
                }
                foreach ($gone as $id) {
                    $out['expired'] += Database::query(
                        "UPDATE threats SET status='deleted', action_taken='expired', resolved_at=?,
                                quarantine_note=NULL
                          WHERE id=? AND status='quarantined'", [$now, $id])->rowCount();
                }
            });

            GenuineQuarantine::alert(array_map(function ($o) { return $o[1]['file_path']; }, array_filter($own, function ($o) {
                return (string) ($o[1]['detail'] ?? '') !== $o[0];
            })));

            $done = [];
            $bad  = [];
            foreach ($todo as $id => $f) {
                if (microtime(true) - $start >= self::bound('secs')) { $out['stopped'] = 'time'; break; }
                $size = (int) @filesize($f);
                $err  = self::unlinkOurs($f);
                if ($err === '') { $done[] = $id; $out['expired_bytes'] += $size; $out['deleted_paths'][] = $f; }
                else             { $bad[$id] = $err; }
            }
            self::tx(function () use ($done, $bad, $now, $days, &$out) {
                foreach ($done as $id) {
                    $out['expired'] += Database::query(
                        "UPDATE threats SET status='deleted', action_taken=?, resolved_at=?,
                                quarantine_note=NULL
                          WHERE id=? AND status='quarantined'",
                        [$days === null ? 'expired' : 'pruned', $now, $id])->rowCount();
                }
                foreach ($bad as $id => $err) {
                    Database::query("UPDATE threats SET quarantine_note=? WHERE id=?",
                        [mb_substr('could not delete: ' . $err, 0, 200), $id]);
                    $out['failed']++;
                }
            });
            foreach ($bad as $id => $err) {
                Logger::error("Quarantine: could not delete the copy of threat {$id}: {$err}");
            }
            if ($out['stopped'] !== '') { break; }
            $cursor = (int) $rows[count($rows) - 1]['id'];
        }
        if ($days === null) {
            Database::setSetting('quarantine_sweep_cursor', $ended ? '0' : (string) $cursor);
        }
        if ($out['stopped'] !== '') {
            $c = Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE $due", $args);
            $out['left'] = (int) ($c['c'] ?? 0);
        }
        $out['kept'] = (int) (Database::fetchOne(
            "SELECT COUNT(*) AS c FROM threats WHERE status='quarantined'")['c'] ?? 0);
        return $out;
    }

    /**
     * Every name held for these findings, set-aside copies included.
     *
     * @param array<int,array<string,mixed>> $rows
     * @return array<int,string[]>|null null when a directory could not be read to its end
     */
    private static function namesHeld(array $rows): ?array
    {
        $want = [];
        foreach ($rows as $r) { $want[(int) $r['id']] = []; }
        if (!$want) { return []; }
        $d = self::dirs();
        if (!$d['complete']) { return null; }
        $left = self::bound('entries');
        foreach ($d['dirs'] as [$root, $dir]) {
            $h = @opendir($root . ($dir === '' ? '' : '/' . $dir));
            if ($h === false) { return null; }
            while (($e = readdir($h)) !== false) {
                if (--$left < 0) { closedir($h); return null; }
                $id = self::idFromName($e);
                if (isset($want[$id])) { $want[$id][] = $e; }
            }
            closedir($h);
        }
        return $want;
    }

    /** Delete one file on an operator's instruction. '' on success. */
    public static function remove(string $f): string
    {
        return self::unlinkOurs($f);
    }

    /** '' on success, otherwise why not. The last check before a file goes. */
    private static function unlinkOurs(string $f): string
    {
        if (!self::isOurs($f)) {
            return 'it is not a regular file inside a quarantine directory';
        }
        $ok = self::$unlinker !== null ? (bool) (self::$unlinker)($f) : @unlink($f);
        clearstatcache(true, $f);
        if (!$ok || file_exists($f)) {
            $e = error_get_last();
            return 'the filesystem refused (' . ($e['message'] ?? 'no detail') . ')';
        }
        return '';
    }

    /**
     * Retire findings that have been dealt with, never one whose file we hold.
     *
     * A row still saying 'quarantined' is not retired at all, whatever its age:
     * its file may be on a volume that is not mounted today.
     *
     * @param array<string,mixed> $out
     */
    private static function retire(array $out): array
    {
        if ((string) Database::setting('quarantine_reconciled_once', '') !== '1') { return $out; }
        $held = self::heldIds();
        if (!$held['complete']) {
            Logger::warn('Quarantine: the directories could not be listed completely, '
                       . 'so no finding was retired this time.');
            return $out;
        }
        $keep = self::findingDays();
        $cut  = self::now() - ($keep * 86400);
        $last = 0;
        $marked = self::markedRoots();
        $start = microtime(true);
        for ($n = 0; $n < self::bound('rows');) {
            if (microtime(true) - $start >= self::bound('secs')) { break; }
            $rows = Database::fetchAll(
                "SELECT id, status, action_taken, quarantine_path, quarantined_at, quarantine_state FROM threats
                  WHERE status NOT IN ('active','quarantined','quarantine')
                    AND COALESCE(NULLIF(resolved_at, 0), detected_at) < CAST(? AS INTEGER)
                    AND id > ? ORDER BY id LIMIT " . self::bound('page'), [$cut, $last]);
            if (!$rows) { break; }
            $n += count($rows);
            $last = (int) $rows[count($rows) - 1]['id'];
            $ids = [];
            foreach ($rows as $r) {
                if (isset($held['ids'][(int) $r['id']])) { continue; }
                $p = trim((string) ($r['quarantine_path'] ?? ''));
                if ($p !== '' && (file_exists($p) || is_link($p))) { continue; }
                // Closed by this code, its file is known to have gone. Otherwise
                // "not found" counts only where the directory can be checked.
                if (!($r['status'] === 'deleted' && $r['quarantine_state'] === 'known')
                    && self::everQuarantined($r) && self::unverified($r, $marked) !== '') { continue; }
                $ids[] = (int) $r['id'];
            }
            if (!$ids) { continue; }
            $out['records_retired'] += Database::query(
                "DELETE FROM threats WHERE status NOT IN ('active','quarantined','quarantine')
                    AND id IN (" . implode(',', array_fill(0, count($ids), '?')) . ')', $ids)->rowCount();
        }
        return $out;
    }

    /**
     * Days a dealt-with finding stays listed (threat_retention_days). It was 7,
     * set nowhere in the panel: 5,038 findings of an incident a week earlier
     * left the list in one night. 365 by default now.
     */
    public static function findingDays(): int
    {
        $raw = trim((string) (Database::setting('threat_retention_days', '365') ?? '365'));
        return preg_match('/^\d{1,4}$/D', $raw) ? max(1, min(3650, (int) $raw)) : 365;
    }

    /** @return array{ids:array<int,bool>,complete:bool} */
    private static function heldIds(): array
    {
        $d = self::dirs();
        $complete = $d['complete'];
        $ids = [];
        $left = self::bound('files');
        foreach ($d['dirs'] as [$root, $dir]) {
            $f = self::filesIn($root . ($dir === '' ? '' : '/' . $dir), $left);
            if (!$f['complete']) { $complete = false; }
            $left -= count($f['names']);
            foreach ($f['names'] as $n) {
                $id = self::idFromName($n);
                if ($id > 0) { $ids[$id] = true; }
            }
            if ($left <= 0) { $complete = false; break; }
        }
        return ['ids' => $ids, 'complete' => $complete];
    }

    private static function removeEmptyDirs(): int
    {
        $n = 0;
        $today = date('Y-m-d');
        foreach (self::dirs()['dirs'] as [$root, $dir]) {
            if ($n >= self::bound('rmdir')) { break; }
            if (!self::isDated($dir) || $dir === $today) { continue; }
            if (@rmdir($root . '/' . $dir)) { $n++; }        // fails unless empty
        }
        return $n;
    }

    // ── Files quarantined before any of this was recorded ────────────────────

    /**
     * Date what can be dated, and say "unknown" about the rest.
     *
     * Driven by the files on disk, not by the rows: a row whose file cannot be
     * found today is left alone and looked at again next time. Deletes nothing.
     * Each row is decided once (quarantine_state stops being NULL), so running
     * it twice, or stopping it halfway, gives the same result.
     *
     * @return array<string,mixed>
     */
    public static function reconcile(): array
    {
        $out = ['known' => 0, 'unknown' => 0, 'returned' => 0, 'mismatch' => 0,
                'complete' => false, 'stopped' => ''];
        if (!self::lock()) { $out['stopped'] = 'busy'; return $out; }
        try {
            $h = self::health();
            if (!$h['ok']) { $out['stopped'] = $h['reason']; return $out; }
            $why = self::clockProblem(false);
            if ($why !== '') { $out['stopped'] = $why; return $out; }
            return self::reconcileLocked($out);
        } finally {
            self::unlock();
        }
    }

    private static function reconcileLocked(array $out): array
    {
        $d     = self::dirs();
        $pos   = (string) Database::setting('quarantine_reconcile_pos', '');
        $start = microtime(true);
        $files = self::bound('files');
        $hash  = ['files' => self::bound('hash_files'), 'bytes' => self::bound('hash_bytes')];
        $lines = 0;
        $keys  = array_map(function ($x) { return $x[0] . '|' . $x[1]; }, $d['dirs']);
        // A remembered directory that has since gone: start again. Skipping to
        // a place that no longer exists would skip everything, and then call
        // the pass complete.
        if ($pos !== '' && !in_array($pos, $keys, true)) { $pos = ''; }
        if ($pos === '') {
            Database::setSetting('quarantine_reconcile_bad', '0');
            Database::setSetting('quarantine_reconcile_began', (string) self::now());
        }
        $bad = function () { Database::setSetting('quarantine_reconcile_bad', '1'); };
        if (!$d['complete']) { $bad(); }

        foreach ($d['dirs'] as [$root, $dir]) {
            $key = $root . '|' . $dir;
            if ($pos !== '') { if ($key === $pos) { $pos = ''; } continue; }
            if ($files <= 0) { $out['stopped'] = 'file'; break; }
            $f = self::filesIn($root . ($dir === '' ? '' : '/' . $dir), $files);
            if ($f['capped'] && $files < self::bound('files')) {
                // Out of budget partway through a directory: leave it for the
                // next run, which starts here with a full one.
                $out['stopped'] = 'file';
                break;
            }
            if (!$f['complete']) { $bad(); }
            $files -= count($f['names']);

            $byId = [];
            foreach ($f['names'] as $n) {
                $id = self::idFromName($n);
                if ($id > 0) { $byId[$id][] = $n; }
            }
            foreach (array_chunk(array_keys($byId), self::bound('page')) as $ids) {
                if (microtime(true) - $start >= self::bound('secs')) { $out['stopped'] = 'time'; break 2; }
                $rows = Database::fetchAll(
                    'SELECT * FROM threats WHERE quarantine_state IS NULL AND id IN ('
                    . implode(',', array_fill(0, count($ids), '?')) . ')', $ids);
                $plan = [];
                foreach ($rows as $row) {
                    if (!in_array(self::nameFor($row), $byId[(int) $row['id']], true)) { continue; }
                    $path = $root . ($dir === '' ? '' : '/' . $dir) . '/' . self::nameFor($row);
                    if (!self::isOurs($path)) {
                        Logger::warn('Quarantine: skipped ' . $path . ' (a link, or outside the directory)');
                        continue;
                    }
                    $same = count(array_filter($byId[(int) $row['id']], function ($n) use ($row) {
                        return self::isNameOf($row, $n);
                    }));
                    $x = self::decide($row, $path, $dir, $hash, $same);
                    if ($x === 'limit') { $out['stopped'] = 'hash'; break; }
                    if (is_array($x)) { $plan[] = [(int) $row['id'], (string) $row['status'], $x]; }
                }
                if ($plan) {
                    self::tx(function () use ($plan, &$out) {
                        foreach ($plan as [$id, $was, $x]) {
                            $set = $x['set'];
                            $sql = implode(', ', array_map(function ($k) { return $k . '=?'; },
                                                           array_keys($set)));
                            $n = Database::query(
                                "UPDATE threats SET $sql WHERE id=? AND quarantine_state IS NULL AND status=?",
                                array_merge(array_values($set), [$id, $was]))->rowCount();
                            $out[$x['as']] += $n;
                        }
                    });
                    foreach ($plan as [$id, $was, $x]) {
                        if ($x['as'] === 'returned' && $lines++ < self::bound('log_lines')) {
                            Logger::warn("Quarantine: threat {$id} was '{$was}' but its file is still "
                                . 'held; it is listed as quarantined again, with no deadline');
                        }
                    }
                }
                if ($out['stopped'] !== '') { break 2; }
            }
            Database::setSetting('quarantine_reconcile_pos', $key);
        }
        if ($out['stopped'] === '') {
            Database::setSetting('quarantine_reconcile_pos', '');
            if ((string) Database::setting('quarantine_reconcile_bad', '0') !== '1') {
                $out['complete'] = true;
                Database::setSetting('quarantine_reconciled_once', '1');
                Database::setSetting('quarantine_reconciled_at',
                    (string) Database::setting('quarantine_reconcile_began', '0'));
            }
        }
        if ($out['known'] + $out['unknown'] + $out['returned'] + $out['mismatch'] > 0) {
            Logger::info('Quarantine: dated ' . $out['known'] . ' file(s), ' . $out['unknown']
                . ' of unknown date, ' . $out['returned'] . ' finding(s) listed again, '
                . $out['mismatch'] . ' whose file does not match its record');
        }
        return $out;
    }

    /**
     * @param array{files:int,bytes:int} $hash what may still be hashed this run
     * @param int $same names held for this finding in this directory
     * @return array{as:string,set:array<string,mixed>}|string|null
     */
    private static function decide(array $row, string $path, string $dir, array &$hash, int $same)
    {
        $status = (string) $row['status'];
        $rec    = trim((string) ($row['quarantine_path'] ?? ''));
        // The row has a file, and it is not this one.
        if ($rec !== '' && self::norm($rec) !== $path && self::isOurs($rec)) { return null; }
        // It recorded a copy on another day. This one only has the same name.
        $recDay = $rec !== '' ? basename(dirname(self::norm($rec))) : '';
        if (self::isDated($recDay) && $recDay !== $dir) { return null; }

        if ($status === 'quarantined' || $status === 'quarantine') {
            $now   = self::now();
            $at    = (int) ($row['quarantined_at'] ?? 0);      // the monitor records it
            $grace = $at <= 0;
            $res   = (int) ($row['resolved_at'] ?? 0);
            if ($at <= 0 && $res > 0 && self::isDated($dir)
                && abs(strtotime($dir . ' 12:00:00') - strtotime(date('Y-m-d', $res) . ' 12:00:00'))
                   <= 86400 + 7200) {
                $at = $res;
            }
            $name = self::nameFor($row);
            $dirs = self::dirs();
            $held = 0;
            foreach ($dirs['dirs'] as [$r, $sub]) {
                if (self::isOurs($r . ($sub === '' ? '' : '/' . $sub) . '/' . $name)) { $held++; }
            }
            // Exactly where the row says, or the same bytes. A name and a nearby
            // date are also what the previous install's file would have.
            $tied = $rec !== '' && self::norm($rec) === $path;
            if (!$tied) {
                $size = (int) @filesize($path);
                if ($hash['files'] <= 0
                    || ($hash['bytes'] < $size && $hash['bytes'] < self::bound('hash_bytes'))) { return 'limit'; }
                $hash['files']--;
                $hash['bytes'] -= $size;
                $tied = self::hashSays($row, $path) === true;
            }
            $sole = $dirs['complete'] && $held === 1 && $same === 1;
            // A time the monitor recorded came after this version was installed,
            // and after the last complete pass, which would have dated it.
            $why  = self::badTime($at, (int) ($row['detected_at'] ?? 0), $grace ? 0
                : max((int) Database::setting('quarantine_upgrade_at', '0'),
                      (int) Database::setting('quarantine_reconciled_at', '0') - 60));
            if ($why !== '' || !$sole || !$tied || $status !== 'quarantined') {
                $set = ['quarantine_state' => 'unknown', 'quarantine_expires_at' => null,
                    'quarantine_note' => !$tied ? 'a file with this name is held but does not match the record'
                        : (!$sole ? 'more than one copy, or a directory could not be read'
                                  : ($why ?: 'no reliable quarantine time'))];
                // Recorded, it could be deleted from the panel.
                if ($tied) { $set['quarantine_path'] = $path; }
                return ['as' => 'unknown', 'set' => $set];
            }
            $exp = self::deadline($at, $rec !== '' ? (string) ($row['severity'] ?? 'low') : null,
                                  (string) ($row['threat_name'] ?? ''), (string) ($row['file_path'] ?? ''));
            if ($exp !== null && $grace) {
                // From now, not from the upgrade: if this ran late -- an
                // unmounted volume, a stopped run -- the file still gets its
                // seven days rather than going in the same sweep.
                $exp = max($exp, max($now, (int) Database::setting('quarantine_upgrade_at', '0'))
                                 + self::GRACE_DAYS * 86400);
            } elseif ($exp !== null && $exp <= $now) {
                // Already due the first time it is seen: never in the same run.
                $exp = $now + self::GRACE_DAYS * 86400;
            }
            return ['as' => 'known', 'set' => [
                'quarantine_state' => 'known', 'quarantined_at' => $at, 'quarantine_path' => $path,
                'quarantine_expires_at' => $exp, 'quarantine_note' => null]];
        }

        $expired = $status === 'deleted' && ($row['action_taken'] ?? '') === 'expired';
        if (!$expired && $status !== 'archived') { return null; }
        $want = strtolower(trim((string) ($row['hash'] ?? '')));
        if ($want === '' && self::norm($rec) !== $path) {
            // No hash, and the row recorded no file: a name is not a claim.
            return ['as' => 'mismatch', 'set' => [
                'quarantine_state' => 'unknown',
                'quarantine_note' => 'a file with this name is held but nothing ties it to the record']];
        }
        if ($want !== '') {
            $algo = [32 => 'md5', 40 => 'sha1', 64 => 'sha256'][strlen($want)] ?? '';
            $size = (int) @filesize($path);
            $got  = '';
            if ($algo !== '') {
                if ($hash['files'] <= 0 || ($hash['bytes'] < $size && $hash['bytes'] < self::bound('hash_bytes'))) {
                    return 'limit';
                }
                $hash['files']--;
                $hash['bytes'] -= $size;
                $got = strtolower((string) (AccountRead::hash($algo, $path) ?: ''));
            }
            if ($got === '' || !hash_equals($want, $got)) {
                return ['as' => 'mismatch', 'set' => [
                    'quarantine_state' => 'unknown',
                    'quarantine_note' => 'a file with this name is held but does not match the record']];
            }
        }
        return ['as' => 'returned', 'set' => [
            'status' => 'quarantined', 'action_taken' => 'quarantine',
            'quarantine_state' => 'unknown', 'quarantined_at' => null, 'quarantine_path' => $path,
            'quarantine_expires_at' => null, 'quarantine_note' => 'was ' . $status . ' while still held']];
    }

    // ── What the operator sees ───────────────────────────────────────────────

    /**
     * Files and bytes held, by whether they have a deadline. Counted at most
     * once a day: it reads every entry, and the panel used to do that per load.
     */
    public static function totals(bool $fresh): array
    {
        $dir = self::norm(Database::storagePath('quarantine'));
        $c = json_decode((string) Database::setting('quarantine_totals', ''), true);
        if (!$fresh && is_array($c) && ($c['dir'] ?? '') === $dir
            && self::now() - (int) ($c['at'] ?? 0) < 86400 - 3600
            && self::now() >= (int) ($c['at'] ?? 0)) {
            return $c;
        }
        $t = ['dir' => $dir, 'at' => self::now(), 'partial' => false,
              'active' => ['files' => 0, 'bytes' => 0], 'legacy' => [],
              'deadline' => ['files' => 0, 'bytes' => 0],
              'no_deadline' => ['files' => 0, 'bytes' => 0],
              'unknown' => ['files' => 0, 'bytes' => 0], 'reasons' => []];
        $d = self::dirs();
        $t['partial'] = !$d['complete'];
        $left  = self::bound('files');
        $start = microtime(true);
        $roots = self::roots();
        foreach (array_slice($roots, 1) as $r) { $t['legacy'][$r] = ['files' => 0, 'bytes' => 0]; }
        foreach ($d['dirs'] as [$root, $sub]) {
            if ($left <= 0 || microtime(true) - $start >= self::bound('secs')) { $t['partial'] = true; break; }
            $path = $root . ($sub === '' ? '' : '/' . $sub);
            $f = self::filesIn($path, $left);
            if (!$f['complete']) { $t['partial'] = true; }
            $left -= count($f['names']);
            $isActive = $root === ($roots[0] ?? '');
            foreach (array_chunk($f['names'], self::bound('page')) as $names) {
                $ids = array_values(array_unique(array_filter(array_map([self::class, 'idFromName'], $names))));
                $rows = [];
                if ($ids) {
                    foreach (Database::fetchAll('SELECT id, file_path, status, quarantine_state, detected_at,
                            quarantined_at, quarantine_expires_at, quarantine_path, quarantine_note
                            FROM threats WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')',
                            $ids) as $r) { $rows[(int) $r['id']] = $r; }
                }
                foreach ($names as $n) {
                    $ours = substr($n, -11) === '.quarantine';
                    if (!$isActive && !$ours) { continue; }
                    $b = (int) @filesize($path . '/' . $n);
                    if ($isActive) { $t['active']['files']++; $t['active']['bytes'] += $b; }
                    else { $t['legacy'][$root]['files']++; $t['legacy'][$root]['bytes'] += $b; }
                    $why = '';
                    $row = $rows[self::idFromName($n)] ?? null;
                    $k = 'unknown';
                    if (!$ours) { $why = 'not a quarantined file'; }
                    elseif ($row !== null && self::nameFor($row) !== $n && self::isNameOf($row, $n)) {
                        $why = 'an earlier copy of a finding quarantined again';
                    }
                    elseif ($row === null || self::nameFor($row) !== $n) { $why = 'no finding refers to it'; }
                    elseif ($row['status'] !== 'quarantined') { $why = 'its finding says ' . $row['status']; }
                    elseif ($row['quarantine_state'] !== 'known') {
                        $why = (string) ($row['quarantine_note'] ?? '') ?: 'not examined yet';
                    } elseif (($bad = self::badTime((int) ($row['quarantined_at'] ?? 0),
                                                    (int) ($row['detected_at'] ?? 0))) !== '') {
                        $why = $bad;
                    } elseif ((int) ($row['quarantine_expires_at'] ?? 0) > 0
                              && (int) $row['quarantine_expires_at'] <= (int) $row['quarantined_at']) {
                        $why = 'its deadline is before it was quarantined';
                    } else {
                        $k = (int) ($row['quarantine_expires_at'] ?? 0) > 0 ? 'deadline' : 'no_deadline';
                    }
                    $t[$k]['files']++;
                    $t[$k]['bytes'] += $b;
                    if ($why !== '') { $t['reasons'][$why] = ($t['reasons'][$why] ?? 0) + 1; }
                }
            }
        }
        arsort($t['reasons']);
        $t['reasons'] = array_slice($t['reasons'], 0, 8, true);
        Database::setSetting('quarantine_totals', (string) json_encode($t, JSON_UNESCAPED_SLASHES));
        return $t;
    }

    /** When the scheduled clean-up is next due, in words. */
    public static function nextCleanup(): string
    {
        $s = (string) Database::setting('quarantine_clean_schedule', 'daily');
        $t = (string) Database::setting('quarantine_clean_time', '04:30');
        if ($s === 'daily' && preg_match('/^(\d{1,2}):(\d\d)$/', $t, $m)) {
            // SERV-265 #23: the scheduler's own clock (server local zone), so
            // the panel's "next clean-up" is when the clean-up actually runs.
            $now = time();
            $at = Schedule::at($t, $now);
            if ($at <= $now) { $at = Schedule::at($t, $now, 1); }
            return (new DateTime('@' . $at))->setTimezone(Schedule::tz())->format('Y-m-d H:i') . ' ' . Schedule::zoneLabel();
        }
        if (in_array($s, ['off', 'disabled', ''], true)) { return 'switched off'; }
        return $s . ' at ' . $t;
    }

    public static function lastSweep(): array
    {
        $l = json_decode((string) Database::setting('quarantine_last_sweep', ''), true);
        return is_array($l) ? $l : [];
    }
}
