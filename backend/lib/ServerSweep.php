<?php
/**
 * The scheduled whole-server scan: started again when something stopped it,
 * and described on the dashboard as it really is.
 *
 * On a live server on 4.40.3, scan_schedule was 'daily' and the last
 * whole-server scan that finished was on 5 Nov. Every nightly sweep since had
 * been stopped -- by an update, or by scan-stop-all -- and nothing started one
 * again until the next night. The update's own resume covers only the scans
 * it stopped itself, and only while its marker lasts. Meanwhile the dashboard
 * said "No complete server scan / Scan in progress" with four zeros, about a
 * folder scan it did not name.
 *
 * tick() runs on every scheduler tick. When this slot's scheduled sweep was
 * stopped, it starts the sweep again an hour later, at most three times, only
 * the same day, and never while an update runs (the update would stop it again
 * half way). card() is what the dashboard shows: what is running, the last
 * complete server scan or why there is none, and when the next one runs.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Schedule.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/Updater.php';

class ServerSweep
{
    /** Ended without finishing: worth starting again. 'incomplete' finished, with limits hit. */
    const STOPPED = ['cancelled', 'interrupted', 'error'];
    /** Retries per scheduled slot (setting scan_retry_max). */
    const RETRY_MAX = 3;
    /** Seconds after a stop before a retry (setting scan_retry_delay_minutes). */
    const RETRY_DELAY = 3600;
    /** Retries only this long after the slot started: the same day. */
    const RETRY_WINDOW = 20 * 3600;
    /** Seconds to wait after the scanner refused a start (busy, backup) before asking again. */
    const BUSY_WAIT = 900;
    /** Stopped whole-server scans listed on the card. */
    const SHOWN = 4;
    /** Jobs looked through for them, newest first. */
    const LOOKBACK = 200;

    /** @var callable|null test seam: fn(string $paths, string $type): int */
    public static $start = null;
    /** @var callable|null test seam: fn(): bool, is an update running */
    public static $updating = null;

    /**
     * Start the stopped sweep again? Pure: everything it looks at is passed in.
     *
     * @param array $c schedule, last_run (when this slot's scan was started),
     *                 now, max, delay, retries (already made for this slot),
     *                 updating, live (a scheduled scan is running),
     *                 resume_pending (the update's marker is still there),
     *                 done_since (a whole-server scan finished since the slot),
     *                 job (the newest scheduled scan, or null)
     * @return array{retry:bool,why:string,at:int}
     */
    public static function decide(array $c): array
    {
        $no = function (string $why, int $at = 0): array { return ['retry' => false, 'why' => $why, 'at' => $at]; };
        $sched = (string) ($c['schedule'] ?? 'off');
        $slot  = (int) ($c['last_run'] ?? 0);
        $now   = (int) ($c['now'] ?? time());
        $job   = $c['job'] ?? null;
        if (in_array($sched, ['off', 'disabled', ''], true)) { return $no('the schedule is off'); }
        if ($slot <= 0) { return $no('the scheduled scan has not run yet'); }
        if (!empty($c['done_since'])) { return $no('a whole-server scan finished since'); }
        // Only this slot's sweep: one started a little before the slot was marked counts.
        if (!is_array($job) || (int) ($job['started_at'] ?? 0) < $slot - 300) { return $no('no scheduled scan was started for this slot'); }
        if (!empty($c['live'])) { return $no('a scheduled scan is running'); }
        if (!in_array((string) ($job['status'] ?? ''), self::STOPPED, true)) { return $no('the scheduled scan was not stopped'); }
        if ((string) ($job['stop_reason'] ?? '') === Scanner::STOP_BY_OPERATOR) {
            return $no('stopped by the operator in the panel; the next scheduled run will start it');
        }
        $max = (int) ($c['max'] ?? self::RETRY_MAX);
        if ((int) ($c['retries'] ?? 0) >= $max) { return $no('started again ' . $max . ' times already; the next scheduled run will try'); }
        if ($now - $slot >= self::RETRY_WINDOW) { return $no('too late in the day; the next scheduled run will try'); }
        if (!empty($c['updating'])) { return $no('an update is running; it is started again after the update'); }
        if (!empty($c['resume_pending'])) { return $no('the update is starting it again itself'); }
        // The scanner refused the last start: nothing was started, no try was
        // used, and it is asked again after a while, not every minute.
        $wait = (int) ($c['wait_until'] ?? 0);
        if ($now < $wait) { return $no('could not be started (' . (string) ($c['refusal'] ?? '') . '); asked again', $wait); }
        $at = (int) ($job['finished_at'] ?? 0) + (int) ($c['delay'] ?? self::RETRY_DELAY);
        if ($now < $at) { return $no('to be started again', $at); }
        return ['retry' => true, 'why' => 'stopped (' . self::reason($job) . ')', 'at' => $now];
    }

    /** What the decision needs, read from the database and the update state. */
    public static function contextFor(int $now): array
    {
        $slot = (int) Database::setting('last_run_scan', '0');
        $by = "requested_by='@schedule'";
        $job = Database::fetchOne("SELECT * FROM scan_jobs WHERE $by ORDER BY id DESC LIMIT 1") ?: null;
        $live = (bool) Database::fetchOne("SELECT id FROM scan_jobs WHERE $by AND status IN ('running','pending','cancelling') LIMIT 1");
        $homes = null;
        $doneSince = false;
        foreach (Database::fetchAll("SELECT * FROM scan_jobs WHERE status='done' AND finished_at >= ? ORDER BY id DESC LIMIT 25", [$slot]) as $r) {
            if (Scanner::isServerWideJob($r, $homes)) { $doneSince = true; break; }
        }
        $for = (int) Database::setting('scan_retry_for', '0');
        return [
            'schedule' => (string) Database::setting('scan_schedule', 'daily'),
            'last_run' => $slot, 'now' => $now,
            'max'      => max(0, (int) Database::setting('scan_retry_max', (string) self::RETRY_MAX)),
            'delay'    => 60 * max(0, (int) Database::setting('scan_retry_delay_minutes', (string) (self::RETRY_DELAY / 60))),
            'retries'  => $for === $slot ? (int) Database::setting('scan_retry_count', '0') : 0,
            'wait_until' => $for === $slot ? (int) Database::setting('scan_retry_wait_until', '0') : 0,
            'refusal'  => (string) Database::setting('scan_retry_refusal', ''),
            'updating' => self::updating(),
            'live'     => $live,
            'resume_pending' => is_file(SG_ROOT . '/logs/.resume-scans.json'),
            'done_since' => $doneSince,
            'job'      => $job,
        ];
    }

    private static function updating(): bool
    {
        if (self::$updating !== null) { return (bool) (self::$updating)(); }
        return !empty(Updater::state()['running']);
    }

    /** One scheduler tick. Returns what it did, for the cron log. */
    public static function tick(?int $now = null): string
    {
        $now = $now ?? time();
        $c = self::contextFor($now);
        $d = self::decide($c);
        if (!$d['retry']) { return 'not started again: ' . $d['why']; }
        $paths = implode(',', array_filter(array_map('trim', explode(',', (string) Database::setting('scan_paths', '/home')))));
        $type  = (string) Database::setting('scan_type', 'full');
        $n = $c['retries'] + 1;
        // A try counts only when a sweep starts. A refusal -- another scan in
        // the only slot, a backup -- used up all three in three minutes and
        // then the card said it had been started three times.
        if ((int) Database::setting('scan_retry_for', '0') !== $c['last_run']) {
            Database::setSetting('scan_retry_for', (string) $c['last_run']);
            Database::setSetting('scan_retry_count', '0');
        }
        try {
            $id = self::$start !== null ? (int) (self::$start)($paths, $type)
                                        : (new Scanner())->startScan($paths, $type, false, '@schedule');
        } catch (Throwable $e) {
            Database::setSetting('scan_retry_wait_until', (string) ($now + self::BUSY_WAIT));
            Database::setSetting('scan_retry_refusal', substr($e->getMessage(), 0, 300));
            return 'could not start the scheduled scan again, asked again in ' . (self::BUSY_WAIT / 60) . ' minutes: ' . $e->getMessage();
        }
        Database::setSetting('scan_retry_count', (string) $n);
        Database::setSetting('scan_retry_wait_until', '0');
        Database::setSetting('scan_retry_refusal', '');
        Logger::info('Started the scheduled scan again as job ' . $id . ' (' . $n . ' of ' . $c['max'] . '): job '
                   . (int) $c['job']['id'] . ' was ' . $d['why']);
        return 'started the scheduled scan again as job ' . $id . ' (' . $n . ' of ' . $c['max'] . ')';
    }

    /** "by request", "by an update", ... */
    public static function reason(array $job): string
    {
        $r = strtolower(trim((string) ($job['stop_reason'] ?? '')));
        $st = (string) ($job['status'] ?? '');
        if (strpos($r, 'update') !== false) { return 'by an update'; }
        if ($r === Scanner::STOP_BY_OPERATOR) { return 'by the operator'; }
        if (strpos($r, 'request') !== false || ($st === 'cancelled' && $r === '')) { return 'by request'; }
        if ($st === 'interrupted') { return 'interrupted'; }
        if ($st === 'error') { return 'failed'; }
        // Finding 34: an incomplete job's stop_reason starts with its own
        // count ("2 of 2 home dir(s) incomplete: ..."), which after the
        // summary's count read "stopped: 1 2 of 2 home dir(s)". The files and
        // the reason are on the Incomplete card.
        if ($st === 'incomplete') { return 'with files not checked'; }
        return $r !== '' ? $r : $st;
    }

    /**
     * The dashboard card's figures.
     *
     * @param array|null $done the last complete server scan, as Scanner works it out
     * @return array{running:array,last_complete:?array,stopped:array,summary:string,next_at:?int,next_text:string,retry:array}
     */
    public static function card(?array $done, int $now): array
    {
        $running = [];
        foreach (Scanner::liveScans() as $j) {
            $t = Scanner::describeTarget((string) $j['scan_type'], (string) $j['scan_path']);
            $running[] = [
                'id' => (int) $j['id'], 'label' => $t['label'], 'type' => (string) $j['scan_type'],
                'status' => (string) $j['status'],
                'files_scanned' => (int) ($j['files_scanned'] ?? 0), 'threats_found' => (int) ($j['threats_found'] ?? 0),
                'started_at' => (int) ($j['started_at'] ?? 0) ?: null, 'by' => (string) ($j['requested_by'] ?? ''),
            ];
        }

        // Whole-server scans since the last complete one that did not finish.
        $stopped = [];
        $homes = null;
        $rows = Database::fetchAll(
            "SELECT * FROM scan_jobs WHERE id > ? AND finished_at IS NOT NULL AND status != 'done'
              ORDER BY id DESC LIMIT " . (int) self::LOOKBACK, [(int) ($done['id'] ?? 0)]);
        foreach ($rows as $r) {
            if (!Scanner::isServerWideJob($r, $homes)) { continue; }
            $stopped[] = ['id' => (int) $r['id'], 'status' => (string) $r['status'], 'reason' => self::reason($r),
                          'stop_reason' => (string) ($r['stop_reason'] ?? ''), 'finished_at' => (int) $r['finished_at']];
        }
        $total = count($stopped);
        $stopped = array_slice($stopped, 0, self::SHOWN);
        $summary = '';
        if ($stopped) {
            $by = [];
            foreach ($stopped as $s) { $by[$s['reason']] = ($by[$s['reason']] ?? 0) + 1; }
            $parts = [];
            // One scan, one reason: no count in front of it.
            foreach ($by as $why => $n) { $parts[] = count($stopped) === 1 ? $why : $n . ' ' . $why; }
            $n = count($stopped);
            $summary = ($n === 1 ? 'The last whole-server scan was ' : 'The last ' . $n . ' whole-server scans were ')
                     . (count($by) === 1 && $n > 1 ? 'all ' : '') . 'stopped: ' . implode(', ', $parts) . '.'
                     . ($total > $n ? ' ' . ($total - $n) . ' earlier ones did not finish either.' : '');
        }

        $sched = (string) Database::setting('scan_schedule', 'daily');
        $next = Schedule::nextRun($sched, (int) Database::setting('last_run_scan', '0'), $now,
                                  (string) (Database::setting('scan_time', '02:00') ?: '02:00'), (int) Database::setting('scan_day', '0'));
        $c = self::contextFor($now);
        $d = self::decide($c);
        $retry = ['count' => (int) $c['retries'], 'max' => (int) $c['max'], 'why' => $d['why'],
                  'at' => $d['retry'] ? $now : ($d['at'] ?: null)];
        if (in_array($sched, ['off', 'disabled', ''], true)) {
            $nextText = 'The scheduled scan is off.';
        } elseif ($next === null) {
            $nextText = 'The schedule (' . $sched . ') has no next run.';
        } else {
            $nextText = '';
        }
        return ['running' => $running, 'last_complete' => $done, 'stopped' => $stopped, 'stopped_total' => $total,
                'summary' => $summary, 'schedule' => $sched, 'next_at' => $next, 'next_text' => $nextText, 'retry' => $retry];
    }
}
