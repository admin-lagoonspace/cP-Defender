<?php
require_once __DIR__ . '/BoundedRun.php';
/**
 * When a scheduled task is due.
 *
 * Pulled out of scheduler.php so it can be tested. It had never been: the
 * logic lived inside a script that runs its tasks on include, so the only way
 * to exercise it was to let it fire real scans.
 *
 * SERV-265: every HH:MM is the SERVER's local time. It used to be read in
 * PHP's default zone, which is UTC unless php.ini says otherwise: on a server
 * in America/Toronto, scan_time 05:00 fired at 00:00 local. The zone is the
 * system's (/etc/localtime, /etc/timezone, then timedatectl), never PHP's
 * default; when none can be found it is UTC and zoneInfo() says so, so the
 * panel can show "time zone unknown, using UTC" instead of guessing silently.
 * No migration, by decision (Shakaal #22, coordinator 30 Dec): operators
 * typed these times meaning local time, so reading them as local IS the fix.
 * A value set to work around the bug (prod's 10:00 for 05:00 EST) is reset
 * by hand at install.
 */
class Schedule
{
    /** Test seams: a zone name to use, and the root to read /etc from. */
    public static $zone = null;
    public static $etc = '/etc';
    /** @var array|null ['name' => string, 'known' => bool, 'source' => string] */
    private static $info = null;

    /** The system time zone: name, whether it was found, and where from. Cached per process. */
    public static function zoneInfo(): array
    {
        if (self::$info !== null) { return self::$info; }
        $found = function (string $name, string $src): ?array {
            $name = trim($name);
            if ($name === '' || !in_array($name, timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true)) { return null; }
            return ['name' => $name, 'known' => true, 'source' => $src];
        };
        if (self::$zone !== null) {
            return self::$info = ($found((string) self::$zone, 'setting') ?? ['name' => 'UTC', 'known' => false, 'source' => 'none']);
        }
        $lt = self::$etc . '/localtime';
        $link = @readlink($lt);
        if (is_string($link) && preg_match('#zoneinfo/(?:posix/|right/)?([A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){0,2})$#', $link, $m)
            && ($r = $found($m[1], '/etc/localtime'))) { return self::$info = $r; }
        $tz = @file_get_contents(self::$etc . '/timezone', false, null, 0, 256);
        if (is_string($tz) && ($r = $found($tz, '/etc/timezone'))) { return self::$info = $r; }
        if (self::$etc === '/etc' && is_executable('/usr/bin/timedatectl')) {
            // Through BoundedRun like every command (SERV-243): 5 s, killed after.
            $t = BoundedRun::argv(['/usr/bin/timedatectl', 'show', '-p', 'Timezone', '--value'], 5);
            $o = $t['rc'] === 0 ? BoundedRun::lines($t['out']) : [];
            if (($r = $found((string) ($o[0] ?? ''), 'timedatectl'))) { return self::$info = $r; }
        }
        return self::$info = ['name' => 'UTC', 'known' => false, 'source' => 'none'];
    }

    /** Forget the cached zone (tests). */
    public static function reset(): void { self::$info = null; }

    public static function tz(): DateTimeZone { return new DateTimeZone(self::zoneInfo()['name']); }

    /** "America/Toronto", or "UTC (time zone unknown)": for any time shown to the operator. */
    public static function zoneLabel(): string
    {
        $z = self::zoneInfo();
        return $z['known'] ? $z['name'] : 'UTC (time zone unknown)';
    }

    /** The local calendar fields of $ts: 'Y', 'n', 'j', 'G', 'w'. */
    public static function local(int $ts, string $fmt): int
    {
        return (int) (new DateTime('@' . $ts))->setTimezone(self::tz())->format($fmt);
    }

    /**
     * The instant of HH:MM local on the local day $dayOffset days after $now's.
     * DST: a time that does not exist that day (02:30 on spring-forward) is the
     * first valid minute after the gap (03:00); a time that occurs twice
     * (01:30 on fall-back) is its first occurrence. One instant per day, so a
     * task runs once either way.
     */
    public static function at(string $hhmm, int $now, int $dayOffset = 0): int
    {
        [$h, $m] = array_pad(explode(':', $hhmm, 2), 2, '0');
        $h = max(0, min(23, (int) $h)); $m = max(0, min(59, (int) $m));
        $tz = self::tz();
        $day = (new DateTime('@' . $now))->setTimezone($tz);
        if ($dayOffset) { $day->modify(($dayOffset > 0 ? '+' : '') . $dayOffset . ' days'); }
        $d = new DateTime($day->format('Y-m-d') . sprintf(' %02d:%02d:00', $h, $m), $tz);
        if ((int) $d->format('G') !== $h || (int) $d->format('i') !== $m) {
            // In a spring-forward gap: PHP moved it past the gap by the gap's
            // length. The first valid minute is the transition itself.
            $start = (new DateTime($day->format('Y-m-d') . ' 00:00:00', $tz))->getTimestamp();
            foreach ($tz->getTransitions($start, $start + 2 * 86400) as $t) {
                if ($t['ts'] > $start && $t['ts'] <= $d->getTimestamp()) { return (int) $t['ts']; }
            }
        }
        return $d->getTimestamp();
    }
    /**
     * Is a task due?
     *
     * @param string $schedule  off | every | hourly | daily | weekly
     * @param int    $last      when it last ran (0 = never)
     * @param int    $now       the current time
     * @param string $atTime    HH:MM, for daily and weekly
     * @param int    $onDay     0-6, Sunday first, for weekly
     */
    public static function isDue(string $schedule, int $last, int $now,
                                 string $atTime = '02:00', int $onDay = 0): bool
    {
        // 'disabled' is accepted as a synonym: the settings UI grew a select
        // that used that word, and a schedule string the scheduler does not
        // recognise falls through to `return false` below -- indistinguishable
        // from off, but by accident rather than intent.
        if ($schedule === 'off' || $schedule === 'disabled' || $schedule === '') {
            return false;
        }

        // An unrecognised schedule is a misconfiguration, not a schedule.
        // The never-run shortcut below used to come first, so a typo in the
        // setting ran the task exactly once and then never again -- the most
        // confusing of the three possible behaviours.
        if (!in_array($schedule, ['every', 'hourly', 'daily', 'weekly'], true)) {
            return false;
        }

        if ($last === 0) { return true; }          // never run - run now

        $elapsed = $now - $last;

        switch ($schedule) {
            // Every scheduler tick, which cron fires at */15. For work that is
            // cheap and wants to react promptly rather than on the hour -- the
            // 60-second floor only guards against a double-fire.
            case 'every':
                return $elapsed >= 60;

            case 'hourly':
                return $elapsed >= 3600 - 300;      // 5 min slack for tick jitter

            // Anchored to the configured time of day, NOT to the last run.
            //
            // This used to require 23h55m to have elapsed before even looking
            // at the clock, which made the configured time meaningless after
            // the first late run. A scan set for 09:00 that once ran at 20:30
            // could not run again until 20:25 the next day -- by which point
            // 09:00 had long passed, so it ran at 20:30 again, and again, for
            // ever. The gate was a ratchet: every run could drift later and
            // none could drift back. On the server that reported this, a scan
            // configured for 09:00 was running at 20:30, and iprep set for
            // 03:00 was running at 04:18.
            //
            // pastTimeOfDay() already answers the real question -- has today's
            // boundary passed, and have we not run since it -- which both
            // prevents a double-fire and lets a task recover its proper time.
            case 'daily':
                return self::pastTimeOfDay($atTime, $now, $last);

            case 'weekly':
                if (self::local($now, 'w') !== $onDay) { return false; }
                return self::pastTimeOfDay($atTime, $now, $last);
        }
        return false;
    }

    /**
     * When isDue() will next say yes: $now if it already does, null if never.
     * Asked by the dashboard, which says when the next scheduled scan runs.
     * Looks at most eight days ahead, a minute at a time only where needed.
     */
    public static function nextRun(string $schedule, int $last, int $now,
                                   string $atTime = '02:00', int $onDay = 0): ?int
    {
        if (!in_array($schedule, ['every', 'hourly', 'daily', 'weekly'], true)) { return null; }
        if (self::isDue($schedule, $last, $now, $atTime, $onDay)) { return $now; }
        if ($schedule === 'every')  { return $last + 60; }
        if ($schedule === 'hourly') { return $last + 3600 - 300; }
        for ($d = 0; $d <= 8; $d++) {
            $t = self::at($atTime, $now, $d);
            if ($t > $now && self::isDue($schedule, $last, $t, $atTime, $onDay)) { return $t; }
        }
        return null;
    }

    /** True once today has passed the configured time and we have not run since. */
    public static function pastTimeOfDay(string $hhmm, int $now, int $last): bool
    {
        $target = self::at($hhmm, $now);
        if ($now < $target) { return false; }
        return $last < $target;
    }
}
