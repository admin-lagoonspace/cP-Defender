<?php
/**
 * SERV-265: scheduled times ran in UTC, not the server's local time.
 *
 * Schedule read every HH:MM setting (scan_time, wpdbscan_time, rootkit_time
 * and the rest) with date()/mktime(), i.e. in PHP's default zone, which is
 * UTC unless php.ini says otherwise. Production runs in America/Toronto:
 * scan_time 05:00 fired at 00:00 local (scan 12725), five hours early, in
 * the evening backup window. The workaround on prod is scan_time 10:00 UTC,
 * which turns into 06:00 local in summer.
 *
 * Now the zone is the system's (/etc/localtime, /etc/timezone, timedatectl),
 * never PHP's default; DST-safe (a time in the spring-forward gap runs once
 * at the first valid minute, a time in the repeated fall-back hour runs
 * once); an unknown zone is UTC and the panel says so. Stored values are not
 * converted: what the admin typed was always meant as local time.
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/Schedule.php';

date_default_timezone_set('UTC');   // what PHP had on prod: the cause
$utc = function (string $s): int { return (new DateTime($s, new DateTimeZone('UTC')))->getTimestamp(); };
$zone = function (?string $z) { Schedule::$zone = $z; Schedule::reset(); };

// ── a) 05:00 in Toronto is 05:00 in Toronto, winter and summer ─────────────
$zone('America/Toronto');
$lastNight = $utc('2027-01-14 10:00');
t_ok(!Schedule::isDue('daily', $lastNight, $utc('2027-01-15 05:00'), '05:00'),
     'winter: at 05:00 UTC (00:00 in Toronto) a 05:00 scan is NOT due: this is the scan that fired five hours early');
t_ok(!Schedule::isDue('daily', $lastNight, $utc('2027-01-15 09:59'), '05:00'), 'winter: not at 04:59 local either');
t_ok(Schedule::isDue('daily', $lastNight, $utc('2027-01-15 10:00'), '05:00'), 'winter: due at 05:00 EST (10:00 UTC)');
$lastNight = $utc('2027-07-14 09:00');
t_ok(!Schedule::isDue('daily', $lastNight, $utc('2027-07-15 08:59'), '05:00'), 'summer: not at 04:59 EDT');
t_ok(Schedule::isDue('daily', $lastNight, $utc('2027-07-15 09:00'), '05:00'), 'summer: due at 05:00 EDT (09:00 UTC), the same local time all year');
t_eq($utc('2027-07-16 09:00'), Schedule::nextRun('daily', $utc('2027-07-15 09:00'), $utc('2027-07-15 12:00'), '05:00'),
     'the dashboard\'s "next scan" is 05:00 local tomorrow');
// Weekly: Sunday is Sunday in Toronto. Sunday 23:30 EST is Monday 04:30 UTC.
t_ok(Schedule::isDue('weekly', $utc('2027-01-03 05:00'), $utc('2027-01-11 04:30'), '23:30', 0),
     'weekly on Sunday 23:30 local runs on the local Sunday, though it is already Monday in UTC');

// ── b) DST: once on spring-forward, once on fall-back ──────────────────────
$ticks = function (string $from, string $to, string $at, int $last) use ($utc): array {
    $fired = [];
    for ($t = $utc($from); $t <= $utc($to); $t += 900) {   // cron: every 15 minutes
        if (Schedule::isDue('daily', $last, $t, $at)) { $fired[] = gmdate('H:i', $t); $last = $t; }
    }
    return $fired;
};
// 14 Mar 2027: 02:00 EST jumps to 03:00 EDT (07:00 UTC). 02:30 does not exist.
t_eq(['07:00'], $ticks('2027-03-14 05:00', '2027-03-14 12:00', '02:30', $utc('2027-03-13 07:30')),
     'spring-forward: 02:30 (which does not exist that day) runs once, at 03:00 EDT, the first valid minute');
t_eq(['06:30'], $ticks('2027-03-15 04:00', '2027-03-15 12:00', '02:30', $utc('2027-03-14 07:00')),
     'and the next day it is back at 02:30 EDT (06:30 UTC)');
// 7 Nov 2027: 02:00 EDT falls back to 01:00 EST; 01:30 happens twice (05:30 and 06:30 UTC).
$fb = $ticks('2027-11-07 03:00', '2027-11-07 12:00', '01:30', $utc('2027-11-06 05:30'));
t_eq(1, count($fb), 'fall-back: 01:30, which happens twice that night, runs once (' . implode(',', $fb) . ')');

// ── d) the zone: where it comes from, and the unknown case ─────────────────
$etc = sys_get_temp_dir() . '/sg-265-' . getmypid();
@mkdir($etc, 0700, true);
Schedule::$zone = null; Schedule::$etc = $etc; Schedule::reset();
$z = Schedule::zoneInfo();
t_ok($z['name'] === 'UTC' && $z['known'] === false, 'no /etc/localtime, no /etc/timezone: UTC, and marked unknown (never silently)');
t_ok(Schedule::isDue('daily', $utc('2027-01-14 05:00'), $utc('2027-01-15 05:00'), '05:00'), 'and the times then run in UTC');
file_put_contents("$etc/timezone", "Europe/Berlin\n");
Schedule::reset();
t_eq(['name' => 'Europe/Berlin', 'known' => true, 'source' => '/etc/timezone'], Schedule::zoneInfo(), 'Debian\'s /etc/timezone is read');
file_put_contents("$etc/timezone", "Not/AZone\n");
Schedule::reset();
t_eq(false, Schedule::zoneInfo()['known'], 'a zone name PHP does not know is not trusted: unknown, UTC');
if (PHP_OS_FAMILY !== 'Windows' && @symlink('/usr/share/zoneinfo/America/Toronto', "$etc/localtime")) {
    Schedule::reset();
    t_eq('America/Toronto', Schedule::zoneInfo()['name'], '/etc/localtime -> zoneinfo/America/Toronto is read first (EL, cPanel)');
}
Schedule::$etc = '/etc'; $zone('America/Toronto');
@unlink("$etc/localtime"); @unlink("$etc/timezone"); @rmdir($etc);

// ── c) the panel says which zone ───────────────────────────────────────────
$api = t_code("$repo/backend/api/index.php");
$get = substr($api, strpos($api, 'function routeSettings('), 1500);
t_ok(strpos($get, "'server_time_zone'") !== false && strpos($get, "'server_time_zone_known'") !== false,
     'the settings the panel loads carry the server\'s zone and whether it is known');
$js = (string) file_get_contents("$repo/frontend/js/app.js");
$fn = t_fn_body($js, 'showTimeZone');
t_ok(strpos($fn, "'time zone unknown, using UTC'") !== false && strpos($fn, 'textContent') !== false,
     'the panel shows the zone next to each time, or "time zone unknown, using UTC" (as text, not HTML)');
foreach (['set-scan-time', 'set-rootkit-time', 'au-time'] as $id) {
    t_ok(strpos($fn, "'$id'") !== false, "$id gets the zone beside it");
}
t_ok(strpos(t_fn_body($js, 'loadSettings'), 'showTimeZone(d)') !== false, 'and it is filled whenever the settings load');

// ── e) one function for every *_time: no local clock read anywhere else ────
$sched = t_code("$repo/backend/cron/scheduler.php");
$lib = t_code("$repo/backend/lib/Schedule.php");
t_eq(0, preg_match_all('/(?<![\w>:$])(?:date|mktime|strtotime|localtime|getdate)\s*\(/', $sched),
     'scheduler.php reads no local time itself (gmdate for log stamps is fine): every time goes through Schedule');
t_eq(0, preg_match_all('/(?<![\w>:$])(?:date|mktime|strtotime|localtime|getdate)\s*\(/', $lib),
     'Schedule itself never uses PHP\'s default zone');
t_ok(strpos($sched, "isDue(\$name, \$t['schedule'], \$now, \$t['time'], \$t['day'])") !== false,
     'every task\'s time, *_time setting or fixed, reaches Schedule::isDue through the one loop');

// ── #23 (Shakaal): the panel's "next clean-up" is when the clean-up runs ───
require_once $repo . '/backend/lib/Quarantine.php';
$zone('America/Toronto');
Database::setSetting('quarantine_clean_schedule', 'daily');
Database::setSetting('quarantine_clean_time', '04:30');
$next = Quarantine::nextCleanup();
t_ok((bool) preg_match('/^\d{4}-\d\d-\d\d 04:30 America\/Toronto$/', $next),
     'next clean-up is 04:30 in the server\'s zone, and says which zone (' . $next . '); it was 04:30 in PHP\'s UTC');
$zone('Not/AZone');
t_ok(substr(Quarantine::nextCleanup(), -23) === 'UTC (time zone unknown)', 'with no zone, it says UTC and that the zone is unknown');
t_ok(strpos(t_fn_body(t_code("$repo/backend/lib/Quarantine.php"), 'nextCleanup', 'php'), 'mktime') === false,
     'nextCleanup no longer reads PHP\'s default zone');
$zone('America/Toronto');
