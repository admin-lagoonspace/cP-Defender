<?php
/**
 * The server's own time zone, for logs that write local time with no zone.
 *
 * Exim's main log ("2026-12-18 10:00:01 ...") and syslog ("Dec 18 10:00:01")
 * carry the SYSTEM's local time. PHP's own default zone is a separate
 * setting and often UTC: on an AlmaLinux test server (18 Dec 2026) PHP ran in
 * UTC while the system ran EST, so every line was read five hours off. The
 * spam monitor buckets sends by hour and reports "the last hour"; five hours
 * off, a burst of spam lands outside that hour and raises nothing, or old
 * mail is reported as happening now.
 *
 * Order: $TZ, /etc/localtime's target, /etc/timezone, PHP's default.
 */
class SystemTime
{
    /** Test seam: a zone name to use instead. */
    public static $zone = null;

    public static function zone(): DateTimeZone
    {
        static $z = null;
        if (self::$zone !== null) return new DateTimeZone(self::$zone);
        if ($z !== null) return $z;
        $cands = [(string) getenv('TZ')];
        $l = (string) @readlink('/etc/localtime');
        if (($i = strpos($l, 'zoneinfo/')) !== false) $cands[] = substr($l, $i + 9);
        $cands[] = trim((string) @file_get_contents('/etc/timezone'));
        foreach ($cands as $c) {
            $c = ltrim($c, ':');
            if ($c === '') continue;
            try { return $z = new DateTimeZone($c); } catch (Throwable $e) { }
        }
        return $z = new DateTimeZone(date_default_timezone_get());
    }
}
