<?php
/**
 * Exim's log is read in the server's time zone, not PHP's.
 *
 * Exim writes "2026-12-18 10:00:01" in the SYSTEM's local time. The spam
 * monitor read it with mktime(), i.e. in PHP's default zone, a separate
 * setting. On the AlmaLinux test server (18 Dec 2026) PHP ran in UTC while
 * the system ran EST: every line was five hours off. A burst sent in the last
 * hour was filed five hours back and raised nothing; on a server ahead of
 * UTC, older mail is filed as happening now. Production cPanel servers read
 * the same log the same way.
 */

$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';

date_default_timezone_set('UTC');                 // PHP's zone ...
if (class_exists('SystemTime')) SystemTime::$zone = 'America/New_York';   // ... and the server's
$ny  = new DateTimeZone('America/New_York');
$now = time();
$local = function (int $ts) use ($ny) { return (new DateTime('@' . $ts))->setTimezone($ny)->format('Y-m-d H:i:s'); };

$t = $now - 1800;
t_eq((int) (floor($t / 3600) * 3600), MailGuard::lineBucket($local($t) . ' 1xJFfR-00000008NE-2f <= a@b U=acct P=local S=1 for c@d'),
     'a line Exim wrote 30 minutes ago in the server\'s zone (EST) is bucketed 30 minutes ago, not 5 hours off');
$t2 = $now - 7200;
t_eq((int) (floor($t2 / 3600) * 3600), MailGuard::lineBucket(gmdate('Y-m-d H:i:s', $t2) . ' +0000 1xJFfR-00000008NE-2f <= a@b'),
     'a line carrying its own offset (log_timezone) is read by that offset');

// A burst of 60 sends over the last half hour: each lands in its own hour.
$right = 0;
for ($k = 0; $k < 60; $k++) {
    $t = $now - 1800 + $k * 30;
    $l = $local($t) . sprintf(' 1xJF%02d-00000008NE-2f <= burst@host.test U=burstacct P=local S=900 for x@remote.test', $k);
    if (MailGuard::lineBucket($l) === (int) (floor($t / 3600) * 3600)) $right++;
}
t_eq(60, $right, 'all 60 sends of a burst in the last half hour are filed in their own hour (old code: none, 5 hours back)');

// Same zone everywhere: unchanged.
if (class_exists('SystemTime')) SystemTime::$zone = 'UTC';
t_eq((int) (floor(($now - 600) / 3600) * 3600), MailGuard::lineBucket(gmdate('Y-m-d H:i:s', $now - 600) . ' x <= y'),
     'where the server and PHP agree, nothing changes');
if (class_exists('SystemTime')) SystemTime::$zone = null;
