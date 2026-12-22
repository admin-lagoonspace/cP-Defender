<?php
/**
 * Shakaal on 4.42.2 (SERV-178): the audit log rotation copied the whole log
 * before emptying it. On a 2 GB disk with a 1.3 GB log and 700 MB free the
 * copy filled the disk, failed, and the log was emptied anyway: the disk was
 * full for a while and every entry was lost. A 600 MB log left a 600 MB copy,
 * so the 400 MB cap was not kept either.
 *
 * Now: the free space first; the newest 100 MB of whole entries at most; no
 * copy when that would not leave a margin; and a log is never emptied after a
 * failed copy unless the full disk is why it failed.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/WAF.php';
require_once __DIR__ . '/../backend/lib/WAFInstaller.php';

$MB = 1048576;
$entry = function (int $i, int $pad = 900): string {
    $id = sprintf('%08x', $i);
    return "--$id-A--\n[21/Dec/2026:10:00:00 +0000] n$i 203.0.113.9 1 198.51.100.1 80\n--$id-H--\n" . str_repeat('m', $pad) . "\n--$id-Z--\n\n";
};
// A log of at least $bytes, streamed. Returns the number of its last entry.
$fill = function (string $f, int $bytes) use ($entry): int {
    $h = fopen($f, 'wb'); $n = 0; $i = 0;
    while ($n < $bytes) { $b = ''; for ($k = 0; $k < 200; $k++) { $b .= $entry(++$i); } $n += (int) fwrite($h, $b); }
    fclose($h);
    return $i;
};
$copies = function (string $f): int {
    clearstatcache(); $n = 0;
    foreach (glob("$f.*") ?: [] as $c) { $n += filesize($c); }
    return $n;
};
$wipe = function (string $f): void { foreach (array_merge([$f], glob("$f.*") ?: []) as $x) { if (is_dir($x)) { rmdir($x); } elseif (is_file($x)) { unlink($x); } } clearstatcache(); };
$disk = function (int $free, int $total) { if (property_exists('WAF', 'auditDisk')) { WAF::$auditDisk = function () use ($free, $total) { return [$free, $total]; }; } };
$dir = $ctx['sandbox'] . '/small'; @mkdir($dir, 0700, true);
$f = "$dir/modsec_audit.log";
$max = 1 * $MB;

// ── Room: the newest whole entries, never the whole log ─────────────────────
$disk(1000 * $MB, 2000 * $MB);                       // margin: 5% = 100 MB
$last = $fill($f, 13 * $MB);
$done = WAF::rotateAuditLog($max, [$f]);
$c = (string) file_get_contents("$f.1");
t_eq(0, (clearstatcache() ?? filesize($f)), 'an oversized log is emptied');
t_ok(strlen($c) > 0 && strlen($c) <= $max, 'A 13 x OVERSIZED LOG LEAVES A COPY NO BIGGER THAN THE LIMIT (' . strlen($c) . ' bytes), not one as big as itself');
t_ok(preg_match('/^--[0-9a-f]{8}-A--\n/', $c) === 1, 'the copy starts at the start of an entry');
t_ok(preg_match('/--' . sprintf('%08x', $last) . '-Z--\n$/', $c) === 1, 'and ends with the end of the newest one');
t_ok(strlen($c) > 0.8 * $max, 'it keeps nearly the limit, not a token');
t_eq(1, count($done), 'one line says what was done');

// An entry Apache is halfway through writing is not kept as if it were whole.
$wipe($f); $last = $fill($f, 2 * $MB);
file_put_contents($f, "--ffffffff-A--\n[21/Dec/2026", FILE_APPEND);
WAF::rotateAuditLog($max, [$f]);
t_ok(strpos((string) file_get_contents("$f.1"), 'ffffffff') === false, 'an unfinished entry at the end is left out');

// ── No room ─────────────────────────────────────────────────────────────────
$wipe($f); $fill($f, 13 * $MB);
$disk(7 * $MB, 20 * $MB);
WAF::rotateAuditLog($max, [$f]);
t_ok(is_file("$f.1") && $copies($f) <= $max, 'the reported shape, 13 used and 7 free of 20: the newest part is kept, the disk is not filled');

$wipe($f); $fill($f, 3 * $MB); file_put_contents("$f.1", $entry(7));
$disk(1 * $MB, 20 * $MB);
$done = WAF::rotateAuditLog($max, [$f]);
clearstatcache();
t_eq(0, filesize($f), 'NO ROOM FOR A COPY AND A MARGIN: the log is still capped');
t_eq($entry(7), (string) file_get_contents("$f.1"), 'no new copy is written, and the copy already there is left alone');
t_ok(count($done) === 1 && strpos($done[0], 'no copy kept') !== false && strpos($done[0], 'free') !== false, 'one line says no copy was kept, and that the disk is why');
$wipe($f); $fill($f, 3 * $MB);
$disk(90 * $MB, 2000 * $MB);
WAF::rotateAuditLog($max, [$f]);
t_eq(0, $copies($f), 'the margin grows with the disk: 90 MB free of 2 GB is under 5%, so nothing is added to it');

// ── A copy that fails for another reason ────────────────────────────────────
$wipe($f); $fill($f, 3 * $MB); $before = filesize($f);
$disk(1000 * $MB, 2000 * $MB);
mkdir("$f.1.tmp");                                   // the copy cannot be created
$done = WAF::rotateAuditLog($max, [$f]);
clearstatcache();
t_eq($before, filesize($f), 'THE COPY FAILED WITH ROOM ON THE DISK: the log keeps its entries');
t_ok(count($done) === 1 && strpos($done[0], 'NOT emptied') !== false, 'and that is said');

// ── Copies already there count ──────────────────────────────────────────────
$wipe($f); $fill($f, 2 * $MB);
$fill("$f.1", (int) (2.5 * $MB)); $fill("$f.2", 6 * $MB);
WAF::rotateAuditLog($max, [$f]);
t_ok($copies($f) <= 3 * $max, 'OLD OVERSIZED COPIES COUNT TOWARDS THE CAP: all copies fit in 3 x the limit (' . $copies($f) . ' bytes)');
t_ok(is_file("$f.1"), 'and the newest is the one kept');
$wipe($f); file_put_contents($f, $entry(1)); $fill("$f.1", 6 * $MB);
$done = WAF::rotateAuditLog($max, [$f]);
t_ok($copies($f) <= 3 * $max && count($done) === 1, 'even when the log itself is small');
$wipe($f); file_put_contents($f, str_repeat("\0", 3 * $MB));
$done = WAF::rotateAuditLog($max, [$f]);
clearstatcache();
t_eq(0, filesize($f) + $copies($f), 'a log with no whole entry in reach is capped with no copy');
if (property_exists('WAF', 'auditDisk')) { WAF::$auditDisk = null; }

// ── A real small disk: Docker's 64 MB /dev/shm ──────────────────────────────
$shm = '/dev/shm';
$t = DIRECTORY_SEPARATOR === '/' && is_dir($shm) && is_writable($shm) ? (int) @disk_total_space($shm) : 0;
$fr = $t ? (int) @disk_free_space($shm) : 0;
if ($t >= 48 * $MB && $t <= 128 * $MB && $fr >= 48 * $MB) {
    $g = "$shm/sg-audit-" . getmypid() . '.log';
    register_shutdown_function(function () use ($g) { foreach (array_merge([$g], glob("$g.*") ?: []) as $x) { @unlink($x); } });
    $last = $fill($g, $fr - 24 * $MB);               // 24 MB left: a whole copy cannot fit
    WAF::rotateAuditLog(8 * $MB, [$g]);
    clearstatcache();
    t_eq(0, filesize($g), 'real 64 MB disk, 24 MB free: the log is emptied');
    $c = (string) @file_get_contents("$g.1");
    t_ok(strlen($c) > 6 * $MB && strlen($c) <= 8 * $MB && strpos(substr($c, -40), sprintf('%08x', $last)) !== false,
         'AND ITS NEWEST ENTRIES SURVIVE: copied whole, they were all lost here');
} else {
    echo "  (no small /dev/shm here: the real-disk part was not run)\n";
}
