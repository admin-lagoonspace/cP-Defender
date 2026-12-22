<?php
/**
 * Twelve hours of scanning lost to a lock at the very end (4.42.1, job 12706).
 *
 * The scheduled full scan read every file under /home in about 12 hours. Its
 * last writes then met the 16:00 cron tick, when BotShield, HttpFlood, the
 * firewall release, the WAF ingest (2,277 events) and admin-watch all write.
 * One write waited out its 10-second busy_timeout and failed: "SQLSTATE[HY000]:
 * General error: 5 database is locked". The job ended as 'error', with an
 * empty reason, and its last-scan time, its count and its 'incomplete' list
 * were never written. The findings themselves had been saved one by one.
 *
 * Here another process holds the write lock while the job ends: past one
 * busy_timeout the ending still lands, and when it cannot, the row says why.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';

$php = PHP_BINARY;
$db  = SG_DB;
$tmp = str_replace('\\', '/', $ctx['sandbox']) . '/tmp';

/** Another process takes the write lock and keeps it for $secs. */
$hold = function (float $secs) use ($php, $db, $tmp) {
    $ready = $tmp . '/lock-held-' . mt_rand();
    $code  = '$p = new PDO("sqlite:" . $argv[1]); $p->exec("PRAGMA busy_timeout=5000"); $p->exec("BEGIN IMMEDIATE");'
           . ' $p->exec("INSERT INTO cron_log (job_name,status,message,duration_ms,ran_at) VALUES (\'other\',\'ok\',\'\',0,0)");'
           . ' touch($argv[2]); usleep((int) ($argv[3] * 1000000)); $p->exec("COMMIT");';
    $proc = proc_open([$php, '-r', $code, $db, $ready, (string) $secs], [], $pipes);
    for ($i = 0; $i < 200 && !is_file($ready); $i++) { usleep(50000); }
    t_ok(is_file($ready), 'the other process holds the write lock');
    return $proc;
};
// A short busy_timeout here, so the test takes seconds; the product waits 10.
Database::get()->exec('PRAGMA busy_timeout=1000');
t_eq([1, 2, 4, 8, 16], Database::$busyWaits, 'the product waits 31 seconds in all between tries, each try with its own busy_timeout');

$job = function () {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => '/home']);
};

// ── 1. The lock outlasts one busy_timeout: the ending still lands ────────────
$id = $job();
Database::insert('threats', ['scan_job_id' => $id, 'file_path' => '/home/a/x.php', 'threat_name' => 'T', 'status' => 'active']);
Database::$busyWaits = [0.5, 1, 2];
$p = $hold(3.0);
$t = microtime(true);
Scanner::finishJob($id, [], ['acct: 3 file(s) not fully checked by the rules (x.php)'], 1, 1000);
$took = microtime(true) - $t;
proc_close($p);
$r = Database::fetchOne('SELECT status, threats_found, stop_reason, finished_at FROM scan_jobs WHERE id=?', [$id]);
t_ok($took > 1.0, sprintf('it really met the lock (%.1f s)', $took));
t_eq('incomplete', $r['status'], 'A SCAN THAT READ EVERYTHING ENDS AS ERROR WHEN ANOTHER WRITER HOLDS THE LOCK');
t_eq(1, (int) $r['threats_found'], 'its count comes from the saved findings');
t_contains((string) $r['stop_reason'], 'not fully checked', 'and its list of accounts not fully read is kept');
t_ok((int) $r['finished_at'] > 0, 'it has an end time');
t_ok((int) Database::setting('last_scan', '0') > 0, 'the last-scan time is written');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM cron_log WHERE job_name=? AND status='ok'", ['scan_' . $id])['c'], 'and the cron log says it finished');

// ── 2. The lock outlasts every try: the row says what failed ─────────────────
$id = $job();
Database::query('UPDATE scan_jobs SET stop_reason=? WHERE id=?', ['acct: 2 file(s) not fully checked', $id]);
Database::$busyWaits = [0.2];
$p = $hold(4.0);
$err = null;
try { Scanner::finishJob($id, [], [], 1, 1000); } catch (Throwable $e) { $err = $e; }
t_ok($err !== null, 'past every try the ending fails, and says so, rather than claiming success');
t_contains($err ? $err->getMessage() : '', 'while saving the', 'the failure names the step that failed');
t_eq('running', Database::busyRetry(function () use ($id) {
    return Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$id])['status']; }), 'nothing was half-written');
Database::$busyWaits = [0.5, 1, 2, 4];
Scanner::failJob($id, $err ?? new RuntimeException('x'), 1000);       // still under the lock: it waits too
proc_close($p);
$r = Database::fetchOne('SELECT status, stop_reason, finished_at FROM scan_jobs WHERE id=?', [$id]);
t_eq('error', $r['status'], 'the job ends as error, not running');
t_contains((string) $r['stop_reason'], 'database is locked', 'THE JOB ROW SAYS WHY IT FAILED; 12706 SAID NOTHING');
t_contains((string) $r['stop_reason'], 'not fully checked', 'and what it already said is kept');
t_ok((int) $r['finished_at'] > 0, 'it has an end time');

// ── 3. Only a lock is retried ────────────────────────────────────────────────
$n = 0;
try { Database::busyRetry(function () use (&$n) { $n++; Database::query('SELECT * FROM no_such_table'); }); } catch (PDOException $e) {}
t_eq(1, $n, 'any other database error fails at once, not five times');
$n = 0;
Database::$busyWaits = [0.01, 0.01];
$r = Database::busyRetry(function () use (&$n) {
    if (++$n < 3) { throw new PDOException('SQLSTATE[HY000]: General error: 5 database is locked'); }
    return 'ok';
});
t_eq(['ok', 3], [$r, $n], 'a lock is tried again, and the third try returns its result');

// ── 4. A lost log line after the status is saved is not a failed scan ────────
$id = $job();
Database::$busyWaits = [];
Database::get()->exec('CREATE TEMP TRIGGER no_log BEFORE INSERT ON cron_log BEGIN SELECT RAISE(FAIL, \'database is locked\'); END');
Scanner::finishJob($id, [], [], 1, 1000);
Database::get()->exec('DROP TRIGGER no_log');
t_eq('done', Database::fetchOne('SELECT status FROM scan_jobs WHERE id=?', [$id])['status'], 'a scan whose status was saved stays done when only the cron log fails');

// ── 5. The worker uses them ──────────────────────────────────────────────────
$w = (string) file_get_contents($ctx['repo'] . '/backend/cron/scan.php');
t_contains($w, 'Scanner::finishJob(', 'scan.php ends the job through finishJob, which retries');
t_contains($w, 'Scanner::failJob(', 'and records a failure through failJob, which keeps the reason');
