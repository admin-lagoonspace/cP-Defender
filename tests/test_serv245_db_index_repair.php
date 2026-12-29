<?php
/**
 * SERV-245: damaged database indexes were found every night and left alone.
 *
 * The nightly `PRAGMA integrity_check` on a production server reported
 * "wrong # of entries in index" on the blocked-IP table. The product wrote a
 * log line and one event, and nothing on the dashboard said so. The repair
 * (REINDEX) is mechanical and was in the end done by hand. Lookups through a
 * damaged index can silently miss rows: on that table, an address the
 * firewall believes it blocked.
 *
 * What must hold:
 *   - index-only damage is rebuilt, AFTER a verified backup, and the check
 *     passes again;
 *   - no room for the backup: nothing is changed and the reason is shown;
 *   - page or tree damage is never "repaired" automatically: REINDEX cannot
 *     fix it and touching the file is a human's call;
 *   - every result reaches the dashboard (red banner) via db-health.json.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/DbRepair.php';

$db = Database::get();

/** Break idx_t245 the way real index damage looks: entries that do not match the table. */
function t245_break_index(): void
{
    $db = Database::get();
    $db->exec('DROP TABLE IF EXISTS t245');
    $db->exec('CREATE TABLE t245 (id INTEGER PRIMARY KEY, a TEXT, b TEXT)');
    $db->exec('CREATE INDEX idx_t245 ON t245(a)');
    $ins = $db->prepare('INSERT INTO t245 (a, b) VALUES (?, ?)');
    for ($i = 0; $i < 200; $i++) { $ins->execute(['a' . $i, 'b' . $i]); }
    // The index's recorded definition now disagrees with what is stored in it.
    $db->exec('PRAGMA writable_schema = ON');
    $db->exec("UPDATE sqlite_master SET sql = 'CREATE INDEX idx_t245 ON t245(b)' WHERE name = 'idx_t245'");
    $db->exec('PRAGMA writable_schema = OFF');
    Database::close();
}

function t245_backups(): array { return glob(DbRepair::backupDir() . '/serverscrub-*.db') ?: []; }

// ── 1. A corrupted index ───────────────────────────────────────────────────
t245_break_index();
$chk = Database::integrityCheck(50);
t_eq(false, $chk['ok'], 'the harness really damaged the index (else every check below is hollow)');
$c = DbRepair::classify($chk['problems']);
t_eq('index', $c['kind'], 'real index damage is classified as index-only: ' . implode(' | ', array_slice($chk['problems'], 0, 2)));
t_eq(['idx_t245'], $c['indexes'], 'and names the one damaged index, not the whole database');

$h = DbRepair::nightly($chk);
t_ok(isset($h['repair_result']), 'THE NIGHTLY CHECK REPAIRS: it used to log the damage and stop');
t_eq(true, $h['repair_result']['ok'] ?? null, 'the rebuild worked: ' . ($h['repair_result']['error'] ?? ''));
t_eq(true, Database::integrityCheck(50)['ok'], 'and the integrity check passes again afterwards');
t_eq(true, DbRepair::status()['ok'], 'so the dashboard banner clears');
$bk = $h['repair_result']['backup'] ?? '';
t_ok($bk !== '' && is_file($bk), 'A BACKUP WAS TAKEN FIRST, and is kept');
$bdb = new PDO('sqlite:' . $bk);
t_eq('ok', (string) $bdb->query('PRAGMA integrity_check')->fetchColumn(), 'the backup itself is a sound database');
t_eq(200, (int) $bdb->query('SELECT COUNT(*) FROM t245')->fetchColumn(), 'with every row of the damaged table');
t_eq((int) Database::get()->query('SELECT COUNT(*) FROM settings')->fetchColumn(),
     (int) $bdb->query('SELECT COUNT(*) FROM settings')->fetchColumn(), 'and every product table (settings rows match)');
$bdb = null;
$ev = Database::fetchOne("SELECT severity, description FROM security_events WHERE type = 'database_corruption' ORDER BY id DESC LIMIT 1");
t_contains((string) ($ev['description'] ?? ''), 'rebuilt', 'the repair is on the record, with the backup path');

// ── 1b. Missing entries: the common damage, and the one 7286e1ac failed on ─
// Rows written while the index was unknown to SQLite are absent from it. A
// plain COUNT(*) may answer through that index (the smallest b-tree), so the
// backup check compared 150,000 table rows with 128,573 index entries, refused
// with "backup did not verify", changed nothing and blamed the backup.
function t245_missing_entries(): void
{
    $db = Database::get();
    $db->exec('DROP TABLE IF EXISTS t245m');
    // Wide rows, as in threats: SQLite then answers COUNT(*) from the smaller index b-tree.
    $db->exec('CREATE TABLE t245m (id INTEGER PRIMARY KEY, a TEXT, wide TEXT)');
    $db->exec('CREATE INDEX idx_t245m ON t245m(a)');
    $db->beginTransaction();
    $ins = $db->prepare('INSERT INTO t245m (a, wide) VALUES (?, ?)');
    for ($i = 0; $i < 3000; $i++) { $ins->execute(['a' . $i, str_repeat('w', 400)]); }
    $db->commit();
    Database::close();
    $p = new PDO('sqlite:' . SG_DB); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $p->exec('PRAGMA writable_schema = ON');
    $row = $p->query("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master WHERE name = 'idx_t245m'")->fetch(PDO::FETCH_NUM);
    $p->exec("DELETE FROM sqlite_master WHERE name = 'idx_t245m'");
    $p = null;
    $p = new PDO('sqlite:' . SG_DB); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $p->beginTransaction();
    for ($i = 0; $i < 700; $i++) { $p->exec("INSERT INTO t245m (a, wide) VALUES ('late$i', '" . str_repeat('w', 400) . "')"); }
    $p->commit();
    $p = null;
    $p = new PDO('sqlite:' . SG_DB); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $p->exec('PRAGMA writable_schema = ON');
    $p->prepare('INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES (?, ?, ?, ?, ?)')->execute($row);
    $p = null;
}
t245_missing_entries();
$chk = Database::integrityCheck(50);
t_eq(false, $chk['ok'], 'the harness left 700 rows missing from idx_t245m');
t_eq('index', DbRepair::classify($chk['problems'])['kind'], 'missing entries are index-only damage: ' . implode(' | ', array_slice($chk['problems'], 0, 1)));
$plain = (int) Database::get()->query('SELECT COUNT(*) FROM t245m')->fetchColumn();
t_eq(3000, $plain, 'and a plain COUNT(*) really answers from the damaged index, 3000 of 3700: the trap 7286e1ac fell into is live');
$h = DbRepair::nightly($chk);
t_eq(true, $h['repair_result']['ok'] ?? null,
     'MISSING ENTRIES ARE REPAIRED: the backup check counts the table, not the damaged index ('
   . ($h['repair_result']['error'] ?? '') . ')');
t_eq(true, Database::integrityCheck(50)['ok'], 'and the check passes afterwards');
$bdb = new PDO('sqlite:' . ($h['repair_result']['backup'] ?? ''));
t_eq(3700, (int) $bdb->query('SELECT COUNT(*) FROM t245m NOT INDEXED')->fetchColumn(), 'the backup holds all 3700 rows, the 700 the index lost included');
$bdb = null;

// ── 2. The same damage with no room for the backup ─────────────────────────
t245_break_index();
$chk = Database::integrityCheck(50);
$before = count(t245_backups());
DbRepair::$freeBytes = function () { return 1048576.0; };            // 1 MB free
$h = DbRepair::nightly($chk);
DbRepair::$freeBytes = null;
t_eq(false, $h['repair_result']['ok'] ?? null, 'NO DISK SPACE: the repair refuses rather than rebuilding without a backup');
t_contains($h['repair_result']['error'] ?? '', 'not enough disk space', 'and says why, in words an operator can act on');
t_eq(false, Database::integrityCheck(50)['ok'], 'nothing was changed: the damage is still there to be repaired properly');
t_eq($before, count(t245_backups()), 'and no half-written backup was left behind on a full disk');
$st = DbRepair::status();
t_eq(false, $st['ok'], 'THE BANNER STAYS RED while the damage is unrepaired');
t_eq(true, $st['repairable'], 'with the one-click repair still offered');
t_contains((string) ($st['repair']['error'] ?? ''), 'disk space', 'and the failed attempt shown on it');

// One click, with room: the same path the panel's button takes.
$r = DbRepair::repairIndexes('test');
t_eq(true, $r['ok'], 'the one-click repair works once there is room: ' . $r['error']);
t_eq(true, Database::integrityCheck(50)['ok'], 'and leaves a sound database');

// ── 3. The operator turned automatic repair off ────────────────────────────
t245_break_index();
Database::setSetting('db_auto_reindex', '0');
$h = DbRepair::nightly(Database::integrityCheck(50));
t_ok(!isset($h['repair_result']), 'db_auto_reindex=0 is honoured: flagged, not touched');
t_eq(true, $h['repairable'], 'but still offered as one click');
Database::setSetting('db_auto_reindex', '1');
DbRepair::repairIndexes('test');

// ── 4. Page damage: never "repaired" ───────────────────────────────────────
// Real messages from a real damaged file: a scratch database with one page
// overwritten, so the classifier is tested on what SQLite actually says.
$scratch = sys_get_temp_dir() . '/t245-' . getmypid() . '.db';
@unlink($scratch);
$s = new PDO('sqlite:' . $scratch);
$s->exec('PRAGMA page_size = 1024');
$s->exec('CREATE TABLE p (id INTEGER PRIMARY KEY, v TEXT)');
$s->exec('CREATE INDEX idx_p ON p(v)');
$s->beginTransaction();
for ($i = 0; $i < 400; $i++) { $s->exec("INSERT INTO p (v) VALUES ('" . str_repeat('x', 40) . $i . "')"); }
$s->commit();
$s = null;
$fh = fopen($scratch, 'r+b');
fseek($fh, 1024 * 4 + 8);                                      // inside page 5, past its header
fwrite($fh, str_repeat("\xff", 600));
fclose($fh);
$probs = [];
try {
    $s = new PDO('sqlite:' . $scratch);
    $probs = array_values(array_filter(array_map('strval', $s->query('PRAGMA integrity_check(50)')->fetchAll(PDO::FETCH_COLUMN))));
} catch (Throwable $e) { $probs = [$e->getMessage()]; }
$s = null;
@unlink($scratch);
t_ok($probs && $probs !== ['ok'], 'the harness really damaged a page (' . count($probs) . ' problems)');
t_eq('page', DbRepair::classify($probs)['kind'], 'PAGE DAMAGE IS NOT INDEX DAMAGE: ' . implode(' | ', array_slice($probs, 0, 2)));

$before = count(t245_backups());
$h = DbRepair::nightly(['ok' => false, 'problems' => $probs]);
t_ok(!isset($h['repair_result']), 'page damage is never repaired automatically');
t_eq(false, $h['repairable'], 'and no repair button is offered for it');
t_contains($h['advice'], 'db-check', 'the banner points at the manual rebuild steps instead');
t_eq($before, count(t245_backups()), 'nothing was written');
$r = DbRepair::repairIndexes('test');
t_eq(false, $r['ok'], 'a forced one-click repair on page damage is refused too');
t_contains($r['error'], 'not confined to indexes', 'with the reason');
t_eq('unique', DbRepair::classify(['non-unique entry in index idx_x'])['kind'],
     'duplicates in a UNIQUE index are not "rebuilt": REINDEX would fail on them');
t_eq('page', DbRepair::classify(['row 5 missing from index idx_a', 'Page 9 is never used'])['kind'],
     'index damage plus anything else is treated as the worse of the two');
DbRepair::record(Database::integrityCheck(50));

// ── 5. Wiring ──────────────────────────────────────────────────────────────
$sched = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_contains($sched, 'DbRepair::nightly(', 'the nightly dbcheck task calls the repair, not just the log line');
t_ok(preg_match("~^require_once SG_ROOT \\. '/backend/lib/DbRepair\\.php';~m", $sched) === 1,
     'and loads it at the top of the cron script (an inline require does not count)');
$api = (string) file_get_contents($repo . '/backend/api/index.php');
t_contains($api, "'db_health' => DbRepair::status()", 'the dashboard payload carries the result for the red banner');
t_contains(t_fn_body($api, 'routeDashboard', 'php'), "case 'db-repair'", 'the one-click repair has a route');
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
t_contains($js, 'renderDbHealth(data.db_health)', 'the dashboard renders the banner');
t_contains(t_fn_body($js, 'renderDbHealth', 'js'), 'h.repairable', 'and offers the button only for repairable damage');
t_contains((string) file_get_contents($repo . '/frontend/js/api.js'), "'dashboard/db-repair'", 'the button reaches the route');

