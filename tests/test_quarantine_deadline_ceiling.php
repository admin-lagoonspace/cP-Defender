<?php
/**
 * A customer's whole account archive was deleted from quarantine after five
 * days, with quarantine_retention_days set to 3650 (4.42.2, 22 Dec 04:33).
 *
 * Every automatic quarantine of a high or critical finding was given
 * policy_medium_days (5) as its deadline, whatever the retention said, so the
 * 3650 days applied to nothing. A ClamAV webshell hit on a 30 April backup
 * tar.gz quarantined it on 17 Dec, and the nightly sweep deleted it for good;
 * archives were meant to be reported, never moved. 633 files were held on prod
 * with such deadlines, 377 of them due on 12 Jan. The same sweep removed 5,038
 * dealt-with findings of the 14 Dec incident from the list: they were kept 7
 * days, a period shown nowhere (SERV-199).
 *
 * Here: retention is the ceiling; an archive or a report-only finding has no
 * deadline; what an older version dated is redone once, later and never
 * sooner; a deletion is a warning that names the files; findings stay a year.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Quarantine.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);
$DAY = 86400;
Database::setSetting('quarantine_retention_days', '3650');
Database::setSetting('policy_high_action', 'quarantine');
Database::setSetting('policy_medium_days', '5');
$sc = new Scanner();

$n = 0;
$mk = function (string $sev, string $name = 'Php.Webshell.Generic', string $ext = '.php') use ($sb, &$n): array {
    @mkdir("$sb/site", 0777, true);
    $f = "$sb/site/f" . (++$n) . $ext;
    file_put_contents($f, t_inert_payload('finding ' . $n));
    $id = Database::insert('threats', ['file_path' => $f, 'threat_name' => $name, 'severity' => $sev,
        'status' => 'active', 'detected_at' => time() - 60, 'hash' => hash_file('sha256', $f)]);
    return [$f, (int) $id];
};
$row = function (int $id) { return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]); };

// ── 1. Retention is the ceiling, and the floor ───────────────────────────────
foreach (['critical', 'high', 'medium', 'low'] as $sev) {
    [$f, $id] = $mk($sev);
    $sc->quarantine($f, $id, $sev);
    $r = $row($id);
    t_eq('quarantined', $r['status'], "$sev: quarantined");
    t_ok((int) $r['quarantine_expires_at'] - (int) $r['quarantined_at'] >= 3650 * $DAY - 60,
         "A $sev FILE QUARANTINED AUTOMATICALLY IS DUE BEFORE quarantine_retention_days (3650): it is kept the full time");
}
Database::setSetting('policy_medium_action', 'delete');
[$f, $id] = $mk('medium');
$sc->quarantine($f, $id, 'medium');
$r = $row($id);
t_eq(5 * $DAY, (int) $r['quarantine_expires_at'] - (int) $r['quarantined_at'], 'only an explicit policy_medium_action=delete shortens it, to policy_medium_days');
Database::setSetting('policy_medium_action', '');

// ── 2. An archive and a report-only finding get no deadline ──────────────────
foreach (['.tar.gz', '.zip', '.tar.gz.1'] as $ext) {
    t_eq(null, Quarantine::deadline(time(), 'critical', 'Php.Webshell.Generic', "/home/u/backup-4.30.2026$ext"),
         "AN ARCHIVE ($ext) IS GIVEN A DEADLINE: a customer's backup would be deleted from quarantine");
}
t_eq(null, Quarantine::deadline(time(), 'high', 'SG.Anomaly.deep', '/home/u/x'), 'a report-only finding is never due');
t_ok(Quarantine::deadline(time(), 'high', 'Php.Webshell.Generic', '/home/u/x.php') !== null, 'a script still is');

// ── 3. What 4.42.3 dated: redone once, later or removed, never sooner ────────
$past = time() - 3 * $DAY;
$old = function (string $sev, string $name, string $ext) use ($mk, $sc, $past) {
    [$f, $id] = $mk($sev, $name, $ext);
    $sc->quarantine($f, $id);
    Database::query('UPDATE threats SET detected_at=?, quarantined_at=?, quarantine_expires_at=? WHERE id=?', [$past - 6 * 86400, $past - 5 * 86400, $past, $id]);
    return [$id, (string) Database::fetchOne('SELECT quarantine_path FROM threats WHERE id=?', [$id])['quarantine_path']];
};
[$arch, $archQ] = $old('critical', 'Php.Webshell.Generic', '.tar.gz');
[$kit, $kitQ]   = $old('critical', 'Php.Webshell.Generic', '.php');
Database::query("DELETE FROM settings WHERE key='quarantine_redated_4424'");
Scanner::sweepQuarantine();
clearstatcache();
t_ok(is_file($archQ), 'THE ACCOUNT ARCHIVE DATED BY 4.42.3 IS DELETED BY THE FIRST SWEEP AFTER THE UPGRADE');
t_eq(null, $row($arch)['quarantine_expires_at'], 'and it has no deadline any more');
t_ok(is_file($kitQ), 'a script dated by 4.42.3 with five days is not deleted either');
t_ok((int) $row($kit)['quarantine_expires_at'] > time() + 3000 * 86400, 'it is kept for the retention');
t_eq(null, Quarantine::redateHeld(), 'the redating runs once');

// The sweep refuses an archive even with a deadline on record.
Database::query('UPDATE threats SET quarantine_expires_at=? WHERE id=?', [$past, $arch]);
Scanner::sweepQuarantine();
clearstatcache();
t_ok(is_file($archQ), 'an archive with a deadline written by anything else is still not deleted');

// ── 4. A deletion is a warning that names the file ───────────────────────────
[$f, $due] = $mk('low');
$sc->quarantine($f, $due);
$dueQ = (string) $row($due)['quarantine_path'];
Database::query('UPDATE threats SET detected_at=?, quarantined_at=?, quarantine_expires_at=? WHERE id=?', [$past - 2 * 86400, $past - 86400, $past, $due]);
$out = Scanner::sweepQuarantine();
clearstatcache();
t_ok(!is_file($dueQ), 'a file whose own deadline has passed is still deleted: the clean-up works');
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_ok(strpos($log, 'DELETED for good') !== false && strpos($log, basename($dueQ)) !== false,
     'the sweep writes a warning with the count and the path of what it deleted');
t_ok(strpos($log, '[WARN') !== false || strpos($log, 'WARN') !== false, 'as a warning, not an info line');

// ── 5. Dealt-with findings stay a year (SERV-199) ────────────────────────────
Database::query("DELETE FROM settings WHERE key='threat_retention_days'");
t_eq(365, Quarantine::findingDays(), 'findings are kept a year by default');
Database::setSetting('threat_retention_days', '7');
Database::query("DELETE FROM settings WHERE key='threat_retention_365_4424'");
Database::close();
Database::get();
t_eq('365', Database::setting('threat_retention_days'), 'the old 7-day seed on disk becomes a year on upgrade');
Database::setSetting('threat_retention_days', '90');
Database::query("DELETE FROM settings WHERE key='threat_retention_365_4424'");
Database::close();
Database::get();
t_eq('90', Database::setting('threat_retention_days'), 'a period somebody chose stays');
Database::setSetting('quarantine_reconciled_once', '1');
Database::setSetting('threat_retention_days', '1');
$old1 = (int) Database::insert('threats', ['file_path' => "$sb/site/gone.php", 'threat_name' => 'T', 'severity' => 'low',
    'status' => 'resolved', 'detected_at' => time() - 40 * $DAY, 'resolved_at' => time() - 40 * $DAY]);
Scanner::sweepQuarantine();
$log = (string) @file_get_contents(SG_LOGS . '/' . date('Y-m-d') . '.log');
t_eq(null, $row($old1), 'a dealt-with finding past the period leaves the list');
t_contains($log, 'dealt-with finding(s) older than 1 days removed', 'and the sweep warns how many left');

// ── 6. Settings show the period ──────────────────────────────────────────────
$html = (string) file_get_contents($ctx['repo'] . '/frontend/index.html');
t_contains($html, 'id="stor-threat-days"', 'Settings has a field for how long dealt-with findings are kept');
t_contains(t_fn_body((string) file_get_contents($ctx['repo'] . '/frontend/js/app.js'), 'saveStorageSettings'), 'threat_retention_days', 'and saving the page stores it');
