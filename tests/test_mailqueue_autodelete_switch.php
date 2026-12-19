<?php
/**
 * SERV-101: the 72-hour mail queue clean-up had no switch, and was on for
 * every new install.
 *
 * MailQueue::pruneStale() deletes queued mail older than 72 hours, hourly, up
 * to 500 messages a run. It was asked for on one server with a 93,255-message
 * queue. But the seed wrote mq_autodelete = '1' on every install, and three
 * readers (the seed, the scheduler, pruneStale) fell back to '1' when the row
 * was missing. On a pilot host the first pass could run within minutes of
 * installing and delete customer mail nobody had looked at. Deleted mail
 * cannot be recovered. The only way to turn it off was the generic settings
 * API -- the panel had no control.
 *
 * Now: off for new installs, a missing row reads as off everywhere, and Mail
 * Settings has the switch and the age. A server that already has the row
 * keeps its value (INSERT OR IGNORE), so the server that asked for it still
 * gets it.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

require_once $repo . '/backend/lib/MailQueue.php';
require_once $repo . '/backend/lib/MailGuard.php';

$db = Database::get();

// ── A fresh install: what does the seed leave behind? ──────────────────────
$row = $db->query("SELECT value FROM settings WHERE key = 'mq_autodelete'")
          ->fetchColumn();
t_eq('0', (string)$row,
     'a NEW install seeds the clean-up OFF -- on means customer mail can be '
   . 'deleted within the first hour of installing');

$r = MailQueue::pruneStale();
t_eq(false, $r['enabled'], 'and pruneStale() on a fresh install reports itself off');
t_eq(0, $r['examined'], 'and does not even list the queue');

// ── A missing row is off, in every reader ──────────────────────────────────
$db->exec("DELETE FROM settings WHERE key = 'mq_autodelete'");
t_eq(false, MailQueue::pruneStale()['enabled'],
     'a missing row reads as OFF in pruneStale(), matching the seed');
t_eq(false, MailGuard::settings()['queue_autodelete'],
     'and the panel shows it off -- the panel must not say off while the '
   . 'scheduler deletes, or the reverse');
$sched = t_code($repo . '/backend/cron/scheduler.php');
t_contains($sched, "setting('mq_autodelete', '0')",
     'and the scheduler\'s own guard falls back to off as well');
t_ok(strpos($sched, "setting('mq_autodelete', '1')") === false,
     'with no reader left that falls back to on');

// ── An existing server keeps what it had ───────────────────────────────────
Database::setSetting('mq_autodelete', '1');
// Re-running the migrations is what an update does.
$m = new ReflectionMethod('Database', 'migrate');
$m->setAccessible(true);
$m->invoke(null, $db);
t_eq('1', (string)Database::setting('mq_autodelete', '0'),
     'an UPDATE does not switch the clean-up off on a server that turned it '
   . 'on -- the seed is INSERT OR IGNORE, not a reset');

// ── The panel switch: save, read back, and the prune obeys ─────────────────
$s = MailGuard::saveSettings(['queue_autodelete' => false]);
t_eq('0', $s['saved']['queue_autodelete'] ?? null, 'the panel can switch it off');
t_eq(false, MailGuard::settings()['queue_autodelete'], 'and it reads back off');
t_eq(false, MailQueue::pruneStale()['enabled'],
     'and the prune itself is off -- the switch governs the thing that deletes, '
   . 'not a copy of the setting nobody reads');

MailGuard::saveSettings(['queue_autodelete' => true]);
t_eq(true, MailGuard::settings()['queue_autodelete'], 'and back on');
t_eq(true, MailQueue::pruneStale(null, 1)['enabled'] ?? null,
     'and the prune sees it on');

// ── The age: clamped the same way pruneStale clamps it ─────────────────────
$s = MailGuard::saveSettings(['queue_max_age_hours' => 1]);
t_eq('24', $s['saved']['queue_max_age_hours'] ?? null,
     '1 hour is saved as 24 -- the floor pruneStale() enforces, so the panel '
   . 'shows the age that will actually be used');
t_ok(isset($s['rejected']['queue_max_age_hours']),
     'and the operator is told it was adjusted');
t_eq(24, MailGuard::settings()['queue_max_age_hours'], 'reads back as 24');

$s = MailGuard::saveSettings(['queue_max_age_hours' => 'abc']);
t_ok(isset($s['rejected']['queue_max_age_hours']), 'a non-number is refused');
t_eq(24, MailGuard::settings()['queue_max_age_hours'], 'and changes nothing');

MailGuard::saveSettings(['queue_max_age_hours' => 96]);
t_eq(96, MailGuard::settings()['queue_max_age_hours'], 'a sane value is kept');
t_eq([24, 8760], MailGuard::settings()['ranges']['queue_max_age_hours'] ?? null,
     'and the range is sent to the panel, shown before anything is rejected');

$s = MailGuard::saveSettings(['hourly' => 500]);
t_ok(!isset($s['saved']['queue_autodelete']),
     'saving other mail settings does not touch the clean-up switch');
t_eq(true, MailGuard::settings()['queue_autodelete'], 'which stays as it was');

// ── The panel has the controls, wired both ways ────────────────────────────
$html = (string) file_get_contents($repo . '/frontend/index.html');
t_contains($html, 'id="mg-set-mq-autodelete"', 'Mail Settings has the switch');
t_contains($html, 'id="mg-set-mq-age"', 'and the age field');

$js   = t_js($repo . '/frontend/js/app.js');
$load = t_fn_body($js, 'loadMailSettings', 'js');
$save = t_fn_body($js, 'saveMailSettings', 'js');
t_contains($load, 'queue_autodelete', 'the switch is loaded from the server');
t_contains($load, 'queue_max_age_hours', 'and the age');
t_contains($save, 'queue_autodelete', 'and both are saved');
t_contains($save, 'queue_max_age_hours', 'both');
t_contains($save, ".checked : undefined",
     'a page without the switch sends nothing, rather than false -- which '
   . 'would silently turn the clean-up off on a server that wants it');

