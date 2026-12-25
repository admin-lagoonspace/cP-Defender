<?php
/**
 * SERV-216: after a pause, the quarantine sweep reported a clock fault.
 *
 * Prod's quarantine_clean_schedule was off from 22 Dec until 4.42.4 shipped
 * (an archive had been deleted from quarantine early, see 4.42.4). When it
 * was switched back on, the first sweep refused, which is right: one clean-up
 * after a long gap could be a clock set months ahead, and that would delete
 * everything held. But it said "the clock has moved forward N days", which
 * reads as a broken server clock when nothing was wrong except the pause.
 *
 * The guard is unchanged (nothing deleted or retired until three runs agree
 * over two days). Only the words change: a forward gap names the last
 * clean-up and says a pause or a server that was off looks like this; a clock
 * that went back still says so.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = $ctx['sandbox'];
$DAY = 86400;
Database::setSetting('auto_quarantine', '1');
Database::setSetting('quarantine_retention_days', '7');
Database::setSetting('quarantine_clean_schedule', 'daily');
$dir = "$sb/q216/quarantine";
@mkdir($dir, 0700, true);
Database::setSetting('quarantine_dir', $dir);
Database::setSetting('quarantine_known_dirs', '[]');
Database::setSetting('quarantine_upgrade_at', (string) time());
Database::setSetting('quarantine_reconciled_at', '0');
Database::setSetting('quarantine_clock', '');
Scanner::sweepQuarantine();                     // a clean-up today: the trusted clock is now

$f = "$sb/q216/site/old.php";
@mkdir(dirname($f), 0777, true);
file_put_contents($f, 'held');
$id = Database::insert('threats', ['file_path' => $f, 'threat_name' => 'T', 'severity' => 'low', 'status' => 'active',
    'detected_at' => time() - 20 * $DAY, 'hash' => hash_file('sha256', $f)]);
$r = (new Scanner())->quarantine($f, $id);
t_ok(!empty($r['dest']) && is_file($r['dest']), 'fixture: the file is in quarantine');

// The schedule was paused for 12 days, then switched back on.
$t = time() + 12 * $DAY;
Quarantine::$clock = function () use ($t) { return $t; };
$s = Scanner::sweepQuarantine();
$err = (string) $s['error'];
clearstatcache();
t_ok(is_file($r['dest']), 'the safety stays: the first sweep after a 12-day gap deletes nothing, though the file is past its 7 days');
t_ok(strpos($err, 'moved forward') === false, 'it no longer calls a pause "the clock has moved forward": ' . $err);
t_ok(strpos($err, 'the last clean-up was 12 days ago') !== false, 'it names how long ago the last clean-up was: ' . $err);
t_ok(strpos($err, 'paused') !== false && strpos($err, 'clock set ahead') !== false,
     'and says a pause is the usual reason, while a clock set ahead looks the same');
t_ok(strpos($err, 'nothing was deleted or retired') !== false && strpos($err, '(1 so far)') !== false,
     'it still says nothing was deleted, and how many agreeing runs it has');
t_ok(strpos((string) (Quarantine::lastSweep()['error'] ?? ''), 'the last clean-up was') !== false,
     'the panel shows the same words');

// A clock that went back is still called that.
$t2 = time() - 2 * $DAY;
Database::setSetting('quarantine_clock', json_encode(['at' => time()]));
Quarantine::$clock = function () use ($t2) { return $t2; };
$err2 = (string) Scanner::sweepQuarantine()['error'];
t_ok(strpos($err2, 'the clock has moved back 2 days') !== false, 'a clock that went back still says so: ' . $err2);
Quarantine::$clock = null;
