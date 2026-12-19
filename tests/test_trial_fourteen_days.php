<?php
/**
 * The trial is 14 days (SERV-99).
 *
 * Decided 14 Dec 2026: 14-day trial instead of 3; the code still said 3.
 * Counted from the first install, as before: an install 10 days old with no
 * key has 4 days left, one 15 days old has none, and a key ever entered still
 * ends it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
t_eq(14, License::TRIAL_DAYS, 'the trial is 14 days, as decided on 14 December');
@unlink(License::markerPath());
Database::setSetting('installed_at', (string) (time() - 10 * 86400));
t_eq(4, License::trialDaysLeft(), 'an install 10 days old has 4 days left (with 3 days it had ended)');
Database::setSetting('installed_at', (string) (time() - 15 * 86400));
@unlink(License::markerPath());
t_eq(0, License::trialDaysLeft(), 'one 15 days old has none: the longer trial is not a fresh one');
$html = (string) file_get_contents($ctx['repo'] . '/frontend/index.html');
t_ok(strpos($html, '<span id="trial-days">3</span>') === false, 'the banner no longer starts at 3');
