<?php
/**
 * The look-alike folder review event leads to its file list (Shakaal 1,
 * minor 42, 19 Dec 2026).
 *
 * SERV-133 writes one high event listing the files 4.41.2's look-alike folder
 * rule quarantined. The list was only in the event's raw_data, which no page
 * shows, and the event said "Check each in Quarantine", where they could be
 * found only by filtering on the rule name. The list with a Restore button per
 * file is under Settings (loadTwinTaken). The event now links there, and its
 * text says where to look. The list is read from the threats table, so it
 * stays even when the event is pruned.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');

$ev = t_fn_body($js, 'renderEventsTable');
t_contains($ev, "e.type === 'twin_dir_taken_review' ? TWIN_TAKEN_LINK : ''", 'the review event, on the dashboard and on Events, has a link to the files');
t_contains($js, 'onclick="goTwinTaken()">Show the files</button>', 'a fixed button: nothing from the event is put into the markup');
$go = t_fn_body($js, 'goTwinTaken');
t_contains($go, "openPage('settings')", 'it opens Settings');
t_contains($go, 'loadTwinTaken()', 'loads the list');
t_contains($go, "getElementById('prevent-twin-taken')", 'and brings the list into view');
t_contains((string) file_get_contents($ctx['repo'] . '/frontend/index.html'), 'id="prevent-twin-taken"', 'where the list is drawn');
t_contains(t_fn_body($js, 'loadTwinTaken'), "htBtn('Restore'", 'each file in it has a Restore button');

$db = (string) file_get_contents($ctx['repo'] . '/backend/lib/Database.php');
t_ok(strpos($db, 'Check each in Quarantine') === false, 'the event no longer sends the operator to Quarantine to find them');
t_contains($db, 'in the list under Settings (Show the files)', 'it says where the list is');
