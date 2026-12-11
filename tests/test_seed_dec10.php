<?php
/**
 * The December 10 fingerprints ship as hashes only, and none of them is a
 * file any clean site also has (SERV-45 Acceptance 2).
 *
 * 142 sha256 values came out of the December 10 clean-up. An exact match on
 * one of them is quarantined with auto_prevent on and is exempt from the
 * 499-file mass bound, so a single wrong hash -- the empty file, a WordPress
 * core file, a plugin file -- would be moved out of every site that has it,
 * unbounded. Before shipping, each was screened against the empty file, every
 * WordPress release 6.0-7.2 (19,662 distinct core files) and the plugin
 * gate's corpus (31,753 files); 16 were already in the SERV-39 list and were
 * not duplicated; 126 were added.
 *
 * The core and corpus screens need downloads and live in the gate; this file
 * pins what can be checked offline.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$seed = json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/learned-seed.json'), true);
t_ok(is_array($seed), 'the shipped seed is valid JSON');
$b = array_values(array_filter($seed, function ($r) { return ($r['from'] ?? '') === 'web-shell-kit-2026-12b'; }));
t_eq(126, count($b), '126 December 10 fingerprints ship: 142 less the 16 already in the SERV-39 list');

$all = [];
foreach ($seed as $r) { if (($r['kind'] ?? '') === 'exact') { $all[] = strtolower((string) $r['value']); } }
t_eq(count($all), count(array_unique($all)), 'no fingerprint is shipped twice, so none is counted twice in a report');

$empty = hash('sha256', '');
t_ok(!in_array($empty, $all, true), 'the empty file is not a fingerprint: it would match every empty index.php on the server');

$bad = 0;
foreach ($b as $r) {
    if (($r['kind'] ?? '') !== 'exact' || !preg_match('/^[0-9a-f]{64}$/', (string) ($r['value'] ?? ''))) { $bad++; }
    // Hashes only: no file name, path, account or domain in what ships.
    if (preg_match('#/|\\\\|\.php|\.com|home|public_html#i', (string) ($r['example'] ?? ''))) { $bad++; }
}
t_eq(0, $bad, 'every December 10 row is an exact sha256 with no name, path, account or domain in it');

require_once $ctx['repo'] . '/backend/lib/Prevent.php';
t_ok(in_array('web-shell-kit-2026-12b', Prevent::KIT_FROM, true),
     'the new list is one auto_prevent acts on, or shipping it would only add reports');
