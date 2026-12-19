<?php
/**
 * Every tiers.tsv row has a tier the gate knows (finding 43, 4.41.3 gate).
 *
 * cross_account_acl, the regression test for Shakaal 2's blocker #40, was
 * classified "blocker". run.sh runs critical, major and cosmetic only and
 * check-gate requires critical and major only, so the test was classified,
 * passed the "every test has a tier" check, and was never run by any gate.
 * It is now critical, and run.sh refuses a tiers.tsv with any other name.
 */
require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
$rows = array_slice(preg_split('/\R/', trim((string) file_get_contents("$repo/tests/tiers/tiers.tsv"))), 1);
$bad = [];
foreach ($rows as $r) {
    $c = explode("\t", $r);
    if (count($c) >= 3 && !in_array($c[0], ['critical', 'major', 'cosmetic'], true)) { $bad[] = $c[2] . ' (' . $c[0] . ')'; }
}
t_eq([], $bad, 'every row is critical, major or cosmetic: any other name is never run by the gate');
$acl = array_values(array_filter($rows, function ($r) { return strpos($r, "\tunit\tcross_account_acl\t") !== false; }));
t_ok(count($acl) === 1 && strpos($acl[0], "critical\t") === 0, 'the blocker #40 regression test is critical, so every gate runs and requires it');
$sh = (string) file_get_contents("$repo/tests/tiers/run.sh");
$check = strpos($sh, '$1!="critical" && $1!="major" && $1!="cosmetic"');
t_ok($check !== false && strpos($sh, 'exit 2', $check) !== false && $check < strpos($sh, 'want_tier "$t" || continue'),
     'run.sh refuses (exit 2) a tiers.tsv with an unknown tier before choosing what to run');
