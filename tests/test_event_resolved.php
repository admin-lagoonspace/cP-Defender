<?php
/**
 * An open security event is shown as open, on every PHP version.
 *
 * Found by Shakaal on 2026-12-04 while testing the 4.39.2 reskin, on PHP 7.4.
 * The defect is older than the reskin. PDO-sqlite before PHP 8.1 returns
 * integer columns as strings, so an open event arrives in the browser as
 * resolved: "0". The events table tested `e.resolved`, and "0" is truthy in
 * JavaScript. Every open event got a grey "Resolved" badge and no Resolve
 * button, while the database held resolved=0 for all three and the header
 * above the table said "3 unresolved".
 *
 * On a security product, "Resolved" is a claim that someone dealt with it. It
 * was being made about events nobody had looked at.
 */

require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
$js = (string) file_get_contents($repo . '/frontend/js/app.js');

// ── The premise: what this PHP actually hands the browser ───────────────────
// On 7.4 this is the string "0"; on 8.1+ the integer 0. The fix has to be
// right for both, which is why the JS reads it with Number() rather than
// trusting either type.
if (extension_loaded('pdo_sqlite')) {
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('CREATE TABLE security_events (id INTEGER PRIMARY KEY, resolved INTEGER DEFAULT 0)');
    $pdo->exec('INSERT INTO security_events (resolved) VALUES (0)');
    $row = $pdo->query('SELECT resolved FROM security_events')->fetch(PDO::FETCH_ASSOC);
    $type = gettype($row['resolved']);
    t_ok(PHP_VERSION_ID >= 80100 ? $type === 'integer' : $type === 'string',
        'PHP ' . PHP_VERSION . ' returns an open event\'s resolved as ' . $type
      . ' -- the JS must not depend on which');
}

// ── The helper ──────────────────────────────────────────────────────────────
$helper = t_fn_body($js, 'eventResolved');
t_ok($helper !== '', 'app.js has one place that decides whether an event is resolved');
t_contains($helper, 'Number(', 'and it reads the value as a number, so "0" is open and "1" is resolved');

// Mirror of the helper, run against both shapes the API can send. There is
// no JavaScript engine in the test image, so this pins the rule the helper
// implements; the browser check is done by hand in docker.
$asJs = function ($v): bool {
    // Number(x) > 0, for the values PDO produces.
    return is_numeric($v) && (float) $v > 0;
};
foreach ([['0', false], [0, false], ['1', true], [1, true]] as [$v, $want]) {
    t_eq($want, $asJs($v), 'resolved=' . var_export($v, true) . ' reads as '
       . ($want ? 'resolved' : 'OPEN, with a Resolve button'));
}

// ── Every reader uses it ────────────────────────────────────────────────────
$code = (string) preg_replace(['~/\*.*?\*/~s', '~(?<![:"\'])//[^\n]*~'], '', $js);
$outside = str_replace($helper, '', $code);
t_eq(0, preg_match_all('~\be\.resolved\b~', $outside),
    'nothing outside the helper reads e.resolved: a bare truthiness test is the '
  . 'check that read "0" as resolved');

$table = t_fn_body($js, 'renderEventsTable');
t_eq(2, substr_count($table, 'eventResolved(e)'),
    'the events table uses it for both the badge and the disabled checkbox');
t_ok(preg_match_all('~filter\(e => !eventResolved\(e\)\)~', $code) >= 2,
    'and the sidebar badge and dashboard count use it, so they agree with the table');
