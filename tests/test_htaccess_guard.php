<?php
/**
 * A detection must not take a site's .htaccess away -- and must still be made.
 *
 * The automatic policy had no notion of the file. With auto_quarantine on, a
 * signature with "shell" in its name deleted a customer's .htaccess with no
 * copy, and any other name quarantined it: rewrites, PHP handler and access
 * rules gone, across every account the signature matched.
 *
 * Both halves are asserted here. The file stays, with its bytes, owner, mode
 * and mtime; and the finding is recorded, active, and raised at high severity.
 * Not quarantining must never become not detecting.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$work = $ctx['sandbox'] . '/homes';
@mkdir($work, 0777, true);

Database::setSetting('auto_quarantine', '1');
Database::setSetting('policy_high_action', 'delete');

$scanner = new Scanner();
$record  = new ReflectionMethod('Scanner', 'recordThreat');
if (PHP_VERSION_ID < 80100) { $record->setAccessible(true); }

const WP = "# BEGIN WordPress\nRewriteEngine On\nRewriteRule . /index.php [L]\n"
         . "AddHandler application/x-httpd-ea-php82 .php\n";

function ht_file(string $dir, string $name, string $body = WP): string {
    @mkdir($dir, 0777, true);
    $p = $dir . '/' . $name;
    file_put_contents($p, $body);
    @chmod($p, 0644);
    touch($p, 1700000000);
    clearstatcache();
    return $p;
}
function ht_state(string $p): array {
    clearstatcache();
    $s = @stat($p);
    return $s ? [file_get_contents($p), $s['uid'], $s['gid'], $s['mode'], $s['mtime']] : ['GONE'];
}
function ht_row(int $id): array {
    return Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]) ?: [];
}
function ht_events(string $p): array {
    return Database::fetchAll('SELECT * FROM security_events WHERE target=?', [$p]);
}
function ht_job(): int {
    return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'scan_path' => '/home',
                                                'status' => 'running', 'started_at' => time()]);
}
/** Through the scanner's own detection path, as a ClamAV match arrives. */
function ht_detect(string $p, string $sig, int $job = 0): int {
    global $scanner, $record;
    $job = $job ?: ht_job();
    $r = $record->invoke($scanner, $p, $sig, $job);
    return (int) ($r['id'] ?? 0);
}
/** A row only, with the policy applied by the caller. */
function ht_insert(string $p, string $sig, ?string $hash): int {
    return Database::insert('threats', [
        'file_path' => $p, 'threat_name' => $sig, 'threat_type' => 'test',
        'severity' => 'critical', 'status' => 'active', 'hash' => $hash, 'detected_at' => time()]);
}

// ── Left in place, recorded, and alerted on once ────────────────────────────
$p    = ht_file($work . '/a', '.htaccess');
$was  = ht_state($p);
$sigs = ['{HEX}php.cmdshell.test.1.UNOFFICIAL', 'Test.Redirect.Low'];
foreach ($sigs as $n => $sig) {
    $id = ht_detect($p, $sig);
    t_ok($id > 0, 'a malicious .htaccess is still recorded as a threat: ' . $sig);
    t_eq($was, ht_state($p), 'bytes, owner, mode and mtime are untouched: ' . $sig);
    t_eq('active', ht_row($id)['status'] ?? '', 'the finding stays active, not contained');
    t_eq(0, strpos((string) (ht_row($id)['action_taken'] ?? ''), 'flagged: .htaccess'),
        'and says why nothing was done');
    $ev = ht_events($p);
    t_eq($n + 1, count($ev), 'one event per signature');
    $last = end($ev);
    t_eq('high', $last['severity'] ?? '', 'at high severity, whatever the signature is called');
    t_contains((string) ($last['description'] ?? ''), $sig, 'naming the signature');
}
$again = ht_detect($p, $sigs[0]);
t_ok($again > 0, 'a rescan still detects it');
t_eq(2, count(ht_events($p)), 'a rescan of unchanged bytes adds no event');
$r = $scanner->applyThreatPolicy($p, $again, 'critical', $sigs[0]);
t_eq('flagged', $r['action'], 'contain-active on the same row is flagged, never contained');
t_eq(2, count(ht_events($p)), 'and adds no event either');

file_put_contents($p, WP . "# changed\n");
ht_detect($p, $sigs[0]);
t_eq(3, count(ht_events($p)), 'changed bytes are a new alert');

// A finding an operator dealt with, then the same bytes put back: new alert.
$q   = ht_file($work . '/back', '.htaccess');
$id  = ht_detect($q, $sigs[0]);
Database::query("UPDATE threats SET status='deleted', action_taken='delete' WHERE id=?", [$id]);
ht_detect($q, $sigs[0]);
t_eq(2, count(ht_events($q)), 'the same bytes returning after removal are alerted on again');

// No hash: nothing can show the bytes are the same, so it is not silenced.
$q = ht_file($work . '/nohash', '.htaccess');
foreach ([1, 2] as $n) {
    $scanner->applyThreatPolicy($q, ht_insert($q, 'Test.X', null), 'high', 'Test.X');
    t_eq($n, count(ht_events($q)), 'a finding with no hash is never taken as already alerted');
}

// ── A policy that fails must not cost the alert ─────────────────────────────
class ThrowingScanner extends Scanner {
    public function applyThreatPolicy(string $filePath, int $threatId, string $severity,
                                      string $threatName = '', int $jobId = 0): array {
        throw new RuntimeException('policy failed');
    }
}
$q = ht_file($work . '/throws', '.htaccess');
try { $record->invoke(new ThrowingScanner(), $q, 'Test.X', ht_job()); } catch (RuntimeException $e) {}
t_eq(1, count(ht_events($q)), 'the detection is alerted on even when the policy throws');

// ── 132 accounts, one signature ─────────────────────────────────────────────
$job = ht_job();
$kept = 0; $flagged = 0;
for ($i = 0; $i < 132; $i++) {
    $f  = ht_file($work . '/u' . $i, '.htaccess');
    $id = ht_detect($f, 'Test.Everywhere.Backdoor', $job);
    if (is_file($f)) { $kept++; }
    if (strpos((string) ht_row($id)['action_taken'], 'flagged: .htaccess') === 0) { $flagged++; }
}
t_eq(132, $kept, 'no account loses its .htaccess to one signature');
t_eq(132, $flagged, 'and every one of them is flagged');

// ── The whole-file hash exception ───────────────────────────────────────────
$md5 = '{MD5}web.redirect.htaccess.1.UNOFFICIAL';
foreach (['critical', 'low'] as $sev) {
    foreach (['5', '0'] as $days) {
        Database::setSetting('policy_medium_days', $days);
        $f  = ht_file($work . '/md5' . $sev . $days, '.htaccess', "Redirect 301 / http://x.invalid/\n");
        $id = ht_insert($f, $md5, hash_file('sha256', $f));
        $r  = $scanner->applyThreatPolicy($f, $id, $sev, $md5);
        t_eq('quarantined', $r['action'], "a whole-file match is quarantined, not deleted ($sev)");
        $copy = (string) (ht_row($id)['quarantine_path'] ?? '');
        t_ok($copy !== '' && is_file($copy), 'and the copy exists');
    }
}
Database::setSetting('policy_medium_days', '5');
$id = ht_detect($f2 = ht_file($work . '/md5scan', '.htaccess'), $md5);
t_ok(!is_file($f2), 'a whole-file match arriving from a scan is quarantined');
t_ok(count(ht_events($f2)) >= 1, 'and alerted on');

foreach (['changed' => str_repeat('0', 64), 'unhashed' => null] as $label => $hash) {
    $f = ht_file($work . '/md5' . $label, '.htaccess');
    $s = ht_state($f);
    $r = $scanner->applyThreatPolicy($f, ht_insert($f, $md5, $hash), 'critical', $md5);
    t_eq('flagged', $r['action'], "a whole-file match on a file that is $label is flagged");
    t_eq($s, ht_state($f), 'and not moved');
}
foreach (['Test.{MD5}x', '{md5}x', ''] as $sig) {
    $f = ht_file($work . '/notmd5', '.htaccess');
    $r = $scanner->applyThreatPolicy($f, ht_insert($f, $sig, hash_file('sha256', $f)), 'high', $sig);
    t_eq('flagged', $r['action'], 'only a name that starts {MD5} is the exception: ' . $sig);
}

$f  = ht_file($work . '/big', '.htaccess');
$fh = fopen($f, 'r+'); ftruncate($fh, SCAN_MAX_SIZE + 1); fclose($fh);
$r  = $scanner->applyThreatPolicy($f, ht_insert($f, $md5, str_repeat('0', 64)), 'high', $md5);
t_contains((string) ($r['reason'] ?? ''), 'too large', 'a file over the size cap is not hashed');
@unlink($f);

// ── Existing switches keep their own outcome ────────────────────────────────
Database::setSetting('auto_quarantine', '0');
$f  = ht_file($work . '/off', '.htaccess');
$id = ht_detect($f, $md5);
t_ok(is_file($f), 'auto_quarantine off: untouched, even for a whole-file match');
t_eq('', (string) ht_row($id)['action_taken'], 'with the existing outcome');
t_eq(1, count(ht_events($f)), 'and the detection is still alerted on');
Database::setSetting('auto_quarantine', '1');

SignatureFeeds::setAction('lmd', 'report');
$f = ht_file($work . '/report', '.htaccess');
$r = $scanner->applyThreatPolicy($f, ht_insert($f, 'rfxn.x', null), 'high', 'rfxn.x');
t_contains((string) $r['reason'], 'reported only', 'a report-only feed keeps its reason');
SignatureFeeds::setAction('lmd', 'disable');
$s = ht_state($f);
$r = $scanner->applyThreatPolicy($f, ht_insert($f, 'rfxn.x', null), 'high', 'rfxn.x');
t_eq($s, ht_state($f), 'a feed set to disable does not take the mode away');
t_eq('flagged', $r['action'], 'and the finding is flagged');
SignatureFeeds::setAction('lmd', 'report');

// ── What the name does and does not cover ───────────────────────────────────
foreach (['.htaccess', '.HTACCESS', '.HtAccess'] as $n) {
    $f = ht_file($work . '/case' . md5($n), $n);
    ht_detect($f, 'Test.Shell');
    t_ok(is_file($f), $n . ' is left in place');
}
$near = ['.htaccess.php', '.htaccess.bak', 'foo.htaccess', 'htaccess', '.htaccess~', '.htaccess5'];
if (DIRECTORY_SEPARATOR === '/') {
    array_push($near, '.htaccess ', ".htaccess\n", "\xc3\xa9.htaccess", "\xff.htaccess", 'x\\.htaccess');
}
foreach ($near as $n) {
    $f = ht_file($work . '/near', $n, t_inert_payload('near name'));
    ht_detect($f, 'Test.Shell');
    t_ok(!file_exists($f), 'a near-name is removed as before: ' . json_encode(bin2hex($n)) . " $n");
}
$f = ht_file($work . '/dir/.htaccess', 'shell.php', t_inert_payload('in a directory'));
ht_detect($f, 'Test.Shell');
t_ok(!file_exists($f), 'a file inside a directory named .htaccess is handled as before');
$f  = ht_file($work . '/a', 'beside.php', t_inert_payload('beside'));
$id = ht_detect($f, 'Test.Shell');
t_ok(!file_exists($f), 'the shell beside a .htaccess is taken away as before');
t_eq('quarantined', ht_row($id)['status'], 'and recorded so: with a copy, since no rule deletes for good any more');

// ── Symbolic link ───────────────────────────────────────────────────────────
$target = ht_file($work . '/target', 'real.conf');
$link   = $work . '/linked/.htaccess';
@mkdir($work . '/linked');
if (DIRECTORY_SEPARATOR === '/' && @symlink($target, $link)) {
    $s = ht_state($target);
    foreach (['Test.Shell', $md5] as $sig) {
        $id = ht_detect($link, $sig);
        t_eq($s, ht_state($target), 'the target of a symlinked .htaccess is unchanged: ' . $sig);
        t_ok(is_link($link), 'and the link stays');
        t_eq(0, strpos((string) ht_row($id)['action_taken'], 'flagged: .htaccess'), 'flagged');
    }
    $r = $scanner->quarantine($link, $id);
    t_ok(empty($r['success']), 'the Quarantine button refuses a symlinked .htaccess');
    t_eq($s, ht_state($target), 'and does not act on what it points to');
} else {
    echo "SKIP symlink cases: not available on this platform\n";
}

// ── The operator ────────────────────────────────────────────────────────────
foreach (['delete', 'quarantine'] as $action) {
    $h = ht_file($work . '/bulk' . $action, '.htaccess');
    $x = ht_file($work . '/bulk' . $action, 'x.php', t_inert_payload('bulk'));
    $hi = ht_insert($h, 'Test.Shell', null);
    $xi = ht_insert($x, 'Test.Shell', null);
    $r = $scanner->bulkAction([$hi, $xi], $action);
    t_ok(is_file($h), "bulk $action leaves .htaccess in place");
    t_ok(!is_file($x), 'and still processes the rest');
    t_eq([1, 1], [$r['ok'], $r['failed']], 'reported as one done and one failed');
    t_contains((string) ($r['results'][0]['error'] ?? ''), 'individually', 'saying what to do instead');
}
$h = ht_file($work . '/one', '.htaccess');
$r = $scanner->quarantine($h, ht_insert($h, 'Test.Shell', null));
t_ok(!empty($r['success']) && !is_file($h), 'quarantining one .htaccess by hand still works');
$h = ht_file($work . '/one', '.htaccess');
$r = $scanner->deleteThreat(ht_insert($h, 'Test.Shell', null));
t_ok(!empty($r['success']) && !is_file($h), 'deleting one .htaccess by hand still works');

t_ok(is_file($repo . '/backend/lib/HtaccessGuard.php'), 'the guard ships with the libraries');

