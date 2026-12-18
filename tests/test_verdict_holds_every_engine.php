<?php
/**
 * A file restored and marked not malware is never taken again, by any engine.
 *
 * Prod, 16 Dec 2026: `quarantine restore --apply`, which says it marks the
 * file not malware, put a genuine file back; the daily scan quarantined it
 * again an hour later, from a {HEX} ClamAV signature. Two ways that happens,
 * both closed here:
 *   - the verdict was never written: clearThreat() read the whole file to
 *     forget learned shapes, and a large file (a restored backup) ran out of
 *     memory first. Content is now read only up to Verdicts::CONTENT_MAX;
 *   - anything that acts without going through ThreatStore::record() (a
 *     row recorded before the verdict, contain-active): applyThreatPolicy()
 *     now refuses to act on cleared bytes itself.
 * The engine finding goes through the ClamAV recorder (recordThreat), as the
 * batch scan does. Inert fixtures.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/QuarantineRestore.php';

$sb = $ctx['sandbox'];
Database::setSetting('quarantine_dir', "$sb/q-store");
Database::setSetting('auto_quarantine', '1');
$qdir = Database::storagePath('quarantine') . '/' . date('Y-m-d'); @mkdir($qdir, 0700, true);
$site = "$sb/home/acct/public_html"; @mkdir("$site/wp-content/mu-plugins", 0755, true);
$SIG = '{HEX}php.generic.malware.402.UNOFFICIAL';
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $site]);

$plant = function (string $path, string $content) use ($qdir, $job, $SIG): int {
    $id = (int) Database::insert('threats', ['scan_job_id' => $job, 'file_path' => $path, 'threat_name' => $SIG, 'threat_type' => 'malware',
        'severity' => 'high', 'status' => 'quarantined', 'action_taken' => 'quarantine', 'hash' => hash('sha256', $content),
        'size' => strlen($content), 'detected_at' => time() - 3600, 'resolved_at' => time() - 3500, 'cpanel_user' => 'acct']);
    $dest = "$qdir/" . basename($path) . "_$id.quarantine";
    file_put_contents($dest, $content);
    Database::query('UPDATE threats SET quarantine_path=? WHERE id=?', [$dest, $id]);
    return $id;
};
$small = "$site/wp-content/mu-plugins/sso.php";
$big   = "$sb/home/acct/backup-12.15.2026_03-00-00_acct.tar.gz";
$plant($small, "<?php\n// sign-in helper of the host\n");
$plant($big, str_repeat("\x1f\x8b inert backup bytes ", 260000));   // ~5 MB, above CONTENT_MAX
t_ok(filesize(Database::fetchOne('SELECT quarantine_path FROM threats WHERE file_path=?', [$big])['quarantine_path']) > Verdicts::CONTENT_MAX,
     'the large fixture is above the size whose content is read');

$r = QuarantineRestore::run(['job' => $job], ['apply' => true, 'by' => 'test']);
t_eq(2, (int) ($r['verdicts'] ?? 0), 'both restored files were marked not malware, the large one too');
foreach ([$small, $big] as $f) {
    t_ok(is_file($f), basename($f) . ': back at its path');
    t_ok(Verdicts::isCleared($f, hash_file('sha256', $f)), basename($f) . ': a verdict covers these bytes at this path');
}

// The daily scan: ClamAV says the same thing about the same bytes.
$s = new Scanner();
$rec = new ReflectionMethod(Scanner::class, 'recordThreat'); $rec->setAccessible(true);
$before = (int) Database::fetchOne('SELECT COUNT(*) AS n FROM threats')['n'];
foreach ([$small, $big] as $f) {
    t_eq(null, $rec->invoke($s, $f, $SIG, $job), basename($f) . ': the engine finding on cleared bytes is no finding');
    t_ok(is_file($f), basename($f) . ': AND THE FILE IS STILL THERE an hour later');
}
t_eq($before, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM threats')['n'], 'no new row for either');

// Something that acts on a row recorded before the verdict (contain-active).
$old = (int) Database::insert('threats', ['scan_job_id' => $job, 'file_path' => $small, 'threat_name' => $SIG, 'threat_type' => 'malware',
    'severity' => 'high', 'status' => 'active', 'hash' => hash_file('sha256', $small), 'size' => filesize($small), 'cpanel_user' => 'acct']);
$p = $s->applyThreatPolicy($small, $old, 'high', $SIG, $job);
t_eq('none', $p['action'] ?? null, 'the policy itself does not act on bytes an operator cleared');
t_ok(is_file($small), 'the file stays');
t_eq('not_malware', Database::fetchOne('SELECT status FROM threats WHERE id=?', [$old])['status'], 'and the old row says why');

// Changed bytes are judged again: the verdict is about these bytes only.
file_put_contents($small, "<?php\n// changed\n");
$t = $rec->invoke($s, $small, $SIG, $job);
t_ok($t !== null, 'different bytes at the same path are a finding again');
