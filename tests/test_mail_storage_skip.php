<?php
/**
 * Dovecot mdbox storage is not handed to ClamAV, and the scan says so.
 *
 * cPanel stores every mailbox as mdbox: <home>/mail/<domain>/<user>/storage/
 * m.<n>, each a container of many messages rotated at about 10 MB. A quick
 * sweep of a mail-heavy server spent most of its hours feeding these to
 * ClamAV 10 MB at a time, while the panel counted each as "1 file" beside
 * 2 KB PHP files, so the rate meant nothing. Web shells and droppers do not
 * live there. They are now skipped unless scan_mail_storage is 'scan', the
 * skipped files and bytes are logged per account, and the speed record carries
 * the megabytes read.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$yes = ['/home/a/mail/example.test/info/storage/m.1', '/home/a/mail/example.test/info/storage/m.2047',
        '/home/a/mail/storage/m.3', '/home/a/mail/mdbox/storage/m.12', '/home/a/mail/.Sent/storage/m.9'];
$no  = ['/home/a/public_html/storage/m.1', '/home/a/mail/example.test/info/storage/dovecot.map.index',
        '/home/a/mail/example.test/info/storage/m.1.php', '/home/a/mail/example.test/info/cur/1702.M1.host:2,S',
        '/home/a/public_html/mail/x.php', '/home/a/laravel/storage/m.1'];
foreach ($yes as $p) { t_ok(Scanner::isMailStorage($p), "$p is mdbox storage and is not given to ClamAV"); }
foreach ($no as $p)  { t_ok(!Scanner::isMailStorage($p), "$p is not mdbox storage and is still scanned"); }
t_ok(!Scanner::scansMailStorage(), 'by default mail storage is skipped');
Database::setSetting('scan_mail_storage', 'scan');
t_ok(Scanner::scansMailStorage(), "scan_mail_storage='scan' gives it back to ClamAV");
Database::setSetting('scan_mail_storage', 'skip');

$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
$body = t_fn_body($src, 'runClamScan', 'php');
t_ok(strpos($body, '$this->kitCheck($file, $jobId)') < strpos($body, 'self::isMailStorage($file)'),
     'our own rules still see a mail file before ClamAV is spared it');
t_contains(t_fn_body($src, 'speed', 'php'), "'mb_done'", 'the speed record carries the megabytes read, not only files');
t_contains((string) file_get_contents($ctx['repo'] . '/frontend/js/app.js'), 'MB read so far', 'and the panel shows them');

if (Scanner::clamscanBin() === null || PHP_OS_FAMILY === 'Windows') { echo "NEEDS-LINUX ClamAV: run in the Docker step\n"; exit(0); }

$home = $ctx['sandbox'] . '/mbx/home/acct';
$st = "$home/mail/example.test/info/storage";
@mkdir($st, 0777, true); @mkdir("$home/public_html", 0777, true);
$msg = "From: a@example.test\nSubject: hello\n\n" . str_repeat("plain text line of an ordinary message\n", 2000);
for ($i = 1; $i <= 6; $i++) { file_put_contents("$st/m.$i", str_repeat($msg, 25)); }   // about 2 MB each
file_put_contents("$home/public_html/index.php", "<?php echo 'hi';\n");
$run = function () use ($home): array {
    $j = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(),
                                              'scan_path' => $home, 'requested_by' => '@cli']);
    (new Scanner())->runPaths([$home], $j, 'full');
    return Database::fetchOne('SELECT files_scanned FROM scan_jobs WHERE id=?', [$j]) ?? [];
};
$skip = (int) ($run()['files_scanned'] ?? -1);
Database::setSetting('scan_mail_storage', 'scan');
$all = (int) ($run()['files_scanned'] ?? -1);
Database::setSetting('scan_mail_storage', 'skip');
t_eq(6, $all - $skip, 'the six mdbox files are the difference: skipped by default, scanned when asked');
t_ok($skip >= 1, 'the web root is still scanned while mail is skipped');
$log = implode("\n", array_map(function ($l) { return is_array($l) ? implode(" ", $l) : (string) $l; }, Logger::getRecentLogs(400)));
t_contains($log, '6 mail storage file(s)', 'the log names what ClamAV did not read');
