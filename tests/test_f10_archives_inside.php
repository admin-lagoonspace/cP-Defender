<?php
/**
 * F10: the antivirus looks inside archives; what it finds there is reported only (SERV-56).
 *
 * SERV-52 caveat: clamd recurses into archive members that the 50 MB
 * pre-filter never sees as files of their own, so the clamd engine can find
 * more than clamscan did. The user decided on 18 Dec 2026 that this is
 * wanted, and that a match inside an archive is reported, never moved
 * (4.41.2: a whole cPanel backup was quarantined for one hit inside). This
 * pins both halves, so neither drifts without a decision.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$v14 = 'ClamAV 1.4.7/27846/Thu Dec 10 09:00:00 2026';
t_ok(Scanner::clamdScanProblem(['ScanArchive' => 'no'], $v14) !== null,
     'a clamd that does not look inside archives is refused as an engine: archives must be read');
t_eq(null, Scanner::clamdScanProblem(['ScanArchive' => 'yes'], $v14), 'one that does is accepted');
$rc = new ReflectionClassConstant('OwnClamd', 'REQUIRED');
t_ok(in_array('ScanArchive', (array) $rc->getValue(), true), "ServerScrub's own clamd needs archive scanning to start at all");
foreach (['/home/a/backup-12.15.2026_03-00-00_a.tar.gz', '/home/a/public_html/site.zip', '/home/a/softaculous_backups/wp.17.tar'] as $p) {
    t_ok(Scanner::archiveLeftInPlace($p, '{HEX}php.cmdshell.generic.UNOFFICIAL') !== null,
         basename($p) . ': an engine match on an archive is report only, never moved');
}
t_eq(null, Scanner::archiveLeftInPlace('/home/a/public_html/shell.php', '{HEX}php.cmdshell.generic.UNOFFICIAL'),
     'a PHP file is not an archive: the ordinary policy applies');
