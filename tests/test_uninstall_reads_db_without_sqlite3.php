<?php
/**
 * Uninstall and install read the database without the sqlite3 command (SERV-124).
 *
 * 4.41.2: uninstall.sh wrote the list of quarantined files' original paths
 * only if the sqlite3 command existed, and otherwise warned "The database
 * lists no quarantined files" about a database it never opened. install.sh
 * never installs that command; its quarantine-directory lookup and record
 * were skipped the same way, and the containment count called it unguarded.
 * Once the install folder is deleted, a quarantined file without that list
 * is only a hash: a false positive could no longer be put back where it was.
 * Now all four read through PHP's SQLite, and a database that cannot be read
 * is said to be unreadable. Runs the real quarantine section of uninstall.sh
 * with a PATH that has php and no sqlite3.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$un = (string) file_get_contents("$repo/uninstall.sh");
$in = (string) file_get_contents("$repo/install.sh");
t_eq(0, preg_match_all('/^\s*[^#\n]*\bsqlite3\s+["$-]/m', $un . $in), 'neither script calls the sqlite3 command any more');
t_eq(3, substr_count($in, '_sg_sql "'), 'install.sh reads and records through PHP in all three places');

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash')) { echo "NEEDS-LINUX the uninstall section is run with bash\n"; return; }

$sb = str_replace('\\', '/', $ctx['sandbox']);
$a = strpos($un, 'section "Quarantine"');
$b = strpos($un, 'QUAR_KEPT=false');
$part = substr($un, $a, $b - $a);
t_ok($a !== false && $b > $a, 'the quarantine section of uninstall.sh is found');
// Stubs for the script's helpers; /root replaced by the sandbox.
$bin = "$sb/bin"; @mkdir($bin, 0755, true);
symlink(PHP_BINARY, "$bin/php");
foreach (['find', 'wc', 'tr', 'sed', 'date', 'chmod', 'cp', 'rm', 'rmdir', 'dirname', 'cat'] as $c) {
    foreach (["/usr/bin/$c", "/bin/$c"] as $p) { if (is_file($p)) { @symlink($p, "$bin/$c"); break; } }
}
$run = function (string $inst) use ($sb, $bin, $part): string {
    $sh = "section(){ :; }; ok(){ echo \"OK \$*\"; }; warn(){ echo \"WARN \$*\"; }; info(){ echo \"INFO \$*\"; }\n"
        . "INSTALL_DIR='$inst'\n" . str_replace(['/root/', '/home/.serverscrub', '/var/.serverscrub'], ["$sb/root/", "$sb/h/.serverscrub", "$sb/v/.serverscrub"], $part);
    file_put_contents("$sb/part.sh", $sh);
    @mkdir("$sb/root", 0700, true);
    return (string) shell_exec('env -i PATH=' . escapeshellarg($bin) . ' /bin/bash ' . escapeshellarg("$sb/part.sh") . ' 2>&1');
};
$inst = "$sb/inst"; @mkdir("$inst/database", 0755, true);
$q = "$sb/h/.serverscrub/quarantine"; @mkdir($q, 0755, true);
file_put_contents("$q/a.bin", 'inert'); file_put_contents("$q/b.bin", 'inert');
$db = new PDO("sqlite:$inst/database/serverscrub.db");
$db->exec("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER);
           CREATE TABLE threats(id INTEGER PRIMARY KEY, file_path TEXT, quarantine_path TEXT, threat_name TEXT, quarantined_at INTEGER, status TEXT);
           INSERT INTO threats(file_path, quarantine_path, threat_name, quarantined_at, status) VALUES
             ('/home/u/public_html/a.php', '$q/a.bin', 'SG.X', 1766000000, 'quarantined'),
             ('/home/u/public_html/b.php', '$q/b.bin', 'SG.Y', 1766000000, 'quarantined'),
             ('/home/u/public_html/c.php', '', 'SG.Z', 1766000000, 'active');");
$db = null;
t_ok(!is_file("$bin/sqlite3"), 'the PATH used has no sqlite3 command');
$o = $run($inst);
t_contains($o, '(2 files)', 'without sqlite3 the list of original paths is written, with the right count');
$lists = glob("$sb/root/serverscrub-quarantine-originals-*.tsv") ?: [];
t_eq(1, count($lists), 'one list in /root');
t_contains((string) @file_get_contents($lists[0] ?? ''), "/home/u/public_html/b.php\t$q/b.bin", 'holding each original path and its quarantined copy');
t_ok(strpos($o, 'lists no quarantined files') === false, 'and it never claims the database lists none');

array_map('unlink', $lists);
file_put_contents("$inst/database/serverscrub.db", str_repeat("not a database\n", 200));
$o = $run($inst);
t_contains($o, 'could not be read', 'a corrupt database is said to be unreadable');
t_ok(strpos($o, 'lists no quarantined files') === false, 'never "lists no quarantined files" about a database that was not read');
