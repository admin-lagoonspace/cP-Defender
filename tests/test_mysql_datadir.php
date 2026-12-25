<?php
/**
 * SERV-210: a full scan read the live MySQL data folder.
 *
 * Prod, 24 Dec 2026: the /home scan walked /home/mysql, the datadir set in
 * my.cnf, and the file-type pass read live InnoDB .ibd files. Scan 12711 ran
 * at 21 KB/s for more than 15 hours: IO on the live databases of a shared
 * host, for files no rule can judge. v4.42.3 had no idea the folder existed.
 *
 * Now the datadirs are found once per scan (my.cnf and its includes,
 * --print-defaults, the running server, /var/lib/mysql; a folder with ibdata1
 * owned by the mysql user outside every home is "guessed"), not walked by either walk, named once in the log and the
 * "Not scanned" list, and inside them only names and owners are looked at.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/MySQLDatadir.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';

$t = str_replace('\\', '/', $ctx['sandbox']) . '/dd';
foreach (["$t/etc/my.cnf.d", "$t/home/acct/public_html", "$t/home/mysql/shop_db", "$t/home/mysql/mysql", "$t/inc-only", "$t/pd-only", "$t/var/lib/mysql"] as $d) { @mkdir($d, 0755, true); }

// ── Discovery ────────────────────────────────────────────────────────────────
file_put_contents("$t/etc/my.cnf", "[client]\ndatadir=$t/not-a-server-group\n[mysqld]\n# datadir=$t/commented\ndatadir = \"$t/home/mysql\"  # moved to /home\n!includedir $t/etc/my.cnf.d\n!include $t/etc/my.cnf\n");
file_put_contents("$t/etc/my.cnf.d/server.cnf", "[mariadb]\ndatadir=$t/inc-only\n");
file_put_contents("$t/etc/my.cnf.d/notes.txt", "[mysqld]\ndatadir=$t/not-a-cnf-file\n");
MySQLDatadir::$cnfRoots = ["$t/etc/my.cnf"];
MySQLDatadir::$printDefaults = function () use ($t) { return "mysqld would have been started with the following arguments:\n--datadir=$t/pd-only --port=3306\n"; };
MySQLDatadir::$serverDatadir = function () { return ''; };
MySQLDatadir::$defaultDir = "$t/var/lib/mysql";
$dd = MySQLDatadir::discover();
$has = function (string $p) use ($dd): bool { return isset($dd[MySQLDatadir::norm($p)]); };
t_ok($has("$t/home/mysql"), 'the datadir set in my.cnf is found (quoted, with a trailing comment)');
t_ok($has("$t/inc-only"), 'one set only in a file of an !includedir is found');
t_ok($has("$t/pd-only"), 'one known only from mysqld --print-defaults is found');
t_ok($has("$t/var/lib/mysql"), 'and the default is always there, so an unreadable my.cnf still skips /var/lib/mysql');
t_ok(!$has("$t/not-a-server-group") && !$has("$t/commented") && !$has("$t/not-a-cnf-file"),
     'a [client] line, a commented line and a non-.cnf file in the include folder are not taken for the server\'s');
t_ok(!isset($dd['/']), 'a datadir of / is never taken: it would skip the whole scan');
MySQLDatadir::$cnfRoots = ["$t/nowhere/my.cnf"];
MySQLDatadir::$printDefaults = function () { return ''; };
t_eq([MySQLDatadir::norm("$t/var/lib/mysql")], array_keys(array_filter(MySQLDatadir::discover(), function ($s) { return $s === 'default'; })),
     'my.cnf unreadable and no mysqld: the default datadir is still skipped');
MySQLDatadir::$cnfRoots = ["$t/etc/my.cnf"];
MySQLDatadir::$printDefaults = function () use ($t) { return "--datadir=$t/pd-only\n"; };

// ── The walks ────────────────────────────────────────────────────────────────
file_put_contents("$t/home/acct/public_html/beside.php", "<?php // planted beside the datadir\n");
file_put_contents("$t/home/mysql/ibdata1", str_repeat("\0", 4096));
file_put_contents("$t/home/mysql/shop_db/orders.ibd", str_repeat("\0", 4096));
file_put_contents("$t/home/mysql/shop_db/x.php", "<?php // planted inside the datadir\n");
$linked = false;
if (PHP_OS_FAMILY !== 'Windows') { $linked = @symlink("$t/home/mysql/shop_db", "$t/home/acct/public_html/into-db"); }

$s = new Scanner();
$prop = function (string $n) use ($s) { $r = new ReflectionProperty(Scanner::class, $n); if (PHP_VERSION_ID < 80100) { $r->setAccessible(true); } return $r; };
foreach (['walkFiles' => 'the ClamAV walk', 'getPhpFiles' => 'the pattern-engine walk'] as $fn => $what) {
    $prop('datadirs')->setValue($s, null);
    $prop('datadirDone')->setValue($s, []);
    $prop('notScanned')->setValue($s, ['stats' => 0, 'mail_skipped' => 0, 'mail_big' => 0, 'mail_code' => 0, 'mail_head_only' => 0]);
    $m = new ReflectionMethod(Scanner::class, $fn); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
    $got = array_map(function ($p) { return str_replace('\\', '/', (string) $p); }, iterator_to_array($m->invoke($s, "$t/home"), false));
    $in = array_filter($got, function ($p) use ($t) { return strpos($p, "$t/home/mysql") === 0 || strpos($p, 'into-db') !== false; });
    t_ok(in_array("$t/home/acct/public_html/beside.php", $got, true), "$what: a file beside the datadir is still scanned");
    t_eq([], array_values($in), "$what: nothing inside the datadir, or through a link into it is read");
    $ns = $prop('notScanned')->getValue($s)['mysql'] ?? [];
    t_eq(1, count(array_filter($ns, function ($l) use ($t) { return $l === "$t/home/mysql"; })), "$what: the datadir is named once");
}
$lines = Scanner::notScannedList(json_encode(['stats' => 0, 'mysql' => ["$t/home/mysql"]]));
t_ok(in_array("MySQL data folder $t/home/mysql: not read (live database files)", $lines, true), 'the finished scan\'s "Not scanned" list says so in those words');
$pb = t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php'), 'datadirPrune', 'php');
t_ok($pb !== '' && strpos($pb, 'boundHit') === false && strpos($pb, 'noteUnchecked') === false && strpos($pb, '$short') === false,
     'skipping it marks nothing incomplete: no account line, no unchecked file');

// A scan of the datadir itself, or of a folder in it, reads nothing.
$m = new ReflectionMethod(Scanner::class, 'walkFiles'); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
$prop('datadirs')->setValue($s, null); $prop('datadirDone')->setValue($s, []);
t_eq([], iterator_to_array($m->invoke($s, "$t/home/mysql/shop_db"), false), 'a scan pointed at a folder inside the datadir reads nothing');

// ── Names only, inside ───────────────────────────────────────────────────────
$r = MySQLDatadir::inspectNames("$t/home/mysql", null);
$names = array_map(function ($o) { return basename($o['path']); }, $r['odd']);
t_ok(in_array('x.php', $names, true), 'a .php file planted inside the datadir is reported by name');
t_ok(!in_array('orders.ibd', $names, true) && !in_array('ibdata1', $names, true), 'the database files themselves are not');
for ($i = 0; $i < 30; $i++) { touch("$t/home/mysql/shop_db/t$i.ibd"); }
$saved = (new ReflectionClassConstant(MySQLDatadir::class, 'MAX_ENTRIES'))->getValue();
t_eq(10000, $saved, 'at most 10,000 entries are looked at');
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/MySQLDatadir.php');
$ins = t_fn_body($src, 'inspectNames', 'php');
t_ok(strpos($ins, 'lstat(') !== false && strpos($ins, 'fopen') === false && strpos($ins, 'file_get_contents') === false,
     'inspection uses lstat and readdir only: no file inside is opened, and a link is never followed');

// Recorded as a finding when the scan has a job.
$prop('datadirs')->setValue($s, null); $prop('datadirDone')->setValue($s, []);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => "$t/home"]);
$prop('datadirJob')->setValue($s, $job); $prop('toolkitNew')->setValue($s, []);
$prop('notScanned')->setValue($s, ['stats' => 0]);
iterator_to_array($m->invoke($s, "$t/home"), false);
$rows = Database::fetchAll("SELECT threat_name, severity, action_taken, hash, size FROM threats WHERE scan_job_id = ? AND file_path = ?", [$job, "$t/home/mysql/shop_db/x.php"]);
t_eq(1, count($rows), 'the planted .php is one finding of the scan');
t_eq(['SG.MySQL.foreign_file_in_datadir', 'high'], [$rows[0]['threat_name'] ?? '', $rows[0]['severity'] ?? ''], 'high, by name');
t_ok(strpos((string) ($rows[0]['action_taken'] ?? ''), 'report only') !== false, 'and report only: nothing in a live database folder is moved');
t_ok(($rows[0]['hash'] ?? null) === null && (int) ($rows[0]['size'] ?? 0) === 0, 'recording it read nothing: no hash, no size (the store hashes every other finding)');

// ── Wiring ──────────────────────────────────────────────────────────────────
$sc = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
t_ok(preg_match("#^require_once __DIR__ \\. '/MySQLDatadir\\.php';#m", $sc) === 1, 'Scanner loads MySQLDatadir at the top');
t_ok(strpos(t_fn_body($sc, 'runPaths', 'php'), '$this->datadirs = null;') !== false, 'the datadirs are found again for each scan, not once per process');
if (!$linked) { echo "  (the link-into-the-datadir case runs on Linux)\n"; }

// ── A datadir in no config: guessed only on proof ───────────────────────────
$lo = t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/MySQLDatadir.php'), 'looksLikeOne', 'php');
t_ok(strpos($lo, 'mysqlUid()') !== false && strpos($lo, 'inAccountHome(') !== false && strpos($lo, 'ownedBy(') !== false,
     'a guess needs the mysql user\'s ownership and a place outside every home: a name alone proves nothing');
$mu = MySQLDatadir::mysqlUid();
t_ok($mu !== null || !MySQLDatadir::looksLikeOne("$t/home/mysql"), 'with no mysql user on the system nothing is guessed');
if (PHP_OS_FAMILY !== 'Linux' || trim((string) shell_exec('id -u')) !== '0' || $mu === null) {
    echo "  (the guessed-datadir walk needs root and a mysql user)\n";
} else {
    $g = '/home/sg-dd-' . getmypid();
    register_shutdown_function(function () use ($g) { shell_exec('rm -rf ' . escapeshellarg($g)); });
    @mkdir("$g/srv/db2/mysql", 0755, true); @mkdir("$g/srv/site", 0755, true);
    chmod($g, 0755); chown($g, 'root');
    file_put_contents("$g/srv/db2/ibdata1", str_repeat("\1", 4096));
    file_put_contents("$g/srv/site/page.php", "<?php // a site beside it\n");
    foreach (["$g/srv/db2", "$g/srv/db2/ibdata1", "$g/srv/db2/mysql"] as $f) { chown($f, $mu); }
    $m = new ReflectionMethod(Scanner::class, 'walkFiles'); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
    $prop('datadirs')->setValue($s, null); $prop('datadirDone')->setValue($s, []); $prop('datadirJob')->setValue($s, null);
    $prop('notScanned')->setValue($s, ['stats' => 0]);
    $got = iterator_to_array($m->invoke($s, "$g/srv"), false);
    t_eq(["$g/srv/site/page.php"], array_values($got), 'a mysql-owned data folder in no config, outside every home, is not read; the site beside it is');
    t_eq(["$g/srv/db2 (guessed: InnoDB files owned by the mysql user)"], $prop('notScanned')->getValue($s)['mysql'] ?? [], 'and it is named, as guessed');
}
