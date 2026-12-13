<?php
/**
 * PHP in one customer's home that belongs to another customer (SERV-69).
 *
 * The packed web shell was owned by a different account from the site it sat
 * in: one compromised customer had written into another's. Nothing in the
 * product looked at who owns a file, so the one fact that pointed at the source
 * was never shown.
 *
 * It must be quiet to be useful. Root, nobody and system users write into
 * homes all day, and a restore can leave thousands of files with the wrong
 * owner, so those are ignored or counted once.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
if (DIRECTORY_SEPARATOR === '\\' || !function_exists('posix_getuid') || posix_getuid() !== 0) {
    echo "  (needs root on Linux to give files away: runs in docker)\n";
    return;
}
$H = $ctx['sandbox'] . '/home';
$U = $ctx['sandbox'] . '/cpusers';
@mkdir($U, 0755, true);
foreach (['ann' => 2001, 'bob' => 2002, 'sys' => 120] as $u => $uid) {
    @mkdir("$H/$u/public_html", 0755, true);
    chown("$H/$u", $uid);
    touch("$U/$u");
}
$put = function (string $rel, int $uid, string $body = "<?php\n// INERT\necho 1;\n") use ($H): string {
    $p = "$H/$rel";
    @mkdir(dirname($p), 0755, true);
    file_put_contents($p, $body);
    chown($p, $uid);
    return $p;
};
$F = [
    'own'    => $put('ann/public_html/own.php', 2001),
    'other'  => $put('ann/public_html/other.php', 2002),
    'root'   => $put('ann/public_html/root.php', 0),
    'nobody' => $put('ann/public_html/nobody.php', 99),
    'nobdy2' => $put('ann/public_html/nobody2.php', 65534),
    'system' => $put('ann/public_html/system.php', 120),
    'stray'  => $put('ann/public_html/stray.php', 4444),
    'text'   => $put('ann/public_html/notes.txt', 2002, "notes\n"),
];
Database::setSetting('scan_paths', $H);
Database::setSetting('auto_quarantine', '1');
Database::setSetting('auto_prevent', '1');
Scanner::setCpanelUsersDir($U);
Scanner::resetForeignOwner();
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $H]);
$sc = new Scanner();
$sc->runPatternScan($H, $job);
$rows = Database::fetchAll('SELECT * FROM threats');
t_eq([$F['other']], array_column($rows, 'file_path'), 'only the file that belongs to another customer is reported');
t_eq('SG.WP.foreign_owner_php', $rows[0]['threat_name'] ?? null, 'under its own name');
t_contains((string) ($rows[0]['detail'] ?? ''), '(bob)', 'and the report names the account that owns it: the place to look next');
t_ok(is_file($F['other']) && ($rows[0]['status'] ?? '') === 'active', 'the file is left in place for a person');

$kit = new ReflectionMethod('Scanner', 'kitCheck');
$kit->setAccessible(true);
Database::query('DELETE FROM threats');
foreach ($F as $p) { $kit->invoke($sc, $p, $job); }
t_eq([$F['other']], array_column(Database::fetchAll('SELECT file_path FROM threats'), 'file_path'), 'the ClamAV walk reports the same one file');

Database::query('DELETE FROM threats');
for ($i = 0; $i < 60; $i++) { $put("bob/public_html/restored/f$i.php", 2001, "<?php\n// INERT $i\n"); }
$job2 = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $H]);
$sc->runPatternScan("$H/bob", $job2);
t_eq(25, (int) Database::fetchOne('SELECT COUNT(*) c FROM threats')['c'],
     'a restore that got the owner wrong on 60 files writes 25 findings, not 60');

$pyf = $ctx['sandbox'] . '/fo.py';
file_put_contents($pyf, "import importlib.util,json,sys\ns=importlib.util.spec_from_file_location('m',sys.argv[1])\n"
  . "m=importlib.util.module_from_spec(s)\ns.loader.exec_module(m)\nm.HOME_ROOTS=(sys.argv[2],)\nm.CPUSERS_DIR=sys.argv[3]\n"
  . "print(json.dumps([m.scan(p) for p in json.loads(sys.argv[4])]+[sum(1 for i in range(60) if m.scan('%s/bob/public_html/restored/f%d.php'%(sys.argv[2],i)))]))\n");
$out = [];
exec('SG_ROOT=' . escapeshellarg($ctx['sandbox']) . ' python3 ' . escapeshellarg($pyf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py') . ' '
   . escapeshellarg($H) . ' ' . escapeshellarg($U) . ' ' . escapeshellarg(json_encode(array_values($F))) . ' 2>&1', $out);
$want = array_fill(0, count($F), null);
$want[1] = ['SG.WP.foreign_owner_php', 'medium'];
$want[] = 25;
t_eq($want, json_decode((string) end($out), true), 'the monitor gives the same answer for each file, with the same limit');
