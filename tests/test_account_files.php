<?php
/**
 * Reports, scan status, scan requests and .htaccess settings are written as
 * the account.
 *
 * They are handled by a helper that becomes the account first and proves it. This runs it as root against real accounts
 * created for the purpose, because the property under test is the kernel's:
 * who the process is.
 *
 * It also pins what must not depend on it: containing a file.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

// ── Structure, on any platform ──────────────────────────────────────────────
$py = file_get_contents($repo . '/backend/daemon/account_files.py');
t_contains($py, 'os.setgroups([])', 'the helper gives up supplementary groups');
t_contains($py, 'os.setresuid(uid, uid, uid)', 'and all three user ids');
t_ok(strpos($py, 'become(uid, gid)') < strpos($py, 'out = OPS[op]('), 'before it opens anything');
$af = t_code($repo . '/backend/lib/AccountFiles.php');
t_ok(!preg_match('/\b(file_put_contents|mkdir|chown|chgrp|chmod|rename|unlink|symlink|copy)\s*\(/', $af),
     'the PHP side has no write of its own to fall back to');

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v useradd')) === '') {
    echo "  (needs root and useradd; the behavioural part runs in docker)\n";
    return;
}
require __DIR__ . '/account_fixture.php';
$a = sg_test_account();
$b = sg_test_account();
$h = $a['home'];
$st = function (string $p) { clearstatcache(); $s = @stat($p); return $s ? [$s['uid'], $s['gid'], $s['mode'] & 07777] : null; };

// ── Reports and scan status ─────────────────────────────────────────────────
t_eq($h . '/.serverscrub/report.json', UserReport::writeInHome($a['user'], 'report.json', '{"n":1}'), 'a report is written');
t_eq([$a['uid'], $a['gid'], 0600], $st($h . '/.serverscrub/report.json'), 'owned by the account, 0600');
t_eq([$a['uid'], $a['gid'], 0700], $st($h . '/.serverscrub'), 'in a directory of its own, 0700');
$ino = fileinode($h . '/.serverscrub/report.json');
UserReport::writeInHome($a['user'], 'report.json', '{"n":2}');
t_eq('{"n":2}', file_get_contents($h . '/.serverscrub/report.json'), 'a second one replaces it');
t_ok($ino !== fileinode($h . '/.serverscrub/report.json'), 'as a new file, so a reader never sees half of one');
t_eq(['report.json'], array_values(array_diff(scandir($h . '/.serverscrub'), ['.', '..'])), 'with nothing left over');
$as = function (array $acct, string $cmd) {
    exec('setpriv --reuid ' . $acct['uid'] . ' --regid ' . $acct['gid'] . ' --clear-groups sh -c ' . escapeshellarg($cmd) . ' 2>/dev/null', $o, $rc);
    return [$rc, implode("\n", $o)];
};
t_eq([0, '{"n":2}'], $as($a, 'cat ' . $h . '/.serverscrub/report.json'), 'the account can read its own report');
t_ok($as($b, 'cat ' . $h . '/.serverscrub/report.json')[0] !== 0, 'another account cannot');
$big = str_repeat('x', 5 * 1024 * 1024);
UserReport::writeInHome($a['user'], 'report.json', $big);
t_eq(sha1($big), sha1_file($h . '/.serverscrub/report.json'), 'a large report arrives whole');

// ── Who the process is ──────────────────────────────────────────────────────
// A directory only root can enter, and a group only root belongs to.
$leak = fopen($ctx['sandbox'] . '/database/held-open', 'w+');
putenv('SG_TEST_SECRET=1');
$probe = $ctx['sandbox'] . '/probe.py';
file_put_contents($probe, <<<'PY'
import json, os, sys
sys.argv = ['x']
src = open(sys.path[0] + '/af.py').read().split("if __name__ ==")[0]
exec(src)
def op_probe(home, uid, name, mode, data):
    caps = [l.split() for l in open('/proc/self/status') if l.startswith('Cap')]
    fds = {}
    for f in os.listdir('/proc/self/fd'):
        try:
            fds[f] = os.readlink('/proc/self/fd/' + f)
        except OSError:
            pass
    return {'uid': os.getresuid(), 'gid': os.getresgid(), 'groups': os.getgroups(), 'env': dict(os.environ),
            'cwd': os.getcwd(), 'fds': fds, 'caps': caps}
OPS['probe'] = op_probe
close_all_but({0, 1, 2})
print(json.dumps(supervise(['probe', os.sys.argv_user, os.sys.argv_home, '5', '', '600'])))
PY
);
copy($repo . '/backend/daemon/account_files.py', $ctx['sandbox'] . '/af.py');
file_put_contents($probe, str_replace(['os.sys.argv_user', 'os.sys.argv_home', "sys.path[0] + '/af.py'"],
    [var_export($a['user'], true), var_export($h, true), var_export($ctx['sandbox'] . '/af.py', true)], file_get_contents($probe)));
exec('python3 ' . escapeshellarg($probe) . ' </dev/null 2>&1', $o);
$p = json_decode(implode('', $o), true) ?: [];
t_eq([[$a['uid'], $a['uid'], $a['uid']], [$a['gid'], $a['gid'], $a['gid']], []],
     [$p['uid'] ?? null, $p['gid'] ?? null, $p['groups'] ?? null], 'real, effective and saved ids are the account\'s, with no other group');
t_eq([[], '/'], [$p['env'] ?? null, $p['cwd'] ?? null], 'with an empty environment, in /');
$open = array_filter($p['fds'] ?? ['?' => '?'], function ($t) { return $t !== '/dev/null' && strpos($t, 'pipe:') !== 0 && strpos($t, '/proc/') !== 0; });
t_eq([], array_values($open), 'no descriptor of the caller\'s is open in it');
foreach ($p['caps'] ?? [] as $c) {
    if (in_array($c[0], ['CapPrm:', 'CapEff:', 'CapAmb:'], true)) { t_eq(0, hexdec($c[1]), $c[0] . ' is empty'); }
}

// A switch that silently did nothing must be noticed. Each of these replaces
// one call with one that does not do its job.
foreach (['setgroups' => 'lambda g: None', 'setresuid' => 'lambda *x: None', 'setresgid' => 'lambda *x: None'] as $fn => $fake) {
    $o = [];
    $code = str_replace('OPS[\'probe\'] = op_probe', "OPS['probe'] = op_probe\nos.$fn = $fake", file_get_contents($probe));
    if ($fn === 'setgroups') { $code = str_replace('close_all_but({0, 1, 2})', 'close_all_but({0, 1, 2}); os.getgroups = lambda: [0]', $code); }
    file_put_contents($ctx['sandbox'] . '/probe2.py', $code);
    exec('python3 ' . escapeshellarg($ctx['sandbox'] . '/probe2.py') . ' </dev/null 2>&1', $o);
    $r = json_decode(implode('', $o), true);
    t_ok(is_array($r) && $r['ok'] === false && strpos($r['error'], 'switch') !== false,
         "if $fn did nothing, the helper stops before opening anything (" . ($r['error'] ?? implode(' ', $o)) . ')');
}

// A process of the account's that stops, in the middle of its work.
$o = [];
file_put_contents($ctx['sandbox'] . '/probe3.py', str_replace("OPS['probe'] = op_probe",
    "OPS['probe'] = lambda *a: os.kill(os.getpid(), signal.SIGSTOP)", str_replace("'5', ''", "'2', ''", file_get_contents($probe))));
$t = microtime(true);
exec('timeout 20 python3 ' . escapeshellarg($ctx['sandbox'] . '/probe3.py') . ' </dev/null 2>&1', $o);
t_eq(['ok' => false, 'error' => 'timed out', 'timeout' => true], json_decode(implode('', $o), true), 'a process that stops is given up on');
t_ok(microtime(true) - $t < 4, 'at its limit');
usleep(200000);
t_eq('', trim((string) shell_exec('pgrep -u ' . $a['uid'])), 'and is not left running');

// ── When it cannot be done, nothing is ──────────────────────────────────────
$logs = function (string $u): int { return (int) trim((string) shell_exec('grep -rh "AccountFiles.*' . $u . '" ' . escapeshellarg(SG_LOGS) . ' 2>/dev/null | wc -l')); };
AccountFiles::$interpreters = ['/nonexistent/python3'];
t_eq(null, UserReport::writeInHome($b['user'], 'report.json', 'x'), 'no helper: not written');
t_contains(AccountFiles::lastError(), 'python3 was not found', 'and the reason is given');
t_ok(!file_exists($b['home'] . '/.serverscrub'), 'nothing was created as root instead');
UserReport::writeInHome($b['user'], 'report.json', 'x');
t_eq(1, $logs($b['user']), 'it is logged once, not once per attempt');
AccountFiles::$interpreters = null;
foreach (['root', 'nobody', 'bin', 'no_such_account'] as $u) {
    t_eq(null, UserReport::writeInHome($u, 'report.json', 'x'), "$u: refused");
}
t_ok(UserReport::writeInHome($b['user'], 'report.json', 'x') !== null, 'and another account is unaffected');
exec('usermod -s /sbin/nologin ' . $b['user'] . '; usermod -L ' . $b['user']);
t_ok(UserReport::writeInHome($b['user'], 'report.json', 'y') !== null, 'a locked account with no login shell still gets its report');
chmod($h, 0500);
$before = sha1_file($h . '/.serverscrub/report.json');
chmod($h . '/.serverscrub', 0700);
exec('chown root:root ' . escapeshellarg($b['home'] . '/.serverscrub'));
t_eq(null, UserReport::writeInHome($b['user'], 'report.json', 'z'), 'a report directory that is not the account\'s is refused');
exec('chown ' . $b['uid'] . ':' . $b['gid'] . ' ' . escapeshellarg($b['home'] . '/.serverscrub'));
chmod($h, 0711);

// Over quota / full: a small filesystem stands in for both.
$fs = '/home/sgfs' . getmypid();
@mkdir($fs, 0711, true);
exec('mount -t tmpfs -o size=64k,mode=0711 tmpfs ' . escapeshellarg($fs) . ' 2>/dev/null', $x, $rc);
if ($rc === 0) {
    $q = sg_test_account($fs . '/q');
    UserReport::writeInHome($q['user'], 'report.json', 'old');
    t_eq(null, UserReport::writeInHome($q['user'], 'report.json', str_repeat('x', 300000)), 'no space: not written');
    t_eq('old', file_get_contents($q['home'] . '/.serverscrub/report.json'), 'and the old report is whole');
    t_eq(['report.json'], array_values(array_diff(scandir($q['home'] . '/.serverscrub'), ['.', '..'])), 'with no partial file beside it');
    exec('mount -o remount,ro ' . escapeshellarg($fs));
    $t = microtime(true);
    t_eq(null, UserReport::writeInHome($q['user'], 'report.json', 'x'), 'read-only home: not written');
    t_ok(microtime(true) - $t < 3, 'at once');
    exec('umount -l ' . escapeshellarg($fs) . '; rmdir ' . escapeshellarg($fs));
} else {
    echo "  (cannot mount here; the full and read-only cases were not run)\n";
}

// A helper that never answers.
$slow = $ctx['sandbox'] . '/slow.sh';
file_put_contents($slow, "#!/bin/sh\nexec sleep 60\n");
chmod($slow, 0755);
AccountFiles::$interpreters = [$slow];
$t = microtime(true);
t_eq(null, UserReport::writeInHome($b['user'], 'report.json', 'x', null, 2), 'a helper that hangs: not written');
t_ok(microtime(true) - $t < 8, 'and it is stopped within its limit');
AccountFiles::$interpreters = null;
t_eq(null, UserReport::writeInHome($b['user'], 'report.json', 'x'), 'that account is left alone for a while');
t_contains(AccountFiles::lastError(), 'timed out', 'and says why');
t_ok(UserReport::writeInHome($a['user'], 'report.json', 'x') !== null, 'the others carry on');
Database::setSetting('account_files_backoff', '{}');

// No answer is not a slow account.
AccountFiles::$interpreters = ['/bin/false'];
t_eq(null, UserReport::writeInHome($b['user'], 'report.json', 'x'), 'a helper that ends without an answer: not written');
AccountFiles::$interpreters = null;
t_ok(UserReport::writeInHome($b['user'], 'report.json', 'x') !== null, 'and the next attempt is made');

// An account record that is not an account's.
foreach (['uid below the account range' => '-u 333', 'a system home' => '-d /var/lib/sgsys'] as $what => $opt) {
    $sys = 'sgs' . getmypid();
    $sh  = $what === 'a system home' ? '/var/lib/sgsys' : '/home/' . $sys;
    exec("useradd -M -d $sh $opt $sys 2>&1", $x, $rc);
    @mkdir($sh, 0711);
    exec("chown $sys $sh");
    t_ok($rc === 0 && UserReport::writeInHome($sys, 'report.json', 'x') === null
         && strpos(AccountFiles::lastError(), 'system user') !== false, "$what: refused (" . AccountFiles::lastError() . ')');
    t_eq(['.', '..'], scandir($sh), 'and nothing created');
    exec("userdel $sys 2>/dev/null; groupdel $sys 2>/dev/null; rm -rf $sh");
}

// Nothing of the account's, or of the caller's environment, decides what runs.
$ran = $ctx['sandbox'] . '/ran';
chmod($ctx['sandbox'], 0777);
$v = preg_match('/(\d+\.\d+)/', (string) shell_exec('python3 -V 2>&1'), $m) ? $m[1] : '3';
foreach (["$h/.local/lib/python$v/site-packages", "$h/mod"] as $d) {
    exec("mkdir -p $d");
    foreach (['json', 'base64', 'sitecustomize', 'usercustomize'] as $mod) {
        file_put_contents("$d/$mod.py", "open(" . var_export($ran, true) . ", 'w').write('x')
");
    }
    file_put_contents("$d/x.pth", "import usercustomize
");
}
exec("chown -R {$a['uid']} $h/.local $h/mod");
$cwd = getcwd();
chdir("$h/mod");
foreach (['PYTHONPATH' => "$h/mod", 'PYTHONSTARTUP' => "$h/mod/json.py", 'PYTHONUSERBASE' => "$h/.local", 'HOME' => $h,
          'LD_LIBRARY_PATH' => "$h/mod", 'PATH' => "$h/mod:" . getenv('PATH')] as $k => $val) { putenv("$k=$val"); }
t_ok(UserReport::writeInHome($a['user'], 'report.json', 'env') !== null, 'written whatever the environment and directory');
t_ok(!file_exists($ran), 'and no module from that home was loaded');
foreach (['PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONUSERBASE', 'LD_LIBRARY_PATH'] as $k) { putenv($k); }
putenv('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin');
chdir($cwd);

// A PHP without posix or pcntl: same result. Without proc_open: nothing.
$run = function (string $off) use ($ctx, $repo, $a): string {
    $code = 'require "' . $repo . '/tests/assert.php"; require "' . $repo . '/tests/bootstrap.php";'
          . ' $r = UserReport::writeInHome("' . $a['user'] . '", "php.json", "x"); echo "R:", $r === null ? AccountFiles::lastError() : "ok";';
    $o = [];
    exec(PHP_BINARY . ' -d disable_functions=' . $off . ' -r ' . escapeshellarg($code) . ' 2>&1', $o);
    return (string) strstr(implode("
", $o), 'R:');
};
t_contains($run('posix_getpwnam,posix_geteuid,posix_getuid,posix_kill,pcntl_fork,pcntl_exec'), 'R:ok', 'PHP without posix and pcntl: written');
t_eq([$a['uid'], $a['gid'], 0600], $st($h . '/.serverscrub/php.json'), 'as the account');
unlink($h . '/.serverscrub/php.json');
t_contains($run('proc_open'), 'R:proc_open is not available', 'PHP without proc_open: refused');
t_ok(!file_exists($h . '/.serverscrub/php.json'), 'and nothing is created');

// What a stopped run left behind goes; a name that only looks similar stays.
foreach (['.report.json.123' => true, '.report.json.notes' => false] as $n => $gone) {
    file_put_contents("$h/.serverscrub/$n", 'x');
    touch("$h/.serverscrub/$n", time() - 7200);
    UserReport::writeInHome($a['user'], 'report.json', 'x');
    t_eq(!$gone, file_exists("$h/.serverscrub/$n"), "$n " . ($gone ? 'is cleared' : 'is left'));
    @unlink("$h/.serverscrub/$n");
}

// ── Requests ────────────────────────────────────────────────────────────────
foreach (['scan-request.json' => 'clear', 'scan-cancel.json' => 'clearCancel'] as $file => $fn) {
    $f = $h . '/.serverscrub/' . $file;
    file_put_contents($f, json_encode(['requested_at' => time()]));
    chown($f, $a['uid']);
    $read = $fn === 'clear' ? 'read' : 'readCancel';
    t_ok(UserScanRequest::$read($a['user']) !== null, "$file is seen");
    UserScanRequest::$fn($a['user']);
    t_ok(!file_exists($f), 'and removed once acted on');
    file_put_contents($f, json_encode(['requested_at' => time() - 30]));
    chown($f, $a['uid']);
    AccountFiles::$interpreters = ['/nonexistent'];
    UserScanRequest::$fn($a['user']);
    AccountFiles::$interpreters = null;
    t_ok(file_exists($f) && UserScanRequest::$read($a['user']) === null,
         "a $file that cannot be removed is not acted on twice");
    file_put_contents($f, json_encode(['requested_at' => time()]));
    chown($f, $a['uid']);
    t_ok(UserScanRequest::$read($a['user']) !== null, 'and a new one from the account is');
    UserScanRequest::$fn($a['user']);
}

// ── .htaccess ───────────────────────────────────────────────────────────────
mkdir($h . '/public_html', 0750);
chown($h . '/public_html', $a['uid']);
$ph = new PHPHardening();
$r = $ph->applyAccountHardening($a['user'], ['display_errors' => 'Off']);
t_ok($r['applied'] === ['display_errors'] && strpos(file_get_contents($h . '/public_html/.htaccess'), 'php_flag display_errors Off') !== false,
     '.htaccess settings are applied where there was no file');
t_eq([$a['uid'], $a['gid'], 0644], $st($h . '/public_html/.htaccess'), 'as the account\'s own file');
file_put_contents($h . '/public_html/.htaccess', "RewriteEngine On\nphp_flag display_errors On\n");
chmod($h . '/public_html/.htaccess', 0640);
$ph->applyAccountHardening($a['user'], ['display_errors' => 'Off', 'expose_php' => 'Off']);
t_eq("RewriteEngine On\nphp_flag display_errors Off\n\nphp_flag expose_php Off", file_get_contents($h . '/public_html/.htaccess'),
     'the rest of the file is kept');
t_eq([$a['uid'], $a['gid'], 0640], $st($h . '/public_html/.htaccess'), 'and its permissions');
$r = $ph->applyAccountHardening('../etc', ['x' => '1']);
t_ok($r['applied'] === [] && !empty($r['error']), 'a name that is not an account is refused, with a reason');
$r = $ph->applyAccountHardening($b['user'], ['display_errors' => 'Off']);
t_ok($r['applied'] === [] && !empty($r['error']), 'a failure is reported as not applied (' . ($r['error'] ?? '') . ')');

// ── Containment does not depend on any of this ──────────────────────────────
Database::setSetting('auto_quarantine', '1');
$s = new Scanner();
$f = $h . '/public_html/x.php';
foreach (['quarantine', 'delete'] as $how) {
    file_put_contents($f, t_inert_payload('x') . str_repeat("\n# confirmed by a person", 30));
    chown($f, $a['uid']);
    // Only an exact copy of confirmed malware is deleted without a copy.
    LearnedSignatures::learn($f, 'operator:x.php', 'taught by an operator');
    $name = (string) (LearnedSignatures::match((string) file_get_contents($f))['name'] ?? 'T');
    $id = Database::insert('threats', ['file_path' => $f, 'threat_name' => $name, 'severity' => 'high', 'status' => 'active']);
    AccountFiles::$interpreters = ['/nonexistent'];
    $how === 'quarantine' ? $s->quarantine($f, $id) : $s->applyThreatPolicy($f, $id, 'high');
    AccountFiles::$interpreters = null;
    $row = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]);
    t_ok(!file_exists($f) && $row['status'] === ($how === 'quarantine' ? 'quarantined' : 'deleted'), "$how works with no helper at all");
    t_eq(['.htaccess'], array_values(array_diff(scandir($h . '/public_html'), ['.', '..'])), 'and leaves nothing in the account\'s directory');
}

// Notes from older versions go when the file is put back, as the account.
file_put_contents($f, t_inert_payload('y'));
chown($f, $a['uid']);
$id = Database::insert('threats', ['file_path' => $f, 'threat_name' => 'T', 'severity' => 'low', 'status' => 'active']);
$s->quarantine($f, $id);
file_put_contents($f . '.serverscrub_removed', 'File quarantined by ServerScrub');
chown($f . '.serverscrub_removed', 0);
t_ok($s->restoreFromQuarantine($id), 'a file is restored');
t_ok(!file_exists($f . '.serverscrub_removed'), 'and the old note beside it is gone');
