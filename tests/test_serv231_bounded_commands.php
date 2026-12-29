<?php
/**
 * SERV-231: a command that ignores SIGTERM must never hold the caller.
 *
 * 26-27 Dec 2026, production: turning Mail Shield on hung the WHM panel for
 * 5.7 hours (php -> timeout -> exim). MailShield::run() wrapped commands in
 * `/usr/bin/timeout N` WITHOUT -k and read the pipes with a blocking
 * stream_get_contents(). `exim -C /etc/exim.conf -bh 127.0.0.1` (the smoke
 * test, 90 s) ignored TERM, so timeout(1) signalled it and then waited with
 * it; anything that had inherited stdout kept the pipe open as well. The
 * docker Exim exits on TERM, so no test saw it. And because cpsrvd serialises
 * requests, the one stuck request froze every page of the panel.
 *
 * Seven other classes ran commands the same way (Firewall, MailGuard,
 * MailQueue, MailShieldStore, NginxCache, OwnClamd, Scanner; MailboxInventory
 * too). All now go through BoundedRun: TERM at N, KILL at N+5 for the whole
 * process group, non-blocking reads, a hard return by N+10.
 *
 * The fake exim here traps TERM and forks a child that also ignores TERM and
 * holds stdout: exactly what v4.43.0 could not get out of. On v4.43.0 the
 * first enable below does not return at all.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/BoundedRun.php';
require_once dirname(__DIR__) . '/backend/lib/MailShield.php';
require_once dirname(__DIR__) . '/backend/lib/MailboxInventory.php';
require_once dirname(__DIR__) . '/backend/lib/Firewall.php';
require_once dirname(__DIR__) . '/backend/lib/OwnClamd.php';
require_once dirname(__DIR__) . '/backend/lib/Scanner.php';

$repo = dirname(__DIR__);
if (DIRECTORY_SEPARATOR !== '/' || !is_dir('/proc/self')) {
    // Deferred to the Linux run, as tests/run.php expects; the tier runner
    // counts NEEDS-LINUX on Linux as a SKIP, which blocks.
    echo "NEEDS-LINUX process groups and /proc: runs in the docker test image\n";
    exit(0);
}

$box = sys_get_temp_dir() . '/sg-231-' . getmypid() . '-' . bin2hex(random_bytes(4));
@mkdir($box, 0700, true);
register_shutdown_function(function () use ($box) {
    // Anything a check below left running is killed, so a failure here cannot
    // leave sleepers in the test image.
    @exec('pkill -KILL -f ' . escapeshellarg('sleep 300.231') . ' 2>/dev/null');
    @exec('rm -rf ' . escapeshellarg($box));
});

/** Live sleepers this test started, wherever they are now (they may have left every group). */
$sleepers = function (): int {
    $n = 0;
    foreach ((array) glob('/proc/[0-9]*/cmdline') as $f) {
        if (strpos(str_replace("\0", ' ', (string) @file_get_contents((string) $f)), 'sleep 300.231') === 0) {
            $s = (string) @file_get_contents(dirname((string) $f) . '/stat');
            $rp = strrpos($s, ')');
            if ($rp !== false && substr($s, $rp + 2, 1) !== 'Z') { $n++; }
        }
    }
    return $n;
};
/** Processes (not zombies) whose process group is $pgid. */
$alive = function (int $pgid): array {
    $left = [];
    foreach ((array) glob('/proc/[0-9]*/stat') as $f) {
        $s = (string) @file_get_contents((string) $f);
        $rp = strrpos($s, ')');
        if ($rp === false) { continue; }
        $x = explode(' ', substr($s, $rp + 2));
        if ((int) ($x[2] ?? 0) === $pgid && ($x[0] ?? '') !== 'Z') { $left[] = (int) basename(dirname((string) $f)); }
    }
    return $left;
};
$script = function (string $name, string $body) use ($box): string {
    $p = "$box/$name";
    file_put_contents($p, "#!/bin/sh\n" . $body);
    chmod($p, 0755);
    return $p;
};
// A sleeper; its odd duration is how cleanup finds it (GNU sleep takes fractions).
$sleeper = 'sleep 300.231';

// ══ 1. BoundedRun itself ═════════════════════════════════════════════════════
t_ok(BoundedRun::timeoutBin() !== null, 'the test image has timeout(1), as every supported server does');

$r = BoundedRun::argv(['/bin/sh', '-c', 'echo out; echo err >&2; exit 3'], 5);
t_eq([3, "out\n", "err\n", false], [$r['rc'], $r['out'], $r['err'], $r['timed_out']],
     'a normal command: its exit code and both streams come back unchanged');

$in = str_repeat("0123456789abcdef\n", 12000);     // 204 KB, three times a pipe buffer
$r = BoundedRun::argv(['cat'], 10, $in);
t_ok($r['out'] === $in && !$r['timed_out'], 'stdin larger than a pipe buffer is written without deadlocking against the reader');

// TERM ignored, a forked child also ignoring TERM and holding stdout: v4.43.0's hang.
// setsid: a child in a group of its own, as a real Exim gives each ${run} child.
$hang = $script('hang', "trap '' TERM\ncut -d' ' -f5 /proc/\$\$/stat > $box/hang.pgid\n( trap '' TERM; $sleeper ) &\nsetsid $sleeper &\n$sleeper\n");
$t0 = microtime(true);
$r = BoundedRun::argv([$hang], 2);
$took = microtime(true) - $t0;
t_ok($took < 2 + 10, sprintf('a command that ignores TERM and leaves a child on stdout returns within N+10 s (took %.1f s, N=2)', $took));
t_ok($took >= 2, 'and not before its limit: the limit is what it was given');
t_ok($r['timed_out'] && in_array($r['rc'], [124, 137], true), 'it is reported as TIMED OUT (rc ' . $r['rc'] . '), never as a normal exit');
$pg = (int) trim((string) @file_get_contents("$box/hang.pgid"));
t_ok($pg > 1 && $pg !== (function_exists('posix_getpgrp') ? posix_getpgrp() : (int) explode(' ', substr((string) file_get_contents('/proc/self/stat'), strrpos((string) file_get_contents('/proc/self/stat'), ')') + 2))[2]), 'it ran in a process group of its own, not the caller\'s');
t_eq([], $alive($pg), 'and nothing of that group is left running: the TERM-proof child was killed too');
t_eq(0, $sleepers(), 'nor the child that left the group: a real Exim\'s ${run} child does exactly that, and was found alive on testlinux');

// A daemon that escapes the group (setsid) with stdout open: the reader must still let go.
$r0 = microtime(true);
$r = BoundedRun::argv(['/bin/sh', '-c', "setsid $sleeper & echo started"], 30);
$took = microtime(true) - $r0;
t_ok($took < BoundedRun::DRAIN + 2, sprintf('a process that escaped the group with the pipe open holds the reader at most DRAIN s (took %.1f s)', $took));
t_eq([0, false], [$r['rc'], $r['timed_out']], 'the command itself finished: exit 0, not a timeout');
t_contains($r['note'], 'kept its output open', 'and the result says why reading stopped');
@exec('pkill -KILL -f ' . escapeshellarg('sleep 300.231') . ' 2>/dev/null');

// 10 MB to stdout, then hang.
$r0 = microtime(true);
$r = BoundedRun::argv(['/bin/sh', '-c', "head -c 10485760 /dev/zero; trap '' TERM; $sleeper"], 2);
$took = microtime(true) - $r0;
t_ok($took < 2 + 10, sprintf('10 MB of output and then a hang: no deadlock, returns within N+10 s (took %.1f s)', $took));
t_eq(BoundedRun::MAX_BYTES, strlen($r['out']), 'the output kept is capped at MAX_BYTES');
t_ok($r['truncated'] && strpos($r['note'], 'truncated') !== false, 'and the truncation is noted, not silent');

// Without timeout(1) the caller's own deadline still holds.
BoundedRun::$noTimeoutBinary = true;
$r0 = microtime(true);
$r = BoundedRun::argv(['/bin/sh', '-c', "trap '' TERM; exec sleep 300"], 1);
$took = microtime(true) - $r0;
BoundedRun::$noTimeoutBinary = false;
t_ok($took < 1 + 10 && $r['timed_out'], sprintf('with no timeout(1) on the server, PHP\'s own deadline kills it (took %.1f s)', $took));

// ══ 2. Mail Shield: enable, disable, repair with an Exim that ignores TERM ══
$py = trim((string) shell_exec("command -v python3 2>/dev/null")) ?: null;   // absolute: the ACL refuses a bare name
t_ok($py !== null, 'python3 is there for the inspector, as Mail Shield requires');
foreach (['acls/' . MailShield::ACL_BLOCK, 'acls/' . MailShield::NS_BLOCK, 'etc', 'libexec', 'spool/pending', 'store', 'backup'] as $d) { @mkdir("$box/ms/$d", 0755, true); }
$ms = "$box/ms";
$acl = "$ms/acls/" . MailShield::ACL_BLOCK . '/' . MailShield::ACL_FILE;
$exim = $script('exim', <<<SH
echo \$\$ >> $ms/exim.pids
case "\$*" in
  *"-bP configure_file"*) echo "$ms/exim.conf"; exit 0;;
  *"-bP primary_hostname"*) echo "primary_hostname = test.invalid"; exit 0;;
  *"-bP exim_user"*) echo "exim_user = \$(id -un)"; exit 0;;
  *"-bP"*) exit 0;;
  *"-bV"*) echo "Exim version 4.98 (fake)"; exit 0;;
  *"-bh"*)
    if [ -f $ms/hang ]; then
      cut -d' ' -f5 /proc/\$\$/stat >> $ms/hang.pgids
      trap '' TERM
      ( trap '' TERM; $sleeper ) &
      setsid $sleeper &
      $sleeper
    fi
    cat >/dev/null; echo "250 OK"; exit 0;;
  *) cat >/dev/null; exit 0;;
esac
SH);
$build = $script('buildeximconf', "cat $ms/acls/*/* > $ms/exim.conf 2>/dev/null; exit 0\n");
$restart = $script('restartsrv_exim', "date +%s >> $ms/restarts\nexit 0\n");
MailShield::overrideForTests([
    'acls' => "$ms/acls", 'etc' => "$ms/etc", 'libexec' => "$ms/libexec", 'pending' => "$ms/spool/pending",
    'store' => "$ms/store", 'backup' => "$ms/backup", 'inspector' => "$repo/backend/daemon/mailshield_inspect.py",
], ['exim' => $exim, 'build' => $build, 'restart' => $restart, 'python' => $py]);
MailShield::$mta = 'exim';
MailShield::$limits = ['smoke' => 2, 'smoke_ns' => 2, 'bv' => 5, 'build' => 10, 'restart' => 5];
MailShield::ensureSchema();
$N = 2;

$hand = "# hand-written block\nwarn  malware = *\n      message = refused: \$malware_name\n";
file_put_contents($acl, $hand);
$crit = function (string $like): int {
    return (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type = 'mailshield' AND severity = 'critical' AND description LIKE ?", ['%' . $like . '%'])['n'];
};
$sev = function (string $sev, string $like): int {
    return (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type = 'mailshield' AND severity = ? AND description LIKE ?", [$sev, '%' . $like . '%'])['n'];
};

// enable, smoke hangs -> fails, rolls back byte for byte, never restarts.
touch("$ms/hang");
$t0 = microtime(true);
$en = MailShield::enable('test');
$took = microtime(true) - $t0;
// Two test messages run: the change's and the rollback's check.
t_ok($took < 2 * ($N + 10), sprintf('enable with an Exim that ignores TERM returns (took %.1f s; two bounded test messages of N=%d)', $took, $N));
t_ok(empty($en['success']), 'and it FAILED: a test message that never came back verified nothing');
t_contains((string) ($en['error'] ?? ''), 'did not finish within ' . $N . ' s', 'the error says the step timed out');
t_contains((string) ($en['error'] ?? ''), 'exim -C ' . "$ms/exim.conf" . ' -bh 127.0.0.1', 'and names the command');
t_eq($hand, (string) @file_get_contents($acl), 'the hand-written block is restored BYTE FOR BYTE');
t_ok(!is_file("$ms/restarts"), 'and Exim was never restarted');
t_eq('0', Database::setting('ms_enabled', '0'), 'Mail Shield is recorded as off');
t_eq(1, $crit('did not finish within ' . $N . ' s and was killed: exim -C'), 'ONE critical alert names the step and the command');
// SERV-243 (#2): the rollback does not send the test message that just hung
// a second time. 4.43.1 took 2N+13 s (193 s at N=90); now one N.
t_ok($took < $N + 10, sprintf('SERV-243: enable on a hanging test message fails within N+10 s, not 2N+13 (took %.1f s)', $took));
// (#3): the restored block is the operator's own; the alert says it was
// restored and why it was not re-sent, not that the rollback is broken.
t_eq(0, $crit('ROLLBACK ALSO FAILS VALIDATION'), 'SERV-243: a hung test message does not raise "ROLLBACK ALSO FAILS VALIDATION" over a byte-identical restore');
t_eq(1, $crit('restored byte for byte'), 'the alert says the previous block was restored byte for byte (read back, not assumed)');
t_contains((string) ($en['error'] ?? ''), 'not re-sent', 'and the panel result says the test message was not re-sent, and why');
t_eq(0, $sleepers(), 'no child of the timed-out test message is left, including one in a group of its own');
foreach (array_filter(array_map('intval', file("$ms/hang.pgids", FILE_IGNORE_NEW_LINES) ?: [])) as $g) {
    t_eq([], $alive($g), 'no process of the timed-out test message (group ' . $g . ') is left running');
}

// A normal enable: unchanged.
@unlink("$ms/hang");
$en = MailShield::enable('test');
t_ok(!empty($en['success']), 'a normal enable still works: ' . ($en['error'] ?? 'ok'));
t_ok(MailShield::isOurs((string) @file_get_contents($acl)), 'and Mail Shield\'s block is in place');
t_eq(1, count(file("$ms/restarts") ?: []), 'and Exim was restarted once, after the config passed');

// disable, smoke hangs -> still completes (the smoke's exit code never mattered;
// a timeout must not put Mail Shield back), with the unverified step said.
touch("$ms/hang");
$t0 = microtime(true);
$dis = MailShield::disable('test');
$took = microtime(true) - $t0;
t_ok($took < $N + 10 + 3, sprintf('disable with an Exim that ignores TERM returns within N+10 s (took %.1f s)', $took));
t_ok(!empty($dis['success']), 'and disable COMPLETES: taking our block out is not undone by a test message that hung');
t_eq($hand, (string) @file_get_contents($acl), 'the hand-written block is back, byte for byte');
t_eq('0', Database::setting('ms_enabled', '1'), 'Mail Shield is off');
t_contains((string) ($dis['warning'] ?? ''), 'did not finish', 'and the result says the test message was NOT verified');
t_eq(1, $sev('high', 'test message did not finish'), 'one alert says so');

// repair (presenceCheck forced), smoke hangs -> fails and is rolled back.
@unlink("$ms/hang");
t_ok(!empty(MailShield::enable('test')['success']), 'enabled again for the repair check');
@unlink($acl);
touch("$ms/hang");
$t0 = microtime(true);
$pc = MailShield::presenceCheck(true);
$took = microtime(true) - $t0;
t_ok($took < 2 * ($N + 10), sprintf('repair with an Exim that ignores TERM returns (took %.1f s)', $took));
t_ok(empty($pc['repaired']), 'and the repair is reported as NOT done');
t_contains((string) ($pc['error'] ?? ''), 'did not finish', 'saying the step timed out');
t_ok(!is_file($acl), 'and the file is rolled back to what it was (absent)');

// ══ 3. The panel request: a background job, back at once ══════════════════
@unlink("$ms/hang");
$started = [];
MailShield::$jobStarter = function (string $id) use (&$started): bool { $started[] = $id; return true; };
Database::setSetting('ms_job', '');
touch("$ms/hang");
$t0 = microtime(true);
$j = MailShield::startJob('enable', 'test');
$took = microtime(true) - $t0;
t_ok($took < 5 && !empty($j['queued']), sprintf('the panel\'s enable returns at once with a job (took %.2f s; limit 30)', $took));
t_eq('running', MailShield::job()['state'] ?? '', 'and the job is running');
$again = MailShield::startJob('disable', 'test');
t_ok(empty($again['success']) && ($again['code'] ?? 0) === 409, 'a second change while one runs is refused, not run alongside');
$r = MailShield::runJob((string) $started[0]);
$jj = MailShield::job();
t_eq('failed', $jj['state'] ?? '', 'an enable whose test message timed out ends the job FAILED, never "done"');
t_contains((string) ($jj['result']['error'] ?? ''), 'did not finish', 'and the job carries the reason for the panel');
@unlink("$ms/hang");

// A job whose process died is not left "running" for ever.
Database::setSetting('ms_job', (string) json_encode(['id' => 'x', 'action' => 'disable', 'state' => 'running', 'started' => time(), 'pid' => 2147483646]));
t_eq('failed', MailShield::job()['state'] ?? '', 'a job whose process is gone is reported failed');
MailShield::$jobStarter = null;

$api = t_code($repo . '/backend/api/index.php');
$route = t_fn_body($api, 'routeMailShield', 'php');
foreach (['enable', 'disable', 'repair'] as $a) {
    t_contains($route, "MailShield::startJob('$a'", "the panel's $a goes through a background job");
}
t_ok(strpos($route, 'MailShield::enable(') === false && strpos($route, 'MailShield::disable(') === false
     && strpos($route, 'presenceCheck(true)') === false,
     'and no Mail Shield change runs inside the panel request any more');
t_contains(t_code($repo . '/backend/cli/serverscrub.php'), 'MailShield::runJob(', 'the job is run by the CLI');

// ══ 4. The other helpers ════════════════════════════════════════════════════
$trap = $script('trap', "trap '' TERM\n( trap '' TERM; $sleeper ) &\n$sleeper\n");

$t0 = microtime(true);
$mi = MailboxInventory::exec([$trap]);
$took = microtime(true) - $t0;
t_ok($took < 15 + 10, sprintf('MailboxInventory::exec returns within its 15 s + 10 (took %.1f s)', $took));
t_ok(in_array($mi['rc'], [124, 137], true), 'and reports a non-zero exit, not an empty success');

$sh = new ReflectionMethod('Firewall', 'shBounded');
$sh->setAccessible(true);
$t0 = microtime(true);
$fw = $sh->invoke(null, escapeshellarg($trap) . ' | wc -l', 2);
$took = microtime(true) - $t0;
t_ok($took < 2 + 10, sprintf('Firewall::shBounded returns within its limit + 10, pipeline and all (took %.1f s)', $took));
t_ok($fw['timed_out'], 'and says it timed out: an iptables count from a killed command is not a count');

$cs = new ReflectionMethod('Scanner', 'clamdscanUsable');
$cs->setAccessible(true);
$t0 = microtime(true);
$ok = $cs->invoke(null, $trap);
$took = microtime(true) - $t0;
t_ok($took < 5 + 10 && $ok === false, sprintf('Scanner\'s clamdscan probe returns within its 5 s + 10, as unusable (took %.1f s)', $took));

@mkdir("$box/clam", 0755);
copy($trap, "$box/clam/clamconf"); chmod("$box/clam/clamconf", 0755);
$dd = new ReflectionMethod('OwnClamd', 'databaseDir');
$dd->setAccessible(true);
$t0 = microtime(true);
$d = $dd->invoke(null, "$box/clam/clamscan");
$took = microtime(true) - $t0;
t_ok($took < 20 + 10 && $d === null, sprintf('OwnClamd\'s clamconf read returns within its 20 s + 10, as unknown (took %.1f s)', $took));

// Every listed helper runs through BoundedRun; none blocks on exec() under a bare timeout.
foreach (['Firewall', 'MailGuard', 'MailQueue', 'MailShield', 'MailShieldStore', 'NginxCache', 'OwnClamd', 'Scanner', 'MailboxInventory'] as $c) {
    $src = t_code("$repo/backend/lib/$c.php");
    t_contains($src, "require_once __DIR__ . '/BoundedRun.php'", "$c loads BoundedRun itself");
    $bare = array_filter(explode("\n", $src), function (string $l): bool {
        return preg_match('/\b(?:shell_)?exec\s*\(/', $l) === 1 && strpos($l, 'timeout') !== false && strpos($l, 'BoundedRun') === false;
    });
    t_eq([], array_values($bare),
         "$c has no exec() of a bare `timeout N` (no -k, blocking read)");
}
$run = t_fn_body(t_code("$repo/backend/lib/MailShield.php"), 'run', 'php');
t_ok(strpos($run, 'stream_get_contents') === false && strpos($run, 'BoundedRun::argv') !== false,
     'MailShield::run reads through BoundedRun, not a blocking stream_get_contents');

