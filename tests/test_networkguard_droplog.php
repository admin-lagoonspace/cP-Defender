<?php
/**
 * Under CSF or firewalld, port scans are read from the firewall's own drop
 * log -- from the kernel only.
 *
 * Shakaal 63 (b0b704d): with firewalld owning the rules, nmap -sS of 4,000
 * ports counted 0, and the CHANGELOG said these scans were "read from
 * connection tracking". Prod runs CSF.
 *
 * Shakaal 64 (a0d4417, blocker): the fix read /var/log/messages, which syslog
 * fills from /dev/log. Any account ran `logger -t kernel 'Firewall: *TCP_IN
 * Blocked* SRC=9.9.9.9 ...'` twelve times and 9.9.9.9 was a scanner, to be
 * blocked. Now only the journal's kernel transport (journalctl -k) and the
 * ring buffer (/dev/kmsg, kernel facility 0) are read. Neither firewall's
 * settings or rules are ever changed; with logging off the panel says scans
 * are not seen.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb  = str_replace('\\', '/', $ctx['sandbox']);

$now = 1797700000;
$csf = function (string $src, int $port, string $dst = '198.51.100.10', string $flags = 'SYN') {
    return "Firewall: *TCP_IN Blocked* IN=eth0 OUT= MAC=00:16:3e:00:00:01 SRC=$src DST=$dst LEN=44 TOS=0x00 PREC=0x00 TTL=40 ID=54321 PROTO=TCP SPT=40000 DPT=$port WINDOW=1024 RES=0x00 $flags URGP=0";
};
$fwd = function (string $src, int $port, string $dst = '198.51.100.10') {
    return "filter_IN_public_REJECT: IN=eth0 OUT= MAC=00:16:3e:00:00:01 SRC=$src DST=$dst LEN=44 TOS=0x00 PREC=0x00 TTL=40 ID=1 PROTO=TCP SPT=40000 DPT=$port WINDOW=1024 RES=0x00 SYN URGP=0";
};
t_eq(['203.0.113.7', 23, '198.51.100.10'], FirewallEngine::parseDropLine($csf('203.0.113.7', 23)), 'a CSF drop line is a probe');
t_eq(['203.0.113.8', 3389, '198.51.100.10'], FirewallEngine::parseDropLine($fwd('203.0.113.8', 3389)), 'a firewalld LogDenied line is a probe');
t_eq(null, FirewallEngine::parseDropLine($csf('203.0.113.7', 81, '198.51.100.10', 'ACK')), 'an ACK is not a new connection attempt');
t_eq(null, FirewallEngine::parseDropLine('sshd[1]: x ' . $csf('203.0.113.7', 23)), 'the prefix must start the message');

// ---- the sources ----------------------------------------------------------------
$rp = new ReflectionProperty('FirewallEngine', 'backend'); $rp->setAccessible(true);
FirewallEngine::$csfConf = "$sb/csf.conf";
FirewallEngine::$firewalldConf = "$sb/firewalld.conf";
FirewallEngine::$uptime = "$sb/uptime";
file_put_contents("$sb/uptime", "10000.00 1.00\n");
$boot = $now - 10000;
// The ring buffer: PRI,SEQ,USEC,FLAGS;MSG. PRI 4 = kernel facility, warning; 12 = user facility.
$rec = function (int $pri, int $at, string $msg) use ($boot) { return "$pri,1," . (($at - $boot) * 1000000) . ",-;$msg"; };
file_put_contents("$sb/kmsg", implode("\n", [
    $rec(4, $now - 60, $csf('203.0.113.7', 23)),
    $rec(4, $now - 50, $csf('203.0.113.7', 8080)),
    $rec(4, $now - 3600, $csf('203.0.113.9', 1433)),             // older than 15 minutes
    $rec(12, $now - 40, $csf('9.9.9.9', 5900)),                  // root writing /dev/kmsg: user facility
]) . "\n");
FirewallEngine::$kmsg = "$sb/kmsg";
// The journal: only entries on the kernel transport count.
$journal = implode("\n", [
    json_encode(['_TRANSPORT' => 'kernel', 'MESSAGE' => $fwd('203.0.113.8', 3389), '__REALTIME_TIMESTAMP' => (string) (($now - 30) * 1000000), '__CURSOR' => 'c1']),
    json_encode(['_TRANSPORT' => 'syslog', 'SYSLOG_IDENTIFIER' => 'kernel', '_UID' => '1000', 'MESSAGE' => $csf('9.9.9.9', 23), '__REALTIME_TIMESTAMP' => (string) (($now - 20) * 1000000), '__CURSOR' => 'c2']),
    json_encode(['_TRANSPORT' => 'stdout', 'MESSAGE' => $csf('9.9.9.9', 24), '__REALTIME_TIMESTAMP' => (string) (($now - 20) * 1000000), '__CURSOR' => 'c3']),
]);
$cmds = [];
LogTrust::$runner = function (string $c) use (&$cmds, $journal) {
    $cmds[] = $c;
    return strpos($c, 'journalctl') === 0 && strpos($c, ' -k') !== false ? ['code' => 0, 'out' => $journal] : ['code' => 127, 'out' => ''];
};
$calls = [];
FirewallEngine::setRunner(function (string $c) use (&$calls) { $calls[] = $c; return ['out' => '', 'code' => 1]; });

$rp->setValue(null, 'csf');
file_put_contents("$sb/csf.conf", "TESTING = \"0\"\nDROP_LOGGING = \"1\"\n");
t_eq('droplog', FirewallEngine::ensureProbeLog(), 'CSF with DROP_LOGGING="1": its drop log is read');
$p = FirewallEngine::dropLogProbes($now);
$srcs = array_values(array_unique(array_column((array) $p, 0)));
sort($srcs);
t_eq(['203.0.113.7', '203.0.113.8'], $srcs, 'kernel drop lines of the last 15 minutes are probes, from the journal and the ring buffer');
t_ok(!in_array('9.9.9.9', $srcs, true),
     'AN ACCOUNT\'S `logger -t kernel` LINE IS NEVER A PROBE: not the kernel transport, not kernel facility (Shakaal 64)');
t_ok((bool) array_filter($cmds, function ($c) { return strpos($c, 'journalctl') === 0 && strpos($c, ' -k') !== false; }), 'the journal is asked for kernel messages only');
$src = file_get_contents($ctx['repo'] . '/backend/lib/FirewallEngine.php');
t_ok(strpos(t_fn_body($src, 'dropLogProbes', 'php'), '/var/log') === false && strpos($src, '$kernelLogs') === false,
     'no file syslog fills is read for drops');
file_put_contents("$sb/csf.conf", "DROP_LOGGING = \"0\"\n");
t_eq('off', FirewallEngine::ensureProbeLog(), 'CSF with DROP_LOGGING="0": nothing to read');
t_eq([], FirewallEngine::probeEntries(), 'and no probes are claimed');

$rp->setValue(null, 'firewalld');
file_put_contents("$sb/firewalld.conf", "DefaultZone=public\nLogDenied=off\n");
t_eq('off', FirewallEngine::ensureProbeLog(), 'firewalld with LogDenied=off: nothing to read');
file_put_contents("$sb/firewalld.conf", "DefaultZone=public\nLogDenied=all\n");
t_eq('droplog', FirewallEngine::ensureProbeLog(), 'firewalld with LogDenied=all: its denied-packet log is read');
$wrote = array_filter($calls, function ($c) {
    return preg_match('/\b(?:csf|firewall-cmd|iptables|ip6tables|nft|ipset)\b/', $c) && !preg_match('/\b(?:list|-L|-S|--get-|--list|-n -L|command -v)\b/', $c);
});
t_eq([], array_values($wrote), 'NEITHER CSF\'S NOR FIREWALLD\'S RULES OR SETTINGS ARE TOUCHED');

// ---- what the panel says -----------------------------------------------------------
Database::setSetting('ng_scan_enabled', '1');
$rp->setValue(null, 'csf');
file_put_contents("$sb/csf.conf", "DROP_LOGGING = \"0\"\n");
$v = NetworkGuard::scanVisibility('off');
t_ok($v['seen'] === false && strpos($v['text'], 'Port scans are not seen') === 0 && strpos($v['text'], 'DROP_LOGGING') !== false,
     'UNDER CSF WITHOUT DROP LOGGING THE PANEL SAYS SCANS ARE NOT SEEN, and which setting would change that: ' . $v['text']);
file_put_contents("$sb/csf.conf", "DROP_LOGGING = \"1\"\n");
FirewallEngine::dropLogProbes($now);
$v = NetworkGuard::scanVisibility('droplog');
t_ok($v['seen'] === true && strpos($v['text'], 'drop log') !== false, 'with drop logging on, it says where scans are read from: ' . $v['text']);
t_ok(strpos($v['text'], 'fast scan') !== false && strpos($v['text'], 'slow') === false,
     'the CSF limit is described the right way round: 30 a minute cuts a FAST scan (Shakaal 65)');
FirewallEngine::$kmsg = "$sb/no-such-kmsg";
LogTrust::$runner = function (string $c) { return ['code' => 127, 'out' => '']; };
t_eq(null, FirewallEngine::dropLogProbes($now), 'no journal and no /dev/kmsg: nothing could be read');
$v = NetworkGuard::scanVisibility('droplog');
t_ok($v['seen'] === false && strpos($v['text'], 'could not be read') !== false, 'and the panel says "not seen", never a quiet zero: ' . $v['text']);
t_ok(NetworkGuard::scanVisibility('set')['seen'] === true, 'ServerScrub\'s own firewall: scans are seen');

// ---- wiring --------------------------------------------------------------------------
$fw = file_get_contents($ctx['repo'] . '/backend/lib/Firewall.php');
t_contains(t_fn_body($fw, 'getStats', 'php'), "'scan_visibility'", 'the firewall page gets the scan visibility');
$js = file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'loadFirewallStages'), 'scan_visibility', 'and shows it in the status line');
$ng = file_get_contents($ctx['repo'] . '/backend/lib/NetworkGuard.php');
t_contains(t_fn_body($ng, 'run', 'php'), "Database::setSetting('ng_scan_visibility'", 'each pass records what it could see');
$cl = file_get_contents($ctx['repo'] . '/CHANGELOG.md');
$unrel = substr($cl, 0, (int) strpos($cl, "\n## [", 20));
t_ok(strpos($unrel, 'read from connection tracking') === false, 'the CHANGELOG no longer claims CSF/firewalld probes are read from connection tracking');
t_ok(strpos($unrel, 'a slow scan can be missed') === false, 'nor that the CSF limit misses slow scans (Shakaal 65)');

$rp->setValue(null, null);
FirewallEngine::setRunner(null);
LogTrust::$runner = null;
FirewallEngine::$csfConf = '/etc/csf/csf.conf';
FirewallEngine::$firewalldConf = '/etc/firewalld/firewalld.conf';
FirewallEngine::$kmsg = '/dev/kmsg';
FirewallEngine::$uptime = '/proc/uptime';
