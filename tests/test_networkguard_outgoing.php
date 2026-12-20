<?php
/**
 * The server's own outgoing connections are not an attack on it (SERV-164).
 *
 * On a live server, 2026-12-16 03:45, port-scan detection recorded
 * api.wordpress.org (66.6.42.251) as scanning the server, and the ladder
 * blocked it. It stayed blocked for three days, so every WordPress site on
 * the server lost update checks, plugin installs and translations.
 *
 * Nobody had scanned anything. WordPress's own update checks connect OUT to
 * 66.6.42.251:443. Each connection leaves a TIME_WAIT socket on a new local
 * ephemeral port. Detection counted sockets on ports the server does not
 * listen on as "closed ports probed", so ten update checks in a minute came
 * to "probed 10 closed ports". The flood limit counted outgoing ESTABLISHED
 * connections the same way. A probe of a closed port leaves no socket on
 * Linux at all, so the old rule could only ever see the server's own traffic.
 *
 * Now both count only connections that came IN, to a port the server listens
 * on. SYN_SENT (always outgoing) is never counted. The server's own addresses,
 * its DNS resolvers and the update servers are never acted on. Blocks the old
 * rule left on such addresses are lifted on the next run.
 *
 * The socket table below is built from those facts. The original log lines
 * were not available to this test's author.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sandbox = $ctx['sandbox'];
require_once $ctx['repo'] . '/backend/lib/NetworkGuard.php';

/** /proc/net/tcp hex for an IPv4 address and port. */
$hx = function (string $ip, int $port): string {
    return strtoupper(bin2hex(strrev(inet_pton($ip)))) . ':' . sprintf('%04X', $port);
};
$me   = '203.0.113.10';                  // this server
$wp   = '66.6.42.251';                   // api.wordpress.org
$scan = '198.51.100.7';                  // a real scanner
$flood = '198.51.100.8';                 // a real flood on SSH
$dns  = '198.51.100.53';                 // the configured resolver
$listen = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 2083, 2087, 2096];
$rows = [];
$add = function (string $l, string $r, string $st) use (&$rows) {
    $rows[] = sprintf('%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d', count($rows), $l, $r, $st, count($rows) + 1000);
};
foreach ($listen as $p) { $add($hx('0.0.0.0', $p), $hx('0.0.0.0', 0), '0A'); }
// WordPress update checks: out to 443, from ephemeral ports. TIME_WAIT, SYN_SENT and ESTABLISHED.
for ($i = 0; $i < 12; $i++)  { $add($hx($me, 41000 + $i), $hx($wp, 443), '06'); }
for ($i = 0; $i < 3; $i++)   { $add($hx($me, 42000 + $i), $hx($wp, 443), '02'); }
for ($i = 0; $i < 200; $i++) { $add($hx($me, 43000 + $i), $hx($wp, 443), '01'); }
// A real scan: one address opening 12 of our services at once.
foreach (array_slice($listen, 0, 12) as $i => $p) { $add($hx($me, $p), $hx($scan, 50000 + $i), $i % 2 ? '03' : '06'); }
// A real flood: 160 connections in to SSH.
for ($i = 0; $i < 160; $i++) { $add($hx($me, 22), $hx($flood, 30000 + $i), '01'); }
// The resolver touching as many services as the scanner (it never would; it must not matter).
foreach (array_slice($listen, 0, 12) as $i => $p) { $add($hx($me, $p), $hx($dns, 51000 + $i), '06'); }

$proc = "$sandbox/ng164";
@mkdir($proc, 0700, true);
file_put_contents("$proc/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" . implode("\n", $rows) . "\n");
file_put_contents("$proc/tcp6", "  sl  local_address rem_address   st\n");
file_put_contents("$proc/udp", "  sl  local_address rem_address   st\n");
file_put_contents("$proc/udp6", "  sl  local_address rem_address   st\n");
file_put_contents("$proc/resolv.conf", "search example.test\nnameserver $dns\nnameserver not-an-ip\n");
// Connection tracking (Shakaal 60): a connect/SYN scan of closed ports from
// 198.51.100.9, refused (CLOSE) and dropped (SYN_SENT UNREPLIED), plus our own
// connections out to api.wordpress.org, which start from our address.
$prober = '198.51.100.9';
$ct = [];
foreach (range(4000, 4011) as $i => $p) {
    $ct[] = $i % 2
        ? "ipv4     2 tcp      6 9 CLOSE src=$prober dst=$me sport=" . (55000 + $i) . " dport=$p src=$me dst=$prober sport=$p dport=" . (55000 + $i) . " mark=0 zone=0 use=2"
        : "ipv4     2 tcp      6 117 SYN_SENT src=$prober dst=$me sport=" . (55000 + $i) . " dport=$p [UNREPLIED] src=$me dst=$prober sport=$p dport=" . (55000 + $i) . " mark=0 zone=0 use=2";
}
for ($i = 0; $i < 40; $i++) {
    $ct[] = "ipv4     2 tcp      6 431999 ESTABLISHED src=$me dst=$wp sport=" . (44000 + $i) . " dport=443 src=$wp dst=$me sport=443 dport=" . (44000 + $i) . " [ASSURED] mark=0 zone=0 use=2";
}
file_put_contents("$proc/nf_conntrack", implode("\n", $ct) . "\n");
NetworkGuard::$procDir    = $proc;
NetworkGuard::$resolvConf = "$proc/resolv.conf";

BruteForce::ensureSchema();
Database::setSetting('ng_scan_enabled', '1');
Database::setSetting('ng_flood_enabled', '1');
Database::setSetting('ng_scan_ports', '10');
Database::setSetting('ng_flood_limit', '150');
Database::setSetting('bf_whitelist', '');
// No live DNS in a test: the update-server list as the daily lookup leaves it, without 66.6.42.251,
// so what keeps it unblocked below is the incoming-only rule itself.
Database::setSetting('ng_update_ips', json_encode(['ts' => time(), 'ips' => ['192.0.2.200']]));

$s = NetworkGuard::detectScans();
t_ok(!isset($s['ports'][$wp]), 'API.WORDPRESS.ORG IS NOT A PORT SCANNER: twelve update checks leave TIME_WAIT on our ephemeral ports, not probes: ' . json_encode($s['ports']));
t_eq(12, $s['ports'][$scan] ?? 0, 'an address opening twelve of our services at once is still seen as a scan');
t_ok(!isset($s['ports'][$dns]), 'the configured DNS resolver is never acted on, whatever its sockets show');

t_eq(12, $s['ports'][$prober] ?? 0, 'A SCAN OF TWELVE CLOSED PORTS IS SEEN, from connection tracking (it was invisible: no socket is left)');
$probes = NetworkGuard::closedPortProbes($listen);
t_ok(!in_array($wp, array_column($probes, 0), true), 'our own connections out in the tracking table are never probes');

$f = NetworkGuard::detectFloods();
t_ok(!isset($f['counts'][$wp]), 'NOR A FLOOD: 200 of our own connections out to it are not 200 connections in: ' . json_encode($f['counts']));
t_eq(160, $f['counts'][$flood] ?? 0, 'a real flood of 160 connections in to SSH is still seen');

$in = NetworkGuard::halfOpenConnections($listen);
t_ok(!in_array($wp, array_column($in, 0), true), 'SYN_SENT and TIME_WAIT on an ephemeral port are never counted as incoming');
$n = (int) Database::query("SELECT COUNT(*) FROM brute_force_attempts WHERE ip_address = ?", [$wp])->fetchColumn();
t_eq(0, $n, 'and nothing is recorded against it for the ladder to block');

// The operator's whitelist now reaches both detectors (it was merged as ip => true
// and the check read the values, so it never matched; the ladder still skipped it when blocking).
Database::setSetting('bf_whitelist', $scan);
t_ok(!isset(NetworkGuard::detectScans()['ports'][$scan]), 'an address on the operator\'s whitelist is not recorded as a scan');
Database::setSetting('bf_whitelist', '');

// The old rule's blocks are lifted on the next run: api.wordpress.org, once
// the daily lookup knows it, and this server's own address.
Database::setSetting('ng_update_ips', json_encode(['ts' => time(), 'ips' => [$wp]]));
foreach ([$wp, $flood] as $ip) {
    Database::query("INSERT OR REPLACE INTO brute_force_offenders (ip_address, service, attempts, blocked, blocked_at) VALUES (?, 'portscan', 10, 1, ?)", [$ip, time()]);
}
$freed = NetworkGuard::releaseProtected();
t_eq(1, $freed, 'THE FIRST RUN AFTER THE UPGRADE LIFTS THE BLOCK ON API.WORDPRESS.ORG');
t_eq(0, (int) Database::query("SELECT COUNT(*) FROM brute_force_offenders WHERE ip_address = ? AND blocked = 1", [$wp])->fetchColumn(), 'and its row no longer says blocked');
t_eq(1, (int) Database::query("SELECT COUNT(*) FROM brute_force_offenders WHERE ip_address = ? AND blocked = 1", [$flood])->fetchColumn(), 'a real offender stays blocked');
t_ok(in_array($dns, NetworkGuard::neverBlock(), true) && in_array($wp, NetworkGuard::neverBlock(), true), 'the never-block set holds the resolver and the update server');
t_ok(!in_array('not-an-ip', NetworkGuard::resolvers(), true), 'a resolv.conf line that is not an address is ignored');

// Linux parity: nothing here depends on the install mode.
$src = (string) file_get_contents($ctx['repo'] . '/backend/lib/NetworkGuard.php');
t_ok(strpos($src, 'INSTALL_MODE') === false && strpos($src, 'isCpanel') === false, 'the rule is the same on cPanel and plain Linux');

// Shakaal 60: a probe of a closed port is reset at once and leaves neither a
// socket nor a tracking entry, so the kernel is asked to remember each new
// inbound SYN in a timed set of our own (checked before adding, or the chain
// grows every run). Behaviour on a real kernel: docker/tiers/ng-direction.sh.
$fe = t_fn_body((string) file_get_contents($ctx['repo'] . '/backend/lib/FirewallEngine.php'), 'ensureProbeLog', 'php');
t_ok(strpos($fe, "'@' . self::SET_PROBE) === false") !== false && strpos($fe, "'iptables -C '") !== false,
     'the probe rule is added once: nft and iptables both look for it before adding');
t_ok(strpos($fe, 'ct state new update @') !== false && strpos($fe, '--syn -m conntrack --ctstate NEW -j SET') !== false,
     'and it records only new inbound SYNs, never our own connections out');
$run = t_fn_body($src, 'run', 'php');
t_ok(strpos($run, 'FirewallEngine::ensureProbeLog()') !== false, 'every scan-detection run makes sure the probe log is on');
// What the set holds is read, minus our own addresses and real services.
$calls = [];
FirewallEngine::setRunner(function (string $c) use (&$calls, $prober) {
    $calls[] = $c;
    if (strpos($c, 'nft list set') !== false) {
        return ['out' => "elements = { $prober . 9001 expires 14m, $prober . 9002 expires 14m, $prober . 443 expires 1m, 127.0.0.1 . 9003 expires 2m }", 'code' => 0];
    }
    return ['out' => '', 'code' => 0];
});
$rp = new ReflectionProperty('FirewallEngine', 'backend'); $rp->setAccessible(true); $rp->setValue(null, 'nftables');
$pe = FirewallEngine::probeEntries();
t_eq([[$prober, 9001], [$prober, 9002], [$prober, 443], ['127.0.0.1', 9003]], $pe, 'the nft probe set is parsed as source and port');
$rp->setValue(null, null);
FirewallEngine::setRunner(null);
