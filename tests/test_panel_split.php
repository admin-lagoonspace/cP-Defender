<?php
/**
 * Sign-in limit and owner identification through the two panel processes.
 *
 * Since 4.41.0 the standalone panel is panel_web.py (an unprivileged user, on
 * the network) asking panel_helper.py (root, local socket) to run each API
 * call. The sign-in limit tells root's SSH tunnel from a local account by the
 * owner of the visitor's connection on this machine (PanelAccessGate::who),
 * which needs both ends of that connection. The helper protocol carried only
 * the address, so every visitor on 127.0.0.1 was one bucket again: a local
 * account that kept failing locked root out of its own tunnel. And with no
 * Host names configured, a loopback visitor's Host header was not checked,
 * so a page elsewhere could point a name of its own at 127.0.0.1.
 *
 * Runs the real processes, as root, in the Docker step.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0
    || trim((string) shell_exec('command -v python3')) === '' || trim((string) shell_exec('command -v runuser')) === '') {
    echo "SKIP needs root, python3 and runuser (docker)\n";
    return;
}

$root = "$sandbox/split";
foreach (['database', 'logs', 'config'] as $d) { mkdir("$root/$d", 0700, true); }
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$repo/frontend") . ' ' . escapeshellarg($root));
file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', 'standalone'); define('QUARANTINE_DIR', '$root/q');");
file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
$s = stream_socket_server('tcp://0.0.0.0:0');
$port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
fclose($s);
file_put_contents("$root/web.json", json_encode(['bind' => '0.0.0.0', 'port' => $port, 'allow_from' => [], 'hosts' => [], 'tls' => null]));

$procs = [];
$start = function (array $cmd) use (&$procs, $root): void {
    $procs[] = proc_open(array_merge(['setsid', 'env', 'SG_ROOT=' . $root], $cmd),
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$root/split.log", 'a'], 2 => ['file', "$root/split.log", 'a']], $x);
};
register_shutdown_function(function () use (&$procs) {
    foreach ($procs as $p) { $pid = proc_get_status($p)['pid']; exec("kill -9 -- -$pid 2>/dev/null"); }
});
$start(['python3', '-I', '-S', '-B', "$root/backend/daemon/panel_helper.py", '--php', PHP_BINARY, '--user', 'nobody']);
for ($i = 0; $i < 100 && !file_exists('/run/serverscrub/helper.sock'); $i++) { usleep(50000); }
$start(['python3', '-I', '-S', '-B', "$root/backend/daemon/panel_web.py", '--config', "$root/web.json", '--user', 'nobody']);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(50000); }
t_ok((bool) @fsockopen('127.0.0.1', $port), 'both panel processes are up: ' . substr((string) @file_get_contents("$root/split.log"), -300));

/** One sign-in as $user, to $to; the status code. */
$login = function (string $user, string $to, array $body, string $host = 'localhost') use ($port): int {
    $c = "\$x = @file_get_contents('http://$to:$port/backend/api/index.php?r=auth/login', false, stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true, 'timeout' => 30,"
       . " 'header' => \"Host: $host\\r\\nContent-Type: application/json\\r\\n\", 'content' => " . var_export(json_encode($body), true) . "]])); echo substr(\$http_response_header[0] ?? '', 9, 3);";
    return (int) shell_exec('runuser -u ' . $user . ' -- ' . escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>/dev/null');
};
$login('root', '127.0.0.1', ['username' => 'x', 'password' => 'y']);   // opens the database
$pdo = new PDO("sqlite:$root/database/serverscrub.db");
$pdo->exec('PRAGMA busy_timeout=10000');
$good = 'correct-' . bin2hex(random_bytes(6));
$pdo->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('local_admin_user', 'boss'), ('local_admin_hash', ?)")->execute([password_hash($good, PASSWORD_BCRYPT)]);
$wrong = ['username' => 'boss', 'password' => 'wrong-Secret77'];
$clear = function () use ($pdo): void { $pdo->exec('DELETE FROM signin_limits'); };
$longer = function () use ($pdo): void { $pdo->exec('UPDATE signin_limits SET until = MAX(until, ' . time() . ') + 25 WHERE fails > 0'); };
$buckets = function () use ($pdo): array { return $pdo->query("SELECT who, fails FROM signin_limits WHERE who LIKE 'address:%'")->fetchAll(PDO::FETCH_KEY_PAIR); };

$clear();
t_eq(200, $login('root', '127.0.0.1', ['username' => 'boss', 'password' => $good]), 'the owner signs in through web process and helper');

// A local account that keeps failing is slowed; root's tunnel is not.
foreach (['127.0.0.1', '127.0.0.2'] as $to) {
    $clear();
    $seen = [];
    for ($i = 0; $i < 10; $i++) { $seen[] = $login('nobody', $to, $wrong); }
    t_ok(in_array(429, $seen, true), "a local account failing on $to is slowed: " . implode(',', $seen));
    t_ok(!isset($buckets()['address:127.0.0.1']) && !isset($buckets()['address:127.0.0.2']), 'and charged to its own account, not to the address everybody here shares: ' . json_encode($buckets()));
    $longer();
    t_eq(200, $login('root', $to, ['username' => 'boss', 'password' => $good]), "the owner on $to is not charged for it");
}

// Shakaal's TIME_WAIT trick, against the two processes.
$clear();
file_put_contents("$sandbox/tw.py", 'import socket, sys, random
body = sys.argv[2].encode()
req = b"POST /backend/api/index.php?r=auth/login HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
for i in range(int(sys.argv[3])):
    p = random.randint(40000, 60000)
    try:
        a = socket.socket(); a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); a.bind(("127.0.0.2", p)); a.connect(("127.0.0.1", int(sys.argv[1]))); a.close()
        b = socket.socket(); b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); b.bind(("127.0.0.1", p)); b.connect(("127.0.0.1", int(sys.argv[1]))); b.sendall(req); b.recv(4096); b.close()
    except OSError:
        pass
');
chmod("$sandbox/tw.py", 0644); chmod($sandbox, 0755);
shell_exec('runuser -u nobody -- python3 ' . escapeshellarg("$sandbox/tw.py") . " $port " . escapeshellarg(json_encode($wrong)) . ' 12 2>&1');
$b = $buckets();
t_ok(array_sum($b) >= 3, 'the trick was really tried: ' . json_encode($b));
t_ok(!isset($b['address:uid:0']), 'none of it is counted as root');
t_eq(200, $login('root', '127.0.0.1', ['username' => 'boss', 'password' => $good]), 'and the owner gets in');

// A page elsewhere that points a name of its own at 127.0.0.1.
$clear();
t_eq(421, $login('root', '127.0.0.1', ['username' => 'boss', 'password' => $good], 'rebind.attacker.example'), 'a foreign name on the loopback is refused before the helper is asked');
t_eq(421, $login('root', '127.0.0.1', ['username' => 'boss', 'password' => $good], "localhost:$port@x"), 'and so is a name with something after the port');
