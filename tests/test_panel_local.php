<?php
/**
 * The standalone panel answers on this machine, and is reached through SSH.
 *
 * It ran as root on every address of the server, in plain HTTP, and any web
 * page could read its answers. Now: 127.0.0.1, a name check against pages that
 * point a name of their own at 127.0.0.1, no plain HTTP to another machine
 * once it has moved, and an installation from before moved at the update only
 * when SSH is there, from outside the panel's own service, and put back if the
 * panel does not answer. cPanel mode is not touched.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

// ── Source: the service, the installer, the updater ─────────────────────────
// Since 4.41.0 the web process's reach is daemon/panel_setup.py's web.json, and
// the php -S unit this used to read is gone (tests/fixtures keeps 4.40.3's).
$setup = (string) file_get_contents("$repo/backend/daemon/panel_setup.py");
t_ok(preg_match("/^LOOPBACK_ONLY = \\{'bind': '127\\.0\\.0\\.1'/m", $setup) === 1, 'the panel binds 127.0.0.1 unless told otherwise');
t_ok(!is_file("$repo/whm/serverscrub-web.service"), 'and no second service file says something else');
$inst = t_shell("$repo/install.sh");
t_ok(strpos($inst, 'section "Standalone web panel') !== false, 'the installer section is where this test looks');
$alone = substr($inst, (int) strpos($inst, 'section "Standalone web panel'), 7000);
t_ok(strpos($alone, '--add-port') === false && strpos($alone, '--dport') === false, 'a new installation opens no port');
t_ok(strpos($alone, 'panel at-update') < strpos($alone, 'panel_setup.py" install'), 'the move is decided before the panel processes are set up');
t_ok(!preg_match('/-r "[^"\n]*ADMIN_PASS/', $inst) && !preg_match('/-r "[^"\n]*ADMIN_USER/', $inst), 'the password is never in a command line, where ps shows it');
t_contains($alone, 'systemd-run --quiet --collect --on-active=15', 'the restart after an update is a job of its own');
t_contains(t_fn_body(t_code("$repo/backend/lib/Updater.php"), 'launch', 'php'), "systemd-run --quiet --collect --unit=", 'and an update started from the panel does not run inside it');
t_contains((string) file_get_contents("$repo/whm/serverscrub-moved.service"), 'User=nobody', 'the page at the old address does not run as root');
$run = t_fn_body(t_code("$repo/backend/api/index.php"), 'routeUpdate', 'php');
t_ok(strpos($run, 'Updater::launch(') !== false && strpos($run, 'setsid') === false, 'the Update button starts the update the same way, in a unit of its own');
$sum = substr($inst, (int) strpos($inst, 'elif [[ "$INSTALL_MODE" == "standalone" ]]; then', (int) strpos($inst, '# ── Outcome')), 1500);
t_contains($sum, 'serverscrub panel | head -1 | grep -q', 'the closing words tell a panel that could not move from one that did');

// ── The password, every character ───────────────────────────────────────────
if (DIRECTORY_SEPARATOR === '/' && preg_match('/^  printf \'%s\\\\0%s\' "\$ADMIN_USER" "\$ADMIN_PASS" \| .*$/m', $inst, $m)) {
    $db = "$sandbox/pw.db";
    $line = str_replace(["'\$INSTALL_DIR/database/serverscrub.db'", '$INSTALL_DIR', '${SG_PORT}'], ["'$db'", $repo, '31150'], $m[0]);
    $pass = "a'b\"c \$d \\e`f !g %s;h";
    $user = "bo'ss";
    file_put_contents("$sandbox/pw.sh", "SG_PHP=" . escapeshellarg(PHP_BINARY) . "\nADMIN_USER=\"\$1\"\nADMIN_PASS=\"\$2\"\n$line\n");
    $out = (string) shell_exec('bash ' . escapeshellarg("$sandbox/pw.sh") . ' ' . escapeshellarg($user) . ' ' . escapeshellarg($pass) . ' 2>&1');
    t_contains($out, 'Admin credentials stored', 'the installer stores a password with quotes, $, `, % and spaces');
    $pdo = new PDO("sqlite:$db");
    $h = $pdo->query("SELECT value FROM settings WHERE key='local_admin_hash'")->fetchColumn();
    t_ok(password_verify($pass, (string) $h) && $pdo->query("SELECT value FROM settings WHERE key='local_admin_user'")->fetchColumn() === $user, 'and exactly that password and name work');
} else {
    t_ok(DIRECTORY_SEPARATOR !== '/', 'the installer stores the password from standard input');
}

// ── The gate ────────────────────────────────────────────────────────────────
require_once "$repo/backend/lib/PanelAccess.php";
$sf = "$sandbox/gate.json";
$g = function (string $remote, string $host, ?array $state = null, int $now = 1800000000) use ($sf): string {
    if ($state === null) { @unlink($sf); } else { file_put_contents($sf, json_encode($state)); }
    return PanelAccessGate::refusal($sf, $remote, $host, $now) === '' ? 'in' : 'out';
};
$local = ['listen' => 'local'];
foreach (['localhost', 'localhost:31150', '127.0.0.1:31150', 'LOCALHOST', '[::1]:31150'] as $h) { t_eq('in', $g('127.0.0.1', $h, $local), "from this machine as $h"); }
foreach (['evil.example', 'evil.example:31150', '127.0.0.1.evil.example', 'localhost.evil.example', '', 'localhost:31150@x'] as $h) {
    t_eq('out', $g('127.0.0.1', $h, $local), "a page that calls itself '$h' is refused, also before the move");
    t_eq('out', $g('::1', $h), 'from ::1 too');
}
t_eq('out', $g('203.0.113.7', 'localhost', $local), 'another machine is refused');
t_eq('in', $g('203.0.113.7', 'whatever', null), 'an installation that has not moved yet works as before');
t_eq('in', $g('203.0.113.7', 'x', ['listen' => 'all']), 'and one that could not move');
$open = ['listen' => 'local', 'open_from' => '203.0.113.7', 'open_until' => 1900000000];
t_eq('out', $g('203.0.113.7', 'x', $open), 'no address is let in over plain HTTP, whatever panel.json says');

// ── The steps, with commands we answer ──────────────────────────────────────
$dir = "$sandbox/cfg";
@mkdir($dir);
PanelAccess::$dir = $dir;
$now = 1800000000;
PanelAccess::$clock = function () use (&$now) { return $now; };
$ran = [];
$answers = [];
PanelAccess::$run = function (string $c) use (&$ran, &$answers) {
    $ran[] = $c;
    foreach ($answers as $k => $v) { if (strpos($c, $k) === 0) { return $v; } }
    return [0, ''];
};
$env = function () use ($dir) { return (string) @file_get_contents("$dir/panel.env"); };
// panel_setup.py close: restarts, checks the answer, puts its settings back itself.
$closes = function (bool $ok) use (&$answers) { $answers['/usr/bin/python3 -I -S -B'] = [$ok ? 0 : 1, '']; };
$sshd = function (string $fwd) use (&$answers) { $answers['sshd -T'] = [0, "port 22\nallowtcpforwarding $fwd\n"]; };
$reset = function () use ($dir, &$ran, &$answers) { @unlink("$dir/panel.json"); @unlink("$dir/panel.env"); $ran = []; $answers = []; };

PanelAccess::fresh();
t_eq("SG_MOVED_UNTIL=0\n", $env(), 'a new installation: no page at an old address');
t_eq('local', PanelAccess::state()['listen'] ?? '', 'recorded');

foreach (['no' => 'SSH does not allow tunnels', 'remote' => 'SSH does not allow tunnels'] as $fwd => $want) {
    $reset(); $sshd($fwd);
    t_eq('blocked', PanelAccess::atUpdate(), "an update with AllowTcpForwarding $fwd changes nothing");
    t_contains((string) PanelAccess::state()['move_blocked'], $want, 'and says why');
    t_ok(!preg_grep('/panel_setup|restart/', $ran), 'the panel stays where it was');
    t_eq((string) PanelAccess::state()['move_blocked'], Database::setting('panel_move_blocked', ''), 'the panel says so to the administrator');
}
$reset(); $answers['sshd -T'] = [1, ''];
t_eq('blocked', PanelAccess::atUpdate(), 'an SSH that cannot be asked counts as no SSH');
$reset(); $sshd('yes'); $answers['systemctl is-active'] = [3, ''];
t_eq('blocked', PanelAccess::atUpdate(), 'nor one that is not running');
$reset(); $sshd('yes'); $answers['test -d /run/systemd/system'] = [1, ''];
t_eq('blocked', PanelAccess::atUpdate(), 'nor without systemd to restart the panel safely');

$reset(); $sshd('yes');
t_eq('move', PanelAccess::atUpdate(), 'with SSH it moves');
t_ok(!preg_grep('/panel_setup|restart/', $ran), 'but not during the update');
$answers['grep -q panel_web.py'] = [1, ''];
t_eq('blocked: the panel did not switch to its new service (see logs/panel-switch.json)', PanelAccess::move(0), 'not while the old root panel is still the one running');
@unlink("$dir/panel.json");
$answers['systemctl list-units'] = [0, "serverscrub-panel-switch-1.service loaded active running\n"];
$t = microtime(true); PanelAccess::move(3);
t_ok(microtime(true) - $t >= 3, 'and it waits for the switch to the two processes to finish');
unset($answers['systemctl list-units'], $answers['grep -q panel_web.py']); @unlink("$dir/panel.json"); $ran = [];
file_put_contents(SG_ROOT . '/database/session.key', str_repeat('a', 64));
Database::setSetting('local_admin_must_change', '');
$closes(false);
t_eq('undone', PanelAccess::move(0), 'a panel that does not answer after the move');
t_eq("SG_MOVED_UNTIL=0\n", $env(), 'gets no page at the old address');
t_ok(!is_file("$dir/panel.json") && count(preg_grep('/panel_setup\.py["\'] ["\']close["\']$/', $ran)) === 1, 'and its state as before (panel_setup.py put its own settings back)');
t_ok(is_file(SG_ROOT . '/database/session.key') && Database::setting('local_admin_must_change', '') === '', 'nobody is signed out for nothing');
$closes(true); $ran = [];
t_eq('moved', PanelAccess::move(0), 'one that answers has moved');
t_ok(count(preg_grep('/panel_setup\.py["\'] ["\']close["\']$/', $ran)) === 1, 'to 127.0.0.1');
t_eq("SG_MOVED_UNTIL=" . ($now + 30 * 86400) . "\n", $env(), 'with the page at the old address for 30 days');
t_ok(in_array('systemctl enable --now serverscrub-moved', $ran, true), 'which is started');
t_ok(!is_file(SG_ROOT . '/database/session.key') && Database::setting('local_admin_must_change', '') === '1', 'old sessions end, and a new password is asked for');
t_eq('same', PanelAccess::atUpdate(), 'the next update leaves it alone');

t_ok(!method_exists('PanelAccess', 'open'), 'there is no command here that opens plain HTTP to the internet');
$now += 30 * 86400; $ran = [];
PanelAccess::housekeeping();
t_ok(in_array('systemctl disable --now serverscrub-moved', $ran, true), 'after 30 days the page at the old address ends');

// ── HTTPS to one address: said, and closed on time ──────────────────────────
PanelAccess::$webConfig = "$sandbox/web.json";
file_put_contents(PanelAccess::$webConfig, json_encode(['bind' => '0.0.0.0', 'port' => 31150, 'allow_from' => ['198.51.100.7/32'],
    'tls' => ['cert' => 'c', 'key' => 'k'], 'open_until' => $now + 3600]));
t_contains(PanelAccess::reach(), 'over HTTPS on port 31150, to 198.51.100.7/32 until', 'the opening is said, with its end');
// testlinux, 15 Dec: while open, the tunnel got an empty reply to the http:// it was told to use.
t_contains(PanelAccess::describe(), 'then open https://localhost:31150/', 'and the tunnel is given https while it is open');
$ran = [];
PanelAccess::housekeeping();
t_ok(!preg_grep('/close/', $ran), 'and left alone before its end');
$now += 3600; $ran = [];
PanelAccess::housekeeping();
t_ok(count(preg_grep('/panel_setup\.py["\'] ["\']close["\']$/', $ran)) === 1, 'then closed by the hourly run');
t_contains(PanelAccess::reach(), 'this server only', 'and from its end it is not said to be open, even before the restart');
file_put_contents(PanelAccess::$webConfig, json_encode(['bind' => '0.0.0.0', 'allow_from' => ['0.0.0.0/0', '::/0']]));
t_contains(PanelAccess::reach(), 'every address', 'an install that kept its old reach is said to answer everywhere');
$s0 = PanelAccess::state(); $s0['moved_until'] = $now + 99; file_put_contents("$dir/panel.json", json_encode($s0)); $ran = [];
PanelAccess::beforeOpen();
t_ok(in_array('systemctl disable --now serverscrub-moved', $ran, true) && empty(PanelAccess::state()['moved_until']), 'opening ends the page at the old address, which holds the port there');
PanelAccess::$run = PanelAccess::$clock = PanelAccess::$webConfig = null;
PanelAccess::$dir = null;

t_contains(PanelAccess::describe(), 'ssh -N -L 31150:127.0.0.1:31150', '`serverscrub panel` gives the tunnel command');

// The morning report says it too.
require_once "$repo/backend/lib/PreventReport.php";
Database::setSetting('panel_move_blocked', 'SSH does not allow tunnels here (AllowTcpForwarding no)');
t_contains(PreventReport::build()['body'], 'AllowTcpForwarding no', 'the morning report says the panel could not move, and why');
Database::setSetting('panel_move_blocked', '');
t_ok(strpos(PreventReport::build()['body'], 'every address') === false, 'and nothing when it moved');

// Ten seconds, also when something holds the port and never answers
// (panel_setup.answers, which the move relies on through `close`).
if (DIRECTORY_SEPARATOR === '/' && trim((string) shell_exec('command -v python3')) !== '' && ($hold = @stream_socket_server('tcp://127.0.0.1:31150'))) {
    $py = 'import importlib.util, sys, time; sp = importlib.util.spec_from_file_location("s", sys.argv[1]); s = importlib.util.module_from_spec(sp); sp.loader.exec_module(s); '
        . 's.has_systemd = lambda: False; t = time.monotonic(); r = s.answers({"bind": "127.0.0.1", "port": 31150, "tls": None}); print("%s %.1f" % (r is None, time.monotonic() - t))';
    [$ans, $took] = explode(' ', trim((string) shell_exec('python3 -c ' . escapeshellarg($py) . ' ' . escapeshellarg("$repo/backend/daemon/panel_setup.py") . ' 2>&1'))) + ['', '99'];
    t_ok($ans === 'False' && (float) $took < 11, "a panel that does not answer is given up after 10 seconds ($took s)");
    fclose($hold);
}

if (DIRECTORY_SEPARATOR !== '/') { echo "the panel is started on POSIX only\n"; return; }

// ── The real router and API ─────────────────────────────────────────────────
$copy = function (string $mode) use ($repo, $sandbox): string {
    $root = "$sandbox/p-$mode";
    foreach (['database', 'logs', 'frontend', 'config'] as $d) { @mkdir("$root/$d", 0700, true); }
    exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$repo/frontend") . ' ' . escapeshellarg($root));
    file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', '$mode'); define('QUARANTINE_DIR', '$root/q');");
    file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
    return $root;
};
$serve = function (string $root) {
    $s = stream_socket_server('tcp://0.0.0.0:0');
    $port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    $p = proc_open([PHP_BINARY, '-S', "0.0.0.0:$port", "$root/backend/standalone-router.php"], [1 => ['file', '/dev/null', 'w'], 2 => ['file', "$root/web.log", 'w']], $x, $root);
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) { usleep(50000); }
    register_shutdown_function(function () use ($p) { @proc_terminate($p, 9); });
    return $port;
};
$get = function (string $ip, int $port, string $host, string $path = '/') {
    $c = @stream_socket_client("tcp://$ip:$port", $e, $m, 10);
    if (!$c) { return [0, '', '']; }
    fwrite($c, "GET $path HTTP/1.0\r\nHost: $host\r\n\r\n");
    [$h, $b] = explode("\r\n\r\n", (string) stream_get_contents($c), 2) + ['', ''];
    preg_match('/ (\d{3})/', $h, $mm);
    return [(int) ($mm[1] ?? 0), $h, $b];
};
$me = trim((string) shell_exec("hostname -I 2>/dev/null | awk '{print \$1}'"));
$root = $copy('standalone');
$port = $serve($root);
t_eq(200, $get('127.0.0.1', $port, "localhost:$port")[0], 'through the tunnel the panel opens');
t_eq(403, $get('127.0.0.1', $port, "evil.example:$port")[0], 'a page with a name of its own pointed at 127.0.0.1 gets nothing');
$api = $get('127.0.0.1', $port, "localhost:$port", '/backend/api/auth/status');
t_ok($api[0] === 200 && stripos($api[1], 'Access-Control-Allow-Origin') === false, 'no page elsewhere may read its answers');
if ($me !== '' && !PanelAccessGate::isLoopback($me)) {
    t_eq(200, $get($me, $port, "x:$port")[0], 'not moved yet: as before');
    file_put_contents("$root/config/panel.json", json_encode(['listen' => 'local']));
    [$c, , $b] = $get($me, $port, "x:$port", '/backend/api/auth/status');
    t_ok($c === 403 && strpos($b, 'version') === false, 'moved: another machine is refused before any panel code');

    // The page at the old address.
    $mp = $port + 1;
    $pp = proc_open(['python3', "$repo/backend/daemon/moved_page.py", (string) $mp, (string) (time() + 60)], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $x);
    for ($i = 0; $i < 60 && !@fsockopen($me, $mp); $i++) { usleep(100000); }
    [$c, $h, $b] = $get($me, $mp, 'x', '/backend/api/auth/status?<script>');
    t_ok($c === 200 && strpos($b, 'The panel has moved') !== false && strpos($b, 'ssh -N -L 31150:127.0.0.1:31150') !== false, 'the old address says where the panel went');
    t_ok(strpos($b . $h, 'script') === false && strpos($b . $h, trim((string) file_get_contents("$repo/VERSION"))) === false && stripos($h, 'Server:') === false,
         'and nothing else: not the request, not a version');
    t_eq(0, $get('127.0.0.1', $mp, 'x')[0], 'it leaves 127.0.0.1 to the panel');
    proc_terminate($pp, 9);
    $done = proc_open(['python3', "$repo/backend/daemon/moved_page.py", (string) $mp, (string) (time() - 1)], [], $x);
    usleep(1500000);
    t_ok(!proc_get_status($done)['running'], 'after its date it stops');
} else {
    t_ok(false, 'the container has an address other than 127.0.0.1');
}

// Until a new password is chosen, nothing else.
$pdo = new PDO("sqlite:$root/database/serverscrub.db");
$pw = 'old-' . bin2hex(random_bytes(4));
$pdo->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('local_admin_user', 'boss'), ('local_admin_hash', ?), ('local_admin_must_change', '1')")->execute([password_hash($pw, PASSWORD_BCRYPT)]);
$post = function (string $route, array $body, string $token = '') use ($port) {
    $c = stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true, 'content' => json_encode($body),
        'header' => "Host: localhost\r\nContent-Type: application/json\r\n" . ($token ? "Authorization: Bearer $token\r\n" : '')]]);
    return json_decode((string) @file_get_contents("http://127.0.0.1:$port/backend/api/$route", false, $c), true) ?: [];
};
$r = $post('auth/login', ['username' => 'boss', 'password' => $pw]);
t_ok(!empty($r['token']) && !empty($r['must_change_password']), 'after the move the sign-in asks for a new password');
t_ok(!empty($post('scanner/stats', [], $r['token'])['must_change_password']), 'and nothing else opens before');
t_ok(!empty($post('auth/change-password', ['password' => 'new-' . $pw], $r['token'])['success']), 'it is changed');
$r = $post('auth/login', ['username' => 'boss', 'password' => 'new-' . $pw]);
t_ok(!empty($r['token']) && empty($r['must_change_password']) && empty($post('scanner/stats', [], $r['token'])['must_change_password']), 'and from then on it is the panel');

// A new password ends every other session, and keeps this one.
$a = $post('auth/login', ['username' => 'boss', 'password' => 'new-' . $pw])['token'];
$b = $post('auth/login', ['username' => 'boss', 'password' => 'new-' . $pw])['token'];
$c = $post('auth/change-password', ['password' => 'third-' . $pw], $a);
t_ok(!empty($c['success']) && !empty($c['token']), 'the password is changed, and this session gets a new token');
t_eq(false, $post('auth/me', [], $b)['success'] ?? null, 'another session ends');
t_eq(false, $post('auth/me', [], $a)['success'] ?? null, 'and so does the old token of this one');
t_eq('boss', $post('auth/me', [], (string) ($c['token'] ?? ''))['user']['sub'] ?? '', 'the new one works');

// cPanel mode: as before.
$croot = $copy('cpanel');
$cport = $serve($croot);
t_contains($get('127.0.0.1', $cport, "localhost", '/backend/api/auth/status')[1], 'Access-Control-Allow-Origin: *', 'cPanel mode keeps its headers');
