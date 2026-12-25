<?php
/**
 * Failed sign-ins on the standalone panel slow down, and the owner still gets in.
 *
 * The wait is per address and per user name, kept in the database, and counted
 * before the password is looked at, so that requests sent together do not each
 * get a free try. It is refused, not slept: the standalone panel may be one
 * process, and a sleeping one is a panel nobody can use.
 */

require_once __DIR__ . '/assert.php';
$ctx     = require __DIR__ . '/bootstrap.php';
$repo    = $ctx['repo'];
$sandbox = $ctx['sandbox'];

// ── A wrong name takes as long as a wrong password ──────────────────────────
Auth::setLocalCredentials('boss', 'the-real-password');
$took = function (string $u, string $p): float {
    $best = INF;
    for ($i = 0; $i < 4; $i++) { $t = microtime(true); t_no_throw(function () use ($u, $p) { Auth::validateLocal($u, $p); }, 'checked'); $best = min($best, microtime(true) - $t); }
    return $best;
};
$name = $took('nobody', 'wrong');
$pass = $took('boss', 'wrong');
t_ok($name > $pass * 0.5 && $name < $pass * 2, sprintf('the time does not tell which of the two was wrong (%.0f and %.0f ms)', $name * 1000, $pass * 1000));
t_ok(Auth::validateLocal('boss', 'the-real-password'), 'the right pair is still right');
t_ok(!Auth::validateLocal('Boss', 'the-real-password'), 'and the name is still exact');
Database::setSetting('local_admin_hash', '');
t_ok(!Auth::validateLocal('boss', '') && !Auth::validateLocal('boss', 'x') && $took('boss', 'x') > $pass * 0.3, 'with no password set nobody gets in, in the same time');

// ── The rules, with a clock we hold ─────────────────────────────────────────
if (!is_file($repo . '/backend/lib/SignInLimit.php')) {
    t_ok(false, 'there is a limit on failed sign-ins');
} else {
    require_once $repo . '/backend/lib/SignInLimit.php';
    $now = 1800000000;
    SignInLimit::$clock = function () use (&$now) { return $now; };
    $waits = [];
    $tries = 0;
    for ($i = 0; $i < 24; $i++) {
        $w = SignInLimit::claim('198.51.100.1', 'boss');
        if ($w === 0) { $tries++; } else { $waits[] = $w; $now += $w; }
    }
    t_eq([SignInLimit::FREE + 10, 11], [$tries, count($waits)], 'a few free tries, then one after each wait');
    $sorted = $waits; sort($sorted);
    t_eq($sorted, $waits, 'each failure makes the wait longer: ' . implode(', ', $waits));
    t_ok(max($waits) === SignInLimit::MAX_WAIT && SignInLimit::MAX_WAIT <= 60, 'up to a minute and never more');

    SignInLimit::clear();
    $hit = function (string $ip, string $u, int $n) use (&$now): void { for ($i = 0; $i < $n; $i++) { $now += SignInLimit::claim($ip, $u); SignInLimit::claim($ip, $u); } };
    $hit('198.51.100.1', 'boss', 6);
    // Not the name any more (Shakaal 1, 16 Dec: one count for the name let a bot keep the owner out).
    t_eq(0, SignInLimit::claim('198.51.100.2', 'boss'), 'another address is not slowed by what one address tried with the name');
    t_ok(SignInLimit::claim('198.51.100.1', 'other') > 0, 'and the address for another name');
    t_eq(0, SignInLimit::claim('198.51.100.3', 'third'), 'somebody else is not');
    $a = SignInLimit::claim('198.51.100.1', 'boss');
    for ($i = 0; $i < 50; $i++) { SignInLimit::claim('198.51.100.1', 'boss'); }
    t_eq($a, SignInLimit::claim('198.51.100.1', 'boss'), 'a try during the wait does not make it longer, or the owner could be kept out for ever');
    $now += SignInLimit::FORGET + 1;
    t_eq([0, 0], [SignInLimit::claim('198.51.100.1', 'boss'), SignInLimit::claim('198.51.100.1', 'boss')], 'and it is forgotten after a while');

    // ── A bot that never stops does not keep the owner out ─────────────────
    // Shakaal 1, 16 Dec, against the real SignInLimit: every address not seen
    // for 30 days shared one count for the name, a wait refused even the right
    // password, and a bot that guessed again as each wait ended kept it armed.
    // The owner arriving from a new address did not get in within 30 minutes:
    // 31 tries with one bot address, 51 with five. Now an address, and its
    // /24 (IPv6: /48), count for themselves.
    foreach ([['198.51.100.10'], ['198.51.100.10', '203.0.113.20', '192.0.2.30', '198.18.0.40', '100.64.1.50']] as $bots) {
        SignInLimit::clear();
        $next = array_fill_keys($bots, 0);
        $in = null;
        for ($t = 0; $t < 1800; $t++) {
            foreach ($bots as $b) {
                if ($now >= $next[$b]) { $w = SignInLimit::claim($b, 'boss'); $next[$b] = $now + max(1, $w); }
            }
            if ($t % 60 === 30 && $in === null) {                         // the owner, once a minute
                if (SignInLimit::claim('203.0.114.77', 'boss') === 0) { $in = $t; SignInLimit::succeeded('203.0.114.77', 'boss'); }
            }
            $now++;
        }
        t_eq(30, $in, sprintf('with %d bot address(es) guessing without end, the owner from a new address gets in at his first try', count($bots)));
        t_ok(SignInLimit::claim($bots[0], 'boss') > 0, 'while the bot is still made to wait');
    }
    SignInLimit::clear();
    for ($i = 1; $i <= 40; $i++) { $now += SignInLimit::claim('198.51.100.' . $i, 'boss'); }
    t_ok(SignInLimit::claim('198.51.100.250', 'boss') > 0, 'many addresses in one /24 are slowed together: one network is one limit');
    t_eq(0, SignInLimit::claim('198.51.101.250', 'boss'), 'the next /24 is not');

    // Somebody who keeps failing with the owner's name does not keep him out.
    SignInLimit::clear();
    SignInLimit::claim('203.0.113.9', 'boss'); SignInLimit::succeeded('203.0.113.9', 'boss');
    $hit('198.51.100.1', 'boss', 8);
    t_ok(SignInLimit::claim('198.51.100.1', 'boss') > 0, 'the address that keeps failing with the name is slowed');
    t_eq(0, SignInLimit::claim('203.0.113.9', 'boss'), 'the owner, from where he signed in before, gets in all the same');
    $n = 0; while ($n < 20 && SignInLimit::claim('203.0.113.9', 'boss') === 0) { $n++; }
    t_ok($n < 5, 'but that address has its own limit');
    SignInLimit::succeeded('203.0.113.9', 'boss');
    t_eq([0, 0], [SignInLimit::claim('203.0.113.9', 'boss'), SignInLimit::claim('198.51.99.8', 'boss')], 'a success starts again from nothing');

    SignInLimit::clear();
    $hit('2001:db8:1:2::1', 'a', 6);
    t_ok(SignInLimit::claim('2001:db8:1:2:ffff::9', 'b') > 0, 'one IPv6 customer is one address, however many he has');
    t_eq(0, SignInLimit::claim('2001:db8:1:3::1', 'c'), 'his neighbour is another');

    $hit('198.51.100.1', 'boss', 8);
    $now -= 365 * 86400;
    t_eq(0, SignInLimit::claim('198.51.100.1', 'boss'), 'a clock set back does not lock anybody out for a year');
    $now += 365 * 86400;

    SignInLimit::clear();
    Database::query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " . (SignInLimit::ROWS + 500) . ") INSERT INTO signin_limits (who, fails, last, until) SELECT 'x' || i, 1, ?, 0 FROM n", [$now - 5]);
    SignInLimit::claim('198.51.100.77', 'boss');
    t_ok((int) Database::fetchOne('SELECT COUNT(*) AS c FROM signin_limits')['c'] <= SignInLimit::ROWS + 2, 'the table has a limit of its own');
    t_ok(Database::fetchOne("SELECT 1 AS x FROM signin_limits WHERE who LIKE '%boss%'") === null, 'what was typed as a name is not stored: it is sometimes a password');
    // ── Another account on this server cannot lock the owner out ────────────
    // Shakaal 4, 15 Dec: through the tunnel every connection is 127.0.0.1, so
    // it is told apart by the Unix account the kernel says made it. But a
    // failure from any account also counted against the name, and the name
    // holds everybody who is neither root nor known: a site user on the server
    // could keep the owner out of the HTTPS panel, and out of a tunnel opened
    // as his own non-root login the first time he used it.
    SignInLimit::clear();
    $hit('uid:1001', 'boss', 40);                                  // a site user, guessing
    t_ok(SignInLimit::claim('uid:1001', 'boss') > 0, 'the account that guesses is slowed');
    t_eq(0, SignInLimit::claim('uid:1002', 'boss'), 'the owner on his own login, first time through the tunnel, is not');
    t_eq(0, SignInLimit::claim('uid:0', 'boss'), 'nor as root');
    t_eq(0, SignInLimit::claim('203.0.113.50', 'boss'), 'nor over HTTPS from an address never seen');
    SignInLimit::clear();
    $hit('198.51.100.60', 'boss', 40);                             // the name under attack from outside
    t_eq(0, SignInLimit::claim('uid:1002', 'boss'), 'and an attack from outside does not hold an account on this server');
    t_ok(SignInLimit::claim('198.51.100.61', 'boss') > 0, 'while it still holds the name for other addresses outside');
    SignInLimit::clear();
    t_eq(0, (int) Database::fetchOne('SELECT COUNT(*) AS c FROM signin_limits')['c'], 'cleared');

    // ── The database is locked: a try that cannot be counted is refused ─────
    // Finding 48 (Shakaal 1, 4.41.3 gate): another connection held the panel
    // database past the busy timeout; claim() logged "could not be counted",
    // returned 0 and wrote nothing. Every address got free, uncounted guesses
    // for as long as a migration, a scan's writes or a prune held the file.
    $dbFile = Database::get()->query('PRAGMA database_list')->fetch()['file'];
    Database::get()->exec('PRAGMA busy_timeout=200');
    $holder = new PDO('sqlite:' . $dbFile);
    $holder->exec('BEGIN EXCLUSIVE');
    $r = [SignInLimit::claim('203.0.113.9', 'boss'), SignInLimit::uncounted() !== ''];
    t_ok($r[0] > 0 && $r[1], 'FAIL CLOSED: from an address outside, a try that cannot be counted is refused, not let through: ' . json_encode($r));
    t_ok(SignInLimit::claim('203.0.113.9', 'boss') > 0, 'and so is the next one: no free guesses while the lock lasts');
    t_eq(0, SignInLimit::claim('uid:0', 'boss'), 'the owner through the SSH tunnel still gets his try (slowed, not shut)');
    // Finding 50: a web shell as a site account connects to 127.0.0.1 and
    // the kernel names it uid:1002. It was treated as the tunnel and got
    // uncounted tries (1 s each, in parallel) for the whole lock.
    $r = [SignInLimit::claim('uid:1002', 'boss'), SignInLimit::uncounted() !== ''];
    t_ok($r[0] > 0 && $r[1], 'a site account on this machine is not the owner\'s tunnel: its uncountable try is refused: ' . json_encode($r));
    $holder->exec('COMMIT');
    $holder = null;
    Database::get()->exec('PRAGMA busy_timeout=10000');
    t_eq(0, (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM signin_limits WHERE who = 'address:203.0.113.9'")['c'] ?? 0),
         'a refused try is not a counted failure');
    t_eq([0, 0, 0], [SignInLimit::claim('203.0.113.9', 'boss'), SignInLimit::claim('203.0.113.9', 'boss'), SignInLimit::claim('203.0.113.9', 'boss')],
         'so once the database answers, the address has its three tries: the lock locked nobody out');
    t_eq('', SignInLimit::uncounted(), 'and nothing is reported uncounted');
    $api = (string) file_get_contents($repo . '/backend/api/index.php');
    $sil = t_fn_body($api, 'signInLocal', 'php');
    t_ok(strpos($sil, 'SignInLimit::uncounted()') !== false && strpos($sil, "'code' => 503") !== false
         && strpos($sil, 'SignInLimit::uncounted()') < strpos($sil, 'Auth::validateLocal('),
         'the panel answers 503 with Retry-After before the password is looked at');
    SignInLimit::clear();
    SignInLimit::$clock = null;
}

if (DIRECTORY_SEPARATOR !== '/') { echo "the API is started on POSIX only\n"; return; }

require_once $repo . '/backend/lib/PanelAccessGate.php';
// ── The panel itself ────────────────────────────────────────────────────────
$root = "$sandbox/alone";
foreach (['database', 'logs', 'frontend'] as $d) { mkdir("$root/$d", 0700, true); }
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg($root));
$mode = function (string $m) use ($root): void { file_put_contents("$root/backend/config/mode.php", "<?php define('INSTALL_MODE', '$m'); define('QUARANTINE_DIR', '$root/q');"); };
$mode('standalone');
file_put_contents("$root/VERSION", trim((string) file_get_contents("$repo/VERSION")));
$s = stream_socket_server('tcp://0.0.0.0:0');
$port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
fclose($s);
$p = null;
$down = function () use (&$p, $port): void {
    if (!$p) { return; }
    $pid = proc_get_status($p)['pid'];
    exec("kill -9 -- -$pid 2>/dev/null");
    proc_close($p); $p = null;
    // The workers die after the parent: until the port refuses, a new
    // server's "up" could be an old worker's last accept.
    for ($i = 0; $i < 100 && ($c = @fsockopen('127.0.0.1', $port)); $i++) { fclose($c); usleep(50000); }
};
/* SERV-153: 9 of 20 runs on testlinux crashed at "a restart does not clear
   it": the server started again on the same port exited at once (the port
   was not free yet after the kill), the 5 s wait ran out, and the next try
   met "Connection refused" -- a TypeError, not a result. Now a server that
   exits is started again, for up to 10 s, and one that never answers is a
   FAIL that says so. Nothing about the limit is loosened. */
$up = function () use (&$p, $root, $port, $down): bool {
    for ($try = 0; $try < 20; $try++) {
        $p = proc_open(['setsid', PHP_BINARY, '-S', "0.0.0.0:$port", "$root/backend/standalone-router.php"],
            [1 => ['file', "$root/web.log", 'a'], 2 => ['file', "$root/web.log", 'a']], $x, $root, ['PHP_CLI_SERVER_WORKERS' => '8'] + getenv());
        for ($i = 0; $i < 100; $i++) {
            $c = @fsockopen('127.0.0.1', $port);
            if ($c) { fclose($c); return true; }
            if (!proc_get_status($p)['running']) { break; }   // it could not take the port
            usleep(50000);
        }
        $down();
        usleep(500000);
    }
    return false;
};
register_shutdown_function($down);
if (!$up()) { t_ok(false, 'the panel starts on its port (web.log: ' . substr((string) @file_get_contents("$root/web.log"), -300) . ')'); return; }
// Finding 49: on Linux a connection from 127.0.0.x is looked up in
// /proc/net/tcp and becomes the tunnel (uid:0, the test runs as root), so the
// cases that mean "someone on the network" got tunnel behaviour and the
// counted-row check read an empty address row. They now connect from this
// box's own network address, which who() takes as it is. No product switch.
$nets = array_values(array_filter(preg_split('/\s+/', trim((string) shell_exec('hostname -I 2>/dev/null'))), function ($a) {
    return filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !PanelAccessGate::isLoopback($a);
}));
$net = $nets[0] ?? '';
$net24 = function (string $a): string { return implode('.', array_slice(explode('.', $a), 0, 3)); };
$net2 = '';
foreach (array_slice($nets, 1) as $a) { if ($net24($a) === $net24($net)) { $net2 = $a; break; } }
t_ok($net !== '', 'there is a network address to send from: without one the network cases would run as the tunnel');
if ($net === '') { $net = '127.0.0.1'; }
/** Sent together, read afterwards. @return array<int,array{0:int,1:array,2:string}> */
$send = function (array $bodies, string $from = '', array $headers = []) use ($port, $net): array {
    $c = [];
    if ($from === '') { $from = $net; }
    $to = PanelAccessGate::isLoopback($from) ? '127.0.0.1' : $from;
    foreach ($bodies as $k => $b) {
        $c[$k] = stream_socket_client("tcp://$to:$port", $e, $m, 30, STREAM_CLIENT_CONNECT, stream_context_create(['socket' => ['bindto' => "$from:0"]]));
        stream_set_timeout($c[$k], 60);
    }
    foreach ($bodies as $k => $b) {
        $raw = is_string($b) ? $b : json_encode($b);
        fwrite($c[$k], "POST /backend/api/auth/login HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\n" . implode('', array_map(function ($h) { return "$h\r\n"; }, $headers)) . 'Content-Length: ' . strlen($raw) . "\r\n\r\n$raw");
    }
    $out = [];
    foreach ($c as $k => $h) {
        $all = explode("\r\n\r\n", (string) stream_get_contents($h), 2);
        preg_match('/ (\d{3})/', $all[0], $m);
        $out[$k] = [(int) ($m[1] ?? 0), json_decode($all[1] ?? '', true) ?: [], $all[0]];
    }
    return $out;
};
$code = function (array $r): array { return array_column($r, 0); };
$send([['username' => 'x']]);                          // opens the database
$pdo = new PDO("sqlite:$root/database/serverscrub.db");
$pdo->exec('PRAGMA busy_timeout=10000');
$good = 'correct-' . bin2hex(random_bytes(6));
$pdo->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('local_admin_user', 'boss'), ('local_admin_hash', ?)")->execute([password_hash($good, PASSWORD_BCRYPT)]);
$clear = function () use ($pdo): void { try { $pdo->exec('DELETE FROM signin_limits'); } catch (Throwable $e) { } };

// Anything but text, in every place, is a bad request and not a fault.
foreach (['"text"', '5', 'true', 'null', '[]', '{', '{"username":["a"],"password":"b"}', '{"username":"a","password":{"b":1}}', '{"username":{},"password":[]}'] as $raw) {
    [$c, $b] = $send([$raw])[0];
    t_eq([400, 'Missing credentials'], [$c, $b['error'] ?? ''], "a body of $raw is refused as incomplete");
}

$wrong = ['username' => 'boss', 'password' => 'wrong-Secret77'];
$one = $send([$wrong])[0];
$two = $send([['username' => 'nobody', 'password' => 'wrong-Secret77']], '127.0.0.9')[0];
unset($one[1]['ms'], $two[1]['ms']);
t_eq([401, $one[1]], [$two[0], $two[1]], 'a wrong name and a wrong password get the same answer');

$clear();
// Changed on purpose (finding 47): this counted 401s against a fixed 6, which
// a loaded machine broke by taking seconds over the burst, so the 1 s and 2 s
// waits ran out inside it. Now the bound follows the time the burst took
// (3 free, then waits of 1, 2, 4... s), and every try that got an answer
// about the password must have been counted.
$t0 = microtime(true);
$r = $code($send(array_fill(0, 16, $wrong)));
$took = microtime(true) - $t0;
$allowed = 4 + (int) floor(log(max(1.0, $took + 1), 2));
$counted = (int) ($pdo->query("SELECT fails FROM signin_limits WHERE who = " . $pdo->quote("address:$net"))->fetchColumn() ?: 0);
t_ok(count(array_keys($r, 401)) <= $allowed && count(array_keys($r, 429)) >= 16 - $allowed,
     sprintf('sixteen at once get no sixteen tries (%.1f s, at most %d): %s', $took, $allowed, json_encode(array_count_values($r))));
t_eq(count(array_keys($r, 401)), $counted, 'every try that reached the password check was counted (none uncounted)');
$longer = function () use ($pdo): void { $pdo->exec('UPDATE signin_limits SET until = MAX(until, ' . time() . ') + 25 WHERE fails > 0'); };
$longer();                                             // so that a slow machine does not sit the wait out
$w = $send([$wrong])[0];
t_ok($w[0] === 429 && ($w[1]['retry_after'] ?? 0) > 0 && strpos($w[2], 'Retry-After: ' . $w[1]['retry_after']) !== false && ($w[1]['success'] ?? null) === false, 'the answer says how long to wait');
t_eq(429, $send([['username' => 'boss', 'password' => $good]])[0][0], 'and during it the right password is not looked at: it would tell');
t_eq(429, $send([$wrong], $net, ['X-Forwarded-For: 203.0.113.5', 'X-Real-IP: 203.0.113.5', 'Client-IP: 203.0.113.5'])[0][0], 'a header with another address changes nothing');
// Changed on purpose (finding 49): this sent from 127.0.0.5, which on Linux
// is the tunnel again, not a second address. It needs a second address of
// this box in the same /24; a container has one. The /24 rule is unit tested
// above ('many addresses in one /24 are slowed together').
if ($net2 !== '') {
    t_eq(429, $send([$wrong], $net2)[0][0], 'another address in the same network, the same name: slowed as well');
} else {
    echo "  skipped: no second address in $net/24 here; the /24 rule is covered by the unit case\n";
}
$down();
t_ok($up(), 'the panel starts again on the same port after a restart');
t_eq(429, $send([$wrong])[0][0], 'a restart does not clear it');

$wait = (int) ($send([$wrong])[0][1]['retry_after'] ?? 0);
t_ok($wait <= 60, 'the wait is short');
sleep($wait + 1);
$ok = $send([['username' => 'boss', 'password' => $good]])[0];
t_ok($ok[0] === 200 && !empty($ok[1]['token']), 'after it the owner signs in');
t_eq([401, 401], [$send([$wrong])[0][0], $send([$wrong])[0][0]], 'and starts again from nothing');

// The command for root.
$send(array_fill(0, 8, $wrong));
$longer();
t_eq(429, $send([$wrong])[0][0], 'slowed again');
$cli = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' signin-limit clear 2>&1');
t_contains($cli, 'cleared', 'root clears it');
t_eq(200, $send([['username' => 'boss', 'password' => $good]])[0][0], 'and signs in at once');

// When the limit cannot be kept, no try goes uncounted over the network.
// Changed on purpose (finding 48): was [200, 401], the right password let in
// over HTTP with nothing counted. Now both are refused (503) before the
// password is looked at; the owner's way in is the SSH tunnel (uid:N), unit
// tested above. Dropping the trigger lets him straight back in.
$pdo->exec("CREATE TRIGGER full BEFORE INSERT ON signin_limits BEGIN SELECT RAISE(ABORT, 'disk full'); END");
$f1 = $send([['username' => 'boss', 'password' => $good]])[0];
$f2 = $send([$wrong])[0];
t_eq([503, 503], [$f1[0], $f2[0]], 'a table that cannot be written lets nobody try over the network: refused, not let through');
t_ok(strpos($f1[2], 'Retry-After: ') !== false && empty($f1[1]['token']), 'with Retry-After, and no session');
// Finding 49: the owner's way in during it. 127.0.0.1 from root is the SSH
// tunnel (uid:0): let in, but only after the uncounted pause.
$t0 = microtime(true);
$f3 = $send([['username' => 'boss', 'password' => $good]], '127.0.0.1')[0];
$took = microtime(true) - $t0;
t_ok($f3[0] === 200 && !empty($f3[1]['token']), 'the owner through the tunnel still gets in while nothing can be counted: ' . $f3[0]);
t_ok($took >= 1.0, sprintf('but slowed, so the tunnel is no free run of tries (%.2f s)', $took));
$pdo->exec('DROP TRIGGER full');
t_eq(200, $send([['username' => 'boss', 'password' => $good]])[0][0], 'and the refusals counted against nobody: the owner signs in at once after');
$clear();

// The log.
$send([['username' => "boss\n[2026-01-01 00:00:00] [INFO] forged line", 'password' => 'wrong-Secret77']]);
$log = implode('', array_map('file_get_contents', glob("$root/logs/*")));
$ev = json_encode($pdo->query("SELECT * FROM security_events WHERE type='login_fail'")->fetchAll(PDO::FETCH_ASSOC));
t_contains($log, '[login_fail]', 'failures are in the log');
t_contains($ev, '127.0.0.9', 'and in the events, with the address');
t_ok(strpos($log . $ev, 'Secret77') === false && strpos($log . $ev, $good) === false, 'never with a password');
t_ok(!preg_match('/^\[2026-01-01 00:00:00\]/m', $log), 'and a name cannot write a line of its own');

// ── Through the tunnel everybody is 127.0.0.1 ───────────────────────────────
// The tunnel arrives as root's sshd; a website or a local account is another
// user. Who opened the connection is known to the kernel, not to a header.
$clear();
$who = function (string $user) use ($port, $wrong): int {
    $c = "\$x = @file_get_contents('http://127.0.0.1:$port/backend/api/auth/login', false, stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true,"
       . " 'header' => \"Host: localhost\\r\\nContent-Type: application/json\\r\\n\", 'content' => " . var_export(json_encode($wrong), true) . "]])); echo substr(\$http_response_header[0] ?? '', 9, 3);";
    return (int) shell_exec('runuser -u ' . $user . ' -- ' . escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>/dev/null');
};
$seen = [];
for ($i = 0; $i < 10; $i++) { $seen[] = $who('nobody'); }
t_ok(in_array(429, $seen, true), 'a local account that keeps failing is slowed: ' . implode(',', $seen));
$longer();                                             // the wait outlasts a slow machine
t_eq(200, $send([['username' => 'boss', 'password' => $good]])[0][0], 'the owner through the tunnel is not');
t_eq(429, $who('nobody'), 'and the local account still is');
$clear();

// A closed connection from 127.0.0.2 leaves a socket of root's behind (TIME_WAIT)
// with the same port; the next one from 127.0.0.1 must not be taken for it.
file_put_contents("$sandbox/tw.py", 'import socket, sys, random
body = sys.argv[2].encode()
req = b"POST /backend/api/auth/login HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
for i in range(int(sys.argv[3])):
    p = random.randint(40000, 60000)
    try:
        a = socket.socket(); a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); a.bind(("127.0.0.2", p)); a.connect(("127.0.0.1", int(sys.argv[1]))); a.close()
        b = socket.socket(); b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); b.bind(("127.0.0.1", p)); b.connect(("127.0.0.1", int(sys.argv[1]))); b.sendall(req); b.recv(4096); b.close()
    except OSError:
        pass
');
chmod("$sandbox/tw.py", 0644); chmod($sandbox, 0755);
$pdo->exec("UPDATE signin_limits SET until = 0");
shell_exec('runuser -u nobody -- python3 ' . escapeshellarg("$sandbox/tw.py") . " $port " . escapeshellarg(json_encode($wrong)) . ' 12 2>&1');
$rows = $pdo->query("SELECT who, fails FROM signin_limits WHERE who LIKE 'address:%'")->fetchAll(PDO::FETCH_KEY_PAIR);
t_ok(array_sum($rows) >= 3, 'the trick was really tried: ' . json_encode($rows));
t_ok(!isset($rows['address:uid:0']), 'none of it is counted as root');
t_eq(200, $send([['username' => 'boss', 'password' => $good]])[0][0], 'and the owner through the tunnel gets in');
$clear();

// php -S does not say which address it was reached on, so on an install still
// listening on every address the server end of 127.0.0.2 was unknown and the
// lookup gave up: a local account's failures there were charged to the bucket
// root lands in when root also uses 127.0.0.2.
$at = function (string $user, string $to, array $body) use ($port): int {
    $c = "\$x = @file_get_contents('http://$to:$port/backend/api/auth/login', false, stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true,"
       . " 'header' => \"Host: localhost\\r\\nContent-Type: application/json\\r\\n\", 'content' => " . var_export(json_encode($body), true) . "]])); echo substr(\$http_response_header[0] ?? '', 9, 3);";
    return (int) shell_exec('runuser -u ' . $user . ' -- ' . escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($c) . ' 2>/dev/null');
};
$seen = [];
for ($i = 0; $i < 10; $i++) { $seen[] = $at('nobody', '127.0.0.2', $wrong); }
t_ok(in_array(429, $seen, true), 'the local account is slowed on 127.0.0.2 as well: ' . implode(',', $seen));
$longer();
t_eq(200, $at('root', '127.0.0.2', ['username' => 'boss', 'password' => $good]), 'and root on 127.0.0.2 is not charged for it');
$clear();

// ── Under WHM and cPanel nothing is different ───────────────────────────────
$down(); $mode('cpanel'); $clear();
t_ok($up(), 'and again in cPanel mode');
$r = $code($send(array_fill(0, 10, $wrong)));
t_eq('{"401":10}', json_encode(array_count_values($r)), 'cPanel mode has its own protection and is left alone');
t_eq(0, (int) $pdo->query('SELECT COUNT(*) FROM signin_limits')->fetchColumn(), 'nothing is counted there');
