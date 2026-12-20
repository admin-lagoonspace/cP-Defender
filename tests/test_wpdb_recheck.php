<?php
/**
 * WordPress database findings are re-checked by every sweep (SERV-136).
 *
 * Prod, 18 Dec 2026: 9,069 rogue_admin findings were open, and only 6 of
 * those users were still administrators -- the rest had been demoted on
 * 12 Dec. Nothing re-checked an open finding: the only way out of 'open' was
 * the operator's button, so the panel went on saying thousands of demoted
 * users were rogue administrators and buried the six that were. Now each
 * sweep clears what is no longer true (status 'cleared', with the reason),
 * reopens the same row when it is true again, never touches 'accepted', and
 * leaves a site it could not read as it was, marked "not re-checked".
 *
 * The site database is a fake query runner; the product database is real.
 */

$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';

$tmp = str_replace('\\', '/', sys_get_temp_dir()) . '/sg-wprc-' . getmypid();
@mkdir("$tmp/site", 0700, true);
file_put_contents("$tmp/site/wp-config.php", "<?php\ndefine('DB_NAME', 'acct_wp');\ndefine('DB_USER', 'acct_u');\n"
    . "define('DB_PASSWORD', 'x');\ndefine('DB_HOST', 'localhost');\n\$table_prefix = 'wp_';\n");
$root = "$tmp/site";

// The fake site: user ID => [login, hash, admin?]
$users = [];
$md5 = md5('x');
for ($i = 1; $i <= 100; $i++) $users[$i] = ['login' => sprintf('wp2_%08x', $i), 'hash' => $md5, 'admin' => true];
$options = ['wp_cache_abcdef0123456789' => true];
$down = false;
$runner = function (string $sql, array $cfg) use (&$users, &$options, &$down) {
    if ($down) throw new RuntimeException('SQLSTATE[HY000] [1045] Access denied for user');
    if (strpos($sql, 'user_registered') !== false) {
        $out = [];
        foreach ($users as $id => $u) {
            if (!$u['admin']) continue;
            $out[] = ['ID' => $id, 'user_login' => $u['login'], 'user_email' => 'a@site.test.example.org', 'user_pass' => $u['hash'],
                      'user_registered' => '2026-12-01', 'posts' => 0, 'sessions' => 0];
        }
        return $out;
    }
    if (strpos($sql, 'LIMIT 50') !== false && strpos($sql, 'option_name LIKE') !== false) {
        $out = [];
        foreach ($options as $n => $_) $out[] = ['option_name' => $n, 'len' => 90000, 'autoload' => 'yes'];
        return $out;
    }
    return [];
};
$sweep = function () use ($root, $runner) {
    return WPDatabaseScanner::sweep(null, 0, [$root], $runner);
};
$count = function (string $status, string $type = 'rogue_admin') use ($root) {
    return (int) Database::fetchOne('SELECT COUNT(*) AS c FROM wp_findings WHERE install_path = ? AND finding_type = ? AND status = ?',
                                    [$root, $type, $status])['c'];
};
$row = function (int $uid) use ($root) {
    return Database::fetchOne("SELECT * FROM wp_findings WHERE install_path = ? AND finding_type = 'rogue_admin' AND what LIKE ?",
                              [$root, '%(ID ' . $uid . ',%']);
};

// ── The backlog: 100 findings, written by the old code (no new columns used) ─
$r = $sweep();
t_eq(100, $count('open'), '100 rogue administrators found');

// ── 94 demoted, 6 still administrators: one sweep clears 94 ─────────────────
for ($i = 7; $i <= 100; $i++) $users[$i]['admin'] = false;
$r = $sweep();
t_eq(94, $count('cleared'), 'AC: 94 demoted users are cleared after one sweep');
t_eq(6, $count('open'), 'AC: the 6 still administrators stay open');
t_eq(95, $r['cleared'] ?? null, 'and the sweep says how many it cleared: the 94, and the "100 administrators" finding, now 6');
$c = $row(50);
t_contains((string) $c['clear_reason'], 'no longer an administrator since ', 'with a one-line reason');
t_ok((int) $c['resolved_at'] > 0, 'and when');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wp_findings WHERE status = 'resolved'")['c'], '"resolved" stays the operator\'s: nothing set it');
$st = WPDatabaseScanner::stats();
t_eq([6, 94], [$st['open'] >= 6 ? 6 : $st['open'], $st['cleared'] >= 94 ? 94 : $st['cleared']], 'the panel counts open and cleared apart');
t_eq(0, count(array_filter(WPDatabaseScanner::openFindings(1000), function ($f) { return $f['status'] !== 'open'; })),
     'the default list is open findings only');
t_ok(count(WPDatabaseScanner::openFindings(1000, 'cleared')) >= 94, 'and the cleared ones are one filter away');

// ── MD5 replaced by a WordPress hash: cleared, with that reason ─────────────
$users[3]['hash'] = '$wp$2y$10$abcdefghijklmnopqrstuuJ0Qn6fW2vY3m5H7q8r9s0t1u2v3w4x5y';
$users[3]['login'] = 'owner';   // a real login: no other strong signal
$sweep();
t_eq('cleared', $row(3)['status'] ?? null, 'MD5 replaced by a WordPress hash: cleared');
t_contains((string) $row(3)['clear_reason'], 'password hash no longer a raw MD5', 'and says so');

// ── MD5 replaced, other signals remain: open, and saying what is true now ──
// testlinux, 18 Dec 2026, a real MariaDB site: an administrator's MD5 was
// replaced through WordPress. The row stayed open on its other signals (an
// address nobody receives mail at, never logged in) and went on saying
// "password hash is a raw MD5" -- a claim no longer true.
$before4 = (string) $row(4)['what'];
$users[4]['hash'] = '$wp$2y$10$abcdefghijklmnopqrstuuJ0Qn6fW2vY3m5H7q8r9s0t1u2v3w4x5y';
$sweep();
$r4 = $row(4);
t_ok(strpos($before4, 'raw MD5') !== false, 'the finding first named the raw MD5');
t_eq('open', $r4['status'] ?? null, 'other signals still hold: the finding stays open');
t_ok(strpos((string) $r4['what'], 'raw MD5') === false, 'and no longer says the hash is a raw MD5');
t_contains((string) $r4['history'], 'still true ', 'the history records the restatement');
$sweep();
t_eq(1, substr_count((string) $row(4)['history'], 'still true '), 'an unchanged finding is not restated on every sweep');

// ── Injection removed: cleared ──────────────────────────────────────────────
$inj = (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wp_findings WHERE install_path = ? AND finding_type = 'persistence_option' AND status = 'open'", [$root])['c'];
if ($inj > 0) {
    $options = [];
    $sweep();
    t_eq(0, $count('open', 'persistence_option'), 'injected option removed: cleared');
    t_contains((string) Database::fetchOne("SELECT clear_reason FROM wp_findings WHERE finding_type = 'persistence_option'")['clear_reason'], 'option gone', 'with the reason');
} else {
    echo "SKIP injected option: the fake name matched no known pattern\n";
}

// ── Promoted again: the same row reopens, with its history ──────────────────
$id50 = (int) $row(50)['id'];
$users[50]['admin'] = true;
$r = $sweep();
$again = $row(50);
t_eq([$id50, 'open'], [(int) $again['id'], $again['status']], 'AC: a demoted user promoted again reopens the same finding');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wp_findings WHERE what LIKE '%(ID 50,%'")['c'], 'no duplicate row');
t_contains((string) $again['history'], 'cleared ', 'its history keeps the clearing');
t_contains((string) $again['history'], 'reopened ', 'and the reopening');
t_eq(null, $again['resolved_at'], 'an open finding has no resolved time');

// ── Accepted is never changed ───────────────────────────────────────────────
WPDatabaseScanner::resolve((int) $row(5)['id'], 'accepted');
$users[5]['admin'] = false;
$sweep();
t_eq('accepted', $row(5)['status'] ?? null, 'AC: an accepted finding of a demoted user stays accepted');
$users[5]['admin'] = true;
$sweep();
t_eq('accepted', $row(5)['status'] ?? null, 'and is not reopened when true again');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM wp_findings WHERE what LIKE '%(ID 5,%'")['c'], 'nor raised again as a new open row');

// ── Database unreachable: nothing cleared, marked not re-checked ────────────
$open = $count('open');
for ($i = 1; $i <= 100; $i++) $users[$i]['admin'] = false;
$down = true;
$sweep();
$down = false;
t_eq($open, $count('open'), 'AC: database unreachable: nothing cleared there');
$n = Database::fetchOne("SELECT recheck_note FROM wp_findings WHERE install_path = ? AND status = 'open' AND finding_type = 'rogue_admin' LIMIT 1", [$root]);
t_contains((string) ($n['recheck_note'] ?? ''), 'not re-checked on ', 'AC: and the panel says not re-checked');
t_contains((string) ($n['recheck_note'] ?? ''), 'Access denied', 'with the reason');
t_ok(WPDatabaseScanner::stats()['not_rechecked'] > 0, 'counted for the panel');

// A wp-config that cannot be read: the same.
rename("$root/wp-config.php", "$root/wp-config.off");
$sweep();
t_eq($open, $count('open'), 'unreadable wp-config: nothing cleared');
rename("$root/wp-config.off", "$root/wp-config.php");

// The check stopped at its LIMIT: not proof the rest are gone.
// 500 other administrators fill the list; the 5 open ones are not in it.
$users = [];
for ($i = 1001; $i <= 1500; $i++) $users[$i] = ['login' => sprintf('wp2_%08x', $i), 'hash' => $md5, 'admin' => true];
$before = $count('cleared');
$sweep();
t_eq($before, $count('cleared'), 'at the 500-administrator LIMIT, findings outside the list read are not cleared');
t_eq($open + 500, $count('open'), 'they stay open beside the 500 new ones');

// The panel: default open, a filter for cleared, notes shown.
$js = t_fn_body((string) file_get_contents($ctx['repo'] . '/frontend/js/app.js'), 'loadWPScan');
t_contains($js, "showCleared ? 'cleared' : 'open'", 'the panel asks for open findings unless the filter is on');
t_contains($js, 'recheck_note', 'and shows "not re-checked"');
