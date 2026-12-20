<?php
/**
 * WordPress administrator watch and lock-out (SERV-89, SERV-66).
 *
 * WHAT WENT WRONG. In a live intrusion the attacker had a site's database
 * password, wrote a new password straight into the users table on the
 * OWNER's existing account, logged in as the owner, installed WP File Manager
 * and uploaded a control panel. Nothing on disk was bad until the last step.
 * A week earlier the same server carried 22,148 administrator accounts
 * matching attacker patterns in 101 databases; nothing surfaced them.
 *
 * WPDatabaseScanner::checkAdmins() could see a bare MD5 -- weekly, with no
 * memory of the previous state. WordPress replaces the MD5 at the next login,
 * so the one strong sign was usually gone before the scan ran, and a changed
 * password or email was invisible. Its advice for an MD5 on the owner's
 * account was "delete it".
 *
 * The fake WordPress databases here are SQLite, driven through the real PDO
 * code paths: every query, transaction and roll-back below actually runs.
 * Real MySQL/MariaDB with real WordPress is exercised separately in Docker
 * (docker/admin-watch/), because SQLite cannot prove the MySQL dialect.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/AdminWatch.php';
require_once $repo . '/backend/lib/AdminLockout.php';

$tmp = SG_ROOT . '/wp';
@mkdir($tmp, 0700, true);

$dbs = [];      // db name => PDO (fake WordPress)
$owners = [];   // install path => hosting account
$now = 1767000000;
$clock = function () use (&$now) { return $now; };
$connect = function (array $cfg) use (&$dbs) {
    if (!isset($dbs[$cfg['db']])) throw new RuntimeException('Connection refused');
    return $dbs[$cfg['db']];
};
$account = function (string $p) use (&$owners) { return $owners[$p] ?? 'nobody'; };
$watch = function () use (&$connect, $clock, $account) { return new AdminWatch($connect, $clock, $account); };

const CAP_ADMIN = 'a:1:{s:13:"administrator";b:1;}';
const CAP_SUB   = 'a:1:{s:10:"subscriber";b:1;}';
$WP1 = '$wp$2y$10$abcdefghijklmnopqrstuuAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
$WP2 = '$wp$2y$10$abcdefghijklmnopqrstuuBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';
$WP3 = '$wp$2y$10$abcdefghijklmnopqrstuuCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';
$PH1 = '$P$BabcdefghIJKLMNOPQRSTUVWXYZ01234';
$MD5 = md5('attacker-chosen');

function sess(array $list): string {
    $s = 'a:' . count($list) . ':{';
    foreach ($list as $i => $l) {
        [$ip, $at] = $l;
        $tok = hash('sha256', "token-$i-$ip-$at");
        $s .= 's:64:"' . $tok . '";a:4:{s:10:"expiration";i:' . ($at + 86400) . ';s:2:"ip";s:' . strlen($ip) . ':"' . $ip
            . '";s:2:"ua";s:7:"Mozilla";s:5:"login";i:' . $at . ';}';
    }
    return $s . '}';
}

/** A WordPress install: wp-config.php on disk, its database in SQLite. */
$site = function (string $name, string $acct, string $prefix = 'wp_') use ($tmp, &$dbs, &$owners): string {
    $root = "$tmp/$acct/$name";
    @mkdir("$root/wp-content/plugins", 0755, true);
    file_put_contents("$root/wp-config.php", "<?php\ndefine('DB_NAME', '$name');\ndefine('DB_USER', 'u');\n"
        . "define('DB_PASSWORD', 'dbsecret-$name');\n\$table_prefix = '$prefix';\n");
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec("CREATE TABLE {$prefix}users (ID INTEGER PRIMARY KEY, user_login TEXT, user_pass TEXT, user_email TEXT,
                user_registered TEXT, user_activation_key TEXT DEFAULT '', display_name TEXT DEFAULT '')");
    $pdo->exec("CREATE TABLE {$prefix}usermeta (umeta_id INTEGER PRIMARY KEY, user_id INTEGER, meta_key TEXT, meta_value TEXT)");
    $pdo->exec("CREATE TABLE {$prefix}options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT, autoload TEXT DEFAULT 'yes')");
    $pdo->exec("INSERT INTO {$prefix}options (option_name, option_value) VALUES ('siteurl', 'https://$name.example')");
    $pdo->exec("INSERT INTO {$prefix}options (option_name, option_value) VALUES ('active_plugins', 'a:1:{i:0;s:19:\"akismet/akismet.php\";}')");
    $dbs[$name] = $pdo;
    $owners[$root] = $acct;
    return $root;
};
$user = function (string $name, int $id, string $login, string $email, string $hash, string $caps = CAP_ADMIN,
                  string $reg = '2020-03-04 10:11:12', string $prefix = 'wp_') use (&$dbs) {
    $p = $dbs[$name];
    $p->prepare("INSERT INTO {$prefix}users (ID, user_login, user_pass, user_email, user_registered) VALUES (?,?,?,?,?)")
      ->execute([$id, $login, $hash, $email, $reg]);
    $p->prepare("INSERT INTO {$prefix}usermeta (user_id, meta_key, meta_value) VALUES (?, ?, ?)")->execute([$id, $prefix . 'capabilities', $caps]);
    $p->prepare("INSERT INTO {$prefix}usermeta (user_id, meta_key, meta_value) VALUES (?, ?, ?)")->execute([$id, $prefix . 'user_level', '10']);
};
$sql = function (string $name, string $q, array $a = []) use (&$dbs) {
    $s = $dbs[$name]->prepare($q); $s->execute($a); return $s->fetchAll();
};
$alerts = function (?string $kind = null, ?string $root = null): array {
    $w = []; $a = [];
    if ($kind) { $w[] = 'kind = ?'; $a[] = $kind; }
    if ($root) { $w[] = 'install_path = ?'; $a[] = $root; }
    return Database::fetchAll('SELECT * FROM wp_admin_alerts' . ($w ? ' WHERE ' . implode(' AND ', $w) : '') . ' ORDER BY id', $a);
};

// ── Baseline ────────────────────────────────────────────────────────────────

$A = $site('alpha', 'acct1');
$user('alpha', 1, 'owner', 'owner@alpha.example', $WP1);
$user('alpha', 2, 'editor1', 'ed@alpha.example', $WP2, 'a:1:{s:6:"editor";b:1;}');
$B = $site('bravo', 'acct2');
$user('bravo', 1, 'admin', 'admin@bravo.example', $MD5);

$r = $watch()->round([$A, $B]);
t_eq(2, $r['checked'], 'both sites are read on the first round');
t_eq(0, count($alerts('password_changed')) + count($alerts('email_changed')) + count($alerts('new_admin')),
     'the first check records the starting state and raises no "changed" alert');
$md = $alerts('password_md5', $B);
t_eq(1, count($md), 'a bare MD5 present at the first check is still reported, critical');
t_eq('critical', $md[0]['severity'] ?? '', 'bare MD5 is critical');
t_ok(stripos($md[0]['what'], 'changed') === false, 'the first-check MD5 text does not claim a change it did not see');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM wp_admin_state WHERE install_path = ?", [$A])['n'],
     'only accounts that can manage users are remembered; the editor is not');

// ── AC1: MD5, then a proper hash; each alerted once ─────────────────────────

$now += 600;
$MD5b = md5('another attacker choice');   // not bravo's: an identical MD5 would (rightly) be a shared hash
$sql('alpha', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$MD5b]);
$watch()->round([$A, $B]);
$watch()->round([$A, $B]);
$c = array_values(array_filter($alerts('password_md5', $A), function ($x) { return $x['severity'] === 'critical'; }));
t_eq(1, count($c), 'AC1: password overwritten with an MD5 gives one critical alert across two rounds, not two');
t_contains($c[0]['what'] ?? '', 'changed directly in the database, not through WordPress', 'AC1: the agreed wording');
t_contains($c[0]['advice'] ?? '', 'If nobody did this on purpose, lock the account', 'AC1: the agreed advice');
t_ok(stripos($c[0]['advice'] ?? '', 'delete') === false, 'an owner account is never advised to be deleted');

$now += 600;
$sql('alpha', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$WP3]);
$watch()->round([$A, $B]);
$m = $alerts('password_changed', $A);
t_eq(1, count($m), 'AC1: then a proper WordPress hash gives one more alert');
t_eq('medium', $m[0]['severity'] ?? '', 'AC1: a change in WordPress format with no other sign is medium');

// ── AC2: MD5 written and replaced by a login between two checks ─────────────

$now += 600;
$sql('alpha', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$WP1]);   // after md5 + login, unseen
$watch()->round([$A, $B]);
$m = $alerts('password_changed', $A);
t_eq(2, count($m), 'AC2: a change hidden between two checks is still a password change alert');
t_ok(stripos(end($m)['what'], 'MD5') === false, 'AC2: the text does not claim an MD5 was seen');

// ── AC4: email, new admin, rights given; profile edit; format upgrade ───────

$Z = $site('sierra', 'acct20');
$user('sierra', 1, 'sam', 's@sierra.example', $WP1);
$user('sierra', 2, 'sue', 'sue@sierra.example', $WP2, 'a:1:{s:6:"editor";b:1;}');
$watch()->round([$Z]);
$now += 600;
$sql('sierra', "UPDATE wp_users SET user_email = 'x@attacker.example' WHERE ID = 1");
$sql('sierra', "UPDATE wp_users SET display_name = 'New display name' WHERE ID = 1");
$user('sierra', 7, 'helper', 'h@sierra.example', $WP3, CAP_ADMIN, gmdate('Y-m-d H:i:s', $now));
$sql('sierra', "UPDATE wp_usermeta SET meta_value = ? WHERE user_id = 2 AND meta_key = 'wp_capabilities'", [CAP_ADMIN]);
$watch()->round([$Z]);
$e = $alerts('email_changed', $Z);
t_eq('high', $e[0]['severity'] ?? '', 'AC4: an administrator\'s email change is high');
t_eq('high', $alerts('new_admin', $Z)[0]['severity'] ?? '', 'AC4: a new administrator is high');
t_eq('high', $alerts('gained_rights', $Z)[0]['severity'] ?? '', 'AC4: an account given administrator rights is high');
t_eq(3, count($alerts(null, $Z)), 'AC4: a display-name edit adds nothing; exactly the three changes are alerted');

// Email and password within 24 hours: ONE critical alert (alpha's password
// changed in AC1/AC2 above, minutes ago).
$now += 600;
$n0 = count($alerts(null, $A));
$sql('alpha', "UPDATE wp_users SET user_email = 'x@attacker.example' WHERE ID = 1");
$watch()->round([$A, $B]);
$both = $alerts('email_and_password', $A);
t_eq('critical', $both[0]['severity'] ?? '', 'email and password of one administrator changed within 24 hours is critical');
t_eq($n0 + 1, count($alerts(null, $A)), 'one alert for that change, not a critical plus a high for the email');

// Format upgraded at a visible login: information only.
$C = $site('charlie', 'acct3');
$user('charlie', 1, 'chief', 'c@charlie.example', $PH1);
$watch()->round([$C]);
$now += 600;
$sql('charlie', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$WP1 . 'x']);
$sql('charlie', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'session_tokens', ?)", [sess([['203.0.113.9', $now - 60]])]);
$watch()->round([$C]);
$u = $alerts(null, $C);
t_eq(1, count($u), 'AC4: a normal login that upgrades the format raises one alert');
t_eq('info', $u[0]['severity'] ?? '', 'AC4: and it is information only, nothing above');

// ── AC3: the same hash on three sites ───────────────────────────────────────

$S = [];
foreach (['delta' => 'acct4', 'echo' => 'acct5', 'fox' => 'acct6'] as $n => $acct) {
    $S[$n] = $site($n, $acct);
    $user($n, 1, 'boss' . $n, "b@$n.example", '$wp$2y$10$SAMEHASHSAMEHASHSAMEHAuSAMEHASHSAMEHASHSAMEHASHSAMEHA');
}
$watch()->round(array_values($S));
$sh = array_values(array_filter($alerts('shared_hash'), function ($x) use ($S) { return in_array($x['install_path'], $S, true); }));
t_eq(1, count($sh), 'AC3: the same hash on 3 sites in different accounts is one alert');
t_eq('critical', $sh[0]['severity'] ?? '', 'AC3: and it is critical');
t_eq(3, count(json_decode($sh[0]['targets'] ?? '[]', true)), 'AC3: naming all 3 sites');

$G = $site('golf', 'acct7');
$G2 = $site('golf-staging', 'acct7');
foreach (['golf', 'golf-staging'] as $n) $user($n, 1, 'gina', 'g@golf.example', '$wp$2y$10$COPYCOPYCOPYCOPYCOPYCOuCOPYCOPYCOPYCOPYCOPYCOPYCOPYCO');
$watch()->round([$G, $G2]);
$st = array_values(array_filter($alerts('shared_hash'), function ($x) use ($G) { return $x['install_path'] === $G; }));
t_eq('high', $st[0]['severity'] ?? '', 'AC3: a staging copy in the same account with the same login and email is high, not critical');

// ── Failure behaviour ───────────────────────────────────────────────────────

$H = $site('hotel', 'acct8');
$user('hotel', 1, 'hank', 'h@hotel.example', $WP1);
$watch()->round([$H]);
$okAt = (int) Database::fetchOne('SELECT last_ok_at FROM wp_admin_sites WHERE install_path = ?', [$H])['last_ok_at'];
$saved = $dbs['hotel']; unset($dbs['hotel']);
$now += 600;
$r = $watch()->round([$H]);
$row = Database::fetchOne('SELECT * FROM wp_admin_sites WHERE install_path = ?', [$H]);
t_eq('unchecked', $row['status'], 'database unreachable: the site is "administrators not checked", never "no changes"');
t_eq($okAt, (int) $row['last_ok_at'], 'and it keeps the time of the last good check');
t_eq(1, $r['unchecked'], 'the round counts it as not checked');
$dbs['hotel'] = $saved;

$I = "$tmp/acct9/india";
@mkdir($I, 0755, true);
file_put_contents("$I/wp-config.php", "<?php define('DB_NAME','india'); \$table_prefix = 'wp_' . \$x;");
$watch()->round([$I]);
t_eq('unchecked', Database::fetchOne('SELECT status FROM wp_admin_sites WHERE install_path = ?', [$I])['status'],
     'an unsafe table prefix is refused, as WPDatabaseScanner refuses it');

// Custom prefix and custom user tables are supported.
$J = $site('juliet', 'acct10', 'jx_');
$user('juliet', 1, 'jay', 'j@juliet.example', $MD5, 'a:1:{s:13:"administrator";b:1;}', '2020-01-01 10:00:00', 'jx_');
$dbs['juliet']->exec("INSERT INTO jx_options (option_name, option_value) VALUES ('jx_user_roles', '')");
$watch()->round([$J]);
t_eq(1, count($alerts('password_md5', $J)), 'a custom table prefix is read, not skipped');

// More than 500 administrators: reported, and the first 500 watched.
$K = $site('kilo', 'acct11');
$dbs['kilo']->beginTransaction();
for ($i = 1; $i <= 503; $i++) $user('kilo', $i, "u$i", "u$i@kilo.example", $WP1 . $i, CAP_ADMIN, sprintf('2020-01-01 10:%02d:00', $i % 60));
$dbs['kilo']->commit();
$watch()->round([$K]);
t_eq(1, count($alerts('too_many_admins', $K)), 'more than 500 administrators is reported as a finding');
t_eq(500, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM wp_admin_state WHERE install_path = ?', [$K])['n'],
     'and exactly 500 are watched');

// Round budget: an unfinished round resumes where it stopped.
Database::setSetting('admin_watch_cursor', '0');
$r = $watch()->round([$A, $B, $C], 0);
t_ok($r['complete'], 'budget 0 means no limit');
$wslow = new AdminWatch(function (array $cfg) use (&$dbs) { usleep(1100000); return $dbs[$cfg['db']]; }, $clock, $account);
$r = $wslow->round([$A, $B, $C], 1);
t_ok(!$r['complete'], 'a round that runs out of time says so');
t_eq('0', Database::setting('admin_watch_round_complete'), 'and the panel can see it was incomplete');
t_ok((int) Database::setting('admin_watch_cursor') > 0, 'and the next round starts where it stopped');
Database::setSetting('admin_watch_cursor', '0');
$watch()->round([$A, $B, $C]);

// SERV-66: attacker-shaped administrators, grouped into one alert per site.
$L = $site('lima', 'acct12');
$user('lima', 1, 'realowner', 'r@lima.example', $WP1, CAP_ADMIN, '2019-05-05 09:00:00');
$user('lima', 2, 'john_smith4821', '', $WP2, CAP_ADMIN, '2018-01-01 00:00:00');
$user('lima', 3, 'mary_jones1234', 'm@lima.example', $WP3, CAP_ADMIN, '1970-10-10 00:00:00');
$watch()->round([$L]);
$p = $alerts('attacker_pattern', $L);
t_eq(1, count($p), 'SERV-66: attacker-shaped administrators on one site form one alert');
t_eq(2, count(json_decode($p[0]['targets'], true)), 'SERV-66: naming both fabricated accounts and not the owner');

// Grouping: email changes on three sites within an hour are one group, one email.
$mailLog = SG_ROOT . '/mail.log';
$fake = SG_ROOT . '/sendmail';
file_put_contents($fake, "#!/bin/sh\ncat >> " . escapeshellarg($mailLog) . "\necho ---- >> " . escapeshellarg($mailLog) . "\n");
chmod($fake, 0755);
putenv('SG_SENDMAIL=' . $fake);
Database::setSetting('alert_email', 'ops@example.com');
Database::query('UPDATE wp_admin_alerts SET notified_at = 1');
$now += 3700;   // past the hour of the groups already emailed
foreach (['delta', 'echo', 'fox'] as $n) $sql($n, "UPDATE wp_users SET user_email = ? WHERE ID = 1", ["new@$n.example"]);
$watch()->round(array_values($S));
$em = $alerts('email_changed');
$grp = array_unique(array_column(array_slice($em, -3), 'group_key'));
t_eq(1, count($grp), 'many sites changed within one hour form one alert group');
if (DIRECTORY_SEPARATOR === '/') {
    t_eq(1, substr_count((string) @file_get_contents($mailLog), '----'), 'and one email, listing the three sites');
}

// ── AC5: the attack in order ────────────────────────────────────────────────

$M = $site('mike', 'acct13');
$user('mike', 1, 'owner', 'o@mike.example', $WP1);
$sql('mike', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'session_tokens', ?)", [sess([['198.51.100.7', $now - 3600]])]);
$watch()->round([$M]);
$now += 8 * 86400;                                   // past the 7 learning days
$sql('mike', "UPDATE wp_usermeta SET meta_value = ? WHERE user_id = 1 AND meta_key = 'session_tokens'", [sess([['198.51.100.7', $now - 600]])]);
$watch()->round([$M]);
$n0 = count($alerts(null, $M));
// 1. database write
$sql('mike', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$MD5]);
$now += 600; $watch()->round([$M]);
t_eq($n0 + 1, count($alerts(null, $M)), 'AC5 step 1: the database write is alerted');
// 2. login from a new address
$sql('mike', "UPDATE wp_users SET user_pass = ? WHERE ID = 1", [$WP3]);
$sql('mike', "UPDATE wp_usermeta SET meta_value = ? WHERE user_id = 1 AND meta_key = 'session_tokens'",
     [sess([['198.51.100.7', $now - 900], ['192.0.2.66', $now + 60]])]);
$now += 120;
// 3. file manager installed and activated
@mkdir("$M/wp-content/plugins/wp-file-manager", 0755, true);
touch("$M/wp-content/plugins", $now + 1);
$sql('mike', "UPDATE wp_options SET option_value = ? WHERE option_name = 'active_plugins'",
     ['a:2:{i:0;s:19:"akismet/akismet.php";i:1;s:22:"wp-file-manager/fm.php";}']);
$now += 480; $watch()->round([$M]);
$fm = $alerts('file_manager', $M);
t_eq(1, count($fm), 'AC5 step 3: the file manager is alerted once');
t_eq('critical', $fm[0]['severity'] ?? '', 'AC5: after a login from a new address and a critical alert, it is critical');
t_contains($fm[0]['what'] ?? '', '192.0.2.66', 'AC5: the alert names the new login address');
t_eq([1], array_column(json_decode($fm[0]['targets'], true), 'user_id'), 'AC5: and its lock-out button targets the administrator who logged in');
t_ok(is_dir("$M/wp-content/plugins/wp-file-manager"), 'the genuine plugin is not malware and is not moved');

// Owner installs a file manager from a usual address: information only.
$N = $site('november', 'acct14');
$user('november', 1, 'nora', 'n@nov.example', $WP1);
$sql('november', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'session_tokens', ?)", [sess([['203.0.113.50', $now - 3600]])]);
$watch()->round([$N]);
$now += 8 * 86400;
$sql('november', "UPDATE wp_usermeta SET meta_value = ? WHERE user_id = 1 AND meta_key = 'session_tokens'",
     [sess([['203.0.113.50', $now - 3600], ['203.0.113.50', $now - 300]])]);
// Renamed folder: found by its header.
@mkdir("$N/wp-content/plugins/site-tools", 0755, true);
file_put_contents("$N/wp-content/plugins/site-tools/main.php", "<?php\n/*\n * Plugin Name: WP File Manager\n * Version: 7.2\n */\n");
touch("$N/wp-content/plugins", $now);
$watch()->round([$N]);
$fm = $alerts('file_manager', $N);
t_eq(1, count($fm), 'AC5: a renamed file manager folder is still recognised by its header');
t_eq('info', $fm[0]['severity'] ?? '', 'AC5: installed by the owner from a usual address: information only');

// ── AC6/AC7: lock-out ───────────────────────────────────────────────────────

$lk = new AdminLockout($connect, $clock);
$snap = function (string $n) use (&$dbs) {
    return [$dbs[$n]->query('SELECT * FROM wp_users ORDER BY ID')->fetchAll(),
            $dbs[$n]->query('SELECT * FROM wp_usermeta ORDER BY umeta_id')->fetchAll(),
            $dbs[$n]->query('SELECT * FROM wp_options ORDER BY option_id')->fetchAll()];
};
$sql('mike', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, '_application_passwords', 'a:1:{i:0;a:1:{s:4:\"uuid\";s:3:\"abc\";}}')");
$sql('mike', "UPDATE wp_users SET user_activation_key = '1767000000:\$P\$Bresetkeyhashresetkeyhash123' WHERE ID = 1");
$sql('mike', "UPDATE wp_users SET user_email = 'evil@attacker.example' WHERE ID = 1");
$now += 600; $watch()->round([$M]);
$before = $snap('mike');
$alertId = (int) $alerts('password_md5', $M)[0]['id'];
$targets = AdminLockout::targetsFor($alertId, false);
t_eq(1, count($targets), 'one button per account: the alert names its account');
$pv = $lk->preview($targets);
$txt = json_encode($pv);
t_contains($txt, 'only administrator', 'AC7: the only administrator is said before confirming');
t_contains($txt, 'o@mike.example', 'the confirmation shows the email it will restore');
t_contains($txt, 'wp-file-manager', 'the confirmation names the file manager it will deactivate');
t_ok(strpos($txt, $MD5) === false && strpos($txt, '$wp$') === false, 'the confirmation shows no hash');

$bad = $lk->apply($targets, null, 'not-the-token', $alertId);
t_ok(!$bad['ok'], 'a lock-out not matching the confirmation shown does nothing');
t_eq($before, $snap('mike'), 'and changes no row');

$sql('mike', "UPDATE wp_users SET display_name = 'moved' WHERE ID = 1");
$stale = $lk->apply($targets, null, $pv['token'], $alertId);
t_eq(true, $stale['ok'], 'a column the lock-out does not touch changing is not "changed since shown"');
$after = $snap('mike');
$u1 = $after[0][0];
t_ok($u1['user_pass'] !== $before[0][0]['user_pass'] && strncmp($u1['user_pass'], '$2y$', 4) === 0, 'AC6: the old password no longer works');
t_eq('', $u1['user_activation_key'], 'AC6: the pending reset link no longer works');
t_eq('o@mike.example', $u1['user_email'], 'the last known email is restored, so the attacker cannot reset again');
$meta = [];
foreach ($after[1] as $m) if ((int) $m['user_id'] === 1) $meta[$m['meta_key']] = $m['meta_value'];
t_eq('a:0:{}', $meta['session_tokens'], 'AC6: the open session no longer works');
t_eq('a:0:{}', $meta['_application_passwords'], 'AC6: the application password no longer works');
t_eq('a:0:{}', $meta['wp_capabilities'], 'administrator rights are removed');
t_eq('0', $meta['wp_user_level'], 'and the legacy user level with them');
t_eq('a:1:{i:0;s:19:"akismet/akismet.php";}', $after[2][1]['option_value'], 'the file manager from the alert is deactivated; other plugins stay');
t_eq(count($before[0]) + count($before[1]) + count($before[2]), count($after[0]) + count($after[1]) + count($after[2]), 'nothing is deleted');
$lo = Database::fetchOne('SELECT * FROM wp_admin_lockouts ORDER BY id DESC LIMIT 1');
if (DIRECTORY_SEPARATOR === '/') {
    t_eq('600', substr(sprintf('%o', fileperms($lo['backup_file'])), -3), 'the backup is readable by root only');
}

// Recheck after 1 and 10 minutes; reversed is one critical alert, no loop.
$now += 61;
$sql('mike', "UPDATE wp_usermeta SET meta_value = ? WHERE user_id = 1 AND meta_key = 'wp_capabilities'", [CAP_ADMIN]);
$rc = $lk->rechecks();
t_eq(1, $rc['reversed'], 'AC7: a lock-out reversed by a script is caught at the 1-minute check');
$rv = $alerts('lockout_reversed', $M);
t_eq('critical', $rv[0]['severity'] ?? '', 'AC7: and it is critical');
t_contains($rv[0]['advice'] ?? '', 'database password', 'AC7: advising a database password change');
$now += 600;
$lk->rechecks();
t_eq(1, count($alerts('lockout_reversed', $M)), 'AC7: no loop: no second alert and no second lock-out');
t_eq(CAP_ADMIN, $sql('mike', "SELECT meta_value FROM wp_usermeta WHERE user_id = 1 AND meta_key = 'wp_capabilities'")[0]['meta_value'],
     'the product does not fight the reversal on its own');

// Undo: identical rows, except sessions and the attacker's password.
$sql('mike', "UPDATE wp_usermeta SET meta_value = 'a:0:{}' WHERE user_id = 1 AND meta_key = 'wp_capabilities'");
Database::query("UPDATE wp_admin_lockouts SET status = 'done' WHERE id = ?", [$lo['id']]);
$un = $lk->undo((int) $lo['id']);
t_ok($un['ok'], 'undo runs');
$back = $snap('mike');
$exp = $before;
$exp[0][0]['user_pass'] = $back[0][0]['user_pass'];
$exp[0][0]['display_name'] = 'moved';
foreach ($exp[1] as $i => $m) if ($m['meta_key'] === 'session_tokens' && (int) $m['user_id'] === 1) $exp[1][$i]['meta_value'] = 'a:0:{}';
t_eq($exp, $back, 'AC6: undo gives identical rows except the old sessions and the attacker\'s password');
t_ok($back[0][0]['user_pass'] !== $before[0][0]['user_pass'], 'the password from a password alert stays invalid unless ticked');

// Give access back: rights, the owner's email, a fresh reset.
$lk2 = $lk->apply($targets, null, $lk->preview($targets)['token'], $alertId);
$gb = $lk->giveBack((int) $lk2['sites'][0]['lockout_id']);
t_ok($gb['ok'], '"Give access back" runs');
$u1 = $sql('mike', 'SELECT * FROM wp_users WHERE ID = 1')[0];
t_eq('o@mike.example', $u1['user_email'], 'access goes back with the owner\'s email');
parse_str((string) parse_url($gb['reset_link'], PHP_URL_QUERY), $qs);
[$t, $h] = explode(':', $u1['user_activation_key'], 2);
t_eq($h, AdminLockout::phpass($qs['key'], $h), 'the reset link verifies against the key WordPress will check');
t_eq(CAP_ADMIN, $sql('mike', "SELECT meta_value FROM wp_usermeta WHERE user_id = 1 AND meta_key = 'wp_capabilities'")[0]['meta_value'],
     'and the rights come back');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM settings WHERE value LIKE ?", ['%' . $qs['key'] . '%'])['n'],
     'the reset key is stored nowhere in the product');

// phpass: the published test vector, so the reset key format is WordPress's.
t_eq('$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0', AdminLockout::phpass('test12345', '$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0'),
     'phpass portable hash matches the reference implementation');

// Backup failure: no complete backup, no change.
$O = $site('oscar', 'acct15');
$user('oscar', 1, 'ollie', 'o@oscar.example', $WP1);
$watch()->round([$O]);
$bk = AdminLockout::backupDir();
rename($bk, $bk . '.moved');
file_put_contents($bk, 'not a directory');
$t1 = [['install_path' => $O, 'user_id' => 1, 'login' => 'ollie']];
$before = $snap('oscar');
$r = $lk->apply($t1, null, $lk->preview($t1)['token']);
t_ok(!$r['ok'], 'AC7: backup failure: the lock-out does not proceed');
t_eq($before, $snap('oscar'), 'AC7: and not one row changed');
unlink($bk); rename($bk . '.moved', $bk);

// Database failure midway: that site rolled back; the others say they succeeded.
class FailingPDO extends PDO {
    public $failOn = null;
    #[\ReturnTypeWillChange]
    public function prepare($q, $o = []) {
        if ($this->failOn !== null && strpos($q, $this->failOn) !== false) throw new PDOException('server has gone away');
        return parent::prepare($q, $o);
    }
}
$P = $site('papa', 'acct16');
$fp = new FailingPDO('sqlite::memory:');
$fp->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$fp->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
foreach (['CREATE TABLE wp_users (ID INTEGER PRIMARY KEY, user_login TEXT, user_pass TEXT, user_email TEXT, user_registered TEXT, user_activation_key TEXT DEFAULT \'\', display_name TEXT DEFAULT \'\')',
          'CREATE TABLE wp_usermeta (umeta_id INTEGER PRIMARY KEY, user_id INTEGER, meta_key TEXT, meta_value TEXT)',
          'CREATE TABLE wp_options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT, autoload TEXT)'] as $q) $fp->exec($q);
$dbs['papa'] = $fp;
$user('papa', 1, 'pat', 'p@papa.example', $WP1);
$sql('papa', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'session_tokens', ?)", [sess([['192.0.2.1', $now]])]);
$watch()->round([$P]);
$before = $snap('papa');
$two = [['install_path' => $P, 'user_id' => 1, 'login' => 'pat'], ['install_path' => $O, 'user_id' => 1, 'login' => 'ollie']];
$tok = $lk->preview($two)['token'];
$fp->failOn = 'SET meta_value = \'0\'';    // fails after password, sessions and rights were written
$r = $lk->apply($two, null, $tok);
$fp->failOn = null;
t_eq($before, $snap('papa'), 'AC7: a failure midway rolls that site back to identical rows');
t_eq(1, $r['done'], 'AC7: the other site still succeeded');
t_eq(false, $r['sites'][0]['ok'], 'AC7: and the result shows which site failed');

// Redis/object cache: never "locked out".
$Q = $site('quebec', 'acct17');
$user('quebec', 1, 'quinn', 'q@quebec.example', $WP1);
file_put_contents("$Q/wp-content/object-cache.php", "<?php // redis\n");
$watch()->round([$Q]);
$t1 = [['install_path' => $Q, 'user_id' => 1, 'login' => 'quinn']];
$r = $lk->apply($t1, null, $lk->preview($t1)['token']);
t_contains($r['sites'][0]['message'], 'sessions may stay active until the cache is cleared', 'AC7: with an object cache the result says so');
t_ok(stripos($r['sites'][0]['message'], 'locked out') === false, 'AC7: and never claims "locked out"');

// Unticked parts are left alone.
$R = $site('romeo', 'acct18');
$user('romeo', 1, 'rita', 'r@romeo.example', $WP1);
$user('romeo', 2, 'rob', 'rob@romeo.example', $WP2);
$watch()->round([$R]);
$t1 = [['install_path' => $R, 'user_id' => 2, 'login' => 'rob']];
$pv = $lk->preview($t1, ['rights']);
t_ok(strpos(json_encode($pv), 'only administrator') === false, 'another administrator remains: no only-administrator warning');
$lk->apply($t1, ['rights'], $pv['token']);
t_eq($WP2, $sql('romeo', 'SELECT user_pass FROM wp_users WHERE ID = 2')[0]['user_pass'], 'an unticked part (password) is not changed');

// A site gone for 30 days is dropped.
$T = $site('tango', 'acct19');
$user('tango', 1, 'tom', 't@tango.example', $WP1);
$watch()->round([$T]);
unlink("$T/wp-config.php");
$watch()->round([]);
t_eq('missing', Database::fetchOne('SELECT status FROM wp_admin_sites WHERE install_path = ?', [$T])['status'] ?? '', 'a site that disappears is marked missing first');
$now += 31 * 86400;
$watch()->round([]);
t_eq(null, Database::fetchOne('SELECT status FROM wp_admin_sites WHERE install_path = ?', [$T]), 'and dropped after 30 days');

// A restored older backup: one grouped alert, not one per account.
$U = $site('uniform', 'acct21');
$user('uniform', 1, 'una', 'u@uniform.example', $WP1);
$user('uniform', 2, 'uli', 'uli@uniform.example', $WP2);
$watch()->round([$U]);
$now += 600;
$sql('uniform', "UPDATE wp_users SET user_pass = user_pass || 'new'");
$watch()->round([$U]);
$n = count($alerts(null, $U));
$now += 600;
$sql('uniform', "UPDATE wp_users SET user_pass = SUBSTR(user_pass, 1, LENGTH(user_pass) - 3)");
$watch()->round([$U]);
t_eq($n + 1, count($alerts(null, $U)), 'a database restored from an older backup gives one alert for the site');
t_eq(1, count($alerts('site_restored', $U)), 'and it says a backup looks restored');

// Multisite: a file manager activated on a sub-site, or network-wide, was
// invisible when only the main site's active_plugins was read -- and the
// lock-out could not deactivate it there either.
$V = $site('victor', 'acct22');
file_put_contents("$V/wp-config.php", "define('MULTISITE', true);\n", FILE_APPEND);
$vd = $dbs['victor'];
$vd->exec("CREATE TABLE wp_sitemeta (meta_id INTEGER PRIMARY KEY, site_id INTEGER, meta_key TEXT, meta_value TEXT)");
$vd->exec("CREATE TABLE wp_blogs (blog_id INTEGER PRIMARY KEY, deleted INTEGER DEFAULT 0)");
$vd->exec("INSERT INTO wp_blogs (blog_id) VALUES (1), (2), (3)");     // blog 3's tables are gone
$vd->exec("CREATE TABLE wp_2_options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT, autoload TEXT)");
$vd->exec("INSERT INTO wp_2_options (option_name, option_value) VALUES ('active_plugins', 'a:0:{}')");
$vd->exec("INSERT INTO wp_sitemeta (site_id, meta_key, meta_value) VALUES (1, 'site_admins', 'a:1:{i:0;s:3:\"val\";}')");
$vd->exec("INSERT INTO wp_sitemeta (site_id, meta_key, meta_value) VALUES (1, 'active_sitewide_plugins', 'a:1:{s:19:\"akismet/akismet.php\";i:1700000000;}')");
$user('victor', 1, 'val', 'val@victor.example', $WP1, 'a:0:{}');   // a network administrator only
$sql('victor', "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'session_tokens', ?)", [sess([['192.0.2.77', $now]])]);
@mkdir("$V/wp-content/plugins/wp-file-manager", 0755, true);
$watch()->round([$V]);
$vs = Database::fetchOne('SELECT * FROM wp_admin_sites WHERE install_path = ?', [$V]);
t_eq('ok', $vs['status'], 'multisite: one sub-site with missing tables does not make the install "not checked"');
t_contains((string) $vs['last_error'], '1 sub-site plugin list(s) could not be read', 'multisite: but the unread sub-site is said');
t_eq(1, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM wp_admin_state WHERE install_path = ? AND roles LIKE ?', [$V, '%super_admin%'])['n'],
     'multisite: a network administrator is watched');
$now += 600;
$sql('victor', "UPDATE wp_2_options SET option_value = ? WHERE option_name = 'active_plugins'", ['a:1:{i:0;s:22:"wp-file-manager/fm.php";}']);
$sql('victor', "UPDATE wp_sitemeta SET meta_value = ? WHERE meta_key = 'active_sitewide_plugins'",
     ['a:2:{s:19:"akismet/akismet.php";i:1700000000;s:22:"wp-file-manager/fm.php";i:1700000001;}']);
$watch()->round([$V]);
t_eq(1, count($alerts('file_manager', $V)), 'multisite: a file manager activated on a sub-site and network-wide is alerted');
$vb = $snap('victor');
$t1 = [['install_path' => $V, 'user_id' => 1, 'login' => 'val']];
$pv = $lk->preview($t1);
t_contains(json_encode($pv), 'wp-file-manager', 'multisite: the confirmation names the file manager');
t_contains(json_encode($pv), 'network administrator', 'multisite: and the network administrator right');
$r = $lk->apply($t1, null, $pv['token']);
t_ok($r['ok'], 'multisite: the lock-out runs');
t_eq('a:0:{}', $sql('victor', "SELECT option_value FROM wp_2_options WHERE option_name = 'active_plugins'")[0]['option_value'],
     'multisite: deactivated on the sub-site');
t_eq('a:1:{s:19:"akismet/akismet.php";i:1700000000;}', $sql('victor', "SELECT meta_value FROM wp_sitemeta WHERE meta_key = 'active_sitewide_plugins'")[0]['meta_value'],
     'multisite: deactivated network-wide, other network plugins kept');
t_eq('a:0:{}', $sql('victor', "SELECT meta_value FROM wp_sitemeta WHERE meta_key = 'site_admins'")[0]['meta_value'],
     'multisite: removed from the network administrators');
$lo = Database::fetchOne('SELECT id FROM wp_admin_lockouts ORDER BY id DESC LIMIT 1');
$lk->undo((int) $lo['id'], true, true);
$va = $snap('victor');
t_eq($vb, $va, 'multisite: undo with both ticked restores every row exactly');
t_eq(['a:1:{i:0;s:22:"wp-file-manager/fm.php";}', 'a:2:{s:19:"akismet/akismet.php";i:1700000000;s:22:"wp-file-manager/fm.php";i:1700000001;}'],
     [$sql('victor', "SELECT option_value FROM wp_2_options WHERE option_name = 'active_plugins'")[0]['option_value'],
      $sql('victor', "SELECT meta_value FROM wp_sitemeta WHERE meta_key = 'active_sitewide_plugins'")[0]['meta_value']],
     'multisite: including both plugin lists');
t_eq(null, AdminLockout::assocList('a:1:{s:5:"ab";i:1;}'), 'a sitewide list with a wrong length is refused, not guessed');

// ── AC8: no hash, password or session value anywhere in the product ─────────

$secrets = [$MD5, $MD5b, $WP1, $WP2, $WP3, $PH1, 'SAMEHASHSAMEHASH', 'COPYCOPYCOPY', 'dbsecret-'];
$dump = '';
Database::close();
$dump .= (string) file_get_contents(SG_DB);
foreach (glob(SG_DB . '*') as $f) $dump .= (string) @file_get_contents($f);
foreach (glob(SG_ROOT . '/logs/*') ?: [] as $f) $dump .= (string) @file_get_contents($f);
$dump .= (string) @file_get_contents($mailLog);
$dump .= json_encode(AdminWatch::alerts(1000)) . json_encode(AdminWatch::status()) . json_encode(AdminLockout::recent());
foreach ($secrets as $s) t_ok(strpos($dump, $s) === false, 'AC8: "' . substr($s, 0, 12) . '..." is in no product database, log, alert, email or panel data');
t_ok(!preg_match('/s:64:"[0-9a-f]{64}"/', $dump) && strpos($dump, 'token-') === false, 'AC8: no session value is kept');
t_ok(strpos($dump, 'expiration') === false, 'AC8: not even the shape of a session record');

// ── Structural ──────────────────────────────────────────────────────────────

// The weekly scanner told the operator to delete an account whose password
// was a bare MD5. On the intrusion this was written for, that account was the
// site owner's, with its password overwritten.
$chk = t_fn_body((string) file_get_contents($repo . '/backend/lib/WPDatabaseScanner.php'), 'checkAdmins', 'php');
t_ok(stripos($chk, 'then delete it') === false, 'an MD5 administrator is no longer advised "export it, then delete it"');
t_contains($chk, 'do not delete it', 'it is advised to lock, not delete');

// Cron loads every class it uses at the top, not inside a method.
$cron = (string) file_get_contents($repo . '/backend/cron/admin-watch.php');
foreach (['AdminWatch', 'AdminLockout', 'WPDatabaseScanner', 'CMSGuard', 'ProxyRanges', 'PreventReport'] as $c) {
    t_contains($cron, "require_once SG_ROOT . '/backend/lib/$c.php'", "the cron script loads $c, or it fatals silently in cron");
}
// Scheduled every minute on fresh installs AND added on update (register-only).
$inst = (string) file_get_contents($repo . '/install.sh');
t_eq(2, substr_count($inst, 'backend/cron/admin-watch.php >>'), 'install.sh writes the cron line on install and adds it on update');
$span = strpos($inst, 'end INSTALL-ONLY SECTIONS');
t_ok($span !== false && strrpos($inst, "grep -q 'cron/admin-watch") > $span,
     'the update-time addition is outside the install-only span, so update.sh --register-only runs it');
$aw = t_fn_body((string) file_get_contents($repo . '/frontend/js/app.js'), 'loadAdminWatch');
t_contains($aw, 'administrators not checked', 'the panel says "administrators not checked" for a site it could not read');
t_contains($aw, 'last good check', 'with the time of the last good check');
t_contains($aw, 'incomplete', 'and says when a round did not finish');

// Cadence: every 10 minutes, and at once (after a minute) when a round did
// not finish. The 15-minute scheduler could not meet either.
Database::setSetting('admin_watch_round_started', '1000');
Database::setSetting('admin_watch_round_complete', '1');
t_ok(!AdminWatch::due(1000 + 599), 'a finished round is not repeated within 10 minutes');
t_ok(AdminWatch::due(1000 + 600), 'every site is checked again at 10 minutes');
Database::setSetting('admin_watch_round_complete', '0');
t_ok(AdminWatch::due(1000 + 60), 'an unfinished round resumes at the next minute');
Database::setSetting('admin_watch', '0');
t_ok(!AdminWatch::due(1000 + 9999), 'switched off, it does not run');
Database::setSetting('admin_watch', '1');
