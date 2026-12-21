<?php
/**
 * Shared password hash: a cloned site is low, a copied hash is critical (SERV-177).
 *
 * At 23:01 one night prod raised 20 "shared password hash" alerts, 12 of them
 * critical, each advising to lock the accounts. Every one was a staging or
 * client copy of a site: administrator #1 with the same user_registered time
 * on both, the same first post date, a normal salted WordPress hash. A clone
 * carries its password with it. Now that is low, with "change the password
 * on one copy" and no lock. It stays critical when the user rows differ, when
 * a hash is MD5 (written into the database, not by WordPress), or when a hash
 * was seen to change into another site's: the 13 Dec stolen-database-password
 * pattern, where an attacker writes one hash into many sites.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/AdminWatch.php';

$tmp = SG_ROOT . '/wpc';
@mkdir($tmp, 0700, true);
$dbs = []; $owners = [];
$now = 1767000000;
$clock = function () use (&$now) { return $now; };
$connect = function (array $cfg) use (&$dbs) {
    if (!isset($dbs[$cfg['db']])) throw new RuntimeException('Connection refused');
    return $dbs[$cfg['db']];
};
$account = function (string $p) use (&$owners) { return $owners[$p] ?? 'nobody'; };
$watch = function () use (&$connect, $clock, $account) { return new AdminWatch($connect, $clock, $account); };

/** A WordPress install with one administrator (#1) and a first post. */
$site = function (string $name, string $acct, string $login, string $email, string $hash,
                  string $reg = '2021-05-06 07:08:09', ?string $firstPost = '2021-05-06 07:08:09') use ($tmp, &$dbs, &$owners): string {
    $root = "$tmp/$acct/$name";
    @mkdir("$root/wp-content/plugins", 0755, true);
    file_put_contents("$root/wp-config.php", "<?php\ndefine('DB_NAME', '$name');\ndefine('DB_USER', 'u');\n"
        . "define('DB_PASSWORD', 'p-$name');\n\$table_prefix = 'wp_';\n");
    $p = new PDO('sqlite::memory:');
    $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $p->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $p->exec("CREATE TABLE wp_users (ID INTEGER PRIMARY KEY, user_login TEXT, user_pass TEXT, user_email TEXT,
              user_registered TEXT, user_activation_key TEXT DEFAULT '', display_name TEXT DEFAULT '')");
    $p->exec("CREATE TABLE wp_usermeta (umeta_id INTEGER PRIMARY KEY, user_id INTEGER, meta_key TEXT, meta_value TEXT)");
    $p->exec("CREATE TABLE wp_options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT, autoload TEXT DEFAULT 'yes')");
    $p->exec("INSERT INTO wp_options (option_name, option_value) VALUES ('active_plugins', 'a:0:{}')");
    if ($firstPost !== null) {
        $p->exec("CREATE TABLE wp_posts (ID INTEGER PRIMARY KEY, post_date TEXT)");
        $p->prepare("INSERT INTO wp_posts (ID, post_date) VALUES (1, ?)")->execute([$firstPost]);
        $p->exec("INSERT INTO wp_posts (ID, post_date) VALUES (2, '2024-01-01 00:00:00')");
    }
    $p->prepare("INSERT INTO wp_users (ID, user_login, user_pass, user_email, user_registered) VALUES (1,?,?,?,?)")
      ->execute([$login, $hash, $email, $reg]);
    $p->prepare("INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (1, 'wp_capabilities', ?)")
      ->execute(['a:1:{s:13:"administrator";b:1;}']);
    $dbs[$name] = $p; $owners[$root] = $acct;
    return $root;
};
$shared = function (string $root): array {
    return Database::fetchAll("SELECT * FROM wp_admin_alerts WHERE kind = 'shared_hash' AND install_path = ?", [$root]);
};
$H = function (string $c) { return '$wp$2y$10$abcdefghijklmnopqrstuu' . str_repeat($c, 31); };

// ── The prod shape: a client copy in another account, and a staging copy ────
$a1 = $site('shop', 'acct1', 'admin', 'o@shop.example', $H('A'));
$a2 = $site('shopcopy', 'acct2', 'admin', 'o@shop.example', $H('A'));
$watch()->round([$a1, $a2]);
$al = $shared($a1);
t_eq(1, count($al), 'a cloned pair still raises one shared-hash alert: the shared password is real');
t_eq('low', $al[0]['severity'] ?? '', 'THE FALSE ALARM: a clone (same admin row, same registration and first post) is low, not critical');
t_contains($al[0]['advice'] ?? '', 'Change the password on one copy', 'and it says what to do about a clone');
t_ok(stripos($al[0]['advice'] ?? '', 'lock') === false, 'and it carries NO lock advice');
t_eq([], json_decode($al[0]['targets'] ?? 'null', true), 'and no lock targets, so no one-click lock-out');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM wp_admin_alerts WHERE kind = 'shared_hash' AND notified_at IS NOT NULL")['n'],
     'a clone sends no email');

// ── Still critical: the user rows differ ────────────────────────────────────
$b1 = $site('b1', 'acct3', 'admin', 'a@b1.example', $H('B'));
$b2 = $site('b2', 'acct4', 'admin', 'a@b1.example', $H('B'), '2022-01-01 00:00:00');
$watch()->round([$b1, $b2]);
t_eq('critical', $shared($b1)[0]['severity'] ?? '', 'a different registration time is not a clone: critical');
$c1 = $site('c1', 'acct5', 'boss', 'x@c1.example', $H('C'));
$c2 = $site('c2', 'acct6', 'other', 'y@c2.example', $H('C'));
$watch()->round([$c1, $c2]);
t_eq('critical', $shared($c1)[0]['severity'] ?? '', 'different logins and emails sharing a hash: critical');
$d1 = $site('d1', 'acct7', 'admin', 'a@d.example', $H('D'), '2021-05-06 07:08:09', '2021-05-06 07:08:09');
$d2 = $site('d2', 'acct8', 'admin', 'a@d.example', $H('D'), '2021-05-06 07:08:09', '2023-02-02 02:02:02');
$watch()->round([$d1, $d2]);
t_eq('critical', $shared($d1)[0]['severity'] ?? '', 'a different first post date is not a clone: critical');
$e1 = $site('e1', 'acct9', 'admin', 'a@e.example', $H('E'), '2021-05-06 07:08:09', null);
$e2 = $site('e2', 'acct9b', 'admin', 'a@e.example', $H('E'), '2021-05-06 07:08:09', null);
$watch()->round([$e1, $e2]);
t_eq('critical', $shared($e1)[0]['severity'] ?? '', 'no first post to compare: never called a clone');

// ── Still critical: MD5 written into the database ───────────────────────────
$M = md5('the same chosen password');
$m1 = $site('m1', 'acct11', 'admin', 'a@m.example', $M);
$m2 = $site('m2', 'acct12', 'admin', 'a@m.example', $M);
$watch()->round([$m1, $m2]);
t_eq('critical', $shared($m1)[0]['severity'] ?? '', 'the same MD5 on cloned-looking sites is critical: WordPress never writes MD5');

// ── Still critical: a hash changed to match another site (13 Dec) ───────────
$v1 = $site('v1', 'acct13', 'admin', 'a@v.example', $H('V'));
$v2 = $site('v2', 'acct14', 'admin', 'a@v.example', $H('W'));
$watch()->round([$v1, $v2]);
t_eq(0, count($shared($v1)) + count($shared($v2)), 'two clones with their own passwords share nothing');
$now += 600;
$dbs['v2']->prepare('UPDATE wp_users SET user_pass = ? WHERE ID = 1')->execute([$H('V')]);
$watch()->round([$v1, $v2]);
t_eq('critical', $shared($v1)[0]['severity'] ?? '', 'THE ATTACK: a hash seen to change into another site\'s is critical, clone or not');
t_contains($shared($v1)[0]['advice'] ?? '', 'lock the accounts', 'and it still says to lock');

// ── An alert raised before the clone evidence existed is corrected ──────────
$o1 = $site('o1', 'acct15', 'admin', 'a@o.example', $H('O'));
$o2 = $site('o2', 'acct16', 'admin', 'a@o.example', $H('O'));
$watch()->round([$o1, $o2]);
Database::query("UPDATE wp_admin_alerts SET severity = 'critical', targets = '[1]', advice = 'lock the accounts'
                  WHERE kind = 'shared_hash' AND install_path = ?", [$o1]);
$now += 600;
$watch()->round([$o1, $o2]);
$oa = $shared($o1);
t_eq(1, count($oa), 'the open alert from before the upgrade is the one corrected, not joined by a second');
t_eq('low', $oa[0]['severity'] ?? '', 'and an open critical for a clone is lowered to low on the next round');
t_eq('[]', $oa[0]['targets'] ?? '', 'with its lock targets removed');
