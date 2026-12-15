<?php
/**
 * SERV-68. A 2.7 KB file in a web root, with a random name, that a scan and
 * the monitor both passed over: it has no request input, so every shell rule
 * said no, and it never loads WordPress, so admin_creator said no. Each visit
 * read wp-config.php and put two new administrators in the database.
 *
 * Half of this list is the genuine tools that do most of the same things. They
 * have to stay where they are: somebody is using them, mid-migration.
 *
 * Built at run time, never stored. The fixtures open no real server and the
 * statements go nowhere.
 */
$read = <<<'P'
  $c = file_get_contents($f);
  preg_match("/DB_NAME'\s*,\s*'([^']+)/", $c, $n);
  preg_match("/DB_PASSWORD'\s*,\s*'([^']*)/", $c, $w);
  preg_match('/\$table_prefix\s*=\s*\'([^\']+)/', $c, $p);
  $p = $p[1];
  $db = new mysqli('db.invalid', 'u', $w[1], $n[1]);
P;
$ins = <<<'P'
  $l = $db->real_escape_string($login);
  $h = password_hash($pass, PASSWORD_BCRYPT);
  $db->query("INSERT INTO `{$p}users` (`user_login`, `user_pass`, `user_email`) VALUES ('$l', '$h', '$l@x.invalid')");
  $id = $db->insert_id;
  $db->query("INSERT INTO `{$p}usermeta` (user_id, meta_key, meta_value) VALUES ($id, '{$p}capabilities', 'a:1:{s:13:\"administrator\";b:1;}'), ($id, '{$p}user_level', '10')");
P;
$hunt  = "foreach (array_merge(glob(__DIR__ . '/wp-config.php'), glob(__DIR__ . '/*/wp-config.php')) as \$f) {\n";
$names = "\$first = ['anna','mark','lucy']; \$last = ['stone','field','marsh'];\n";
$made  = "  for (\$i = 0; \$i < 2; \$i++) {\n  \$login = \$first[array_rand(\$first)] . '_' . \$last[array_rand(\$last)] . mt_rand(1000, 9999);\n"
       . "  \$pass = bin2hex(random_bytes(6));\n";
$o = "<?php\n// INERT TEST FIXTURE\n";
$A = 'sql_admin_creator'; $V = 'sql_admin_creator_review';
$fixed = "  \$login = 'recovery_admin'; \$pass = bin2hex(random_bytes(8));\n";

$once  = "\$db = new mysqli('db.invalid', 'u7', 'inert', 'd7');\n\$db->query(\"DELETE FROM wpx_users WHERE user_login = 'zq_sys'\");\n"
       . "\$db->query(\"INSERT INTO wpx_users (user_login, user_pass, user_email) VALUES ('zq_sys', '\" . md5('x') . \"', 'a@x.invalid')\");\n\$id = \$db->insert_id;\n"
       . "\$db->query(\"INSERT INTO wpx_usermeta (user_id, meta_key, meta_value) VALUES (\$id, 'wpx_capabilities', 'a:1:{s:13:\\\"administrator\\\";b:1;}')\");\n";

return [
    ['the planted admin creator', 'qhzkwe47.php', "$o$names$hunt$read$made$ins  }\n}\n", 'moved', $A],
    ['one that deletes itself afterwards', 'pmvtra90.php', "$o$names$hunt$read$made$ins  }\n}\n@unlink(__FILE__);\n", 'moved', 'self_deleting_script'],
    ['one with the names built in a function', 'old/xkwqpa13.php',
     $o . "function mk() { \$a = ['ann','bob']; \$b = ['lee','ray']; shuffle(\$a); return \$a[0] . '_' . \$b[rand(0, 1)] . rand(1000, 9999); }\n"
        . "function add(\$db, \$p, \$login, \$pass) {\n$ins}\n$hunt$read  add(\$db, \$p, mk(), 'x');\n}\n", 'moved', $A],
    ['one using a prepared statement and PDO names', 'zzqhwk22.php',
     $o . $names . "foreach (scandir('.') as \$d) { \$f = \"\$d/wp-config.php\"; if (!is_file(\$f)) continue;\n$read\n"
        . "  \$u = \$first[rand(0, 2)] . rand(1000, 9999);\n"
        . "  \$s = \$db->prepare(\"INSERT INTO {\$p}users (user_pass, user_login) VALUES (?, ?)\");\n  \$s->bind_param('ss', \$h, \$u); \$s->execute();\n"
        . "  \$db->query(\"INSERT INTO {\$p}usermeta VALUES (1, '\" . \$p . \"capabilities', '\" . serialize(['administrator' => true]) . \"')\");\n}\n", 'moved', $A],
    ['one that keeps each user in an array', 'bnvwqa31.php',
     $o . $names . $hunt . $read . "  \$u = ['login' => \$first[rand(0, 2)] . rand(1000, 9999), 'pass' => 'x'];\n  \$login = \$u['login']; \$pass = \$u['pass'];\n$ins}\n", 'moved', $A],

    ['one whose INSERT names no columns', 'wqzbna77.php',
     $o . $names . $hunt . $read . "  \$l = \$first[rand(0, 2)] . rand(1000, 9999);\n  \$db->query('INSERT INTO ' . \$db->real_escape_string(\$p) . \"users VALUES (NULL, '\$l', '\" . md5('x') . \"', '', '', '', NOW(), '', 0, '')\");\n"
        . "  \$db->query(\"INSERT INTO \" . \$p . \"usermeta VALUES (NULL, 1, '\" . \$p . 'capabilities' . \"', 'administrator')\");\n}\n", 'moved', $A],

    // SERV-82: 32 of these on 11 sites, each different. Nothing is read from wp-config.php.
    ['the one-time creator with the password written in', '.wp-tmp-4821.php', "$o$once@unlink(__FILE__);\n", 'moved', 'one_time_admin_creator'],
    ['the same with PDO and an ordinary name', 'old/x7.php',
     str_replace(["new mysqli('db.invalid', 'u7', 'inert', 'd7')", 'real_escape_string'], ["new PDO('mysql:host=db.invalid;dbname=d7', 'u7', 'inert')", 'quote'], $o . $once) . "unlink(__FILE__);\n", 'moved', 'one_time_admin_creator'],
    ['a recovery script that reads wp-config.php and removes itself', 'recover-once.php', "$o\$f = __DIR__ . '/wp-config.php';\n$read$fixed{$ins}unlink(__FILE__);\n", 'moved', 'self_deleting_script'],

    // ── Genuine tools ───────────────────────────────────────────────────────
    ['an admin-recovery script with the login written in', 'recover.php',
     "$o\$f = __DIR__ . '/wp-config.php';\n$read$fixed$ins", 'left', $V],
    ['the same, looking for wp-config.php and making the password up', 'recover-all.php', "$o$hunt$read$fixed$ins}\n", 'left', $V],
    ['the same with login and password in one array', 'recover-map.php',
     "$o$hunt$read  \$u = ['login' => 'recovery_admin', 'pass' => bin2hex(random_bytes(8))];\n  \$login = \$u['login']; \$pass = \$u['pass'];\n$ins}\n", 'left', $V],
    ['the same with the password made up by key', 'recover-key.php',
     "$o$hunt$read  \$u['login'] = 'recovery_admin'; \$u['pass'] = bin2hex(random_bytes(8));\n  \$login = \$u['login']; \$pass = \$u['pass'];\n$ins}\n", 'left', $V],
    ['an import of users from a file, with new passwords', 'import.php',
     "$o$hunt$read  foreach (json_decode(file_get_contents('users.json'), true) as \$r) {\n  \$r['pass'] = bin2hex(random_bytes(8)); \$login = \$r['login']; \$pass = \$r['pass'];\n$ins  }\n}\n", 'left', $V],
    ['the planted code, defined and never called', 'lib/temp-admin.php', "$o function zq_go() {\n$names$hunt$read$made$ins  }\n}\n}\n", 'left', $V],
    ['a recovery form', 'reset-admin.php',
     "$o if (empty(\$_POST['login'])) { echo '<form method=post>'; exit; }\n$hunt$read  \$login = \$_POST['login']; \$pass = \$_POST['pass'];\n$ins}\n", 'left', $V],
    ['a command-line recovery tool with a generated login', 'bin/mkadmin.php',
     "$o if (PHP_SAPI !== 'cli') { exit(1); }\n$names$hunt$read$made$ins  }\n}\n", 'left', $V],
    ['a migration that copies the users table across', 'migrate.php',
     "$o$hunt$read  \$tmp = '/tmp/mig' . mt_rand();\n  foreach (\$db->query(\"SELECT * FROM old_users\") as \$r) {\n    \$login = \$r['user_login']; \$pass = 'x';\n$ins  }\n}\n", 'left', $V],
    ['a backup that reads wp-config.php and writes INSERT lines', 'backup.php',
     "$o$hunt$read  foreach (['users', 'usermeta'] as \$t) { foreach (\$db->query(\"SELECT * FROM \$p\$t\") as \$r) { fwrite(\$o, \"INSERT INTO \$p\$t VALUES (\" . implode(',', \$r) . \");\"); } }\n}\n", 'clean', ''],
    ['a clone script that only rewrites the prefix', 'clone.php',
     "$o$hunt$read  \$n = 'wp' . mt_rand(10, 99) . '_';\n  \$db->query(\"UPDATE {\$n}usermeta SET meta_key = REPLACE(meta_key, '\$p', '\$n') WHERE meta_key LIKE '%capabilities'\");\n}\n", 'clean', ''],
    ['a WordPress script that seeds an administrator through core', 'seed.php',
     "$o require __DIR__ . '/wp-load.php';\n\$login = 'demo' . mt_rand();\n\$x = 'wp-config.php usermeta capabilities administrator DB_NAME';\n\$wpdb->query(\"INSERT INTO {\$wpdb->users} (user_login) VALUES ('\$login')\");\n", 'clean', ''],
    ['the planted code inside a plugin folder', 'wp-content/plugins/zq/inc/t.php', "$o$names$hunt$read$made$ins  echo 'zq';\n  }\n}\n", 'left', $V],
    ['a recovery script inside a plugin folder', 'wp-content/plugins/zq/inc/r.php', "$o$hunt$read$fixed$ins}\n", 'clean', ''],
];
