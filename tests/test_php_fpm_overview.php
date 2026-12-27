<?php
/**
 * SERV-140 part 2: each PHP-FPM pool tied to its sites, judged with the same
 * advice as a cPanel server, and shown in the panel.
 *
 * Part 1 found pools and could change one safely, but a pool was a name and a
 * user: the operator could not tell which sites a change would reach. On a
 * plain server a site names its pool only by the socket or port in its Apache
 * SetHandler / nginx fastcgi_pass, which the site inventory (SERV-137) records.
 * A pool run as www-data serves every site pointed at it, and a site with no
 * handler is on mod_php or a server-wide handler: both must be said, not
 * guessed. Values a pool does not set come from php.ini, else PHP's default,
 * and the panel says which.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/PhpFpmPools.php';
require_once $repo . '/backend/lib/PHPHardening.php';
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/fpmov';
putenv('SG_SYS_ROOT=' . $sb);
$w = function (string $rel, string $c) use ($sb): string { @mkdir(dirname("$sb/$rel"), 0755, true); file_put_contents("$sb/$rel", $c); return "$sb/$rel"; };

$w('etc/php/8.2/fpm/pool.d/www.conf', "[www]\nuser = www-data\nlisten = /run/php/php8.2-fpm.sock\n");
$w('etc/php/8.2/fpm/pool.d/alice.conf', "[alice]\nuser = alice\nlisten = /run/php/alice.sock\nphp_admin_flag[expose_php] = off\n");
$w('etc/php/8.2/fpm/php.ini', "[PHP]\nallow_url_fopen = Off\ndisplay_errors = Off ; production\n");
$w('etc/opt/remi/php74/php-fpm.d/bob.conf', "[bob]\nuser = bob\nlisten = 127.0.0.1:9074\n");

// -- which handler is which pool --
t_ok(PhpFpmPools::handlerMatches('"proxy:unix:/run/php/alice.sock|fcgi://localhost"', '/run/php/alice.sock'), 'Apache SetHandler proxy:unix names the pool by socket');
t_ok(PhpFpmPools::handlerMatches('unix:/run/php/alice.sock', '/run/php/alice.sock'), 'nginx fastcgi_pass unix: too');
t_ok(!PhpFpmPools::handlerMatches('unix:/run/php/alice.sock.old', '/run/php/alice.sock'), 'a longer socket name is another pool');
t_ok(PhpFpmPools::handlerMatches('^/(.*\.php)$ fcgi://127.0.0.1:9074/var/www/bob/$1', '127.0.0.1:9074'), 'ProxyPassMatch to a TCP pool');
t_ok(PhpFpmPools::handlerMatches('localhost:9074', '127.0.0.1:9074'), 'localhost and 127.0.0.1 are the same pool');
t_ok(PhpFpmPools::handlerMatches('127.0.0.1:9000', '9000'), 'listen = 9000 (every address) is reached on 127.0.0.1');
t_ok(!PhpFpmPools::handlerMatches('127.0.0.1:90740', '127.0.0.1:9074'), 'port 90740 is not 9074');

$sites = [
    ['domain' => 'alice.test', 'owner' => 'alice', 'docroot' => '/var/www/alice', 'php' => 'proxy:unix:/run/php/alice.sock|fcgi://localhost'],
    ['domain' => 'blog.alice.test', 'owner' => 'alice', 'docroot' => '/var/www/blog', 'php' => null],
    ['domain' => 'bob.test', 'owner' => 'bob', 'docroot' => '/var/www/bob', 'php' => '127.0.0.1:9074'],
    ['domain' => 'carol.test', 'owner' => 'carol', 'docroot' => '/var/www/carol', 'php' => 'unix:/run/php/php8.2-fpm.sock'],
    ['domain' => 'dave.test', 'owner' => 'dave', 'docroot' => '/var/www/dave', 'php' => 'unix:/run/php/php8.2-fpm.sock'],
    ['domain' => 'old.test', 'owner' => 'erin', 'docroot' => '/var/www/old', 'php' => null],
    ['domain' => 'gone.test', 'owner' => 'fay', 'docroot' => '/var/www/gone', 'php' => 'unix:/run/php/php7.0-fpm.sock'],
];
$o = PhpFpmPools::overview($sites);
$by = [];
foreach ($o['pools'] as $p) { $by[$p['pool']] = $p; }
t_ok($o['applies'], 'on a server without cPanel the pools page applies');
t_eq(['alice.test', 'blog.alice.test'], array_column($by['alice']['sites'], 'domain'),
     'alice\'s pool serves the site that names its socket, and her site that names no handler');
t_contains($by['alice']['sites'][1]['how'], 'owner', 'and the second is marked as matched by owner, not by handler');
t_eq(['bob.test'], array_column($by['bob']['sites'], 'domain'), 'a TCP pool is tied to its site by port');
t_eq('shared: applies to 2 users', $by['www']['label'], 'the www-data pool says it is shared and by how many users');
t_eq(['carol', 'dave'], $by['www']['users'], 'and names them');
$un = array_column($o['unmapped'], 'why', 'domain');
t_contains($un['old.test'] ?? '', 'mod_php', 'a site with no handler and no own pool is listed as mod_php or server-wide, not dropped');
t_contains($un['gone.test'] ?? '', 'matches no pool', 'a site pointing at a pool that does not exist is listed too');
t_eq(2, count($o['unmapped']), 'and only those two');

// -- values and their source --
t_eq(['value' => 'off', 'source' => 'pool (php_admin_flag)'], $by['alice']['settings']['expose_php'], 'the pool\'s own line wins');
t_eq(['value' => 'Off', 'source' => 'php.ini'], $by['alice']['settings']['allow_url_fopen'], 'else that version\'s php.ini');
t_eq('Off', $by['www']['settings']['display_errors']['value'], 'a php.ini value with a comment after it is read without the comment');
t_eq(['value' => '1', 'source' => 'PHP default'], $by['bob']['settings']['allow_url_fopen'], 'remi with no php.ini: PHP\'s default, said so');
t_ok(!$by['bob']['ini_read'], 'and the panel is told php.ini was not read');

// -- the same advice as cPanel --
$ph = new PHPHardening();
$flat = array_map(function ($e) { return $e['value']; }, $by['bob']['settings']);
t_eq($ph->recommendationsFor($flat, false), $by['bob']['recommendations'], 'a pool gets PHPHardening\'s own advice for its values');
$recKeys = array_column($by['alice']['recommendations'], 'setting');
t_ok(!in_array('expose_php', $recKeys, true) && !in_array('allow_url_fopen', $recKeys, true), 'what the pool or php.ini fixed is not advised again');
t_ok(in_array('disable_functions', array_column($by['bob']['recommendations'], 'setting'), true), 'and what nothing set is');
t_ok(count((new PHPHardening())->getRecommendations()) >= 0, 'the cPanel server-wide advice still runs after the refactor');

// -- no inventory in this build: said, not guessed --
if (!is_file($repo . '/backend/lib/SiteInventory.php')) {   // SERV-137 not merged into this build
    $o2 = PhpFpmPools::overview();
    t_contains($o2['inventory'], 'not in this build', 'without the site inventory the panel says pools are shown by user only');
    t_eq([], $by2 = array_merge(...array_map(function ($p) { return $p['sites']; }, $o2['pools'])), 'and no site is invented');
}

// -- cPanel: nothing new --
@mkdir("$sb/usr/local/cpanel", 0755, true);
t_ok(!PhpFpmPools::overview([])['applies'], 'on cPanel the pools card does not apply: accounts are handled as before');

// -- wired: API and panel --
$api = (string) file_get_contents($repo . '/backend/api/index.php');
foreach (['fpm-pools', 'fpm-apply', 'fpm-revert'] as $a) { t_contains($api, "case '$a':", "the API answers phphard/$a"); }
$rb = t_fn_body($api, 'routePHPHard', 'php');
$seg = function (string $from, string $to) use ($rb) { $a = strpos($rb, $from); $b = strpos($rb, $to, (int) $a); return $a === false || $b === false ? '' : substr($rb, $a, $b - $a); };
$ap = $seg("case 'fpm-apply':", "case 'fpm-revert':");
t_ok(strpos($ap, "requireRole('admin'") !== false && strpos($ap, "requireRole('admin'") < strpos($ap, 'PhpFpmPools::apply('), 'changing a pool needs an admin, checked before anything is written');
$rv = $seg("case 'fpm-revert':", "case 'apply-account':");
t_ok(strpos($rv, "requireRole('admin'") !== false && strpos($rv, "requireRole('admin'") < strpos($rv, 'PhpFpmPools::revert('), 'and so does undoing one');
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
t_contains($js, 'loadFpmPools();', 'the PHP page loads the pools card');
t_contains(t_fn_body($js, 'fpmApply'), 'confirm(', 'a shared pool asks before a change');
putenv('SG_SYS_ROOT');
