<?php
/**
 * SERV-193: a site's index.php served spam, was taken away, and visitors went
 * on getting the spam: ea-nginx, cPanel's nginx, had the page in its cache.
 *
 * Every file taken away now has the account's cache emptied. What may go wrong
 * with that is held here: a clearing for each of 3,000 files, a file taken just
 * after the clearing and never followed by another, a failure nobody hears of,
 * and a server without ea-nginx or with other accounts being touched at all.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';

$root = $ctx['sandbox'] . '/server'; $started = [];
foreach (['/usr/local/cpanel/scripts', '/var/cpanel/users', '/etc/nginx'] as $d) { mkdir($root . $d, 0755, true); }
touch("$root/var/cpanel/users/anna"); touch("$root/var/cpanel/users/bert");
$tool = "$root/usr/local/cpanel/scripts/ea-nginx";
file_put_contents($tool, '#');
NginxCache::$test = ['root' => $root, 'start' => function ($u) use (&$started) { $started[] = $u; }];

t_ok(!NginxCache::note('/home/anna/public_html/index.php') && !$started, 'no ea-nginx on the server: nothing is started');
mkdir("$root/etc/nginx/ea-nginx");
foreach (['/tmp/x.php', '/home/nobody9/x.php', '/home/a;reboot/x.php', '/home/../x.php', '/usr/share/x.php'] as $p) { t_ok(!NginxCache::note($p), "not a file of a cPanel account, nothing is started: $p"); }

for ($i = 0; $i < 3000; $i++) { NginxCache::note("/home/anna/public_html/f$i.php"); }
NginxCache::note('/home2/bert/public_html/index.php');
t_eq(['anna', 'bert'], $started, 'three thousand files of one account start one worker, and another account has its own');

// The tool cannot run here: that is said, with the command for doing it by hand.
$r = NginxCache::clear('anna', 0);
t_eq(false, $r['cleared'], 'a tool that fails is not reported as a cleared cache');
t_ok($r['detail'] !== '', 'and the reason is kept: ' . $r['detail']);
NginxCache::note('/home/anna/public_html/late.php');
t_eq(['anna', 'bert', 'anna'], $started, 'a file taken after the worker began to clear has a worker of its own');
$mark = glob(Database::storagePath('logs') . '/nginx-cache-bert.wait');
touch($mark[0], time() - 120); NginxCache::note('/home/bert/x.php');
t_eq(4, count($started), 'a worker that died does not stop the next one for ever');

if (DIRECTORY_SEPARATOR === '/') {
    file_put_contents($tool, "#!/bin/sh\necho \"\$@\" > '$root/asked'\n"); chmod($tool, 0755);
    t_eq(true, NginxCache::clear('anna', 0)['cleared'], 'a tool that works: cleared');
    t_eq('clear_cache anna', trim((string) file_get_contents("$root/asked")), 'asked as cPanel documents it, for this account only');
}

// ── Where it is asked ────────────────────────────────────────────────────────
$scan = (string) file_get_contents($ctx['repo'] . '/backend/lib/Scanner.php');
t_contains(t_fn_body($scan, 'quarantine', 'php'), 'NginxCache::note($filePath)', 'every quarantine asks, whoever orders it');
t_contains(t_fn_body($scan, 'deleteThreat', 'php'), 'NginxCache::note($path)', 'so does a delete');
$mon = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_eq(2, substr_count($mon, 'nginx_cache_note(path)'), 'the monitor asks when it has to move a file itself');
NginxCache::$test = null;
