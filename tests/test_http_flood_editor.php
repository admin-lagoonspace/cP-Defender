<?php
/**
 * 21 Dec 2026: the HTTP flood guard firewalled a customer who was editing
 * their own WordPress site. 628 requests in five minutes on one site, almost
 * all 200 or 304 and under /wp-admin/, against a limit of 600 that counted
 * every image and every 304. One page of the editor is a hundred requests.
 *
 * The same guard blocked the server's OWN address on 20 and 21 Dec: it asked
 * `ip` for it, `ip` is in /usr/sbin, and cron's PATH is /usr/bin:/bin.
 *
 * And from SERV-185 on it reads nginx's and Apache's log of a site, where one
 * proxied request is a line in each: half the limit for those sites.
 *
 * Excusing /wp-admin/ by path would hand every attacker the same excuse, so
 * the proof is the server's answer: a 200 from a screen that sends everybody
 * else to the login page. The attackers below ask for the same paths.
 */
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';
require_once dirname(__DIR__) . '/backend/lib/HttpFlood.php';
require_once dirname(__DIR__) . '/backend/lib/Firewall.php';

$box = str_replace('\\', '/', sys_get_temp_dir()) . '/sg-hfed-' . getmypid() . '-' . bin2hex(random_bytes(3));
$apache = "$box/usr/local/apache/domlogs"; $nginx = "$box/var/log/nginx/domains";
@mkdir("$apache/acct", 0755, true); @mkdir($nginx, 0755, true); @mkdir("$box/self", 0755, true);
register_shutdown_function(function () use ($box) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($box, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
    @rmdir($box);
});
SiteLogs::$dirs = [$apache, $nginx];
$self = function (string $mainip) use ($box) {
    file_put_contents("$box/self/mainip", $mainip);
    putenv("SG_SELF_IP_FILES=fib=$box/self/none,inet6=$box/self/none,ips=$box/self/none,cpnat=$box/self/none,mainip=$box/self/mainip");
};
$self('203.0.113.24');
Database::setSetting('bf_whitelist', ''); Database::setSetting('hf_admin_ips', '');

$l = function (string $ip, string $m, string $path, int $st, int $ago = 60): string {
    return $ip . ' - - [' . gmdate('d/M/Y:H:i:s', time() - $ago) . " +0000] \"$m $path HTTP/2.0\" $st 512 \"-\" \"Mozilla/5.0\"\n";
};
$rep = function (int $n, callable $f): string { $o = ''; for ($i = 0; $i < $n; $i++) { $o .= $f($i); } return $o; };
// The shape of the session that was blocked: a few screens, then thumbnails,
// scripts, 304s and admin-ajax.
$editor = function (string $ip, int $scale = 1) use ($l, $rep): string {
    return $l($ip, 'GET', '/wp-admin/edit.php?post_type=page', 200, 250)
         . $l($ip, 'GET', '/wp-admin/post.php?post=12&action=elementor', 200, 240)
         . $l($ip, 'GET', '/wp-admin/upload.php', 200, 230)
         . $rep(170 * $scale, function ($i) use ($l, $ip) { return $l($ip, 'POST', '/wp-admin/admin-ajax.php', 200, 200); })
         . $rep(60 * $scale, function ($i) use ($l, $ip) { return $l($ip, 'GET', "/wp-json/wp/v2/media?page=$i", 200, 150); })
         . $rep(5 * $scale, function ($i) use ($l, $ip) { return $l($ip, 'POST', '/wp-admin/post.php', 302, 140); })
         . $rep(210 * $scale, function ($i) use ($l, $ip) { return $l($ip, 'GET', "/wp-content/uploads/2026/12/p$i-150x150.jpg", 200, 100); })
         . $rep(180 * $scale, function ($i) use ($l, $ip) { return $l($ip, 'GET', "/wp-includes/js/f$i.js?ver=6.9", 304, 90); });
};
$run = function (array $files) use ($box, $apache, $nginx): array {
    foreach ([$apache, "$apache/acct", $nginx] as $d) { foreach (glob("$d/*") ?: [] as $f) { if (is_file($f)) { unlink($f); } } }
    Database::setSetting('hf_signed_in', '');
    foreach ($files as $f => $txt) { file_put_contents($f, $txt); }
    clearstatcache();
    return array_column(HttpFlood::analyse()['findings'], 'kind', 'ip');
};
$E = '198.51.100.7'; $A = '198.51.100.66';

// ── The customer ────────────────────────────────────────────────────────────
t_eq(3000, HttpFlood::rateThreshold(), 'volume alone needs 3000 requests in the window by default');
foreach (['Apache' => $apache, 'nginx' => $nginx] as $name => $d) {
    foreach (['600' => 1, '3000' => 14] as $limit => $scale) {
        Database::setSetting('hf_rate_threshold', (string) $limit);
        $r = $run(["$d/shop.example-ssl_log" => $editor($E, $scale)]);
        t_ok(!isset($r[$E]), "$name log, limit $limit: AN EDITOR AT WORK (" . (3 + 625 * $scale) . ' requests) IS NOT FIREWALLED off their own site');
    }
}
Database::setSetting('hf_rate_threshold', '600');
$half = $rep(400, function ($i) use ($l, $A) { return $l($A, 'GET', "/page-$i/", 200); });
$r = $run(["$apache/shop.example-ssl_log" => $half, "$nginx/shop.example-ssl_log" => $half]);
t_ok(!isset($r[$A]), 'one request logged by nginx AND Apache is one request: 400 is not 800');
file_put_contents("$apache/b.example", $half);
if (@link("$apache/b.example", "$apache/acct/b.example")) {
    clearstatcache();
    t_eq(1, count(array_filter(array_keys(SiteLogs::all()), function ($p) { return basename($p) === 'b.example'; })),
         'cPanel hard-links a domain log into the account folder: one log, read once');
}

// ── Attackers asking for the same things ────────────────────────────────────
Database::setSetting('hf_rate_threshold', '3000');
$flood = function (string $m, string $path, int $st, int $n = 3200) use ($l, $rep, $A): string {
    return $rep($n, function ($i) use ($l, $A, $m, $path, $st) { return $l($A, $m, $path, $st); });
};
foreach (['Apache' => $apache, 'nginx' => $nginx] as $name => $d) {
    $r = $run(["$d/shop.example-ssl_log" => $editor($E) . $flood('GET', '/?s=x', 200)]);
    t_eq('rate', $r[$A] ?? '', "$name log: a real flood is still blocked");
    t_ok(!isset($r[$E]), "$name log: and the editor on the same site is not");
}
foreach ([
    ['GET', '/wp-admin/', 302, 'wp-admin without a session is a 302 and proves nothing'],
    ['GET', '/wp-admin/post.php?post=1&action=elementor', 302, 'nor does the Elementor editor address'],
    ['POST', '/wp-admin/admin-ajax.php', 200, 'admin-ajax.php answers 200 to anyone'],
    ['GET', '/wp-admin/load-scripts.php?load=jquery', 200, 'so does load-scripts.php'],
    ['GET', '/wp-admin/install.php', 200, 'and install.php'],
    ['GET', '/?x=/wp-admin/index.php', 200, 'a wp-admin address in the query string is not one'],
    ['GET', '/index.php/x.css', 200, 'PHP with a .css ending is not a static file'],
    ['GET', '/?x=a.css', 200, 'nor is a query string that ends in .css'],
] as [$m, $path, $st, $why]) {
    $r = $run(["$nginx/shop.example-ssl_log" => $flood($m, $path, $st)]);
    t_eq('rate', $r[$A] ?? '', "BLOCKED: $m $path $st: $why");
}
$in = $l($A, 'GET', '/wp-admin/profile.php', 200);
$r = $run(["$nginx/one.example-ssl_log" => $in, "$nginx/two.example-ssl_log" => $flood('GET', '/?s=x', 200)]);
t_eq('rate', $r[$A] ?? '', 'an account on one site does not excuse a flood of another');
$r = $run(["$nginx/shop.example-ssl_log" => $in . $flood('GET', '/?s=x', 200, 9200)]);
t_eq('rate', $r[$A] ?? '', 'nor any amount on its own site: past 9000 a session is blocked too');
$r = $run(["$nginx/shop.example-ssl_log" => $flood('GET', '/feed/', 304, 9200)]);
t_eq('rate', $r[$A] ?? '', '304s from PHP do not count as volume, but the ceiling still applies');
$r = $run(["$nginx/shop.example-ssl_log" => $in . $flood('GET', '/.env', 404, 120)]);
t_eq('scanner', $r[$A] ?? '', 'the not-found rule is unchanged, signed in or not');
$r = $run(["$nginx/shop.example-ssl_log" => $flood('GET', '/wp-content/uploads/a.jpg', 200)]);
t_ok(!isset($r[$A]), 'static files are not volume');

// ── A session outlives the lines read ───────────────────────────────────────
$fired = [];
$run(["$nginx/shop.example-ssl_log" => $l($E, 'GET', '/wp-admin/post.php?post=1&action=elementor', 200, 3600)]);
HttpFlood::enforce();
file_put_contents("$nginx/shop.example-ssl_log", $rep(3200, function ($i) use ($l, $E) { return $l($E, 'POST', '/wp-admin/admin-ajax.php', 200); }));
clearstatcache();
t_eq([], HttpFlood::analyse()['findings'], 'an editor open for an hour sends only admin-ajax.php: the earlier page load is remembered');
Database::setSetting('hf_signed_in', (string) json_encode(["$E|shop.example" => time() - 9 * 3600]));
t_eq(1, count(HttpFlood::analyse()['findings']), 'for eight hours, not for ever');

// ── This server's own address ───────────────────────────────────────────────
t_ok(in_array('203.0.113.24', HttpFlood::serverIPs(), true), 'own addresses come from files, not from a command cron cannot find');
t_ok(strpos(t_fn_body(t_code(dirname(__DIR__) . '/backend/lib/HttpFlood.php'), 'serverIPs', 'php'), 'exec') === false,
     'no command is run for them: `ip` is not in cron\'s PATH and its absence said nothing');
$own = $rep(3200, function ($i) use ($l) { return $l('203.0.113.24', 'GET', '/?s=x', 200); });
$r = $run(["$nginx/shop.example-ssl_log" => $own]);
t_ok(!isset($r['203.0.113.24']), 'THE SERVER DOES NOT BLOCK ITSELF');
$b = (new Firewall())->blockIP('203.0.113.24', 'test', false, 300, false, 'http_flood');
t_ok(empty($b['success']) && !empty($b['own']), 'and the firewall refuses it for every other detector too');

$self('');
$run(["$nginx/shop.example-ssl_log" => $flood('GET', '/?s=x', 200)]);
$e = HttpFlood::enforce();
t_eq(0, $e['blocked'], 'FAIL SAFE: own addresses unreadable, nothing is blocked');
t_contains($e['failed'][0]['error'] ?? '', 'own addresses', 'and the reason is reported, not swallowed');

// ── The stored old default ──────────────────────────────────────────────────
$src = t_code(dirname(__DIR__) . '/backend/lib/Database.php');
t_contains($src, "SET value = '3000' WHERE key = 'hf_rate_threshold' AND value = '600'",
           'a stored 600 is the old default the panel saved, and moves once; any other number is the operator\'s');
