<?php
/**
 * A file WordPress cannot do without is never taken away unasked, and the panel
 * says when one is gone.
 *
 * Seen on a test site of 4.40.3. wp-login.php held a password stealer and was
 * quarantined while wordpress.org could not be reached: the sign-in page
 * answered 404 and the panel said "Quarantined". That nobody could sign in was
 * stored with the finding and shown nowhere. And one click on Quarantine took
 * wp-includes/user.php away, without a question, and the whole site with it.
 *
 * Asked of the real API over HTTP, because the refusal has to hold for
 * whatever sends the request and not only for our own buttons.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = str_replace('\\', '/', $ctx['sandbox']);

// ── A small wordpress.org and a few sites ───────────────────────────────────
$O = "$sb/wporg";
$env = ['SG_WPORG_API' => "file://$O/api", 'SG_WPORG_DL' => "file://$O/dl", 'SG_CORE_CACHE' => "$sb/core-cache",
        'SG_CORE_MIN_FREE' => '1', 'SG_PLUGIN_SUMS_CACHE' => "$sb/sums", 'SG_CORE_RELEASES' => "$sb/releases.json"];
foreach ($env as $k => $v) { putenv("$k=$v"); }
$core = ['index.php' => "<?php\n// front\n", 'wp-load.php' => "<?php\n// load\n", 'wp-login.php' => "<?php\n// sign in\n",
         'wp-settings.php' => "<?php\nrequire ABSPATH . WPINC . '/user.php';\n", 'wp-admin/menu.php' => "<?php\n// menu\n",
         'wp-includes/user.php' => "<?php\n// user\n", 'wp-includes/js/x.js' => "// js\n",
         'wp-includes/version.php' => "<?php\n\$wp_version = '6.4.3';\n"];
$list = ['v' => ['6.4.2', '6.4.3'], 's' => [[0, 0], [1, 1], [0, 1]], 'f' => ['wp-includes/old.php' => md5('old') . ':0']];
foreach ($core as $rel => $c) { $list['f'][$rel] = md5($c) . ':' . ($rel === 'wp-includes/version.php' ? 1 : 2); }
file_put_contents("$sb/releases.json", json_encode($list));
foreach (['api/core/checksums/1.0', 'api/core/stable-check/1.0', 'dl/release'] as $d) { @mkdir("$O/$d", 0777, true); }
file_put_contents("$O/api/core/checksums/1.0/6.4.3-en_US.json", json_encode(['checksums' => array_map('md5', $core)]));
file_put_contents("$O/api/core/stable-check/1.0/index.json", json_encode(['6.4.3' => 'latest']));
$z = new ZipArchive(); $z->open("$O/dl/release/wordpress-6.4.3.zip", ZipArchive::CREATE);
foreach ($core as $rel => $c) { $z->addFromString("wordpress/$rel", $c); }
$z->close();

$site = function (string $name) use ($sb, $core): string {
    $r = "$sb/home/acct/$name";
    foreach ($core + ['wp-config.php' => "<?php\n// settings\n"] as $rel => $c) {
        @mkdir(dirname("$r/$rel"), 0777, true);
        file_put_contents("$r/$rel", $c);
    }
    return $r;
};
$find = function (string $path, string $name = 'SG.WP.login_password_stealer', string $bytes = "<?php\n// changed\n"): int {
    if ($bytes !== '') { @mkdir(dirname($path), 0777, true); file_put_contents($path, $bytes); }
    return Database::insert('threats', ['file_path' => $path, 'threat_name' => $name, 'threat_type' => 'backdoor', 'severity' => 'critical',
        'status' => 'active', 'hash' => (string) @hash_file('sha256', $path), 'size' => 1, 'detected_at' => time()]);
};
$status = function (int $id): string { return (string) Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status']; };

// ── The API, served ─────────────────────────────────────────────────────────
$def = '';
foreach (['SG_ROOT' => $sandbox = $ctx['sandbox'], 'QUARANTINE_DIR' => QUARANTINE_DIR, 'SG_INSTALL_MARKER' => SG_INSTALL_MARKER, 'INSTALL_MODE' => 'cpanel'] as $k => $v) {
    $def .= 'define(' . var_export($k, true) . ', ' . var_export($v, true) . ");\n";
}
foreach ($env as $k => $v) { $def .= 'putenv(' . var_export("$k=$v", true) . ");\n"; }
file_put_contents("$sb/router.php", "<?php\n$def\$_SERVER['REMOTE_USER'] = 'root';\nrequire " . var_export($repo . '/backend/api/index.php', true) . ";\n");
$port = 20000 + mt_rand(0, 20000);
$srv  = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$sb/router.php"],
                  [1 => ['file', "$sb/srv.log", 'a'], 2 => ['file', "$sb/srv.log", 'a']], $pipes);
register_shutdown_function(function () use ($srv) { if (is_resource($srv)) { proc_terminate($srv, 9); } });
$api = function (string $method, string $route, $body = null, string $query = '') use ($port): array {
    $h = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'timeout' => 30,
        'header' => "Content-Type: application/json\r\n", 'content' => $body === null ? '' : json_encode($body)]]);
    $out = (array) json_decode((string) @file_get_contents("http://127.0.0.1:$port/?r=" . rawurlencode($route) . $query, false, $h), true);
    clearstatcache();      // the other process may have taken the file away
    return $out;
};
for ($i = 0; $i < 100 && !$api('GET', 'scanner/threats'); $i++) { usleep(100000); }
t_ok(!empty($api('GET', 'scanner/threats')['success']), 'the API answers; without it nothing below was tested');
$row = function (int $id) use ($api): array {
    foreach ($api('GET', 'scanner/threats', null, '&limit=0')['data'] as $t) { if ((int) $t['id'] === $id) { return $t; } }
    return [];
};

// ── B. Not without a confirmation ───────────────────────────────────────────
$W = $site('one');
$effects = ['wp-login.php' => 'Nobody can sign in', 'wp-includes/user.php' => 'No page of this site opens', 'wp-config.php' => 'This site stops working',
            'index.php' => 'Visitors cannot open', 'wp-load.php' => 'No page', 'wp-admin/menu.php' => 'admin area', 'wp-includes/js/x.js' => 'look wrong'];
foreach ($effects as $rel => $effect) {
    $id = $find("$W/$rel");
    foreach ([['POST', "scanner/quarantine/$id", []], ['DELETE', "scanner/delete/$id", null],
              ['POST', 'scanner/bulk', ['ids' => [$id], 'action' => 'quarantine']], ['POST', 'scanner/bulk', ['ids' => [$id], 'action' => 'delete']],
              ['POST', 'scanner/bulk', ['ids' => [$id], 'action' => 'delete', 'confirm_core' => true]],
              ['POST', "scanner/quarantine/$id", ['confirm_core' => [$id + 1000]]]] as [$m, $route, $body]) {
        $r = $api($m, $route, $body);
        t_ok(is_file("$W/$rel"), "$rel is still there after an unconfirmed $m $route");
        t_ok(empty($r['success']) && !empty($r['needs_confirm']), "$m $route asks for a confirmation for $rel");
        t_contains((string) ($r['core'][0]['effect'] ?? ''), $effect, "the question for $rel names what stops working");
    }
    t_eq('active', $status($id), "a refused action leaves the finding on $rel as it was");
}
$id = $find("$W/wp-login.php");
t_ok(!empty($api('POST', "scanner/quarantine/$id", ['confirm_core' => [$id]])['success']) && !is_file("$W/wp-login.php"), 'confirmed, wp-login.php goes to quarantine');
$id2 = $find("$W/wp-includes/user.php");
t_ok(!empty($api('DELETE', "scanner/delete/$id2", null, "&confirm_core=$id2")['success']) && !is_file("$W/wp-includes/user.php"), 'confirmed, a core file can be deleted');
file_put_contents("$W/wp-includes/user.php", $core['wp-includes/user.php']);

// A batch: all or nothing, and only what was named.
$B = $site('batch');
$bad = $find("$B/wp-content/uploads/x.php"); $l = $find("$B/wp-login.php"); $c = $find("$B/wp-config.php");
$r = $api('POST', 'scanner/bulk', ['ids' => [$bad, $l, $c], 'action' => 'quarantine']);
t_eq([$l, $c], array_column($r['core'] ?? [], 'id'), 'a batch names the core file and wp-config.php, and not the upload');
t_ok(is_file("$B/wp-content/uploads/x.php"), 'a refused batch did nothing at all, so the question can still be answered');
$r = $api('POST', 'scanner/bulk', ['ids' => [$bad, $l, $c], 'action' => 'quarantine', 'confirm_core' => [$l]]);
t_ok(!empty($r['needs_confirm']) && is_file("$B/wp-login.php"), 'a confirmation for one file does not cover another');
$r = $api('POST', 'scanner/bulk', ['ids' => [$bad, $l, $c], 'action' => 'quarantine', 'confirm_core' => [$l, $c]]);
t_eq([3, false, false], [$r['ok'] ?? 0, is_file("$B/wp-login.php"), is_file("$B/wp-config.php")], 'with both confirmed the batch runs');
$r = $api('POST', 'scanner/bulk', ['ids' => [$c], 'action' => 'delete']);
t_contains((string) ($r['core'][0]['effect'] ?? ''), 'only copy', 'deleting the kept wp-config.php of a site that has none is asked too');
foreach ([[true], ['x'], [$c + 0.5], [[$c]], [null]] as $not) {
    file_put_contents("$B/wp-login.php", "<?php\n// changed\n");
    Database::query("UPDATE threats SET file_path=?, status='active' WHERE id=1", ["$B/wp-login.php"]);
    $r = $api('POST', 'scanner/quarantine/1', ['confirm_core' => $not]);
    t_ok(!empty($r['needs_confirm']) && is_file("$B/wp-login.php"), json_encode($not) . ' is not the number of a finding and confirms nothing');
}

// More than one request handles. The first 500 were done, the rest silently
// not, and the core files among the rest were never asked about.
$many = [$find("$B/wp-login.php")];
for ($i = 0; $i < 500; $i++) { $many[] = $find("$B/wp-content/uploads/m/$i.php", 'SG.X', "<?php // $i\n"); }
$many[] = $find("$B/wp-load.php");
foreach (['quarantine', 'delete'] as $action) {
    foreach ([[], [$many[0]], [$many[0], end($many)]] as $yes) {
        $r = $api('POST', 'scanner/bulk', ['ids' => $many, 'action' => $action, 'confirm_core' => $yes]);
        t_ok(empty($r['success']) && ($r['ok'] ?? 0) === 0 && empty($r['needs_confirm']), "$action of 502 findings is refused, not done in part");
        t_contains((string) ($r['error'] ?? ''), '502', 'and the answer names how many were selected');
    }
}
t_eq(502, (int) Database::fetchOne("SELECT COUNT(*) AS c FROM threats WHERE status='active' AND id>=? AND id<=?", [$many[0], end($many)])['c'], 'every one of them is still as it was');
t_eq(500, count(glob("$B/wp-content/uploads/m/*.php")), 'and so is every file');
$r = $api('POST', 'scanner/bulk', ['ids' => array_slice($many, 1, 499), 'action' => 'quarantine']);
t_eq([true, 499, 0], [$r['success'] ?? null, $r['ok'] ?? null, $r['failed'] ?? null], '499 are done, all of them');
t_eq(1, count(glob("$B/wp-content/uploads/m/*.php")), 'which the disk confirms');
$r = $api('POST', 'scanner/bulk', ['ids' => [0, -1], 'action' => 'quarantine']);
t_ok(empty($r['success']) && !empty($r['error']), 'a request that did nothing is not called a success');

// Malware is not protected by lying among core files, nor by an old name.
foreach (['wp-content/plugins/a/wp-login.php', 'wp-includes/class-cache-x.php', 'wp-includes/old.php', 'wp-content/wp-config.php',
          'wp-content/upgrade/wp-1/wordpress/wp-login.php'] as $rel) {
    $id = $find("$W/$rel");
    t_ok(!empty($api('POST', "scanner/quarantine/$id", [])['success']), "$rel is not a file the site needs and is quarantined at once");
}

// wp-config.php one level above the site, where WordPress also looks.
$up = "$sb/home/acct2"; @mkdir($up, 0777, true); rename($site('moved'), "$up/www"); rename("$up/www/wp-config.php", "$up/wp-config.php");
$id = $find("$up/wp-config.php");
t_ok(!empty($api('POST', "scanner/quarantine/$id", [])['needs_confirm']), 'wp-config.php one level above the site is protected');
$id = $find("$sb/home/acct3/backup/wp-config.php");
t_ok(!empty($api('POST', "scanner/quarantine/$id", [])['success']), 'a wp-config.php no site reads is an ordinary file');

// ── A. What the list says ───────────────────────────────────────────────────
$S = $site('two');
$id = $find("$S/wp-login.php");
$n = ($row($id)['core'] ?? []) + ['state' => '', 'fix' => null, 'passwords' => null, 'effect' => '', 'how' => ''];
t_eq(['changed', true, true], [$n['state'], $n['fix'], $n['passwords']], 'a changed sign-in page: not the official one, can be put back, passwords are lost');
$api('POST', "scanner/quarantine/$id", ['confirm_core' => [$id]]);
$n = ($row($id)['core'] ?? []) + ['state' => '', 'fix' => null, 'passwords' => null, 'effect' => '', 'how' => ''];
t_eq(['missing', 'Nobody can sign in to this site until the official file is put back.'], [$n['state'], $n['effect']], 'the row of the quarantined login page says it is gone and what that means');
t_contains($n['how'], 'WordPress 6.4.3', 'it says which WordPress the file has to come from');

$r = $api('POST', "scanner/official/$id", []);
t_ok(!empty($r['success']), 'the missing file is put back: ' . json_encode($r));
t_eq($core['wp-login.php'], (string) @file_get_contents("$S/wp-login.php"), 'what was put back is the official file, byte for byte');
t_eq(['official', 'quarantined'], [($row($id)['core']['state'] ?? ''), $status($id)], 'the row says so, and the stealer stays in quarantine');
if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
    chown("$S/wp-includes/version.php", 1234); chgrp("$S/wp-includes/version.php", 1235); unlink("$S/wp-login.php");
    $api('POST', "scanner/official/$id", []);
    t_eq([1234, 1235, 0644], [@fileowner("$S/wp-login.php"), @filegroup("$S/wp-login.php"), @fileperms("$S/wp-login.php") & 0777],
         'a file put back belongs to the customer, not to root');
}

$id = $find("$S/wp-includes/user.php");
t_ok(!empty($api('POST', "scanner/official/$id", [])['success']), 'a changed file is replaced');
t_eq([$core['wp-includes/user.php'], 'resolved'], [file_get_contents("$S/wp-includes/user.php"), $status($id)], 'and its finding is closed');
t_ok((bool) Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND status='quarantined'", ["$S/wp-includes/user.php"]), 'what was there is kept');

$id = $find("$S/wp-config.php");
$n = ($row($id)['core'] ?? []) + ['state' => '', 'fix' => null, 'passwords' => null, 'effect' => '', 'how' => ''];
t_eq([false, false], [$n['fix'], !empty($api('POST', "scanner/official/$id", [])['success'])], 'there is no official wp-config.php and none is offered');
t_contains($n['how'], 'your own copy', 'it says what to do instead');

// wordpress.org out of reach: say so, and how to do it by hand.
$U = $site('three'); $id = $find("$U/wp-login.php"); unlink("$U/wp-login.php");
rename($O, "$O.away"); foreach (glob("$sb/core-cache/*") as $f) { unlink($f); }
t_eq('missing', ($row($id)['core']['state'] ?? ''), 'the list needs no connection');
$r = $api('POST', "scanner/official/$id", []);
t_ok(empty($r['success']) && !is_file("$U/wp-login.php"), 'a file that could not be fetched is not reported as put back');
t_contains((string) ($r['error'] ?? ''), 'By hand: take wp-login.php', 'the failure says how to do it by hand');
rename("$O.away", $O);

// A core file lost with the one that shows it is a site.
$V = $site('four'); unlink("$V/wp-load.php"); $id = $find("$V/wp-login.php");
t_ok(!empty($api('POST', "scanner/quarantine/$id", [])['needs_confirm']), 'a site that has lost wp-load.php is still a site');
t_eq(null, $row($bad)['core'] ?? null, 'an ordinary finding gets no note');

// ── C. The panel ────────────────────────────────────────────────────────────
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
foreach (['coreNote', 'askCoreFiles'] as $fn) {
    $f = t_fn_body($js, $fn);
    t_ok($f !== '' && !preg_match('/\$\{\s*[cft]\.|\+\s*[cft]\.(?:file|rel|what|effect|how)\b/', $f), "$fn() escapes every text of the server: a file name can hold HTML");
}
t_contains(t_fn_body($js, 'loadThreats'), 'coreNote(t, true)', 'the findings table shows the note');
t_contains(t_fn_body($js, 'bulkThreatAction'), 'needs_confirm', 'the bulk buttons ask too');
t_contains(t_fn_body($js, 'actOnThreat'), 'needs_confirm', 'and the buttons of one row');
t_contains((string) file_get_contents($repo . '/frontend/index.html'), 'id="uid-alt"', 'the dialog has its third button');
