<?php
/**
 * Not-malware verdicts can be undone in bulk.
 *
 * 17 Dec 2026: the operator had marked 143 findings not malware in one go and
 * then had to ask for them to be undone. The panel offered Undo one row at a
 * time, so the 143 were withdrawn by hand. Now the verdict list has a tick per
 * row, "tick all" and "Undo selected" (verdicts/revoke-many, at most 500),
 * reporting each verdict it could not withdraw.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';

$sb = sys_get_temp_dir() . '/sg-vbulk-' . getmypid() . '-' . mt_rand(1000, 9999);
@mkdir($sb, 0700, true);
register_shutdown_function(function () use ($sb) { foreach (glob("$sb/*") ?: [] as $f) { @unlink($f); } @rmdir($sb); });

$vids = [];
for ($i = 1; $i <= 4; $i++) {
    $p = "$sb/f$i.php";
    file_put_contents($p, t_inert_payload("bulk undo stand-in $i"));
    $tid = Database::insert('threats', ['file_path' => $p, 'threat_name' => 'SG.RT.x', 'threat_type' => 'realtime_detection',
                                        'severity' => 'high', 'status' => 'active']);
    t_ok(!empty(Verdicts::clearThreat((int) $tid, 'bulk', 'operator1')['success']), "finding $i marked not malware");
    $vids[$p] = (int) Database::fetchOne('SELECT id FROM file_verdicts WHERE file_path = ?', [$p])['id'];
}
$take = array_slice(array_values($vids), 0, 3);
$r = Verdicts::revokeMany(array_merge($take, [999999, 'x', $take[0]]));
t_eq(3, $r['ok'], 'the three ticked verdicts are withdrawn in one call, each once (a repeated id is not counted twice)');
t_eq(1, $r['failed'], 'one that does not exist is reported as failed, by id');
t_eq(1, (int) Database::fetchOne('SELECT COUNT(*) AS n FROM file_verdicts')['n'], 'the one not ticked is still in force');
t_eq("$sb/f4.php", (string) Database::fetchOne('SELECT file_path FROM file_verdicts')['file_path'], 'and it is the right one');
t_eq(500, Verdicts::REVOKE_MAX, 'bounded: at most 500 per call, as clear-many');

// The panel: a tick per row, tick-all, and the button calls the bulk route.
$root = dirname(__DIR__);
$html = (string) file_get_contents("$root/frontend/index.html");
$js   = (string) file_get_contents("$root/frontend/js/app.js");
$api  = (string) file_get_contents("$root/frontend/js/api.js");
t_ok(strpos($html, 'onclick="revokeSelectedVerdicts()"') !== false && strpos($html, 'id="verdict-all" onchange="toggleAllVerdicts(this)"') !== false,
     'the verdict card has "Undo selected" and a tick-all box');
$body = t_fn_body($js, 'revokeSelectedVerdicts');
t_ok(strpos($body, 'API.verdictRevokeMany(ids)') !== false && strpos($body, 'uiConfirm(') !== false,
     'Undo selected asks once, then withdraws every ticked verdict in one request');
t_ok(strpos(t_fn_body($js, 'loadVerdicts'), 'class="verdict-check" data-id="${id}"') !== false, 'every row has a tick carrying its verdict id');
t_ok(strpos($api, "req('POST', 'verdicts/revoke-many', { ids: ids })") !== false, 'the client calls verdicts/revoke-many');
$idx = (string) file_get_contents("$root/backend/api/index.php");
t_ok(preg_match("/case 'revoke-many':.{0,300}Auth::requireRole\\('admin'/s", $idx) === 1, 'the route is for admins only, as single Undo');

// Shakaal 17 Dec (finding 14): every verdict said "Cleared by: unknown". The
// API passed $user['username'], but the signed-in user carries 'sub'.
$auth = (string) file_get_contents("$root/backend/lib/Auth.php");
t_ok(strpos($auth, "'sub'  => \$username") !== false && preg_match("/'username'\\s*=>/", $auth) === 0,
     'the signed-in user is named by sub; there is no username key to read');
t_eq(0, preg_match_all("/\\\$user\\['username'\\] \\?\\? '/", $idx), 'no API call records the actor from username alone (it was always empty: "unknown")');
t_ok(substr_count($idx, "\$user['username'] ?? \$user['sub'] ??") >= 5, 'the verdict, undo and prevent calls name the signed-in user');
