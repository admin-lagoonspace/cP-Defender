<?php
/**
 * SERV-173 and SERV-172: what the 19 Dec panel review found on the scanner
 * page and on a phone, and 4.42.1 only half fixed.
 *
 *   - Sorting by severity happened in the browser, over the 50 rows of one
 *     page. The server could order every page and was never asked, so a
 *     critical finding on page 2 stayed there.
 *   - The file column showed "~/" for the account home; the full path was in
 *     a hover title, which a phone does not have.
 *   - A server without cPanel listed ALLOW_cPanel, ALLOW_WHM and their SSL
 *     twins among its firewall rules.
 *   - At 375 px the per-day charts ran off the screen (right edge at 514 px)
 *     and the scanner's buttons made the page 382 px wide.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$api = t_code($repo . '/backend/api/index.php');
$js  = (string) file_get_contents($repo . '/frontend/js/app.js');
$aj  = (string) file_get_contents($repo . '/frontend/js/api.js');
$css = (string) file_get_contents($repo . '/frontend/css/app.css');

// ── Order, across pages ─────────────────────────────────────────────────────
t_ok((bool) preg_match('/threats:\s+\(status, limit, offset\).*?p\.set\(\'order\', \'severity\'\).*?scanner\/threats/s', $aj),
     'the panel asks the server for severity order, or a critical finding on page 2 stays there');
$ok = preg_match('/ORDER BY \(status = \'active\'\) DESC, "\s*\. "(CASE severity.*?id DESC) "/s', $api, $m);
t_ok((bool) $ok, 'open findings come before settled ones, then worst first');
Database::query('DELETE FROM threats');
$now = time();
foreach ([['old-critical', 'critical', 'deleted', 9], ['new-low', 'low', 'active', 1], ['open-critical', 'critical', 'active', 500],
          ['open-high', 'high', 'active', 2], ['newer-critical', 'critical', 'active', 400]] as $t) {
    Database::insert('threats', ['file_path' => '/home/a/' . $t[0], 'threat_name' => 'X', 'severity' => $t[1], 'status' => $t[2], 'detected_at' => $now - $t[3]]);
}
$rows = Database::fetchAll("SELECT file_path FROM threats ORDER BY (status = 'active') DESC, " . ($m[1] ?? 'id'));
t_eq(['newer-critical', 'open-critical', 'open-high', 'new-low', 'old-critical'],
     array_map('basename', array_column($rows, 'file_path')),
     'the oldest open critical is ahead of newer milder ones, and a deleted critical does not push open findings off page 1');
Database::query('DELETE FROM threats');

// ── The row ─────────────────────────────────────────────────────────────────
$cell = t_fn_body($js, 'threatPathHtml');
t_ok(strpos($cell, '~/') === false && strpos($cell, 'esc(m[1])') !== false && strpos($cell, 'esc(m[2])') !== false,
     'the file column shows the whole path, home included, both parts escaped');
$load = t_fn_body($js, 'loadThreats');
t_contains($load, "'Quarantined ' + esc(new Date(Number(t.quarantined_at)", 'a quarantined file says when it was quarantined');
t_contains(t_fn_body($js, 'updateBulkBar'), 'qb.disabled = true', 'Quarantine is off when nothing selected is open: it could only fail');

// ── Many at once: an archive may be a customer's whole backup ───────────────
$b = t_fn_body($js, 'bulkThreatAction');
t_ok(strpos($b, "' + ids.length + ' selected file(s)?'") !== false && strpos($b, 'uiConfirm') < strpos($b, 'API.bulkThreats('),
     'the number of files is confirmed before anything is sent');
require_once $repo . '/backend/lib/Scanner.php';
$zip = $ctx['sandbox'] . '/backup.zip'; file_put_contents($zip, 'archive');
$id = (int) Database::insert('threats', ['file_path' => $zip, 'threat_name' => 'Eicar-Test', 'severity' => 'high', 'status' => 'active', 'detected_at' => $now]);
foreach (['quarantine', 'delete'] as $act) {
    $r = (new Scanner())->bulkAction([$id], $act);
    t_ok(is_file($zip) && $r['ok'] === 0 && !empty($r['results'][0]['report_only']), "bulk $act leaves an archive where it is and says why");
}
t_eq('active', Database::fetchOne('SELECT status FROM threats WHERE id = ?', [$id])['status'], 'and the finding stays open');
Database::query('DELETE FROM threats');

// ── cPanel's rules, on cPanel only ──────────────────────────────────────────
$mig = new ReflectionMethod('Database', 'migrate');
if (PHP_VERSION_ID < 80100) { $mig->setAccessible(true); }
$names = function (): array {
    return array_column(Database::fetchAll("SELECT name FROM firewall_rules WHERE name LIKE '%cPanel%' OR name LIKE '%WHM%' ORDER BY name"), 'name');
};
$run = function (string $dir) use ($mig) { Database::$cpanelDir = $dir; $mig->invoke(null, Database::get()); };
$cp = $ctx['sandbox'] . '/cpanel'; @mkdir($cp, 0755, true);
$all = ['ALLOW_WHM', 'ALLOW_WHMSSL', 'ALLOW_cPanel', 'ALLOW_cPanelSSL'];
Database::query("DELETE FROM firewall_rules");
$run($ctx['sandbox'] . '/none');
t_eq([], $names(), 'a new install without cPanel is not given rules for software it does not have');
$run($cp);
t_eq($all, $names(), 'a cPanel server gets the four rules');
$run($ctx['sandbox'] . '/none');
t_eq($all, $names(), 'an update removes no rule that is already in the list');
t_ok((int) Database::fetchOne("SELECT COUNT(*) AS c FROM firewall_rules WHERE name IN ('ALLOW_SSH','ALLOW_HTTP','ALLOW_HTTPS')")['c'] === 3,
     'the other defaults stay');
Database::$cpanelDir = '/usr/local/cpanel';

// ── A phone ─────────────────────────────────────────────────────────────────
$m = preg_match('/@media \(max-width:900px\)\{(.*?)\n\}/s', str_replace("\r\n", "\n", $css), $q) ? $q[1] : '';
foreach (['.nav-toggle{display:inline-flex' => 'the menu button is there, the only way to reach a page',
          '.sg-table,.table{display:block;overflow-x:auto}' => 'tables scroll inside their card',
          '.page-header>div{flex-wrap:wrap}' => 'page buttons wrap instead of widening the page',
          '#ov-row,#ov-charts,#bf-cols{grid-template-columns:minmax(0,1fr)!important}' => 'the dashboard cards stack, so no chart is cut off'] as $rule => $why) {
    t_contains($m, $rule, $why);
}
