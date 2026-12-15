<?php
/**
 * The second test run of the detection gaps stopped the release on two points.
 *
 * packed_loader took 54 of 54 sold extensions away, in OpenCart catalog/ and
 * system/library/, in Laravel app/ and in the core/ and inc/ folders of other
 * scripts. They are one encoded block and an eval, as a packed shell is, and
 * 4.40.2 only reported them. The rule took "not in a folder I know" for a sign
 * of malware. A shop that loses its paid payment module takes no orders.
 *
 * A folder of command scripts that the server is told to run was found by the
 * monitor and never by a scan, so a folder older than the update stayed silent.
 *
 * And an .htaccess that opens PHP and Perl in a picture folder, 19 copies on
 * one server, was known by its exact bytes only: one changed space hid it.
 *
 * Shapes from the description only; no sample was used. "~" splits the names.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$x  = function (string $c): string { return str_replace('~', '', $c); };
$sb = str_replace('\\', '/', $ctx['sandbox']);
$w  = '/home/a/public_html';
$mk = function (string $p, string $c): string { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };

// ── 1. Sold and encoded: reported, as in 4.40.2 ──────────────────────────────
$src  = 'class ControllerExtensionX extends Controller { public function index() { ' . str_repeat('$this->data["x"] = 1; ', 60) . '} }';
$b64  = base64_encode($src);
$gz   = base64_encode(gzdeflate(implode(' ', array_map('md5', range(1, 40)))));
$P = ["ev~al(gzin~flate(base64_de~code('$gz')));", "ev~al(base64_de~code('$b64'));"];
$heads = ['' => 'no note', "/* Vendor Module 2.1 - www.vendor.example */\n" => 'a web address', "// (c) 2019 Vendor\n" => '(c)',
          "/**\n * @version 3.1\n * @author Vendor\n */\n" => '@author', "defined('_JEXEC') or die; " => 'Joomla', "if(!defined('DIR_APPLICATION')) exit; " => 'OpenCart'];
$places = ['catalog/controller/extension/module/x.php', 'admin/model/extension/module/x.php', 'system/library/x.php', 'extension/vendor1/catalog/controller/x.php',
           'app/Services/x.php', 'layouts/x/x.php', 'core/x.php', 'inc/x.php', 'src/x.php', 'shop/x.php', 'x.php', 'plugins/system/x/x.php', 'wp-content/plugins/paid/x.php'];
$cases = [];
foreach ($places as $i => $p) {
    $h = array_keys($heads)[$i % count($heads)];
    $cases[] = ["sold, $p, " . $heads[$h], "$w/$p", $x("<?php\n" . $h . $P[$i % 2]), 'eval_decoded_payload', 'high'];
}
foreach ($heads as $h => $what) { $cases[] = ["sold, OpenCart, $what", "$w/catalog/controller/extension/payment/x.php", $x("<?php\n" . $h . $P[0]), 'eval_decoded_payload', 'high']; }
t_engines($ctx, $cases);

// ── The same block with a sign of its own: taken away ────────────────────────
$plain = $x('<?php ' . $P[1]);
$mk("$sb/home/acct/public_html/wp/wp-load.php", '<?php'); @mkdir("$sb/home/acct/public_html/wp/wp-includes");
t_engines($ctx, [
    ['the name put together', "$w/catalog/controller/extension/module/x.php", $x("<?php \$f = 'bas'.'e64_de'.'code'; ev~al(\$f('$b64'));"), 'eval_by_variable_name', 'critical'],
    ['the name in a variable', "$w/app/Services/x.php", $x("<?php \$f = strrev('edoced_46esab'); ev~al(\$f('$b64'));"), 'eval_by_variable_name', 'critical'],
    ['a WordPress file\'s name', "$w/shop/wp-login.php", $plain, 'packed_loader', 'critical'],
    ['among WordPress\'s own files', "$w/wp-includes/Text/zq.php", $plain, 'packed_loader', 'critical'],
    ['in WordPress\'s backup folder', "$w/wp-content/backups/zq.php", $plain, 'packed_loader', 'critical'],
    ['among the pictures', "$w/images/zq.php", $plain, 'packed_loader', 'critical'],
    ['in a hidden folder', "$w/.tmb/zq.php", $plain, 'packed_loader', 'critical'],
    ['beside wp-load.php, where WordPress has no such file', "$sb/home/acct/public_html/wp/zq.php", $plain, 'packed_loader', 'critical'],
    ['a plugin\'s own picture folder', "$w/wp-content/plugins/paid/images/x.php", $plain, 'eval_decoded_payload', 'high'],
]);

// ── 2. .htaccess that opens scripts where only pictures belong ───────────────
$H = "$sb/home/acct"; $W = "$H/public_html";
$old = "<FilesMatch \"\\.(php|phtml|pl)\$\">\n  Order allow,deny\n  Allow from all\n</FilesMatch>\n";
$new = "<FilesMatch '.*\\.(phtml|php|PhP|pl|suspicious)\$'>\nRequire all granted\n</FilesMatch>\n";
$open = ["$W/wp-content/uploads/.htaccess" => $old, "$W/wp-content/.htaccess" => $new, "$W/images/.htaccess" => $old, "$W/wp-content/themes/t/images/.htaccess" => $new,
         "$W/wp-content/cache/a/.htaccess" => "<Files ~ \"\\.(php|pl)\$\">\nAllow from all\n</Files>\n"];
$fine = ["$W/wp-content/uploads/x/.htaccess" => "<FilesMatch \"\\.(php|phtml|pl)\$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n",
         "$W/wp-content/plugins/p/.htaccess" => "<FilesMatch \"\\.(php|pl)\$\">\nDeny from all\n</FilesMatch>\n<FilesMatch \"^ajax\\.php\$\">\nAllow from all\n</FilesMatch>\n",
         "$W/wp-content/plugins/q/.htaccess" => "<FilesMatch \"\\.(css|js|php)\$\">\nAllow from all\n</FilesMatch>\n",
         "$W/images/ok/.htaccess" => "<FilesMatch \"\\.(jpe?g|png|gif|pl)\$\">\nAllow from all\n</FilesMatch>\n",
         "$W/images/no/.htaccess" => "# <FilesMatch \"\\.(php|pl)\$\">\n# Allow from all\n# </FilesMatch>\n",
         "$W/app/.htaccess" => $old];
foreach ($open + $fine as $p => $c) { $mk($p, $c); }
$m = t_monitor($ctx, array_map(function ($p) { return [$p, '']; }, array_keys($open + $fine)), true); $i = 0;
foreach ($open as $p => $c) { t_eq(['SG.WP.htaccess_opens_scripts', 'high'], $m[$i++] ?? null, 'the monitor reports ' . substr($p, strlen($W))); }
foreach ($fine as $p => $c) { t_eq([null, null], $m[$i++] ?? null, 'and not ' . substr($p, strlen($W))); }

// ── 3. Toolkit folders that were there before the update ─────────────────────
$cgi = "Options +ExecCGI\nAddHandler cgi-script .alfa .pl\n"; $perl = "#!/usr/bin/perl\nprint 1;\n";
$bad = ["$W/zzq9", "$W/sub/tools7", "$W/wp-content/uploads/k"];
foreach ($bad as $d) { $mk("$d/a.pl", $perl); $mk("$d/.htaccess", $cgi); }
$mk("$W/cgi-bin/a.pl", $perl); $mk("$W/cgi-bin/.htaccess", $cgi);
$mk("$W/tools/a.pl", $perl); $mk("$W/static/.htaccess", $cgi); $mk("$W/static/a.css", 'a{}');
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
Database::setSetting('auto_quarantine', '1');
Scanner::setCpanelUsersDir("$sb/users"); $mk("$sb/users/acct", '');
$rows = function (string $rule): array {
    $r = array_column(Database::fetchAll('SELECT file_path, COUNT(*) AS n FROM threats WHERE threat_name=? GROUP BY file_path', ["SG.WP.$rule"]), 'n', 'file_path');
    ksort($r); return array_map('intval', $r);
};
$want = function (array $p): array { $r = array_fill_keys($p, 1); ksort($r); return $r; };
$job  = function () use ($H): int { return (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $H]); };
(new Scanner())->toolkitCheck($bad[0]);      // the monitor was first with this one
$s = new Scanner(); $s->runPaths([$H], $job(), 'full');
t_eq($want($bad), $rows('attack_toolkit_dir'), 'the scan names each folder the monitor would, once, and no cgi-bin');
t_eq($want(array_keys($open)), $rows('htaccess_opens_scripts'), 'and each .htaccess that opens scripts');
foreach (array_keys($open) as $p) { t_ok(is_file($p), 'left where it is: ' . substr($p, strlen($W))); }
foreach ($bad as $d) { t_ok(is_file("$d/a.pl") && is_file("$d/.htaccess"), 'nothing in ' . basename($d) . ' was moved'); }
$events = function (): int { return (int) Database::fetchOne("SELECT COUNT(*) AS n FROM security_events WHERE type='attack_toolkit'")['n']; };
t_eq(3, $events(), 'one alert for each folder');
$s = new Scanner(); $s->runPaths([$H], $job(), 'full'); $s->runPaths([$H], $job(), 'quick');
t_eq([$want($bad), 3], [$rows('attack_toolkit_dir'), $events()], 'later scans add no second row and no second alert');
Database::query("UPDATE threats SET status='resolved' WHERE file_path=?", [$bad[1]]);
$mk("$W/late/.htaccess", $cgi); $mk("$W/late/a.pl", $perl);
$s = new Scanner(); $s->runPaths([$H], $job(), 'full');
t_eq([2, 1], [$rows('attack_toolkit_dir')[$bad[1]] ?? 0, $rows('attack_toolkit_dir')["$W/late"] ?? 0], 'one marked resolved and still there is reported again; so is a new one');

// With ClamAV the files come from another walk.
Database::query('DELETE FROM threats');
$s = new Scanner(); $j = new ReflectionProperty('Scanner', 'toolkitJob'); $j->setAccessible(true); $j->setValue($s, $job());
$f = new ReflectionMethod('Scanner', 'walkFiles'); $f->setAccessible(true);
iterator_to_array($f->invoke($s, $H), false);
t_eq($want(array_merge($bad, ["$W/late"])), $rows('attack_toolkit_dir'), 'the ClamAV walk finds the same folders');

// ── The monitor, whichever file comes last ───────────────────────────────────
$py = $mk("$sb/q.py", "import sys, os, importlib.util\nos.environ['SG_ROOT'] = sys.argv[2]\n"
    . "s = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
    . "for p in sys.argv[3:]:\n    m._toolkit_q.clear(); m.toolkit_note(p); print('Q' + ','.join(os.path.basename(d) for d in m._toolkit_q))\n");
$bin = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
$o = []; exec(implode(' ', array_map('escapeshellarg', [$bin, $py, $ctx['repo'] . '/backend/daemon/monitor.py', $sb, "$W/zzq9/.htaccess", "$W/zzq9/a.pl",
    "$W/tools/a.pl", "$W/cgi-bin/a.pl", "$W/cgi-bin/.htaccess", "$W/static/a.css"])) . ' 2>&1', $o);
t_eq(['Qzzq9', 'Qzzq9', 'Q', 'Q', 'Q', 'Qstatic'], $o, 'the .htaccess or the script last: the folder is judged; nothing for a cgi-bin or a folder nothing runs in');
