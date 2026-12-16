<?php
/**
 * Two control panels stayed on a site for 4 and 9 days under a running
 * monitor (SERV-88). One was a code runner behind the attacker's own login
 * page, and password_verify() counted as proof that the file was its owner's.
 * The other was an eval around one block of data. Beside them lay a folder of
 * command scripts and a link named "root" that led to /, through which one
 * hacked site can read every customer's settings. No rule knew any of it, and
 * nothing in the product ever looked at a link.
 *
 * Shapes from the description only; no sample was used. "~" splits the names.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
require_once $ctx['repo'] . '/backend/lib/LinkWatch.php';

$x = function (string $c): string { return str_replace('~', '', $c); };
$sb = str_replace('\\', '/', $ctx['sandbox']);
$hash = '$2y$10$' . str_repeat('abCD./12', 6) . 'abcde';
$data = chunk_split(base64_encode(str_repeat('inert text, nothing here runs. ', 40)), 76, "'\n.'");
$one = '"' . base64_encode(str_repeat('inert text, nothing here runs. ', 20)) . '"';
$login = "<?php session_start(); if (isset(\$_POST['p'])) { if (password_verify(\$_POST['p'], '$hash')) { \$_SESSION['ok'] = 1; } } if (empty(\$_SESSION['ok'])) { echo '<form method=post><input name=p></form>'; exit; }\n";
$up = "echo '<form method=post enctype=multipart/form-data><input type=file name=f></form>'; if (isset(\$_FILES['f'])) { move_upload~ed_file(\$_FILES['f']['tmp_name'], './' . \$_FILES['f']['name']); }";
$w = '/home/a/public_html';

// ── The panels, and what is close to them ────────────────────────────────────
t_engines($ctx, [
    ['a code runner behind a login', "$w/panel.php", $x($login . "\$c = \$_POST['c']; ev~al(\$c);"), 'shell_behind_login', 'critical'],
    ['in a short folder, other names and spaces', "$w/ab/x9.php", $x("<?php \$zz = '" . md5('x') . "'; if (md5 ( \$_COOKIE['k'] ) !== \$zz) die; \$q=curl_ex~ec(\$h);\n ev~al ( '?>' . \$q );"), 'shell_behind_login', 'critical'],
    ['code kept in the session', "$w/s.php", $x($login . "ev~al(\$_SESSION['code']);"), 'shell_behind_login', 'critical'],
    ['a command, decoded', "$w/t.php", $x($login . "\$c = base64_de~code(\$_POST['c']); shell_ex~ec(\$c);"), 'shell_behind_login', 'critical'],
    // Changed in 4.41.0: an eval() in a comment does not run, and reporting it
    // as eval_decoded_payload was the clue/stream-filter false report.
    ['the same in a comment: not code, so nothing', "$w/u.php", $x($login . "/* ev~al(\$_POST['c']); */ echo 1;"), null, null],
    ['a login and nothing it runs', "$w/v.php", $login . "echo 'Hello';", null, null],
    ['an upload page behind the same login', "$w/w.php", $x($login . $up), null, null],
    ['and one that also runs what it is sent', "$w/y.php", $x($login . $up . " @sys~tem(\$_POST['x']);"), 'shell_behind_login', 'critical'],
    // Alone it is a report: sold shop extensions are made of nothing else (test_serv88_scan_and_monitor_agree.php).
    ['one block of data and an eval', "$w/z.php", $x("<?php ev~al(base64_de~code('$data'));"), 'eval_decoded_payload', 'high'],
    ['the same among the pictures', "$w/images/z.php", $x("<?php ev~al(base64_de~code('$data'));"), 'packed_loader', 'critical'],
    ['with the name hidden', "$w/wp-content/plugins/p/q.php", $x("<?php \$f = 'bas'.'e64_de'.'code'; ev~al(\$f($one));"), 'packed_loader', 'critical'],
    ['the same block in a plugin, names in the open', "$w/wp-content/plugins/p/q.php", $x("<?php ev~al(base64_de~code('$data'));"), 'eval_decoded_payload', 'high'],
    ['sold with an author\'s mark', "$w/shop/lic.php", $x("<?php /* Copyright Example Ltd. */ ev~al(base64_de~code('$data'));"), 'eval_decoded_payload', 'high'],
]);

// ── Toolkit folders ──────────────────────────────────────────────────────────
$H = "$sb/home/acct"; $W = "$H/public_html";
$mk = function (string $p, string $c) { @mkdir(dirname($p), 0777, true); file_put_contents($p, $c); return $p; };
$cgi = "Options +ExecCGI\nAddHandler cgi-script .alfa .pl\n"; $perl = "#!/usr/bin/perl\nprint 1;\n";
$mk("$W/RIMURU/a.alfa", $perl); $mk("$W/RIMURU/.htaccess", $cgi); $mk("$W/index.php", '<?php // the site');
$mk("$W/fan/RIMURU/index.php", '<?php echo "a fan page";');
$mk("$W/qz/a.pl", $perl); $mk("$W/qz/.htaccess", $cgi);
$mk("$W/cgi-bin/a.pl", $perl); $mk("$W/cgi-bin/.htaccess", $cgi); $mk("$W/tools/a.pl", $perl);
$s = new Scanner();
$find = function (string $d) use ($s) { return count($s->toolkitCheck($d)['threats']); };
t_ok($find("$W/RIMURU") >= 2, 'RIMURU with scripts the server runs: the folder, and its script');
t_eq(0, $find("$W/fan/RIMURU"), 'a folder of that name with nothing of the kind in it is not a toolkit');
t_eq(1, $find("$W/qz"), 'any other name: one finding for the folder, its files are left to their content');
t_eq([0, 0], [$find("$W/cgi-bin"), $find("$W/tools")], 'a cgi-bin, and a script nothing runs, are no toolkit');
t_ok(is_file("$W/index.php") && is_file("$W/qz/a.pl"), 'the site\'s own files stay');

if (!function_exists('symlink') || !@symlink('/', "$W/probe")) { echo "  links cannot be made here: the rest is skipped\n"; return; }
unlink("$W/probe");

// ── Links ────────────────────────────────────────────────────────────────────
LinkWatch::$home = '#^(' . preg_quote("$sb/home", '#') . '|/home)/([^/]+)/(.+)$#Ds';
Scanner::setCpanelUsersDir("$sb/users"); foreach (['acct', 'other'] as $u) { $mk("$sb/users/$u", ''); }
$mk("$sb/home/other/public_html/wp-config.php", '<?php // another customer');
$ln = function (string $to, string $name) use ($W) { @mkdir(dirname("$W/$name"), 0777, true); symlink($to, "$W/$name"); return "$W/$name"; };
$bad = ['/' => $ln('/', 'l/root'), 'the folder of all homes' => $ln("$sb/home", 'l/h'), 'another home' => $ln("$sb/home/other", 'l/o'),
        'a file in another home' => $ln("$sb/home/other/public_html/wp-config.php", 'l/c.txt'), '/etc' => $ln('/etc', 'l/e'),
        'relative' => $ln(str_repeat('../', 40) . 'etc/passwd', 'l/r'), 'through a second link' => $ln('root', 'l/second')];
$good = ['inside' => $ln('../index.php', 'l/in'), 'inside, by its full path' => $ln("$W/index.php", 'l/in2'), 'a broken link inside' => $ln('nothing-here', 'l/b'), '/usr/share' => $ln('/usr/share/php', 'l/share')];
symlink('public_html', "$H/www"); symlink('/etc/apache2/logs/domlogs/acct', "$H/access-logs");
$loop = $ln('loop2', 'l/loop1'); symlink('loop1', "$W/l/loop2");
foreach ($bad as $what => $l) { t_eq(['link_out_of_account', 'critical'], array_slice(array_values(LinkWatch::judge($l) ?? [null, null]), 0, 2), "a link to $what is reported"); }
foreach ($good as $what => $l) { t_eq(null, LinkWatch::judge($l), "a link is left alone: $what"); }
t_eq([null, null], [LinkWatch::judge("$H/www"), LinkWatch::judge("$H/access-logs")], 'so are the ones cPanel makes');
t_eq(['link_unclear_review', 'low'], array_slice(array_values(LinkWatch::judge($loop) ?? [null, null]), 0, 2), 'a circle is said to be unclear, not clean');

$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $H]);
$s = new Scanner(); $s->runPaths([$H], $job, 'full');
$rows = array_column(Database::fetchAll("SELECT file_path, COUNT(*) AS n FROM threats WHERE threat_name='SG.WP.link_out_of_account' GROUP BY file_path"), 'n', 'file_path');
foreach ($bad as $what => $l) { t_eq(1, (int) ($rows[$l] ?? 0), "the scan reports it once: $what"); }
t_eq(count($bad), count($rows), 'and no other link');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) AS n FROM threats WHERE file_path LIKE '%wp-config.php'")['n'], 'nothing behind a link was read');
$s->runPaths([$H], $job, 'full');
t_eq(count($bad), (int) Database::fetchOne("SELECT COUNT(*) AS n FROM threats WHERE threat_name='SG.WP.link_out_of_account'")['n'], 'a second scan adds no second row');

// ── Removing one ─────────────────────────────────────────────────────────────
$id = function (string $l): int { return (int) Database::fetchOne("SELECT id FROM threats WHERE file_path=? AND threat_name='SG.WP.link_out_of_account' ORDER BY id DESC", [$l])['id']; };
$o = $bad['another home']; $mode = fileperms("$sb/home/other");
t_eq('flagged', $s->applyThreatPolicy($o, $id($o), 'critical', 'SG.WP.link_out_of_account')['action'], 'never removed automatically');
t_ok(is_link($o), 'the link is still there');
t_ok($s->quarantine($o, $id($o))['success'] && !is_link($o), 'one click removes the link');
clearstatcache();
t_eq([true, $mode], [is_file("$sb/home/other/public_html/wp-config.php"), fileperms("$sb/home/other")], 'and not what it led to, nor its permissions');
t_eq(['success' => true], LinkWatch::restore($id($o)), 'undo');
t_eq("$sb/home/other", @readlink($o), 'puts the same link back');
// The folder swapped for a link to somewhere else between the two clicks.
$v = $ln('/', 'sw/evil'); $n = (int) Database::insert('threats', ['file_path' => $v, 'threat_name' => 'SG.WP.link_out_of_account', 'threat_type' => 'x',
    'severity' => 'critical', 'status' => 'active', 'hash' => LinkWatch::hash('/'), 'detected_at' => time()]);
t_ok(LinkWatch::remove($n)['success'], 'removed');
rmdir("$W/sw"); @mkdir("$sb/etc-cron"); symlink("$sb/etc-cron", "$W/sw");
t_ok(empty(LinkWatch::restore($n)['success']) && count(scandir("$sb/etc-cron")) === 2, 'ROOT WRITES NOTHING OUTSIDE THE ACCOUNT: the folder was swapped before Restore');
$e = $bad['/etc']; $n = $id($e); unlink($e); mkdir($e);
t_ok(empty($s->quarantine($e, $n)['success']) && is_dir($e), 'a link swapped for a folder: nothing is removed');
$r = $bad['/']; $n = $id($r); unlink($r); symlink('/var', $r);
t_ok(empty($s->deleteThreat($n)['success']) && is_link($r), 'a link that leads elsewhere now: nothing is removed');
$c = $bad['a file in another home'];
t_ok(Verdicts::clearThreat($id($c), 'ours', 'op')['success'] && $s->linkCheck($c) === null, 'marked as intended: not reported again');
unlink($c); symlink("$sb/home/other", $c);
t_ok($s->linkCheck($c) !== null, 'until it leads somewhere else');
t_eq(null, Scanner::disableFile($bad['the folder of all homes']), 'permissions are never changed through a link');
