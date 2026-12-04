<?php
/**
 * December 2026 spam campaign: one-line command shells, injected gambling SEO,
 * cloaking, and the administrator accounts a shell tool created.
 *
 * Malicious samples are assembled at runtime from fragments, so this file never
 * contains a recognisable shell and is not quarantined by antivirus on the
 * machines that check it out. The clean samples matter as much: legitimate SEO,
 * a plugin that checks for Googlebot, and a page about Brunei must all pass.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/assert.php';

$P   = '/home/acct/public_html/';
$OPN = '<' . '?php ';
$REQ = '$' . '_RE' . 'QUEST';
$GET = '$' . '_G' . 'ET';
$SRV = '$' . '_SER' . 'VER';
$fn  = fn(string $a, string $b): string => $a . $b;

// ── One-line command shells ─────────────────────────────────────────────────
$h = Heuristics::evaluate($P . '.8c8240bc.php', $OPN . '@' . $fn('sys', 'tem') . '(' . $REQ . '[c]);');
t_eq('request_to_exec_oneliner', $h['name'] ?? null, 'the 30-byte request-to-command backdoor is caught');
t_eq('critical', $h['severity'] ?? null, 'as critical');
t_eq('request_to_exec_oneliner',
     Heuristics::evaluate($P . 'x.php', $OPN . $fn('pass', 'thru') . '( ' . $GET . '["cmd"] );')['name'] ?? null,
     'and the same with another command function and spacing');
t_eq(null, Heuristics::evaluate($P . 'x.php', $OPN . '$c = escapeshellarg(' . $GET . '["f"]); ' . $fn('ex', 'ec') . '("ls " . $c);'),
     'a command built from escaped input is not flagged by this rule');

// ── Injected gambling SEO ───────────────────────────────────────────────────
$spam = "<!DOCTYPE html>\n<html><head><title>DEWI11 - Rekomendasi Hiburan Slot Online Gacor Pilihan Terbaik 2026</title>"
      . '<link rel="icon" href="https://niko-asoy.example/uploads/snicon.webp" /></head><body>DAFTAR AKUN LOGIN</body></html>';
$h = Heuristics::evaluate($P . 'events.php', $spam);
t_eq('seo_gambling_doorway', $h['name'] ?? null, 'the sti-edu.in doorway page is caught by its title');
t_eq('medium', $h['severity'] ?? null, 'at medium: quarantined with a copy, never deleted');
t_ok(Heuristics::shouldInspect($P . 'service/x/index.html', 400000), 'HTML pages are read now');

$stuffed = '<html><head><title>Welcome</title></head><body>Link alternatif situs gacor, '
         . 'bocoran rtp slot hari ini, maxwin terus.</body></html>';
t_eq('seo_gambling_stuffed', Heuristics::evaluate($P . 'a.html', $stuffed)['name'] ?? null,
     'a page stuffed with three or more gambling terms is caught even with an innocent title');

$clean = [
    'legitimate SEO page' => '<html><head><title>International Freight Forwarding | AJN Logistics</title>'
        . '<meta name="description" content="Freight forwarding and customs clearance in Mumbai"></head></html>',
    'page about Brunei'   => '<html><head><title>Visiting Bandar Seri Begawan</title></head><body>Bandar Seri Begawan '
        . 'is the capital of Brunei.</body></html>',
    'booking time slots'  => '<html><head><title>Book a time slot</title></head><body>Pick a slot.</body></html>',
    'one gambling word'   => '<html><head><title>News</title></head><body>The lottery, known locally as togel, '
        . 'is illegal here.</body></html>',
];
foreach ($clean as $what => $src) {
    t_eq(null, Heuristics::evaluate($P . 'page.html', $src), "no SEO rule fires on a $what");
}

// ── Cloaking ────────────────────────────────────────────────────────────────
$cloak = $OPN . "if (preg_match('/google" . "bot|bing" . "bot/i', " . $SRV . "['HTTP_USER_AGENT'])) {"
       . ' echo ' . $fn('file_get', '_contents') . "('https://spam.example/page.html'); exit; }";
t_eq('seo_cloaking', Heuristics::evaluate($P . 'index.php', $cloak)['name'] ?? null,
     'serving fetched content only to search engines is cloaking');
$botcheck = $OPN . 'if (stripos(' . $SRV . "['HTTP_USER_AGENT'], 'googlebot') !== false) { \$is_bot = true; }";
t_eq(null, Heuristics::evaluate($P . 'plugin.php', $botcheck),
     'a plugin that only checks for Googlebot, fetching nothing, is left alone');

// ── Administrators a shell tool created ─────────────────────────────────────
$tmp = sys_get_temp_dir() . '/sg-seo-' . getmypid();
@mkdir($tmp, 0700, true);
file_put_contents($tmp . '/wp-config.php', $OPN . "\ndefine('DB_NAME', 'kk_wp1');\ndefine('DB_USER', 'kk');\n"
    . "define('DB_PASSWORD', 'x');\ndefine('DB_HOST', 'localhost');\n\$table_prefix = 'wp_';\n");
$bcrypt = '$2y$10$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL';
$rows = [
    ['ID' => 1, 'user_login' => 'owner', 'user_email' => 'owner@kksoft.co.za', 'user_pass' => $bcrypt,
     'user_registered' => '2019-01-01 00:00:00', 'posts' => 12, 'sessions' => 1],
    ['ID' => 86534, 'user_login' => 'wp2_8b76a1b3acf9', 'user_email' => 'wp2_8b76a1b3acf9@wp2' . 'shell.invalid',
     'user_pass' => $bcrypt, 'user_registered' => '2026-11-24 19:24:35', 'posts' => 0, 'sessions' => 0],
    ['ID' => 86537, 'user_login' => 'wp_admin_d0ece8', 'user_email' => 'wp_admin_d0ece8@local.host',
     'user_pass' => $bcrypt, 'user_registered' => '2026-12-03 13:35:52', 'posts' => 0, 'sessions' => 1],
    ['ID' => 58459, 'user_login' => 'CY.R0ut3W01fAUzW', 'user_email' => 'cyda934c@Cyroute.wolf',
     'user_pass' => $bcrypt, 'user_registered' => '2026-11-28 19:36:42', 'posts' => 0, 'sessions' => 0],
];
$sc = new WPDatabaseScanner(fn(string $sql): array => strpos($sql, 'capabilities') !== false ? $rows : []);
$r = $sc->scanInstall($tmp);
$admins = array_values(array_filter($r['findings'] ?? [], fn($f) => $f['type'] === 'rogue_admin'));
$what = implode(' || ', array_column($admins, 'what'));
t_ok(strpos($what, '"owner"') === false, 'the real administrator is left alone');
foreach (['wp2_8b76a1b3acf9', 'wp_admin_d0ece8', 'CY.R0ut3W01fAUzW'] as $login) {
    $f = array_values(array_filter($admins, fn($x) => strpos($x['what'], $login) !== false));
    t_ok(count($f) === 1, "the shell tool's administrator $login is reported");
}
$sev = [];
foreach ($admins as $f) { foreach (['wp2_8b76a1b3acf9', 'wp_admin_d0ece8'] as $l) {
    if (strpos($f['what'], $l) !== false) { $sev[$l] = $f['severity']; } } }
t_eq('critical', $sev['wp2_8b76a1b3acf9'] ?? null, 'a shell-tool address is conclusive on its own');
t_eq('critical', $sev['wp_admin_d0ece8'] ?? null, 'and so is the generated wp_admin_<hex> login, even after a login');

// ── Shakaal's false positives, 3 Dec ────────────────────────────────────────
$fp = [
    'Indonesian shop register page' => '<html><head><title>Daftar Akun - Toko Batik Sari</title></head><body>'
        . '<a href="/masuk">Masuk</a> <form>Daftar sekarang</form></body></html>',
    'news report of a gambling arrest' => '<html><head><title>Polisi Tangkap Bandar Togel dan Judi Online di Bekasi</title>'
        . '</head><body><nav>Masuk | Daftar</nav><p>Polisi menangkap bandar togel. Kasus judi online meningkat; '
        . 'bandar judi ditahan.</p></body></html>',
];
foreach ($fp as $what => $src) {
    t_eq(null, Heuristics::evaluate($P . 'berita.html', $src), "no SEO rule fires on a $what");
}
$prerender = $OPN . "if (preg_match('/google" . "bot|bing" . "bot/i', " . $SRV . "['HTTP_USER_AGENT'])) {"
           . ' echo ' . $fn('file_get', '_contents') . "('https://service.prerender.io/https://example.com/'); }";
t_eq(null, Heuristics::evaluate($P . 'index.php', $prerender), 'a prerender service integration is not cloaking');
t_eq('medium', Heuristics::evaluate($P . 'index.php', $cloak)['severity'] ?? null,
     'cloaking is medium: quarantined with a copy, never deleted outright');
t_ok(!Heuristics::shouldInspect($P . 'wp-content/cache/page_enhanced/x/_index.html', 50000),
     'page-cache copies of the site are not read');
t_ok(!Heuristics::shouldInspect($P . 'wp-content/litespeed/x.html', 50000), 'nor LiteSpeed cache');

// ── Report only (operator's choice, 3 Dec) ──────────────────────────────────
// The SEO content rules alert and leave the page; code rules still act.
t_ok(!empty(Heuristics::evaluate($P . 'events.php', $spam)['report_only']), 'a doorway page is report-only');
t_ok(!empty(Heuristics::evaluate($P . 'a.html', $stuffed)['report_only']), 'so is keyword stuffing');
t_ok(empty(Heuristics::evaluate($P . 'index.php', $cloak)['report_only']), 'cloaking code is still acted on');
Database::setSetting('auto_quarantine', '1');
$site = sys_get_temp_dir() . '/sg-ro-' . getmypid() . '/public_html';
@mkdir($site, 0777, true);
$site = strtr(realpath($site) ?: $site, chr(92), '/');   // Windows temp paths: match what the scanner stores
file_put_contents($site . '/events.html', $spam);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'scan_path' => $site,
                                            'status' => 'running', 'started_at' => time()]);
(new Scanner())->runPatternScan($site, $job);
clearstatcache();
t_ok(is_file($site . '/events.html'), 'a scan with auto-quarantine on leaves the doorway page in place');
$row = Database::fetchOne("SELECT threat_name, action_taken FROM threats WHERE file_path=? ORDER BY id DESC",
                          [$site . '/events.html']);
t_eq('SG.WP.seo_gambling_doorway', $row['threat_name'] ?? null, 'and records the finding');
t_eq('flagged: report only', $row['action_taken'] ?? null, 'marked as report only, for a person to decide');

// ── A gambling title must not shield a backdoor (Shakaal, 3 Dec) ───────────
$bd = $OPN . $fn('ev', 'al') . '(' . $fn('base64', '_decode') . '(' . '$' . '_PO' . 'ST["x"]));';
file_put_contents($site . '/shielded.php', $spam . "\n" . $bd);
(new Scanner())->runPatternScan($site, $job);
clearstatcache();
$rows = Database::fetchAll("SELECT threat_name, action_taken FROM threats WHERE file_path=? ORDER BY id",
                           [$site . '/shielded.php']);
$names = array_column($rows, 'threat_name');
t_ok(in_array('SG.WP.seo_gambling_doorway', $names, true), 'the gambling page is still reported');
t_ok(count(array_filter($names, fn($n) => $n !== 'SG.WP.seo_gambling_doorway')) >= 1,
     'and the appended backdoor is found as well, not hidden behind it');
t_ok(!is_file($site . '/shielded.php'), 'and is acted on: the file does not stay live');
t_eq('seo_cloaking', Heuristics::evaluate($P . 'x.php', $spam . "\n" . $cloak)['name'] ?? null,
     'at equal severity, a rule that acts beats one that only reports');
