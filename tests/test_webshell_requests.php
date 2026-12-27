<?php
/**
 * SERV-47 R8: who is using a web shell, from the Apache logs.
 *
 * In December 2026 shells planted in WordPress sites were used by POSTing to
 * them for weeks. The scanner and monitor judged files; nothing looked at the
 * requests, so the same senders came back after every clean-up. This reads
 * the domlogs, gives each POST 200 target the scanner's verdict, and blocks
 * the sender for 24 h when the file is malicious, behind the Never block
 * list, two caps and the firewall's own refusals.
 *
 * The failure cases matter more than the happy path: a block claimed with no
 * firewall, the operator's own address blocked, a contact form on a custom
 * site treated as a shell, or a log read whole on a 132-account server.
 *
 * Fixtures are inert PHP (`<?php echo 1;`); the scanner's verdict is replaced
 * by a list, so no malware-shaped file is written. Docker runs the real
 * scanner on real samples (spec AC19-27).
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb   = str_replace('\\', '/', $ctx['sandbox']);
require_once $repo . '/backend/lib/WebShellRequests.php';
Database::get();

class StubFirewall extends Firewall
{
    public $calls = [];
    public $refuse = '';
    public function blockIP(string $ip, string $reason = '', bool $permanent = false, int $ttl = 86400, bool $force = false, string $source = 'manual'): array
    {
        $this->calls[] = ['ip' => $ip, 'permanent' => $permanent, 'ttl' => $ttl];
        return $this->refuse !== '' ? ['success' => false, 'error' => $this->refuse] : ['success' => true];
    }
}

$logs = $sb . '/domlogs';
$ud   = $sb . '/userdata';
@mkdir($logs . '/acct', 0700, true);
@mkdir($ud . '/acct', 0700, true);
putenv('SG_DOMLOG_DIR=' . $logs);
putenv('SG_USERDATA_DIR=' . $ud);

// One WordPress site, one custom (non-WordPress) site.
$wp = $sb . '/home/acct/public_html';
$cu = $sb . '/home/acct/custom';
foreach (['/wp-includes', '/wp-admin', '/wp-content/plugins/forms', '/wp-content/uploads/2026/12'] as $d) { @mkdir($wp . $d, 0700, true); }
@mkdir($cu, 0700, true);
$inert = "<?php echo 1;\n";
foreach (['/wp-load.php', '/wp-login.php', '/wp-admin/admin-ajax.php', '/wp-content/plugins/forms/submit.php',
          '/wp-content/uploads/2026/12/x8f3a.php', '/wp-content/uploads/2026/12/notes.php'] as $f) {
    file_put_contents($wp . $f, $inert);
}
file_put_contents($cu . '/contact.php', $inert);
file_put_contents($ud . '/acct/site.test', "documentroot: $wp\n");
file_put_contents($ud . '/acct/custom.test', "documentroot: $cu\n");

$shell = $wp . '/wp-content/uploads/2026/12/x8f3a.php';
$judged = [];
WebShellRequests::$judge = function (array $files) use (&$judged, $shell) {
    foreach ($files as $f) { $judged[] = $f; }
    return in_array($shell, $files, true) ? [$shell => 'SG.WP.alfa_web_shell'] : [];
};
WebShellRequests::$backend = 'csf';

$now = time();
function line(string $ip, string $path, int $ts, string $m = 'POST', int $st = 200): string {
    return $ip . ' - - [' . date('d/M/Y:H:i:s O', $ts) . '] "' . $m . ' ' . $path . ' HTTP/1.1" ' . $st . ' 12 "-" "x"' . "\n";
}
function reset_run(): void {
    Database::query("DELETE FROM prevent_actions");
    Database::query("DELETE FROM settings WHERE key IN ('webshell_log_state','webshell_cap_event_at')");
}
Database::setSetting('webshell_block', 'on');
Database::setSetting('bf_whitelist', '198.51.100.9');

// -- AC19: a shell POST is blocked, temporarily, through Firewall::blockIP --
$L = $logs . '/site.test-ssl_log';
file_put_contents($L, '');
WebShellRequests::run($now);                       // first sight: nothing yet
file_put_contents($L, line('203.0.113.5', '/wp-content/uploads/2026/12/x8f3a.php?a=1', $now), FILE_APPEND);
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(1, count($fw->calls), 'the sender of a POST 200 to a malicious file is blocked once');
t_eq(false, $fw->calls[0]['permanent'] ?? null, 'and never permanently');
t_eq(86400, $fw->calls[0]['ttl'] ?? 0, 'for the default 24 hours');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE kind='webshell_block' AND status='done'")['n'],
     'the block is listed in the automatic-action log, where it can be seen');

// -- AC20: no action on ordinary POSTs --
reset_run(); $judged = [];
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.6', '/wp-admin/admin-ajax.php', $now) . line('203.0.113.6', '/wp-login.php', $now)
                    . line('203.0.113.6', '/wp-content/plugins/forms/submit.php', $now), FILE_APPEND);
$CL = $logs . '/custom.test';
file_put_contents($CL, '');
WebShellRequests::run($now);
file_put_contents($CL, line('203.0.113.6', '/contact.php', $now), FILE_APPEND);
$fw = new StubFirewall();
WebShellRequests::run($now, $fw);
t_eq(0, count($fw->calls), 'admin-ajax, wp-login, a plugin file and a custom contact form: nobody blocked');
t_ok(!in_array($wp . '/wp-content/plugins/forms/submit.php', $judged, true), 'a plugin file is not even judged (the scanner and monitor cover it)');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE path=?", [$cu . '/contact.php'])['n'],
     'a clean file on a site that is not WordPress is never listed because of a POST');

// -- clean but unusual: listed, not acted on --
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.7', '/wp-content/uploads/2026/12/notes.php', $now), FILE_APPEND);
$fw = new StubFirewall();
WebShellRequests::run($now, $fw);
t_eq(0, count($fw->calls), 'a clean file in uploads that was POSTed to: no block');
t_eq('reported', (string) (Database::fetchOne("SELECT status FROM prevent_actions WHERE path=?", [$wp . '/wp-content/uploads/2026/12/notes.php'])['status'] ?? ''),
     'but it is listed as a suspicious POST target for a human');

// -- AC21: never block --
$cases = ['198.51.100.9' => 'never block', '10.0.0.5' => 'private', '127.0.0.1' => 'private'];
foreach ($cases as $ip => $want) {
    reset_run();
    file_put_contents($L, '');
    WebShellRequests::run($now);
    file_put_contents($L, line($ip, '/wp-content/uploads/2026/12/x8f3a.php', $now), FILE_APPEND);
    $fw = new StubFirewall();
    $r = WebShellRequests::run($now, $fw);
    t_eq(0, count($fw->calls), "$ip is not blocked");
    t_contains((string) ($r['not_blocked'][0]['why'] ?? ''), $want, "and the report says why for $ip");
}
HttpFlood::rememberAdminIp('203.0.113.200');
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.200', '/wp-content/uploads/2026/12/x8f3a.php', $now), FILE_APPEND);
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(0, count($fw->calls), 'an address that used the panel is not blocked: blocking it ends the session that could undo it');

// -- refused by the firewall, and no firewall at all (AC25) --
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.8', '/wp-content/uploads/2026/12/x8f3a.php', $now), FILE_APPEND);
$fw = new StubFirewall(); $fw->refuse = 'a crawler address';
$r = WebShellRequests::run($now, $fw);
t_eq(0, count($r['blocked']), 'a block the firewall refused is never counted as a block');
t_contains((string) ($r['not_blocked'][0]['why'] ?? ''), 'crawler', 'and its reason is reported');
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.9', '/wp-content/uploads/2026/12/x8f3a.php', $now), FILE_APPEND);
WebShellRequests::$backend = 'none';
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
WebShellRequests::$backend = 'csf';
t_eq(0, count($fw->calls), 'with no firewall nothing is asked to block');
t_eq('not blocked: no firewall', (string) ($r['not_blocked'][0]['why'] ?? ''), 'and it says "not blocked: no firewall"');
t_eq(0, (int) Database::fetchOne("SELECT COUNT(*) n FROM prevent_actions WHERE kind='webshell_block'")['n'], 'no block is claimed anywhere');

// -- AC27: report-only --
reset_run();
Database::setSetting('webshell_block', 'report');
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.10', '/wp-content/uploads/2026/12/x8f3a.php', $now), FILE_APPEND);
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(0, count($fw->calls), 'report-only blocks nobody');
t_contains((string) ($r['not_blocked'][0]['why'] ?? ''), 'would have blocked', 'and says who it would have blocked');
Database::setSetting('webshell_block', 'on');

// -- AC22: caps --
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
$s = '';
for ($i = 1; $i <= 40; $i++) { $s .= line('203.0.114.' . $i, '/wp-content/uploads/2026/12/x8f3a.php', $now); }
file_put_contents($L, $s, FILE_APPEND);
Database::query("DELETE FROM security_events WHERE type='webshell_block_cap'");
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(30, count($fw->calls), '40 senders in an hour: 30 blocked, the hourly cap');
t_eq(10, count($r['not_blocked']), 'the other 10 reported, not blocked');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) n FROM security_events WHERE type='webshell_block_cap' AND severity='critical'")['n'],
     'one critical event, not ten');

// -- AC23: path escape --
reset_run();
t_eq(null, WebShellRequests::target($wp, '/../custom/contact.php'), '`..` out of the document root is discarded');
t_eq(null, WebShellRequests::target($wp, '/%2e%2e/custom/contact.php'), 'and so is an encoded `..`');
t_eq(null, WebShellRequests::target($wp, '/wp-load.php.txt'), 'only .php paths are candidates');
t_eq(str_replace('\\', '/', realpath($shell)), WebShellRequests::target($wp, '/wp-content/uploads/2026/12/x8f3a.php?x=../../y'),
     'the query string is ignored');
$link = $wp . '/wp-content/uploads/out.php';
if (@symlink($cu . '/contact.php', $link)) {
    t_eq(null, WebShellRequests::target($wp, '/wp-content/uploads/out.php'), 'a link leading out of the document root is discarded');
} else {
    echo "NOTE symlink() unavailable here; the link case runs in docker\n";
}

// -- AC24: bounds and rotation --
@unlink($CL);      // one log from here on, so the byte counts are this log's
reset_run();
$big = str_repeat(line('203.0.113.50', '/index.php', $now, 'GET'), (int) ceil(5 * 1048576 / 80));
file_put_contents($L, $big);
$r = WebShellRequests::run($now);
t_ok($r['bytes'] <= WebShellRequests::PER_LOG_BYTES, 'first sight of a 5 MB log reads at most its last 2 MB (' . $r['bytes'] . ' bytes)');
file_put_contents($L, $big, FILE_APPEND);
$r = WebShellRequests::run($now);
t_ok($r['bytes'] <= WebShellRequests::PER_LOG_BYTES && $r['left'], 'then 2 MB a run, the rest left for the next run');
file_put_contents($L, line('203.0.113.11', '/wp-content/uploads/2026/12/x8f3a.php', $now));   // rotated: smaller than the offset
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(1, count($fw->calls), 'a rotated log is read again from its start');
reset_run();
file_put_contents($L, '');
WebShellRequests::run($now);
file_put_contents($L, line('203.0.113.12', '/wp-content/uploads/2026/12/x8f3a.php', $now - 2 * 86400), FILE_APPEND);
$fw = new StubFirewall();
$r = WebShellRequests::run($now, $fw);
t_eq(0, count($fw->calls), 'a request older than 24 hours blocks nobody');
t_eq(1, $r['stale_skipped'], 'and the skip is counted for the report');

// -- verdict cap --
reset_run(); $judged = [];
file_put_contents($L, '');
WebShellRequests::run($now);
$s = '';
for ($i = 0; $i < 205; $i++) {
    file_put_contents($wp . "/wp-content/uploads/2026/12/f$i.php", $inert);
    $s .= line('203.0.113.13', "/wp-content/uploads/2026/12/f$i.php", $now);
}
file_put_contents($L, $s, FILE_APPEND);
$r = WebShellRequests::run($now);
t_eq(WebShellRequests::MAX_VERDICTS, count($judged), 'at most 200 files are judged in one run');

// -- off, and no readable logs --
Database::setSetting('webshell_block', 'off');
t_eq('off', WebShellRequests::run($now)['mode'], 'off reads nothing');
Database::setSetting('webshell_block', 'on');
putenv('SG_DOMLOG_DIR=' . $sb . '/no-such-dir');
// And no web server logs either: since 4.43.0 a server without domlogs reads
// the logs SiteLogs finds, and the test host's real /var/log/httpd must not
// count as this fixture's.
SiteLogs::setRoot($sb . '/no-such-root');
SiteInventory::setRoot($sb . '/no-such-root');
t_eq('web-shell request check unavailable: no readable logs', WebShellRequests::run($now)['error'],
     'with no logs it says the check is unavailable, never that it found nothing');

// -- structure: the scheduler loads the class at the top, and the panel saves the settings --
$sch = (string) file_get_contents($repo . '/backend/cron/scheduler.php');
t_ok((bool) preg_match('#^require_once SG_ROOT \. \'/backend/lib/WebShellRequests\.php\';#m', $sch), 'the scheduler requires WebShellRequests at the top of the file');
t_contains($sch, "'webshellrequests' => [", 'and runs it');
$js = t_js($repo . '/frontend/js/app.js');
t_contains(t_fn_body($js, 'saveSettings'), "webshell_block:", 'the panel saves the blocking mode');
