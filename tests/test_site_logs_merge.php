<?php
/**
 * 4.43.0 rebased on 4.42.4: two SiteLogs classes became one (SERV-185 and
 * SERV-138), and the 4.43.0 half still had the bug 4.42.4 fixed.
 *
 * SERV-185 (4.42.4): 279 of 386 production sites log only to ea-nginx's
 * /var/log/nginx/domains. HTTP flood read the first cPanel folder that had
 * files, so with nginx present Apache's domlogs were never read. 4.43.0's
 * SiteLogs::candidates() (SERV-138) had the same "stop at the first folder
 * with files" loop, so the list Bot Shield reads on cPanel would have lost
 * every Apache-only site again. Both folders, and cPanel's per-account
 * folders, are now read.
 *
 * Bot Shield: 4.42.4 read the server log AND the per-site logs; 4.43.0's
 * SG_BOT_LOGS replaced the whole list. With both, the per-site logs must still
 * be read beside the server-wide log, each with its own site name.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/SiteLogs.php';
require_once $ctx['repo'] . '/backend/lib/BotShield.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$R  = "$sb/root";
$mk = function (string $p, string $body) { @mkdir(dirname($p), 0755, true); file_put_contents($p, $body); };
$line = function (string $ip, string $ua) {
    return $ip . ' - - [' . date('d/M/Y:H:i:s O') . '] "GET /wp-login.php HTTP/1.1" 200 512 "-" "' . $ua . '"' . "\n";
};

// ── Under a fixture root: both cPanel folders hold logs ─────────────────────
$mk("$R/var/log/nginx/domains/nginx-only.example", $line('203.0.113.5', 'Mozilla/5.0'));
$mk("$R/usr/local/apache/domlogs/apache-only.example-ssl_log", $line('203.0.113.6', 'Mozilla/5.0'));
SiteLogs::setRoot($R);
$sites = array_column(SiteLogs::candidates(), 'site');
t_ok(in_array('nginx-only.example', $sites, true), 'the ea-nginx site log is listed');
t_ok(in_array('apache-only.example', $sites, true),
     'APACHE\'S DOMLOGS ARE LISTED TOO with nginx present: stopping at the first folder left the Apache-only sites unread (SERV-185)');
SiteLogs::setRoot(null);

// ── On the real paths (SiteLogs::$dirs seam): per-account folder included ──
$ap = "$sb/live/apache"; $ng = "$sb/live/nginx";
$mk("$ng/n.example-ssl_log", $line('203.0.113.7', 'sqlmap/1.7'));
$mk("$ap/acct/a.example", $line('203.0.113.8', 'sqlmap/1.7'));
SiteLogs::$dirs = [$ap, $ng]; SiteLogs::reset();
$c = SiteLogs::candidates();
$by = [];
foreach ($c as $m) { if (($m['from'] ?? '') === 'domlogs') { $by[(string) $m['site']] = true; } }
t_ok(isset($by['n.example']) && isset($by['a.example']),
     'both folders and cPanel\'s per-account folder are read through the one SERV-185 list (' . implode(',', array_keys($by)) . ')');

// ── Bot Shield: the server log and the per-site logs, each with its site ───
$main = "$sb/live/access_log";
$mk($main, $line('203.0.113.9', 'sqlmap/1.7'));
putenv("SG_BOT_LOGS=$main");
$l = BotShield::logsToRead();
t_ok(in_array($main, $l['read'], true), 'the server-wide log from SG_BOT_LOGS is read');
t_ok(in_array("$ng/n.example-ssl_log", $l['read'], true) && in_array("$ap/acct/a.example", $l['read'], true),
     'AND THE PER-SITE LOGS BESIDE IT: SG_BOT_LOGS must not hide the sites 4.42.4 made Bot Shield read');
t_eq('', $l['sites'][$main] ?? null, 'the server log belongs to no one site');
t_eq('a.example', $l['sites']["$ap/acct/a.example"] ?? null, 'a site log is counted for its own site (signed-in editors are per site)');

putenv('SG_BOT_LOGS'); SiteLogs::$dirs = null; SiteLogs::reset();
