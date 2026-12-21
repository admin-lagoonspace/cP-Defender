<?php
/**
 * SERV-81 R30 and R31: when strikes end, and what a rollback is.
 *
 * 4.42.0 counted strikes inside a 30-day window. A file reinfected every 20
 * days never reached strike 3: each cleaning older than 30 days dropped out,
 * so it was cleaned for ever and the alert that says "something on the site
 * still writes it" never came. The spec asks for the opposite: strikes end
 * only after 30 days in a row without reinfection. An administrator's undo
 * also dropped the strike, which the spec says it must not.
 *
 * A rollback by the site check was the other half. Its bytes were judged
 * "kept by the administrator", which nobody had said, and an undo by the
 * site check was the same as an undo by a person. R31: a rollback is not a
 * strike, and the same bytes are not tried again until the file or the
 * installed ServerScrub version changes.
 *
 * Inert text, example.test only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
putenv("SG_HOME_ROOT=$sb/home");
Database::setSetting('auto_prevent', '1');
Database::setSetting('auto_quarantine', '1');
Database::setSetting('htaccess_clean', '1');
new CMSGuard();
$good = ['/' => [200, 'home', ''], '/wp-login.php' => [200, 'login', ''], '/wp-admin/admin-ajax.php' => [400, '0', ''], '/wp-json/' => [200, '{}', '']];
$bad  = ['/' => [500, 'Internal Server Error', ''], '/wp-login.php' => [200, 'login', ''], '/wp-admin/admin-ajax.php' => [400, '0', ''], '/wp-json/' => [200, '{}', '']];
$calls = 0; $worseAfter = 0;
HtaccessClean::$fetch = function (string $host, string $p) use (&$calls, &$worseAfter, $good, $bad) {
    $calls++;
    return ($worseAfter > 0 && $calls > $worseAfter ? $bad : $good)[$p] ?? [200, 'x', ''];
};
$site = function (string $name) use ($sb): string {
    $d = "$sb/home/acct/$name"; @mkdir("$d/wp-includes", 0755, true);
    file_put_contents("$d/wp-config.php", "<?php\n"); file_put_contents("$d/wp-load.php", "<?php\n"); file_put_contents("$d/index.php", "<?php\n");
    Database::query("INSERT OR REPLACE INTO cms_installs (cms_type, install_path, cpanel_user, domain) VALUES ('wordpress', ?, 'acct', ?)", [$d, "$name.example.test"]);
    return $d;
};
$DENY = "<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n";
$WP = "RewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n";
// A detection: the threat row the scan would have written for these bytes.
$found = function (string $f): int {
    return (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'SG.WP.lock_htaccess', 'threat_type' => 'backdoor', 'severity' => 'high',
        'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'status' => 'active', 'detail' => 't']);
};
$age = function (string $f, int $days) {
    Database::query("UPDATE prevent_actions SET at=at-? WHERE kind LIKE 'htaccess_clean%' AND path=?", [$days * 86400, $f]);
};
$DAY = 86400;

// ── R30: reinfected every 20 days, strikes still add up ────────────────────
$f = $site('every20') . '/.htaccess';
$res = [];
for ($k = 1; $k <= 4; $k++) {
    file_put_contents($f, $DENY . $WP);
    $res[] = HtaccessClean::clean($f, $found($f))['state'];
    $age($f, 20);
}
t_eq(['cleaned', 'cleaned', 'cleaned', 'replaced'], $res,
     'R30: cleaned every 20 days, the fourth time is strike 3 and replaced (a 30-day window never got there)');
t_eq('Quarantined after 3 strikes', HtaccessClean::row($f)['state'], 'and the panel says so');

// ── R30: 30 days in a row without reinfection end the run ──────────────────
$f = $site('quiet') . '/.htaccess';
for ($k = 1; $k <= 2; $k++) {
    file_put_contents($f, $DENY . $WP);
    HtaccessClean::clean($f, $found($f));
    $age($f, 1);
}
t_eq(2, HtaccessClean::strikes($f)['n'], 'two cleanings a day apart are one run of two');
$age($f, 30);
t_eq(0, HtaccessClean::strikes($f)['n'], 'R30: after 30 days without reinfection the strikes are clear');
t_eq(0, HtaccessClean::row($f)['strikes'], 'and the panel shows none');
file_put_contents($f, $DENY . $WP);
t_eq('cleaned', HtaccessClean::clean($f, $found($f))['state'], 'the next find is cleaned at once, as a first time');

// ── R30: struck out, then 30 quiet days: the stop ends with the run ────────
$f = $site('stopquiet') . '/.htaccess';
for ($k = 1; $k <= 4; $k++) { file_put_contents($f, $DENY . $WP); HtaccessClean::clean($f, $found($f)); $age($f, 1); }
t_ok(HtaccessClean::strikes($f)['stopped'], 'four cleanings in four days: stopped');
$age($f, 31);
t_ok(!HtaccessClean::strikes($f)['stopped'], 'R30: 30 days later with no reinfection the stop has ended too');
t_ok(HtaccessClean::row($f)['state'] !== 'Quarantined after 3 strikes', 'and the row no longer says struck out');

// ── R30: an administrator's undo does not clear a strike ───────────────────
$f = $site('adminundo') . '/.htaccess';
file_put_contents($f, $DENY . $WP); HtaccessClean::clean($f, $found($f)); $age($f, 1);
file_put_contents($f, $DENY . "# again\n" . $WP); HtaccessClean::clean($f, $found($f));
$last = Database::fetchOne("SELECT id FROM prevent_actions WHERE kind='htaccess_clean' AND status='done' AND path=? ORDER BY id DESC", [$f]);
t_ok(!empty(Prevent::undo((int) $last['id'], 'panel')['success']), 'the administrator undoes the second cleaning');
t_eq(2, HtaccessClean::strikes($f)['n'], 'R30: the undone cleaning still counts: an undo does not clear strikes');

// ── R31: a rollback is not a strike, and the same bytes wait ───────────────
$f = $site('rollback') . '/.htaccess';
$orig = $DENY . "# owner\n" . $WP;
file_put_contents($f, $orig);
$calls = 0; $worseAfter = 4;                       // asked 4 times before: fine; after: 500
$r = HtaccessClean::clean($f, $found($f));
$worseAfter = 0;
t_eq('undone', $r['state'], 'the site answered 500 after cleaning: put back');
t_eq($orig, (string) file_get_contents($f), 'with the original bytes');
t_eq(0, HtaccessClean::strikes($f)['n'], 'R31: a rollback is not a strike');
$act = Database::fetchOne("SELECT detail FROM prevent_actions WHERE kind='htaccess_clean' AND reverted_at IS NOT NULL AND path=?", [$f]);
t_contains((string) $act['detail'], HtaccessClean::ROLLBACK_TAG . SG_VERSION . ']', 'the rollback records the ServerScrub version that tried');

$r = HtaccessClean::clean($f, $found($f));
t_eq('undone', $r['state'], 'R31: found again with the same bytes and the same version: not tried again');
t_ok(strpos($r['why'], 'kept by the administrator') === false && strpos($r['why'], 'not tried again until the file or ServerScrub changes') !== false,
     'and it is not called "kept by the administrator": nobody kept it');
t_eq($orig, (string) file_get_contents($f), 'the file is left as it is');
t_eq('Cleaning undone', HtaccessClean::row($f)['state'], 'R34/R31: the row says "Cleaning undone", not "Kept by administrator"');

Database::query("UPDATE prevent_actions SET detail=REPLACE(detail, ?, ?) WHERE kind='htaccess_clean' AND path=?",
                [HtaccessClean::ROLLBACK_TAG . SG_VERSION . ']', HtaccessClean::ROLLBACK_TAG . '0.0.1]', $f]);
t_eq('cleaned', HtaccessClean::clean($f, $found($f))['state'], 'R31: after a ServerScrub update the same bytes are tried again');

$f = $site('rollback2') . '/.htaccess';
file_put_contents($f, $orig);
$calls = 0; $worseAfter = 4;
HtaccessClean::clean($f, $found($f));
$worseAfter = 0;
file_put_contents($f, $orig . "# the file changed\n");
t_eq('cleaned', HtaccessClean::clean($f, $found($f))['state'], 'R31: when the file changes it is tried again');

// ── An administrator's undo is still "kept" ────────────────────────────────
$f = $site('kept') . '/.htaccess';
file_put_contents($f, $orig);
HtaccessClean::clean($f, $found($f));
$last = Database::fetchOne("SELECT id FROM prevent_actions WHERE kind='htaccess_clean' AND status='done' AND path=? ORDER BY id DESC", [$f]);
Prevent::undo((int) $last['id'], 'panel');
t_eq('kept', HtaccessClean::clean($f, $found($f))['state'], 'bytes an administrator put back are still theirs');

HtaccessClean::$fetch = null;
