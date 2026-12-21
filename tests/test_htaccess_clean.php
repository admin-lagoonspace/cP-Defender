<?php
/**
 * The attacker's lock is removed from a site's own .htaccess; the owner's rules stay (SERV-81).
 *
 * The lock (a FilesMatch denying every PHP file, an allow list of the
 * attacker's names, often inside its own BEGIN/END section) was found in
 * sites' own .htaccess beside the owner's 410 rules, rewrites and address
 * limits. Until 4.41.3 such a file was moved whole (the owner's rules with
 * it) or flagged and left (the site stayed blocked: admin-ajax.php answered
 * 403). Now only the attacker's blocks go, every other byte stays, the site
 * is asked before and after and put back if it answers worse, and a file
 * that keeps coming back stops after three cleanings with one critical
 * alert. Inert text, example.test, 192.0.2.0/24 only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/PreventReport.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);
putenv("SG_HOME_ROOT=$sb/home");
Database::setSetting('auto_prevent', '1');
Database::setSetting('auto_quarantine', '1');
Database::setSetting('htaccess_clean', '1');
new CMSGuard();
$answers = ['/' => [200, 'home', ''], '/wp-login.php' => [200, 'login', ''], '/wp-admin/admin-ajax.php' => [403, 'Forbidden', ''], '/wp-json/' => [403, 'Forbidden', '']];
$after = ['/' => [200, 'home', ''], '/wp-login.php' => [200, 'login', ''], '/wp-admin/admin-ajax.php' => [400, '0', ''], '/wp-json/' => [200, '{}', '']];
$phase = 'before';
HtaccessClean::$fetch = function (string $host, string $p) use (&$phase, &$answers, &$after) {
    return ($phase === 'before' ? $answers : $after)[$p] ?? [200, 'x', ''];
};
$site = function (string $name) use ($sb): string {
    $d = "$sb/home/acct/$name"; @mkdir("$d/wp-includes", 0755, true);
    file_put_contents("$d/wp-config.php", "<?php\n"); file_put_contents("$d/wp-load.php", "<?php\n"); file_put_contents("$d/index.php", "<?php\n");
    Database::query("INSERT OR REPLACE INTO cms_installs (cms_type, install_path, cpanel_user, domain) VALUES ('wordpress', ?, 'acct', ?)", [$d, "$name.example.test"]);
    return $d;
};
$DENY = "<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n";
$ALLOW = "<FilesMatch \"^(index.php|wp-login.php|lock360.php|about.php)$\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n";
$WP = "RewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n";
$apply = function (string $f, int $job = 1) {
    $id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'SG.WP.lock_htaccess', 'threat_type' => 'backdoor', 'severity' => 'high',
        'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'status' => 'active', 'detail' => 't']);
    $r = (new Scanner())->applyThreatPolicy($f, $id, 'high', 'SG.WP.lock_htaccess', $job);
    clearstatcache();
    return [$r, $id];
};

// AC1: the example's structure.
$d = $site('ac1'); $f = "$d/.htaccess";
$own = "# owner\nRedirect 410 /old-page\nDirectoryIndex index.php index.html\n";
file_put_contents($f, $own . $DENY . $ALLOW . $WP . "# BEGIN 0x5a\n<IfModule mod_rewrite.c>\n" . $DENY . "</IfModule>\n# END 0x5a\n");
@chmod($f, 0444);
$mode = fileperms($f) & 0777;
$phase = 'before';
[$r, $id] = (function () use ($apply, $f, &$phase) { $phase = 'before'; return $apply($f); })();
t_eq('cleaned', $r['action'] ?? null, 'AC1: the file is cleaned, not moved and not only flagged');
t_eq($own . $WP, (string) file_get_contents($f), 'AC1: every byte of the owner\'s rules stays, in order; the lock, the allow list and the attacker\'s section are gone');
t_eq($mode, fileperms($f) & 0777, 'AC1: the mode is kept (' . decoct($mode) . ')');
$act = Database::fetchOne("SELECT * FROM prevent_actions WHERE kind='htaccess_clean' AND status='done' AND path=?", [$f]);
t_ok($act && strpos((string) $act['detail'], 'Deny from all') !== false, 'the removed text is on the record');
t_eq('resolved', Database::fetchOne('SELECT status FROM threats WHERE id=?', [$id])['status'] ?? null, 'the finding leaves the active count, as "Cleaned"');

// The three cases 4.40.1 moved whole.
foreach (['410' => "RewriteRule ^old-page/?$ - [G]\n" . $WP, 'unmarked WordPress' => $WP,
          'IP limit on wp-login.php' => "<Files wp-login.php>\nOrder deny,allow\nDeny from all\nAllow from 192.0.2.10\n</Files>\n"] as $k => $keep) {
    $d = $site('c' . md5($k)); $f = "$d/.htaccess";
    file_put_contents($f, $DENY . $ALLOW . $keep);
    [$r] = $apply($f);
    t_eq($keep, (string) file_get_contents($f), "$k: cleaned, the owner's rules kept byte for byte");
}

// Lock only: quarantined as before.
$d = $site('only'); $f = "$d/.htaccess";
file_put_contents($f, $DENY . $ALLOW);
t_eq(false, HtaccessClean::plan($DENY . $ALLOW)['ok'], 'only the lock: nothing to keep, so no cleaning');

// AC3: the attacker's section held the only rewrites: the standard block is added.
$p = HtaccessClean::plan("# php -- BEGIN cPanel-generated handler, do not edit\nAddHandler application/x-httpd-ea-php81 .php .php8 .phtml\n# php -- END cPanel-generated handler, do not edit\n# BEGIN zz\n<IfModule mod_rewrite.c>\n$WP</IfModule>\n$DENY# END zz\n");
t_ok($p['ok'] && $p['added'] !== '' && strpos($p['out'], 'RewriteRule . /index.php [L]') !== false && strpos($p['out'], 'AddHandler') !== false,
     'AC3: the section went, the cPanel handler stayed, and the standard WordPress block was added and shown as added');

// Refused, with the reason.
t_contains(HtaccessClean::plan("<IfModule x>\n$DENY")['why'], 'never closed', 'unbalanced sections: not edited');
t_contains(HtaccessClean::plan("<FilesMatch \".(php|phtml)$\">\nOrder deny,allow\nDeny from all\nAllow from 192.0.2.5\n</FilesMatch>\n$WP")['why'],
           'other rules or conditions', 'a PHP block with an address condition: not edited');
t_contains(HtaccessClean::plan("RewriteEngine On\nRewriteRule ^x$ y [L]\\\n$DENY")['why'], 'continues', 'a line continuation: not edited');

// Worse after: put back.
$d = $site('worse'); $f = "$d/.htaccess"; $orig = $DENY . $WP;
file_put_contents($f, $orig);
$after0 = $after; $after['/'] = [500, 'Internal Server Error', ''];
[$r] = (function () use ($apply, $f, &$phase) { $phase = 'after'; return [null]; })();
$phase = 'before';
HtaccessClean::$fetch = function (string $host, string $p) use (&$n, $answers, $after) { $n++; return ($n <= 4 ? $answers : $after)[$p]; };
$n = 0;
[$r] = $apply($f);
t_eq($orig, (string) file_get_contents($f), 'the site answered 500 after: the original bytes are back');
t_contains((string) ($r['reason'] ?? ''), 'Cleaning undone', 'and it says so, with the answer');
$after = $after0;

// The monitor (no scan job) queues; the scheduler cleans.
$d = $site('queued'); $f = "$d/.htaccess";
file_put_contents($f, $DENY . $WP);
HtaccessClean::$fetch = function (string $host, string $p) use ($answers) { return $answers[$p]; };
[$r] = $apply($f, 0);
t_ok(strpos((string) file_get_contents($f), 'Deny from all') !== false && strpos((string) ($r['reason'] ?? $r['error'] ?? ''), 'Waiting to clean') !== false,
     'from the monitor it is queued, not cleaned while the monitor waits');
t_eq(1, HtaccessClean::runQueue(30)['cleaned'], 'the scheduler cleans it');
t_eq($WP, (string) file_get_contents($f), 'with the same result');

// Three strikes.
$d = $site('strikes'); $f = "$d/.htaccess";
// Changed on purpose (R28, branch fix/serv-81-panel): strike 3 now
// quarantines and replaces instead of only stopping; was
// ['cleaned', 'cleaned', 'cleaned', 'stopped'] for four detections.
$HANDLER = "# php -- BEGIN cPanel-generated handler, do not edit\n# Set the \u{201C}ea-php82\u{201D} package as the default \u{201C}PHP\u{201D} programming language.\n<IfModule mime_module>\n  AddHandler application/x-httpd-ea-php82 .php .php8 .phtml\n</IfModule>\n# php -- END cPanel-generated handler, do not edit\n";
for ($k = 1; $k <= 5; $k++) {
    file_put_contents($f, $DENY . $WP . $HANDLER);
    Database::query("UPDATE prevent_actions SET at=at-7200 WHERE kind LIKE 'htaccess_clean%' AND path=?", [$f]);
    $res[$k] = HtaccessClean::clean($f, 0)['state'];
    if ($k === 4) { $replaced = (string) file_get_contents($f); }
    if ($k === 4) { Database::query("UPDATE prevent_actions SET at=at+7200 WHERE kind='htaccess_clean_stop' AND path=?", [$f]); }
}
t_eq(['cleaned', 'cleaned', 'cleaned', 'replaced', 'stopped'], array_values($res),
     'cleaned three times; at strike 3 quarantined and replaced; then at most one replacement a day');
t_contains($replaced, "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\n", 'R28: single-site WordPress gets the standard WordPress block');
t_contains($replaced, 'AddHandler application/x-httpd-ea-php82 .php .php8 .phtml', 'and keeps cPanel\'s PHP handler section, so the PHP version stays');
t_ok(strpos($replaced, 'Deny from all') === false, 'and holds none of the attacker\'s lines');
t_eq(1, count(Database::fetchAll("SELECT id FROM security_events WHERE type='htaccess_reinfected' AND severity='critical' AND target=?", [$f])), 'with one critical alert');
t_eq('Quarantined after 3 strikes', HtaccessClean::row($f)['state'], 'R34: the panel says "Quarantined after 3 strikes"');
t_eq('left the active count', HtaccessClean::row($f)['counts'], 'and it leaves the active count');
HtaccessClean::startAgain($f, 'test');
file_put_contents($f, $DENY . $WP);
t_eq('cleaned', HtaccessClean::clean($f, 0)['state'], '"Start again" clears the strikes: the next find is cleaned at once');

// R28: a file with access rules gets our last cleaned version, never a guessed one.
$d3 = $site('strikes-acl'); $f3 = "$d3/.htaccess";
$ACL = "<Files wp-login.php>\nOrder deny,allow\nDeny from all\nAllow from 192.0.2.10\n</Files>\n";
for ($k = 1; $k <= 4; $k++) {
    file_put_contents($f3, $DENY . $ACL . $WP);
    Database::query("UPDATE prevent_actions SET at=at-7200 WHERE kind LIKE 'htaccess_clean%' AND path=?", [$f3]);
    $r3 = HtaccessClean::clean($f3, 0)['state'];
}
t_eq('replaced', $r3, 'strike 3 on a file with an address limit is replaced too');
t_eq($ACL . $WP, (string) file_get_contents($f3), 'R28: with access rules, the replacement is our last cleaned version: the address limit stays');
file_put_contents($f, $DENY . $WP);
Database::query("UPDATE prevent_actions SET at=at-60 WHERE kind='htaccess_clean' AND path=?", [$f]);
$d2 = $site('wait'); $f2 = "$d2/.htaccess"; file_put_contents($f2, $DENY . $WP);
HtaccessClean::clean($f2, 0); file_put_contents($f2, $DENY . $WP);
t_eq('waiting', HtaccessClean::clean($f2, 0)['state'], 'infected again within 5 minutes of a cleaning: it waits');

// Undo: the exact bytes are then the administrator's.
$d = $site('undo'); $f = "$d/.htaccess"; $orig = $DENY . "# mine\n" . $WP;
file_put_contents($f, $orig);
HtaccessClean::clean($f, 0);
$a = Database::fetchOne("SELECT id FROM prevent_actions WHERE kind='htaccess_clean' AND status='done' AND path=? ORDER BY id DESC", [$f]);
t_ok(!empty(Prevent::undo((int) $a['id'])['success']) && (string) file_get_contents($f) === $orig, 'one click puts the exact bytes back');
t_eq('kept', HtaccessClean::clean($f, 0)['state'], 'and those bytes are not cleaned again: kept by the administrator');

// A billing system's folder: never automatic.
$d = $site('bill'); @mkdir("$d/modules/gateways", 0755, true); file_put_contents("$d/configuration.php", "<?php\n");
file_put_contents("$d/.htaccess", $DENY . $WP);
t_eq('held', HtaccessClean::clean("$d/.htaccess", 0)['state'], 'a billing system\'s folder is held for "Clean now"');
t_eq('cleaned', HtaccessClean::clean("$d/.htaccess", 0, true)['state'], '"Clean now" cleans it');

// Setting off: today's flagging.
Database::setSetting('htaccess_clean', '0');
$d = $site('off'); $f = "$d/.htaccess"; file_put_contents($f, $DENY . $WP);
[$r] = $apply($f);
t_ok(is_file($f) && strpos((string) file_get_contents($f), 'Deny from all') !== false, 'with the setting off the file is flagged and left, never quarantined');
Database::setSetting('htaccess_clean', '1');
HtaccessClean::$fetch = null;

// 11-15: a back door the lock was blocking is contained first; one that cannot be holds it.
Database::setSetting('htaccess_clean', '1');
HtaccessClean::$fetch = function (string $host, string $p) use ($answers) { return $answers[$p]; };
$d = $site('exposed'); $f = "$d/.htaccess"; @mkdir("$d/wp-content/uploads", 0755, true);
$bd = "$d/wp-content/uploads/x.php";
if (!t_hostile_skip('back doors the lock was blocking')) {
    $bdc = "<?php ev" . "al(base64_" . "decode(\$_POST['x']));\n";
    file_put_contents($bd, $bdc);
    file_put_contents($f, $DENY . $WP);
    $r = HtaccessClean::clean($f, 0);
    t_ok(!is_file($bd), 'the back door the lock was blocking is contained before the lock goes');
    t_eq('cleaned', $r['state'], 'then the file is cleaned');
    $d = $site('named'); $f = "$d/.htaccess";
    file_put_contents("$d/lock360.php", $bdc);
    $e = HtaccessClean::exposure($d, explode("\n", $ALLOW), 0);
    t_ok($e['hold'] === '' && count($e['reported']) === 1, 'a file the attacker\'s own allow list names is reported, and does not hold the cleaning');
}

// R35: the morning report lists the lines removed.
$rep = PreventReport::build(time() + 1);
t_contains($rep['body'], 'Lock lines removed from a site\'s own .htaccess', 'the morning report says which .htaccess files were cleaned');
t_contains($rep['body'], 'Deny from all', 'and what was removed, as plain text');
