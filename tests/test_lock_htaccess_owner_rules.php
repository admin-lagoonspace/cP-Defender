<?php
/**
 * An owner's .htaccess holding the lock is flagged, not quarantined (SERV-81, defect part).
 *
 * Found while specifying .htaccess cleaning, proven in docker on 4.40.1: the
 * "only the lock" test took any rewrite or allow/deny line as the attacker's,
 * so three genuine files were judged the whole lock and moved with the
 * owner's rules in them: a 410 rule, WordPress's rewrites without their
 * BEGIN/END lines, and an IP limit on wp-login.php. A site losing its
 * rewrites answers 404 on every page but the home page. Those files now stay,
 * flagged. Removing only the lock lines (the cleaning) is not built here.
 * Inert text only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$LOCK = "<FilesMatch \".(py|exe|phtml|php|PHP|php7|php8|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
      . "<FilesMatch \".*\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n"
      . "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n</IfModule>\nOptions -Indexes\n";
$SERV39 = "<FilesMatch \".(py|exe|php|suspected)$\">\nOrder allow,deny\nDeny from all\n</FilesMatch>\n"
        . "<FilesMatch \"^(index.php)$\">\nOrder allow,deny\nAllow from all\n</FilesMatch>\n";
t_ok(Heuristics::lockHtaccessWhole($LOCK), 'the December lock alone is still the whole lock, still moved');
t_ok(Heuristics::lockHtaccessWhole($SERV39), 'the October form alone too');
$wp = "RewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n";
foreach ([
    'an owner\'s 410 rule'                  => $LOCK . "RewriteRule ^old-page/?$ - [G]\n" . $wp,
    'WordPress rewrites without markers'    => $LOCK . $wp,
    'an IP limit on wp-login.php'           => $LOCK . "<Files wp-login.php>\nOrder deny,allow\nDeny from all\nAllow from 192.0.2.10\n</Files>\n",
] as $what => $c) {
    t_eq('lock_htaccess', Heuristics::kitHtaccess($c), "the lock is still found beside $what");
    t_ok(!Heuristics::lockHtaccessWhole($c), "with $what the file is the owner's too: flagged and left, not moved (4.40.1 moved it)");
}
// Through the policy: the file is left where it is.
$sb = str_replace('\\', '/', $ctx['sandbox']);
$f = "$sb/home/acct/public_html/.htaccess";
@mkdir(dirname($f), 0755, true);
file_put_contents($f, $LOCK . $wp);
$id = (int) ThreatStore::record(['file_path' => $f, 'threat_name' => 'SG.Prevent.lock_htaccess', 'threat_type' => 'backdoor',
    'severity' => 'high', 'hash' => hash_file('sha256', $f), 'size' => filesize($f), 'status' => 'active', 'detail' => 'test']);
Database::setSetting('auto_quarantine', '1');
(new Scanner())->applyThreatPolicy($f, $id, 'high', 'SG.Prevent.lock_htaccess');
clearstatcache();
t_ok(is_file($f) && strpos((string) file_get_contents($f), 'RewriteRule . /index.php') !== false,
     'the site keeps its .htaccess and its rewrites: every page but the home page keeps working');
