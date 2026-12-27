<?php
/**
 * SERV-143: the waf-nginx Docker scenario failed 29 checks, 27 of them "in
 * Watching mode nothing is logged".
 *
 * The product was right and the scenario was looking in the wrong place.
 * ModSecurity 3 in nginx writes a match that refuses nothing (every match in
 * Watching / DetectionOnly) through its log callback at NGX_LOG_INFO, below
 * nginx's default error_log level; only a refusal reaches error.log, at
 * NGX_LOG_ERR. The scenario read rule ids from error.log alone. The audit log,
 * which WAF.php reads, had them: "[watching] sqli ... 200 942100 942190
 * 942270 942360 949110". The other two were a 900-item menu posted to
 * wp-admin/nav-menus.php, a script the test site did not have (404).
 * After the fix: WAFNGINX pass 142 fail 0.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$s = str_replace("\r\n", "\n", (string) file_get_contents($ctx['repo'] . '/docker/waf-nginx.sh'));
t_ok(preg_match('#^AUDIT=/var/log/nginx/modsec_audit\.log$#m', $s) === 1, 'the scenario reads the audit log WAF.php reads');
t_ok(preg_match('#^ids\(\) .*\n\s*\{ grep -aoh [^\n]*/var/log/nginx/error\.log "\$AUDIT"#m', $s) === 1,
     'rule ids come from error.log and the audit log: error.log alone has no Watching-mode match');
t_eq(0, preg_match_all('#IDS=\$\( \{ grep -ao#', $s), 'no check still reads error.log alone');
t_eq(3, preg_match_all('#IDS=\$\(ids\)#', $s), 'every check takes its ids from ids()');
t_ok(strpos($s, 'cp $W/index.php $W/wp-admin/nav-menus.php') !== false && strpos($s, 'cp $W/index.php $W/wp-admin/post.php') !== false,
     'the scripts requests are sent to exist: a 404 is not "passed on"');
$wp = str_replace("\r\n", "\n", (string) file_get_contents($ctx['repo'] . '/backend/lib/WAF.php'));
t_ok(strpos($wp, "'/var/log/nginx/modsec_audit.log'") !== false, 'and the product reads that same audit log on nginx');
