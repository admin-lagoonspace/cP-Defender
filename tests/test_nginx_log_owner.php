<?php
/**
 * SERV-218: off cPanel, nginx's access logs could be written by every site,
 * so the flood guard and WP login guard could not believe them.
 *
 * Debian and Ubuntu rotate them with "create 0640 www-data adm" (www-data is
 * the user sites' PHP runs as); Rocky 8 makes /var/log/nginx nginx:root 0770
 * and rotates with "create 0664 nginx root". LogTrust refused those logs, and
 * three of the four distributions read no nginx log at all -- with nothing in
 * the panel to say so. Now install.sh makes them root's (nginx's master runs
 * as root and opens them), changes logrotate's "create" to root and its reopen
 * (USR1, which chowns the logs back to the worker user -- seen on Debian 12)
 * to a reload; uninstall.sh puts the originals back. A log still not root's is
 * named in both panels. Real distributions: docker/tiers/linux-access-logs.sh.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/NginxLogOwner.php';
require_once $ctx['repo'] . '/backend/lib/WPLoginGuard.php';

$deb = "/var/log/nginx/*.log {\n\tdaily\n\tcreate 0640 www-data adm\n\tsharedscripts\n\tpostrotate\n\t\tinvoke-rc.d nginx rotate >/dev/null 2>&1\n\tendscript\n}\n";
$el  = "/var/log/nginx/*log {\n    create 0664 nginx root\n    daily\n    postrotate\n        /bin/kill -USR1 `cat /run/nginx.pid 2>/dev/null` 2>/dev/null || true\n    endscript\n}\n";
foreach (['debian' => [$deb, 'adm'], 'rocky8' => [$el, 'root']] as $n => [$conf, $grp]) {
    $new = (string) NginxLogOwner::rewrite($conf);
    t_ok(strpos($new, "create 0640 root $grp") !== false && !preg_match('/create\s+\d+\s+(www-data|nginx)\s/', $new),
         "$n: logrotate creates the new log as root's, keeping the distribution's group $grp -- else the first rotation undoes the install");
    t_ok(strpos($new, 'kill -HUP') !== false && strpos($new, 'invoke-rc.d nginx rotate') === false && !preg_match('/^\s*\/bin\/kill -USR1/m', $new),
         "$n: nginx is reloaded, not reopened: a reopen chowns every log back to the worker user");
    t_ok(strpos($new, 'kill -USR1') !== false, "$n: when nginx's config does not test clean the reopen is kept, so logging never stops");
    t_eq(null, NginxLogOwner::rewrite($new), "$n: a second install changes nothing (marked)");
    t_ok(substr_count($new, "\n") === substr_count($conf, "\n") + 1, "$n: only the two lines and the marker change");
}
t_eq(null, NginxLogOwner::rewrite("/var/log/other/*.log {\n daily\n}\n"), 'a file with neither line is left alone');

// apply/restore on a sandbox tree: the state is kept before anything changes,
// and restore puts back the logrotate file the install found.
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/ngl';
@mkdir("$sb/var/log/nginx", 0755, true); @mkdir("$sb/etc/logrotate.d", 0755, true);
file_put_contents("$sb/var/log/nginx/access.log", "x\n");
file_put_contents("$sb/etc/logrotate.d/nginx", $deb);
NginxLogOwner::$root = $sb; NginxLogOwner::$stateFile = "$sb/state.json";
SiteLogs::$dirs = [];
$r = NginxLogOwner::apply();
t_ok($r['done'] && is_file("$sb/state.json"), 'the originals are kept before anything is changed: ' . implode(' | ', $r['lines']));
t_ok(strpos((string) file_get_contents("$sb/etc/logrotate.d/nginx"), NginxLogOwner::MARK) !== false, 'the installed logrotate file is ours');
NginxLogOwner::apply();
$st = json_decode((string) file_get_contents("$sb/state.json"), true);
t_eq($deb, $st['logrotate'], 'a second install keeps the FIRST original, not our own rewrite -- else uninstall restores ours');
NginxLogOwner::restore();
t_eq($deb, file_get_contents("$sb/etc/logrotate.d/nginx"), 'uninstall puts back the logrotate file exactly');
t_ok(!is_file("$sb/state.json"), 'and forgets the state');
t_eq(['nginx access logs: nothing to restore'], NginxLogOwner::restore(), 'uninstall with nothing changed changes nothing');
SiteLogs::$dirs = ["$sb/domlogs"]; @mkdir("$sb/domlogs");
t_ok(!NginxLogOwner::apply()['done'], 'on cPanel (its own log folders) nothing is changed');
SiteLogs::$dirs = [];

// The panels: a web server log not believed is named, never skipped quietly.
t_ok(strpos(t_fn_body(file_get_contents($ctx['repo'] . '/backend/lib/HttpFlood.php'), 'status', 'php'), "'log_warnings'") !== false
     && strpos(t_fn_body(file_get_contents($ctx['repo'] . '/backend/lib/WPLoginGuard.php'), 'panel', 'php'), "'log_warnings'") !== false,
     'both the flood and the WP login panel carry the logs that are not read');
$app = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_ok(substr_count($app, 'logTrustWarn(d.log_warnings)') === 2, 'and both cards show them');
t_ok(strpos(t_fn_body(file_get_contents($ctx['repo'] . '/backend/lib/WPLoginGuard.php'), 'logFiles', 'php'), 'SiteLogs::linuxLogs()') !== false,
     'the WP login guard reads the default Linux logs too (it read cPanel folders only)');
$is = (string) file_get_contents($ctx['repo'] . '/install.sh');
$un = (string) file_get_contents($ctx['repo'] . '/uninstall.sh');
t_ok(strpos($is, 'nginx-logs apply') !== false && strpos($un, 'nginx-logs restore') !== false
     && strpos($is, 'nginx-logs apply') > strpos($is, 'section "Pre-install cleanup"'),
     'install (and so every upgrade, via --register-only) applies it, uninstall restores it');
NginxLogOwner::$root = ''; NginxLogOwner::$stateFile = null; SiteLogs::$dirs = null;
