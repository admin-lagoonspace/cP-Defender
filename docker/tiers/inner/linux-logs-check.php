<?php
// SERV-218, inside each distro: the flood guard on the web servers' own default logs.
// php linux-logs-check.php  (after linux-access-logs.sh sent the traffic)
require '/w/tests/assert.php';
$ctx = require '/w/tests/bootstrap.php';
require_once '/w/backend/lib/HttpFlood.php';
require_once '/w/backend/lib/WPLoginGuard.php';
$fx = $ctx['sandbox'] . '/selfip'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.5\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");
GoodBots::$digStub = function (array $a) { return []; };
Database::setSetting('hf_enabled', '1'); Database::setSetting('bf_whitelist', ''); Database::setSetting('hf_miss_threshold', '100');
$os = trim((string) shell_exec('. /etc/os-release; echo "$ID $VERSION_ID"'));
$logs = array_keys(SiteLogs::linuxLogs());
$ng = array_values(array_filter($logs, function ($p) { return strpos($p, '/var/log/nginx/') === 0; }));
$ap = array_values(array_filter($logs, function ($p) { return preg_match('#^/var/log/(httpd|apache2)/#', $p); }));
t_ok($ng !== [] && $ap !== [], "$os: the default nginx and Apache access logs are found: " . implode(' ', $logs));
// Read only if the web server alone can write them (LogTrust, Shakaal 64).
$read = HttpFlood::logFiles();
t_ok(array_intersect($ap, $read) !== [], "$os: the Apache logs are read");
// STAGE before: each distribution's own packaging -- Debian/Ubuntu (logrotate
// "create 0640 www-data adm") and EL8 (folder nginx:root 0770, "create 0664
// nginx root") -- lets the web server user write nginx's log, so any site could
// forge lines. Not read, and said in both panels: never a silent skip.
// STAGE after: install.sh made them root's; after a logrotate run and a reload
// nginx still writes them, and they are read on every distribution.
$stage = getenv('STAGE') ?: 'before';
$warn = SiteLogs::linuxWarnings();
$wpl = WPLoginGuard::logFiles()['logs'];
if ($stage === 'before' && getenv('NGINX_LOG') === 'refused') {
    $why = (string) ($warn[$ng[0] ?? '/none'] ?? '');
    t_ok(array_intersect($ng, $read) === [] && preg_match('/www-data|nginx|web server user|can be changed by an account|not root/', $why),
         "$os: before the installer, nginx's log is writable by the web server user, so NOT read: $why");
    t_ok(isset(HttpFlood::status()['log_warnings'][$ng[0]]) && isset(WPLoginGuard::panel()['log_warnings'][$ng[0]]),
         "$os: and both the flood and WP login panels say so (no silent skip)");
} else {
    t_ok(array_intersect($ng, $read) !== [] && $warn === [], "$os: ($stage) the nginx log is read, no warning: " . json_encode($warn));
    t_ok(array_intersect($ng, $wpl) !== [] && array_intersect($ap, $wpl) !== [], "$os: ($stage) the WP login guard reads nginx and Apache too (was cPanel-only)");
}
if ($stage === 'after') {
    foreach ($ng as $f) {
        $st = stat($f);
        t_ok($st['uid'] === 0 && ($st['mode'] & 0022) === 0 && $st['size'] > 0,
             "$os: after logrotate and a reload, $f is root's, not group/other-writable, and nginx writes it: uid {$st['uid']} mode " . decoct($st['mode'] & 0777) . " size {$st['size']}");
    }
    $c = WPLoginGuard::collect();
    t_ok($c['hits'] >= 30, "$os: WP sign-in tries in nginx's and Apache's default logs are counted: " . json_encode($c));
}
$res = HttpFlood::analyse();
$k = []; foreach ($res['findings'] as $f) { $k[$f['ip']][] = $f['kind']; }
echo "  $os: read ", $res['scanned'], ' lines from ', $res['logs'], ' log(s); findings ', json_encode($k), "\n";
t_ok(in_array('scanner', $k['192.0.2.20'] ?? [], true), "$os: a 404 storm on nginx and Apache is found (the flood guard read nothing here before)");
t_ok(!isset($k['192.0.2.21']), "$os: a real visitor is not");
t_ok(!isset($k['66.249.66.1']), "$os: nor Googlebot from its published range");
if (class_exists('ShellProbes')) {
    t_ok(in_array('shell_probe', $k['192.0.2.22'] ?? [], true), "$os: web-shell path probes are found (SERV-217)");
} else {
    echo "  $os: (the SERV-217 probe check runs once bug-serv-217 is merged)\n";
}
