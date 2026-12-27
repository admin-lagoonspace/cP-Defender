<?php
/**
 * SERV-143: the WAF on a server that runs nginx and no Apache.
 *
 * Before: WAFInstaller looked only for Apache. On an AlmaLinux box serving
 * every site through nginx the card read "it needs Apache, and Apache is not
 * installed", and there was no WAF at all -- while the same rule set runs in
 * nginx through ModSecurity 3 and its connector.
 *
 * What this holds:
 *   - nginx without Apache is seen as nginx, and the WAF is offered only when
 *     the module the build script recorded is really there AND nginx is told
 *     to load it;
 *   - a module that failed to rebuild after an nginx update reads
 *     "WAF OFF: module rebuild failed: <reason>", never "enforcing";
 *   - the config written for nginx is one libmodsecurity can parse (no Apache
 *     containers, no IncludeOptional), with the same rule ids and mode;
 *   - nginx -t is the gate: refused means rolled back and nothing reloaded;
 *   - a cPanel server (Apache AND nginx) is unchanged: Apache still wins.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);
require_once "$repo/backend/lib/WAFInstaller.php";

$root = sys_get_temp_dir() . '/wafngx-' . getmypid() . '-' . mt_rand(10000, 99999);
$conf = "$root/etc/serverscrub/waf";
foreach (["$root/etc/nginx/conf.d", "$root/usr/sbin", "$root/usr/share/nginx/modules",
          "$conf/nginx", "$root/crs/rules", "$root/usr/local/lib/serverscrub-modsecurity/nginx"] as $d) {
    @mkdir($d, 0755, true);
}
touch("$root/usr/sbin/nginx");
file_put_contents("$root/etc/nginx/nginx.conf",
    "include /usr/share/nginx/modules/*.conf;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n");
// A CRS tree with rule files, so the claim is about the engine, not the rules.
file_put_contents("$root/crs/crs-setup.conf", "# OWASP_CRS/4.7.0\n");
foreach (['REQUEST-901-INITIALIZATION', 'REQUEST-942-APPLICATION-ATTACK-SQLI'] as $i => $f) {
    file_put_contents("$root/crs/rules/$f.conf", "SecRule ARGS \"@rx x\" \"id:9" . (10000 + $i) . ",phase:2,pass\"\n");
}

$so    = "$root/usr/local/lib/serverscrub-modsecurity/nginx/ngx_http_modsecurity_module-1.24.0.so";
$load  = "$root/usr/share/nginx/modules/zz-serverscrub-modsecurity.conf";
$state = function (array $s) use ($conf) {
    file_put_contents("$conf/nginx/state.json", json_encode($s + [
        'reason' => '', 'nginx_version' => '1.24.0', 'built_for' => '', 'failed_for' => '',
        'source' => 'built', 'module' => '', 'libmodsecurity' => '3.0.18', 'connector' => '1.0.5', 'at' => time(),
    ]));
};

$ran = [];
$nginxT = 0;   // exit code nginx -t answers with
$runner = function (string $cmd) use (&$ran, &$nginxT): array {
    $ran[] = $cmd;
    if (preg_match('/nginx["\']? -t$/', $cmd)) {
        return $nginxT === 0
            ? ['out' => 'nginx: configuration file /etc/nginx/nginx.conf test is successful', 'code' => 0]
            : ['out' => 'nginx: [emerg] "modsecurity_rules_file" directive Rules error. File: x. Line: 3. Column: 1.', 'code' => 1];
    }
    return ['out' => '', 'code' => 0];
};
WAFInstaller::setRunner($runner);
WAFInstaller::setRoot($root);
WAFInstaller::setConfDir($conf);
WAFInstaller::setCrsPath("$root/crs");

// ── 1. nginx, no Apache, no module yet ──────────────────────────────────────
$s = WAFInstaller::status();
t_eq('nginx', $s['server'], 'a server with nginx and no Apache is an nginx server, not "no web server"');
t_ok(strpos((string) $s['claim'], 'needs Apache') === false,
     'the card no longer says the WAF needs Apache on a server that runs nginx (the pre-SERV-143 answer)');
t_contains((string) $s['claim'], 'module for nginx is not installed',
     'with no module it says the nginx module is missing, and how to build it');
t_ok(empty($s['modsecurity_installed']) && empty($s['ready']), 'nothing is claimed installed or ready');
t_ok(empty($s['can_install']), 'and the panel install is not offered until the module exists');

// ── 2. A first build that failed ────────────────────────────────────────────
$state(['state' => 'failed', 'reason' => 'could not download libmodsecurity 3.0.18', 'failed_for' => '1.24.0']);
$s = WAFInstaller::status();
t_contains((string) $s['claim'], 'not available on this server',
     'a module that never built is "not available on this server", per the spec');
t_contains((string) $s['claim'], 'could not download libmodsecurity', 'with the build\'s own reason');

// ── 3. Built and loaded ─────────────────────────────────────────────────────
touch($so);
file_put_contents($load, "# ServerScrub WAF (managed)\nload_module $so;\n");
$state(['state' => 'ok', 'built_for' => '1.24.0', 'module' => $so]);
$s = WAFInstaller::status();
t_ok(!empty($s['modsecurity_installed']), 'a module the build recorded, that exists and is loaded, is installed');
t_eq('3.0.18', $s['modsecurity_version'], 'the version is libmodsecurity\'s, read from the state file');
t_contains((string) $s['engine'], 'nginx module', 'the panel names the engine it is reading');
t_eq('', $s['not_available'], 'and nothing says it is unavailable');

$ran = [];
$r = WAFInstaller::install();
t_ok(!empty($r['success']), 'the WAF installs into nginx: ' . ($r['error'] ?? ''));
$body = (string) @file_get_contents("$conf/serverscrub-waf.conf");
t_contains($body, 'SecRuleEngine DetectionOnly', 'a first install starts in DetectionOnly, as on Apache');
foreach (['<IfModule', '<LocationMatch', '<If ', '<Location ', 'IncludeOptional'] as $apacheOnly) {
    t_ok(strpos($body, $apacheOnly) === false,
         "the nginx config has no $apacheOnly: libmodsecurity refuses Apache syntax and nginx -t would fail");
}
// 30100 was in this list: it is the cookie-name bypass (Shakaal 4.42.1 #75), gone on Apache too.
foreach (['30103', '30108', '30110', '30111', '30112', '30113'] as $id) {
    t_contains($body, "id:$id", "ServerScrub's own rule $id is in the nginx config, as on Apache");
}
t_contains($body, 'Include ' . "$root/crs" . '/rules/*.conf', 'the rule set is included, so there is something to match');
t_contains($body, 'SecAuditLog /var/log/nginx/modsec_audit.log',
     'the audit log is where SELinux lets nginx write, or the events page stays empty');
$inc = "$root/etc/nginx/conf.d/zz-serverscrub-waf.conf";
$sw  = (string) @file_get_contents($inc);
t_contains($sw, 'modsecurity on;', 'the switch in conf.d turns the module on');
t_contains($sw, 'modsecurity_rules_file ' . "$conf/serverscrub-waf.conf;", 'and points it at our rules');
t_ok((bool) preg_grep('/nginx["\']? -t$/', $ran), 'nginx -t was run before anything was reloaded');
t_ok(in_array('systemctl reload nginx', $ran, true), 'and nginx, not Apache, was reloaded');
t_eq([], array_values(preg_grep('/apachectl|apache2ctl|httpd|restartsrv|\b(?:dnf|yum|apt-get)\b/', $ran)),
     'no Apache command and no package install ran on an nginx server');
t_eq('detectiononly', WAFInstaller::currentMode(), 'the mode is read back from the config nginx loads');
$s = WAFInstaller::status();
t_contains((string) $s['claim'], 'ONLY WATCHING, NOT BLOCKING', 'DetectionOnly is never shown as blocking');

// ── 3a. The regex match limit Apache's ModSecurity has built in ────────────
// ModSecurity 3 applies none unless told: a 147 KB Elementor-shaped save took
// 20 s and 400 KB over 60 s, each holding an nginx worker (and every
// connection on it) at full CPU. With 1500 the 147 KB save took 2.8 s.
$cfg = (string) file_get_contents("$conf/serverscrub-waf.conf");
t_ok((bool) preg_match('/^SecPcreMatchLimit 1500$/m', $cfg) && (bool) preg_match('/^SecPcreMatchLimitRecursion 1500$/m', $cfg),
     'the nginx config sets the 1500 regex match limit, or one large POST pins a worker for minutes');

// SELinux enforcing with httpd_execmem off silently denies PCRE's JIT: 445 KB
// took 25 s instead of 0.26 s. Decision (SERV-143 spec, 18 Dec): never flip
// the boolean by itself; the panel offers allow / undo, logged with who and
// when. The spec's inspection cap (16 KB, 128 KB with JIT) is REVERSED: it
// was the padding bypass of Shakaal 4.42.1 #74. The four assertions that
// pinned it here now hold the opposite, on purpose; what bounds the time is
// the Apache design (tests/test_waf_nginx_parity.php).
@mkdir("$root/sys/fs/selinux/booleans", 0755, true);
$bool = "$root/sys/fs/selinux/booleans/httpd_execmem";
file_put_contents("$root/sys/fs/selinux/enforce", "1");
file_put_contents($bool, "0 0");
$jit = WAFInstaller::regexJit();
t_ok($jit['applies'] && $jit['blocked'], 'enforcing SELinux without httpd_execmem is detected');
t_contains($jit['message'], 'WAF regex acceleration off (SELinux)', 'in the words the spec gives the panel');
t_eq([], array_values(preg_grep('/setsebool/', $ran)), 'detecting it changes nothing: no setsebool ran');
WAFInstaller::setMode('detectiononly');
$cfg = (string) file_get_contents("$conf/serverscrub-waf.conf");
t_ok((bool) preg_match('/^SecRequestBodyLimit 134217728$/m', $cfg),
     'without JIT the whole body is still read: at 16 KB, 20 KB of padding hid any payload');
t_ok(strpos($cfg, 'REQUEST_BODY_LENGTH "@gt 16384"') !== false && strpos($cfg, 'ctl:ruleRemoveById=930000-944999') !== false,
     'the slow OWASP rules stand down past 16 KB instead: 32 KB of one long value took 2.2 s without JIT');
t_ok(strpos($cfg, 'regex-jit: blocked') !== false, 'and records which way it was written');
require_once "$repo/backend/lib/WAFHealth.php";
WAFHealth::setProbe(function () { return 200; });
$hp = array_column(WAFHealth::check()['problems'] ?? [], 'severity', 'code');
t_eq('warning', $hp['regex_jit_off'] ?? '', 'the WAF health card shows it as a warning');
t_ok(!isset($hp['regex_jit_stale']), 'and the config matches the boolean');

// The one-click allow: setsebool, verified, logged with who, config rewritten.
$prev = $runner;
WAFInstaller::setRunner(function (string $cmd) use (&$ran, $prev, $bool): array {
    if (preg_match('/^setsebool -P httpd_execmem ([01])$/', $cmd, $m)) {
        $ran[] = $cmd; file_put_contents($bool, $m[1] . ' ' . $m[1]); return ['out' => '', 'code' => 0];
    }
    return $prev($cmd);
});
$ran = [];
$r = WAFInstaller::setRegexJit(true, 'panel:tester');
t_ok(!empty($r['success']) && in_array('setsebool -P httpd_execmem 1', $ran, true), 'allow runs setsebool -P httpd_execmem 1');
t_ok(!empty($r['jit']['allowed']), 'and reads the boolean back as on');
t_eq('panel:tester', $r['jit']['last_change']['who'] ?? '', 'who changed it is kept for the panel');
$cfg = (string) file_get_contents("$conf/serverscrub-waf.conf");
t_ok((bool) preg_match('/^SecRequestBodyLimit 134217728$/m', $cfg) && strpos($cfg, 'id:30143') !== false && strpos($cfg, 'id:30116') !== false,
     'with JIT the same is checked; many short arguments, which held a worker over 60 s, are refused by the flood rules, not left unread');
t_ok(strpos($cfg, 'regex-jit: available') !== false, 'and the config records that JIT is available');
t_ok(in_array('systemctl reload nginx', $ran, true), 'and nginx is reloaded, which recompiles the patterns with JIT');
t_eq('', WAFInstaller::regexJitWarning(), 'no warning once allowed');
$r = WAFInstaller::setRegexJit(false, 'panel:tester');
t_ok(!empty($r['success']) && in_array('setsebool -P httpd_execmem 0', $ran, true) && !empty($r['jit']['blocked']), 'undo turns it off again');
t_ok(strpos((string) file_get_contents("$conf/serverscrub-waf.conf"), 'regex-jit: blocked') !== false, 'and the config records it');
// Changed by hand since the config was written: reported, not silently wrong.
file_put_contents($bool, "1 1");
$hp = array_column(WAFHealth::check()['problems'] ?? [], 'severity', 'code');
t_eq('warning', $hp['regex_jit_stale'] ?? '', 'a boolean changed outside the panel is flagged until the config is reapplied');
// setsebool that does not take: reported as failed, nothing recorded.
WAFInstaller::setRunner(function (string $cmd) use (&$ran, $prev): array {
    if (strpos($cmd, 'setsebool') === 0) { $ran[] = $cmd; return ['out' => 'Could not change active booleans', 'code' => 1]; }
    return $prev($cmd);
});
$r = WAFInstaller::setRegexJit(false, 'panel:other');
t_ok(empty($r['success']) && strpos((string) $r['error'], 'did not change') !== false, 'a setsebool that did not take is a failure, not a success');
WAFInstaller::setRunner($prev);
file_put_contents($bool, "0 0");
file_put_contents("$root/sys/fs/selinux/enforce", "0");
t_ok(!WAFInstaller::regexJit()['applies'], 'SELinux permissive: nothing applies');
WAFInstaller::setMode('detectiononly');
t_ok(strpos((string) file_get_contents("$conf/serverscrub-waf.conf"), 'regex-jit: available') !== false, 'and the config says JIT is available');
$ran = [];

// ── 3a-2. A build without yajl reads no JSON ───────────────────────────────
// yajl is optional in the build; without it a JSON body reaches no rule and
// nothing said so.
$noJson = function () { return array_column(WAFHealth::check()['problems'] ?? [], 'severity', 'code')['nginx_no_json'] ?? ''; };
t_eq('', $noJson(), 'no JSON warning when the build does not say it cannot');
$was = (string) file_get_contents("$conf/nginx/state.json");
file_put_contents("$conf/nginx/state.json", json_encode(['json' => 'no'] + json_decode($was, true)));
t_eq('critical', $noJson(), 'a WAF that cannot read JSON is a health problem, not a green card');
file_put_contents("$conf/nginx/state.json", $was);

// ── 3b. nginx's body ceiling raised to the WAF's ───────────────────────────
// nginx answers 413 for bodies over client_max_body_size (default 1 MB) before
// ModSecurity sees them; the Apache WAF allows 128 MB. Elementor and
// WooCommerce uploads over 1 MB were refused by nginx, not by the WAF.
$lim = "$root/etc/nginx/conf.d/zz-serverscrub-limits.conf";
t_contains((string) @file_get_contents($lim), 'client_max_body_size 128m;',
     'the http-level default is raised to the WAF\'s 128 MB, matching SecRequestBodyLimit');
t_ok(strpos((string) @file_get_contents($inc), 'client_max_body_size') === false,
     'and it is not in the WAF switch, which is parked after an nginx update: uploads must not drop to 1 MB then');
// A server that sets its own limit is not an http-level one and does not count.
file_put_contents("$root/etc/nginx/conf.d/site.conf", "server {\n  listen 80;\n  client_max_body_size 8m;\n}\n");
t_eq(null, WAFInstaller::nginxHttpBodyLimitElsewhere('zz-serverscrub-limits.conf'),
     'a server block\'s own client_max_body_size is not mistaken for an http-level one');
// The operator's http-level setting wins, and a second one would be a duplicate nginx -t refuses.
file_put_contents("$root/etc/nginx/nginx.conf",
    "include /usr/share/nginx/modules/*.conf;\nevents {}\nhttp {\n    client_max_body_size 64m; # theirs\n    include /etc/nginx/conf.d/*.conf;\n}\n");
t_contains((string) WAFInstaller::nginxHttpBodyLimitElsewhere('zz-serverscrub-limits.conf'), '64m',
     'an http-level client_max_body_size already in nginx.conf is found');
$r = WAFInstaller::setMode('detectiononly');
t_ok(!empty($r['success']) && !is_file($lim),
     'and then ours is not written (two in one block is "directive is duplicate"): the operator\'s stays');
file_put_contents("$root/etc/nginx/nginx.conf",
    "include /usr/share/nginx/modules/*.conf;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n");
@unlink("$root/etc/nginx/conf.d/site.conf");
WAFInstaller::setMode('detectiononly');
t_ok(is_file($lim), 'without one, ours is written again');

// ── 3c. Custom rules reach nginx ───────────────────────────────────────────
// WAF::addCustomRule wrote to the Apache vendor folder and validated with
// apachectl: on nginx nothing loaded the rule.
require_once "$repo/backend/lib/WAF.php";
$cr = WAFInstaller::nginxCustomRulesPath();
t_contains((string) file_get_contents("$conf/serverscrub-waf.conf"), 'Include ' . $cr,
     'our nginx config Includes the custom rules file');
t_ok(is_file($cr), 'and the file exists, because libmodsecurity refuses an Include of a missing file');
t_eq($cr, WAF::customRulesPath(), 'custom rules are written where nginx\'s config reads them');
$ran = [];
$add = (new WAF())->addCustomRule('20050', 'sg-custom-probe', 'block');
t_ok(!empty($add['success']), 'a custom rule is added on nginx: ' . ($add['error'] ?? ''));
t_contains((string) file_get_contents($cr), 'id:20050', 'into the file nginx loads');
t_ok((bool) preg_grep('/nginx["\']? -t$/', $ran) && in_array('systemctl reload nginx', $ran, true),
     'checked with nginx -t and then nginx reloaded');
t_eq([], array_values(preg_grep('/apachectl|apache2ctl|httpd/', $ran)), 'no Apache command ran');
t_ok(!empty($add['live']), 'and reported live, because the WAF is on and nginx took the reload');
$nginxT = 1;
$before = (string) file_get_contents($cr);
$bad = (new WAF())->addCustomRule('20051', 'sg-other-probe', 'block');
t_ok(empty($bad['success']) && strpos((string) $bad['error'], 'nginx rejected the rule') === 0,
     'a rule nginx -t refuses is reported as refused by nginx');
t_eq($before, (string) file_get_contents($cr), 'and the file is put back as it was');
$nginxT = 0;

// ── 4. nginx -t refuses a mode change: rolled back, nothing reloaded ───────
$before = (string) file_get_contents("$conf/serverscrub-waf.conf");
$nginxT = 1;
$ran = [];
$r = WAFInstaller::setMode('on');
t_ok(empty($r['success']), 'a mode nginx refuses is not reported as set');
t_contains((string) ($r['error'] ?? ''), 'nginx rejected the change', 'the refusal is attributed to nginx, with its words');
t_eq($before, (string) file_get_contents("$conf/serverscrub-waf.conf"), 'the previous config is back on disk');
t_ok(!in_array('systemctl reload nginx', $ran, true), 'and nothing was reloaded');
t_eq('detectiononly', WAFInstaller::currentMode(), 'the mode shown is still the one in force');
$nginxT = 0;
$r = WAFInstaller::setMode('on');
t_ok(!empty($r['success']), 'the same change goes through when nginx -t accepts it');
t_contains((string) WAFInstaller::status()['claim'], 'enforcing', 'and only then does the card say enforcing');

// ── 4b. nginx -t says yes, the reload is refused: not "set" ────────────────
// A reload is a signal; a master that refuses the new configuration keeps its
// old workers and its old WAF. Seen on the test box. Same worker pids before
// and after = not taken.
@mkdir("$root/run", 0755, true);
file_put_contents("$root/run/nginx.pid", "4242\n");
$before = (string) file_get_contents("$conf/serverscrub-waf.conf");
$sameWorkers = function (string $cmd) use (&$ran, $runner): array {
    if ($cmd === 'pgrep -P 4242') { $ran[] = $cmd; return ['out' => "101\n102", 'code' => 0]; }
    return $runner($cmd);
};
WAFInstaller::setRunner($sameWorkers);
$r = WAFInstaller::setMode('detectiononly');
t_ok(empty($r['success']), 'a mode nginx did not take on reload is not reported as set');
t_contains((string) ($r['error'] ?? ''), 'did not take it on reload', 'and the operator is told the reload was refused');
t_eq($before, (string) file_get_contents("$conf/serverscrub-waf.conf"), 'the file is put back to the mode nginx is still running');
t_eq('on', WAFInstaller::currentMode(), 'so the mode shown is the one in force');
$n = 0;
WAFInstaller::setRunner(function (string $cmd) use (&$ran, &$n, $runner): array {
    if ($cmd === 'pgrep -P 4242') { $n++; return ['out' => $n === 1 ? "101\n102" : "103\n104", 'code' => 0]; }
    return $runner($cmd);
});
$r = WAFInstaller::setMode('detectiononly');
t_ok(!empty($r['success']), 'new workers after the reload: the change is reported as taken');
WAFInstaller::setRunner($runner);
WAFInstaller::setMode('on');
@unlink("$root/run/nginx.pid");

// ── 5. nginx updated, the guard parked the WAF ─────────────────────────────
// What nginx-waf.sh guard leaves: the load line commented out, the switch moved.
file_put_contents($load, "# ServerScrub: the WAF module is not loaded (nginx 1.26.0 is not the version the module was built for (1.24.0)).\n");
@rename($inc, "$conf/nginx/parked-switch.conf");
$state(['state' => 'rebuild_pending', 'nginx_version' => '1.26.0', 'built_for' => '1.24.0', 'module' => $so,
        'reason' => 'nginx was updated from 1.24.0 to 1.26.0; the WAF is off until the module is rebuilt for it']);
$s = WAFInstaller::status();
t_ok(empty($s['modsecurity_installed']), 'a parked module is not counted as installed');
t_ok(strpos((string) $s['claim'], 'enforcing') === false, 'and the card does not say enforcing while the mode file still says On');
t_contains((string) $s['claim'], 'WAF OFF', 'it says WAF OFF');
$ran = [];
$r = WAFInstaller::setMode('detectiononly');
t_ok(empty($r['success']) && $ran === [], 'a mode change is refused without touching nginx while the module is not loaded');

// ── 6. The rebuild failed ───────────────────────────────────────────────────
$state(['state' => 'failed', 'nginx_version' => '1.26.0', 'built_for' => '1.24.0', 'failed_for' => '1.26.0',
        'module' => $so, 'reason' => 'the nginx 1.26.0 module did not build: error: x']);
$s = WAFInstaller::status();
t_ok(strpos((string) $s['claim'], 'WAF OFF: module rebuild failed: the nginx 1.26.0 module did not build') === 0,
     'a failed rebuild reads "WAF OFF: module rebuild failed" with the reason, the spec\'s words');
t_ok(empty($s['ready']), 'and the engine is not ready');
require_once "$repo/backend/lib/WAFHealth.php";
WAFHealth::setProbe(function () { return 200; });
$h = WAFHealth::check();
$codes = array_column($h['problems'], 'severity', 'code');
t_eq('critical', $codes['nginx_module'] ?? '', 'the hourly WAF health check raises the failed rebuild as critical, so it reaches the panel');
t_ok(empty($h['ok']), 'and the WAF is not reported healthy');
WAFHealth::setProbe(null);

// ── 7. A load file that still names the module, but state says it failed ───
file_put_contents($load, "load_module $so;\n");
t_ok(empty(WAFInstaller::status()['modsecurity_installed']), 'state failed wins over a stale load line');

// ── 8. nginx.conf that does not include conf.d ─────────────────────────────
$state(['state' => 'ok', 'built_for' => '1.24.0', 'module' => $so]);
file_put_contents("$root/etc/nginx/nginx.conf", "events {}\nhttp { server { listen 80; } }\n");
t_contains((string) WAFInstaller::status()['claim'], 'does not include',
     'an nginx.conf with no conf.d include is refused with the reason, not written into');

// ── 9. cPanel: Apache and nginx both present -> Apache, unchanged ──────────
@mkdir("$root/etc/httpd/conf.d", 0755, true);
touch("$root/usr/sbin/httpd");
t_eq('apache', WAFInstaller::server(), 'with Apache present the rules stay in Apache (nginx is only the proxy there)');
t_ok(strpos((string) WAFInstaller::includePath(), '/etc/httpd/conf.d/') !== false, 'and the include goes to Apache, as before');
// Plain-Linux Apache on SELinux: EL8's mod_security 2.9.6 was as slow with
// httpd_execmem on as off, so nothing is offered and Apache's limits stand.
file_put_contents("$root/sys/fs/selinux/enforce", "1");
file_put_contents("$root/sys/fs/selinux/booleans/httpd_execmem", "0 0");
t_ok(!WAFInstaller::regexJit()['applies'], 'Apache on SELinux: the JIT switch is not offered, since it measurably changes nothing there');
t_ok(!WAFInstaller::regexJit()['blocked'], 'and no inspection cap is applied to Apache');

WAFInstaller::setRoot(null); WAFInstaller::setRunner(null); WAFInstaller::setConfDir(null); WAFInstaller::setCrsPath(null);
exec('rm -rf ' . escapeshellarg($root));
