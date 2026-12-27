<?php
/**
 * SERV-143: backend/install/nginx-waf.sh, run for real against a fake nginx.
 *
 * The one failure that matters with a built nginx module: a module built for
 * nginx 1.24.0 is refused by nginx 1.26.0 ("module ... version 1024000
 * instead of 1026000"), nginx -t fails, and the first restart after a package
 * update takes every site on the server down. The script's answer:
 *
 *   guard  (ExecStartPre, before every nginx start) parks the WAF when the
 *          module on disk is not for the nginx on disk, and never fails;
 *   check  (package hook, hourly) rebuilds when the version changed -- at
 *          most once per nginx version, so a failed build is not repeated
 *          every hour;
 *   build  failing leaves nginx without the WAF and says why.
 *
 * On AlmaLinux 8 (18 Dec 2026) the guard and the build were exercised against
 * real nginx 1.14.1 -> 1.16.1; this pins the decisions without a compiler.
 * SS_NGX_NO_PM / SS_NGX_NO_SYSTEMD keep the script from touching the host.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
$script = "$repo/backend/install/nginx-waf.sh";

function ngx_find_bash(): string
{
    foreach (['/bin/bash', '/usr/bin/bash', 'C:/Program Files/Git/bin/bash.exe',
              'C:/Program Files (x86)/Git/bin/bash.exe'] as $c) {
        if (!is_file($c)) { continue; }
        $out = []; $rc = 1;
        @exec(escapeshellarg($c) . ' -c "echo ok" 2>&1', $out, $rc);
        if ($rc === 0 && trim(implode('', $out)) === 'ok') { return $c; }
    }
    return '';
}

$bash = ngx_find_bash();
t_ok($bash !== '', 'a bash that runs was found; without one nothing below ran, which is a failure, not a pass');
if ($bash === '') { return; }

$R = str_replace('\\', '/', sys_get_temp_dir()) . '/ngxwaf-' . getmypid() . '-' . mt_rand(1000, 9999);
foreach (['etc/nginx/conf.d', 'usr/share/nginx/modules', 'usr/sbin', 'etc/serverscrub/waf/nginx',
          'usr/local/lib/serverscrub-modsecurity/nginx', 'tmp', 'unit', 'etc/cron.d'] as $d) {
    @mkdir("$R/$d", 0755, true);
}
// Fake nginx: version from a file, nginx -t exit code from a file.
file_put_contents("$R/ver", "1.24.0");
file_put_contents("$R/trc", "0");
file_put_contents("$R/usr/sbin/nginx",
    "#!/bin/bash\ncase \"\$1\" in\n  -v) echo \"nginx version: nginx/\$(cat $R/ver)\" >&2 ;;\n"
  . "  -t) exit \$(cat $R/trc) ;;\n  -s) exit 0 ;;\nesac\n");
chmod("$R/usr/sbin/nginx", 0755);
file_put_contents("$R/etc/nginx/nginx.conf",
    "include /usr/share/nginx/modules/*.conf;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n");

$so   = "$R/usr/local/lib/serverscrub-modsecurity/nginx/ngx_http_modsecurity_module-1.24.0.so";
$load = "$R/usr/share/nginx/modules/zz-serverscrub-modsecurity.conf";
$inc  = "$R/etc/nginx/conf.d/zz-serverscrub-waf.conf";
$st   = "$R/etc/serverscrub/waf/nginx/state.json";
touch($so);
$armed = function () use ($so, $load, $inc, $st) {
    file_put_contents($load, "# ServerScrub WAF (managed)\nload_module $so;\n");
    file_put_contents($inc, "modsecurity on;\nmodsecurity_rules_file /etc/serverscrub/waf/serverscrub-waf.conf;\n");
    file_put_contents($st, '{"state":"ok","reason":"","nginx_version":"1.24.0","built_for":"1.24.0","failed_for":"",'
        . '"source":"built","module":"' . $so . '","libmodsecurity":"3.0.18","connector":"1.0.5","at":1}' . "\n");
};
$run = function (string $args) use ($bash, $script, $R): array {
    // Through a file, not `bash -c`: PHP on Windows quotes with double
    // quotes, and nested quoting is where a test starts testing itself.
    $sh = "export SS_NGX_ROOT='$R' SS_NGX_BIN='$R/usr/sbin/nginx' SS_NGX_LOCK='$R/lock' SS_NGX_TMP='$R/tmp'\n"
        . "export SS_NGX_NO_PM=1 SS_NGX_NO_SYSTEMD=1 SS_NGX_UNIT_FILE='$R/unit/nginx.service'\n"
        . "bash '" . str_replace('\\', '/', $script) . "' $args\n";
    file_put_contents("$R/run.sh", $sh);
    $out = []; $rc = 0;
    exec(escapeshellarg($bash) . ' ' . escapeshellarg("$R/run.sh") . ' 2>&1', $out, $rc);
    // The script moves files PHP has already stat()ed: without this, is_file()
    // answers from PHP's cache and reports a file the script has moved away.
    clearstatcache();
    return ['rc' => $rc, 'out' => implode("\n", $out)];
};
$state = function () use ($st): array { return (array) json_decode((string) @file_get_contents($st), true); };

// ── guard: same version, nothing happens ───────────────────────────────────
$armed();
$r = $run('guard');
t_eq(0, $r['rc'], 'the guard exits 0: it must never fail an nginx start');
t_contains((string) file_get_contents($load), "load_module $so;", 'with the module built for this nginx, the guard leaves it loaded');
t_ok(is_file($inc), 'and leaves the WAF switch in conf.d');

// ── build: already built and loaded for this nginx ─────────────────────────
// docker/waf-nginx.sh: install.sh built and loaded the module, then a second
// `build` (what install.sh tells the operator to retry with) wrote a new file;
// the reload mapped both builds and the WAF was reported not loaded: OFF.
$armed();
$r = $run('build');
t_eq(0, $r['rc'], 'a build when the module is already built and loaded for this nginx exits 0');
t_eq('ok', $state()['state'] ?? '', 'AND LEAVES THE WAF ON: a second build for the same nginx switched it off until a restart (' . trim($r['out']) . ')');
t_contains((string) file_get_contents($load), "load_module $so;", 'the loaded module is still the one named');

// ── guard: nginx updated under it ──────────────────────────────────────────
file_put_contents("$R/ver", "1.26.0");
$r = $run('guard');
t_eq(0, $r['rc'], 'the guard exits 0 when it parks the WAF, so nginx starts');
t_ok(strpos((string) file_get_contents($load), 'load_module') === false,
     'a module built for 1.24.0 is not named to nginx 1.26.0, which would refuse it and not start');
t_ok(!is_file($inc), '"modsecurity on" is moved out of conf.d too: without the module it is an unknown directive');
t_ok(is_file("$R/etc/serverscrub/waf/nginx/parked/zz-serverscrub-waf.conf"), 'moved, not deleted, so a rebuild can put it back');
$s = $state();
t_eq('rebuild_pending', $s['state'] ?? '', 'the state says a rebuild is pending, so the panel shows WAF OFF');
t_contains((string) ($s['reason'] ?? ''), 'from 1.24.0 to 1.26.0', 'and says which update caused it');

// ── check: a failed build is not repeated every hour ───────────────────────
$failed = '{"state":"failed","reason":"x did not build","nginx_version":"1.26.0","built_for":"1.24.0","failed_for":"1.26.0",'
        . '"source":"built","module":"","libmodsecurity":"3.0.18","connector":"1.0.5","at":7}' . "\n";
file_put_contents($st, $failed);
$r = $run('check');
t_eq($failed, (string) file_get_contents($st), 'a build that failed for this nginx version is not retried by the hourly check (once per version)');

// ── check: version changed, the rebuild fails -> nginx keeps serving ──────
$armed();
file_put_contents("$R/ver", "1.26.0");
$r = $run('check');
$s = $state();
t_eq('failed', $s['state'] ?? '', 'a rebuild that cannot run is recorded as failed, not left at "building"');
t_eq('1.26.0', $s['failed_for'] ?? '', 'for the version it was attempted for, so it is not retried hourly');
t_eq('1.24.0', $s['built_for'] ?? '', 'built_for still names the old build, so the panel says "rebuild failed"');
t_contains((string) ($s['reason'] ?? ''), 'package manager', 'with the reason it failed');
t_ok(strpos((string) file_get_contents($load), 'load_module') === false && !is_file($inc),
     'and nginx is left without the WAF rather than with a module it will refuse');
t_eq([], glob("$R/tmp/ss-nginx-waf.*") ?: [], 'no build tree is left behind');

// ── hooks: the start guard runs BEFORE the unit's own nginx -t ────────────
file_put_contents("$R/unit/nginx.service", "[Service]\nExecStartPre=/usr/bin/rm -f /run/nginx.pid\nExecStartPre=/usr/sbin/nginx -t\nExecStart=/usr/sbin/nginx\n");
$r = $run('hooks');
t_eq(0, $r['rc'], 'hooks installs cleanly: ' . $r['out']);
$di = (string) @file_get_contents("$R/etc/systemd/system/nginx.service.d/serverscrub-waf.conf");
$lines = array_values(preg_grep('/^ExecStartPre=/', explode("\n", $di)));
t_eq('ExecStartPre=', $lines[0] ?? '', 'the drop-in resets ExecStartPre first: appended, the guard would run after nginx -t, which is what fails');
t_ok(strpos($lines[1] ?? '', 'ExecStartPre=-/bin/bash ') === 0 && substr($lines[1], -6) === ' guard',
     'then the guard, prefixed "-" so it can never stop nginx starting');
t_eq('ExecStartPre=/usr/sbin/nginx -t', $lines[3] ?? '', 'then the unit\'s own lines, in their order');
t_contains((string) @file_get_contents("$R/etc/cron.d/serverscrub-nginx-waf"), ' check ', 'and the hourly check is installed');

// ── remove: the include line added to nginx.conf comes out ────────────────
file_put_contents("$R/etc/nginx/nginx.conf", "# ServerScrub WAF: loads the ModSecurity module (main context only).\n"
    . "include $R/etc/serverscrub/waf/nginx/load-module.conf;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n");
$armed();
$r = $run('remove');
$nc = (string) file_get_contents("$R/etc/nginx/nginx.conf");
t_ok(strpos($nc, 'load-module.conf') === false && strpos($nc, 'ServerScrub') === false,
     'remove takes our include out of nginx.conf: left in, it names a file the uninstaller deletes');
t_contains($nc, 'include /etc/nginx/conf.d/*.conf;', 'and leaves the rest of nginx.conf alone');
t_ok(!is_file("$R/etc/systemd/system/nginx.service.d/serverscrub-waf.conf") && !is_file($inc),
     'the start guard and the WAF switch are gone too');

// ── The error-page patch to the connector ──────────────────────────────────
// After a denial the connector let nginx serve the site's error_page
// uninspected; with `error_page 403 /err.php` err.php ran for every refused
// attack (AlmaLinux 8, 18 Dec). The patch makes nginx answer with its own page.
$src = "$R/ngx_http_modsecurity_module.c";
$orig = "    if (intervention.status != 200)\n    {\n        dd(\"intervention -- returning code: %d\", intervention.status);\n\n"
      . "        ctx->intervention_triggered = 1;\n        status = intervention.status;\n";
file_put_contents($src, $orig);
$r = $run("_patch '$src'");
$after = (string) file_get_contents($src);
t_eq(0, $r['rc'], 'the patch applies to the pinned connector source: ' . $r['out']);
t_ok((bool) preg_match('/returning code: %d", intervention.status\);\n\s+r->error_page = 1;/', $after),
     'r->error_page = 1 is set where a denial\'s status is returned, so nginx serves its own 403, never the site\'s error_page');
$r = $run("_patch '$src'");
t_ok($r['rc'] !== 0 || substr_count((string) file_get_contents($src), 'r->error_page = 1;') === 1,
     'it is applied once, never twice');
file_put_contents($src, "/* a different connector release */\n");
$r = $run("_patch '$src'");
t_ok($r['rc'] !== 0, 'when the anchor is not there the patch FAILS, and the build stops rather than ship an unguarded module');

// ── A rebuild for the same nginx is a new file NAME ────────────────────────
// dlopen() returns the library already loaded under the same path, so a
// rebuild written over ngx_http_modsecurity_module-1.18.0.so was "built and
// loaded" by a reload while new workers ran the old code (AlmaLinux 8: the
// error-page fix only appeared after a full restart). Structural, as the build
// itself cannot run here.
$sh = (string) file_get_contents("$repo/backend/install/nginx-waf.sh");
preg_match('/^do_build\(\) \{\n(.*?)\n\}\n/ms', $sh, $m);
$body = $m[1] ?? '';
t_ok($body !== '', 'do_build() is found in nginx-waf.sh');
t_ok((bool) preg_match('/so_new="\$\{MOD_DIR\}\/ngx_http_modsecurity_module-\$\{ver\}-\$\(date \+%s\)\.so"/', $body),
     'each build writes a module file named for that build, so a reload cannot reuse the old library by path');
t_ok(strpos($body, 'mv -f "$stage" "$so_new"') !== false && strpos($body, 'MODULE_FILE="$final"') !== false,
     'and that file is the one installed and recorded in the state, which every later check reads');
t_ok(strpos($sh, 'module-${ver}.so"') === false || substr_count($sh, 'module-${ver}.so"') === 1,
     'no check derives the module path from the version alone (only the staging name does)');

exec('rm -rf ' . escapeshellarg($R));
