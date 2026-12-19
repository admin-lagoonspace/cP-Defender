<?php
/**
 * SERV-87: the folder-watch limit, to 5,000,000, and the panel that reset it.
 *
 * What 4.40.2 did:
 *  - four different limits: the monitor clamped at 2,000,000, both panel
 *    fields stopped at 500,000, the settings API stored any text at all;
 *  - opening the Monitor page wrote the profile's number over the stored
 *    one (Thorough: exactly 100,000) and "Apply Limits" stored it. A limit
 *    raised to 1,000,000 became 100,000 without anyone choosing that;
 *  - settings that failed to load left 20,000 in the fields, and saving
 *    stored it.
 *
 * Pinned here:
 *  1. one range, 100 to 5,000,000: monitor.py, RealTimeMonitor and min/max
 *     on both fields, and the JS constant -- this fails if any differ;
 *  2. the API refuses 5,000,001, 99, empty, text and fractions with the range
 *     in the message and stores nothing from that request; 5,000,000 saves
 *     and reads back; every change is logged with both numbers and who;
 *  3. no save sends the limit unless the field was edited, no profile write
 *     touches the field, the field starts empty, and a failed load disables
 *     saving (source: the panel's JS has no behavioural harness here; the
 *     docker UI check is Shakaal's AC2/AC3).
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/RealTimeMonitor.php';
$sb = str_replace('\\', '/', $ctx['sandbox']);

// ── 1. One range ────────────────────────────────────────────────────────────
$py   = (string) file_get_contents($repo . '/backend/daemon/monitor.py');
$html = (string) file_get_contents($repo . '/frontend/index.html');
$js   = t_js($repo . '/frontend/js/app.js');
preg_match('/^WATCH_BOUND\s*=\s*(\d+)/m', $py, $pb);
preg_match('/^WATCH_MIN\s*=\s*(\d+)/m', $py, $pm);
preg_match('/const WATCH_LIMIT_MAX\s*=\s*(\d+)/', $js, $jm);
t_eq(5000000, RealTimeMonitor::WATCH_MAX, 'the settings API accepts up to 5,000,000, as asked for');
t_eq(RealTimeMonitor::WATCH_MAX, (int) ($pb[1] ?? 0), 'the monitor clamps at the same number the API accepts');
t_eq(RealTimeMonitor::WATCH_MIN, (int) ($pm[1] ?? 0), 'and has the same floor');
t_eq(RealTimeMonitor::WATCH_MAX, (int) ($jm[1] ?? 0), 'the panel\'s own constant is the same number');
t_ok(strpos($py, "num('rt_max_watches',    20000, WATCH_MIN, WATCH_BOUND)") !== false,
     'load_profile() clamps rt_max_watches with those constants, not a literal of its own');
foreach (['set-rt-watches', 'mon-res-watches'] as $id) {
    $in = preg_match('/<input[^>]*id="' . $id . '"[^>]*>/', $html, $m) ? $m[0] : '';
    t_contains($in, 'max="' . RealTimeMonitor::WATCH_MAX . '"', "$id offers up to the same 5,000,000 (it stopped at 500,000)");
    t_contains($in, 'min="' . RealTimeMonitor::WATCH_MIN . '"', "$id has the same floor of 100");
    t_contains($in, 'value=""', "$id starts empty: a default in the field is what a failed load used to save");
}

// ── 2. The API ──────────────────────────────────────────────────────────────
foreach (['5000000' => '', '100' => '', '1000000' => '', 5000000 => ''] as $v => $_) {
    t_eq('', RealTimeMonitor::watchLimitProblem((string) $v), "$v is accepted");
}
foreach (['5000001', '99', '', 'abc', '1e6', '1000000.5', '-5', '0x10', ' '] as $v) {
    t_contains(RealTimeMonitor::watchLimitProblem($v), '100 to 5,000,000', "'$v' is refused, and the message gives the range");
}
t_contains(RealTimeMonitor::watchLimitProblem(null), '100 to 5,000,000', 'a missing value is refused');

$def = '';
foreach (['SG_ROOT' => $ctx['sandbox'], 'QUARANTINE_DIR' => QUARANTINE_DIR, 'SG_INSTALL_MARKER' => SG_INSTALL_MARKER, 'INSTALL_MODE' => 'cpanel'] as $k => $v) {
    $def .= 'define(' . var_export($k, true) . ', ' . var_export($v, true) . ");\n";
}
file_put_contents("$sb/wl-router.php", "<?php\n$def\$_SERVER['REMOTE_USER'] = 'root';\nrequire " . var_export($repo . '/backend/api/index.php', true) . ";\n");
$port = 20000 + mt_rand(0, 20000);
$srv  = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$sb/wl-router.php"],
                  [1 => ['file', "$sb/wl-srv.log", 'a'], 2 => ['file', "$sb/wl-srv.log", 'a']], $pipes);
register_shutdown_function(function () use ($srv) { if (is_resource($srv)) { proc_terminate($srv, 9); } });
$api = function (string $method, string $route, $body = null) use ($port): array {
    $h = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'timeout' => 30,
        'header' => "Content-Type: application/json\r\n", 'content' => $body === null ? '' : json_encode($body)]]);
    return (array) json_decode((string) @file_get_contents("http://127.0.0.1:$port/?r=" . rawurlencode($route), false, $h), true);
};
for ($i = 0; $i < 100 && !$api('GET', 'settings/get'); $i++) { usleep(100000); }
t_ok(!empty($api('GET', 'settings/get')['success']), 'the API answers; without it nothing below was tested');
$stored = function () use ($api): ?string { return $api('GET', 'settings/get')['data']['rt_max_watches'] ?? null; };

$r = $api('POST', 'settings/set', ['rt_max_watches' => '5000000']);
t_ok(!empty($r['success']), '5,000,000 is saved: ' . json_encode($r));
t_eq('5000000', $stored(), 'and reads back as 5,000,000');
foreach (['5000001', '99', '', 'lots'] as $bad) {
    $r = $api('POST', 'settings/set', ['rt_max_watches' => $bad, 'rt_nice' => '17']);
    t_ok(empty($r['success']), "'$bad' is refused by the API");
    t_contains((string) ($r['error'] ?? ''), '100 to 5,000,000', "and the refusal gives the range for '$bad'");
    t_eq('5000000', $stored(), "after '$bad' the old value stays");
    t_ok(($api('GET', 'settings/get')['data']['rt_nice'] ?? null) !== '17', "nothing else from the refused request was stored either ('$bad')");
}
$r = $api('POST', 'settings/set', ['rt_nice' => '12']);
t_ok(!empty($r['success']), 'a save without the limit in it succeeds');
t_eq('5000000', $stored(), 'and leaves the limit exactly as it was');
$api('POST', 'settings/set', ['rt_max_watches' => '1000000']);
$log = '';
foreach (glob($ctx['sandbox'] . '/logs/*') ?: [] as $f) { $log .= (string) @file_get_contents($f); }
t_ok(strpos($log, 'Folder-watch limit changed from 5000000 to 1000000 by root') !== false,
     'the change is logged with the old value, the new value and who made it');

// ── 3. The panel ────────────────────────────────────────────────────────────
$saves = ['saveSettings', 'saveMonitorSettings', 'saveMonitorResources'];
foreach ($saves as $fn) {
    $b = t_fn_body($js, $fn);
    t_ok($b !== '', "$fn() exists");
    t_ok(strpos($b, 'rt_max_watches:') === false, "$fn() never puts the limit in its request by itself");
    t_contains($b, "watchPayload(", "$fn() adds it only through watchPayload(), i.e. only when the operator edited it");
}
t_contains(t_fn_body($js, 'watchPayload'), "dataset.edited === '1'", 'watchPayload() sends the limit only for an edited field');
foreach (['selectMonResProfile', 'selectRtProfile'] as $fn) {
    $b = t_fn_body($js, $fn);
    t_ok(!preg_match("/put\\('(?:mon-res|set-rt)-watches'/", $b), "$fn() no longer writes a profile's number into the limit field");
    t_contains($b, 'watchProfileChosen(', "$fn() asks before a profile lowers the limit");
}
t_contains(t_fn_body($js, 'watchProfileChosen'), "'This lowers the folder limit from '", 'the question names both numbers');
$lm = t_fn_body($js, 'loadMonResourceValues');
t_ok(strpos($lm, "put('mon-res-watches'") === false, 'opening the Monitor page does not write the limit field from the profile');
t_ok(strpos($lm, 'watchFieldLoad(') > strpos($lm, 'selectMonResProfile('), 'the stored limit is shown after the profile is drawn, so the profile cannot overwrite it');
t_contains($lm, 'watchLoadFailed(', 'a failed load on the Monitor page disables saving with the reason');
t_contains(t_fn_body($js, 'loadSettings'), 'watchLoadFailed(', 'and on the Settings page');
t_contains(t_fn_body($js, 'watchLoadFailed'), 'disabled = true', 'which disables the save button and the field');
$cov = t_fn_body($js, 'watchCoverageText');
foreach (["'Watching '", "more than ", 'raising the limit changes nothing', 'is stopped', 'not known'] as $s) {
    t_contains($cov, $s, "the coverage line covers: $s");
}

// ── 4. The installer never lowers the kernel limit (AC7) ───────────────────
// It wrote 1,048,576 on every run, so a server set to 8,000,000 was cut back.
$inst = (string) file_get_contents($repo . '/install.sh');
$fn = preg_match('/^_sg_watch_target\(\) \{.*?^\}/ms', $inst, $m) ? $m[0] : '';
t_ok($fn !== '', 'install.sh sizes the kernel limit in _sg_watch_target()');
t_ok(strpos($inst, 'fs.inotify.max_user_watches = 1048576') === false, 'and no longer writes a fixed 1,048,576');
$bash = DIRECTORY_SEPARATOR === '/' ? trim((string) shell_exec('command -v bash')) : '';
if ($fn !== '' && $bash !== '') {
    $target = function (int $cur, int $memKb) use ($fn, $sb): int {
        $p = "$sb/wl-proc-$cur-$memKb";
        @mkdir("$p/proc/sys/fs/inotify", 0777, true);
        file_put_contents("$p/proc/sys/fs/inotify/max_user_watches", "$cur\n");
        file_put_contents("$p/proc/meminfo", "MemTotal:       $memKb kB\n");
        file_put_contents("$sb/wl-t.sh", "set -euo pipefail\n$fn\n_sg_watch_target\n");
        return (int) trim((string) shell_exec('SG_PROC_ROOT=' . escapeshellarg($p) . ' bash ' . escapeshellarg("$sb/wl-t.sh")));
    };
    $GiB = 1024 * 1024;
    t_eq(8000000, $target(8000000, 64 * $GiB), 'a kernel already at 8,000,000 stays at 8,000,000');
    t_eq(5000000 + 8192, $target(8192, 64 * $GiB), '8,192 on a 64 GB server is raised to 5,000,000 plus headroom');
    t_eq(1048576, $target(8192, 4 * $GiB), 'on 4 GB it is raised to today\'s 1,048,576, never below');
    t_eq(intdiv(16 * $GiB * 1024, 10 * 1324) + 8192, $target(8192, 16 * $GiB), 'on 16 GB to what the memory guard allows');
} else {
    echo "  (no bash: the installer sizing runs in docker)\n";
}
