<?php
/**
 * An update that stops early must say so on the dashboard.
 *
 * The panel writes "running" before it launches update.sh. update.sh writes
 * "failed" from its ERR trap, but its own refusals end with a plain `exit 1`,
 * which does not fire ERR: no channel answered, the channel offered an older
 * version, every download failed. The dashboard then showed "running" for 15
 * minutes, until the stale-state timeout, after an update that had stopped in
 * its first seconds. "Already up to date" ends with `exit 0` and did the same.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

if (!function_exists('posix_geteuid') || posix_geteuid() !== 0 || !is_executable('/bin/bash')) {
    echo "SKIP needs root and bash (docker)\n";
    return;
}

$run = function (string $manifest, string $from) use ($repo): array {
    $d = sys_get_temp_dir() . '/upx-' . mt_rand(10000, 99999);
    mkdir("$d/root", 0700, true); mkdir("$d/state", 0700, true);
    file_put_contents("$d/root/VERSION", "$from\n");
    copy("$repo/update.sh", "$d/root/update.sh");
    if ($manifest !== '') { file_put_contents("$d/latest.json", $manifest); }
    // What the panel writes before it starts the script.
    file_put_contents("$d/state/update-state.json",
        json_encode(['status' => 'running', 'phase' => 'starting', 'updated_at' => time()]));
    $env = 'SG_ROOT=' . escapeshellarg("$d/root") . ' SG_STATE_DIR=' . escapeshellarg("$d/state")
         . ' SG_MANIFEST_URL=' . escapeshellarg("file://$d/latest.json");
    exec("cd $d && $env timeout 60 bash $d/root/update.sh --yes </dev/null >/dev/null 2>&1", $o, $rc);
    $s = json_decode((string) @file_get_contents("$d/state/update-state.json"), true) ?: [];
    exec('rm -rf ' . escapeshellarg($d));
    return [$rc, $s['status'] ?? '', (string) ($s['message'] ?? '')];
};

[$rc, $st, $msg] = $run('', '4.40.3');
t_ok($rc !== 0, 'no channel answering is an update that did not happen');
t_eq('failed', $st, 'and the dashboard says it failed instead of "running" for 15 minutes');
t_ok($msg !== '', 'with a reason the operator can read');

[$rc, $st] = $run('{"version":"4.40.1"}', '4.40.3');
t_ok($rc !== 0, 'an older version on offer is refused');
t_eq('failed', $st, 'and the refusal ends the run on the dashboard too');

[$rc, $st] = $run('{"version":"4.40.3"}', '4.40.3');
t_ok($st !== 'running', 'nothing to install also ends the run on the dashboard');
t_ok(!in_array($st, ['success', 'failed'], true),
    'without claiming an update happened or failed: ' . $st);

// ── An update whose set-up step refused is not a success ───────────────────
// testlinux, 15 Dec: install.sh --register-only refused a package ("not
// whole") and update.sh still printed "Update complete!" and wrote success.
// That step is where the standalone panel moves to its new processes; the
// dashboard said updated while nothing of it had happened.
$d = sys_get_temp_dir() . '/upr-' . mt_rand(10000, 99999);
mkdir("$d/src/serverscrub", 0700, true);
exec('cd ' . escapeshellarg($repo) . ' && tar cf - --exclude=./dist --exclude=./.git --exclude=./python --exclude=./php --exclude=./tests . | tar xf - -C ' . escapeshellarg("$d/src/serverscrub"));
@unlink("$d/src/serverscrub/backend/data/package-files.sha256");      // what makes install.sh refuse
exec('cd ' . escapeshellarg("$d/src") . ' && python3 -c ' . escapeshellarg('import zipfile, os
z = zipfile.ZipFile("../pkg.zip", "w")
for r, ds, fs in os.walk("serverscrub"):
    for f in fs: z.write(os.path.join(r, f))
z.close()'));
exec('cp -r ' . escapeshellarg("$d/src/serverscrub") . ' ' . escapeshellarg("$d/inst"));
file_put_contents("$d/inst/VERSION", "4.0.0\n");
@mkdir("$d/inst/database"); @mkdir("$d/inst/logs"); @mkdir("$d/st");
exec('SG_ROOT=' . escapeshellarg("$d/inst") . ' SG_STATE_DIR=' . escapeshellarg("$d/st") . ' timeout 300 bash '
     . escapeshellarg("$d/inst/update.sh") . ' --url ' . escapeshellarg("file://$d/pkg.zip") . ' --yes </dev/null >' . escapeshellarg("$d/u.log") . ' 2>&1', $o, $rc);
$log = (string) @file_get_contents("$d/u.log");
$st = json_decode((string) @file_get_contents("$d/st/update-state.json"), true) ?: [];
t_contains($log, 'not whole', 'the set-up step really refused');
t_ok($rc !== 0, 'and the update does not end as a success: exit ' . $rc);
t_eq('failed', $st['status'] ?? '', 'nor does the dashboard say it succeeded');
t_contains((string) ($st['message'] ?? ''), 'install.sh --register-only', 'it says what to run');
t_ok(strpos($log, 'Update complete!') === false, 'and the terminal does not say "Update complete!"');
exec('rm -rf ' . escapeshellarg($d));

// ── No rsync, no update ─────────────────────────────────────────────────────
// Docker, AlmaLinux 8, 15 Dec: rsync was not installed. Each directory copy
// failed with "rsync: command not found", the loop went on, and the update
// ended "success" with only the top-level files new. It must stop before it
// changes anything.
$bin = sys_get_temp_dir() . '/norsync-' . mt_rand(10000, 99999);
mkdir($bin);
foreach (['/usr/bin', '/bin', '/usr/sbin', '/sbin'] as $dir) {
    foreach ((array) @scandir($dir) as $f) {
        if ($f === '.' || $f === '..' || $f === 'rsync' || file_exists("$bin/$f")) { continue; }
        @symlink("$dir/$f", "$bin/$f");
    }
}
$d = sys_get_temp_dir() . '/upn-' . mt_rand(10000, 99999);
mkdir("$d/inst/backend", 0700, true); mkdir("$d/st");
copy("$repo/update.sh", "$d/inst/update.sh");
file_put_contents("$d/inst/VERSION", "4.0.0\n");
file_put_contents("$d/inst/backend/marker", 'old');
file_put_contents("$d/st/update-state.json", json_encode(['status' => 'running', 'updated_at' => time()]));
exec('PATH=' . escapeshellarg($bin) . ' SG_ROOT=' . escapeshellarg("$d/inst") . ' SG_STATE_DIR=' . escapeshellarg("$d/st")
     . ' timeout 120 bash ' . escapeshellarg("$d/inst/update.sh") . ' --url file:///nonexistent.zip --yes </dev/null >' . escapeshellarg("$d/u.log") . ' 2>&1', $o2, $rc2);
$log2 = (string) @file_get_contents("$d/u.log");
$st2 = json_decode((string) @file_get_contents("$d/st/update-state.json"), true) ?: [];
t_ok($rc2 !== 0 && stripos($log2, 'rsync') !== false, 'without rsync the update stops and names it: exit ' . $rc2);
t_eq('failed', $st2['status'] ?? '', 'and the panel is told');
t_ok(strpos($log2, 'Downloading') === false && strpos($log2, 'Applying') === false, 'before it downloads or changes anything');
exec('rm -rf ' . escapeshellarg($d) . ' ' . escapeshellarg($bin));
