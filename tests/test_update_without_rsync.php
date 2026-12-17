<?php
/**
 * An update works on a server without rsync, and a failed copy stops it.
 *
 * Shakaal, 4.40.4 to 4.41.0: update.sh in standalone mode always rolled back
 * with "cpanel/... whm/... did not arrive as they were packed". The cause, found
 * in Docker (serverscrub-test:systemd): rsync is not installed there, as on
 * many plain servers, and every "rsync ... && ok" of backend/, frontend/, whm/,
 * cpanel/ and scripts/ failed without a word. Only the file check after it
 * noticed, and blamed the package. The rollback used rsync too, so it could
 * not restore a directory either. sg_sync_dir() now copies with rsync where it
 * exists and with cp where it does not, and a copy that fails stops the update
 * with the directory named.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$src = (string) file_get_contents($ctx['repo'] . '/update.sh');
t_ok(preg_match('/^sg_sync_dir\(\) \{\n(.*?)\n\}\n/ms', $src, $m) === 1, 'update.sh defines sg_sync_dir()');
$fn = $m[0] ?? '';

// Every directory copy goes through it: no bare rsync of the install tree.
$rest = str_replace($fn, '', $src);
t_eq(0, preg_match_all('/^\s*rsync\s+-a/m', $rest), 'no directory is copied by a bare rsync any more, which failed silently without rsync');
t_ok(preg_match('/sg_sync_dir "\$src" "\$dst"[^|\n]*\|\| \{.{0,400}?rollback/s', $src) === 1,
     'a failed copy during the update rolls back at once, naming the directory');
t_ok(preg_match('/sg_sync_dir "\$\{CODE_SNAPSHOT\}\/\$\{dir\}" "\$\{INSTALL_DIR\}\/\$\{dir\}"/', $src) === 1,
     'the rollback restores directories the same way, so it works without rsync too');

// Behaviour, with the cp path forced (SG_SYNC_TOOL=cp) and rsync's where it exists.
$bash = null;
foreach (['bash', 'C:/Program Files/Git/bin/bash.exe'] as $b) {
    $o = []; $rc = 1; @exec(escapeshellarg($b) . ' -c "echo ok" 2>&1', $o, $rc);
    if ($rc === 0 && ($o[0] ?? '') === 'ok') { $bash = $b; break; }
}
if ($bash === null) { t_ok(false, 'a bash to run sg_sync_dir with'); return; }
$sb = str_replace('\\', '/', $ctx['sandbox']) . '/sync';
foreach (['cp', 'auto'] as $tool) {
    $d = "$sb/$tool";
    @mkdir("$d/src/sub", 0777, true); @mkdir("$d/dst/old", 0777, true); @mkdir("$d/dst/config", 0777, true); @mkdir("$d/src/config", 0777, true);
    file_put_contents("$d/src/a.php", 'new'); file_put_contents("$d/src/sub/b.php", 'new b');
    file_put_contents("$d/src/config/mode.php", 'packed');
    file_put_contents("$d/dst/a.php", 'old!'); file_put_contents("$d/dst/old/gone.php", 'x');
    file_put_contents("$d/dst/config/mode.php", 'operator');
    file_put_contents("$d/fn.sh", $fn);
    $cmd = escapeshellarg($bash) . ' -c ' . escapeshellarg(
        ($tool === 'cp' ? 'export SG_SYNC_TOOL=cp; ' : '') . 'source "' . "$d/fn.sh" . '"; sg_sync_dir "' . "$d/src" . '" "' . "$d/dst" . '" config/mode.php; echo rc=$?') . ' 2>&1';
    $o = []; exec($cmd, $o);
    t_contains(implode("\n", $o), 'rc=0', "$tool: the copy reports success");
    t_eq('new', @file_get_contents("$d/dst/a.php"), "$tool: a changed file of the same size is replaced (rsync's --checksum)");
    t_eq('new b', @file_get_contents("$d/dst/sub/b.php"), "$tool: new files arrive");
    t_ok(!file_exists("$d/dst/old/gone.php"), "$tool: files the release no longer has are removed (rsync's --delete)");
    t_eq('operator', @file_get_contents("$d/dst/config/mode.php"), "$tool: an excluded file keeps the operator's copy");
    $o = []; exec(escapeshellarg($bash) . ' -c ' . escapeshellarg(($tool === 'cp' ? 'export SG_SYNC_TOOL=cp; ' : '')
        . 'source "' . "$d/fn.sh" . '"; sg_sync_dir "' . "$d/nonexistent" . '" "' . "$d/dst" . '"; echo rc=$?') . ' 2>&1', $o);
    t_ok(strpos(implode("\n", $o), 'rc=0') === false, "$tool: a copy from a source that is not there fails, it does not report success");
    t_ok(is_file("$d/dst/a.php"), "$tool: and a failed copy leaves the destination as it was");
}
