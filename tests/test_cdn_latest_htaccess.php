<?php
/**
 * The .htaccess cdn-sync.sh writes into releases/latest/ turns rewriting off.
 *
 * Production, Dec 2026: every file under releases/latest/ answered 403, and
 * status.html showed it. The .htaccess there sets -FollowSymLinks, and the
 * site's own RewriteRules, inherited from the docroot, are forbidden where
 * FollowSymLinks is off: Apache refuses the request rather than skip them.
 * Fixed live with "RewriteEngine Off"; the repo's copy must write the same.
 *
 * Runs the script's own heredoc (the cat > .htaccess block) with bash into a
 * temporary folder and reads what it wrote.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sh = (string) file_get_contents($ctx['repo'] . '/scripts/cdn-sync.sh');
$ok = preg_match('/^\s*cat > "\$\{LATEST_DIR\}\/\.htaccess" <<\'HTACCESS\'\n.*?\nHTACCESS\n/ms', str_replace("\r\n", "\n", $sh), $m);
t_ok($ok === 1, 'cdn-sync.sh still writes releases/latest/.htaccess from one heredoc');
$block = $ok ? $m[0] : '';
$dir = str_replace('\\', '/', $ctx['sandbox']) . '/latest';
@mkdir($dir, 0777, true);
$run = $ctx['sandbox'] . '/write.sh';
file_put_contents($run, "set -euo pipefail\nLATEST_DIR=\"\$1\"\n" . $block);
$bash = PHP_OS_FAMILY === 'Windows' ? 'C:/Program Files/Git/bin/bash.exe' : 'bash';
$o = []; $rc = 1;
@exec(escapeshellarg($bash) . ' ' . escapeshellarg(str_replace('\\', '/', $run)) . ' ' . escapeshellarg($dir) . ' 2>&1', $o, $rc);
t_eq(0, $rc, 'the heredoc runs: ' . implode(' ', $o));
$ht = str_replace("\r\n", "\n", (string) @file_get_contents("$dir/.htaccess"));
$lines = array_values(array_filter(array_map('trim', explode("\n", $ht)), function ($l) { return $l !== '' && $l[0] !== '#'; }));
t_ok(in_array('RewriteEngine Off', $lines, true), 'the written .htaccess turns rewriting off, or every file in latest/ is a 403 again');
$opt = array_search('Options +Indexes -ExecCGI -FollowSymLinks', $lines, true);
t_ok($opt !== false, 'and still sets -FollowSymLinks with listings on: the installer walks this tree');
t_ok(in_array('SetHandler default-handler', $lines, true), 'and still serves scripts as text');
