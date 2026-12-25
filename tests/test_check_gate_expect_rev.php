<?php
/**
 * SERV-215 (Shakaal 4.42.4 #95): `check-gate.sh --expect-private N REV`
 * ignored REV, rewrote the stored private-test count to N and exited 0.
 *
 * A reviewer who ran it with 7 and a revision, meaning "check this commit
 * against 7", got exit 0 (read as "covered") and had silently changed the
 * count the release is held to; it had to be set back to 6 by hand. publish.sh
 * never passes the flag, so no release was affected. Now a revision with the
 * flag is refused (exit 2) and the stored count is left as it was.
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash') || trim((string) shell_exec('command -v git')) === '') {
    echo "NEEDS-LINUX check-gate.sh against a scratch git repository: run in the Docker step\n";
    exit(0);
}

$d = sys_get_temp_dir() . '/sg-cger-' . getmypid();
@mkdir("$d/scripts", 0755, true); @mkdir("$d/keys", 0700, true);
copy("$repo/scripts/check-gate.sh", "$d/scripts/check-gate.sh");
$sh = function (string $c) use ($d): array {
    $o = [];
    exec('cd ' . escapeshellarg($d) . ' && ' . $c . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
$sh('git init -q && git config user.email t@example.invalid && git config user.name t && git config commit.gpgsign false');
file_put_contents("$d/README", "x\n");
$sh('git add -A && git commit -qm A');
$key = bin2hex(random_bytes(32));
file_put_contents("$d/keys/gate.key", $key . "\n");
putenv("SG_GATE_KEY_FILE=$d/keys/gate.key");
$count = "$d/keys/." . substr(hash_hmac('sha256', 'serverscrub private test count expected', $key), 0, 24);

[$rc] = $sh('bash scripts/check-gate.sh --expect-private 6');
t_eq(0, $rc, 'setting the count on its own still works, as the release user does before publishing');
t_eq('6', trim((string) @file_get_contents($count)), 'and stores 6');

[$rc, $out] = $sh('bash scripts/check-gate.sh --expect-private 7 HEAD');
t_eq(2, $rc, 'a revision with --expect-private is refused, not reported as covered (exit 0 was read as a pass)');
t_eq('6', trim((string) @file_get_contents($count)), 'and the stored count is untouched: #95 changed 6 to 7 without being asked');
t_ok(strpos($out, 'takes no revision') !== false && strpos($out, 'count set to') === false,
     'the refusal says why and does not claim the count was set: ' . $out);

[$rc] = $sh('bash scripts/check-gate.sh --expect-private 7 HEAD extra');
t_eq(2, $rc, 'more trailing words are refused the same way');
t_eq('6', trim((string) @file_get_contents($count)), 'still 6');

shell_exec('rm -rf ' . escapeshellarg($d));
