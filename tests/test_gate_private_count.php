<?php
/**
 * SERV-198 (Shakaal #93): a gate run without the private tests could release.
 *
 * tests/private is never committed. The signed gate stamp did not say how
 * many private tests ran, and scripts/check-gate.sh did not ask, so a gate
 * run on a checkout without that folder (0 private tests) came out GREEN and
 * was accepted for release. Now run.sh writes "private tests: N run, P
 * passed" into the stamp before signing it, and check-gate.sh refuses a stamp
 * without the line, with N below the expected count kept beside the gate key,
 * or with any private test failed; a missing count refuses too. The count's
 * location is derived from the key and never printed.
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$run = str_replace("\r", '', (string) file_get_contents("$repo/tests/tiers/run.sh"));
$w = strpos($run, "printf 'private tests: %s run, %s passed\\n' \"\$np\" \"\$npp\"");
t_ok($w !== false && $w < strpos($run, '&& _sign "$gd/$STAMP_COMMIT.txt.tmp"'),
     'run.sh writes the private count into the stamp before signing it, so editing it breaks the signature');
$gate = str_replace("\r", '', (string) file_get_contents("$repo/scripts/check-gate.sh"));
t_ok(strpos($gate, 'gate.private') === false && strpos($gate, 'private-count') === false,
     'check-gate.sh names no fixed file for the expected count: its name comes from the key');

// No private test is named in a public file (only checkable where tests/private exists).
if (is_file("$repo/tests/private/tiers.tsv")) {
    $names = [];
    foreach (file("$repo/tests/private/tiers.tsv", FILE_IGNORE_NEW_LINES) as $l) {
        $c = explode("\t", $l); if (count($c) >= 3 && in_array($c[0], ['critical', 'major', 'cosmetic'], true)) { $names[] = $c[2]; }
    }
    $hits = [];
    exec('git -C ' . escapeshellarg($repo) . ' ls-files', $files);
    foreach ($files as $f) {
        $s = @file_get_contents("$repo/$f"); if ($s === false) { continue; }
        foreach ($names as $n) { if (strlen($n) > 5 && strpos($s, $n) !== false) { $hits[] = "$f: $n"; } }
    }
    t_eq([], array_slice($hits, 0, 3), 'no committed file names a private test (' . count($names) . ' names checked)');
} else {
    echo "  (tests/private absent here: the public-files check runs where it exists)\n";
}

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash') || trim((string) shell_exec('command -v git')) === '') {
    echo "NEEDS-LINUX check-gate.sh against a scratch git repository: run in the Docker step\n";
    exit(0);
}

$d = sys_get_temp_dir() . '/sg-gpc-' . getmypid();
@mkdir("$d/scripts", 0755, true); @mkdir("$d/tests/tiers", 0755, true); @mkdir("$d/keys", 0700, true);
copy("$repo/scripts/check-gate.sh", "$d/scripts/check-gate.sh");
$sh = function (string $c) use ($d): array {
    $o = [];
    exec('cd ' . escapeshellarg($d) . ' && ' . $c . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
$sh('git init -q && git config user.email t@example.invalid && git config user.name t && git config commit.gpgsign false');
file_put_contents("$d/tests/tiers/tiers.tsv", "tier\tkind\titem\tincident\nmajor\tunit\tx\t\n");
$sh('git add -A && git commit -qm A');
[, $A] = $sh('git rev-parse HEAD');
[, $gd] = $sh('cd "$(git rev-parse --git-common-dir)" && pwd');
$gd .= '/serverscrub-gate'; @mkdir($gd, 0755, true);
$key = bin2hex(random_bytes(32));
file_put_contents("$d/keys/gate.key", $key . "\n");
putenv("SG_GATE_KEY_FILE=$d/keys/gate.key");
$count = "$d/keys/." . substr(hash_hmac('sha256', 'serverscrub private test count expected', $key), 0, 24);
$stamp = function (?string $priv, string $rows = "major\tx\tPASS\t1\t\n") use ($gd, $A, $key) {
    $body = "commit $A\ntier gate\nresult GREEN\nexit 0\nincomplete false\ndate 2026-12-24T00:00:00Z\nhost t\n"
          . ($priv === null ? '' : "private tests: $priv\n") . "--- results (tier, item, result, secs, note)\n" . $rows;
    file_put_contents("$gd/$A.txt", $body . 'signature hmac-sha256 ' . hash_hmac('sha256', $body, $key) . "\n");
};
$check = function () use ($sh) { return $sh('bash scripts/check-gate.sh HEAD'); };

[$rc, $out] = $sh('bash scripts/check-gate.sh --expect-private 3');
t_eq(0, $rc, 'the release user sets the expected count with check-gate.sh itself');
t_ok(is_file($count) && (fileperms($count) & 0077) === 0, 'in a file readable by the release user only');
t_ok(strpos($out, $d) === false && strpos($out, basename($count)) === false, 'and its location is not printed: ' . $out);

$stamp('3 run, 3 passed');
[$rc, $out] = $check();
t_eq(0, $rc, 'all 3 expected private tests ran and passed: released');
t_ok(strpos($out, 'private tests: 3 run, 3 passed (expected 3)') !== false, 'and the release says so: ' . $out);

$stamp(null);
[$rc, $out] = $check();
t_eq(1, $rc, 'a stamp with no private-tests line (every stamp from before this fix): refused');
t_ok(strpos($out, 'no private-tests line') !== false, 'and the refusal says why');

$stamp('0 run, 0 passed');
[$rc, $out] = $check();
t_eq(1, $rc, 'a gate run on a checkout without tests/private (0 run): refused, the case Shakaal reported');
t_ok(strpos($out, 'private tests: 0 run, 3 expected') !== false, 'with the numbers: ' . $out);

$stamp('2 run, 2 passed');
t_eq(1, $check()[0], 'one private test removed (2 of 3 run): refused');

$stamp('3 run, 2 passed', "major\tx\tPASS\t1\t\nmajor\tsecret_case\tFAIL\t1\t\n");
[$rc, $out] = $check();
t_eq(1, $rc, 'one private test failed: refused');
t_ok(strpos($out, '1 of 3 failed') !== false && strpos($out, 'secret_case') === false, 'by number, never by the private test\'s name: ' . $out);

$stamp('2 run, 2 passed');
file_put_contents("$gd/$A.txt", str_replace('2 run, 2 passed', '3 run, 3 passed', (string) file_get_contents("$gd/$A.txt")));
[$rc, $out] = $check();
t_eq(1, $rc, 'the private line edited by hand after signing: refused');
t_ok(strpos($out, 'not signed') !== false, 'because the signature no longer matches');

$stamp('3 run, 3 passed');
chmod($count, 0644);
[$rc, $out] = $check();
t_eq(1, $rc, 'an expected-count file others can read is not trusted: refused');
chmod($count, 0600);
unlink($count);
[$rc, $out] = $check();
t_eq(1, $rc, 'expected-count file missing: refused, never passed');
t_ok(strpos($out, 'expected private count unknown') !== false, 'with "expected private count unknown": ' . $out);
t_ok(strpos($out, $d . '/keys') === false && strpos($out, basename($count)) === false, 'and still without saying where the file lives');

$sh('bash scripts/check-gate.sh --expect-private 3'); $check();
$sh('bash scripts/check-gate.sh --expect-private 2');
$stamp('2 run, 2 passed');
[$rc, $out] = $check();
t_eq(0, $rc, 'a deliberate lowering is allowed');
t_ok(strpos($out, 'expected private count lowered from 3 to 2') !== false, 'and is said, so it cannot pass unseen: ' . $out);

shell_exec('rm -rf ' . escapeshellarg($d));
