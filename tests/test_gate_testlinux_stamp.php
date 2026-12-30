<?php
/**
 * SERV-255 (a): the release gate moves to the test server.
 *
 * The gate ran on this Windows PC in Docker and took over an hour when two
 * agents shared Docker (29 Dec: 60-min limit hit, the Docker step killed).
 * It now runs on the test server, where run.sh signs the stamp with that
 * server's own gate key. check-gate.sh accepted only stamps signed with this
 * machine's key, so a green run there could not release anything.
 *
 * Now a copy of the server's key, kept as gate-hosts/<host>.key beside this
 * machine's key, verifies stamps whose signed "host" line names that server.
 * What must still be refused: a stamp for other code, a stamp claiming a
 * host whose key we do not hold, a stamp edited after signing, a stamp signed
 * with one server's key but naming another, a key others can read. A dirty
 * tree never gets a stamp at all (run.sh, unchanged; asserted from source).
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$run = str_replace("\r", '', (string) file_get_contents("$repo/tests/tiers/run.sh"));
t_ok(strpos($run, 'STAMP_WHY="tracked files differ from') !== false && strpos($run, "host %s\\n") !== false,
     'run.sh (the same script on the test server) writes no stamp for a dirty tree, and records the host in the signed stamp');

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash') || trim((string) shell_exec('command -v git')) === '') {
    echo "NEEDS-LINUX check-gate.sh with a test-server stamp in a scratch git repository: run in the Docker step\n";
    exit(0);
}

$d = sys_get_temp_dir() . '/sg-gtl-' . getmypid();
@mkdir("$d/scripts", 0755, true); @mkdir("$d/tests/tiers", 0755, true); @mkdir("$d/keys/gate-hosts", 0700, true);
copy("$repo/scripts/check-gate.sh", "$d/scripts/check-gate.sh");
$sh = function (string $c) use ($d): array {
    $o = [];
    exec('cd ' . escapeshellarg($d) . ' && ' . $c . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
$sh('git init -q && git config user.email t@example.invalid && git config user.name t && git config commit.gpgsign false');
file_put_contents("$d/tests/tiers/tiers.tsv", "tier\tkind\titem\tincident\nmajor\tunit\tx\t\n");
file_put_contents("$d/a.php", "<?php\n");
$sh('git add -A && git commit -qm A');
[, $A] = $sh('git rev-parse HEAD');
[, $gd] = $sh('cd "$(git rev-parse --git-common-dir)" && pwd');
$gd .= '/serverscrub-gate'; @mkdir($gd, 0755, true);

$local = bin2hex(random_bytes(32));
$tl = bin2hex(random_bytes(32));
$other = bin2hex(random_bytes(32));
file_put_contents("$d/keys/gate.key", "$local\n"); chmod("$d/keys/gate.key", 0600);
$tlKey = "$d/keys/gate-hosts/testlinux.key";
file_put_contents($tlKey, "$tl\n"); chmod($tlKey, 0600);
putenv("SG_GATE_KEY_FILE=$d/keys/gate.key");
putenv("SG_GATE_HOST_KEYS=$d/keys/gate-hosts");
$count = "$d/keys/." . substr(hash_hmac('sha256', 'serverscrub private test count expected', $local), 0, 24);
file_put_contents($count, "1\n"); chmod($count, 0600);

$body = function (string $commit, string $host, string $result = 'GREEN') {
    return "commit $commit\ntier gate\nresult $result\nexit " . ($result === 'GREEN' ? 0 : 1) . "\nincomplete false\n"
         . "date 2026-12-29T10:00:00Z\nhost $host\nprivate tests: 1 run, 1 passed\n"
         . "--- results (tier, item, result, secs, note)\nmajor\tx\tPASS\t1\t\n";
};
$signed = function (string $b, string $key) { return $b . 'signature hmac-sha256 ' . hash_hmac('sha256', $b, $key) . "\n"; };
$in = "$d/incoming.txt";
$clear = function () use ($gd) { foreach (glob("$gd/*.txt") ?: [] as $f) { unlink($f); } };

// 1. a green test-server stamp for this commit: imported, then it releases.
file_put_contents($in, $signed($body($A, 'testlinux'), $tl));
[$rc, $out] = $sh('bash scripts/check-gate.sh --import ' . escapeshellarg($in));
t_eq(0, $rc, 'a stamp signed on the test server with its own key is imported: ' . $out);
t_ok(strpos($out, 'signed by testlinux') !== false, 'and the import names the server that signed it');
[$rc, $out] = $sh('bash scripts/check-gate.sh HEAD');
t_eq(0, $rc, 'a GREEN test-server stamp for the release commit releases it: ' . $out);
t_ok(strpos($out, 'stamped on test server testlinux') !== false, 'and check-gate says which host ran the gate: ' . $out);

// 2. other code: a later commit changes a product file.
file_put_contents("$d/a.php", "<?php echo 1;\n");
$sh('git commit -qam B');
[$rc, $out] = $sh('bash scripts/check-gate.sh HEAD');
t_eq(1, $rc, 'the test-server stamp for A does not cover B, which changed code');
t_ok(strpos($out, 'file(s) changed since') !== false, 'refused for the changed file, as for a local stamp: ' . $out);
$sh('git reset -q --hard HEAD~1');

// 3. a host whose key we do not hold.
$clear();
file_put_contents($in, $signed($body($A, 'otherbox'), $other));
[$rc, $out] = $sh('bash scripts/check-gate.sh --import ' . escapeshellarg($in));
t_eq(1, $rc, 'a stamp from a server whose key is not kept here is not imported');
copy($in, "$gd/$A.txt");
t_eq(1, $sh('bash scripts/check-gate.sh HEAD')[0], 'and copied in by hand it does not release');

// 4. signed with the test server's key but claiming another host (or this machine).
$clear();
foreach (['otherbox', 'localpc'] as $h) {
    file_put_contents("$gd/$A.txt", $signed($body($A, $h), $tl));
    t_eq(1, $sh('bash scripts/check-gate.sh HEAD')[0], "a stamp signed with testlinux's key that says host $h is refused: the key is picked by the signed host line");
}

// 5. edited after signing (BLOCKED turned GREEN).
$clear();
$b = $signed($body($A, 'testlinux', 'BLOCKED'), $tl);
file_put_contents("$gd/$A.txt", str_replace(["result BLOCKED", "exit 1"], ["result GREEN", "exit 0"], $b));
[$rc, $out] = $sh('bash scripts/check-gate.sh HEAD');
t_eq(1, $rc, 'a BLOCKED test-server stamp edited to GREEN is refused');
t_ok(strpos($out, 'not signed') !== false, 'because its signature no longer matches: ' . $out);
file_put_contents("$gd/$A.txt", $b);
t_eq(1, $sh('bash scripts/check-gate.sh HEAD')[0], 'and the unedited BLOCKED stamp does not release either');

// 6. a host key others can read is not trusted.
$clear();
file_put_contents("$gd/$A.txt", $signed($body($A, 'testlinux'), $tl));
chmod($tlKey, 0644);
t_eq(1, $sh('bash scripts/check-gate.sh HEAD')[0], 'a test-server key readable by others is not trusted');
chmod($tlKey, 0600);
t_eq(0, $sh('bash scripts/check-gate.sh HEAD')[0], 'with the key back at 0600 the same stamp releases (the refusal above was the mode)');

// 7. a host line that is not a plain name cannot pick a file outside gate-hosts.
$clear();
file_put_contents("$d/keys/evil.key", "$other\n"); chmod("$d/keys/evil.key", 0600);
file_put_contents("$gd/$A.txt", $signed($body($A, '../evil'), $other));
t_eq(1, $sh('bash scripts/check-gate.sh HEAD')[0], 'a host line like ../evil cannot choose a key outside gate-hosts');

// 8. this machine's own stamps still work as before.
$clear();
file_put_contents("$gd/$A.txt", $signed($body($A, 'localpc'), $local));
[$rc, $out] = $sh('bash scripts/check-gate.sh HEAD');
t_eq(0, $rc, "a stamp signed with this machine's key still releases: " . $out);
t_ok(strpos($out, "with this machine's key") !== false, 'and says so');

// 9. import refuses a stamp for a commit this repository does not have.
file_put_contents($in, $signed($body(str_repeat('a', 40), 'testlinux'), $tl));
[$rc, $out] = $sh('bash scripts/check-gate.sh --import ' . escapeshellarg($in));
t_eq(1, $rc, 'a stamp for a commit not in this repository is not imported: ' . $out);

$sh('rm -rf ' . escapeshellarg($d));
