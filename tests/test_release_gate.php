<?php
/**
 * No release without Shakaal's green gate result for the code being released.
 *
 * 16 Dec 2026: the tiered suites (tests/tiers/run.sh) showed one real major on
 * 4.41.0 after it had shipped: the post-update self-check reported a healthy
 * install as PASS 40 FAIL 8 on prod. Nothing tied a release to a suite result,
 * so a run that was never made, or made on other code, could not stop it.
 * Now `run.sh gate` stamps its verdict for the commit it judged, on a clean
 * tree only, and publish.sh refuses to push unless scripts/check-gate.sh finds
 * a GREEN stamp for that commit or an ancestor of it whose only later changes
 * are the version bump. Gabbar checks the stamp; he never re-runs the suite.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$pub = str_replace("\r", '', (string) file_get_contents("$repo/scripts/publish.sh"));
$g = strpos($pub, 'if ! bash "${REPO_ROOT}/scripts/check-gate.sh" "$TAG_COMMIT"; then');
t_ok($g !== false, 'publish.sh asks check-gate.sh about the commit it is about to push');
t_ok($g !== false && $g < strpos($pub, 'info "Pushing to origin/main'), 'before the push, so a refusal costs nothing');
t_ok($g !== false && preg_match('/check-gate\.sh" "\$TAG_COMMIT"; then\n.{0,200}exit 1\n/s', $pub) === 1, 'and a missing or red gate stops it');
t_ok(strpos($pub, 'tests/tiers/run.sh gate"') === false && preg_match('/^\s*bash[^\n]*tiers\/run\.sh/m', $pub) === 0, 'publish.sh never runs the suite itself: Gabbar checks, Shakaal runs');
$run = str_replace("\r", '', (string) file_get_contents("$repo/tests/tiers/run.sh"));
t_ok(strpos($run, 'serverscrub-gate') !== false && strpos($run, 'if [[ $TIER == gate ]]; then') !== false, 'run.sh gate leaves a stamp for the commit it judged');
t_ok(strpos($run, '&& _sign "$gd/$STAMP_COMMIT.txt.tmp"') !== false && strpos($run, 'hmac-sha256') !== false, 'and signs it before it is put in place, so a stamp written by hand is refused');
t_ok(strpos($run, 'git -C "$REPO_GIT" diff --quiet HEAD --') !== false, 'only for a clean tree: a result about uncommitted code is not about a commit (REPO_GIT since the Git Bash fix)');
$tsv = (string) file_get_contents("$repo/tests/tiers/tiers.tsv");
t_ok(preg_match('/^major\tdocker\tselfcheck-truthful\t/m', $tsv) === 1, 'the self-check scenario is in the gate (major)');

if (PHP_OS_FAMILY === 'Windows' || !is_executable('/bin/bash') || trim((string) shell_exec('command -v git')) === '') {
    echo "NEEDS-LINUX check-gate.sh against a scratch git repository: run in the Docker step\n";
    exit(0);
}

$d = sys_get_temp_dir() . '/sg-gate-' . getmypid();
@mkdir("$d/scripts", 0755, true); @mkdir("$d/backend/lib", 0755, true);
copy("$repo/scripts/check-gate.sh", "$d/scripts/check-gate.sh");
$sh = function (string $c) use ($d): array {
    exec('cd ' . escapeshellarg($d) . ' && ' . $c . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o)];
};
$sh('git init -q && git config user.email t@example.invalid && git config user.name t && git config commit.gpgsign false');
// 4.41.1 (Shakaal, 16 Dec 2026): a stamp must carry PASS for every critical
// and major row of the judged commit's tiers.tsv, and config.php/index.html may
// differ from it only in the version. The scratch repo therefore has a tier
// list and the version files; the helper's stamp lists both rows (changed on
// purpose: before, one made-up "major x" row was enough).
@mkdir("$d/tests/tiers", 0755, true); @mkdir("$d/backend/config", 0755, true); @mkdir("$d/frontend", 0755, true);
file_put_contents("$d/tests/tiers/tiers.tsv", "tier\tkind\titem\tincident\ncritical\tunit\tx\t\nmajor\tdocker\ty\t\ncosmetic\tunit\tz\t\n");
file_put_contents("$d/backend/config/config.php", "<?php\ndefine('SG_VERSION', '4.41.1');\ndefine('SG_DEBUG', false);\n");
file_put_contents("$d/frontend/index.html", "<html>\n<span>v4.41.1</span>\n<script src=\"app.js?v=4.41.1\"></script>\n</html>\n");
file_put_contents("$d/VERSION", "4.41.1\n"); file_put_contents("$d/backend/lib/X.php", "<?php // v1\n");
$sh('git add -A && git commit -qm A');
[, $A] = $sh('git rev-parse HEAD');
[, $gd] = $sh('cd "$(git rev-parse --git-common-dir)" && pwd');
$gd .= '/serverscrub-gate';
// 4.41.2: stamps are signed (HMAC-SHA256, key outside the repository). The
// helper signs as run.sh does, with a test key; changed on purpose, since an
// unsigned stamp is now refused.
$key = bin2hex(random_bytes(32));
file_put_contents("$d-gate.key", $key . "\n");
putenv("SG_GATE_KEY_FILE=$d-gate.key");
$stamp = function (string $c, string $result = 'GREEN', string $exit = '0', string $inc = 'false', ?string $name = null,
                  string $rows = "critical\tx\tPASS\t1\t\nmajor\ty\tPASS\t9\t3 checks\n", ?string $signKey = null) use ($gd, &$key) {
    @mkdir($gd, 0755, true);
    // SERV-198: a stamp without the private-tests line is refused, so the
    // helper writes one (changed on purpose; the expected count is set to 0
    // below). tests/test_gate_private_count.php covers the line itself.
    $body = "commit $c\ntier gate\nresult $result\nexit $exit\nincomplete $inc\ndate 2026-12-16T00:00:00Z\nhost t\nprivate tests: 0 run, 0 passed\n--- results (tier, item, result, secs, note)\n" . $rows;
    $sig = $signKey === '' ? '' : 'signature hmac-sha256 ' . hash_hmac('sha256', $body, $signKey ?? $key) . "\n";
    file_put_contents("$gd/" . ($name ?? $c) . '.txt', $body . $sig);
};
$sh('bash scripts/check-gate.sh --expect-private 0');
$check = function (string $rev = 'HEAD') use ($sh) { return $sh('bash scripts/check-gate.sh ' . escapeshellarg($rev)); };

[$rc, $out] = $check();
t_eq(1, $rc, 'no stamp at all: the release is refused');
t_ok(strpos($out, 'run.sh gate') !== false, 'and the refusal says what Shakaal has to run');

$stamp($A, 'BLOCKED', '1');
t_eq(1, $check()[0], 'a BLOCKED result for this very commit: refused');
$stamp($A, 'INCOMPLETE', '3', 'true');
t_eq(1, $check()[0], 'an incomplete run (--only / --units-only): refused');
$stamp($A, 'GREEN', '0', 'false', str_repeat('0', 40));
t_eq(1, $check()[0], 'a GREEN stamp filed under another commit\'s name is ignored');
@unlink("$gd/" . str_repeat('0', 40) . '.txt');
$stamp($A, 'GREEN', '0', 'false', null, '');
t_eq(1, $check()[0], 'a GREEN stamp with no results (written by hand): refused');
$stamp($A, 'GREEN', '0', 'false', null, "critical\tx\tPASS\t1\t\n");
[$rc, $out] = $check();
t_eq(1, $rc, 'a GREEN stamp that lacks a major row of tiers.tsv: refused');
t_ok(strpos($out, 'major:y') !== false, 'and the refusal names the row it lacks');
$stamp($A, 'GREEN', '0', 'false', null, "critical\tx\tPASS\t1\t\nmajor\ty\tFAIL\t9\t\n");
t_eq(1, $check()[0], 'a GREEN stamp whose major row FAILED: refused');
$stamp($A, 'GREEN', '0', 'false', null, "critical\tx\tPASS\t1\t\nmajor\ty\tPASS\t9\t3 checks\n", '');
[$rc, $out] = $check();
t_eq(1, $rc, 'a complete GREEN stamp with no signature (typed or copied in by hand): refused');
t_ok(strpos($out, 'not signed') !== false, 'and the refusal says it is not signed');
$stamp($A, 'GREEN', '0', 'false', null, "critical\tx\tPASS\t1\t\nmajor\ty\tPASS\t9\t3 checks\n", bin2hex(random_bytes(32)));
t_eq(1, $check()[0], 'signed with another key: refused');
$stamp($A, 'GREEN', '0', 'false', null, "critical\tx\tPASS\t1\t\nmajor\ty\tFAIL\t9\t\n");
$f = "$gd/$A.txt"; file_put_contents($f, str_replace("major\ty\tFAIL", "major\ty\tPASS", (string) file_get_contents($f)));
t_eq(1, $check()[0], 'a signed stamp edited afterwards (FAIL changed to PASS): refused');
$stamp($A);
[$rc, $out] = $check();
t_eq(0, $rc, 'GREEN for the GO commit: released');
// SERV-156: the signature line under the results was counted as a tier, and a
// release that passed everything said "signature hmac-sha256 ... 0/1 passed".
t_ok(strpos($out, 'signature') === false && strpos($out, '0/1') === false, 'and the summary counts tiers only, not the signature line: ' . $out);
t_eq(2, preg_match_all('#^\s+(critical|major)\s+1/1 passed#m', $out), 'with one line per tier');

file_put_contents("$d/backend/config/config.php", "<?php\ndefine('SG_VERSION', '4.41.2');\ndefine('SG_DEBUG', false);\n");
file_put_contents("$d/frontend/index.html", "<html>\n<span>v4.41.2</span>\n<script src=\"app.js?v=4.41.2\"></script>\n</html>\n");
file_put_contents("$d/VERSION", "4.41.2\n"); @mkdir("$d/dist", 0755, true); file_put_contents("$d/dist/latest.json", "{}\n");
file_put_contents("$d/CHANGELOG.md", "## [4.41.2]\n"); file_put_contents("$d/latest.json", "{}\n");
$sh('git add -A && git commit -qm bump');
t_eq(0, $check()[0], 'Gabbar\'s version bump after the GO (VERSION, config.php, index.html) does not need a new run');

[, $B] = $sh('git rev-parse HEAD');
file_put_contents("$d/frontend/index.html", "<html>\n<span>v4.41.2</span>\n<script src=\"app.js?v=4.41.2\"></script>\n<script>fetch('//x.invalid')</script>\n</html>\n");
$sh('git add -A && git commit -qm html');
[$rc, $out] = $check();
t_eq(1, $rc, 'a script added to index.html after the GO is not a version bump: refused (Shakaal reproduced it riding on an old stamp)');
t_ok(strpos($out, 'frontend/index.html') !== false, 'and the refusal names index.html');
$sh('git reset -q --hard ' . escapeshellarg($B));
file_put_contents("$d/backend/config/config.php", "<?php\ndefine('SG_VERSION', '4.41.2');\ndefine('SG_DEBUG', true);\n");
$sh('git add -A && git commit -qm cfg');
t_eq(1, $check()[0], 'any other change to config.php after the GO: refused');
file_put_contents("$d/backend/config/config.php", "<?php\ndefine('SG_VERSION', '4.41.2');\ndefine('SG_DEBUG', false);\ndefine('SG_X', '4.41.2');\n");
$sh('git add -A && git commit -qm cfg2');
t_eq(1, $check()[0], 'a new line that only carries the new version is still a new line: refused');
$sh('git reset -q --hard ' . escapeshellarg($B));

file_put_contents("$d/backend/lib/X.php", "<?php // v2\n");
$sh('git add -A && git commit -qm code');
[$rc, $out] = $check();
t_eq(1, $rc, 'code changed after the GO: the green result no longer covers it');
t_ok(strpos($out, 'backend/lib/X.php') !== false, 'and the refusal names the file that changed');

// ── A release is a squashed commit on main, not a descendant (Gabbar, 17 Dec
// 2026: check-gate required ancestry, so publish.sh refused every release).
// Judged by tree: same code, version bump, headings, docs/findings left out.
[, $back] = $sh('git rev-parse --abbrev-ref HEAD');
$sh('git checkout -q ' . escapeshellarg($A));
@mkdir("$d/docs/findings", 0755, true); file_put_contents("$d/docs/findings/x.md", "private\n");
file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n- a fix\n");
$sh('git checkout -qb dev && git add -A && git commit -qm dev');
[, $G] = $sh('git rev-parse HEAD');
$stamp($G);
$squash = function (callable $edit) use ($sh, $d): void {
    $sh('git checkout -q --orphan rel' . mt_rand() . ' && git rm -rq --cached . ');
    $sh('git checkout -q dev -- . && rm -rf docs/findings');
    file_put_contents("$d/VERSION", "4.41.2\n");
    file_put_contents("$d/backend/config/config.php", "<?php\ndefine('SG_VERSION', '4.41.2');\ndefine('SG_DEBUG', false);\n");
    file_put_contents("$d/frontend/index.html", "<html>\n<span>v4.41.2</span>\n<script src=\"app.js?v=4.41.2\"></script>\n</html>\n");
    file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n## [4.41.2] - 2026-12-18\n\n- a fix\n");
    $edit();
    $sh('git add -A && git commit -qm "Release v4.41.2"');
};
$squash(function () {});
[$rc, $out] = $check();
t_eq(0, $rc, 'the squashed release commit, NOT a descendant of the GO commit, with the same code: released (' . trim($out) . ')');
$squash(function () use ($d) { file_put_contents("$d/backend/lib/X.php", "<?php // v1 plus a line\n"); });
[$rc, $out] = $check();
t_eq(1, $rc, 'a squashed release with any other code change: refused');
t_ok(strpos($out, 'backend/lib/X.php') !== false, 'and the refusal names the file');
$squash(function () use ($d) { file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [4.41.2] - 2026-12-18\n\n- a fix\n- a line nobody judged\n"); });
// 4.42.3: CHANGED ON PURPOSE. This used to expect a refusal ("CHANGELOG may
// change only in its headings"). The user's rule, 21 Dec 2026: "change in
// release notes do not require a full test", while "a full test will always be
// required if there is a code change". 4.42.2 was refused at a commit whose
// only change since the GREEN stamp was two CHANGELOG rewordings.
[$rc, $out] = $check();
t_eq(0, $rc, 'release notes reworded after the GO, nothing else: the green result still covers the code');
t_ok(strpos($out, 'carried over from stamped commit ' . trim($G)) !== false, 'and the output names the stamped commit it carried over from, in full (' . trim($out) . ')');
$squash(function () use ($d) { file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [4.41.2] - 2026-12-18\n\n- reworded\n");
    file_put_contents("$d/backend/lib/X.php", "<?php // v1 \n"); });
[$rc, $out] = $check();
t_eq(1, $rc, 'release notes plus ONE byte of code: refused, code changes always need a full run');
t_ok(strpos($out, 'backend/lib/X.php') !== false && strpos($out, 'carried over') === false, 'and the refusal names the code file, with no carry-over claimed');
$squash(function () use ($d) { file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [4.41.2] - 2026-12-18\n\n- reworded\n");
    @mkdir("$d/docs/testing", 0755, true); file_put_contents("$d/docs/testing/README.md", "how to test\n"); });
[$rc, $out] = $check();
t_eq(1, $rc, 'release notes plus another docs file (docs/testing): refused, only CHANGELOG.md rides on the stamp');
t_ok(strpos($out, 'docs/testing/README.md') !== false, 'and the refusal names that file'); @unlink("$d/docs/testing/README.md"); @rmdir("$d/docs/testing");
$squash(function () use ($d) { file_put_contents("$d/CHANGELOG.md", "# Changelog\n\n## [4.41.2] - 2026-12-18\n\n- reworded\n"); chmod("$d/CHANGELOG.md", 0755); });
t_eq(1, $check()[0], 'CHANGELOG.md made executable: a mode change is not a release-notes edit, refused'); chmod("$d/CHANGELOG.md", 0644);
$squash(function () use ($d) { file_put_contents("$d/CHANGELOG.md", "# Changelog\n\0\1\2 binary\n"); });
t_eq(1, $check()[0], 'CHANGELOG.md turned binary: refused');
$squash(function () use ($d) { rename("$d/CHANGELOG.md", "$d/CHANGES.md"); });
t_eq(1, $check()[0], 'CHANGELOG.md renamed: a deletion plus a new file, refused'); @unlink("$d/CHANGES.md");
$squash(function () use ($d) { unlink("$d/CHANGELOG.md"); symlink('VERSION', "$d/CHANGELOG.md"); });
t_eq(1, $check()[0], 'CHANGELOG.md replaced by a symlink: refused'); unlink("$d/CHANGELOG.md");
$squash(function () use ($d) { @mkdir("$d/docs/findings", 0755, true); file_put_contents("$d/docs/findings/x.md", "different\n"); });
t_eq(0, $check()[0], 'the private docs/findings may differ or be left out');
// 4.42.2: 4.42.1's publish needed a full gate rerun after only 8 internal specs
// left docs/specs and docs/design and .gitignore gained 8 lines.
$squash(function () use ($d) { @mkdir("$d/docs/specs", 0755, true); @mkdir("$d/docs/design", 0755, true);
    file_put_contents("$d/docs/specs/s.md", "spec\n"); file_put_contents("$d/docs/design/r.md", "review\n"); file_put_contents("$d/.gitignore", "/x\n"); });
t_eq(0, $check()[0], 'specs, design reviews and .gitignore may differ: no code is in them, so no rerun');
foreach (['docs/findings', 'dist', 'docs/specs', 'docs/design'] as $to) {
    $squash(function () use ($d, $to) { @mkdir("$d/$to", 0755, true); rename("$d/backend/lib/X.php", "$d/$to/X.php"); });
    [$rc, $out] = $check();
    t_eq(1, $rc, "a product file MOVED into $to/ is a deletion: refused (it passed GREEN, named only by its new path)");
    t_ok(strpos($out, 'backend/lib/X.php') !== false, "and the refusal names the old path ($to)");
}
$squash(function () use ($d) { unlink("$d/backend/lib/X.php"); });
t_eq(1, $check()[0], 'a product file deleted: refused');
$sh('git checkout -q ' . escapeshellarg(trim($back)));
@unlink("$gd/" . trim($G) . '.txt');

$sh('git checkout -qb other ' . escapeshellarg($A) . ' && echo y > other.txt && git add -A && git commit -qm other');
[, $O] = $sh('git rev-parse HEAD');
$stamp($O);
$sh('git checkout -q -');
t_eq(1, $check()[0], 'a GREEN result for a commit on another branch does not count');
shell_exec('rm -rf ' . escapeshellarg($d));
@unlink("$d-gate.key");
