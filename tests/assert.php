<?php
/**
 * Minimal assertions. DEVELOPMENT ONLY — never packaged.
 *
 * Output is line-oriented ("PASS x" / "FAIL x") so tests/run.php can run each
 * file in its own process and still report per-assertion results.
 */

function t_ok(bool $cond, string $what): void
{
    echo ($cond ? 'PASS ' : 'FAIL ') . $what . "\n";
}

function t_eq($expected, $actual, string $what): void
{
    $pass = $expected === $actual;
    if ($pass) {
        echo "PASS {$what}\n";
        return;
    }
    echo "FAIL {$what} — expected " . t_show($expected) . ", got " . t_show($actual) . "\n";
}

function t_contains(string $haystack, string $needle, string $what): void
{
    $pass = strpos($haystack, $needle) !== false;
    echo ($pass ? 'PASS ' : 'FAIL ') . $what
        . ($pass ? '' : " — " . t_show($needle) . " not found in " . t_show(substr($haystack, 0, 120)))
        . "\n";
}

/** Assert that running $fn does not raise a PHP Error/Exception. */
function t_no_throw(callable $fn, string $what): void
{
    try {
        $fn();
        echo "PASS {$what}\n";
    } catch (Throwable $e) {
        echo "FAIL {$what} — " . get_class($e) . ': ' . $e->getMessage()
            . ' in ' . basename($e->getFile()) . ':' . $e->getLine() . "\n";
    }
}

function t_show($v): string
{
    if (is_bool($v))  { return $v ? 'true' : 'false'; }
    if (is_null($v))  { return 'null'; }
    if (is_array($v)) { return 'array(' . count($v) . ')'; }
    if (is_string($v)) { return "'" . $v . "'"; }
    return (string)$v;
}

/**
 * A PHP file's CODE, with comments and docblocks removed.
 *
 * Grepping raw source for "Logger::write(" matched the comment explaining why
 * that call was removed, so three tests failed against correct code. Assertions
 * about what the code does must not read prose about what it used to do.
 */
/**
 * A PHP file's code with its comments removed, so an assertion cannot be
 * satisfied by a mention in a comment.
 *
 * PHP ONLY. It is built on token_get_all(), and handing it a shell script does
 * something quietly wrong rather than failing: install.sh writes PHP heredocs,
 * so the tokeniser enters PHP mode at the first `<?php` and from there strips
 * every `#` shell comment and anything else that looks like PHP syntax. Four
 * tests were asserting on shell scripts through this function, and the
 * assertions were being evaluated against mangled text.
 *
 * Use t_shell() for .sh files.
 */
function t_code(string $path): string
{
    if (!preg_match('/\.(?:php|phtml|inc)$/i', $path)) {
        throw new InvalidArgumentException(
            't_code() is for PHP files; ' . basename($path)
            . ' is not one. Use t_shell() for shell scripts.');
    }
    $out = '';
    foreach (token_get_all(file_get_contents($path)) as $tok) {
        if (is_array($tok) && in_array($tok[0], [T_COMMENT, T_DOC_COMMENT], true)) {
            continue;
        }
        $out .= is_array($tok) ? $tok[1] : $tok;
    }
    return $out;
}

/**
 * A shell script's code with its comments removed.
 *
 * Line comments only, and a `#` inside a quoted string is left alone — a
 * naive strip would delete half of `grep -oP '^\s*AUTO_UPDATES...'`. Good
 * enough to stop an assertion passing on a commented-out line, which is all
 * this is for. Shebangs are kept.
 */
function t_shell(string $path): string
{
    $out = [];
    foreach (explode("\n", (string)file_get_contents($path)) as $i => $line) {
        if ($i === 0 && (strpos($line, '#!') === 0)) { $out[] = $line; continue; }

        $sq = false; $dq = false; $cut = null;
        $len = strlen($line);
        for ($j = 0; $j < $len; $j++) {
            $c = $line[$j];
            if ($c === '\\' && $dq) { $j++; continue; }
            if ($c === "'" && !$dq)   { $sq = !$sq; continue; }
            if ($c === '"' && !$sq)   { $dq = !$dq; continue; }
            if ($c === '#' && !$sq && !$dq) {
                // A comment only at the start of a word, so `${x#y}` and
                // `file#1` survive.
                if ($j === 0 || $line[$j - 1] === ' ' || $line[$j - 1] === "\t") {
                    $cut = $j; break;
                }
            }
        }
        $out[] = $cut === null ? $line : rtrim(substr($line, 0, $cut));
    }
    return implode("\n", $out);
}

/**
 * A JavaScript file's CODE, with comments removed.
 *
 * The same reason t_code() exists, for the other language. An assertion that
 * `Database?.setting` no longer appears in app.js matches the COMMENT
 * explaining why it was removed, so the test fails against the fixed code --
 * which has already happened three times in PHP and is why t_code() exists.
 *
 * Quotes and template literals are walked so that a `//` inside a string, of
 * which the panel has many (URLs, CSS, '://'), is not mistaken for a comment.
 * Regex literals are NOT parsed: this is for grepping product source, not for
 * parsing JavaScript. tests/test_dashboard_wiring.php had a private copy of
 * this; it keeps it, because changing a passing test is not this change.
 */
function t_js(string $path): string
{
    $src = file_get_contents($path);
    $n   = strlen($src);
    $out = '';
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];

        // Strings and template literals pass through untouched.
        if ($c === '"' || $c === "'" || $c === '`') {
            $q = $c;
            $out .= $c;
            for ($i++; $i < $n; $i++) {
                $out .= $src[$i];
                if ($src[$i] === '\\') {
                    $i++;
                    if ($i < $n) { $out .= $src[$i]; }
                    continue;
                }
                if ($src[$i] === $q) { break; }
            }
            continue;
        }

        if ($c === '/' && $i + 1 < $n && $src[$i + 1] === '/') {
            while ($i < $n && $src[$i] !== "\n") { $i++; }
            $out .= "\n";
            continue;
        }
        if ($c === '/' && $i + 1 < $n && $src[$i + 1] === '*') {
            $end = strpos($src, '*/', $i + 2);
            $i   = $end === false ? $n : $end + 1;
            $out .= ' ';
            continue;
        }
        $out .= $c;
    }
    return $out;
}

// Slice exactly one function body, from its declaration to the next top-level
// one. A fixed-size substr() runs past the end and picks up the NEXT
// function's calls -- which is what made the first version of these checks
// fail against code that was already correct.
function t_fn_body(string $src, string $name, string $lang = 'js'): string {
    $pat = $lang === 'js'
        ? '/^(?:async\s+)?function\s+' . preg_quote($name, '/') . '\s*\(/m'
        : '/^\s*(?:public|private|protected|static|\s)*function\s+'
          . preg_quote($name, '/') . '\s*\(/m';
    if (!preg_match($pat, $src, $m, PREG_OFFSET_CAPTURE)) { return ''; }
    $start = (int)$m[0][1];
    $nextPat = $lang === 'js'
        ? '/^(?:async\s+)?function\s+\w+\s*\(/m'
        : '/^\s*(?:public|private|protected|static|\s)*function\s+\w+\s*\(/m';
    $rest = substr($src, $start + strlen($m[0][0]));
    $end  = preg_match($nextPat, $rest, $m2, PREG_OFFSET_CAPTURE)
        ? $start + strlen($m[0][0]) + (int)$m2[0][1]
        : strlen($src);
    return substr($src, $start, $end - $start);
}

/**
 * Fixture content for a file that stands in for malware.
 *
 * ── WHY NO FIXTURE HERE CONTAINS A REAL SIGNATURE ────────────────────────────
 *
 * Because the user's own antivirus acted on this suite, on their workstation,
 * while it ran. Windows Defender reported two Severe, Active detections against
 * files this suite had just written:
 *
 *     Backdoor:PHP/Remoteshell.B      shell.php_5.quarantine
 *     Backdoor:PHP/Chopper.E!dha      shell.php_5.quarantine
 *
 * Three consequences, worst first. Defender can quarantine or delete a fixture
 * WHILE A TEST IS READING IT, which presents as a failure in the code under
 * test -- it cost an hour here, chasing a hash mismatch that was an antivirus
 * holding the file open. It fires on the developer's machine every single run.
 * And a payload that reaches the repository is shipped to every customer, whose
 * scanners then react to the product.
 *
 * tests/test_integrity.php learned this first and wrote it down: an earlier
 * draft of it used a real eval($_POST[...]) payload, and Defender quarantined
 * the fixture on write, so the file existed and every read returned permission
 * denied.
 *
 * What these tests actually exercise is mechanics -- paths, hashes, ownership,
 * modes, batching, refusals, whether a walk skips a directory. None of it needs
 * the bytes to be malicious, and the bytes being malicious has never once been
 * what a test asserted. Where a test genuinely needs something a scanner
 * matches -- the pattern engine and the WordPress heuristics do -- that is a
 * different problem with a different answer (EICAR, which every scanner
 * recognises and none treats as a backdoor, as docker/seed-cpanel.sh uses),
 * and those fixtures are left alone deliberately rather than neutered into
 * passing.
 *
 * Do not "improve" this back into something realistic.
 */
/**
 * Bytes an antivirus treats as a back door are written to disk only on Linux
 * (the Docker step). On Windows, Defender flagged the stand-ins the tests
 * wrote to %TEMP% (18 Dec 2026); the policy is never to touch Defender, so
 * those cases are not run here and say so. True = skip.
 */
function t_hostile_skip(string $what): bool
{
    if (PHP_OS_FAMILY !== 'Windows') { return false; }
    echo "NEEDS-LINUX $what: a back-door stand-in is written only inside Docker\n";
    return true;
}

/**
 * A Python 3 that really runs, for tests that start one.
 *
 * Eight tests picked `$repo/python/python.exe` and otherwise 'python3'
 * without trying it. In a git worktree there is no python/ folder, and on
 * Windows 'python3' is the Microsoft Store stub: it prints "Python was not
 * found" and exits 9009. Every developer running preflight from a worktree got
 * about 40 failures that said nothing about the product (18 Dec 2026).
 *
 * Order: $PYTHON_BIN (preflight sets it to its own interpreter), the repo's
 * python/, then python3 and python from PATH -- each one run before it is
 * trusted. Null when there is none, so the caller fails, never skips.
 */
function t_python(): ?string
{
    static $found = false;
    if ($found !== false) { return $found; }
    $repo = dirname(__DIR__);
    $cands = [];
    if ((string) getenv('PYTHON_BIN') !== '') { $cands[] = (string) getenv('PYTHON_BIN'); }
    $cands[] = $repo . '/python/python.exe';
    $cands[] = $repo . '/python/python';
    $cands[] = 'python3';
    $cands[] = 'python';
    $found = null;
    foreach ($cands as $c) {
        $path = strpbrk($c, '/\\') !== false;
        if ($path && !is_file($c)) { continue; }
        $o = []; $rc = 1;
        @exec(escapeshellarg($c) . ' -c "import sys; print(sys.version_info[0])" 2>&1', $o, $rc);
        if ($rc === 0 && trim((string) ($o[0] ?? '')) === '3') { $found = $c; break; }
    }
    return $found;
}

function t_inert_payload(string $note = 'stands in for a malicious file'): string
{
    return "<?php\n// INERT TEST FIXTURE - " . $note . "\n"
         . "// Deliberately contains no pattern any scanner matches; see\n"
         . "// t_inert_payload() in tests/assert.php for why.\n"
         . "\$x = 1;\n";
}
