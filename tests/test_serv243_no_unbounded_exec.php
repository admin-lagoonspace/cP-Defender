<?php
/**
 * SERV-243: no new command call may bypass BoundedRun.
 *
 * SERV-231 (4.43.1) bounded Mail Shield. Then the review of 4.43.1 found 27
 * raw exec/shell_exec calls still in MailGuard, MailQueue, Firewall, OwnClamd
 * and Scanner. Several ran inside a panel request (queue view, message view,
 * firewall apply) against the exim binary that ignored SIGTERM on production
 * and held the WHM panel for 5.7 hours. A raw exec() reads until the pipe
 * closes, so nothing bounds it.
 *
 * Every raw call in the product is counted by file and compared with
 * tests/unbounded_exec_allowed.tsv. A NEW call fails this test. So does a
 * file whose count went DOWN, so the list never allows more than is there.
 * Calls are found by PHP tokens, not by text, so a regex or a string that
 * names exec (the scanner has hundreds) is not counted, and a call in a
 * comment does not count either.
 */

require_once __DIR__ . '/assert.php';

$repo = dirname(__DIR__);
$NAMES = ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'pcntl_exec'];

/** @return array<string, list<array{line:int,stmt:string}>> raw calls by path under backend/ (or cpanel/) */
$scan = function (string $dir, string $prefix) use ($NAMES): array {
    $found = [];
    if (!is_dir($dir)) { return $found; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        if (substr((string) $f, -4) !== '.php') { continue; }
        $t = token_get_all((string) file_get_contents((string) $f));
        $n = count($t);
        for ($i = 0; $i < $n; $i++) {
            if (!is_array($t[$i]) || $t[$i][0] !== T_STRING || !in_array(strtolower($t[$i][1]), $NAMES, true)) { continue; }
            $j = $i + 1;
            while ($j < $n && is_array($t[$j]) && $t[$j][0] === T_WHITESPACE) { $j++; }
            if (($t[$j] ?? null) !== '(') { continue; }
            $k = $i - 1;
            while ($k >= 0 && is_array($t[$k]) && in_array($t[$k][0], [T_WHITESPACE, T_NS_SEPARATOR], true)) { $k--; }
            // $db->exec(), Foo::exec(), function exec(): not a command.
            if ($k >= 0 && is_array($t[$k]) && in_array($t[$k][0], [T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true)) { continue; }
            $stmt = '';
            for ($m = $i; $m < $n && $t[$m] !== ';'; $m++) { $stmt .= is_array($t[$m]) ? $t[$m][1] : $t[$m]; }
            $rel = $prefix . str_replace('\\', '/', substr((string) $f, strlen($dir) + 1));
            $found[$rel][] = ['line' => (int) $t[$i][2], 'stmt' => preg_replace('/\s+/', ' ', $stmt)];
        }
    }
    ksort($found);
    return $found;
};
$found = $scan($repo . '/backend', '') + $scan($repo . '/cpanel', 'cpanel/');

$allowed = [];
foreach ((array) file($repo . '/tests/unbounded_exec_allowed.tsv', FILE_IGNORE_NEW_LINES) as $l) {
    if ($l === '' || $l[0] === '#') { continue; }
    $c = explode("\t", $l);
    $allowed[$c[1]] = (int) $c[0];
}
t_ok(count($allowed) > 0, 'the allow-list was read (an empty list would make every check below vacuous)');
t_ok(count($found) > 10, 'the scan found the product\'s calls (' . count($found) . ' files): it is looking in the right place');

foreach ($found as $file => $calls) {
    $have = count($calls);
    $may  = $allowed[$file] ?? 0;
    if ($have > $may) {
        $lines = implode('; ', array_map(function (array $c): string { return 'line ' . $c['line'] . ': ' . substr($c['stmt'], 0, 90); }, $calls));
        t_ok(false, "$file has $have raw command call(s), $may allowed: route the new one through BoundedRun ($lines)");
    } elseif ($have < $may) {
        t_ok(false, "$file has $have raw command call(s) but $may are allowed: lower its number in tests/unbounded_exec_allowed.tsv");
    } else {
        t_ok(true, "$file: $have raw call(s), as allowed");
    }
}
foreach ($allowed as $file => $may) {
    if (!isset($found[$file]) && $may > 0) {
        t_ok(false, "$file is allowed $may raw call(s) and has none (or is gone): remove it from the list");
    }
}

// The classes SERV-231/243 bounded may only keep what cannot hang: a signal
// sent with kill(1), or a launch that is detached (&) with its output going
// to a file. Anything else there is the bug again.
foreach (['lib/MailGuard.php', 'lib/MailQueue.php', 'lib/Firewall.php', 'lib/OwnClamd.php', 'lib/MailboxInventory.php'] as $f) {
    t_eq(0, count($found[$f] ?? []), "$f runs every command through BoundedRun");
}
$sc = $found['lib/Scanner.php'] ?? [];
$kills = array_filter($sc, function (array $c): bool { return strpos($c['stmt'], "'kill -") !== false; });
t_eq(count($sc) - 1, count($kills), 'Scanner keeps only kill(1) calls, plus the one detached worker launch');
$src = (string) file_get_contents($repo . '/backend/lib/Scanner.php');
t_contains($src, "> %s/scan_%d.log 2>&1%s &'", 'and that launch is detached, with its output in a file, so exec() returns at once');
foreach (['lib/MailShield.php', 'lib/MailShieldStore.php', 'lib/NginxCache.php'] as $f) {
    $src = (array) file($repo . '/backend/' . $f);
    foreach ($found[$f] ?? [] as $c) {
        // The command is built over the line before or after the call.
        $ctx = implode('', array_slice($src, max(0, $c['line'] - 3), 5));
        t_ok(strpos($ctx, 'nohup') !== false && strpos($ctx, " &'") !== false,
             "$f line {$c['line']} is a detached nohup launch (&), not a call that waits");
    }
}
