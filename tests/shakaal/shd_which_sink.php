<?php
// php shd_which_sink.php <repo> <file>...  -- for each file where the candidate's
// self_healing_dropper flow check fires, name the write call(s) responsible:
// a sink is responsible if renaming just that call makes the check stop firing.
require $argv[1] . '/backend/lib/Heuristics.php';
foreach (array_slice($argv, 2) as $f) {
    $c = file_get_contents($f);
    if (!Heuristics::storedPayloadToFile($c)) { echo "-- $f: does not fire\n"; continue; }
    echo "== $f\n";
    preg_match_all('/(?:file_put_contents|fwrite)\s*\(/i', $c, $m, PREG_OFFSET_CAPTURE);
    foreach ($m[0] as [$txt, $off]) {
        $mut = substr_replace($c, 'zz', $off, 2);
        if (!Heuristics::storedPayloadToFile($mut)) {
            $line = substr_count(substr($c, 0, $off), "\n") + 1;
            $src = trim(strtok(substr($c, $off), "\n"));
            printf("   line %d: %s\n", $line, substr($src, 0, 160));
        }
    }
}
