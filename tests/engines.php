<?php
/**
 * Ask the monitor about the same bytes as the scanner. Used by the SERV-73 to
 * SERV-77 tests: a file one engine calls clean and the other takes away
 * teaches the operator to trust neither.
 */

/**
 * monitor.heuristic() for each [path, content]; nothing is written to disk.
 * $files: the paths exist, and monitor.scan() reads them itself.
 * @param array<int,array{0:string,1:string}> $cases
 * @return array<int,array{0:?string,1:?string}> [rule, severity]; ['not opened', null] when the name is not read
 */
function t_monitor(array $ctx, array $cases, bool $files = false): array
{
    $py = null;
    foreach ([$ctx['repo'] . '/python/python.exe', 'python3', 'python'] as $cand) {
        if (strpos($cand, '/') !== false && !is_file($cand)) { continue; }
        $o = []; $rc = 1; @exec(escapeshellarg($cand) . ' -c "print(1)" 2>&1', $o, $rc);
        if ($rc === 0) { $py = $cand; break; }
    }
    if ($py === null) { t_ok(false, 'a Python to run the monitor with'); return []; }
    $in = [];
    foreach ($cases as $c) { $in[] = [$c[0], base64_encode($c[1])]; }
    $jf = $ctx['sandbox'] . '/cases.json'; $mf = $ctx['sandbox'] . '/ask.py';
    file_put_contents($jf, json_encode($in));
    file_put_contents($mf, "import sys, os, json, base64, importlib.util\n"
        . "os.environ['SG_ROOT'] = sys.argv[3]\n"
        . "s = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
        . "out = []\n"
        . "for p, c in json.load(open(sys.argv[2])):\n"
        . "    h = (m.scan(p) if sys.argv[4] == '1' else m.heuristic(p, base64.b64decode(c))) if m.interesting(p) else ('not opened', None)\n"
        . "    out.append(list(h) if h else [None, None])\n"
        . "print('JSON' + json.dumps(out))\n");
    $o = [];
    exec(escapeshellarg($py) . ' ' . escapeshellarg($mf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py')
         . ' ' . escapeshellarg($jf) . ' ' . escapeshellarg($ctx['sandbox']) . ($files ? ' 1' : ' 0') . ' 2>&1', $o);
    $r = json_decode(substr((string) end($o), 4), true);
    t_ok(is_array($r) && count($r) === count($cases), 'the monitor judged every case: ' . substr((string) end($o), 0, 80));
    return is_array($r) ? $r : [];
}

/**
 * Judge each [label, path, content, rule|null, severity|null] with the scanner,
 * with and without ClamAV, and with the monitor.
 */
function t_engines(array $ctx, array $cases): void
{
    $m = t_monitor($ctx, array_map(function (array $c): array { return [$c[1], $c[2]]; }, $cases));
    foreach ($cases as $i => [$what, $p, $c, $n, $sev]) {
        foreach ([false, true] as $clam) {
            $h = Heuristics::shouldInspect($p, strlen($c)) || Heuristics::disguiseName($p) ? Heuristics::evaluate($p, $c, $clam) : null;
            t_eq([$n, $sev], [$h['name'] ?? null, $h['severity'] ?? null],
                 "$what: " . ($n ?? 'nothing') . ', scan ' . ($clam ? 'with' : 'without') . ' ClamAV');
        }
        $got = $m[$i] ?? null;
        t_eq([$n, $sev], ($got[0] ?? null) === 'not opened' ? [null, null] : $got, "$what: the monitor agrees");
    }
}
