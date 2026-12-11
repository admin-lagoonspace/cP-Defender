#!/bin/bash
# self_healing_dropper: v4.39.2 vs candidate, scanner vs monitor, on any files.
#
#   shd_probe.sh <cases.tsv>
#
# cases.tsv: one "<virtual path>\t<file on disk>" per line. Prints one row per
# case: OLD-php OLD-py NEW-php NEW-py (1 = self_healing_dropper fired, either
# as the winner or in Heuristics' `also`; the monitor runs with HEUR cut to
# this rule so a different critical rule cannot hide it), then the path.
# A NEW-php/NEW-py disagreement is printed as DISAGREE. Summary at the end.
#
# Baseline is dist/serverscrub-4.39.2.zip, unpacked to /tmp/shd-base.
# Shakaal, SERV-43. Runs in docker/compose.yml; needs no network.
set -euo pipefail
REPO="${REPO:-/opt/serverscrub-src}"
BASE=/tmp/shd-base
CASES="$1"
if [ ! -f "$BASE/serverscrub/backend/lib/Heuristics.php" ]; then
    rm -rf "$BASE"; mkdir -p "$BASE"
    unzip -q "$REPO/dist/serverscrub-4.39.2.zip" -d "$BASE"
fi
W="$(mktemp -d)"; trap 'rm -rf -- "$W"' EXIT

cat > "$W/v.php" <<'PHP'
<?php
// php v.php <root> <cases.tsv>  -> one 0/1 per line, plus timing on stderr
require $argv[1] . '/backend/lib/Heuristics.php';
$t = 0.0; $perr = 0;
foreach (file($argv[2], FILE_IGNORE_NEW_LINES) as $line) {
    if ($line === '') continue;
    [$v, $f] = explode("\t", $line, 2);
    $c = (string)file_get_contents($f);
    $s = microtime(true);
    $r = Heuristics::evaluate($v, $c);
    $t += microtime(true) - $s;
    if (preg_last_error() !== PREG_NO_ERROR) { $perr++; fwrite(STDERR, "PREG_ERROR $f\n"); }
    echo ($r && ($r['name'] === 'self_healing_dropper' || in_array('self_healing_dropper', $r['also'] ?? [], true))) ? "1\n" : "0\n";
}
fwrite(STDERR, sprintf("  php %s %s evaluate() %.3fs preg_errors=%d\n", PHP_VERSION, $argv[1], $t, $perr));
PHP

cat > "$W/v.py" <<'PY'
import importlib.util, os, sys, tempfile, time
root, cases = sys.argv[1], sys.argv[2]
os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('m', root + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
full = list(m.HEUR); only = [r for r in full if r[0] == 'self_healing_dropper']
t = 0.0
for line in open(cases):
    line = line.rstrip('\n')
    if not line: continue
    v, f = line.split('\t', 1)
    data = open(f, 'rb').read()
    m.HEUR = full
    s = time.time(); m.heuristic(v, data); t += time.time() - s
    m.HEUR = only
    print(1 if m.heuristic(v, data) is not None else 0)
sys.stderr.write('  py  %s %s heuristic() %.3fs\n' % (sys.version.split()[0], root, t))
PY

php "$W/v.php" "$BASE/serverscrub" "$CASES" > "$W/op"
python3 "$W/v.py" "$BASE/serverscrub" "$CASES" > "$W/oy"
php "$W/v.php" "$REPO" "$CASES" > "$W/np"
python3 "$W/v.py" "$REPO" "$CASES" > "$W/ny"
cut -f1 "$CASES" > "$W/paths"
paste "$W/op" "$W/oy" "$W/np" "$W/ny" "$W/paths" | awk -F'\t' '
  BEGIN { printf "%-4s %-4s %-4s %-4s  %s\n", "OLDp", "OLDy", "NEWp", "NEWy", "path" }
  { n++; op+=$1; oy+=$2; np+=$3; ny+=$4
    flag = ($3 != $4) ? "  DISAGREE(new)" : (($1 != $2) ? "  disagree(old)" : "")
    if (ENVIRON["QUIET"] == "" || $1 || $2 || $3 || $4 || flag != "")
      printf "%-4s %-4s %-4s %-4s  %s%s\n", $1, $2, $3, $4, $5, flag
    if ($3 != $4) dis++ }
  END { printf "files=%d  old: php=%d py=%d   new: php=%d py=%d   new disagreements=%d\n", n, op, oy, np, ny, dis+0 }'
