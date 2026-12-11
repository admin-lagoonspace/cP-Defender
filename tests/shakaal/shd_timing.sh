#!/bin/bash
# SERV-43 resource bound: Heuristics::evaluate() and monitor.heuristic() total
# time, v4.39.2 vs candidate, over the corpus script's package list.
#
#   REPS=7 CACHE=/corpus/r5/zips bash shd_timing.sh
#
# Each measurement is a fresh process that first reads every file into memory
# (I/O is not timed), then times only the engine call over all of them. Old and
# new alternate and the order flips each repetition, so drift and warm-up hit
# both equally. Prints every run, the median of each, and the median ratio.
# Run it with nothing else on the machine.
set -uo pipefail
SRC=/opt/serverscrub-src; CACHE="${CACHE:-/corpus/r5/zips}"; REPS="${REPS:-7}"
PLUGINS=$(sed -n '/^PLUGINS="/,/"$/p' $SRC/tests/shakaal/self_healing_dropper_corpus.sh | tr -d '"' | sed 's/^PLUGINS=//')
X=$(mktemp -d); B=$(mktemp -d); unzip -q $SRC/dist/serverscrub-4.39.2.zip -d $B
L=$X/list.tsv; : > $L
for pv in $PLUGINS; do
    slug=${pv%%.*}; d=$X/$pv; mkdir -p $d
    unzip -qo "$CACHE/$pv.zip" -d $d 2>/dev/null || { echo "missing $pv.zip"; continue; }
    find $d -name '*.php' | while read -r f; do printf '/home/acct/public_html/wp-content/plugins/%s\t%s\n' "${f#$d/}" "$f"; done >> $L
done
echo "files: $(wc -l < $L)  php $(php -r 'echo PHP_VERSION;')  python $(python3 -V 2>&1)  reps $REPS"
cat > $X/t.php <<'PHP'
<?php
require $argv[1] . '/backend/lib/Heuristics.php';
$cases = [];
foreach (file($argv[2], FILE_IGNORE_NEW_LINES) as $l) { [$v, $f] = explode("\t", $l, 2); $cases[] = [$v, file_get_contents($f)]; }
$e = 0; $s = hrtime(true);
foreach ($cases as [$v, $c]) { Heuristics::evaluate($v, $c); if (preg_last_error()) $e++; }
printf("%.4f %d\n", (hrtime(true) - $s) / 1e9, $e);
PHP
cat > $X/t.py <<'PY'
import importlib.util, os, sys, tempfile, time
os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
s = importlib.util.spec_from_file_location('m', sys.argv[1] + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
cases = []
for l in open(sys.argv[2]):
    v, f = l.rstrip('\n').split('\t', 1); cases.append((v, open(f, 'rb').read()))
t = time.perf_counter()
for v, d in cases: m.heuristic(v, d)
print('%.4f 0' % (time.perf_counter() - t))
PY
declare -a PO PN YO YN
for r in $(seq 1 $REPS); do
    if [ $((r % 2)) = 1 ]; then order="old new"; else order="new old"; fi
    for w in $order; do
        root=$SRC; [ $w = old ] && root=$B/serverscrub
        p=$(php -d memory_limit=2G $X/t.php $root $L); y=$(python3 $X/t.py $root $L)
        if [ $w = old ]; then PO+=("${p% *}"); YO+=("${y% *}"); else PN+=("${p% *}"); YN+=("${y% *}"); fi
        echo "  rep $r $w: evaluate() ${p% *}s (preg errors ${p#* })  heuristic() ${y% *}s"
    done
done
med() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print (NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2)}'; }
po=$(med "${PO[@]}"); pn=$(med "${PN[@]}"); yo=$(med "${YO[@]}"); yn=$(med "${YN[@]}")
awk -v po=$po -v pn=$pn -v yo=$yo -v yn=$yn 'BEGIN {
  printf "MEDIAN evaluate():  v4.39.2 %.3fs  candidate %.3fs  %+.1f%%\n", po, pn, (pn/po-1)*100
  printf "MEDIAN heuristic(): v4.39.2 %.3fs  candidate %.3fs  %+.1f%%\n", yo, yn, (yn/yo-1)*100 }'
echo "per-rep evaluate() ratio:"; for i in $(seq 0 $((REPS-1))); do awk -v a=${PO[$i]} -v b=${PN[$i]} 'BEGIN{printf "  %+.1f%%", (b/a-1)*100}'; done; echo
