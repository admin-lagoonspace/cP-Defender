#!/bin/bash
# Every Shakaal probe and committed self_healing_dropper fixture through
# shd_probe.sh (v4.39.2 vs candidate, PHP vs Python). Prints verdicts only,
# never file contents.   bash shd_probe_all.sh
set -uo pipefail
SRC=/opt/serverscrub-src; T=$(mktemp -d); C=$T/cases.tsv; : > $C
for d in tests/shakaal/shd-bypass tests/shakaal/shd-fp tests/shakaal/shd-parity tests/shakaal/shd-r2 \
         tests/shakaal/shd-r3 tests/shakaal/shd-r4 tests/shakaal/shd-r5 tests/shakaal/shd-r6 tests/fixtures/self-healing-dropper tests/fixtures/self-healing-dropper-clean; do
    for f in $SRC/$d/*.txt; do
        n=$(basename $f .txt)
        printf '/home/acct/public_html/wp-content/plugins/%s/%s.php\t%s\n' "$n" "$n" "$f" >> $C
    done
done
echo "cases: $(wc -l < $C)"
bash $SRC/tests/shakaal/shd_probe.sh $C
