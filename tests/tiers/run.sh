#!/usr/bin/env bash
# ServerScrub — tiered test suites. One command per tier:
#
#   bash tests/tiers/run.sh critical     any failure blocks a release
#   bash tests/tiers/run.sh major        any failure blocks a release
#   bash tests/tiers/run.sh cosmetic     reported, never blocks
#   bash tests/tiers/run.sh gate         critical + major: what Gabbar's release gate runs
#   bash tests/tiers/run.sh all          everything
# Options:
#   --only NAME[,NAME]   just these items (unit names or docker scenarios)
#   --units-only         skip the docker scenarios (NOT a gate result: exit 3)
#   --list               print the classification and exit
#   --report FILE        also write the result table (TSV) to FILE
#
# Units are tests/test_*.{php,py}, each classified in tests/tiers/tiers.tsv;
# a test file that is not classified FAILS the run, so nothing new can hide.
# Units always run on Linux (PHP 7.4, the product's floor) in the docker test
# image; docker scenarios (docker/tiers/*.sh) start their own containers.
# Everything runs locally. Nothing here touches a production server.
# Exit: 0 all blocking tiers green; 1 something blocking failed/skipped;
#       2 usage/infrastructure error; 3 incomplete (--units-only/--only).
set -uo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"
# git for Windows does not understand /c/... paths once MSYS path conversion is off
# (line above); without this the gate stamp was never written from Git Bash.
REPO_GIT="$REPO"; command -v cygpath >/dev/null 2>&1 && REPO_GIT="$(cygpath -m "$REPO")"
TIER=${1:-}; shift || true
ONLY=""; UNITS_ONLY=false; LIST=false; REPORT=""
while [[ $# -gt 0 ]]; do case $1 in
  --only) ONLY=",$2,"; shift;; --units-only) UNITS_ONLY=true;; --list) LIST=true;;
  --report) REPORT=$2; shift;; *) echo "unknown option $1"; exit 2;; esac; shift; done
case $TIER in critical|major|cosmetic|gate|all) ;; *) sed -n '2,20p' "$0"; exit 2;; esac
want_tier() { case $TIER in gate) [[ $1 == critical || $1 == major ]];; all) true;; *) [[ $1 == "$TIER" ]];; esac; }
TSV="$HERE/tiers.tsv"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sgtiers-XXXXXX")"
# An interrupted run must never reach the verdict: with WORK removed by the
# trap it counted zero rows and printed GREEN, exit 0 (Shakaal, 17 Dec 2026).
_cleanup() { [[ "$WORK" == */sgtiers-* ]] && rm -rf -- "$WORK"; [[ $(type -t tier_cleanup) == function ]] && tier_cleanup; true; }
trap _cleanup EXIT
trap '_cleanup; trap - EXIT; echo "RESULT: INTERRUPTED (no verdict, no stamp)"; exit 130' INT
trap '_cleanup; trap - EXIT; echo "RESULT: INTERRUPTED (no verdict, no stamp)"; exit 143' TERM
tr -d '\r' < "$TSV" | awk -F'\t' 'NR>1 && NF>=3' > "$WORK/tsv"
# Private tests: tests/private/ is never committed (listed in .git/info/exclude).
# Where it exists its tiers.tsv rows are run like the others; a public
# checkout has none and skips them without failing.
PRIV="$REPO/tests/private"
if [[ -f "$PRIV/tiers.tsv" ]]; then tr -d '\r' < "$PRIV/tiers.tsv" | awk -F'\t' 'NF>=3' | tee "$WORK/private" >> "$WORK/tsv"; else : > "$WORK/private"; fi
# A row with a tier this script does not run is never run and never
# required: cross_account_acl, tiered "blocker", was skipped by every gate
# (finding 43). Refuse the file instead of skipping the row.
bad=$(awk -F'\t' '$1!="critical" && $1!="major" && $1!="cosmetic" {print "row "$3": tier "$1}' "$WORK/tsv")
if [[ -n $bad ]]; then echo "tiers.tsv: unknown tier name (use critical, major or cosmetic):"; echo "$bad"; exit 2; fi

# ── the gate stamp: which commit this run judged ─────────────────────────────
# A full `gate` run on a clean tree leaves its result in the repository's
# shared git dir (all worktrees see it; it is never committed):
#   <git-common-dir>/serverscrub-gate/<commit>.txt
# scripts/check-gate.sh reads it at release time, so Gabbar checks Shakaal's
# result for the GO commit and never re-runs the suite. A dirty tree, or a
# HEAD that moved during the run, gets no stamp: its result is not about a
# commit.
STAMP_COMMIT=""; STAMP_WHY=""
if [[ $TIER == gate ]] && ! $LIST; then
  if ! STAMP_COMMIT=$(git -C "$REPO_GIT" rev-parse HEAD 2>/dev/null); then STAMP_WHY="not a git checkout"; STAMP_COMMIT=""
  elif ! git -C "$REPO_GIT" diff --quiet HEAD -- 2>/dev/null; then STAMP_WHY="tracked files differ from ${STAMP_COMMIT:0:7}"; STAMP_COMMIT=""
  elif [[ -n $(git -C "$REPO_GIT" ls-files --others --exclude-standard -- tests docker backend frontend scripts 2>/dev/null) ]]; then STAMP_WHY="untracked files in the source trees"; STAMP_COMMIT=""; fi
fi

# ── classification coverage: every test file has a tier ──────────────────────
ls "$REPO"/tests/test_*.php "$REPO"/tests/test_*.py "$PRIV"/test_*.php "$PRIV"/test_*.py 2>/dev/null | sed -E 's#.*/test_##; s/\.(php|py)$//' | sort -u > "$WORK/files"
awk -F'\t' '$2=="unit"{print $3}' "$WORK/tsv" | sort -u > "$WORK/classified"
comm -23 "$WORK/files" "$WORK/classified" > "$WORK/unclassified"
comm -13 "$WORK/files" "$WORK/classified" > "$WORK/vanished"
if $LIST; then awk -F'\t' '{printf "%-9s %-7s %-34s %s\n",$1,$2,$3,$4}' "$WORK/tsv"; echo "unclassified: $(wc -l < "$WORK/unclassified")"; exit 0; fi

: > "$WORK/results"   # tier \t item \t result \t secs \t note
add() { printf '%s\t%s\t%s\t%s\t%s\n' "$@" >> "$WORK/results"; }
while read -r f; do add major "unclassified:$f" FAIL 0 "tests/test_$f is not in tests/tiers/tiers.tsv"; done < "$WORK/unclassified"
while read -r f; do add major "missing:$f" FAIL 0 "classified in tiers.tsv but tests/test_$f.* does not exist"; done < "$WORK/vanished"

sel() { awk -F'\t' -v k="$1" '$2==k{print $1"\t"$3}' "$WORK/tsv" | while IFS=$'\t' read -r t i; do
          want_tier "$t" || continue; [[ -n "$ONLY" && "$ONLY" != *",$i,"* ]] && continue; printf '%s\t%s\n' "$t" "$i"; done; }
sel unit > "$WORK/units"; sel docker > "$WORK/scen"

# ── units, on Linux in the test image ────────────────────────────────────────
if [[ -s "$WORK/units" ]]; then
  . "$REPO/docker/tiers/lib.sh" >/dev/null 2>&1
  # lib.sh installs its own traps; restore ours (they call tier_cleanup too).
  trap _cleanup EXIT
  trap '_cleanup; trap - EXIT; echo "RESULT: INTERRUPTED (no verdict, no stamp)"; exit 130' INT
  trap '_cleanup; trap - EXIT; echo "RESULT: INTERRUPTED (no verdict, no stamp)"; exit 143' TERM
  if ! tier_images >/dev/null 2>&1; then echo "cannot build the docker test images"; exit 2; fi
  echo "units: $(wc -l < "$WORK/units") file(s) on Linux (PHP 7.4) in $TIER_IMG_TEST ..."
  # Genuine paid plugin trees (Elementor Pro), read in place and never copied
  # into the repo. Not mounted when absent: elementor_pro_gate then FAILS.
  FIX_H=${SG_PRO_FIXTURES:-C:/tmp/genuine-fixtures}; FIX_MOUNT=()
  [[ -d $FIX_H ]] && FIX_MOUNT=(-v "$(tier_hostpath "$FIX_H"):/fix:ro")
  cut -f2 "$WORK/units" | docker run --rm -i "${TIER_NOPHONE[@]}" ${FIX_MOUNT[@]+"${FIX_MOUNT[@]}"} -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_TEST" -c "$TIER_SRC_COPY"'
      cd /w && mkdir -p logs && v=$(tr -d "\r" < VERSION); mkdir -p /tmp/pkg && { bash scripts/make-release.sh --out /tmp/pkg </dev/null >/tmp/pkg.log 2>&1 || tail -5 /tmp/pkg.log >&2; } && export SG_PACKAGE_ZIP=/tmp/pkg/serverscrub-$v.zip; bash tests/tiers/units-inner.sh' > "$WORK/units.out" 2>&1
  while IFS=$'\t' read -r t i; do
    l=$(awk -v k="$i" '$1=="U" && $2==k' "$WORK/units.out" | head -1)
    if [[ -z "$l" ]]; then add "$t" "$i" FAIL 0 "did not run (container: $(tail -1 "$WORK/units.out" | cut -c1-100))"
    else set -- $l; r=$3; s=$4; shift 5; add "$t" "$i" "$r" "$s" "$*"; fi
  done < "$WORK/units"
fi

# ── docker scenarios ──────────────────────────────────────────────────────────
INCOMPLETE=false
$UNITS_ONLY && [[ -s "$WORK/scen" ]] && INCOMPLETE=true
[[ -n "$ONLY" ]] && INCOMPLETE=true
if ! $UNITS_ONLY; then
  while IFS=$'\t' read -r t i; do
    s="$REPO/docker/tiers/$i.sh"; [[ -f "$s" ]] || s="$PRIV/tiers/$i.sh"
    [[ -f "$s" ]] || { add "$t" "$i" FAIL 0 "no scenario docker/tiers/$i.sh"; continue; }
    echo "scenario: $i ..."
    t0=$(date +%s); bash "$s" > "$WORK/scen-$i.out" 2>&1; rc=$?; d=$(( $(date +%s) - t0 ))
    res=$(grep -m1 '^TIER-RESULT' "$WORK/scen-$i.out")
    if [[ $rc -eq 0 && -n "$res" ]]; then add "$t" "$i" PASS "$d" "$(echo "$res" | awk '{print $4" checks"}')"
    else note=$(grep -m1 -E '^(FAIL|SKIP) ' "$WORK/scen-$i.out" | cut -c6-170); add "$t" "$i" FAIL "$d" "${note:-exit $rc, no TIER-RESULT: $(tail -1 "$WORK/scen-$i.out" | cut -c1-120)}"
      grep -E '^(FAIL|SKIP) ' "$WORK/scen-$i.out" | sed 's/^/      /' | head -12; fi
  done < "$WORK/scen"
fi

# ── the table ────────────────────────────────────────────────────────────────
echo
printf '%-9s %-34s %-6s %6s  %s\n' TIER ITEM RESULT SECS NOTE
printf '%s\n' "------------------------------------------------------------------------------------------------"
sort -t$'\t' -k3,3r -k1,1 -k2,2 "$WORK/results" | awk -F'\t' '$3!="PASS"{printf "%-9s %-34s %-6s %6s  %s\n",$1,$2,$3,$4,$5}'
awk -F'\t' '$3=="PASS"' "$WORK/results" | wc -l | xargs printf '(%s items passed, not listed one by one)\n'
# SERV-198: counted, passed included, and written into the signed stamp;
# check-gate.sh holds them against the expected count kept with the key.
np=$(awk -F'\t' 'NR==FNR{p[$3]=1; next} ($2 in p)' "$WORK/private" "$WORK/results" | wc -l | tr -d ' ')
npp=$(awk -F'\t' 'NR==FNR{p[$3]=1; next} ($2 in p) && $3=="PASS"' "$WORK/private" "$WORK/results" | wc -l | tr -d ' ')
echo "private tests: $np run, $npp passed$([[ -f "$PRIV/tiers.tsv" ]] || echo ' (none here: tests/private/ is absent)')"
echo
block=0
for t in critical major cosmetic; do
  n=$(awk -F'\t' -v t="$t" '$1==t' "$WORK/results" | wc -l); [[ $n -eq 0 ]] && continue
  p=$(awk -F'\t' -v t="$t" '$1==t && $3=="PASS"' "$WORK/results" | wc -l)
  printf '%-9s %4d / %-4d passed%s\n' "$t" "$p" "$n" "$([[ $t == cosmetic ]] && echo '   (never blocks)')"
  [[ $t != cosmetic && $p -ne $n ]] && block=1
done
[[ -n "$REPORT" ]] && cp "$WORK/results" "$REPORT"
verdict=GREEN; code=0
if [[ $block -ne 0 ]]; then verdict=BLOCKED; code=1; elif $INCOMPLETE; then verdict=INCOMPLETE; code=3; fi
# Signs a stamp (scripts/check-gate.sh verifies it): HMAC-SHA256 with a key
# outside the repository, made on the first gate run on this machine.
_hmac() {  # _hmac KEYFILE < data: HMAC-SHA256 hex (openssl, else python3, else php)
  local k; k=$(tr -d '\r\n' < "$1")
  if command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -hmac "$k" -r | cut -d' ' -f1
  elif command -v python3 >/dev/null 2>&1; then SGK="$k" python3 -c 'import hmac,hashlib,os,sys;print(hmac.new(os.environ["SGK"].encode(),sys.stdin.buffer.read(),hashlib.sha256).hexdigest())'
  elif command -v php >/dev/null 2>&1; then SGK="$k" php -r 'echo hash_hmac("sha256", stream_get_contents(STDIN), getenv("SGK")), "\n";'
  else return 1; fi
}
_sign() {
  local k="${SG_GATE_KEY_FILE:-$HOME/.serverscrub/gate.key}" s
  [[ -s $k ]] || { mkdir -p "$(dirname "$k")" && (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$k"); } || return 1
  s=$(_hmac "$k" < "$1") && [[ -n $s ]] || { echo "gate stamp: no openssl, python3 or php to sign with" >&2; return 1; }
  printf 'signature hmac-sha256 %s\n' "$s" >> "$1"
}
if [[ $TIER == gate ]]; then
  if [[ -n $STAMP_COMMIT && $(git -C "$REPO_GIT" rev-parse HEAD 2>/dev/null) == "$STAMP_COMMIT" ]] && git -C "$REPO_GIT" diff --quiet HEAD -- 2>/dev/null; then
    gd="$(cd "$REPO" && cd "$(git rev-parse --git-common-dir)" && pwd)/serverscrub-gate"
    mkdir -p "$gd" && {
      printf 'commit %s\ntier gate\nresult %s\nexit %s\nincomplete %s\ndate %s\nhost %s\n' \
        "$STAMP_COMMIT" "$verdict" "$code" "$INCOMPLETE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname 2>/dev/null || echo ?)"
      printf 'private tests: %s run, %s passed\n' "$np" "$npp"
      echo "--- results (tier, item, result, secs, note)"; cat "$WORK/results"; } > "$gd/$STAMP_COMMIT.txt.tmp" \
      && _sign "$gd/$STAMP_COMMIT.txt.tmp" \
      && mv -f "$gd/$STAMP_COMMIT.txt.tmp" "$gd/$STAMP_COMMIT.txt" \
      && echo "gate stamp: $gd/$STAMP_COMMIT.txt ($verdict)"
  else
    echo "gate stamp: none written (${STAMP_WHY:-HEAD or tracked files changed during the run}); this result cannot release anything"
  fi
fi
case $verdict in
  BLOCKED)    echo "RESULT: BLOCKED — a critical or major item did not pass" ;;
  INCOMPLETE) echo "RESULT: INCOMPLETE — not a release gate result (--only / --units-only)" ;;
  *)          echo "RESULT: GREEN" ;;
esac
exit $code
