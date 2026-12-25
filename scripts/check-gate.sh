#!/usr/bin/env bash
# ServerScrub — is there a GREEN release-gate result for this commit?
#
#   bash scripts/check-gate.sh [REV]        REV defaults to HEAD
#
# Shakaal runs `bash tests/tiers/run.sh gate` (critical + major) on the GO
# commit; on a clean tree it writes <git-common-dir>/serverscrub-gate/<commit>.txt.
# Gabbar does not re-run the suite: scripts/publish.sh calls this, and the
# release stops unless a stamp says
#   result GREEN, exit 0, incomplete false, tier gate
# for a commit G whose TREE is REV's tree except release bookkeeping
# (VERSION, latest.json, dist/ as whole files; CHANGELOG.md only in its
# "## [...]" headings; backend/config/config.php and frontend/index.html
# only in lines where the old version became the new one) and the private
# paths a release leaves out (docs/findings/, docs/specs/, docs/design/, .gitignore). The tree, not the history:
# a release is a squashed commit on main, never a descendant of the GO
# commit, so an ancestry test refused every release (Gabbar, 17 Dec 2026).
# A stamp for a commit with other code still never covers REV: the trees
# differ in that code. Anything else changed
# since G means the code being released is not the code that was judged
# (Shakaal, 16 Dec 2026: a <script> in index.html rode on an older stamp).
# A stamp must also list, as PASS, every critical and major row of G's own
# tests/tiers/tiers.tsv: a hand-written stamp with no results was accepted.
# The stamp is a convenience, not proof: anyone who can write the git dir
# can forge one with every row.
# Renames are never detected (--no-renames): a moved file is a deletion at
# its old path, so `git mv backend/lib/X.php docs/findings/` is refused
# (Shakaal, 17 Dec 2026: it passed GREEN, listed only by its new path).
# SERV-198 (Shakaal #93): private tests (tests/private, never committed)
# did not count. A gate run on a checkout without them came out GREEN and
# could release. The stamp now says "private tests: N run, P passed", signed
# with the rest, and a stamp is refused without that line, with N below the
# expected count, or with any private test failed. The expected count is kept
# beside the signing key under a name derived from the key, so no public file
# says where it is; it is set with
#   bash scripts/check-gate.sh --expect-private N
# (no revision with it: that is refused, exit 2, and the count is unchanged).
# A missing or unreadable count refuses ("expected private count unknown").
# Lowering it is allowed, deliberately, and said: "expected private count
# lowered from A to B".
# Exit 0 covered, 1 not covered, 2 usage error.
set -euo pipefail
SET_EXPECT=""
if [[ ${1:-} == --expect-private ]]; then
  [[ ${2:-} =~ ^[0-9]+$ ]] || { echo "check-gate: --expect-private needs a whole number" >&2; exit 2; }
  # SERV-215 (Shakaal #95): "--expect-private N REV" set the count and exited
  # 0 without checking REV, so a caller who meant "check REV against N" got a
  # pass and a changed count. Setting and checking are separate calls.
  [[ $# -eq 2 ]] || { echo "check-gate: --expect-private N takes no revision; it only sets the count. Check a revision with: bash scripts/check-gate.sh REV" >&2; exit 2; }
  SET_EXPECT=$2
fi
REV=${1:-HEAD}
[[ -z $SET_EXPECT ]] || REV=HEAD
cd "$(dirname "$0")/.."
TARGET=$(git rev-parse --verify -q "${REV}^{commit}") || [[ -n $SET_EXPECT ]] || { echo "check-gate: no such commit: $REV" >&2; exit 2; }
GD="$(cd "$(git rev-parse --git-common-dir)" && pwd)/serverscrub-gate"
# docs/specs/, docs/design/ and .gitignore (4.42.2): written for people, never
# run or shipped as product; 4.42.1 needed a full gate rerun only because 8
# internal specs left the tree. A product file moved there is still a
# deletion at its old path (--no-renames), so it is still refused.
ALLOWED='^(VERSION|latest\.json|dist/.*|docs/findings/.*|docs/specs/.*|docs/design/.*|\.gitignore)$'
# A stamp is signed by run.sh with a key kept outside the repository and its
# git directory (4.41.2; Shakaal: a stamp listing every row as PASS could be
# written by hand). HMAC-SHA256 over every line but the signature. Whoever can
# read the key can still sign: this stops a stamp typed or copied in, not a
# deliberate forgery by someone on this machine.
KEY_FILE="${SG_GATE_KEY_FILE:-$HOME/.serverscrub/gate.key}"
_hmac() {  # _hmac KEYFILE < data: HMAC-SHA256 hex (openssl, else python3, else php)
  local k; k=$(tr -d '\r\n' < "$1")
  if command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -hmac "$k" -r | cut -d' ' -f1
  elif command -v python3 >/dev/null 2>&1; then SGK="$k" python3 -c 'import hmac,hashlib,os,sys;print(hmac.new(os.environ["SGK"].encode(),sys.stdin.buffer.read(),hashlib.sha256).hexdigest())'
  elif command -v php >/dev/null 2>&1; then SGK="$k" php -r 'echo hash_hmac("sha256", stream_get_contents(STDIN), getenv("SGK")), "\n";'
  else return 1; fi
}
sig_of() { grep -v '^signature ' "$1" | _hmac "$KEY_FILE"; }

# ── the expected private-test count (SERV-198) ──────────────────────────────
# Named from the key: whoever cannot read the key cannot find, or guess, it.
_priv_path() { local n; [[ -s $KEY_FILE ]] && n=$(printf '%s' "serverscrub private test count $1" | _hmac "$KEY_FILE") && [[ -n $n ]] && printf '%s/.%s' "$(dirname "$KEY_FILE")" "${n:0:24}"; }
_on_windows() { case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) return 0 ;; esac; return 1; }
if [[ -n $SET_EXPECT ]]; then
  p=$(_priv_path expected) || { echo "check-gate: no gate key yet; run the gate once first" >&2; exit 2; }
  (umask 077; printf '%s\n' "$SET_EXPECT" > "$p.tmp" && chmod 600 "$p.tmp" && mv -f "$p.tmp" "$p") \
    || { echo "check-gate: could not write the expected private count" >&2; exit 2; }
  echo "expected private count set to $SET_EXPECT"
  exit 0
fi
EXPECT=""
if p=$(_priv_path expected) && [[ -f $p && -r $p ]]; then
  e=$(tr -d '\r\n ' < "$p")
  # Readable by the release user only (POSIX modes mean nothing on Windows).
  if [[ $e =~ ^[0-9]+$ ]] && { _on_windows || [[ $(stat -c '%a' "$p" 2>/dev/null || stat -f '%Lp' "$p" 2>/dev/null) =~ ^[67]00$|^400$ ]]; }; then
    EXPECT=$e
  fi
fi
if [[ -n $EXPECT ]] && seen=$(_priv_path seen); then
  last=$(tr -d '\r\n ' 2>/dev/null < "$seen" || true)
  if [[ $last =~ ^[0-9]+$ && $EXPECT -lt $last ]]; then
    echo "check-gate: expected private count lowered from $last to $EXPECT" >&2
    printf '%s expected private count lowered from %s to %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$last" "$EXPECT" >> "$(_priv_path log)" 2>/dev/null || true
  fi
  [[ $last == "$EXPECT" ]] || (umask 077; printf '%s\n' "$EXPECT" > "$seen") 2>/dev/null || true
fi
# "N run, P passed" from a stamp's own line, or nothing.
private_line() { sed -n 's/^private tests: \([0-9][0-9]*\) run, \([0-9][0-9]*\) passed\r\{0,1\}$/\1 \2/p' "$1" | head -1; }
signed() { local s; [[ -s $KEY_FILE ]] && s=$(sig_of "$1") && [[ -n $s ]] && [[ $(sed -n 's/^signature hmac-sha256 //p' "$1" | head -1) == "$s" ]]; }
VERSION_ONLY='^(backend/config/config\.php|frontend/index\.html)$'

# Every changed line of $3 between $1 and $2 is an old line with the old
# version replaced by the new one; nothing else added, removed or moved.
version_only() {
  local v0 v1
  v0=$(git show "$1:VERSION" 2>/dev/null | tr -d '\r\n ') ; v1=$(git show "$2:VERSION" 2>/dev/null | tr -d '\r\n ')
  [[ $v0 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $v1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  git diff --no-renames -U0 --no-color "$1" "$2" -- "$3" | awk -v a="$v0" -v b="$v1" '
    function swap(s,   o, i) { o = ""; while ((i = index(s, a)) > 0) { o = o substr(s, 1, i - 1) b; s = substr(s, i + length(a)) } return o s }
    /^(---|\+\+\+) / { next }
    /^-/ { old[++no] = swap(substr($0, 2)); next }
    /^\+/ { new[++nn] = substr($0, 2); next }
    /^@@/ { if (no != nn) bad = 1; for (k = 1; k <= no; k++) if (old[k] != new[k]) bad = 1; no = 0; nn = 0 }
    END { if (no != nn) bad = 1; for (k = 1; k <= no; k++) if (old[k] != new[k]) bad = 1; exit bad }'
}

# CHANGELOG.md between $1 and $2 differs only in "## [...]" heading lines
# (and blank lines next to them): Unreleased renamed to the version.
headings_only() {
  git diff --no-renames -U0 --no-color "$1" "$2" -- CHANGELOG.md | awk '
    /^(---|\+\+\+) / { next }
    /^[-+]/ { l = substr($0, 2); sub(/\r$/, "", l); if (l != "" && l !~ /^## \[/) bad = 1 }
    END { exit bad }'
}

# 4.42.3 (user, 21 Dec 2026: "change in release notes do not require a full
# test"): CHANGELOG.md may change in any line, provided that is all it is.
# A plain-text edit of the same regular file: status M, mode 100644 on both
# sides (no mode change, symlink or creation/deletion), not binary. A rename
# cannot pass: --no-renames makes it a deletion plus an addition.
# Both paths for CHANGELOG.md also require plain text, mode 100644: before
# this, a binary CHANGELOG ("Binary files differ", no +/- lines) or a chmod
# passed headings_only. $3 is the allowed status letters.
changelog_plain() {
  local raw num
  raw=$(git diff --no-renames --raw --no-abbrev "$1" "$2" -- CHANGELOG.md)
  [[ $raw =~ ^:(100644|000000)\ 100644\ [0-9a-f]+\ [0-9a-f]+\ [$3]$'\t'CHANGELOG\.md$ ]] || return 1
  [[ ${BASH_REMATCH[1]} == 000000 && $3 != *A* ]] && return 1
  num=$(git diff --no-renames --numstat "$1" "$2" -- CHANGELOG.md)
  [[ $num =~ ^[0-9]+$'\t'[0-9]+$'\t'CHANGELOG\.md$ ]]
}
changelog_text_only() { changelog_plain "$1" "$2" M; }

# Every critical and major row of $1's tiers.tsv is PASS in stamp $2.
rows_missing() {
  local want
  want=$(git show "$1:tests/tiers/tiers.tsv" 2>/dev/null | tr -d '\r' | awk -F'\t' '($1=="critical"||$1=="major") && ($2=="unit"||$2=="docker") {print $1"\t"$3}' | sort -u)
  [[ -n $want ]] || { echo "no critical/major rows in tests/tiers/tiers.tsv"; return; }
  comm -23 <(printf '%s\n' "$want") <(awk '/^--- results/{r=1;next} r' "$2" | tr -d '\r' | awk -F'\t' '$3=="PASS"{print $1"\t"$2}' | sort -u) | head -3 | tr '\t\n' ': '
}

field() { sed -n "s/^$1 //p" "$2" | head -1; }
best=""; why=""; cl=""
if [[ -d $GD ]]; then
  for f in "$GD"/*.txt; do
    [[ -f $f ]] || continue
    c=$(field commit "$f")
    [[ $c =~ ^[0-9a-f]{40}$ && $(basename "$f" .txt) == "$c" ]] || continue
    git cat-file -e "${c}^{commit}" 2>/dev/null || continue
    if ! signed "$f"; then why="${why}  ${c:0:7}: not signed by run.sh with this machine's gate key ($KEY_FILE)"$'\n'; continue; fi
    if [[ $(field tier "$f") != gate || $(field result "$f") != GREEN || $(field exit "$f") != 0 || $(field incomplete "$f") != false ]]; then
      why="${why}  ${c:0:7}: $(field result "$f") (exit $(field exit "$f"))"$'\n'; continue
    fi
    pl=$(private_line "$f")
    if [[ -z $pl ]]; then why="${why}  ${c:0:7}: no private-tests line (a stamp from before 4.42.4): run the gate again"$'\n'; continue; fi
    read -r pn pp <<< "$pl"
    if [[ -z $EXPECT ]]; then why="${why}  ${c:0:7}: expected private count unknown (set it: bash scripts/check-gate.sh --expect-private N)"$'\n'; continue; fi
    if [[ $pn -lt $EXPECT ]]; then why="${why}  ${c:0:7}: private tests: $pn run, $EXPECT expected"$'\n'; continue; fi
    if [[ $pp -lt $pn ]]; then why="${why}  ${c:0:7}: private tests: $((pn - pp)) of $pn failed"$'\n'; continue; fi
    miss=$(rows_missing "$c" "$f")
    if [[ -n $miss ]]; then why="${why}  ${c:0:7}: GREEN, but not a full gate result (no PASS for: $miss)"$'\n'; continue; fi
    extra=""; notes=""
    while read -r p; do
      [[ -z $p || $p =~ $ALLOWED ]] && continue
      [[ $p =~ $VERSION_ONLY ]] && version_only "$c" "$TARGET" "$p" && continue
      [[ $p == CHANGELOG.md ]] && changelog_plain "$c" "$TARGET" MA && headings_only "$c" "$TARGET" && continue
      [[ $p == CHANGELOG.md ]] && changelog_text_only "$c" "$TARGET" && { notes=1; continue; }
      extra="${extra}${p}"$'\n'
    done < <(git diff --no-renames --name-only "$c" "$TARGET")
    extra=${extra%$'\n'}
    if [[ -n $extra ]]; then
      why="${why}  ${c:0:7}: GREEN, but $(printf '%s\n' "$extra" | wc -l | tr -d ' ') file(s) changed since, e.g. $(printf '%s\n' "$extra" | head -3 | tr '\n' ' ')"$'\n'; continue
    fi
    best=$f; cl=$notes; break
  done
fi
if [[ -n $best ]]; then
  c=$(field commit "$best")
  echo "release gate: GREEN for ${c:0:7} ($(field date "$best")), covers ${TARGET:0:7}"
  echo "  $(grep -m1 '^private tests: ' "$best" | tr -d '\r') (expected $EXPECT)"
  [[ -n $cl ]] && echo "  CHANGELOG.md text changed since: release notes only, result carried over from stamped commit $c"
  awk '/^--- results/{r=1;next} r' "$best" | awk -F'\t' 'NF>=3{n[$1]++; if($3=="PASS")p[$1]++} END{for(t in n) printf "  %-9s %d/%d passed\n", t, p[t], n[t]}' | sort
  exit 0
fi
echo "release gate: NO green gate result covers ${TARGET:0:7}." >&2
[[ -n $why ]] && { echo "  results found, none usable:" >&2; printf '%s' "$why" >&2; }
echo "  Shakaal: on a clean checkout of the GO commit, bash tests/tiers/run.sh gate" >&2
echo "  (stamps are kept in $GD)" >&2
exit 1
