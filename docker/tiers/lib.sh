# ServerScrub tiered suites — shared host-side helpers for docker/tiers/*.sh.
#
# Every scenario is a HOST script: it starts its own containers (--rm, unique
# names), copies what it needs into them, and removes them and its temp folder
# on exit, pass or fail. The last line it prints is
#     TIER-RESULT <name> pass <N> fail <M> [skip <K>]
# and it exits 0 only when M == 0 and K == 0. tests/tiers/run_tier.py reads it.
#
# Never points at production. Containers get --add-host entries that send the
# product's licence/update/CDN hosts to 127.0.0.1, so an install inside a test
# cannot phone home or pull a live release.

set -uo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

TIER_REPO="${TIER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
# Docker on Windows wants C:/..., not /c/...
tier_hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
TIER_REPO_H="$(tier_hostpath "$TIER_REPO")"
TIER_NAME="${TIER_NAME:-$(basename "$0" .sh)}"
TIER_TMP="$(mktemp -d "${TMPDIR:-/tmp}/sgtier-${TIER_NAME}-XXXXXX")"
TIER_TMP_H="$(tier_hostpath "$TIER_TMP")"
TIER_TAG="sgtier-${TIER_NAME}-$$"
TIER_CONTAINERS=(); TIER_NETWORKS=()
PASS=0; FAIL=0; SKIP=0

# The licence host is read from the product (License::WHMCS_URL), not written
# here: the repository is public and names no server of ours. Extra hosts to
# cut off: SG_TIER_NOPHONE_HOSTS (space-separated), e.g. an old mirror.
_lic=$(sed -n "s#.*WHMCS_URL *= *'https\?://\([^/']*\).*#\1#p" "$TIER_REPO/backend/lib/License.php" 2>/dev/null | head -1)
TIER_NOPHONE=(--add-host serverscrub.com:127.0.0.1 --add-host www.serverscrub.com:127.0.0.1
              --add-host raw.githubusercontent.com:127.0.0.1 --add-host api.github.com:127.0.0.1)
# Older releases the scenarios install (upgrade-keeps: 4.40.6) still name a
# legacy mirror in update.sh and get.sh. Read from the released tags at run
# time, as the licence host is, and cut off too (Shakaal, 17 Dec 2026).
_old=""
for _t in $(git -C "$TIER_REPO_H" tag --list 'v4.*' 2>/dev/null | sort -V | tail -12); do
  for _f in update.sh get.sh; do
    _old="$_old $(git -C "$TIER_REPO_H" show "$_t:$_f" 2>/dev/null | sed -n 's#^LEGACY_BASE="https\?://\([^/"$]*\).*#\1#p' | head -1)"
  done
done
for _h in $(printf '%s\n' $_lic $_old ${SG_TIER_NOPHONE_HOSTS:-} | sort -u); do TIER_NOPHONE+=(--add-host "$_h:127.0.0.1"); done
unset _h _lic _old _t _f
TIER_NOPHONE+=(
)   # github.com stays reachable: the WAF install downloads the OWASP CRS release from it

tier_cleanup() {
  local c
  for c in "${TIER_CONTAINERS[@]:-}" $(cat "$TIER_TMP/.containers" 2>/dev/null); do [[ -n "$c" ]] && docker rm -f "$c" >/dev/null 2>&1; done
  for c in "${TIER_NETWORKS[@]:-}" $(cat "$TIER_TMP/.networks" 2>/dev/null); do [[ -n "$c" ]] && docker network rm "$c" >/dev/null 2>&1; done
  [[ -n "${TIER_TMP:-}" && -d "$TIER_TMP" && "$TIER_TMP" == */sgtier-* ]] && rm -rf -- "$TIER_TMP"
}
trap tier_cleanup EXIT
# Interrupted: clean up and STOP. Falling through printed a TIER-RESULT with
# fail 0 for checks that never ran (Shakaal, 17 Dec 2026).
trap 'tier_cleanup; trap - EXIT; echo "TIER-RESULT ${TIER_NAME:-?} INTERRUPTED"; exit 130' INT
trap 'tier_cleanup; trap - EXIT; echo "TIER-RESULT ${TIER_NAME:-?} INTERRUPTED"; exit 143' TERM

ok()   { PASS=$((PASS + 1)); echo "ok   $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL $*"; }
skip() { SKIP=$((SKIP + 1)); echo "SKIP $*"; }
check(){ local d="$1"; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

tier_result() {
  echo "TIER-RESULT ${TIER_NAME} pass ${PASS} fail ${FAIL} skip ${SKIP}"
  [[ $FAIL -eq 0 && $SKIP -eq 0 ]]
}

# tier_image TAG DOCKERFILE [build-arg...] — the tag gets the Dockerfile's hash
# (and the build args), so an old image under the same name is never reused
# after the Dockerfile changed. Sets TIER_LAST_IMAGE.
tier_image() {
  local base=$1 df=$2; shift 2
  local h; h=$( { cat "$TIER_REPO/docker/$df"; echo "$*"; } | sha256sum | cut -c1-10)
  TIER_LAST_IMAGE="${base%%:*}:tier-${h}"
  docker image inspect "$TIER_LAST_IMAGE" >/dev/null 2>&1 && return 0
  echo "     building $TIER_LAST_IMAGE from docker/$df (one time)"
  docker build -q -f "$TIER_REPO_H/docker/$df" "$@" -t "$TIER_LAST_IMAGE" "$TIER_REPO_H/docker" >/dev/null
}
tier_images() {
  tier_image serverscrub-waf  Dockerfile.waf                            && TIER_IMG_WAF=$TIER_LAST_IMAGE  &&
  tier_image serverscrub-test Dockerfile --build-arg PHP_STREAM=7.4     && TIER_IMG_TEST=$TIER_LAST_IMAGE &&
  tier_image serverscrub-test Dockerfile.systemd --build-arg BASE="$TIER_IMG_TEST" && TIER_IMG_SYSD=$TIER_LAST_IMAGE &&
  tier_image serverscrub-waf  Dockerfile.systemd --build-arg BASE="$TIER_IMG_WAF"  && TIER_IMG_SYSD_WAF=$TIER_LAST_IMAGE
}
# A throwaway admin password for this run only, kept in the temp dir.
tier_pass() { [[ -s "$TIER_TMP/adminpass" ]] || { od -An -tx1 -N12 /dev/urandom | tr -d ' \n' | sed 's/^/Sg-/' > "$TIER_TMP/adminpass"; }; cat "$TIER_TMP/adminpass"; }

# The candidate: a release zip built from the working tree, in a container, the
# way make-release.sh builds it. Written to $TIER_TMP/candidate.zip.
tier_candidate_zip() {
  [[ -s "$TIER_TMP/candidate.zip" ]] && return 0
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_TEST" -c "$TIER_SRC_COPY"'
    cd /w && bash scripts/make-release.sh --out /w/out >/w/build.log 2>&1 || { tail -5 /w/build.log; exit 1; }
    cp /w/out/serverscrub-*.zip /t/candidate.zip' >/dev/null || return 1
  [[ -s "$TIER_TMP/candidate.zip" ]]
}

# The release before the candidate, from its git tag (dist/ in the tagged tree).
# Never older than 4.40.4: <=4.40.3's uninstall took a server's network down.
tier_previous_zip() {
  local cur tag v
  cur="$(tr -d '[:space:]' < "$TIER_REPO/VERSION" 2>/dev/null)"
  for tag in $(git -C "$TIER_REPO_H" tag -l 'v4.*' --sort=-v:refname); do
    v=${tag#v}; [[ "$v" == "$cur" ]] && continue
    git -C "$TIER_REPO_H" merge-base --is-ancestor "$tag" HEAD 2>/dev/null || continue
    if git -C "$TIER_REPO_H" cat-file -e "$tag:dist/serverscrub-$v.zip" 2>/dev/null; then
      git -C "$TIER_REPO_H" show "$tag:dist/serverscrub-$v.zip" > "$TIER_TMP/previous.zip"
      echo "$v" > "$TIER_TMP/previous.version"; return 0
    fi
  done
  return 1
}

# tier_run NAME IMAGE [docker-run options...] [-- command...]
# Detached; the run's temp dir is at /t, the repo read-only at /src. Prints
# the container name.
tier_run() {
  local n="${TIER_TAG}-$1" img=$2; shift 2
  local opts=() cmd=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do opts+=("$1"); shift; done
  [[ "${1:-}" == "--" ]] && { shift; cmd=("$@"); }
  echo "$n" >> "$TIER_TMP/.containers"   # via a file: tier_run runs inside $(...)
  docker run -d --name "$n" "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" \
    "${opts[@]}" "$img" "${cmd[@]}" >/dev/null || return 1
  echo "$n"
}
# systemd as PID 1 (the image's own entrypoint)
tier_run_sysd()  { tier_run "$1" "${TIER_SYSD_IMAGE:-$TIER_IMG_SYSD}" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock "${@:2}"; }
# any image, kept alive with sleep
tier_run_plain() { local n=$1 img=$2; shift 2; tier_run "$n" "$img" --entrypoint sleep "$@" -- infinity; }
tier_exec()      { local c=$1; shift; docker exec "$c" bash -c "$*"; }
# tier_network NAME — a private docker network for this run, removed on exit.
tier_network() { local n="${TIER_TAG}-$1"; docker network create "$n" >/dev/null || return 1; echo "$n" >> "$TIER_TMP/.networks"; echo "$n"; }

# A Windows checkout (core.autocrlf=true) has CRLF in text files git stores as
# LF. A package built from it is not the package a release is (4.41.0 tests:
# VERSION, install.sh "not as packed"). Every copy of the tree into a container
# goes through TIER_SRC_COPY, which turns exactly those files back to LF.
git -C "$TIER_REPO_H" ls-files --eol 2>/dev/null | awk '$2=="w/crlf"{print $NF}' > "$TIER_TMP/crlf.txt"
TIER_SRC_COPY='mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git --exclude=./dist -cf - . | tar -xf - -C /w && cd /w && { [ ! -s /t/crlf.txt ] || tr -d "\r" < /t/crlf.txt | xargs -r sed -i "s/\r\$//" 2>/dev/null; true; }'

# The candidate with the patch version bumped: what the NEXT update will look
# like to a server running the candidate. $TIER_TMP/next.zip, version in next.version.
tier_next_zip() {
  [[ -s "$TIER_TMP/next.zip" ]] && return 0
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_TEST" -c "$TIER_SRC_COPY"'
    v=$(tr -d "\r\n " < VERSION); n="${v%.*}.$(( ${v##*.} + 1 ))"; echo "$n" > VERSION; echo "$n" > /t/next.version
    sed -i "s/define(.SG_VERSION., *.$v.)/define('"'"'SG_VERSION'"'"', '"'"'$n'"'"')/" backend/config/config.php
    grep -q "$n" backend/config/config.php || { echo "could not bump SG_VERSION"; exit 1; }
    bash scripts/make-release.sh --out /w/out >/w/build.log 2>&1 || { tail -5 /w/build.log; exit 1; }
    cp /w/out/serverscrub-*.zip /t/next.zip' >/dev/null || return 1
  [[ -s "$TIER_TMP/next.zip" ]]
}
