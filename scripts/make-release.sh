#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════════════════
# ServerScrub — Release builder
# Builds the distributable zip, computes its SHA256, and writes latest.json so the
# update channel is always internally consistent (kills filename/hash drift).
#
# Usage:
#   bash scripts/make-release.sh                 # build for the version in ./VERSION
#   bash scripts/make-release.sh --out dist      # write zip + manifest into dist/
#   SG_RELEASES_REPO=owner/repo bash scripts/make-release.sh
#
# Output (default ./dist):
#   dist/serverscrub-<version>.zip
#   dist/latest.json
#
# Publish step (manual, to the PUBLIC releases repo):
#   cp dist/serverscrub-<v>.zip  <releases-repo>/dist/
#   cp dist/latest.json            <releases-repo>/latest.json
#   git -C <releases-repo> add -A && git commit -m "release <v>" && git push
# ════════════════════════════════════════════════════════════════════════════════

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${REPO_DIR}/dist"
RELEASES_REPO="${SG_RELEASES_REPO:-admin-lagoonspace/cP-Defender}"
RELEASES_BRANCH="${SG_RELEASES_BRANCH:-main}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) shift; OUT_DIR="${1:?--out needs a path}" ;;
    --out=*) OUT_DIR="${1#--out=}" ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "  ${GREEN}✔${NC}  $*"; }
info() { echo -e "  ${CYAN}→${NC}  $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC}  $*"; }

VERSION="$(tr -d '[:space:]' < "${REPO_DIR}/VERSION")"
[[ -n "$VERSION" ]] || { echo "VERSION file empty"; exit 1; }

info "Building ServerScrub v${VERSION}"

# ── Stage the payload (code only — mirrors what install.sh consumes) ───────────
STAGE="$(mktemp -d /tmp/sg-rel.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
PKG="${STAGE}/serverscrub"
mkdir -p "$PKG"
# scripts/ is in this list, but only three files inside it survive -- see the
# prune immediately below. It is listed here so that this allowlist,
# build.py's ITEMS and update.sh's UPDATE_DIRS stay literally identical, which
# tests/test_packaging.php enforces: those three lists are what the product
# consists of, and they have disagreed before, each time delivering a release
# that was correct in the zip and wrong on the server.
for item in backend frontend whm cpanel scripts install.sh uninstall.sh update.sh upgrade.sh test.sh VERSION; do
  [[ -e "${REPO_DIR}/${item}" ]] && cp -r "${REPO_DIR}/${item}" "${PKG}/"
done

# ── Stamp the cache-busting query on frontend assets ──────────────────────────
#
# Without this a browser keeps serving the previous app.css/app.js after an
# update -- which during development rendered an unstyled 1536px logo over the
# whole page, and on a customer server would silently mix new markup with old
# styles.
#
# STAMPED ON THE STAGED COPY, NOT THE SOURCE TREE. This used to run `sed -i`
# against ${REPO_DIR}/frontend/index.html before staging, so building a release
# EDITED THE WORKING TREE as a side effect. Two consequences: a build could
# leave uncommitted changes behind on the developer's machine, and inside the
# docker test container -- where the repo is mounted read-only precisely so a
# test run cannot modify the working tree -- it failed with
#
#   sed: couldn't open temporary file /opt/serverscrub-src/frontend/sedXXXX:
#   Read-only file system
#
# and then exited 0 anyway, so no package was built and the packaging
# assertions had nothing to assert against. A build script has no business
# writing to its own source.
#
# Every local css/js reference, not a hand-kept list of three. charts.js was
# missing from that list, so a browser kept the pre-4.1.0 copy after an update:
# Charts was defined but had no donut() or bars(), the new dashboard skipped
# those panels rather than throwing, and three sections were blank with nothing
# in the console to say why.
if [[ -f "${PKG}/frontend/index.html" ]]; then
  sed -i -E "s#(src|href)=\"(css/[A-Za-z0-9_.-]+\.css|js/[A-Za-z0-9_.-]+\.js|images/[A-Za-z0-9_.-]+\.(png|jpg|svg|webp|ico))(\?v=[^\"]*)?\"#\1=\"\2?v=${VERSION}\"#g" \
      "${PKG}/frontend/index.html"
  # The same version for images built in JavaScript.
  sed -i -E "s#window\.SG_ASSET_V = \"[^\"]*\";#window.SG_ASSET_V = \"${VERSION}\";#" \
      "${PKG}/frontend/index.html"
fi

# ── Prune scripts/ to the ops allowlist ───────────────────────────────────────
#
# scripts/ holds the release machinery -- publish.sh, make-release.sh (this
# file), preflight.py, build.py, the check-* gates -- plus webhook.php, which
# belongs with the site deployment. None of that goes on a server.
#
# What ships is the CDN trio. These run ON a host that serves releases, and
# until 4.36.2 they reached one only by a human copying a raw GitHub URL. That
# is why 4.36.1 could not clear the stale latest.json it was released to fix:
# the fix was inside cdn-sync.sh, and nothing delivered cdn-sync.sh.
#
# A PRUNE, not a copy list, so the default for anything new in scripts/ is
# "does not ship". A new release gate added next month is excluded by having
# been forgotten, which is the right way round for this decision.
OPS_SCRIPTS=( cdn-sync.sh cdn-setup.sh cdn-trigger-watch.sh )
if [[ -d "${PKG}/scripts" ]]; then
  for _f in "${PKG}/scripts"/*; do
    [[ -e "$_f" ]] || continue
    _keep=0
    for _ops in "${OPS_SCRIPTS[@]}"; do
      [[ "$(basename "$_f")" == "$_ops" ]] && _keep=1
    done
    [[ "$_keep" == "1" ]] || rm -rf "$_f"
  done
fi
for _ops in "${OPS_SCRIPTS[@]}"; do
  if [[ ! -f "${PKG}/scripts/${_ops}" ]]; then
    echo "  [x] ops script missing from the payload: scripts/${_ops}" >&2
    exit 1
  fi
done

# Build leftovers must not ship. v3.27.3 went out carrying
# backend/daemon/__pycache__/monitor.cpython-{310,312}.pyc -- bytecode from the
# maintainer's machine, for interpreters the target servers do not run (cPanel
# hosts are on 3.6). Harmless in that Python only loads the .pyc matching its
# own version, but it is someone else's build output inside a security product,
# and the staging step should copy the source tree, not whatever happens to be
# sitting in it.
find "$PKG" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$PKG" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name '.DS_Store' \) -delete 2>/dev/null || true
# Written by a run of the product in this tree: that server's own patterns.
rm -f "${PKG}/backend/signatures/signatures.json"

# ── What is in it ─────────────────────────────────────────────────────────────
# Last, when nothing in the payload changes any more. install.sh and update.sh
# check it, and the scanner knows the product's own files by it.
( cd "$PKG" && rm -f backend/data/package-files.sha256 \
    && find . -type f | sed 's#^\./##' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 sha256sum \
    | sed 's/^\([0-9a-f]*\) \*/\1  /' > "${STAGE}/files" && mv "${STAGE}/files" backend/data/package-files.sha256 )

mkdir -p "$OUT_DIR"
ZIP_NAME="serverscrub-${VERSION}.zip"
ZIP_PATH="${OUT_DIR}/${ZIP_NAME}"
rm -f "$ZIP_PATH"
# `zip` where it exists, Python where it does not. The maintainer builds on
# Windows, where Git Bash ships no zip binary and the release simply stopped at
# "zip: command not found" -- the same class of problem as the php gate below,
# a pipeline step that assumes a Unix toolchain it does not have. The Python
# branch sets the mode bits explicitly, because zipfile defaults to 0600 and
# the shell scripts inside must stay executable.
if command -v zip >/dev/null 2>&1; then
  ( cd "$STAGE" && zip -rq "$ZIP_PATH" serverscrub )
else
  SG_PY=""
  for c in "${REPO_DIR}/python/python.exe" "${REPO_DIR}/python/python" python3 python; do
    command -v "$c" >/dev/null 2>&1 && { SG_PY="$c"; break; }
  done
  [[ -z "$SG_PY" ]] && { echo "Neither zip nor python available to build the archive" >&2; exit 1; }
  info "zip not found — building the archive with ${SG_PY}"
  "$SG_PY" - "$STAGE" "$ZIP_PATH" <<'PYZIP'
import os, sys, time, zipfile

stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(os.path.join(stage, 'serverscrub')):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage).replace(os.sep, '/')
            # The file's REAL mtime, not a fixed epoch.
            #
            # This pinned every entry to (1980, 1, 1) -- presumably for a
            # reproducible archive. The cost was severe: rsync's default quick
            # check is size + mtime, so on the receiving server any file whose
            # size had not changed looked identical to the one already there
            # and was never transferred. config.php sat at 4.10.0 through five
            # updates because the version string stayed six characters long.
            #
            # update.sh now passes --checksum and no longer depends on this,
            # but a timestamp that is a lie breaks every other tool that
            # compares files too.
            st = os.stat(full)
            zi = zipfile.ZipInfo(rel, date_time=time.localtime(st.st_mtime)[:6])
            zi.compress_type = zipfile.ZIP_DEFLATED
            # 0755 for scripts, 0644 for everything else
            mode = 0o755 if rel.endswith('.sh') or rel.endswith('.py') else 0o644
            zi.external_attr = mode << 16
            with open(full, 'rb') as fh:
                z.writestr(zi, fh.read())
PYZIP
fi
ok "Built ${ZIP_PATH} ($(wc -c < "$ZIP_PATH") bytes)"

# ── Checksum ──────────────────────────────────────────────────────────────────
if command -v sha256sum >/dev/null 2>&1; then
  SHA="$(sha256sum "$ZIP_PATH" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  SHA="$(shasum -a 256 "$ZIP_PATH" | awk '{print $1}')"
else
  echo "No sha256 tool available" >&2; exit 1
fi
ok "SHA256: ${SHA}"

# ── Syntax gate ───────────────────────────────────────────────────────────────
# Every PHP file must parse before it can be packaged. This is here because a
# release shipped with an API that returned 501 to every request and the build
# had no opinion about it at all: nothing in the pipeline ever executed or even
# parsed the code it was zipping.
# Prefer the repo-local interpreter: the maintainer builds on Windows, where
# there is no system php, so "command -v php" found nothing and the gate quietly
# skipped itself on every single release. A gate that silently does nothing is
# worse than no gate — it reads green. Absence is now a hard failure unless
# overridden on purpose.
SG_PHP=""
for _p in "${REPO_DIR}/php/php.exe" "${REPO_DIR}/php/php"; do
    [[ -x "$_p" ]] && { SG_PHP="$_p"; break; }
done
[[ -z "$SG_PHP" ]] && command -v php >/dev/null 2>&1 && SG_PHP="php"

if [[ -n "$SG_PHP" ]]; then
    _BAD=0
    while IFS= read -r _f; do
        if ! "$SG_PHP" -l "$_f" >/dev/null 2>&1; then
            echo "  PARSE ERROR: $_f"
            "$SG_PHP" -l "$_f" 2>&1 | sed 's/^/    /'
            _BAD=$((_BAD+1))
        fi
    done < <(find "${REPO_DIR}/backend" -name '*.php' -type f)
    if [[ $_BAD -gt 0 ]]; then
        echo "Refusing to build: ${_BAD} PHP file(s) failed to parse." >&2
        exit 1
    fi
    ok "PHP syntax: all files parse"

    # php -l reports success on an EMPTY file, so a truncated-to-zero source
    # passes the parse gate cleanly. That is not hypothetical: 3.19.2 shipped a
    # zero-byte config.php and this gate called it green. Size and content are
    # checked separately from syntax.
    _EMPTY=0
    while IFS= read -r _f; do
        if [[ ! -s "$_f" ]]; then
            echo "  EMPTY FILE: $_f"
            _EMPTY=$((_EMPTY+1))
        fi
    done < <(find "${REPO_DIR}/backend" -name '*.php' -type f)
    if [[ $_EMPTY -gt 0 ]]; then
        echo "Refusing to build: ${_EMPTY} PHP file(s) are empty." >&2
        exit 1
    fi

    # config.php is required by every other file; if it loses its defines the
    # whole product dies with "Direct access denied" and nothing else explains
    # why. Assert the constants the guards actually test for.
    _CFG="${REPO_DIR}/backend/config/config.php"
    for _need in SG_ROOT SG_VERSION SG_DB QUARANTINE_DIR; do
        if ! grep -q "define('${_need}'" "$_CFG"; then
            echo "Refusing to build: config.php does not define ${_need}" >&2
            exit 1
        fi
    done

    # The version in config.php must match ./VERSION, or the UI reports one
    # version while the updater compares another.
    _CFGVER="$(grep -oP "SG_VERSION',\s*'\K[^']+" "$_CFG" || true)"
    if [[ "$_CFGVER" != "$VERSION" ]]; then
        echo "Refusing to build: config.php says ${_CFGVER}, VERSION says ${VERSION}" >&2
        exit 1
    fi
    ok "config.php: constants present, version ${_CFGVER}"
elif [[ "${SG_ALLOW_UNVERIFIED:-0}" == "1" ]]; then
    warn "No PHP interpreter — syntax gate SKIPPED by SG_ALLOW_UNVERIFIED=1"
else
    echo "No PHP interpreter found. The syntax gate cannot run." >&2
    echo "  Put one at ${REPO_DIR}/php/php.exe, install php, or set" >&2
    echo "  SG_ALLOW_UNVERIFIED=1 to build without parsing the code." >&2
    exit 1
fi

# ── Manifest ──────────────────────────────────────────────────────────────────
# Primary download is our own CDN (no API limits, reachable when GitHub is
# firewalled); get.sh/update.sh fall back to the GitHub raw mirror on failure.
CDN_BASE="${SG_CDN_BASE:-https://serverscrub.com/releases}"
DL_URL="${CDN_BASE}/dist/${ZIP_NAME}"
MIRROR_URL="https://raw.githubusercontent.com/${RELEASES_REPO}/${RELEASES_BRANCH}/dist/${ZIP_NAME}"
# Notes point at THIS version's notes, not the full history. A user opening the
# notes for the release they just installed wants the one section.
#
# ON GITHUB, NOT THE CDN, and unlike the download there is no fallback here:
# the panel renders ONE url as a "Release Notes" link, so it has to be one that
# exists. It pointed at ${CDN_BASE}/v<version>/CHANGELOG.md, which 404s --
# the CDN has never been populated, so every serverscrub.com path is empty.
# The zip survives that because update.sh walks both channels; a single link in
# the UI does not.
#
# dist/notes-<version>.md is committed by publish.sh, so this URL is live the
# moment the release is pushed, and GitHub renders the markdown.
NOTES_URL="https://github.com/${RELEASES_REPO}/blob/${RELEASES_BRANCH}/dist/notes-${VERSION}.md"
cat > "${OUT_DIR}/latest.json" << JSON
{
  "version": "${VERSION}",
  "url": "${DL_URL}",
  "mirror": "${MIRROR_URL}",
  "sha256": "${SHA}",
  "notes": "${NOTES_URL}"
}
JSON
ok "Wrote ${OUT_DIR}/latest.json  (primary: CDN, mirror: GitHub raw)"

# ── Stage an upload tree matching the CDN layout exactly ──────────────────────
# Upload the CONTENTS of this dir to ${CDN_BASE}/ so paths line up 1:1:
#
#   <cdn>/get.sh                          bootstrap installer (always current)
#   <cdn>/latest.json                     pointer to the newest release
#   <cdn>/dist/serverscrub-<v>.zip      flat path — get.sh/update.sh build this
#                                         URL by convention when a manifest is
#                                         stale, so it must keep working
#   <cdn>/v<v>/serverscrub-<v>.zip      permanent per-version archive
#   <cdn>/v<v>/latest.json                version-pinned manifest
#   <cdn>/v<v>/CHANGELOG.md               notes as shipped for that version
#
# The zip is written to BOTH dist/ and v<v>/ deliberately: dist/ preserves the
# conventional fallback path for already-deployed clients, v<v>/ gives every
# release a permanent home so old versions stay installable via
# `SG_VERSION=<v>` and update.sh --version <v>.
UPLOAD_DIR="${OUT_DIR}/upload"
VER_DIR="${UPLOAD_DIR}/v${VERSION}"
rm -rf "$UPLOAD_DIR"
mkdir -p "${UPLOAD_DIR}/dist" "$VER_DIR"

cp -f "$ZIP_PATH"              "${UPLOAD_DIR}/dist/${ZIP_NAME}"
cp -f "$ZIP_PATH"              "${VER_DIR}/${ZIP_NAME}"
cp -f "${OUT_DIR}/latest.json" "${UPLOAD_DIR}/latest.json"
cp -f "${OUT_DIR}/latest.json" "${VER_DIR}/latest.json"
# Version-specific notes ONLY. This used to copy the whole CHANGELOG.md, which
# meant every v<v>/CHANGELOG.md on the CDN was an identical 600-line dump of the
# entire project history. dist/notes-<v>.md is committed so cdn-sync.sh (which
# pulls from GitHub raw and has no v<v>/ path to read) gets the same single
# section rather than falling back to the full file.
NOTES_FILE="${OUT_DIR}/notes-${VERSION}.md"
if bash "${REPO_DIR}/scripts/extract-notes.sh" "${VERSION}" > "${NOTES_FILE}" 2>/dev/null; then
    cp -f "${NOTES_FILE}" "${VER_DIR}/CHANGELOG.md"
    ok "Release notes: $(wc -l < "${NOTES_FILE}") lines (this version only)"
else
    rm -f "${NOTES_FILE}"
    warn "No CHANGELOG section for ${VERSION} — add one before publishing"
fi
# get.sh is served from the CDN too so the one-line installer needs no GitHub
[[ -f "${REPO_DIR}/get.sh" ]] && cp -f "${REPO_DIR}/get.sh" "${UPLOAD_DIR}/get.sh"

ok "Staged upload tree: ${UPLOAD_DIR}"
find "$UPLOAD_DIR" -type f | sed "s|${UPLOAD_DIR}|      <cdn>|" | sort

echo ""
info "Next: publish to the PUBLIC releases repo (${RELEASES_REPO}):"
echo "    cp ${ZIP_PATH} <releases-repo>/dist/"
echo "    cp ${OUT_DIR}/latest.json <releases-repo>/latest.json"
echo "    (cd <releases-repo> && git add -A && git commit -m 'release v${VERSION}' && git push)"
echo ""
warn "Servers update only AFTER latest.json is live on the public channel."
