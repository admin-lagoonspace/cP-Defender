#!/usr/bin/env python3
"""ServerScrub — release builder (cross-platform).

Exists because releases are cut on Windows, where make-release.sh cannot run:
there is no `zip` and no system `php`, so its checks were skipped on every
single release while printing lines that read like success. The working build
also lived in a temp directory that got wiped mid-project. Both belong in the
repository.

Produces exactly what make-release.sh produces:
    dist/serverscrub-<version>.zip     payload rooted at serverscrub/
    dist/notes-<version>.md              that version's notes only
    latest.json                          manifest with sha256

Refuses to package anything that fails scripts/preflight.py.

Usage:  python scripts/build.py
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# MUST match the allowlist in make-release.sh. Both scripts write the SAME
# filename, dist/serverscrub-<version>.zip, so whichever ran last wins -- and
# this list was missing "cpanel", the directory holding the page every cPanel
# user opens, and "upgrade.sh". Running build.py after publish.sh would have
# replaced a correct release with one missing the customer-facing page, while
# latest.json went on advertising the old SHA-256.
# tests/test_packaging.php asserts the two lists agree.
ITEMS = ["backend", "frontend", "whm", "cpanel", "scripts", "install.sh",
         "uninstall.sh", "update.sh", "upgrade.sh", "test.sh", "VERSION"]

# scripts/ is packaged, but only these three files out of it. They run ON a
# host that serves releases, and until 4.36.2 they reached one only by a human
# copying a raw GitHub URL -- which is why 4.36.1 could not clear the stale
# latest.json it was released to fix: the fix was inside cdn-sync.sh, and
# nothing delivered cdn-sync.sh.
#
# An allowlist, so the default for anything else in scripts/ is "does not
# ship". Everything else in there is release machinery (publish.sh,
# make-release.sh, preflight.py, this file, the check-* gates) or site
# infrastructure (webhook.php), and none of it belongs on a server.
OPS_SCRIPTS = {"cdn-sync.sh", "cdn-setup.sh", "cdn-trigger-watch.sh"}

# Development tooling must never reach a customer server. ITEMS already omits
# these, but naming them makes the intent explicit and survives someone adding a
# directory to ITEMS later.
#
# scripts/ is no longer in either set: it IS packaged now, filtered to
# OPS_SCRIPTS at the walk and checked again against the built zip below, which
# is the stronger guarantee of the two -- a blanket ban on the path could not
# tell cdn-sync.sh from publish.sh.
SKIP_DIRS = {".git", "__pycache__", "node_modules", "tests", "php", ".github"}
NEVER_PACKAGE = ("/tests/", "/php/", "/.github/", "/.git/")
SKIP_FILES = {".DS_Store", "Thumbs.db", "signatures.json"}
CDN = "https://serverscrub.com/serverscrub/code"
MIRROR = "https://raw.githubusercontent.com/admin-lagoonspace/cP-Defender/main"
GH_REPO = "https://github.com/admin-lagoonspace/cP-Defender"


def discard(path):
    """Delete a rejected archive, and never let the deletion mask the rejection.

    A failed os.remove() once raised over the top of the real error, so the
    build reported a PermissionError instead of "development files leaked into
    the package" -- and left the bad zip on disk to be published by the next
    step. If it cannot be removed, say so loudly; the caller still returns 1.
    """
    for _ in range(5):
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.3)
    print("  WARNING: could not delete the rejected archive: %s" % path)
    print("           delete it by hand before publishing anything.")


def main():
    version = io.open(os.path.join(REPO, "VERSION"), encoding="utf-8").read().strip()
    print("Building ServerScrub v%s\n" % version)

    # ── Cache-bust stamp on frontend assets ───────────────────────────────────
    idx = os.path.join(REPO, "frontend", "index.html")
    if os.path.exists(idx):
        s = io.open(idx, encoding="utf-8").read()
        s = re.sub(r'(css/app\.css|js/api\.js|js/app\.js)(\?v=[^"]*)?',
                   r'\1?v=' + version, s)

        # The sidebar version label, which is what the user actually looks at.
        # It was only ever updated by hand as part of each release, so it drifted
        # the moment a release was cut any other way. The build owns it now.
        s = re.sub(r'v\d+\.\d+\.\d+ · (cPanel Plugin|Standalone)',
                   'v' + version + r' · \1', s)
        # read fully, then write: opening 'w' in the same expression as the read
        # truncates the file before the read runs, which is how config.php was
        # emptied. Never combine the two.
        with io.open(idx, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(s)

    # ── Gate first. Never package unverified code. ────────────────────────────
    rc = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "preflight.py")]).returncode
    if rc != 0:
        print("\nBuild aborted.")
        return rc

    # ── Package ───────────────────────────────────────────────────────────────
    out_dir = os.path.join(REPO, "dist")
    os.makedirs(out_dir, exist_ok=True)
    zip_path = os.path.join(out_dir, "serverscrub-%s.zip" % version)
    if os.path.exists(zip_path):
        os.remove(zip_path)

    count = 0
    # What is in it, as make-release.sh writes it: install.sh, update.sh and the
    # scanner know the product's own files by this list.
    sums = {}
    list_name = "backend/data/package-files.sha256"

    def add(z, full, rel):
        with open(full, "rb") as fh:
            sums[rel] = hashlib.sha256(fh.read()).hexdigest()
        z.write(full, "serverscrub/" + rel)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for item in ITEMS:
            src = os.path.join(REPO, item)
            if not os.path.exists(src):
                continue
            if os.path.isfile(src):
                add(z, src, item)
                count += 1
                continue
            for root, dirs, files in os.walk(src):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for f in files:
                    if f in SKIP_FILES:
                        continue
                    if item == "scripts" and f not in OPS_SCRIPTS:
                        continue
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, REPO).replace("\\", "/")
                    if rel == list_name:
                        continue
                    add(z, full, rel)
                    count += 1
        z.writestr("serverscrub/" + list_name,
                   "".join("%s  %s\n" % (sums[r], r) for r in sorted(sums)))

    # ── Verify the PACKAGED payload, not just the source tree ─────────────────
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        leaked = [n for n in names if any(seg in n for seg in NEVER_PACKAGE)]
        if leaked:
            print("\nDevelopment files leaked into the package: %s" % leaked[:8])
            discard(zip_path)
            return 1
        # scripts/ in the payload must be exactly OPS_SCRIPTS. Checked against
        # the BUILT ZIP rather than the walk, because the walk is the thing
        # that could be wrong.
        shipped_ops = set()
        for n in names:
            if "/scripts/" in n and not n.endswith("/"):
                shipped_ops.add(n.rsplit("/", 1)[1])
        if shipped_ops != OPS_SCRIPTS:
            print("")
            print("Packaged scripts/ is not the ops allowlist.")
            print("  expected: %s" % sorted(OPS_SCRIPTS))
            print("  got:      %s" % sorted(shipped_ops))
            discard(zip_path)
            return 1

        empties = [n for n in names if n.endswith(".php") and z.getinfo(n).file_size == 0]
        if empties:
            print("\nPackaged payload contains empty PHP files: %s" % empties)
            discard(zip_path)
            return 1
        cfg = [n for n in names if n.endswith("backend/config/config.php")]
        if not cfg:
            print("\nPackaged payload has no config.php")
            discard(zip_path)
            return 1
        body = z.read(cfg[0]).decode("utf-8")
        if "define('SG_ROOT'" not in body:
            print("\nPackaged config.php does not define SG_ROOT")
            discard(zip_path)
            return 1

    # The packaging test asserts against the finished zip, so it cannot run in
    # preflight — the zip does not exist yet. Run it here, where it can.
    php = None
    for cand in (os.path.join(REPO, "php", "php.exe"), os.path.join(REPO, "php", "php")):
        if os.path.exists(cand):
            php = cand
            break
    if php:
        r = subprocess.run([php, os.path.join(REPO, "tests", "test_packaging.php")],
                           capture_output=True, text=True)
        bad = [l for l in (r.stdout or "").splitlines() if l.startswith("FAIL ")]
        if r.returncode != 0 or bad:
            print("\nPackaging test failed:")
            for l in (bad or (r.stdout or r.stderr).splitlines()[:5]):
                print("  " + l)
            discard(zip_path)
            return 1
        n = len([l for l in (r.stdout or "").splitlines() if l.startswith("PASS ")])
        print("  packaging: %d assertions passed against the finished zip" % n)

    data = open(zip_path, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("\n  zip      : %s" % os.path.basename(zip_path))
    print("  files    : %d" % count)
    print("  bytes    : %d" % len(data))
    print("  sha256   : %s" % sha)

    # ── Notes for this version only ───────────────────────────────────────────
    notes_path = os.path.join(out_dir, "notes-%s.md" % version)
    r = subprocess.run(["bash", os.path.join(REPO, "scripts", "extract-notes.sh"), version],
                       capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        with io.open(notes_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(r.stdout)
        print("  notes    : %s (%d lines)" % (os.path.basename(notes_path),
                                              r.stdout.count("\n")))
    else:
        print("  notes    : NONE — add a CHANGELOG section for %s" % version)

    # ── Manifest ──────────────────────────────────────────────────────────────
    manifest = {
        "version": version,
        "url": "%s/dist/serverscrub-%s.zip" % (CDN, version),
        "mirror": "%s/dist/serverscrub-%s.zip" % (MIRROR, version),
        "sha256": sha,
        # GitHub, not the CDN. The panel renders ONE "Release Notes" link with
        # no fallback, and the CDN has never been populated -- every
        # serverscrub.com path 404s. The zip survives that because
        # update.sh walks both channels; a single link in the UI does not.
        # Must match make-release.sh; tests/test_packaging.php asserts it.
        "notes": "%s/blob/main/dist/notes-%s.md" % (GH_REPO, version),
    }
    with io.open(os.path.join(REPO, "latest.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(manifest, indent=2) + "\n")
    print("  manifest : latest.json")
    print("\nBuild OK.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
