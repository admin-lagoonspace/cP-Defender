# Test run — 2026-12-03

**Build:** `feat/detect-dec-attack` @ 339ee42 (VERSION still 4.37.12; CHANGELOG `[Unreleased]`)
**Environment:** AlmaLinux 8 container, PHP 7.4 and 8.2, python 3.6.8
**Verdict:** FAIL

## Not tested
cpsrvd/WHM/LiveAPI, real ModSecurity, real Exim, real ClamAV, scale (8 accounts). No upgrade-from-older-release run and no UI pass. The monitor ran only as a module (system_sweep called directly), not as a daemon. The probes in `tests/shakaal/` are untracked.

## Findings

### 1. Malware injected into a core file teaches ServerScrub to quarantine the clean core file — blocker
**What happens:** `learn()` fingerprints the whole infected file. `shape()` keeps only the first 4096 shaped characters, and stops early at the first `?>`, even one inside a string. If the payload is appended to a large legitimate file, the variant is the shape of the legitimate code. The clean copy of that file matches it in every install on the server and is quarantined as medium, which takes it off the site.
**Reproduce:** `tests/shakaal/probe.sh` inside the shell container. It appends a `remote_code_loader` payload to WP core `wp-includes/load.php`, which `Heuristics` flags as critical and `learn()` stores. It then scans WP latest plus 7 popular plugins (19,490 files).
**Evidence:** `clean_matches=1  HIT SG.Learned.variant.SG.Heur.remote_code_loader /wordpress/wp-includes/load.php`. On 132 accounts this would quarantine `load.php` everywhere, and every WordPress site would go down.
**Expected:** A variant may only be learned from a shape that covers the malicious code, for example the whole file within the cap, or no variant at all when the file is truncated.

### 2. A "not malware" verdict on a learned false positive does not stop it spreading — blocker
**What happens:** `Verdicts::clearThreat` forgets by the sha256 of the cleared file. A variant or IOC hit has different bytes from the file it was learned from, so `forget` removes 0 rows. The fingerprint stays and keeps quarantining clean copies.
**Expected:** Clearing a `SG.Learned.*` threat forgets the fingerprint that matched it.

### 3. system_sweep pauses legitimate customer programs in `~/.local` — blocker
**What happens:** `SWEEP_EXE` includes `/home/*/.local/`, which is not a temp location. A user's program whose binary was upgraded while it ran (`pip --user`, a self-updating tool) shows `(deleted)` and gets SIGSTOP.
**Evidence (probe_sweep.py):** `paused pid 8 (/home/alice/.local/bin/app (deleted))`, state `T`. Nothing in the suite tests system_sweep or SIGSTOP.
**Expected:** Pause only processes running from `/dev/shm`, `/tmp` or `/var/tmp`. Alert on everything else, and test it.

### 4. Learned IOC hosts include non-hosts — minor
**What happens:** `hosts()` learned `php.cgi` and `second.microsecond` from the infected `load.php`. Any file quoting those strings becomes a medium hit.

### 5. PHP `shape()` returns an empty string on a large string literal — minor
**What happens:** `preg_replace` hits the PCRE limit and returns null, and `?? ''` turns that into an empty shape. Python computes a real shape for the same file, so the two disagree on 7.4 and 8.2. This fails safe, since no variant is learned, but packed shells with large blobs are never learned as variants, and nothing reports it.

### 6. Version not bumped to 4.38.0 — minor (release hygiene)

## What passed
- The full suite passes on both PHP 7.4 and 8.2: 6,172 assertions, 0 failed.
- The 4→5 `applyThreatPolicy` count is legitimate: there is one new learned call, and the `.htaccess` path was rewritten, not added.
- `.htaccess` is still detected and alerted, including when the policy throws.
- No `?>` appears in a `//` or `#` comment in the changed PHP.
- Shape parity holds on CRLF, latin-1, invalid UTF-8, NUL, VT/FF and `?>` in strings and comments.
- Standalone samples produced zero clean matches across the corpus.
- A critical false positive spreads only as medium, and `learned forget <source sha>` removes it.

---

# Retest — 2026-12-03, HEAD 1b29e7a

**Verdict:** PASS WITH CAVEATS

My own run of the full suite: 6,180 assertions passed, 0 failed, on 7.4 and on 8.2.

- **Finding 1 fixed.** I re-learned the infected `load.php`, `akismet.php` and `wp-config.php`. Across the 19,490-file corpus, `clean_matches=0`.
- **Finding 2 fixed.** After a renamed false positive matched, `forgetMatching()` removed 2 rows and the false positive no longer matches. `clearThreat` calls `forget()` and `forgetMatching()`.
- **Finding 3 fixed.** A deleted `~/.local` program is reported as `proc_from_home_local_deleted` and keeps running. A deleted `/tmp` program is still paused.
- **Finding 4 fixed.** The only IOC learned from `load.php` is `www-data.sbs`.
- **Finding 5 fixed.** PHP/Python shape parity: 0 differences on 7.4 and 8.2, including the 200 KB literal.
- **No `?>` in comments** in the changed PHP.

## Caveats
- **C1, the version is not bumped.** VERSION is still 4.37.12. The tested build is not byte-identical to what 4.38.0 will ship.
- **C2, re-drops are matched only in some cases.** The 117-shell re-drop matches when the names, binary tail and line endings (CRLF) differ. It does not match when the shell has one extra comment line, or when its tail is printable text such as base64. Learning is a second net here: the `shell_self_tail_decompress` heuristic still catches these copies.
- **C3, not tested.** Upgrade from 4.37.12, the UI pass, the monitor as a live daemon, cPanel mode, real ModSecurity, Exim and ClamAV, and 132-account scale.
