# Detect the random-directory web-shell kit

**Asked for:** "ServerScrub 4.39.x missed a web-shell kit on our production
server entirely; ~11,600 files across 64+ accounts had to be removed by hand."
Then the user's decisions, quoted: ship the kit hashes "as learned/known-bad
fingerprints (all hashes seen 2+ times at minimum; 736 of them) so exact copies
are quarantined like other learned fingerprints"; structural detections "high
severity, on by default"; "Scans must cope with directory trees containing ~1M
empty nested directories without hanging (bound depth/entries, report the
anomaly as a finding)"; README.md ransom-note placeholders "are correct
behaviour - do not change that"; no customer names, account names, domains or
server hostnames anywhere in the repo.
**Status:** round-3 fixes built, ready-for-shakaal (rounds 1 and 2 FAILED, see docs/findings/2026-12-05-random-dir-shell-kit.md)
**Size:** Z (detection improvement on shipped scanner, learned fingerprints and
monitor; no new subsystem, no new setting, no schema change)

Line numbers are `origin/main` 9a8c11b (v4.39.2). The main checkout is on an
older branch with other sessions' uncommitted work: implement in a separate
worktree off `origin/main`. Commit subjects must start `fix:` (Z release;
`scripts/check-version-bump.sh` warns on `feat:` under a patch bump). Do not
touch VERSION. CHANGELOG goes under `[Unreleased]`.

## What the user is actually trying to achieve
The next time this kit (or a copy of it) lands on a server, ServerScrub finds
and removes it without an operator spending a day on hand sweeps, and a scan
of an account the kit has filled with a million empty directories still ends,
still scans the rest of the account, and tells the operator where the junk
tree is.

## The kit, generically (from the private IR notes; no customer data)
- `php.ini`, 105 bytes, no trailing newline:
  `safe_mode = Off`, `disable_functions = NONE`, `safe_mode_gid = OFF`,
  `open_basedir = OFF`, `exec = ON`, `shell_exec = ON`. Found inside the kit
  directories and directly in a site's docroot. `exec` and `shell_exec` are
  not PHP ini directives; only a kit writes them.
- Main shell 215,203 bytes under random names (`ws.php`, `o.php`, `0day.php`,
  `admin.php`, 11-letter random `.php`).
- Uploader stub `index.php`, 324 bytes:
  `<?php error_reporting(0); if(trim($_GET['f']) == 'f'){ $saw1 = $_FILES['file']['tmp_name']; $saw2 = '../'.$_FILES['file']['name']; ... move_uploaded_file($saw1, $saw2); } ?>`
- Obfuscated loader `index.php`, 25-170 KB.
- Kit `.htaccess`, 239 bytes (also written over `wp-content/mu-plugins/.htaccess`):
  `<FilesMatch "\.php$"> Require all granted </FilesMatch>`, `Order Deny,Allow`,
  `<FilesMatch "\.(html|bash|sh|pl|perl|txt|htm|phtml|css|js|php|png|...)$"> Allow From All </FilesMatch>`.
- Older "lock" `.htaccess`: a `FilesMatch` denying
  `.(py|exe|phtml|php|PHP|...|php8|suspected)$` plus a `FilesMatch`
  allowing `^(index.php)$`, protecting an `index.php` backdoor beside it.
- Layout 1: `<any dir>/<r1>/<r2>/<r3>/{php.ini,index.php,<shell>.php}`, each
  `rN` 7 random `[a-z0-9]`, with `.htaccess` + stub `index.php` at level 2 and
  an empty `index.html` at every level. Seen under `public_html`, `images/`,
  `assets/`, `wp-content/`, `wp-content/mu-plugins/`.
- Layout 2: `well-known` (no leading dot) under `public_html`, `tmp`,
  `images`, `assets`, `wp-content`:
  `well-known/{acme-challenge,pki-validation}/<a>/<b>/<c>/<d>/<r>/<r>/...`.
  One such tree held about 1,000,000 empty nested directories.

The hash list (2,392 unique sha256 with copy counts; 736 seen 2+ times) is in
the private IR notes outside this repository. The path is given in the
handoff; do not copy the path or any other line of those notes into the repo.

## What exists today

**Learned fingerprints.** `backend/data/learned-seed.json` ships 164 rows
(90 exact, 73 variant, 1 ioc), all `"from": "operator-confirmed"`.
`LearnedSignatures::all()` (LearnedSignatures.php:132) merges the seed with the
server's own file and honours "forgotten" tombstones; `match()` (273) is exact
sha256, then shape, then ioc; `hit()` (297) names the finding
`SG.Learned.<kind>.<from>` at `MATCH_SEV = 'medium'` (41) and its `why` reads
"first seen at ?" for every seed row, because seed rows carry no `example`.
The daemon mirrors this in `_load_learned()`/`learned_match()`
(monitor.py:1081, 1122). 3 of the 736 kit hashes are already in the seed.

**The kit's php.ini and .htaccess are never read by the pattern engine.**
`Heuristics::shouldInspect()` (Heuristics.php:618) admits PHP extensions,
HTML, drop-ins, extensionless files in two attacker folder shapes and hex
stash files. `php.ini` and `.htaccess` are neither, so shipping the php.ini
hash alone would match nothing: the single most common kit file (6,088
copies) would still be missed. The daemon's `interesting()` (monitor.py:969)
has the same gap. ClamAV's walk (`walkFiles`, Scanner.php:1986) does see them,
but has no signature for them.

**No rule describes any part of the kit.** `upload_backdoor_hashkey` needs
`hash_equals`; `php_in_uploads` is gated to `wp-content/uploads/`. Neither
fires on the 324-byte stub. Nothing looks at `well-known` or random
directory chains.

**.htaccess policy.** `HtaccessGuard` (HtaccessGuard.php, applied from
`applyThreatPolicy`, Scanner.php:2829) leaves a detected `.htaccess` in place,
records it, and raises a high event, unless the signature is a whole-file
`{MD5}` hash. This came from the 2026-11-30 spec at the user's request ("make
sure we are not unnecessarily quarantining htaccess files") and stays.

**Mass bound.** `MassDetection::allow()` (MassDetection.php:216) stops
destructive action for a signature past 500 detections in one job
(`DEFAULT_MAX`, 133); findings are still recorded. A scan never stops because
it found a lot. See "Explicitly out of scope".

**Walk bounds.** Quick scans: depth 25, 1,000,000 files, 3,600 s per account,
72,000 s per run (Scanner.php:1811-1814), enforced in `getPhpFiles()` (2479)
via `boundPrunesDir()` (1869) and `boundAllowsAnother()` (1851). Full and
custom scans are unbounded (comment at 1808). The file count does not count
directories, so a million empty directories cost the quick scan up to its
3,600 s account limit, and a full or custom scan walks every one of them,
twice (once for ClamAV in `walkFiles`, once for patterns in `getPhpFiles`).
`SCAN_SKIP_DIRS` (1774) prunes virtfs and friends.

**Monitor.** `run_inotify()` (monitor.py:1713) walks every watched tree to add
watches and stops at `max_watches`; `run_polling()` (1839) re-walks every
directory each poll. Directories whose names start with `.` are skipped, so
`.well-known` is not watched and `well-known` is.

**Ransom-note placeholders.** `AccountFiles.php:88` writes
`<path>.serverscrub_removed` placeholders; covered by
`tests/test_account_files.php` and the quarantine tests. Not to change.

## Requirements

### R1. Ship the kit fingerprints
1.1 Every sha256 in the kit list with a copy count of 2 or more is in
`backend/data/learned-seed.json` as an `exact` row, except those removed by
1.3. Hashes already in the seed are not duplicated.
1.2 Kit rows carry a `from` value that names the kit generically
(`web-shell-kit-2026-12`), so the finding's name is
`SG.Learned.exact.web-shell-kit-2026-12` and is distinguishable from the 164
rows already shipped. Each row carries an `example` (or equivalent) so the
operator-facing `why` says where it came from in generic words ("a web-shell
kit removed from a production cPanel server, December 2026") and never
contains `?`.
1.3 Before shipping, the list is screened: no hash equal to the sha256 of
empty content, and none equal to any file in the clean reference corpus
(R7.1). The kit sweep also moved files out of `mu-plugins`, so a legitimate
mu-plugin common to several accounts could be on the list. Any hash removed by
the screen is listed, with the reason, in the PR description (hash only).
1.4 A kit row matches a `php.ini` or `.htaccess` with that exact content, not
only `.php` files (see R2.6).
1.5 Existing seed behaviour holds for kit rows: a "not malware" verdict on a
server tombstones the row there and it stays off across later releases.
1.6 The daemon matches the same rows on the same files.

### R2. Structural detections (scheduled, on-demand, user and custom scans)
All are high severity, enabled with no setting, and named `SG.WP.<rule>` like
the existing heuristics. Matching is case-insensitive and tolerant of
whitespace, quoting and line endings unless stated.

2.1 **`kit_php_ini`.** A file named exactly `php.ini`, anywhere the scan walks
under an account home (which includes every docroot and the docroot itself),
fires when an uncommented line sets `exec` or `shell_exec` to `On`/`1`, OR when
uncommented lines set both `disable_functions` to the literal `NONE` and
`open_basedir` to the literal `Off`/`none`.
- An empty `disable_functions =`, a commented `;open_basedir`, the stock
  `php.ini-production`/`php.ini-development` files and a cPanel MultiPHP INI
  Editor `php.ini` do not fire.
- **Policy, decided from the product rule "flag and report, not delete":**
  when every uncommented, non-blank line is one of the six kit directives
  above, the normal high-severity policy applies. When the file also holds
  any other directive (a customer's own settings with kit lines added), it is
  recorded at high, alerted, and left in place, with
  `action_taken` saying why; removing it would also remove the customer's
  settings.
- Under home, not just docroots, because cPanel addon docroots can be
  anywhere under home and the kit was also found under `~/tmp/well-known`.

2.2 **`kit_htaccess`.** A `.htaccess` fires when it has BOTH a `FilesMatch`
block whose pattern matches `.php` and which contains `Require all granted`,
AND a `FilesMatch` block whose extension list includes `php` and at least one
of `sh`, `pl`, `bash`, `perl` and which contains `Allow from all`.

2.3 **`lock_htaccess`.** A `.htaccess` fires when it has BOTH a `FilesMatch`
block that denies an extension list containing `php` and `suspected`, AND a
`FilesMatch` block that allows only `^(index.php)$` (anchors and escaping
optional). A security plugin's "deny PHP in uploads" block does not fire.

2.4 `.htaccess` findings from 2.2 and 2.3 follow HtaccessGuard as it is:
recorded, high event raised, file left in place, `action_taken` begins
`flagged: .htaccess`. No change to HtaccessGuard.

2.5 **`fake_well_known`.** A PHP file (by the extensions `shouldInspect`
already treats as PHP) with a directory component named exactly
`well-known` anywhere above it, under an account home, fires. A path whose
component is `.well-known` never fires this rule, at any depth.

2.6 **`random_dir_chain`.** A PHP file fires when ALL hold:
- the file sits 2 or 3 levels below the first directory of a run of 2 or more
  consecutive directory components that each match `^[a-z0-9]{7}$`
  (`r1/r2/x.php` or `r1/r2/r3/x.php`);
- at least one component in that run contains both a letter and a digit
  (real names such as `plugins/akismet`, `uploads/classes` are all letters);
- a `php.ini` firing 2.1, or a `.htaccess` firing 2.2 or 2.3, exists in one of
  the run's directories.
The 1-in-10 chance that a random 7-char name has no digit is accepted; those
files are still caught by R1 if they are kit copies.

2.7 **`kit_upload_stub`.** A PHP file fires when it calls
`move_uploaded_file`, builds the destination by concatenating `'../'` with a
`$_FILES[...]['name']` value (directly or through one variable), and the call
is gated by a `$_GET[...]` value compared to a string literal. The 324-byte
stub fires; WordPress core's and plugins' upload handlers do not (R7.1).

2.8 On a `php.ini` or `.htaccess`, only 2.1-2.3 and the learned exact match
run. The existing flat patterns and other heuristics are not applied to them,
so admitting these files into the pattern scan creates no new findings
except the ones this spec defines. Size cap: R5.

2.9 When a file matches both a structural rule and a learned fingerprint, the
existing order holds (heuristics first), and the threat record's `also`
names the other match.

### R3. The same rules in the real-time monitor
3.1 The daemon applies 1.6, 2.1, 2.2, 2.3, 2.5 and 2.7 to files it inspects,
and admits files named `php.ini` and `.htaccess` for those rules only.
3.2 `.htaccess` findings in the monitor follow `is_htaccess()`
(monitor.py:1374) as today: left in place.
3.3 2.6 (`random_dir_chain`) is scan-only. See out of scope.

### R4. Anomalous directory trees do not stall a scan
4.1 Every scan type (quick, full, custom, per-user) and both walks (ClamAV
feed and pattern scan) stop descending into a subtree once it is anomalous:
at least 10,000 directories walked in that subtree, and fewer regular files
than 1 per 100 of those directories.
4.2 The cut is never made at the account home, at the scan's own root path,
or at a docroot (`public_html` or an addon domain's document root). The rest
of the account outside the cut subtree is scanned in full, whatever order the
filesystem returns directories in.
4.3 One finding per anomalous subtree per job, naming the directory that was
cut, with the number of directories walked before the cut. Severity medium,
report only: nothing is moved or deleted, because the tree is directories, and
the operator decides. Threat name `SG.Anomaly.empty_dir_tree`.
4.4 A job with a cut is `incomplete`, never `done`, and the incomplete line
names the account and the cut path, as quick-scan bounds already do. A clean
result is never shown for a tree that was not walked.
4.5 Every scan type is also bounded at 64 directory levels below its root
(quick keeps 25). A pruned non-empty directory past the limit makes the job
incomplete, as `boundPrunesDir()` already does for quick.
4.6 The monitor's inotify set-up walk and polling walk apply the same 4.1 cut,
so one anomalous tree cannot consume the watch ceiling (`max_watches`) and
leave other accounts unwatched. The cut is logged once per path per daemon
start.

### R5. Resource bounds (numbers)
- `php.ini` and `.htaccess` are read only up to 1 MiB; a larger one is
  skipped for these rules (it is still seen by ClamAV as today).
- 2.6 reads at most the `php.ini` and `.htaccess` of each directory in the
  run (at most 3 directories, 6 files), each at most once per scan job.
- Anomaly cut: at most 10,000 directories walked inside any one anomalous
  subtree before the cut, per walk; the counters add at most O(depth) memory.
- No new full-tree walk, no new `find`, no new pass over `/home`. The new
  checks run inside the existing walks.
- Seed size after this change: at most ~1,000 rows; `LearnedSignatures::all()`
  on a scan of 100,000 files adds no more than 5% to pattern-scan time
  versus 4.39.2 (measured in docker, same fixture).

## Explicitly out of scope
- **The mass bound is not changed.** With `scan_mass_signature_max` at its
  default of 500, a scan that finds 6,088 kit `php.ini` files removes the
  first 500 and flags the rest, with an operator alert. That is the existing
  safety rule (tests assert it) and changing it needs its own decision.
  Raised with the user, not decided here.
- `.user.ini` with the same directives. The kit used `php.ini`.
- `random_dir_chain` in the monitor (needs sibling lookups on every event).
- Deleting `well-known` trees, empty `index.html` files, or anomalous
  directory trees. Report only.
- Variant (shape) fingerprints for the kit. We have hashes, not the files.
- Hashes seen only once (1,656 of them).
- Any change to HtaccessGuard, to quarantine retention, or to README.md /
  `.serverscrub_removed` behaviour.
- Removing hostnames that are already in the repo from earlier work.

## Failure behaviour
- Seed file missing or unparseable: the scan runs on built-in rules and the
  server's own learned file, as today, and logs once. Not fatal.
- `php.ini` / `.htaccess` unreadable or over 1 MiB: skipped for these rules,
  not reported clean or dirty, nothing logged per file.
- 2.6 cannot read a sibling `php.ini`/`.htaccess`: the rule does not fire
  (false negative preferred to deleting a file on a guess).
- Anomaly check cannot read a directory: counts as walked, as today's
  `CATCH_GET_CHILD` does; it does not hide a cut.
- A server with no `well-known` or kit directories: no findings, no extra
  cost beyond reading `.htaccess`/`php.ini` files that exist.

## Acceptance criteria
Shakaal demonstrates each in the docker container. Fixtures are built from
the kit descriptions above (the kit files themselves are not in the repo;
the stub, php.ini and .htaccess are recreated from the descriptions, and the
215 KB shell is represented by a file whose sha256 is placed in a test seed).

1. A 105-byte `php.ini` with exactly the kit content: found as
   `SG.WP.kit_php_ini`, high, removed by the high policy, in
   `public_html/php.ini` and inside a random chain.
2. The same lines plus `memory_limit = 256M`: found, high, left in place,
   `action_taken` explains why.
3. Stock `php.ini-production`, `php.ini-development`, and a php.ini with
   `disable_functions =` and `;open_basedir = /home`: no finding.
4. Kit `.htaccess` and lock `.htaccess`: found, high event, file still present
   and unchanged, `flagged: .htaccess`. A Wordfence/iThemes/AIOS-style
   `.htaccess` and WordPress's default rewrite block: no finding.
5. `public_html/well-known/acme-challenge/a/b/x.php` found;
   `public_html/.well-known/acme-challenge/x.php` and
   `public_html/.well-known/pki-validation/x.php` not found by
   `fake_well_known`.
6. `public_html/a1b2c3d/k9m8n7p/p0q1r2s/shell.php` with a kit `php.ini` in
   that chain: found. The same chain with no kit `php.ini`/`.htaccess`: not
   found by `random_dir_chain`.
7. A kit `php.ini` planted directly in `wp-content/plugins/` beside a real
   akismet, woocommerce and elementor install: the `php.ini` is found, and no
   plugin file is found by `random_dir_chain`.
8. The 324-byte stub (reconstructed) found as `SG.WP.kit_upload_stub`.
9. A file whose sha256 is one of the shipped kit hashes, named `.php`,
   `php.ini` and `.htaccess` in turn, is matched as
   `SG.Learned.exact.web-shell-kit-2026-12` (or by the structural rule first,
   with the learned match in `also`); the `why` contains no `?`. After a "not
   malware" verdict and an upgrade that ships the seed again, it stays off.
10. `jq length` / a count shows every 2+ hash present once in the seed, minus
    the screened ones, which are listed with reasons.
11. Monitor: creating the kit `php.ini`, kit `.htaccess`, a `well-known` PHP
    file and the stub in a watched account raises findings within the
    monitor's normal latency; `.htaccess` left in place.
12. **1M tree.** An account with `public_html/well-known/` holding
    1,000,000 empty nested directories (real, created in docker), a WordPress
    install beside it, and a known shell planted in `wp-content/plugins/`:
    quick, full and custom scans each finish; each walks no more than 10,000
    directories inside `well-known` per walk; the shell is found; exactly one
    `SG.Anomaly.empty_dir_tree` names `public_html/well-known` or a directory
    inside it (never `public_html` or home); the job is `incomplete` with the
    path in the reason; wall time and peak RSS written in Shakaal's findings
    report.
    Repeated with the anomalous tree created first and last, so directory order
    cannot hide the shell.
13. A single chain 500 directories deep: every scan type stops at its depth
    limit, job incomplete, no hang.
14. No false anomaly: a 200,000-file `node_modules`, a Maildir with 5,000
    folders (`cur`/`new`/`tmp`, most `new`/`tmp` empty), and a WordPress
    uploads tree with 15 years of year/month folders produce no
    `SG.Anomaly` finding and a `done` job.
15. Monitor with `max_watches` at its default and the 1M tree present: other
    accounts are still watched (a file created in another account is found).
16. **False positives.** WordPress core (latest, plus one 5.x and one 6.x
    release) and the 20 most-installed plugins from wordpress.org, Laravel,
    a composer `vendor/` tree, Joomla and Drupal core: zero findings from any
    of the six new rules, and none of their file hashes in the shipped kit
    rows.
17. **Regression.** README.md ransom-note quarantine still leaves
    `README.md.serverscrub_removed`; `test_account_files.php`,
    `test_mass_detection_bound.php`, `test_learned_signatures.{php,py}` and
    the full existing suite pass.
18. Mass bound unchanged: 600 kit `php.ini` copies in one job remove 500 and
    flag 100 with the mass verdict.
19. **Privacy.** The diff (code, tests, fixtures, CHANGELOG, commit messages)
    contains no `/home/<name>` other than test fixture users, no domain other
    than `example.com`/`.test`/`.invalid`/serverscrub.com, no IP outside the
    documentation ranges, and no line copied from the private IR notes other
    than sha256 values.
20. PHP 7.4 compatible (run the suite under 7.4 in docker).

## Open questions
None blocking. Decisions taken in this spec that the user may want to revisit
after release, recorded so they are not discovered later as assumptions:
- Mass bound stays at 500 per signature per job (see out of scope).
- `php.ini` with customer settings mixed in is flagged, not removed (2.1).
- Anomaly threshold 10,000 directories / under 1% files; depth 64 for full
  and custom scans.

## Implementation (Wasooli, 2026-12-05)

Branch `fix/random-dir-shell-kit`, off `origin/main` 9a8c11b. Not versioned,
not published.

### Found while building, and not in the spec

**With ClamAV installed, the pattern engine never ran.** `runClamScan()` sends
every file to clamscan and returns. `runPatternScan()`, which runs the
heuristics, the learned fingerprints and the flat patterns, is only the
fallback when there is no clamscan binary or signature database. The spec's
"twice (once for ClamAV in walkFiles, once for patterns in getPhpFiles)" is
wrong: one or the other runs. The docker image ships a stub clamscan with a
signature file, so in docker it is the ClamAV path. On a server with ClamAV,
R1 and R2 would have found nothing in scans if they had only gone into the
pattern engine.

What I did, inside the existing walk (R5): the ClamAV walk also runs the
**kit rules** (2.1-2.3, 2.5-2.7) and the **learned exact match** (sha256
only, not variant or ioc) on PHP files, `php.ini` and `.htaccess`
(`Scanner::kitCheck()`). What I did **not** do: run the other ~25
heuristics, the variant/ioc learned matching or the flat patterns in the
ClamAV walk. That would switch on a large set of existing rules on every
ClamAV server at once. It needs its own decision and an FP budget, and it
is reported here rather than folded in.

**The mass bound never applied to heuristic findings.** `runPatternScan()`
called `applyThreatPolicy($file, $id, $severity)` with no name and no job, and
`MassDetection::allow()` returns "act" for an empty signature. All heuristic
findings now go through `recordHeuristic()`, which passes the name and job.
This is the only way acceptance 18 can pass, and it changes behaviour for
every `SG.WP.*` rule: more than 499 matches of one heuristic in one job are
now flagged, not removed. The flagged rows are the ones from the 500th match
on.

**Acceptance 18's numbers are off by one against the unchanged bound.** The
bound counts the finding in hand, so the 500th match is the first flagged
(`test_mass_detection_bound.php`: with a bound of 3, the third is flagged).
600 copies give 499 removed and 101 flagged. The test asserts that. The
bound is untouched, as the spec requires.

### Decisions the spec left open

- **2.1 "whole kit" is strict.** A file counts as only the kit when every
  uncommented line is one of the six kit keys **with the kit's value**. A
  customer `open_basedir = /home/u` beside `exec = ON` is flagged, not
  removed. Section headers and unparseable lines also count as customer
  content. The check runs again at policy time on the file as it is then
  (`Heuristics::kitPhpIniKeep()`, called from `applyThreatPolicy()`), so the
  scanner and the monitor (through `apply-policy`) share one decision. An
  unreadable, oversized or symlinked file is kept.
- **2.6 needs the kit config below the first directory of the run.** The
  rule fires on `r1/r2/x.php` or `r1/r2/r3/x.php` when the file's parent and
  the directories above it in the run match `^[a-z0-9]{7}$`, one of them
  mixes letters and digits, and a kit `php.ini`/`.htaccess` is in r2 or r3,
  not r1. The kit puts php.ini at r3 and .htaccess at r2, so nothing is lost.
  Without that condition, a kit php.ini in `wp-content/plugins/` ("plugins"
  is seven letters) would condemn any plugin whose slug is seven characters
  with a digit (acceptance 7). Sub-runs are used, not maximal runs, so
  `uploads/r1/r2/r3/x.php` still fires even though "uploads" is seven
  characters.
- **2.5 does not test for "under an account home".** Scans only walk homes or
  paths the operator chose, and the monitor watches `scan_paths`. A
  `/home\d*` test would miss addon homes elsewhere. The directory name is
  matched exactly and case-sensitively, and the file must contain `<?`.
- **4.1/4.2 cut placement.** The cut goes to the highest anomalous directory
  on the open path that is not protected (walk root, `/home*/<user>`,
  `public_html`, any `documentroot` in `/var/cpanel/userdata`). It moves down
  only past protected directories, or past a directory with at least 10 files
  of its own whose child holds at least 90% of what was walked in it. That
  keeps `images/` with real images when its `well-known` is the junk. So
  `well-known/{acme-challenge,pki-validation}` is one cut and one finding at
  `well-known`, not two. The cut subtree's counts are dropped from its
  ancestors, so they do not then look anomalous themselves.
- **Anomaly finding** is a `threats` row for the directory:
  `SG.Anomaly.empty_dir_tree`, medium, `action_taken = 'flagged: report only
  (...)'`, plus a medium event. A "not malware" verdict cannot apply to a
  directory (no hash), so a tree left in place is reported again by each job.
- **Seed rows** carry `example` = "a web-shell kit removed from a production
  cPanel server, December 2026" and `source_sha256` = the hash itself, so the
  existing tombstones apply. `hit()` now prints `from <example>` for a
  non-path example and nothing when there is none. The 164 rows shipped
  before no longer read "first seen at ?" either. Copy counts are not shipped.
- **Monitor (R3/4.6)**: `interesting()` admits `php.ini`/`.htaccess`;
  `scan()` runs only `kit_config()` plus `learned_exact()` on them, capped at
  1 MiB. `AnomalyCut` wraps all four `os.walk`s (set-up, re-walk, new tree,
  polling). On a cut it gives back the watches taken inside the cut tree
  (`rm_watch`) and keeps the cut directory's own watch. A newly created
  directory is not protected, so if it is the junk tree, it is cut.
- `LearnedSignatures::match()` rebuilt its three maps from every row for
  every file. It now builds them once per change of the files. This is for
  the R5 budget with 897 rows.

### Screen (R1.3)

All 2,392 kit hashes, not only the 736, were checked against 141,049 files
hashed from WordPress 4.9.26, 5.0.22, 5.5.15, 5.9.10, 6.0.9, 6.2.6, 6.4.5,
6.6.2 and latest; the 30 most-installed wordpress.org plugins (incl. akismet,
woocommerce, elementor, wordfence, jetpack, iThemes/Solid, AIOS, W3TC, WP
Super Cache); twentytwentyfour, astra and hello-elementor; laravel/laravel
and laravel/framework 11.x; symfony 7.2; guzzle, monolog, PHPMailer, Carbon
and composer; Joomla 3.10.12, 4.4.10 and 5.2.3; Drupal 10.3.10 and 11.1.1.
**No match. The empty-content hash is not in the list. Nothing was
removed.** 736 - 3 already in the seed = 733 rows shipped, 897 in the seed.
Not screened: host-specific mu-plugins (no copies to hash). See below.

### Tests

- `tests/test_kit_rules.php` (65): every rule's positives and negatives,
  including the stock/MultiPHP php.ini, the Wordfence/iThemes/AIOS/WP-default
  `.htaccess`, `.well-known`, the WordPress upload handler and the akismet
  case on a real tree. Also the seed count, duplicates, empty hash and
  self-sourcing; that the rebuilt 105-byte php.ini **is** a shipped hash; and
  the no-`?` why.
- `tests/test_kit_scan.php` (112): full scan through `runPaths()`: removal,
  the mixed php.ini flagged with its reason and an event, `.htaccess` flagged
  and unchanged, learned copies as `.php`/`php.ini`/`.htaccess`, 2.9 `also`,
  the ClamAV-walk `kitCheck()`, the verdict surviving a re-shipped seed, the
  anomaly cut (custom/full/quick, junk before and after the shell, lowered
  thresholds), no false anomaly (Maildir, 15 years of uploads,
  node_modules), the depth limit per type, and the mass bound at 600.
- `tests/test_kit_monitor.py`: the daemon rules; PHP/Python agreement on 12
  config samples; the cut on the set-up walk with watches given back; all
  four walks wired.
- `tests/account_writes_declared.txt`: two read-only `open()`s added
  (`_docroot_set`, `scan`). The inventory counts opens, not writes.

Results: local PHP 8.5 full suite green; docker PHP 7.4 suite green apart
from the inventory line, which is fixed above. **1M tree in docker** (AlmaLinux 8, PHP
7.4.33, stub clamscan so the ClamAV path, 1,000,000 real empty directories
under `public_html/well-known`, a kit php.ini in `wp-content/plugins/`):
quick 0.8 s, full 0.4 s, custom 0.4 s. Each is `incomplete` with one
`SG.Anomaly.empty_dir_tree` at `public_html/well-known`, 10,000 directories
walked before the cut, the php.ini found, and PHP peak memory 8 MB. Building
the tree took 398 s. RSS was not measured, and the run order was fixed.

### For Shakaal, hardest first

1. The ClamAV-path finding above. Confirm it on the real path (stub
   clamscan), and decide with the user whether the full heuristic set should
   run there.
2. The mass bound now applying to all `SG.WP.*` heuristics.
3. False positives of `kit_upload_stub`, `fake_well_known` and the `.htaccess`
   rules on a real corpus (acceptance 16), and mu-plugins: the kit sweep moved
   files out of `mu-plugins`, and a host-installed mu-plugin common to several
   accounts could be in the 733. The public corpus cannot rule that out.
4. Cut placement on layouts I did not build: kit tree under `images/` with
   few real files, under `~/tmp`, addon docroots outside `public_html`, and a
   kit tree inside a docroot listed only in userdata.
5. R5's 5% budget was not measured. `isExcluded()` costs one settings query
   per PHP file in the ClamAV walk (the pattern walk already paid it), and
   every PHP file there is now also read and hashed.
6. UI: an `SG.Anomaly` row's `file_path` is a directory. Check what
   Quarantine/Delete do on it in the threats page.


## Round 2 (Wasooli, 2026-12-05): Shakaal's three blockers

Decisions from the coordinator, which the user may override: full heuristics
stay OFF on ClamAV servers (kit rules and exact hash only); the mass bound
stays on high and medium heuristics; the speed budget is accepted as
measured.

1. **`fake_well_known` fired on Elementor 4.4.2.** It is no longer a
   path-regex rule. `Heuristics::fakeWellKnown()` and
   `monitor.fake_well_known()` fire only on PHP whose deepest `well-known`
   directory has none of `wp-content/plugins`, `wp-content/themes`,
   `wp-content/mu-plugins`, `vendor` or `node_modules` above it, and only
   with kit context. Kit context is any one of:
   - the kit `php.ini` or `.htaccess` in a directory from well-known's parent
     down to the file (the nearest 12 directories; read once per job);
   - two consecutive random 7-character `[a-z0-9]` directories below it,
     where one mixes letters and digits;
   - `acme-challenge` or `pki-validation` followed by two single-character
     directories;
   - an exact learned hash.

   A `well-known` under the real `.well-known` is judged by the same context
   (spec 2.5). `mu-plugins` was added to the exclusions beyond the
   coordinator's list.
2. **The cut landed above the junk.** `anomalyCutAt()` now returns the
   topmost sparse frame that `anomalyCuttable()` allows. A frame may not be
   cut when it is:
   - the scan root;
   - a home (`/home*/x`, or the walk root for every scan type but custom);
   - a directory directly in a home;
   - `public_html`;
   - a docroot or any ancestor of one;
   - `wp-content` or `wp-content/{plugins,themes,uploads,mu-plugins}`;
   - a directory holding a non-empty regular file of its own, whether that
     file was seen in the walk or found by one bounded readdir (2,000
     entries, cached per walk).

   The 90%-dominance descent is gone. Page caches matching
   `ANOMALY_CACHE_RE` are scanned but not counted. The monitor's
   `AnomalyCut` does the same.
3. **Directory findings were actionable.** `Scanner::reportOnlyFinding()`
   (an `SG.Anomaly.*` name, or any path that is a real directory) is checked
   in `quarantine()`, `deleteThreat()`, `deleteInfected()`,
   `applyThreatPolicy()` (and so `apply-policy`), `bulkAction()` and
   `contain-active` (explicitly, dry run too). `disableFile()` refuses
   directories. The threats table renders such a row with no checkbox,
   View, Not-malware, Quarantine or Delete, only "Report only". Directory
   quarantine is now impossible, so the restore defects (mode 0600, CLI "not
   on disk") cannot arise. The restore code itself was not changed.

Tests:
- `test_kit_rules.php`: Elementor layout; plugins, themes, vendor and
  node_modules; a bare well-known; one single-letter directory; the random
  chain; kit `php.ini` and `.htaccess` on disk; nested `.well-known`; a
  known hash.
- `test_kit_scan.php` 4b: cut placement for wp-content, `~/tmp`, `images/`
  and a `~/sites` addon docroot, plus page-cache cases.
- `test_kit_scan.php` 4c: every action path on a directory finding.
- `test_kit_monitor.py`: the same placement and cache cases, and the
  context-gated rule.

The new scan and monitor tests were also run against cd042a4. There, the 4b/4c checks for cut placement, the four shells beside the junk, the cache-only account and each action path fail (test_kit_scan.php), and 10 of the new monitor checks fail. test_kit_rules.php was not run against it.

One existing fixture changed. `test_kit_scan.php` used
`well-known/pki-validation/q/s.php`, which has one single-letter directory,
and relied on the name alone. It now uses `q/w/s.php`, the kit's own
layout. The kit `php.ini` next to it is deleted by the line before, so it
cannot supply context.

## Round 3 (Wasooli, 2026-12-05): Shakaal round 2

1. **R2-1: a plain folder was cut whole.** `anomalyCutAt($entering)` still
   finds the topmost sparse frame that may be cut, then moves down past
   any frame that holds a real subdirectory beside the one being walked
   (`anomalySubdirs()`, `anomalyHasRealSibling()`, `anomalyJunkLike()`):
   - A subdirectory counts as junk only when a breadth-first look finds no
     non-empty regular file in its first `ANOMALY_PROBE_MAX` = 500 entries
     AND sees at least `ANOMALY_JUNK_MIN` = 100 entries (scaled to
     threshold/100 in tests). Anything else counts as real, including:
     - an unreadable subdirectory;
     - an empty or near-empty one, such as `css/` after its only shell was
       removed earlier in the same scan. Docker hit exactly that on ext4
       readdir order.
   - The subdirectories are a sample: the first 65 among the first 2,000
     entries. A junk root with a thousand junk children can still be cut.
     A real folder escapes only if its first 65 subdirectories are junk
     trees.
   - If the junk below has not reached the threshold yet, nothing is cut
     now. The walk goes on and cuts it when it does.
   - Results are cached per walk, in the same bounded 4,096-entry cache.
   - The result does not depend on readdir order, because the siblings are
     probed whether or not they have been walked.

   The monitor's `AnomalyCut._cut_at(entering)` does the same.
2. **R2-2: junk directly in a home was never cut.** That protection is
   removed in both scan and monitor. The home itself is still protected.
   `~/tmp` and `~/sites` holding junk beside real content are protected by
   rule 1, and an addon's parent by the docroot rule. `~/tmp` holding
   nothing but junk is now cut at `~/tmp`, as one tree, because it hides
   nothing. I tried descending through single-child directories, but that
   pushed the cut down `acme-challenge/a/b/...` and was dropped.
3. **R2-3: the reason counted cut lines, not accounts.** `finalStatus()`
   now counts distinct `<account>:` prefixes. The wording "home dir(s)" is
   unchanged, because `test_quick_scan_whole_homedir.php` asserts it. A
   custom `/srv` root is still called a home dir, and that is left as it
   was.

Not done here, as instructed: the monitor's
`SG.WP.self_healing_dropper` on Elementor (pre-existing, separate ticket).

Tests:
- `test_kit_scan.php` 4d: junk first and last; `assets/{css,js/lib,<junk>}`;
  `media/{gallery,<junk>}` with no files of its own; junk directly in the
  home; `~/tmp` holding only junk; the account count.
- `test_kit_monitor.py` round 3: the assets layout with the junk walked
  first, junk in a home, and the next account still watched.

Both files were also run against 5d81039, and the new checks fail there.

Two of my own round-2 fixtures changed:
- **`test_kit_monitor.py`:** `tmpa/tmp/aaa-real` was an empty directory
  standing in for "real content". Under rule 1, an empty directory is
  nothing to watch, so it now holds a file.
- **`test_kit_scan.php` 4d:** the expected cut for `~/tmp` holding only
  junk is `~/tmp`.

`test_kit_scan.php` 4d also has `fonts/{<junk>, woff/}` with `woff/`
empty. It must be cut at the junk, not at `fonts/`.
