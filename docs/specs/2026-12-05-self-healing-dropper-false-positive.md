# self_healing_dropper takes Elementor, WooCommerce and Wordfence files

**Asked for:** "Fix the pre-existing Elementor `core/files/uploads-manager.php` self_healing_dropper false positive now, as its own ticket" (the user's answer was "Yes for all" to the four questions in the SERV-42 round-2 notes; this was question 4)
**Status:** built (round 6, after Shakaal round-5 FAIL on ec928db), ready-for-shakaal
**Size:** Z (a false positive in a rule that already shipped)
**Tracking:** Multica SERV-43
**Branch / worktree:** `fix/self-healing-dropper-fp`, based on `origin/main` at v4.39.2 (`9a8c11b`). Not based on the SERV-42 random-dir kit branch, and kept separate from it.

## What the user is actually trying to achieve

Stop ServerScrub from breaking customers' sites. When Elementor is installed
or updated, the real-time monitor writes `core/files/uploads-manager.php`,
reads it, decides it is a self-healing malware loader (critical), and
quarantines it. Elementor then fatals on the next request. The production
server has about 130 Elementor installs. None has lost the file yet, so the
next Elementor update will be the first time this happens.

The rule exists for a good reason. It caught the October 2026 "locale-cache"
persistence framework, which kept its payload in the database and rewrote
itself to disk every time it was deleted. The fix must make the rule specific
enough to leave ordinary plugin code alone, and it must still catch that
framework.

## What exists today

The rule is in two places that are supposed to say the same thing:

- `backend/lib/Heuristics.php:458-481`, rule `self_healing_dropper`, used by
  the scanner (`Scanner::runPatternScan()`, `backend/lib/Scanner.php:2328`).
- `backend/daemon/monitor.py:818-828`, the same rule in the `HEUR` table, used
  by `heuristic()` at `monitor.py:992`. A critical hit is quarantined by
  `quarantine()` at `monitor.py:1383`. The file is moved into the quarantine
  directory, not deleted, so it can be restored. The site is broken until
  someone restores it.

Both definitions fire when all of the following are true:

1. The file is under `/wp-content/(mu-plugins|plugins|themes)/` or is a
   `db.php`/`object-cache.php`/`advanced-cache.php` drop-in.
2. It contains **any** call to `get_option(`, `get_post_meta(` or
   `get_transient(`.
3. It contains **any** call to `file_put_contents(` or `fwrite(`.
4. It contains **any one** of: a quote followed by `<?php`, `base64_decode(`,
   `gzinflate(`/`gzuncompress(`, `openssl_decrypt(`.
5. It is not in one of six caching-plugin directories (`none` path list).

Each condition is checked against the whole file, separately. Nothing ties the
value read in (2) to the data written in (3) or to the decoding in (4). In any
large plugin class all three function families turn up somewhere, and that is
the whole false positive. Two things make it worse:

- **The `['"]<\?php` alternative matches ordinary templates.** A PHP file
  that prints HTML contains `value="<?php echo ...` many times. Elementor's
  `includes/template-library/sources/local.php` and WooCommerce's
  `class-wc-admin-settings.php` satisfy (4) this way. Neither decodes
  anything.
- **Elementor's `uploads-manager.php`** reads a boolean setting
  (`get_option( self::UNFILTERED_FILE_UPLOADS_KEY )`, line 178), writes an
  uploaded file to a temp path (`file_put_contents( $temp_filename, ...)`,
  line 378) and base64-decodes upload data (line 606). These are three
  unrelated operations hundreds of lines apart.

### The scanner is affected too (correction to the SERV-42 notes)

The round-2 notes say "the scanner's PHP heuristic does not flag these files
(round-1 corpus), only the monitor's Python one does". That is wrong, and the
cause was the test setup. The round-1 corpus was unpacked at
`/tmp/kitcorpus/plugins/...`. That path contains no `/wp-content/`, so the
path gate (condition 1) rejected every file before any content check ran.
When the same Elementor 4.4.2 file is given a real path, both engines flag it:

```
/home/u/public_html/wp-content/plugins/elementor/core/files/uploads-manager.php => self_healing_dropper   (Heuristics.php)
/home/u/public_html/wp-content/plugins/elementor/core/files/uploads-manager.php => ('self_healing_dropper', 'critical')   (monitor.py)
/tmp/kitcorpus/plugins/elementor/core/files/uploads-manager.php => null / None
```

The production server has no threat record for this file because, on a
server with a usable ClamAV, `runClamScan()` (`Scanner.php:2154`) never calls
`runPatternScan()`, so the PHP heuristics do not run in scheduled scans
there. A server without ClamAV would already be flagging these files in every
full scan.

### Measured blast radius on v4.39.2

On 2026-12-05 Dagdu ran `Heuristics::evaluate()` (PHP 7.4.33, in
`serverscrub-test:php7.4`) over every `.php` file of the plugins below, with
each file at `/home/u/public_html/wp-content/plugins/<slug>/...`. That was
16,120 PHP files from the wordpress.org zips. Files where `self_healing_dropper`
fires, either as the primary rule or listed in `also`:

| Plugin | Version | Files |
|---|---|---|
| Elementor | 4.4.2 (latest) | `core/files/uploads-manager.php`, `includes/template-library/sources/local.php` |
| Elementor | 3.25.11 | the same two |
| Elementor | 3.5.6 | the same two |
| Elementor | 2.9.14 | `includes/template-library/sources/local.php` |
| WooCommerce | latest-stable | `includes/admin/class-wc-admin-settings.php`, `includes/emails/class-wc-email.php` |
| Wordfence | latest-stable | `lib/wfConfig.php`, `lib/wfUtils.php`, `waf/bootstrap.php`, `lib/wordfenceClass.php` (primary there is `login_password_capture`, see Out of scope) |
| Yoast SEO (`wordpress-seo`) | latest-stable | none |
| Jetpack | latest-stable | none |
| WPForms Lite | latest-stable | none |

The same run through `monitor.heuristic()` (the monitor's Python, in the same
container) flagged exactly the same 15 file-instances as
`self_healing_dropper`, critical. On `wordfenceClass.php` it is the
monitor's primary verdict, because the monitor has no
`login_password_capture` rule. Every file in the table would therefore be
quarantined by the monitor whenever the plugin is installed or updated.

That is 15 file-instances across Elementor, WooCommerce and Wordfence. All
three are among the most widely installed plugins in WordPress. The probe
scripts are in Dagdu's scratchpad and are not part of the repo; Wasooli
should reproduce the table rather than trust it.

The existing positive test is `tests/test_heuristics.php:191-193`, using the
fixture `$selfHealing` at `tests/test_heuristics.php:65-73`. No test covers
the monitor's copy of this rule, and no test checks for false positives on
real plugin code.

## Requirements

**R1. No match on legitimate plugin code.** `self_healing_dropper` must not
fire, in either engine, on any `.php` file of the plugin versions in the
corpus (R4). That includes not appearing in `Heuristics::evaluate()`'s
`also` list.

**R2. The real thing is still caught.** Both engines must still return
`self_healing_dropper` (critical) for:

- a. the existing `$selfHealing` fixture at `wp-content/db.php`
  (`tests/test_heuristics.php:65-73`), unchanged;
- b. the same fixture at `wp-content/mu-plugins/<x>.php`,
  `wp-content/object-cache.php`, `wp-content/advanced-cache.php`,
  `wp-content/plugins/<x>/<x>.php` and `wp-content/themes/<x>/functions.php`;
- c. a variant that reads with `get_transient(`, decodes with
  `gzinflate(base64_decode(...))` and writes with `fopen`/`fwrite`;
- d. a variant that reads with `get_post_meta(`, decodes with
  `base64_decode(` only and writes with `file_put_contents(` to a `.php`
  target;
- e. a variant where the stored value is already PHP source (no decoding)
  and is written to a `.php` file, which is the `'<?php'` case the current
  rule was written for;
- f. each of a-e padded with roughly 300 lines of ordinary WordPress
  boilerplate (hooks, a settings page, `esc_html` output) between the read,
  the decode and the write. A large plugin with a dropper buried in it is
  what attackers actually ship, so "the three calls must sit within N lines
  of each other" is only acceptable if it survives this padding.

Wasooli writes fixtures c-f and puts them in the test files. They must be
inert: no live payload and no real key material.

**R3. The two engines agree.** For every fixture in R2 and every corpus file
in R4, `Heuristics::evaluate()` and `monitor.heuristic()` must give the same
answer about `self_healing_dropper`: both fire or neither does. The rule is
written twice. This requirement is what stops the two copies drifting apart.

**R4. A false-positive regression test exists in both suites**, and runs as
part of `tests/run.php` (which already runs `tests/test_*.py`), in docker and
with no network access:

- Corpus: Elementor 4.4.x (current), 3.25.x, 3.5.x and 2.9.x; WooCommerce,
  Yoast SEO, Jetpack, Wordfence and WPForms Lite at their current stable
  versions. Each version is recorded next to the fixture.
- At minimum, every file listed in the blast-radius table above is committed
  as a fixture, byte-for-byte from the wordpress.org zip, under a directory
  that records plugin and version (for example
  `tests/fixtures/plugin-fp/elementor-4.4.2/core/files/uploads-manager.php`).
  Each one gets a short header in an adjacent README giving source URL,
  version, sha256 and licence (all are GPLv2-or-later, which permits
  redistribution). Do not edit the files themselves.
- The test hands each file to both engines under a realistic path
  (`/home/<acct>/public_html/wp-content/plugins/<slug>/<relative path>`) and
  asserts `self_healing_dropper` does not fire. It must **not** assert "no
  finding at all". Other rules fire on some of these files (see Out of scope),
  and this ticket does not fix them.
- A fixture file missing from disk is a test **failure**, not a skip.

**R5. Full-corpus check, outside the unit suite.** A script under
`tests/shakaal/` (or Wasooli's equivalent) downloads the full zips for the R4
corpus, runs both engines over every `.php` file with realistic paths, and
prints per plugin how many files it checked and how many matched
`self_healing_dropper`. Shakaal runs it once, in docker. It is not part of
`tests/run.php`, because that suite must not need the network.

**R6. Monitor behaviour, end to end.** With the monitor running in docker,
installing Elementor 4.4.x, then updating from 3.25.x to 4.4.x, then
installing WooCommerce and Wordfence into a watched account, produces no
`self_healing_dropper` threat row, no quarantine, and every plugin file still
present afterwards. A fixture from R2 written into the same account during
the same run is detected and quarantined.

**R7. The explanation stays honest.** If the narrowed rule now means
something more specific (for example "writes a value read from the database
to a PHP file"), update the `why` string in `Heuristics.php` to say that.
Keep the PHP and Python wording the same wherever the monitor surfaces it.

**R8. CHANGELOG.** One `### Fixed` entry under `[Unreleased]` in plain
language: the rule mistook ordinary Elementor, WooCommerce and Wordfence
files for a malware loader, and the monitor could quarantine Elementor's
`uploads-manager.php` during an update, which breaks the site. Name the
plugin files. No customer names, domains, hostnames or account names. This
repo is public.

## Explicitly out of scope

- **Other heuristic rules that also fire on these plugins.** The same probe
  found, on v4.39.2:
  - `login_password_capture` (critical) on Wordfence `lib/wordfenceClass.php`
  - `admin_creator` (critical) on WooCommerce `includes/wc-user-functions.php`
  - `login_token_plant` (critical) on WPForms Lite
    `src/Migrations/Upgrade2_0_0.php` and Wordfence
    `modules/login-security/classes/controller/users.php`
  - `auth_cookie_from_request`/`login_token_plant` on Jetpack's
    `jetpack_vendor/...` connection classes
  - `charmap_obfuscation` (high) on several `vendor/`, `vendor_prefixed/` and
    `jetpack_vendor/` files
  - monitor only: `payment_key_harvest` (critical) on WPForms Lite
    `src/Integrations/Stripe/Admin/Connect.php`, and `admin_creator` on
    WooCommerce `wc-user-functions.php`

  Some of these may be pruned by the `vendor` directory exclusion. The
  others are probably live problems of the same kind. They are reported to
  the user for a separate decision. Do not fix them here, and Shakaal does
  not test for them here.
- An allow-list of plugin slugs or file paths. "Never flag anything under
  `plugins/elementor/`" would also exempt an attacker who drops a loader
  into that directory, which is the obvious hiding place. The `none` list of
  caching plugins (condition 5) stays as it is and is not extended to these
  plugins.
- Checking plugin files against wordpress.org checksums.
- Changing what the monitor does with a critical finding (quarantine) or the
  quarantine retention.
- Any change to the SERV-42 random-dir kit work or to its branch.
- Restoring files on production. None have been lost (see above).
- Turning PHP heuristics on for ClamAV servers.

## Failure behaviour

- A file the rule cannot parse or classify (minified, binary, truncated,
  non-UTF-8): the rule behaves as it does today. It is a regex over bytes and
  must not throw. A narrowing that adds a parsing step must treat parse
  failure as "rule does not fire", with no exception and no crash in the
  monitor loop.
- A file above the size caps (`SCAN_MAX_SIZE` in the scanner, `MAX_SZ` /
  `max_file_size` in the monitor) is not read, as today.
- If R2 and R1 cannot both be met by one rule, Wasooli stops and reports
  which fixture forced the conflict. Do not ship a rule that meets R1 by
  missing an R2 case, and do not ship one that meets R2 by flagging a corpus
  file.

## Resource bounds

- The rule runs on every inspected PHP file in every scan and on every write
  the monitor sees, so it must not cost noticeably more than today. Measured
  over the 16,120-file R5 corpus in one container run, total
  `Heuristics::evaluate()` time over all rules must stay within **+10%** of
  v4.39.2 on the same machine, and likewise for `monitor.heuristic()`. Report
  both figures.
- Any added regex must be bounded: no nested unbounded quantifiers, and any
  "within the same statement/function" proximity window has an explicit
  character limit of **4,096 bytes** or less. PHP `preg_match` must not hit
  `PREG_BACKTRACK_LIMIT_ERROR` on any corpus file. Check
  `preg_last_error()` in the R5 run.
- Committed fixtures (R4) must total **under 1 MB**. The 15 matching files
  are well under that. The full zips are downloaded only by the R5 script, in
  docker, and are never committed.

## Acceptance criteria

Shakaal demonstrates each of these in docker (`docker/compose.yml`), on PHP
7.4 and 8.2 where PHP is involved, and on the monitor's own Python:

1. **Fixed on the reported file.** `Heuristics::evaluate()` and
   `monitor.heuristic()` on Elementor 4.4.2
   `core/files/uploads-manager.php` at
   `/home/acct/public_html/wp-content/plugins/elementor/core/files/uploads-manager.php`
   both return no `self_healing_dropper`. On v4.39.2 both return it. Show
   both outputs.
2. **Corpus clean for this rule.** The R5 script reports 0
   `self_healing_dropper` matches for every plugin/version in R4, with the
   per-plugin file counts printed. Any non-zero count is a failure.
3. **Detection kept.** Every R2 fixture (a-f, including every location in
   b) is detected as `self_healing_dropper`, critical, by both engines. Any
   miss is a failure.
4. **Parity.** For the union of R2 fixtures and R4 committed corpus files,
   PHP and Python verdicts on `self_healing_dropper` are identical. Report
   any disagreement as a failure even if both verdicts are acceptable.
5. **Unit suite.** `tests/run.php` passes on PHP 7.4.33 and 8.2, and the new
   tests are in its count. Delete one committed corpus fixture: the run
   fails. Put it back: the run passes.
6. **Monitor end to end (R6).** Elementor 4.4.x fresh install, the
   3.25.x to 4.4.x update, WooCommerce install and Wordfence install under a
   running monitor: 0 `self_healing_dropper` rows in `threats`, nothing in
   the quarantine directory from these plugins, and
   `uploads-manager.php`, `sources/local.php`, `class-wc-admin-settings.php`,
   `class-wc-email.php`, `wfConfig.php`, `wfUtils.php` and
   `waf/bootstrap.php` all present afterwards. In the same run, an R2(a)
   fixture written to `wp-content/mu-plugins/` is quarantined as
   `SG.WP.self_healing_dropper`.
7. **Scanner end to end.** On a docker server with no ClamAV (so
   `runPatternScan()` runs), a full scan of an account containing the same
   plugins plus one R2 fixture records exactly one `self_healing_dropper`
   threat, and it is the fixture.
8. **Resource bounds.** Timings as in Resource bounds, with v4.39.2 and the
   candidate side by side. No `preg_last_error()` other than
   `PREG_NO_ERROR`.
9. **Upgrade.** `dist/serverscrub-4.39.2.zip` installed, then the candidate
   over it. Both exit 0 and the self-test shows no FAIL lines.
10. **Privacy.** The diff, fixtures and commit message contain no customer
    names, domains, hostnames, account names or IPs. Allowed: `acct`/`u`
    style placeholders, `example.com`, `wordpress.org`, `serverscrub.com`.

## Open questions

None blocking. One decision for the user is raised in the hand-off, not
here: whether to open a ticket for the other critical rules listed under Out
of scope that fire on Wordfence, WooCommerce and WPForms. It does not change
what this spec asks for.

## Implementation (Wasooli, 2026-12-05)

Branch `fix/self-healing-dropper-fp`, two `fix:` commits on `9a8c11b`. No
version files touched. Changelog entry under `## [Unreleased]` / `### Fixed`.

### Reproduction first

Re-downloaded the nine zips (pinned: Elementor 4.4.2 / 3.25.11 / 3.5.6 /
2.9.14, WooCommerce 11.3.1, Yoast SEO 29.0, Jetpack 16.4, Wordfence 9.2.0,
WPForms Lite 2.0.5.3 — the "latest-stable" in the table resolved to these on
2026-12-05) and ran both v4.39.2 engines in `serverscrub-test:php7.4`.
16,120 `.php` files, same as Dagdu. **13 file-instances, not 15**: the table
lists 7 Elementor + 2 WooCommerce + 4 Wordfence = 13, and both engines matched
exactly those 13. The "15" in the prose is a miscount.

### The rule now

The two old regexes (read, write) stay as a cheap pre-gate; the `any` list
(`'<?php`, decoders) is gone. The verdict is a data-flow check written twice,
`Heuristics::storedPayloadToFile()` and `monitor.stored_payload_to_file()`,
reached through a new rule key `'flow' => 'stored_payload_to_file'` (PHP) and
`HEUR_FLOW` (Python). It fires when a `file_put_contents()`/`fwrite()` call's
**data** argument (text after the first top-level comma) carries a stored
value, and that value was decoded on the way, or is `'<?php'` source, or the
**target** (first argument) is a `.php` literal or a variable assigned one.

"Carries a stored value" = a `get_option`/`get_post_meta`/`get_transient`
call in the argument, or a variable assigned from one, transitively, by name
across the whole file (so R2f padding does not hide it). `$x['k'] =` counts as
`$x`; `$this->x =` deliberately does not. Helper functions defined in the
same file whose first 2,048 bytes read or decode count as reads or decodes
where they are called (second commit; see below).

Bounds: every captured window is `{0,2048}` (assignment RHS, sink args,
helper body); subscripts `{0,128}` x3; propagation 8 passes. No nested
unbounded quantifiers. A preg error returns "does not fire"; the Python
version is wrapped so it cannot raise into the monitor loop. Unknown `flow`
names refuse to fire.

`why` now reads: "Writes a value read from the database to a file, decoded or
as PHP — a self-healing loader that rebuilds itself after deletion". The
monitor does not surface a `why`, only `SG.WP.self_healing_dropper`.

### Why the target/data split

The first cut tracked everything as one bag and still matched Wordfence
`lib/wordfenceClass.php`: `$content .= ... get_option('admin_email')` in one
function and `$content = wfUtils::tmpl('email_unlockRequest.php', ...)` in
another made `$content` both "stored" and ".php", and
`file_put_contents($htaccess, $content)` fired. A `.php` string now only
counts when it is the write's target.

### Second commit: helper functions

With plain variable tracking, a loader that hides the read and the decode in
two tiny functions and builds the target name at runtime
(`file_put_contents($dir . $name, lc_unpack(lc_blob()))`) was caught by
v4.39.2 and missed by the narrowed rule. Fixture `g-helper-functions.txt`.
The second commit follows same-file helpers; corpus stays at 0.

### Fixtures

- R2: `tests/fixtures/self-healing-dropper/` — a (byte-identical to
  `$selfHealing`, asserted), c, d, e, e2 (`'<?php ' . $stored` to a non-.php
  name), f-a/c/d/e (~300 lines of settings-page boilerplate between each
  step), g. Each tested at all six R2b locations in both engines.
- R4: `tests/fixtures/plugin-fp/`, all 13 files. **Gzipped** (`gzip -9 -n`):
  raw they are 1,114,217 bytes, over the 1 MB cap (`wordfenceClass.php` is
  419 KB alone); compressed 255 KB. Tests decompress and verify sha256
  against `MANIFEST.tsv`. README gives URL, version, licence. **Licence
  correction:** Elementor, WooCommerce, Wordfence and Yoast are GPLv3, not
  GPLv2-or-later; verbatim redistribution is still permitted.

### Tests

- `tests/test_self_healing_dropper.php` — corpus (missing or altered file =
  FAIL), R2 fixtures x 6 locations, shape negatives, failure inputs
  (binary / no semicolons / truncated / non-UTF-8, `preg_last_error()`), and
  parity: every case also goes through the monitor via
  `tests/tools/monitor_heuristic_verdicts.py` (with `HEUR` cut to this rule,
  so another critical rule cannot hide it); any disagreement fails.
- `tests/test_self_healing_dropper.py` — the same inputs through
  `monitor.scan()` on real files.
- `tests/shakaal/self_healing_dropper_corpus.sh` — R5, network, not in
  `run.php`. `BASELINE_DIR` = full v4.39.2 checkout for timings.

On v4.39.2 engines the new PHP test fails 57 of 171 assertions (all 13 corpus
files in both engines, and R2e at all six locations: the old rule never
caught a stored PHP value written raw to a `.php` file). Removing the
`uploads-manager.php.gz` fixtures fails the run (6 FAILs across both files, exit 1); the .py test also exits 1 on v4.39.2.

### Results (docker)

| | PHP 7.4.33 run 1 | 7.4.33 run 2 | 8.2.35 |
|---|---|---|---|
| `evaluate()` v4.39.2 / candidate | 5.911s / 5.277s | 5.105s / 5.197s | 5.095s / 5.439s |
| `monitor.heuristic()` (Py 3.6.8) v4.39.2 / candidate | 21.421s / 21.278s | 19.908s / 20.241s | 19.878s / 19.695s |

Worst single run +6.8% (PHP 8.2), within +10%; the runs disagree with each
other by more than that, so treat it as noise-level. `preg_last_error()`:
0 on all 16,120 files, both for `evaluate()` and for the flow check alone.
R5: 0 `self_healing_dropper` in every plugin/version, 0 disagreements.
`tests/run.php self_healing`: 270 assertions pass on 7.4 and 8.2.
`python scripts/preflight.py`: PASSED (7,262 assertions locally; docker
install + suite passed on Linux).

### Not done

- **R6 / R7 / AC 6, 7, 9 not run.** I did not run the monitor daemon against
  a live plugin install/update, a full no-ClamAV scan, or the 4.39.2 -> candidate
  upgrade. `monitor.scan()` on real files and `Heuristics::evaluate()` are
  exercised; the inotify/quarantine path and `runPatternScan()` are not.
- Out-of-scope rules (`login_password_capture`, `admin_creator`,
  `login_token_plant`, ...) untouched, as specified.

### Known limits of the narrowed rule (Shakaal, push here)

Missed now, and caught by v4.39.2 (which matched anything with the three
families anywhere): a stored value that reaches the write via an object
property (`$this->blob = get_option(); ... file_put_contents($p, base64_decode($this->blob))`);
via a helper defined in another file; via `$wpdb->get_var()` instead of the
option API (missed by both); written with `fputs()` or `copy()` (both); a
decode via a function not in the list (`str_rot13`, `hex2bin`, `gzdecode`,
custom XOR) whose output is written to a non-`.php` name. Name-based tracking
also means two unrelated functions sharing a variable name can join — that is
the FP risk, and the corpus is the only evidence it is rare.

## Round 2 (Wasooli, 2026-12-05, after Shakaal FAIL on dbf634e+6fc5e26)

Findings: `docs/findings/2026-12-05-self-healing-dropper-fp.md`. Shakaal's
harness under `tests/shakaal/shd_*` is left uncommitted, as asked.

### 1. Learned fingerprints (blocker)

New `backend/lib/RuleWithdrawal.php`, reached as
`serverscrub learned withdraw <rule> [--dry-run]`, and
`LearnedSignatures::forgetSources()`.
- A rule's learned rows are forgotten, grouped by source file, when that
  file's sha256 is in `backend/data/withdrawn-false-positives.json`. That list
  holds 56 distinct files that v4.39.2 matched across the R5 corpus, the
  Elementor production versions and 73 popular plugins and themes.
- They are also forgotten when the example file is still on disk with the
  same sha256 and the corrected rule passes it.
- Any learned row from any rule whose source is a known false positive is
  forgotten too.
- Operator-taught rows are never removed.
- Rows whose file is gone or changed are kept. A real loader is usually
  deleted after it is caught.
- Active `SG.WP.<rule>` and `SG.Learned.%.SG.WP.<rule>` findings whose file
  is still there, and which neither the rule nor the remaining learned store
  flags, are closed as `not_malware` with
  `action_taken='withdrawn: <rule> no longer matches...'`. This goes a step
  past the literal ask: without it, contain-active quarantines them at the
  same upgrade.
- Bounded at 500 source files and 2,000 findings per run. Logged once as
  `rule_withdrawn`, and only when something changed. Idempotent.

Wiring in `install.sh`: the step is the `_sg_withdraw_learned` function.
- It is called just before contain-active. That is the
  `install.sh --register-only` path, which update.sh runs.
- It is called again just past the end of the INSTALL-ONLY span if it has
  not run yet. On a full install the CLI only exists from there.
- My first placement was above the span only. Shakaal's
  `shd_upgrade_learned.sh` showed it skipped in silence on the full-install
  path, with all 7 `SG.Learned.exact.SG.WP.self_healing_dropper` rows still
  there.
- Both paths were verified in docker with 4.39.2 then the candidate:

| Path | Withdrawal | Rescan |
|---|---|---|
| Shakaal's harness, as committed (full install) | forgot 17 rows from 8 files, closed 7 findings | 0 rows from self_healing_dropper fingerprints |
| Register-only variant (copy code, `install.sh --register-only`) | same, and before contain-active (30 considered, 0 contained) | 0 |

Test: `tests/test_rule_withdrawal.php`, 40 assertions. It covers forgetting
by known sha, forgetting by re-check, keeping still-flagged, gone and
operator rows, other-rule rows on a known file, the findings that are closed
or kept, dry run, idempotence, the single log line, re-learned rows, and
install.sh wiring on both paths.

### 2. The 13 lost shapes

Shakaal's b01-b08, b12-b18, b20, p01 and p02 are committed as
`tests/fixtures/self-healing-dropper/h-*.txt`. Each is tested at six
locations in both engines. The data-flow check was reworked in both copies:
- Masking keeps byte offsets. String contents lose `;{}()[],`; comments and
  inline HTML are blanked. This covers `;` in the header string and `exit;`
  in a comment.
- Variable names accept `\x80-\xff`.
- Scope comes from brace pairing per function.
- Properties (`$this->x`, `Cls::$x`) are file-wide.
- Return values, call-site argument binding, `foreach`, `list()`/`[...]`
  destructuring, closure `use()` and `global` are all followed.
- `get_site_option`, `get_network_option`, `get_site_transient`,
  `get_theme_mod` and `$wpdb->get_*` reading options or meta count as stores.
- `fputs` counts as a sink.
- The sink is split with bracket matching into target and data.

### 3. Wider-corpus false positives

The 7 files are committed gzipped (`tests/fixtures/plugin-fp/`, MANIFEST and
README updated). They are Sucuri 2.8.2 `src/option.lib.php`, UpdraftPlus
1.26.16 `central/modules/posts.php`, WP File Manager 8.0.7
`lib/php/elFinder.class.php`, WPvivid 0.9.140 (2) and NinjaFirewall 4.11 (2).
`.gitignore` gains `!/tests/fixtures/plugin-fp/**/php/`, because the
root-level `php/` ignore was swallowing elFinder's `lib/php/`.

The rework itself flagged two Really Simple Security 9.8.5 files in the
73-package run, both also flagged by v4.39.2:
- `functions.php` reads `wp-config.php`, inserts a `define()` and writes it
  back.
- `security/firewall-manager.php` embeds `(int) get_site_option(nonce)` in
  generated PHP.

Those were fixed by three changes:
- Serialisers, numeric calls, hashes and scalar casts neutralise their
  operand.
- Undecoded data built from a file read back in does not count as PHP-shaped.
- Decoded data still fires.

Both files are committed as fixtures, which brings the manifest to 22. The
corpus script now covers the R5 nine, the production Elementor versions
(3.34.0, 4.1.1/4/5, 4.2.0/2/3/4, 4.3.2), the five plugins above and Really
Simple Security. WP File Manager comes as `.latest`, which is 8.0.7, and the
script prints the version.

### Results

- **Corpus script:** 33,254 files in 24 packages. 0 hits in either engine,
  0 disagreements, 0 preg errors.
- **73-package corpus (shdwide2):** 55,474 files. 0 in both engines, parity ok.
- **Elementor gate:** `shd_elementor_gate.sh` with `PART=sweep` over 3.34.0,
  4.1.0-4.1.5, 4.2.0-4.2.4, 4.3.2 and 4.4.2 gives `monitor.scan()` 0 findings
  on every version. It is not zero findings from every rule; see below.
- **Tests:** `tests/run.php` filtered to `self_healing`, `rule_withdrawal`
  and `contain_active` gives 646 assertions passing on 7.4.
- **Preflight:** PASSED, 7,678 assertions, with the docker install and suite
  passing on Linux.

Timing: corpus script, 33,254 files, v4.39.2 against the candidate in the
same container. These are the three runs with nothing else on the CPU:

| Image | `evaluate()` | `monitor.heuristic()` |
|---|---|---|
| 7.4 | 9.234s / 10.052s (+8.9%) | 36.834s / 39.083s (+6.1%) |
| 8.2 | 9.323s / 11.022s (+18.2%) | 36.848s / 38.133s (+3.5%) |
| 8.2 | 9.309s / 10.173s (+9.3%) | 36.979s / 38.537s (+4.2%) |

The +18.2% run is an outlier. Measured directly on 8.2, this rule's own cost
is 0.18s of pre-gate plus 0.51s of flow (109 of 33,254 files reach it), out
of 9.65s for `evaluate()` overall. The first round-2 build had Python at
+26%: the broadened read regex took 5.5s against 0.67s per 16,120 files.
Checking the write regex first (it passes 1 file in about 190) and factoring
the read alternation brought it down to the figures above. PHP's median is
still just under the +10% line; treat it as borderline.

### Not fixed here (needs its own ticket)

- **Elementor still draws findings from other rules in a full scan.** On
  every production version tested, `SG.WP.charmap_obfuscation` (high) fires
  on `vendor/composer/ClassLoader.php` and on Twig's
  `src/Extension/CoreExtension.php`. On 4.4.2,
  `SG.WP.login_token_plant` (critical) fires on
  `vendor/wordpress/mcp-adapter/.../SessionManager.php`.
- v4.39.2 does the same, and the monitor does not flag them.
- With auto-quarantine on, the default `policy_high_action=delete` would
  delete Composer's ClassLoader from Elementor on a scheduled scan.
- `charmap_obfuscation` (from 4.6.0) has the same three-unrelated-regexes
  design this ticket fixed. `login_token_plant` is on the out-of-scope list.
- **Bypasses still missed** (as v4.39.2 also missed them): b09, b10, b11 and
  b19.
- **Name-based tracking** can still join two unrelated variables that share a
  name (fp01 is clean only because the data is not decoded or PHP-shaped).
- **Serialisers neutralising** means a payload hidden inside `json_encode()`
  output is not tracked.

## Round 3 (Wasooli, 2026-12-10, after Shakaal round-2 FAIL on 678e7f6)

### R2-1 (blocker): the withdrawal acts only on the shipped list

`RuleWithdrawal` no longer re-checks anything. It:
- forgets learned rows, from any rule, only when the source sha256 is on
  `withdrawn-false-positives.json`;
- closes a finding only when the file as it is now hashes to a listed sha256
  and neither the rule nor the learned store still flags it;
- leaves everything else alone and counts it as `not_on_list`.

Tombstones are therefore only ever written for listed shas. The round-2
"forget if the corrected rule passes it" path, and `MAX_SOURCES`, are gone.
The closing reason now reads "withdrawn: a known self_healing_dropper false
positive (wordpress.org file, listed by sha256); the rule was corrected".

### Once per list (R2-5, R2-7)

- `run()` goes through a new `Database::runOnce()`, a public wrapper over the
  existing private `once()`, which now returns whether the work ran.
- `Database::onceDone()` reads the marker.
- The marker is `withdrawn_fp:<rule>:<first 16 hex of sha256 of the sorted
  list>`, so a release that ships a longer list runs it once more.
- A dry run neither checks nor writes the marker.
- A second run prints "Already done for this list (...)" and logs nothing.

### Operator-taught rows (R2-4)

- `LearnedSignatures::learn()` with an `operator:` origin now takes over
  fingerprints that are already learned: it sets `from`, `why` and
  `taught_at`, and returns them. Before, it returned 0 and wrote nothing.
- The withdrawal keeps the whole source, with no tombstone, when any row of
  that source is operator-taught.
- Limit: a teach done on **4.39.2** after an auto-learn left no record
  (R2-4 is that bug). There is nothing for the upgrade to honour.
  `shd_withdraw_adv.sh` does exactly that, so its "operator taught" row is
  forgotten with the rest of the known Elementor file.

### Recovered shapes (both engines)

- **r11:** `#[` is not masked as a comment (`#(?!\[)`).
- **r06:** the round-2 read-back-edit exemption (`FILE_READ`/`from_file`) is
  removed. Really Simple Security stays clean through a narrower rule
  (`_flow_unquote` / `flowUnquote`):
  - a variable or call spliced between quotes is blanked before taint is
    traced;
  - "between quotes" means the literal before it ends with a quote character
    and the literal after it opens with the same one, as in
    `"define('K', '" . $key . "');"`;
  - it is not applied when the expression also runs code (`FLOW_EXEC`);
  - known limit: a stored value can contain a quote and break out of the
    literal. That is statically identical to Really Simple Security's own
    code.
- **r03 and r04:** serialisers are neutralised separately (`FLOW_SERIAL`)
  from numeric calls and casts. In a sink whose raw data argument runs code,
  the data is traced without serialiser neutralisation.
- `FLOW_EXEC` (`eval`, `assert`, `create_function`, `system`, `exec`,
  `shell_exec`, `passthru`, `popen`, `proc_open`, `include` and `require`) is
  searched on the raw text after decoding `\n`/`\t`/hex/octal escapes.
  `"\neval("` has no word boundary otherwise, and the first build missed x01
  for exactly that reason.
- Call-site argument records now carry each argument's own offset, so the
  raw slice lines up.
- **r05** (read back `__FILE__` + stored value to `.php`) is now caught as a
  side effect of removing the exemption. v4.39.2 missed it.

### New fixtures

- Catch: `h-r03`, `h-r04`, `h-r05`, `h-r06`, `h-r11` (Shakaal's probes),
  `h-x01-quoted-eval-wpconfig` (the quoted splice inside `eval()`).
- Clean: `fp04-quoted-config-key` (Really Simple Security's shape).
- Each loader is tested at 6 locations in both engines, plus parity.

### Results

- All Shakaal probes (shd-bypass, shd-parity, shd-r2) and committed fixtures
  give identical verdicts in both engines. Missed: b09, b10, b11, b19 and r13
  (v4.39.2 misses all five). Caught: r03, r04, r05, r06, r11, x01 and
  everything else. fp01-fp04 are clean.
- False positives: 0 in both engines, with PHP/Python parity, over
  `shdcorpus` (16,120), `shdwide` (13,678) and `shdwide2` (55,474: 73
  packages including Really Simple Security, UpdraftPlus, WPvivid, WP File
  Manager, Sucuri and NinjaFirewall). 0 preg errors.
- `shd_withdraw_adv.sh`, both full and register:
  - forgot 17 rows from 8 known files and closed 7 known-FP findings;
  - r06, r03, r11, fixture a and the changed lc-e all stay `active`, are
    re-detected on rescan, and have no `file_verdicts` rows;
  - the second run is "Already done for this list".
- `shd_withdraw_edge.sh`: 1b, taught after auto-learn on the candidate, now
  shows `operator:` rows.
- Elementor gate, `PART=sweep`, 14 production versions: `monitor.scan()` 0
  findings on every version.
- `tests/run.php` with `self_healing`, `rule_withdrawal`, `contain_active`
  and `learned`: 757 assertions on 7.4 and 8.2.
- Timing: Shakaal's `shd_timing.sh`, `REPS=7`, 33,254 files, after the lazy
  exec check (below). Before that change, 8.2 showed +11.2% over 5 noisy reps.

  | Image | `evaluate()` median | Per-rep | `heuristic()` median |
  |---|---|---|---|
  | 8.2 | +5.5% | +2.8 to +7.9% | +3.6% |
  | 7.4 | +6.5% | -3.5 to +11.7% | +3.0% |

  `flowUnquote` now decodes escapes and searches `FLOW_EXEC` only once a
  quoted splice qualifies, not on every assignment. That brought the flow
  back to 0.51s over the 109 pre-gated files.

## Round 4 (Wasooli, 2026-12-10, after Shakaal round-3 FAIL on c69efef)

- **R3-1, the quoted splice.** `flowUnquote` / `_flow_unquote` are gone. Exactly one quoted shape is data: a whole expression that is `"define('NAME', '" . $v . "');"` (`FLOW_DEFINE_LINE`), and only at a sink whose target is `wp-config.php` (a literal, or a variable carrying it, `FLOW_CFG_PATH`). Those writes use `tainted_cfg`, which is `tainted` minus define-line records. Every other quoted splice is payload.
- **R3-1, exec-token search.** `flowExec` now decides only whether serialisers embed. It runs on an approximation of the generated code: `\x`, `\u{}`, octal, `\$`, `\\`, `\'` and `\"` are decoded, adjacent literals are joined, and `/* */` is dropped. The token list adds `call_user_func*`, `forward_static_call*`, the callback-taking array and sort functions, `preg_replace_callback`, `register_*_function`, `ReflectionFunction`/`Method`, variable functions `$f(` and backticks, and `include`/`require` with no following-character requirement. Decoder calls between quotes are no longer blanked (there is no blanking at all).
- **R3-2, Hyper Cache.** `FLOW_OWN_TPL` covers `file_get_contents(__DIR__ | dirname(__FILE__) | plugin_dir_path(__FILE__) . '...')`. A variable is a template only if every assignment to it is that read or `str_replace(A, B, $same)`, and the write's data is exactly that variable. It is not a template if the fill is decoded, if a later `=`/`.=` assigns a stored value, if the data is concatenated at the write, or if it reads `__FILE__` (r05). Hyper Cache 3.4.4 `plugin.php` is an unmodified gzip fixture, marked `unreleased` in MANIFEST and not on the withdrawal list (no shipped version flagged it).
- **R3-3.** `RuleWithdrawal::plan()` reads files and runs `evaluate()`/`match()` before `runOnce()`. The transaction holds only the UPDATEs (`WHERE id, file_path, status='active'`), then `forgetSources()` last, then the marker.
- **R3-4.** On an operator takeover, `learn()` re-points `source_sha256`/`source_shape`/`example` at the taught file.
- **R3-5.**
  - The plan checks findings with `LearnedSignatures::match($data, $withoutSources)`, so dry-run counts equal the real run.
  - A dry run after the real run reports `already_done` and zero counts.
  - Wording in install.sh, the CLI and CHANGELOG is fixed.
- **Not done:**
  - R3-6 (containment re-learning other rules' rows) stays with SERV-44.
  - The q13 residual: a value holding a quote can break out of an RSS-identical `$rule = "define(...'" . $k . "');"` written into wp-config.php. q13 as written is caught only because its define line sits inside `str_replace()`.
  - o01, o02 and o03 are now flagged, by design.
  - A wider corpus (`shdwide3`, 36 config/cache/security plugins, 16,783 files) has 6 pre-existing hits, in BulletProof Security ×4, MainWP Child ×1 and Swift Performance Lite ×1. All 6 were also hit by c69efef, and v4.39.2 hits 37 there. Swift's main file fills its own template through a plugin constant, not `__DIR__`. Not widened this round.

## Round 5 (Wasooli, 2026-12-11, after Shakaal round-4 FAIL on 70bcde5)

- **R4-1, WP Time Capsule 1.22.30 `Pro/Staging/init.php`.** An in-place rewrite: `$c = file_get_contents($path)` followed by `file_put_contents($path, ...)`, where the target is exactly the variable that was read.
  - At that sink, taint is recomputed (`propagate(readback_of)`) with that read-back record contributing nothing. The content of a file named by a stored path is not the stored value.
  - Anything spliced in on the way is still tainted, so r06 is still caught.
  - Writing the fetched content to a different file is still caught (the downloader).
  - The file is an unmodified gzip fixture, marked `unreleased`.
- **R4-2, own-template exemption.** All four conditions must now hold:
  - the template path has no `..`;
  - the `str_replace` search argument is one literal string;
  - the sink is `file_put_contents`;
  - the target ends in `'/advanced-cache.php'`.

  t01-t11 are caught in both engines and added as `h-r5-*` fixtures. Hyper Cache stays clean.
- **Not done:**
  - t12 / q13: waiting on the user.
  - The 9 management, backup and security plugin files that v4.39.2 also flags: SERV-44.

## Round 6 (Wasooli, 2026-12-11, after Shakaal round-5 FAIL on ec928db)

- The in-place exemption now applies only when both conditions hold:
  - the path variable is assigned once (i06);
  - no assignment along the read content's flow decodes (i02).
- Both probes are caught in both engines and are `h-r6-*` fixtures. WP Time Capsule stays clean.
- Accepted residuals (coordinator decision, SERV-44): t13 and t15, and the six minors every build misses.
