# SERV-226: scanner and monitor skip .phar files

**Asked for:** Shakaal #100, relayed by the coordinator
**Status:** ready-for-shakaal
**Size:** Z
**Release:** 4.43.1, first

Source: Shakaal #100 (reported 26 Dec). Repro: C:\tmp\cpd-4423-probe\phar98scan.php. The user accepted shipping 4.43.0 without this fix on 26 Dec.

The scanner and the live monitor skip .phar files. A web shell saved as .phar is never checked, while the same bytes saved as .php are quarantined. A web server that maps .phar to PHP (common; and the include of a .phar from other PHP always runs it) runs it.

Requirements
1. Scan, quick scan and monitor read .phar files as PHP, with the same rules and the same verdicts as .php. A plain-text PHP file named .phar is judged exactly like the .php copy.
2. A genuine phar archive (zip-, tar- or phar-format, with a stub and a manifest, as the #98 fixtures) is judged by its stub and by the PHP files inside it, read through PHP's phar parsing without executing it, bounded as below. A genuine package (composer.phar, wp-cli.phar, phpunit.phar, vendor tools) is silent.
3. Archive rules unchanged: a phar is never moved for a match inside it alone (SERV-56 report-only), unless the stub itself is malicious; the stub is judged as a .php file.
4. SERV-200/219 header rules apply to .phar as listed there.
5. Files skipped before are judged on the next full scan after the update.

Bounds: phar internals: at most 2,000 entries and 20 MB uncompressed per archive, 10 s; past that, "not fully read", named in the scan's not-read list; never "clean".
Failure: a phar that cannot be parsed -> its first 64 KB is judged as PHP text, and the finding says "could not be read as an archive".

Acceptance (docker, scan AND monitor)
1. phar98scan.php repro -> the shell saved as .phar is quarantined, exactly as the .php copy.
2. #98 fixtures (genuine zip/tar phars), composer.phar, wp-cli.phar, phpunit.phar -> silent.
3. A genuine-format phar whose stub is a web shell -> quarantined; one with a shell only inside -> reported, not moved.
4. A 50 MB phar -> named "not fully read", no timeout.
5. Elementor + Pro, the plugin gate and the hosting-software silence suite -> green.
Must fail on v4.43.0. Regression suite: major. Size Z.

## Hand-off (Wasooli, 2026-12-30)

Branch `bug-serv-226` from v4.43.2.

Changed:
- `Heuristics::PHP_NAME` and monitor `_PHP_NAME` now include `phar`: the walk,
  the ClamAV walk (`kitCheck`) and the monitor's `interesting()` open .phar.
  Every name-gated PHP rule applies to .phar too, as to .php (incl.
  `foreign_owner_php`).
- New `backend/lib/PharRead.php`: phar, zip and tar layouts, gzip entries
  and whole-file gzip, read byte by byte. Not PHP's Phar class (metadata
  unserialize). Bounds 2,000 entries / 20 MB code / 10 s; past them
  `complete=false`, named in the scan's not-read list.
- Scanner: `pharPrepare()` in `runPatternScan` and `kitCheck`. Stub (or the
  whole file if it is plain PHP) goes through every rule, as .php. Inner code
  files: `pharEntryVerdict()` = learned fingerprints, acting heuristics,
  custom signatures; a match is `recordPharInside()`: FLAGGED_ONLY, never the
  policy. Broken archive: first 64 KB (or everything before
  `__HALT_COMPILER();` if longer) judged as PHP; finding detail says "could
  not be read as an archive".
- monitor.py: `phar_read()` (same reader, step for step), `phar_inside()`,
  `scan_text()` split out of `scan()`; `_PHAR_INSIDE` makes `judge()` treat an
  inside-only match as `full=True` (report).
- Test: `tests/test_serv226_phar_scanned.php` (major, registered in tiers).

Deviations, for review:
- Flat patterns are NOT asked of files inside an archive. wp-cli.phar and
  phpunit.phar each hit `stdin_exec` (critical) on a bundled proc_open helper.
  Spec said "same verdicts"; that holds for the stub, not the inside.
- Monitor inside-match accepts acting rules plus TWO_SIGN_RULES (e.g.
  `eval_decoded_payload`), since inside only reports anyway.
- Broken archive: more than 64 KB judged when `__HALT_COMPILER();` is later
  (padding must not hide code that runs).
- Monitor has no detail column: the "could not be read" note is logged
  (NOT FULLY CHECKED), not stored on the row.

Verified (by me; Shakaal decides):
- Windows: 48 PASS, end-to-end NEEDS-LINUX. testlinux (PHP 8.2, Python 3.6.8):
  64 PASS 0 FAIL with SG_PHAR_DIR = real composer, wp-cli, phpunit.
- Same test on v4.43.0 tree (PharRead copied in): 28 FAIL, incl. "x.phar NONE".
- Genuine composer/wp-cli/phpunit + PHP-built phar/zip/tar/tgz/gz phars:
  0 findings in scan and monitor; /usr/bin/phar.phar silent.
- 50 MB phar: not fully read, under 10 s. PHP and Python readers agree on
  every layout.
- Related suites green: bug98, serv200, serv219, serv73, serv88, kit_*,
  prevent_*, htaccess_*, twin_dir (+monitor), site_redesign, hosting silence
  (testlinux 43 PASS). Static checks rc=0.

Not done: PHP 7.4 run (testlinux has 8.2), Docker tiers (Docker Desktop
down), Elementor+Pro gate and plugin gate (W2's single gate). No .phar ships
in Elementor or Pro.

Shakaal, look hardest at: the zip/tar readers against hostile inputs
(lying sizes, overlapping entries, a stub entry not first), and whether
skipping flat patterns inside lets a known shell family through.

## Hand-off 2 (Wasooli, 2026-12-30): Shakaal NO-GO #25-#27

- #25 bomb: `PharRead::unpack()` streams. Deflate/gzip through
  `inflate_add()` 4 KB at a time; bz2 through `bzread()` (8 KB steps) on an
  anonymous `tmpfile()` holding only the compressed bytes (bzopen() refuses
  the r+ handle, so it opens the tmpfile's path read-only). It stops as soon
  as the output passes what is left of the 20 MB budget, ignores the stated
  size, and marks "too large" (not fully read). Entry count and clock are
  checked before each entry is unpacked (`mayGoOn`). Monitor: `phar_unpack()`
  uses `decompress(data, max_length)` for zlib and bz2. Ceilings:
  `scan.php` sets `memory_limit` from `scan_memory_mb` (default 2048, 0 = PHP's
  own); the monitor sets RLIMIT_DATA from `rt_memory_mb` (default 1024, 0 =
  leave it), and `scan()` turns a MemoryError into "not fully checked".
  Neither setting is seeded or shown in the UI; the defaults are read in code.
- #26: flat patterns are now asked inside archives, report-only, except
  `Scanner::ARCHIVE_QUIET = ['stdin_exec']` (the one pattern wp-cli and
  phpunit hit). The monitor has no stdin_exec; all its non-weak patterns run.
  Inside matches still never act, even under a default stub that includes
  index.php: the generic web stub is what genuine phars carry too.
- #27: whole-file bz2 (`BZh` + digit) is unpacked like gzip in both engines.
- Not changed: #28 (disguised .jpg phar), left to Dagdu.
- Test edits disclosed: my own new test's "flat patterns not asked inside"
  assertion was reversed to match #26; two `??`-on-null test bugs fixed.

Verified by me (testlinux, PHP 8.2, Python 3.6.8, under lock, cleaned up):
- test_serv226_phar_scanned: 114 PASS, 0 FAIL, with real composer, wp-cli,
  phpunit and /usr/bin/phar.phar silent in scan and monitor.
- 100 MB bombs (gzip entry, bz2 entry, whole gzip, whole bz2): about 20-24 MB
  held (PHP), 40-42 MB (Python). The scan with a 400 MB bz2 bomb grew by
  23 MB; monitor peak 42 MB RSS.
- RLIMIT_DATA cap applied; a 1.5 GB allocation raised MemoryError.
- bug98, serv219, serv200, serv88, serv73, hosting silence: 0 FAIL.
- JetBackup: the JetApps CentOS 8 `stable` and `base` repo file lists
  (157,292 files) contain no file with "phar" in its name, so there is no
  JetBackup phar to test against. Nothing was installed.

Not done: PHP 7.4 run, Docker tiers, Elementor+Pro and plugin gates (W2).

Shakaal, look hardest at: whether 2048 MB is too low for a normal prod
scan (the CLI ran at -1 until now; the fatal handler records any stop), and
whether the tmpfile used for bz2 is acceptable on prod `/tmp`.

## Hand-off 3 (Wasooli, 2026-12-30): Shakaal #29

The bz2 tmpfile copy is now bzopen()ed while empty, its name unlinked, then
written: after a kill -9 nothing is left in the temp dir. Input over 20 MB is
"too large" before any copy is made. On Windows (dev only) an open file cannot
be unlinked; the copy is removed on close there. Test (Linux): a child is
killed with -9 while its fd shows the copy "(deleted)"; the temp dir is empty.
testlinux: 118 PASS, 0 FAIL; the 87f003bf reader fails 3 (copy left behind).
