# ServerScrub 4.40.0

[4.40.0] - 2026-12-11

### Added

- **Reinfection is now stopped automatically (SERV-45 phase 1).** The day
  after a December 2026 compromise was cleaned by hand, the attacker came
  back through files the clean-up had missed: an ALFA web shell under
  `.well-known`, a fake "WP Super Cache" plugin, hidden fifteen-digit PHP
  mailers in site roots, droppers in `br<hex>`/`x<hex>` folders under
  wp-content and wp-includes, a link injector in mu-plugins, typosquatted
  `wp-*.php` files beside wp-config, and 1,511 copies of a lock `.htaccess`
  that ServerScrub found nowhere because the SERV-39 rule also required an
  `index.php`-only allow. None of it was found, and nothing was contained
  until a human looked.
  - Six new rules (ALFA, unpacked file-manager shell, fake plugin dropper,
    hidden numeric mailer, hex dropper folder, mu-plugins link injector)
    and three report-only ones (numeric name alone, bare hex folder, root
    typosquat), in the scanner, the ClamAV walk and the live monitor alike.
    The lock `.htaccess` is found on its deny alone.
  - 126 more file fingerprints from the December 10 clean-up
    (`web-shell-kit-2026-12b`, hashes only; 16 of the 142 were already in
    the SERV-39 list). Each was screened against the empty file, every
    WordPress release from 6.0 to 7.2 and the plugin gate's corpus.
    Extensionless files are now read for the exact hash, up to 1 MiB.
  - **Stop reinfection automatically** (`auto_prevent`, on for new installs
    and on upgrade): these indicators are quarantined, never deleted, and
    kept at least 30 days. Exact fingerprints and whole-file lock
    `.htaccess` files are not held back by the 499-file mass-detection
    bound; a lock mixed with real rules is flagged and left. Every action is
    a row in Settings with an Undo button. With the setting off, findings
    are reported and the ordinary quarantine policy applies.
  - WordPress core integrity: core files are compared with wordpress.org's
    checksums after a write and daily; a modified core file is restored
    from the official zip (the old one backed up), extra PHP in core
    folders is quarantined, missing files are reported. Rate-limited and
    disk-bounded; an install mid-update is skipped.
  - `wp-config.php` repair: code appended after the `require_once` of
    wp-settings.php is cut, with a backup, only when the result passes
    `php -l`.
  - Permission locks: a burst of 20+ files or folders set to 0444/0555 in
    one account within a minute is put back to 0644/0755, capped at 5,000 a
    day per account; wp-config.php and .htaccess are never touched.
  - A morning email lists what was done, what was left in place, what came
    back, and what is not protected, and says so when a report failed.
  - The plugin gate: every SERV-45 rule runs over Elementor, WooCommerce,
    WPForms, Jetpack, UpdraftPlus, WPvivid, WP File Manager and WordPress
    core (27 pinned zips) and must find nothing. It is part of preflight and
    fails closed. Elementor Pro is not on wordpress.org; see
    `tests/gate/README.md`.

### Changed

- **A lock .htaccess is now handled on its own, and a legitimate one is never
  touched.** Production carried 13,185 lock files, 12,907 of them one
  237-byte file written on December 8-9 into plugin, theme and wp-includes
  folders. One of them was written over akismet 5.7.2's own .htaccess. Before
  this change, a lock in a site root was always left in place, and a lock
  that spelt php several ways without the word "suspected" was not found at
  all. Now:
  - A lock that is a whole file in any folder whose PHP the site runs is
    quarantined. That covers plugins, themes, wp-includes, wp-admin and site
    roots.
  - A lock written over a file a plugin ships is replaced with
    wordpress.org's file for the installed version. The file is accepted only
    if it matches the published sha256. The lock is kept as a backup and Undo
    puts it back. If no verified copy can be fetched, the lock is quarantined
    like any other.
  - A lock that shares its file with WordPress's block or a plugin's section
    is still left in place and reported.
  - A plugin's own .htaccess is never a finding, in the scanner or the live
    monitor.
  - A deny-all in an uploads, log, cache or backup folder is never a finding,
    and neither are Wordfence, AIOS, iThemes, LiteSpeed or W3TC rules. Each
    of these has a fixture in `tests/fixtures/htaccess/`.

- **The live monitor no longer removes official plugin files.** In docker,
  12 official zips were copied into 3 accounts. The monitor removed 8 files
  per copy: 5 deleted and 3 quarantined, from CF7, copy-delete-posts,
  kivicare, wp-travel-engine, AIOSEO, cookie-law-info and WooCommerce. It
  then fingerprinted them, and the next scan acted on every other copy.
  - **Cause:** the monitor only read the scanner's checksum cache, and it
    remembered a miss until restart. On production the monitor sees every
    plugin update before any scan does.
  - **Fetching:** the monitor now fetches a list it lacks. It shares the
    scanner's cache and its one-day `.miss` marker.
  - **Expiry:** an in-memory miss now lasts one minute. A plugin's version is
    re-read every 30 seconds, so an update is picked up.
  - **Policy check:** the PHP policy that receives the monitor's findings
    checks the file against wordpress.org's list itself. A matching file is
    neither acted on nor learned from, and the finding is withdrawn.
  - **Self-learned fingerprints** never fire on an official file. Shipped
    incident hashes still do.
- **Files written while the kernel event queue overflowed are now
  contained.** 148 files were missed in docker: 104 in `uploads/k` and 44 in
  `br<hex>` folders. The folders were created in the second of the overflow,
  so no watch existed and the rescan listed only watched folders. The rescan
  now watches any unwatched folder it finds and queues everything inside it.
- **The monitor's debounce now skips only unchanged bytes.** It used to skip
  any repeat event for the same path within the window. A file that `cp`
  had just created empty was scanned at 0 bytes, and the write that followed
  was skipped. That is the likely cause of the scan and the monitor
  disagreeing on one `.htaccess` fixture.

- **Checksum suppression now covers more of a busy server in its first scan.**
  The December 11 production rescan still reported 46 hits on files identical
  to wordpress.org's releases. These were in backup-backup, copy-delete-posts,
  backuply, google-sitemap-generator, kivicare-clinic-management-system,
  wp-travel-engine and cookie-law-info.
  - Each of those seven plugins is now in the plugin gate. On every one of
    them, every gated-rule match is suppressed by checksum.
  - A single run may now fetch 1,000 checksum lists instead of 300. The likely
    cause of the 46 hits is that 300 is fewer than the slug and version pairs
    on a server with 174 WordPress sites, but this has not been confirmed on
    the server.

- **Official wordpress.org files are no longer heuristic findings.** A
  read-only production dry run of this week's build found 1,392 high and
  critical hits on plugin files byte-identical to wordpress.org's releases
  (Elementor's ClassLoader.php, WooCommerce's wc-user-functions.php,
  Jetpack's SSO class, and more across 20 plugins): charmap_obfuscation 845,
  login_token_plant 203, auth_cookie_from_request 140, admin_creator 100,
  self_healing_dropper 47, self_deleting_script 40, session_cookie_harvest
  15, upload_backdoor_gifmask 2. With auto-quarantine on, each would have
  been a working plugin file moved out of a live site.
  - A file in `wp-content/plugins/<slug>/` whose sha256 matches
    wordpress.org's published checksums for the installed version, or a
    core file matching the core checksums, skips the heuristic rules.
    Fingerprints still apply. Lists are cached; offline, over budget (1,000
    lookups a day, 300 a scan) or for a premium plugin, nothing is
    suppressed. The live monitor reads the same cache and never fetches.
  - The eight rules were narrowed to what separates the attack from the
    plugin: one 2,000-character literal rather than 2,000 characters between
    any two quotes; a hard-coded login rather than a variable; a token that
    is never consumed; the cookie's value rather than its name; GIF bytes
    sent out rather than compared; core and bundled libraries (vendor/)
    excluded for the behaviour rules. The plugin gate now holds them at zero
    on 50 official releases (25 plugins, 5 themes, core) and fails closed.
  - The engine is faster than v4.39.2 on that corpus: literal gates in
    front of the costliest regexes, and the old charmap pattern, which
    scanned most large files to the end, is gone.

- **The live monitor no longer loses events behind a plugin update.** After
  seven plugin updates and a core update the monitor took 1,914 s to go
  idle, and a burst written during that backlog lost 1,031 of 3,600 files
  (then 223 of 600) without a warning, while the coverage line said 100%:
  it scanned each event before reading the next batch, the kernel queue
  overflowed, and the overflow was never read. Now the kernel queue is
  drained at least every half second into a deduplicated queue; files in a
  plugin or theme folder that is mid-update wait behind everything else;
  a kernel or queue overflow is logged, raised as an event, shown on the
  coverage line and followed by a rescan of every watched folder for files
  changed since the last clean read. A deleted folder's watch is released
  (IN_IGNORED), so the watch count and coverage no longer grow with every
  plugin update.

- **The live monitor watches the folders that matter first, and as many as
  the server allows.** Production has 639,742 folders under
  `/home/*/public_html`; the watch cap was 100,000 and could not be set
  above 500,000. The set-up walk took folders in directory order and
  stopped at the cap, so about 84% of folders were only seen by the
  900-second poll, and an account walked last could have no watch at all,
  its site root included. Now the cap is sized to the folder count plus 20%
  when the kernel's `max_user_watches` and memory allow it (about 1 KB a
  watch, at most 10% of RAM; `rt_watch_autosize=0` turns this off), the
  bound is 2,000,000, and when the cap still binds, every docroot, its
  top-level folders, wp-content, mu-plugins, uploads, plugins, themes,
  wp-includes and wp-admin are watched before anything else. A folder
  created while running is watched even at the soft cap. The panel and the
  morning report say what share of folders is watched and whether the
  high-risk set is complete.

### Fixed

- **The random-directory web-shell kit is now found.** In December 2026 a kit
  was dropped onto a production server and ServerScrub found none of it:
  about 11,600 files across 64+ accounts had to be removed by hand, over a
  day. Its most common file was a 105-byte `php.ini` (6,088 copies) that
  turns `exec` and `shell_exec` on and lifts `disable_functions` and
  `open_basedir`. The pattern engine never opened a `php.ini` or an
  `.htaccess`, so shipping its fingerprint alone would have matched nothing.
  The monitor never opened them either.

  Scans and the real-time monitor now read `php.ini` and `.htaccess` (up to
  1 MiB) for the kit's rules and the learned exact match. Nothing else is
  applied to those files, so admitting them adds no other findings. There
  are six new high-severity rules, on with no setting:
  `SG.WP.kit_php_ini`, `kit_htaccess`, `lock_htaccess`, `fake_well_known`,
  `random_dir_chain` (PHP two or three levels down a chain of random
  seven-character directories that also holds the kit's `php.ini` or
  `.htaccess`; scan only) and `kit_upload_stub`.

  `fake_well_known` is PHP under a directory named `well-known` without the
  dot, and only with the kit's marks beside it: its `php.ini` or `.htaccess`
  between that directory's parent and the file, two random seven-character
  directories below it, `acme-challenge` or `pki-validation` followed by
  single-letter directories, or a hash already known. It never fires under
  `wp-content/plugins`, `themes`, `mu-plugins`, `vendor` or `node_modules`.
  The first build fired on the name alone, and Elementor 4.4.2 ships eleven
  PHP files in `modules/agents/components/discovery/well-known/`. In testing,
  one scan with the default `policy_high_action=delete` deleted all eleven,
  with no quarantine copy. The real `.well-known` never matches. A
  `well-known` nested under it fires only with the same kit marks.

  A kit `php.ini` that is only the kit's lines is removed like any high
  finding. If the kit's lines were added to the customer's own `php.ini`, the
  file is flagged, alerted and left in place. `action_taken` says why:
  removing it would remove their settings too. Kit `.htaccess` files are left
  in place by HtaccessGuard, as every `.htaccess` is.

  The 733 kit files seen twice or more ship as learned fingerprints
  (`SG.Learned.exact.web-shell-kit-2026-12`). Three more were already in the
  seed. All of them were screened against 141,049 files from WordPress core
  (4.9 to latest), the 30 most-installed plugins, three themes, Laravel,
  Symfony, common Composer packages, Joomla 3/4/5 and Drupal 10/11, and none
  matched. A shipped fingerprint's explanation used to read "first seen at ?".
  It now says where the fingerprint came from.

- **With ClamAV installed, the pattern engine never ran.** `runClamScan()`
  handed every file to clamscan and returned. The heuristics and learned
  fingerprints ran only on servers *without* ClamAV. Any server with ClamAV
  would have missed the kit even with every rule above in place. The ClamAV
  walk now also runs the kit's rules and the learned exact match on PHP,
  `php.ini` and `.htaccess` files, in the same walk. The other heuristics and
  the flat patterns still do not run there, and that gap is reported
  separately rather than closed here.

- **A million empty directories no longer stall a scan.** The kit left one
  account with about 1,000,000 empty nested directories under a fake
  `well-known`. The walk bounds counted files, not directories. A quick scan
  therefore spent its whole hour on that account. A full or custom scan walked
  every directory, and the monitor's set-up walk spent its watch ceiling there
  and left later accounts unwatched. Every scan type and both walks now stop
  descending into a subtree once 10,000 directories have been walked in it
  with fewer than one file per 100. The cut lands on the junk tree's own
  root. It is never the scan's root, a home, `public_html`, a docroot or
  anything above one, `wp-content` or its `plugins`, `themes`, `uploads` and
  `mu-plugins`, or a directory with a non-empty file of its own. It is never
  a directory with a real subdirectory beside the junk either, so the junk
  inside `assets/{css,js,well-known}` is cut at `well-known` and `css/` and
  `js/` are scanned whatever order readdir returns. A subdirectory counts
  as junk only when its first 500 entries hold no non-empty file and there
  are at least 100 of them. An empty folder counts as real. Junk directly in a
  home, such as `~/well-known`, is cut. The home is not. Everything beside
  the cut and above it is still scanned. Earlier builds cut the highest
  sparse directory, which was `wp-content`, `~/sites` or `assets/` when the
  junk was walked first. Plugin shells, whole addon docroots and `css/` and
  `js/` went unscanned, and the finding called `wp-content` junk. One build
  never cut junk directly in a home, so 30,000 such directories took the
  monitor's whole watch cap.
  Recognised page caches (`wp-content/cache`, `litespeed`, `wpo-cache`,
  `et-cache` and `lscache`) are scanned but not counted, so a purged cache no
  longer makes its account incomplete. The cut is reported once per job as
  `SG.Anomaly.empty_dir_tree` (medium), and the job is `incomplete` with the
  account and path in the reason. The reason counts accounts, not cuts:
  three trees cut in one account used to read "3 of 1 home dir(s)
  incomplete". The monitor applies the same cut and gives
  back the watches the tree took. Full, custom and per-user scans are now
  bounded at 64 directory levels (quick keeps 25).

  A directory finding is report only on every path. The row offers no
  checkbox, View, Quarantine or Delete. Bulk actions, `contain-active` and
  `apply-policy` skip it, and `quarantine()`, `deleteThreat()`,
  `deleteInfected()` and `disableFile()` refuse any directory, whatever the
  finding is called. In the first build, Quarantine moved the whole tree into
  quarantine. Restore brought it back at mode 0600, which the web server
  cannot traverse, and the CLI restore reported it "not on disk".

- **The mass bound now covers heuristic findings.** The pattern scan applied
  the policy to a heuristic finding without its name or job. The
  per-signature bound on destructive action therefore never counted those
  findings. It does now, so 600 copies of the kit `php.ini` in one scan
  remove 499 and flag the rest, as the bound already did for every other
  signature.

- **The self-healing loader rule no longer takes Elementor, WooCommerce,
  Wordfence, UpdraftPlus, WPvivid, WP File Manager, Sucuri, NinjaFirewall or
  Really Simple Security files, and an upgrade forgets what it learned from
  them.** The `self_healing_dropper` rule was written for a malware framework
  that kept its code in the database and wrote it back to disk whenever it was
  deleted. The rule fired on any plugin file that read a setting, wrote a file,
  and decoded something or printed `<?php`, even when those three things had
  nothing to do with each other. Most large plugins do all three. On 16,120
  files from nine popular plugins it flagged 13 ordinary files as critical, in
  both the scanner and the real-time monitor: Elementor's
  `core/files/uploads-manager.php` (4.4.2, 3.25.11, 3.5.6) and
  `includes/template-library/sources/local.php` (those three and 2.9.14),
  WooCommerce's `includes/admin/class-wc-admin-settings.php` and
  `includes/emails/class-wc-email.php`, and Wordfence's `lib/wfConfig.php`,
  `lib/wfUtils.php`, `lib/wordfenceClass.php` and `waf/bootstrap.php`. Across
  73 popular plugins and themes it flagged 46 files in 19 of them, including
  UpdraftPlus, WPvivid, WP File Manager, Sucuri, NinjaFirewall and Really
  Simple Security. With auto-quarantine on, the default policy **deletes** a
  critical finding outright, and the monitor acts the moment a file is
  written: the next install or update of Elementor would have deleted
  `uploads-manager.php`, and Elementor stops working without it.

  The rule now fires only when the value read from the database is the value
  written to the file, and it was decoded on the way, or is PHP code, or is
  written to a `.php` file. It follows the value through variables,
  properties, function arguments and return values, `foreach`, `list()` and
  closures, across the whole file. Hundreds of lines of ordinary code between
  the steps, `;` inside a string or a comment, or non-ASCII variable names do
  not hide a real loader. The same reads count as a store when they come from
  `get_site_option()`, `get_theme_mod()`, network options and `$wpdb`, and
  writes through `fputs()` count as writes. A value passed through a hash or a
  numeric cast is inert. So is a value passed through a serialiser, unless
  the written data also runs code: `"<?php eval(" . var_export($v, true)`
  embeds the value, it does not neutralise it. Exactly one quoted shape is
  data: a whole `define('NAME', '" . $value . "');` line written into
  `wp-config.php`, which is how Really Simple Security stores its key. The
  same line written anywhere else, or with anything more in it, counts as
  payload, as does any other stored value spliced between quotes into
  generated code, whether it runs through `eval()`, a variable function,
  `call_user_func()`, backticks or `include`. Splitting the word across two
  strings, `\u{..}` escapes and comments do not hide it. One limit remains: a
  value that contains a quote can break out of that `define()` line, and
  statically that is Really Simple Security's code. A plugin that fills the
  `advanced-cache.php` template shipped in its own directory with
  `str_replace()` and writes it to `advanced-cache.php` is not a loader,
  unless a setting is decoded on the way. Hyper Cache does this. The same fill
  aimed at any other file, a template path with `..` in it, a search taken
  from a stored map, or a write through `fwrite()` is still caught. A plugin
  that reads a file from a path held in a setting and writes it back to the
  same path is editing that file, not writing the setting. WP Time Capsule
  rewrites a staging site's `index.php` this way. Splicing a stored value in
  or decoding the content on the way, or pointing the path somewhere else
  before the write, is still caught. A plugin that reads `wp-config.php`, splices
  a stored value in as code and writes it back is caught; that is how the
  October infection put itself back. A PHP 8
  attribute (`#[...]`) is no longer mistaken for a comment that hides the
  rest of the line. Every plugin file above is clean in both engines. Every
  loader sample is still caught in `db.php`, `object-cache.php`,
  `advanced-cache.php`, `mu-plugins`, plugins and themes, including 53 shapes
  written to get past earlier versions of this fix. The 22 plugin files,
  Hyper Cache's `plugin.php` and WP Time Capsule's `Pro/Staging/init.php` are
  committed as test fixtures, and a test fails if the scanner and the monitor
  disagree on any file.

  Fixing the rule was not enough on a server that had already run 4.39.2.
  Every critical finding is fingerprinted before the policy runs, even with
  auto-quarantine off. A test server that scanned those plugins once on 4.39.2
  held 14 fingerprints taken from them and kept flagging the same 7 files
  after the upgrade, as `SG.Learned.exact.SG.WP.self_healing_dropper`. The
  findings also stayed Active for the upgrade's containment sweep. The upgrade
  now runs `serverscrub learned withdraw self_healing_dropper` before that
  sweep. It does the work the first time a given list ships, and every later
  upgrade prints "Already done". The files are read and re-checked before the
  database write lock is taken, so a server with thousands of findings does
  not lock out the scanner during the upgrade.

  It acts only on files on the list: the 56 wordpress.org plugin files, by
  sha256, in `backend/data/withdrawn-false-positives.json`. It forgets what
  was learned from them and closes their findings as `not_malware`, with the
  reason recorded. Nothing else is forgotten, closed or tombstoned. It does
  not judge files by whether the corrected rule still flags them: a loader
  the rule misses must not be closed as `not_malware` by an upgrade. A
  listed file an operator taught by hand is never touched. `serverscrub
  learn` on a file whose fingerprints were already learned used to record
  nothing. Those fingerprints now become the operator's and point at the file
  they taught, so a shared fingerprint cannot keep a false positive learned.
  `--dry-run` reports what the real run will do.

### Known limitations

- While the monitor is working through a large plugin backlog, it can take
  up to about 34 seconds to act on a new indicator, instead of a few
  seconds.
- A deny-only `.htaccess` inside a plugin folder is quarantined as a lock
  file even when the plugin shipped it. It can be put back with Undo in
  Settings.
- The Elementor plugin gate covers Elementor but not yet Elementor Pro.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
