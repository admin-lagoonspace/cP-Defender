# Stop reinfection automatically

**Asked for:** "we need to make serverscrub up to date with these finding and release a version and deploy it on the server and start scanning and monitoring" and "we cannot do firefighting everyday"
**Status:** ready-for-shakaal (P1 built as SERV-46 on `feat/serv-46-auto-prevent`; P2 not started)
**Size:** Y (new features: automatic WordPress core restore, wp-config repair, permission repair, a daily report email, web-log driven containment and server-level PHP hardening. P1 and P2 are each a Y if released separately. If both land in one weekly batch, bump Y once.)
**Tracking:** Multica SERV-45 (parent), SERV-46 (P1), SERV-47 (P2)
**Branch:** `spec/serv-45-auto-prevent` (this spec). Build branches: see Sequencing.

## What the user is actually trying to achieve

A December 2026 compromise of a production cPanel server was cleaned by
hand. The attacker came back the next day through files the cleanup had
missed, and the clean-up had to be repeated by hand. The user wants this to
stop being a human job. When this attacker (or the same toolkit) writes to an
account, ServerScrub should contain it within seconds. It should repair what
the attacker changed in WordPress, and it should cut off the address that
drove the shell. Each morning the operator gets one email listing what was
done, and can undo any of it.

Two things are as important as the containment itself:

1. **It must not break customer sites.** Most WordPress sites on the server
   run Elementor. An auto-acting rule that removes an Elementor, WooCommerce
   or backup-plugin file takes a paying customer's site down with nobody
   watching. That is worse than the attack. Every automatic action in this
   spec is reversible, and the plugin gate (R6) blocks the release.
2. **It must not claim protection it does not give.** If the monitor is not
   watching an account (watch cap reached), or there is no firewall to block
   with, or the core checksums could not be fetched, the report says so. It
   does not show a green tick.

## What exists today

Read on `origin/main` at v4.39.2 (`9a8c11b`), plus the two open branches
this builds on.

**Real-time monitor** (`backend/daemon/monitor.py`)
- inotify mask is `CREATE | MODIFY | MOVED_TO` (monitor.py:1715). There is no
  `ATTRIB`, so permission changes are invisible today.
- Directories whose names start with `.` are not watched (monitor.py:1724).
  Hidden *files* inside watched directories are seen.
- The watch count is capped by `rt_max_watches`, default 20,000 directories
  (monitor.py:162). With about 174 WordPress installs, coverage on production
  is very likely capped. The cap state is recorded
  (`record_watch_state`, monitor.py:1633) but is not shown in any report.
- Detection is `scan()` (monitor.py:1150): heuristics, then learned
  fingerprints, then flat patterns. Containment is `apply_policy()`
  (monitor.py:1282). It calls `serverscrub.php apply-policy <id>`, so the
  monitor and the scanner use one policy (`Scanner::applyThreatPolicy`).
- `.htaccess` is never moved, by design (monitor.py:1374, `HtaccessGuard.php`).
  The reason is sound: removing a site's `.htaccess` breaks the site.
- `SENTINELS` (monitor.py:870) report mu-plugins, drop-ins, `wp-config.php`
  and theme `functions.php` changes. They are report-only by design.
- Default settings: `auto_quarantine = '0'` and `policy_high_action =
  'delete'` (Database.php:373, :378). With these defaults nothing is contained
  automatically. If auto-quarantine is switched on, critical and high
  findings are **deleted**, not quarantined.

**Scanner** (`backend/lib/Scanner.php`)
- When ClamAV is present, `runClamScan()` (Scanner.php:2154) sends files to
  clamscan only. The pattern engine (`runPatternScan`, :2287: heuristics,
  learned fingerprints, flat patterns) runs only when ClamAV is absent.
- SERV-39 (`fix/random-dir-shell-kit`, 078afd1) added `Scanner::kitCheck()`
  in the ClamAV walk. It runs the kit rules and the learned **exact** sha256
  match on PHP files, `php.ini` and `.htaccess`. It deliberately does not run
  the other heuristics there. This spec extends `kitCheck()` (R1.9) rather
  than adding a second ClamAV-side pass.
- SERV-39 also put all heuristic findings under the mass-detection bound
  (`MassDetection.php`). Past 499 matches of one rule in one job, findings are
  flagged and not removed. The lock `.htaccess` in this incident had more than
  1,500 copies.

**Fingerprints.** `backend/data/learned-seed.json` carries `exact` sha256
rows. SERV-39 adds 736 kit hashes there, under the `from` value
`web-shell-kit-2026-12`, after screening them (SERV-39 R1.3). The same
mechanism is used here (R1.1).

**Lock `.htaccess`.** SERV-39 `Heuristics::kitHtaccess()` returns
`lock_htaccess` only when there is a FilesMatch deny listing both `php` and
`suspected` **and** a FilesMatch that allows only `^(index.php)$`. The
December 10 variant is described as deny on `php|suspected|php7|php8`, then
an allow of `.*`, a rewrite and `Options -Indexes`. It probably has no
index-only allow, in which case `kitHtaccess()` does not match it.

**WordPress installs.** `CMSGuard::scanInstalls()` discovers installs into
`cms_installs` (column `cms_type`) daily at 04:00 (scheduler.php:312). It
records the version. Nothing in the product verifies core checksums. A
search of `backend/` for `checksum`, `verify-checksums` and
`api.wordpress.org` finds only package-manager checks in `RootkitEngine.php`.

**wp-config.php.** Only the sentinel report (monitor.py:882). Nothing reads
what follows `require_once ABSPATH . 'wp-settings.php'`.

**Web logs and blocking.**
- `HttpFlood.php` already reads `/usr/local/apache/domlogs` and
  `/var/log/nginx/domains`, with bounds (25 logs, 4,000 lines, 4 MB each).
  It runs from the scheduler (scheduler.php:607).
- `HttpFlood::neverBlock()` (HttpFlood.php:144) combines the Brute Force allow
  list (`bf_whitelist`), the server's own addresses and the addresses that
  used the panel in the last 24 hours.
- `Firewall::blockIP($ip, $reason, $permanent, $ttl)` (Firewall.php:59)
  refuses shared proxies and verified crawlers for every caller, and supports
  temporary blocks.
- No code reads POST requests that return 200 to PHP files.

**PHP hardening.** `PHPHardening.php` manages php.ini directives per account.
Nothing writes an Apache include. The docker image ships `apachectl-stub.sh`
and `csf-stub.sh`.

**Email.** `email_alerts` (default `'1'`) and `alert_email` settings exist
(Database.php:365) and the panel has an "Email Alerts" switch
(frontend/js/app.js:4657). **No code in `backend/` sends email.** There is no
`mail()`, no sendmail call and no mailer class. The switch claims a feature
the product does not have. See Out of scope.

**Elementor gate.** SERV-44's spec (`spec/plugin-fp-elementor-gate`,
`docs/specs/2026-12-05-popular-plugin-false-positives-and-elementor-gate.md`,
R7-R13) defines a plugin corpus manifest (`tests/gate/plugin-gate.tsv`) and
a preflight gate. It is not built yet (SERV-44 status: todo).

## Sequencing

- SERV-39 has passed. SERV-43 (`fix/self-healing-dropper-fp`, ec928db) is in
  test round 5. Both touch `monitor.py`, `Heuristics.php` and
  `LearnedSignatures.php`.
- **P1 (SERV-46)** is built on a branch `feat/serv-45-p1-auto-prevent`, cut
  from SERV-43's branch once SERV-43 passes, with SERV-39 merged in. If
  SERV-43 has not passed when Wasooli starts, branch from SERV-39 and rebase
  onto SERV-43 when it passes. Wasooli must not copy SERV-43's changes by hand.
- **P2 (SERV-47)** is built on `feat/serv-45-p2-weblog-hardening` from the P1
  branch. P1 is releasable without P2.
- SERV-44 stays separate. R6 here and SERV-44 R7 share **one** manifest and
  one gate runner. Whichever lands first creates it, and the other adds rows.
  There must never be two gate implementations.

---

## Requirements: P1 (SERV-46): detection, auto-quarantine, core restore, wp-config, permissions, report

### R0. One switch, safe actions only

0.1 A new setting `auto_prevent` ("Stop reinfection automatically"),
default **on** for new installs **and** on upgrade (see Open question 1). It
appears in the panel next to Auto-Quarantine, with a one-line description of
what it does.

0.2 When `auto_prevent` is on, every **SERV-45 indicator** (R1) is contained
automatically, whatever `auto_quarantine` is set to. Findings that are not
SERV-45 indicators keep today's behaviour exactly.

0.3 Containment of a SERV-45 indicator is always **quarantine** (a move into
the existing quarantine store with a restore record), **never delete**,
whatever `policy_high_action` says. Repairs (R2, R3, R4) always take a backup
first, kept in the quarantine store and restorable through the existing
restore path (`QuarantineRestore`).

0.4 Backups and quarantined files from SERV-45 actions are kept at least
**30 days**, even if the general quarantine expiry is shorter.

0.5 When `auto_prevent` is off, SERV-45 indicators are still detected and
reported (findings plus the R5 email) and nothing is changed.

0.6 Every automatic action writes one row an operator can see in the panel:
what, where, which rule, and the action taken. An action that failed is
recorded as failed with the reason, and is never shown as done.

### R1. Detection: scan and live monitor

Each indicator below is detected by **both** the scanner (both the
pattern-engine path and the ClamAV path) **and** the real-time monitor. "Auto"
means contained under R0 when `auto_prevent` is on. "Report" means a finding
with no action.

| # | Indicator | Rule (observable) | Action |
|---|---|---|---|
| 1.1 | **December fingerprints** | sha256 equals one of the 142 hashes in the December 10 list, after the screen in 1.1a. Matches `.php`, `php.ini`, `.htaccess` and extensionless files. Shipped as `exact` rows in `learned-seed.json`, with `from` = `web-shell-kit-2026-12b` and a generic `example` ("a web shell or dropper removed from a production cPanel server, December 2026"). | Auto |
| 1.1a | Screen | Before shipping, drop any hash equal to the empty-file sha256, to any file in any WordPress core release from 6.0 to current (all locales are not required, en_US is), or to any file in the R6 corpus. List dropped hashes (hash only) and the reason in the PR. The 11 hashes already in the SERV-39 list are not duplicated. | n/a |
| 1.2 | **Web shells by content** | The ALFA shell family and the other entry shells. Wasooli writes a content rule (not a name rule) from the real samples and tests it on them outside the repo (Acceptance P1-14). Names such as `edit.php`, `my-sites.php`, `link-parse-opml.php` and `admin.php` are real WordPress core names and must **never** be a rule on their own. | Auto |
| 1.3 | **Fake plugin dropper** | A PHP file whose plugin header carries `Plugin URI` containing `github.com/m3fd/c332d`, or a file named `connects.php` with a `Plugin Name: WP Super Cache` header outside `wp-content/plugins/wp-super-cache/`. | Auto |
| 1.4 | **Hidden numeric mailer** | Basename matches `^\.[0-9]{10,20}\.php$` **and** the content references a request superglobal (`$_GET`, `$_POST`, `$_REQUEST`) and `mail(` or a socket/SMTP call. | Auto. Name match alone without the content: Report |
| 1.5 | **Hex dropper folder** | `index.php` (or any `.php`) directly in `wp-content/<d>/`, where `<d>` matches `^(?:br|x)[0-9a-f]{5,6}$`. | Auto |
| 1.5b | Bare hex folder | Same, with `<d>` matching `^[0-9a-f]{5,6}$` and no prefix. These collide with real words (`facade`, `decade`). | Report, unless another rule fires |
| 1.6 | **Random 7-char chain + 105-byte php.ini** | As SERV-39 R2. No change, but it must also count as a SERV-45 indicator for R0. | Auto |
| 1.7 | **Lock `.htaccess`, December variant** | A FilesMatch that denies an extension list containing `php` and `suspected` (with or without `php7`/`php8`), in any of the forms in which it was found. Wasooli builds the rule from the real copies (the 1,511-copy hash is most likely the lock file; confirm this). | See 1.7a |
| 1.7a | Lock `.htaccess` action | **Auto (quarantine)** only when every directive in the file belongs to the lock kit (the deny block, the allow, the kit's rewrite lines, `Options -Indexes`, comments and blank lines). If the file also has anything else, such as `# BEGIN WordPress`, cPanel Directory Privacy (`AuthType`), a security plugin's rules or a cache plugin's rules, the action is **Report** and the file stays in place. That keeps `HtaccessGuard`'s reason for leaving `.htaccess` alone. A `.htaccess` directly in a document root is always Report. | Auto / Report |
| 1.8 | **mu-plugin link injector** | A file in `wp-content/mu-plugins/` that matches 1.1, or whose content outputs links or remote content into page output (rule written from the real `pbn-oto.php`). The existing mu-plugin sentinel stays report-only for every other mu-plugin. | Auto |
| 1.9 | **ClamAV path** | Rules 1.1 to 1.8 run in the ClamAV walk too, by extending SERV-39's `kitCheck()`. They run on the same file list as clamscan, with no second filesystem walk. No other heuristic is switched on in the ClamAV path. ClamAV `.hdb`/`.hsb`/`.ndb` files are **not** generated (see Out of scope). | n/a |
| 1.10 | **Typosquat next to core** | A `.php` file in a WordPress document root (the directory holding `wp-load.php`) whose name starts with `wp-` and is not in that version's core checksum list (for example `wp-conffg.php`, `wper.php`). `wp-config.php` is excluded. | Auto when 1.1 or 1.2 also matches. Otherwise Report |

1.11 **Recurrence.** If any of these comes back at a path that has already
been contained, the existing recurrence event fires (monitor.py:1213) and the
item goes in the R5 report under "came back".

1.12 **Mass bound.** Matches under 1.1 (screened exact hash) and 1.7a
(whole-file lock `.htaccess`) are not subject to `MassDetection`'s bound. A
screened exact sha256 of an incident file cannot be a broad signature, and
the lock file arrives in its thousands by design. Every other SERV-45 rule
stays under the bound. Open question 3 records this decision.

1.13 **Monitor latency.** A matching file written into a watched directory is
quarantined within **10 seconds** of the write. A burst of 2,000 matching
files across 20 accounts is fully contained within **10 minutes**, with the
monitor staying inside its existing CPU, nice and files-per-second limits.
The current pattern of one PHP process per threat via `apply-policy`
(timeout 120 s) may not meet this. How to meet it is Wasooli's decision, as
long as it still uses one policy (no second copy of the policy in Python).

1.14 **Coverage honesty.** The R5 report and the panel state the monitor's
coverage: directories watched, whether the cap was reached and why, and how
many accounts have no watched directory at all. When capped, the line is
amber and says that files in unwatched directories are only found by the
daily scan.

### R2. Permission lock repair (555/444)

2.1 The monitor adds `ATTRIB` to its inotify mask. It detects directories set
to mode `0555` and files set to `0444` under a WordPress install inside an
account's home.

2.2 **We cannot know which process changed a mode.** inotify does not give a
process ID. The trigger is therefore one of the following, and never a single
chmod on its own:
- (a) a **burst**: at least 20 such changes in one account within 60
  seconds; or
- (b) the file or directory is also part of a SERV-45 finding or a core
  repair (R3), for example the 444 root `index.php` that was overwritten.

2.3 Repair sets directories to `0755` and files to `0644`, keeps the owner and
group, and records each change (old mode, new mode) so it can be reversed.
Before a quarantine or core restore, the parent directories are made writable
in the same way so the action can complete. The monitor runs as root, but the
account owner also has to be able to delete what is left.

2.4 These paths are **never** changed, whatever their mode: `wp-config.php`,
any `.htaccess`, `.user.ini`, `php.ini`, and anything outside a WordPress
install. These are commonly made read-only on purpose by security hardening.

2.5 The daily core check (R3) also resets core directories at `0555` and core
files at `0444` inside `wp-admin/`, `wp-includes/` and the core files in the
document root, recorded the same way.

2.6 A cap of **5,000 mode changes per account per day**. Past it, stop for
that account, report it, and raise one critical event.

### R3. WordPress core integrity, daily, with automatic restore

3.1 Once a day (default 04:30, after CMSGuard discovery), for every
WordPress install in `cms_installs`, verify the core files against
`https://api.wordpress.org/core/checksums/1.0/?version=<v>&locale=<l>`. The
version comes from `wp-includes/version.php` (`$wp_version`) and the locale
from `$wp_local_package`, with `en_US` when that is absent. WP-CLI is not
required and must not be assumed.

3.2 **In scope:** files in the checksum list (root core files, `wp-admin/**`,
`wp-includes/**`) and extra `.php` files inside `wp-admin/` and
`wp-includes/`. **Never touched:** `wp-content/**` (content, plugins, themes,
uploads), `wp-config.php`, and any file in the document root that is not in
the checksum list (that is 1.10's job).

3.3 **Modified core file:** take a backup (R0.3), then replace the file with
the same path from the official zip for the **same version and locale**
(`downloads.wordpress.org`, verified over TLS). The written bytes must hash to
the API's checksum for that path. If they do not, write nothing and report.
Owner and group are preserved, and mode is 0644 (R2).

3.4 **Missing core file:** report only. Do not recreate it. A missing file is
more often an interrupted update than an attack.

3.5 **Extra `.php` in `wp-admin/` or `wp-includes/`:** quarantine (R0.3).
**Extra non-PHP files are report only.** cPanel Directory Privacy writes
`wp-admin/.htaccess`, and that must survive. Lock `.htaccess` copies are
handled by 1.7.

3.6 **Do not restore during an update.** Skip an install, and report it as
"skipped: update in progress", when any of these is true:
`<docroot>/.maintenance` exists; `wp-includes/version.php` changed in the last
30 minutes; `wp-content/upgrade/` has an entry modified in the last 30
minutes.

3.7 **Too many differences means do not touch.** If more than **50** core
files differ in one install, restore nothing in that install. Raise a
critical event ("core differs in N files; not restored automatically, likely
a version or locale mismatch or an incomplete update") and list it in R5.

3.8 **Checksums or zip unavailable** (no network, API error, unknown version,
locale with no checksums): verify nothing and restore nothing for that
install. Report "not verified: <reason>". Do not fall back to `en_US`
checksums for a non-`en_US` install.

3.9 **Monitor trigger.** A write the monitor sees to an in-scope core path
queues that install for a targeted check of the changed files after a
**15-minute** quiet period (no further core writes in that install). The
check uses the same rules (3.3-3.8). This catches a reinfection the same
morning instead of the next day without racing a core update.

### R4. wp-config.php: code after wp-settings

4.1 Detect: in a WordPress install's `wp-config.php` (in the document root, or
one level above as WordPress allows), any PHP code after the line that
requires `wp-settings.php` (the standard `require_once ABSPATH .
'wp-settings.php';` and its common spacing and quoting variants). Comments,
whitespace and a closing `?>` do not count as code.

4.2 Repair (Auto under R0): take a backup, then remove everything after the
`wp-settings.php` require line except comments and whitespace. Check the
result with `php -l` using the account's PHP or the product's PHP. Write it
atomically (temp file plus rename in the same directory), keeping owner,
group and mode, including a deliberate 0400 or 0440.

4.3 Do not repair, and report instead, when: the require line is missing or
appears more than once; `php -l` fails on the result; or the file is a
symlink or is not owned by the account.

4.4 Triggered both by the daily R3 run and by the monitor's existing
`wp-config.php` sentinel. The monitor path applies within **60 seconds** of
the write (no quiet period: core updates do not touch `wp-config.php`).

4.5 Code before `wp-settings.php` is out of scope (a legitimate place for
`define()`s and host additions). It stays as today's sentinel and heuristics
handle it.

### R5. The morning report email

5.1 One email per day at **07:00** server local time (setting
`prevent_report_time`), summarising the previous 24 hours of SERV-45 activity:
- counts, then a table per class: files quarantined (path, rule), lock files
  removed, core files restored, extra core files quarantined, wp-config
  repairs, permission repairs (count per account plus a sample of 10 paths),
  items that came back (1.11), and in P2 IPs blocked and requests seen;
- **Left in place for review**: every Report-only item, and every action that
  was skipped or failed, with the reason;
- **Not protected**: monitor coverage (1.14), installs not verified (3.8),
  installs skipped (3.6, 3.7), and in P2 "no firewall";
- how to undo: where the panel's restore button is, in one sentence.

5.2 Sent **every day, including days with nothing to report** ("Nothing was
handled automatically in the last 24 hours. Coverage: ..."). A missing email
then means something is wrong, rather than meaning all is well.

5.3 Recipient: `alert_email`. If that is empty, `CONTACTEMAIL` from
`/etc/wwwacct.conf`. If neither exists, record an event "morning report not
sent: no address configured" that the panel shows. Sent through the local
MTA (`/usr/sbin/sendmail -t`), plain text, with a subject that starts
`[ServerScrub]` and includes the hostname and the counts.

5.4 Setting `prevent_report` (default on), which is separate from
`email_alerts`. A send failure is logged and shown in the panel, and the
next day's email says that yesterday's failed.

5.5 The size is capped at **1 MB**. Beyond that, per-class tables are
truncated with "and N more, see the panel".

---

## Requirements: P2 (SERV-47): web-shell requests and PHP-exec hardening

### R6 is the release gate and applies to both P1 and P2. It is listed after P2.

### R8. Web-shell requests from the Apache logs

8.1 Every scheduler tick (at most every **15 minutes**), read the new lines
of each Apache domlog (`/usr/local/apache/domlogs/**`, including
`-ssl_log`). Byte logs and the `127.0.0.1` and cPanel logs are excluded, as
`HttpFlood` does. Read incrementally from a stored (inode, offset) per log,
and start again from 0 when the inode changes (rotation).

8.2 Candidate: method `POST`, status `200`, and a request path ending in
`.php` (query string ignored).

8.3 Map the vhost to its document root through
`/var/cpanel/userdata/<user>/<domain>` (`documentroot`), and the path to a
file under it. Resolve with `realpath`. A result outside that document root
(`..`, symlinks) is discarded.

8.4 Ignore the candidate when the file is a WordPress core file that passes
its checksum (R3 cache), or is under `wp-content/plugins/` or
`wp-content/themes/`. Plugin and theme files are covered by the scanner and
monitor, and POSTs to them are normal (`admin-ajax.php` is core in any case).

8.5 For everything else, run the scanner's per-file verdict on the file (or
look up the existing finding if it is already quarantined):
- **Malicious** (any finding with an auto action, or already quarantined as
  a SERV-45 indicator): quarantine it if it is still present (R0), and block
  the source IP (8.6).
- **Clean**: no action. If it is inside a WordPress install and outside the
  usual places (`wp-content/uploads`, a 1.5/1.5b folder, an extra file in
  `wp-includes`/`wp-admin`, a 1.10 name), list it in R5 as "suspicious POST
  target, clean by every rule". Non-WordPress sites (contact forms, custom
  apps) are never acted on because of a POST alone.

8.6 **Blocking:**
- temporary only, through `Firewall::blockIP(..., permanent: false, ttl)`,
  so the proxy and crawler refusals apply; default TTL **24 hours**
  (setting, 1 hour to 7 days); never permanent;
- never an address in the **Never block** list. This is a new panel setting
  ("Never block these IPs: your own, your office, monitoring"), stored in
  the existing `bf_whitelist` so one list governs Brute Force, HTTP Flood and
  this feature. Never this server's own addresses, and never addresses that
  used the panel in the last 24 hours. This is `HttpFlood::neverBlock()`,
  reused and not copied;
- private, loopback and reserved addresses are never blocked;
- at most **30 new blocks per hour** and **300 active SERV-45 blocks**. At
  either cap, stop blocking, keep quarantining, raise one critical event, and
  report it;
- no CSF (or no supported firewall): report "not blocked: no firewall" and
  never claim a block. A block that `blockIP` refused is reported with its
  reason (proxy, crawler, allow list).

8.7 Setting `webshell_block` with values on / report-only / off. Default:
**report-only on upgrade, on for new installs** (Open question 2). It is
independent of `auto_prevent`, which still governs the file quarantine in
8.5.

8.8 **Bounds:** at most **2 MB** read per log per tick and **64 MB** per tick
in total, at most **200** files given a verdict per tick, and the run is
stopped at **120 seconds**. Logs left over continue next tick from their
offset. A backlog older than 24 hours is skipped and the skip is reported.
On first run, the starting offset is the end of each log minus at most
2 MB.

### R9. PHP-execution hardening (server-level Apache include)

9.1 Setting `harden_php_exec`: default **on for new installs, off on
upgrade** (opt-in), as the user asked.

9.2 When on, ServerScrub writes **one** include file in the Apache
configuration directory that cPanel's EasyApache 4 preserves across rebuilds
(`/etc/apache2/conf.d/`). It denies execution (`Require all denied` on
`\.(?:php[0-9]?|phtml|phar)$`) in:
- (a) `wp-content/uploads/` and everything below it, for every WordPress
  install on the server;
- (b) a WordPress install's top-level non-WordPress directories
  (`images/`, `assets/` and so on) and `wp-content/<dir>/` other than
  `plugins`, `themes`, `mu-plugins`, `languages` and `upgrade`, **only when
  the directory holds no PHP file at generation time**. A directory that
  contains PHP today is left alone and listed in R5.

No per-site `.htaccess` is written or changed.

9.3 A per-site exclusion list (setting). An excluded install gets no rules.

9.4 Apply safely: write the file to a temporary name, run the config test
(`apachectl configtest` or `httpd -t`), and only on success move it into
place and gracefully restart. On failure, remove it, leave Apache as it was,
raise a critical event and report. Turning the setting off removes the file
and restarts gracefully.

9.5 Regenerate daily after CMSGuard discovery, and only restart when the
generated content changed.

9.6 If the web server is not Apache (LiteSpeed, nginx-only), do nothing and
report "PHP-exec hardening not applied: web server is <x>".

9.7 `serverscrub harden-php preview` prints the directories that would be
covered and those skipped (with reason), and writes nothing.

---

### R6. Release gate: popular plugins produce zero findings and zero actions

This applies to P1 and to P2, and it blocks the release.

6.1 The SERV-44 manifest (`tests/gate/plugin-gate.tsv`) holds Elementor (the
SERV-44 versions), WooCommerce, WPForms Lite, Jetpack, **UpdraftPlus,
WPvivid Backup and WP File Manager** (current version of each, pinned by
sha256). One runner serves both specs.

6.2 **Per-file:** every file in every corpus zip, placed at
`wp-content/plugins/<slug>/...`, produces zero findings from every SERV-45
rule, through both the scanner and the monitor verdicts.

6.3 **Actions, in docker** (`docker/compose.yml`), with `auto_prevent` on,
the monitor running, and P2 settings on when testing P2. Starting from a
fresh WordPress install:
- install, activate, update (old to new version) and deactivate each corpus
  plugin through WordPress's own upgrader (which writes
  `wp-content/upgrade/`);
- create an UpdraftPlus backup and a WPvivid backup, which write their own
  `.htaccess` and `index.php` in their backup folders;
- use WP File Manager to upload and edit a file;
- run a WordPress **core update** from one minor version to the next while
  the monitor is running, then run the R3 daily check;
- on P2, drive the plugin admin screens (which POST) so the domlog contains
  POST 200s, then run R8;
- with R9 on, load the front page and an Elementor-built page, and open the
  WooCommerce shop and checkout pages, the WPForms form submit and the admin
  dashboard.

Result: **zero** quarantines, restores, repairs, permission changes, blocks
and Apache denials. Every page above returns 200 with R9 on.

6.4 Elementor Pro is not redistributable. It is covered by the SERV-44 R13
read-only dry run on production, which is extended to the SERV-45 rules. The
result goes in Multica, not the repo.

6.5 Preflight runs 6.2 on every release. It fails closed if it cannot run,
as SERV-44 R11 does. 6.3 is run by Shakaal for this release and recorded.

---

## Explicitly out of scope

- Generating ClamAV `.hdb`/`.hsb`/`.ndb` files from the fingerprints. The
  ClamAV path is covered by extending `kitCheck()` (1.9). `.hdb` is MD5,
  while the list is sha256 with no file sizes. A second representation of
  the same list would drift.
- Running the other heuristics in the ClamAV walk (SERV-39 left this as its
  own decision; it still is).
- Fixing the "Email Alerts" switch, which sends nothing today. The R5 sender
  could be reused for it later. That needs its own spec, because turning on
  alerts that have never fired changes behaviour on every server.
- Restoring plugins or themes from wordpress.org, and anything in
  `wp-content/`.
- Deleting anything. Databases, mail and accounts are not touched.
- Joomla and Drupal core integrity.
- Rogue WordPress admin users and database injections (SERV-39 and earlier
  specs cover those detections. Nothing here removes users).
- The SERV-44 false positives from other rules.
- Finding the attacker's original entry point beyond the web-shell POSTs.
- Raising `rt_max_watches` automatically. Coverage is reported (1.14). The
  production value is a deployment decision (Open question 4).
- LiteSpeed and nginx versions of R9.

## Failure behaviour

- **PHP CLI missing for apply-policy:** the existing fallback applies
  (monitor.py:1360). For SERV-45 indicators under `auto_prevent` it
  quarantines, and it never deletes.
- **Quarantine move fails** (immutable attribute, disk full, path gone):
  recorded as failed, with the reason, in the panel and R5. No retry loop:
  one retry on the next event or scan.
- **Disk:** no restore, backup or quarantine is written when the filesystem
  holding the quarantine store has less than **2 GB** free. Report it.
- **wordpress.org unreachable, slow or returns HTML/garbage:** 3.8. A
  timeout of 20 seconds per request, and zips verified against the checksum
  API per file (3.3).
- **Unknown or pre-release WordPress versions** (`-beta`, `-RC`, `-alpha`):
  not verified, reported.
- **Multisite:** verified the same way (core is the same). Nothing
  network-specific.
- **WordPress in a subdirectory with a root `index.php` pointing into it:**
  that root file is not inside an install, so 3.2 does not touch it.
- **No CSF:** 8.6. **No domlogs readable:** R8 reports "web-shell request
  check unavailable: no readable logs" and does nothing else.
- **Apache config test fails:** 9.4.
- **MTA missing or failing:** 5.4.
- **Monitor not running:** R5 says so at the top ("Live monitor was not
  running for N hours").
- **Settings unreadable or database locked:** take no automatic action and
  report it. Never act on a default that could not be confirmed against the
  operator's setting.

## Resource bounds

- **Monitor:** stays inside the existing `rt_max_files_per_sec` (25),
  `rt_nice`, `rt_max_file_size_mb` (16) and `rt_max_watches` limits. Hashing
  is one sha256 per file it already reads (no second read). `ATTRIB` events
  are counted only. A file is not opened because of an attribute event, apart
  from a `stat`. On a docker run of 20 accounts with a steady 50 writes/sec of
  non-matching files, the monitor's CPU rises by no more than **10%** over
  v4.39.2.
- **Scan (ClamAV path):** no second walk. Total scan wall time on the docker
  fixture set rises by no more than **15%**.
- **Core check (R3):** one install at a time at nice 19 and ionice idle.
  Files whose (size, mtime, ctime, inode) are unchanged since the last
  successful verify are not re-hashed (ctime cannot be set from user space).
  The run is stopped at **45 minutes** and resumes the next day from where it
  stopped. The first full run may take several days and reports progress.
- **Zip cache:** only versions currently installed. Cap **1 GB**, with least
  recently used versions evicted. Stored with the product's data, not under
  any account. If that filesystem has less than 5 GB free, do not download.
  Report it.
- **wordpress.org requests:** at most **1 per second**, and at most **200
  per day**. Checksums are cached per version and locale for 7 days.
- **Permission repair:** 2.6 (5,000 per account per day).
- **Domlog reading:** 8.8. **IP blocks:** 8.6.
- **Apache restarts (R9):** at most **one graceful restart per day**
  automatically, plus one each time the operator changes the setting.
- **Email:** one per day, 1 MB at most.

## Acceptance criteria

Shakaal verifies all of these in `docker/compose.yml`. Results that depend
on real samples are run outside the repo (P1-14).

**P1**
1. **Each indicator, both engines, both scan paths.** For every row 1.1 to
   1.10, a synthetic fixture is detected by the monitor, by the pattern-engine
   scan, and by the ClamAV-path scan (docker's stub clamscan). The
   finding name identifies the rule. For 1.1 the test uses a fixture whose
   sha256 is added to a test seed. No live shell code is committed.
2. **Hash list.** The seed contains every December hash that survived the
   screen. The PR lists each dropped hash and the reason. A test asserts that
   no seed hash equals the empty-file hash or any file in the screened
   WordPress releases.
3. **Auto-quarantine within 10 s.** With `auto_prevent` on and
   `auto_quarantine` **off** and `policy_high_action` = `delete`, writing each
   Auto fixture into a watched directory produces a quarantined file (not a
   deleted one) within 10 seconds. The restore button restores it with the
   original bytes, owner and mode.
4. **Report rows stay.** Each Report-only case (1.4 name only, 1.5b, 1.7a
   mixed file, 1.7a in a document root, 1.10 without content) leaves the
   file in place, with a finding.
5. **Lock `.htaccess`.** A pure lock file in `wp-content/`, `images/` and
   three `wp-includes` subfolders is quarantined. A lock block added to a
   `.htaccess` that also holds `# BEGIN WordPress` stays in place, flagged.
   `wp-admin/.htaccess` with `AuthType Basic` is untouched by everything.
6. **Burst.** 2,000 copies of a 1.1 fixture plus 1,600 lock files over 20
   accounts are all quarantined within 10 minutes. None is held by the mass
   bound. A 600-file burst of a 1.5 shape rule **is** held from the 500th, as
   SERV-39 decided.
7. **Recurrence.** Re-creating a contained path produces the recurrence
   event and a "came back" line in R5.
8. **Switch off.** With `auto_prevent` off, cases 3 to 6 produce findings and
   no change on disk.
9. **Permissions.** A script running as the account user doing `chmod 555`
   on 30 directories and `chmod 444` on 30 files inside a WordPress install
   within 60 s: all are restored to 755/644 and recorded. A single
   `chmod 444 wp-config.php`, `chmod 444 .htaccess` or a single
   `chmod 555 wp-content/uploads/x` is left alone. A 444 overwritten core
   `index.php` is restored to the correct content and to 0644.
10. **Core restore.** On WordPress (current version and one older, plus one
    non-`en_US` locale): modify `wp-includes/blocks/index.php` and the root
    `index.php` and chmod them 444; add `wp-includes/x.php`. After the daily
    run, both files match the checksums, `x.php` is quarantined, backups are
    restorable, and nothing under `wp-content/` or `wp-config.php` changed
    (directory sha256 before and after).
11. **Core safety.** (a) `.maintenance` present: skipped, reported. (b) 60
    files differ: nothing restored, critical event. (c) Network off: "not
    verified", nothing changed. (d) A real core update run while the monitor
    is on: zero restores. (e) A locale with no checksums: "not verified".
12. **wp-config.** Five copies of a `?bak=` uploader stub appended after the
    `wp-settings.php` require: stripped within 60 s of the write, `php -l`
    passes, the site loads, the backup is restorable, and a 0400 mode is
    kept. A file with the require line twice, or where stripping would fail
    `php -l`, is left in place and reported. A file whose only content
    after the line is a comment and `?>` is untouched.
13. **Morning report.** With docker's MTA capture: one email at the set time
    containing each class from the runs above, the "left in place" and "not
    protected" sections, and coverage. On a day with nothing: the "nothing
    handled" email. With no address configured: the panel event. A forced
    send failure appears in the next email.
14. **Real samples (outside the repo).** Shakaal runs the candidate's scanner
    and monitor verdicts, read-only, over the evidence copies on production
    (piped over SSH stdin, no file written on the server). Every December
    file class is detected. The counts go in Multica SERV-46. No path,
    account or hostname goes in the repo.
15. **Gate.** R6 passes (6.2 in preflight, 6.3 run and recorded).
16. **Resource bounds.** The figures for the monitor CPU, scan time and core
    run time against v4.39.2 are recorded in the PR.
17. **Upgrade.** v4.39.2 installed, then the candidate: `auto_prevent` is on,
    `harden_php_exec` is off, existing findings and settings are unchanged,
    and the monitor restarts with the `ATTRIB` mask.
18. **Privacy.** The diff, fixtures, CHANGELOG and commit messages contain no
    customer, account, domain, host or IP, and no local path.

**P2**
19. **Shell POST.** A seeded domlog with a POST 200 to a 1.2 fixture outside
    core: the file is quarantined and the source IP is blocked in the CSF stub
    with a 24-hour TTL, within one scheduler tick.
20. **No action on normal POSTs.** POST 200s to `wp-admin/admin-ajax.php`,
    `wp-login.php`, a plugin file, and a clean `contact.php` on a
    non-WordPress docroot: no quarantine and no block.
21. **Never block.** The same shell POST from an IP in "Never block", from
    the server's own IP, from an IP that used the panel, from a private
    address and from a Cloudflare range: no block, and the report states the
    reason for each.
22. **Caps.** 40 shell-POST sources in one hour: 30 blocked, then a critical
    event, and the remaining 10 are reported and not blocked. Files are still
    quarantined.
23. **Path escape.** Requests using `..` and a symlink pointing out of the
    document root are discarded.
24. **Logs.** Rotation (inode change) is handled, a 10 MB log is read in
    2 MB slices across ticks, and the 120-second stop is honoured.
25. **No CSF.** "Not blocked: no firewall" appears, and no block is claimed
    anywhere.
26. **Hardening.** With R9 on: a PHP file in `wp-content/uploads/` returns
    403, a PHP file in an `images/` directory with no PHP returns 403, an
    existing `images/legacy.php` directory is skipped and listed, the gate
    pages (6.3) return 200, and the preview command matches the generated
    file. Forcing the config test to fail leaves Apache unchanged and raises
    an event. Switching it off removes the file.
27. **Report-only default on upgrade:** v4.39.2 upgraded to the candidate
    has `webshell_block` at report-only. Case 19 then quarantines the file
    and reports "would have blocked".

## Release and deployment notes (for Gabbar; nothing here goes in the repo)

- Bump Y once per release that carries P1 or P2. CHANGELOG `### Added` for
  each feature, with no customer detail.
- On production after deploy: confirm `auto_prevent` is on; enter the
  operator's own IPs in **Never block** before enabling `webshell_block`;
  set `alert_email`; confirm the monitor is running and read its coverage
  line; start one full scan (`scan_schedule` stays daily); and check the
  first morning email arrives. Report each in Multica SERV-45.

## Open questions

These are the defaults taken without asking the user. Each is a safe default
and does not block Wasooli, but the user should confirm it.

1. **`auto_prevent` on at upgrade.** The user asked for no operator
   involvement, and every action is reversible, so it is on for upgrades as
   well as new installs. Other customers' servers get it on too. The
   alternative (opt-in on upgrade, like R9) would leave production
   unprotected until someone turns it on.
2. **IP blocking is report-only on upgrade.** A wrong block cuts off a real
   visitor or the operator. Production is switched to on during deployment,
   after the Never-block list is filled in. New installs default to on.
3. **Mass-bound exemption (1.12)** for screened exact hashes and the
   whole-file lock `.htaccess` only. Without it, the 1,500-copy lock
   reinfection would be only one-third contained.
4. **Production monitor coverage.** At the default 20,000 watched
   directories, coverage on production is very likely capped. Raising
   `rt_max_watches` costs kernel memory (about 1 KB per watch). The figure is
   for the user to choose during deployment. 1.14 makes the gap visible
   either way.
5. **Interpretation of "folders without a WP install"** (R9b): read as
   non-WordPress directories *inside* a WordPress site that hold no PHP
   today. It is not read as whole non-WordPress sites, which would break
   every non-WordPress PHP site on the server.
6. **Hex-folder pattern (1.5).** Read as `br` or `x` followed by 5-6 hex
   characters, from the description. Wasooli confirms this against the real
   folder names (read-only) and adjusts it if they differ.
7. **Morning email every day**, even when empty (5.2).

## Wasooli: P1 build notes (SERV-46, 2026-12-10)

Branch `feat/serv-46-auto-prevent` = this spec + `fix/random-dir-shell-kit`
(SERV-39) + `fix/self-healing-dropper-fp` (SERV-43, as of ec928db). Built:
R0, R1 (all nine rules, 126 fingerprints), R2, R3, R4, R5, R6 (gate in
preflight), 1.14 coverage; plus the coordinator's watch-coverage addendum
(auto-sized cap, 2,000,000 bound, high-risk folders first, new folders past
the soft cap, coverage % in panel and report). Open questions 1 and 3 taken
as written; 2 (IP blocking) is P2 and not built.

**Screening (1.1a).** 142 in, 126 added as `web-shell-kit-2026-12b`, 16
dropped because they are already in the SERV-39 list (the spec said 11; it
is 16). None matched the empty file, any of 19,662 distinct core files from
every WordPress release 6.0-7.2, or 31,753 gate corpus files. The dropped
hashes are listed in the PR description, hash only.

**Interpretations to confirm.**
- `auto_prevent` off: indicators are recorded as `report` rows and then go
  through the ordinary pre-SERV-45 policy (`auto_quarantine` and
  `policy_high_action` decide), rather than "change nothing at all".
- `rt_watch_autosize` (default on) may raise the cap above `rt_max_watches`;
  set it to 0 to make the operator's number the cap again.
- Open question 6 (hex folders): confirmed from the IR log, not from the
  live server: `br`/`x` + 5-6 hex under wp-content and wp-includes act;
  bare 5-6 hex with a digit is report-only.

**Not done / not verified.**
- Real-sample check (P1-14): there are no December samples on this
  machine and the live server is off-limits, so the ALFA, file-manager
  and mu-plugins rules are written from descriptions and inert fixtures.
  The 1,511-copy hash could not be confirmed to be the lock file.
- Elementor Pro: not on wordpress.org; `tests/gate/README.md` gives the
  read-only command for the operator.
- WordPress install/update through the monitor in docker (6.3) was not
  run end to end; the gate covers the files, the policy tests cover the
  actions.
- Polling mode has no ATTRIB, so permission repair needs inotify.
- The scheduler's 15-minute granularity delays queued core checks when the
  monitor is not running.
- `kit_upload_stub` and `fake_well_known` are not indicators (spec lists
  neither).

**Tests changed that existed before.** `tests/test_monitor_resources.py`:
the clamp assertion was `<= 500000`; the bound is now 2,000,000 by request,
so it says `<= 2000000`. `tests/test_kit_scan.php`: now sets
`auto_prevent=0`, because it pins SERV-39's policy and SERV-45 deliberately
quarantines a kit-hash copy named `.htaccess` (asserted in
`test_prevent_policy.php`, `hash_ht`). `tests/test_kit_rules.php`: the
seed ceiling was 1,000 rows and the 126 new fingerprints make 1,023; it is
now 1,200, with a comment. `tests/account_writes_declared.txt`: the new
file-changing functions (core restore, backup, undo, permission repair,
wp-config lint) are declared. Shakaal should judge whether those four are
legitimate changes or weakening.

**Found, not fixed (out of scope).** In the monitor's set-up walk the
anomaly cut can land on an account directory that is not under `/home/<x>`
(so `_HOME_DIR` does not protect it) and then drops the high-risk watches
already placed below it. Production accounts are all `/home/<x>`, so this
does not bite there; the 600k docker run uses `/home` and passes.

## Wasooli: round 2 (2026-12-11)

Prod dry-run FP (1,392 official-file hits) and Shakaal's findings
(`docs/findings/2026-12-11-serv-46-p1.md`) fixed together:
`OfficialChecksums` (wordpress.org plugin and core checksums, cached,
fingerprints still apply, offline = no suppression; monitor reads the cache
only), the eight rules narrowed and held at zero by the gate on 50 pinned
releases, the monitor's event queue / overflow rescan / IN_IGNORED release,
and the engine back to +2.3% over v4.39.2. The self_healing_dropper fix is a
path allowlist (backuply, gtranslate) beside the existing cache-plugin one:
a stopgap for SERV-43's flow rule, flagged for its owner.

## Wasooli: .htaccess handling (2026-12-11)

These are the coordinator's rules 1-4. They supersede R1.7a for site roots.

- **Rule 1.** A whole-file lock is quarantined in plugins, themes, wp-includes, wp-admin and site roots. A site-root lock was previously kept.
  - A lock without "suspected" is now found when php is spelt three or more ways. This applies only in those folders (`Heuristics::phpCodeDir`).
- **Rule 2.** A lock at a path a plugin ships is restored from the plugin's SVN tag (trunk is the fallback).
  - The copy is accepted only if its sha256 matches wordpress.org's list.
  - The lock is kept as a backup finding, Undo is supported, and the copy is cached by hash.
  - If no verified copy is available, the lock is quarantined.
- **Rule 3.** Negative fixtures are in `tests/fixtures/htaccess/`, with the matching assertions in `tests/test_htaccess_handling.php`.
- **Rule 4.** The monitor carries the same rule, checks a plugin's own .htaccess before the kit rules, and sends actions through the same PHP policy.
- **Test changed, disclosed:** `test_prevent_policy.php` asserted that a site-root lock stays. It now asserts that it is quarantined, per rule 1.
- **Not done:** a lock mixed with WordPress's block is still left in place and reported. Its lock lines are not stripped automatically.
