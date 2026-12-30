# ServerScrub 4.43.3

[4.43.3] - 2026-12-30

### Added
- **A read-only smoke check after every install (SERV-255).** After an install, the only check that production was healthy was someone clicking around. `scripts/prod-smoke.sh` now checks, in at most five minutes and without changing anything: the self-check, WAF refusals in the last 30 minutes (and which of them look like our own traffic), the Mail Shield inspector as the mail server's own user, sites, mail banners, the billing site, the licence check, load and the scheduler. A check that cannot run says UNKNOWN, never PASS.
- **Release tests on the test server (SERV-255).** A gate run on the test server could not release anything, because only stamps signed on this PC were accepted. Its stamps are now accepted when signed with that server's key, and are still refused for other code or a forged host.

### Changed
- **Installs and updates download from serverscrub.com only (SERV-250).**
  Servers used to fall back to a GitHub copy of each release, and the release
  host itself was filled by a scheduled job pulling from GitHub, which once
  stopped for three weeks without anyone noticing. Now the panel, `update.sh`,
  `upgrade.sh` and `get.sh` read serverscrub.com alone, and the release
  manifest names no other host: the per-build copy and the release notes sit
  under `serverscrub.com/releases/v<version>/`. Each release is pushed straight
  to the host and counts as published only once both download paths serve the
  build with its exact SHA-256. The old scheduled pull keeps working until the
  host is switched over. The release status page reads serverscrub.com only,
  and its GitHub row is gone, so the privacy page no longer lists GitHub.
- **Downloads move to www.serverscrub.com (SERV-250).** New installs and
  updates use https://www.serverscrub.com/releases. The bare
  serverscrub.com/releases keeps answering with no redirect, so servers
  installed earlier keep updating, and a release now fails if that address
  does not serve it. Release uploads accept only the release host's pinned
  SSH key and stop with a clear message if it changes.

### Fixed
- **The dashboard's Protection tile said "Could not check" on plain-Linux
  installs (SERV-261).** The standalone panel's helper passes only the modules
  it lists to the product, and `protection` was not on that list, so
  `protection/summary` was refused with a 404 that the page reads as "could
  not check". It is on the list now. A test compares the list with every
  module the router answers and every module the page asks for, so the next
  module added cannot be missed the same way; the existing check had missed
  this one because its pattern did not see a route guarded by a role check.
- **The daily WordPress core check stopped the scheduler for up to 45 minutes (SERV-260).** The core check, started in the background at 04:30, kept the scheduler's lock open for as long as it ran, so every run in that window skipped everything: due scans, blocks, signature updates. Background jobs no longer keep the scheduler's lock, and the scheduler runs normally while the core check works. The core check still runs one at a time. On Debian and Ubuntu, background jobs (scans, the core check, the real-time monitor, mail redelivery) were started with a stray argument and no output, because of a shell syntax only bash understands; they now start correctly there too. An automatic update started by the scheduler no longer keeps the scheduler's lock either.
- **Scheduled times ran in UTC, not the server's time (SERV-265).** Every time of day in the settings (scan, database sweep, rootkit check and the rest) was read in UTC: on a server in Toronto, a 05:00 scan ran at midnight. Times are now the server's own local time, the same all year, and the settings page shows the zone beside each time. On the day the clocks change, a time that is skipped runs at the first valid minute and a time that repeats runs once. **Check your scheduled times after updating:** saved times are not converted; they are now read as the server's local time, which is what they were meant to be. A time you moved to make up for the old behaviour should be moved back. If the server's zone cannot be read, times run in UTC and the settings page says so.
- **A web shell named `.phar` was never scanned or watched (SERV-226).**
  The scan and the live monitor opened a file as PHP only by its name, and
  `.phar` was not one of the names, so a shell saved as `x.phar` was never
  read while the same file as `x.php` was quarantined. A `.phar` is now read
  as PHP by both. A real phar archive is opened byte by byte, never run: its
  start-up code gets every rule, as a `.php` file does, and a match in the
  code packed inside it is reported and left for you to decide. Genuine tools
  such as composer.phar, wp-cli.phar and phpunit.phar stay silent. Archives
  over 2,000 files, 20 MB of code or 10 seconds are listed as not fully
  read, and one that will not open as an archive is checked as PHP text and
  says so. Packed content is unpacked a little at a time and stopped at the
  limit, whatever size the archive claims, so a small crafted file cannot
  exhaust the server's memory; gzip and bzip2 archives are both opened. The
  scan and the live monitor now also run under a memory ceiling (settings
  `scan_memory_mb`, default 2048, and `rt_memory_mb`, default 1024).
- **The WAF banner could stay wrong for an hour after a switch to Blocking (SERV-262).**
  On cPanel the switch restarts Apache, and the health check that followed
  sometimes ran before Apache was back. It stored "the self-test could not be
  sent" and the amber banner said so until the hourly check. The check now
  waits for Apache, at most 10 seconds. The WAF page also re-checks when the
  stored result is for a different mode than the one in force (for example
  after a change made outside the panel), or when an unanswered self-test is
  more than 30 seconds old, so a page reload shows the WAF as it is. A
  self-test that still gets no answer is reported as not known, never as a pass.
- **WAF Blocking mode no longer refuses these genuine requests (SERV-223,
  SERV-249, SERV-252, SERV-263, SERV-272).** On the first day of Blocking the OWASP
  rules refused a cache plugin clearing its own site's cache from the server
  itself (every 15 minutes), ServerScrub's own licence check, and real
  Contact Form 7 messages. A week of Watching mode had also shown Elementor's
  global classes save and WHMCS support tickets on the refusal list. Any
  server switched to Blocking would have refused the same. ServerScrub now
  ships a narrow exception for each one. Each names one method, one path, the
  OWASP rules that caused the refusal and, where it can, the one field. It
  never touches the final verdict rules. SQL injection, PHP code and
  `<script>` sent to those same paths are still refused, as is the cache
  request from any other address. The exceptions cover:
  - cache clearing (PURGE), only from the server's own addresses, which are
    looked up again on every install, update and mode change;
  - the licence check;
  - the Contact Form 7 submit endpoint;
  - Elementor's global classes;
  - the message field of WHMCS new-ticket and reply pages.
  - Laravel Livewire component updates, as Filament admin panels send them
    (SERV-272). On a live billing app, one person creating an invoice was
    refused 11 times in 11 minutes. Only the four rules that caused it stand
    aside, and only for Livewire's own requests. Anything in the address
    line is still checked by all of them.

  Earlier hand-written copies of these rules in cPanel's `modsec2.user.conf`
  are now reported as no longer needed: in the install and update output, and
  on the WAF card. The file itself is never changed. WPForms, Gravity Forms
  and Elementor Pro forms, the WHMCS knowledgebase and client-area pages, and
  ordinary admin-ajax requests were tested and passed without any exception.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
