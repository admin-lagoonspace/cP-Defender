# ServerScrub 4.39.0

[4.39.0] - 2026-12-03

### Added

- **ServerScrub ships with fingerprints learned from a real incident.** 164
  fingerprints of the shells, loaders, droppers and spam tooling removed from a
  compromised production server in December 2026 are included in
  `backend/data/learned-seed.json` and read alongside each server's own learned
  file, so a server that never saw that attack still recognises it. Customer
  paths and account names are stripped. A "not malware" verdict on a server
  keeps the matching shipped fingerprint switched off there, even when a later
  release ships it again.
- **Injected gambling SEO is detected.** Static sites on a production server
  were overwritten wholesale with 300-600 KB Indonesian slot-gambling doorway
  pages, which no PHP rule could see. HTML pages are now read (page caches are
  not), and two rules flag a doorway page, whose title is a gambling term and
  which carries the spam's sign-up and login calls to action, or a page stuffed
  with three or more commercial gambling terms (gacor, maxwin, RTP slot...).
  Both only report: the page is recorded and an alert raised, and nothing is
  moved, because a news page about a gambling crackdown reads the same to a
  pattern; legitimate on-topic SEO, a page about Bandar Seri Begawan and
  booking "time slots" are left alone. A report-only match never ends the
  check: a doorway page with a backdoor, a known shell or a one-line command
  shell appended is still caught by the rule for that code and acted on, in
  the scheduled scan and in the real-time monitor. The monitor checks for
  doorway pages only; stuffed pages are found by the scan.
- **SEO cloaking is detected**: code that checks for Googlebot and serves
  content fetched from another server. It is medium, so it is quarantined with a
  copy; prerender services and a caching plugin's user-agent rules are not
  flagged.
- **One-line command shells are caught.** A request value passed straight to
  `system()`, `exec()`, `passthru()` and the like is critical. The 30-byte
  backdoor dropped into the server's default web root was too small to learn a
  fingerprint from and matched no existing rule.
- **Administrators made by a shell tool are reported as critical** in the
  WordPress database check: logins shaped `wp2_<hex>`, `w2s_<hex>` and
  `wp_admin_<hex>`, and email addresses at `wp2shell`, `local.host` and reserved
  domains such as `.invalid` and `.local`.
- **A new Google Search Console verification file raises an alert** in the
  real-time monitor. A spam campaign planted 68 of them to claim customer sites
  in Search Console; an owner verifying their own site will see the alert too.

### Known limitations in this release

- A legitimate news page about a gambling crackdown is still flagged. It is
  report-only, so the page stays where it is, but it appears as a finding.
- Not yet tested in cPanel mode, against a live monitor daemon, at
  132-account scale, through the UI, or with the WordPress administrator check
  against a real database.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
