# ServerScrub 4.38.0

[4.38.0] - 2026-12-03

_Work lands here through the week. Gabbar turns this into a dated heading on
Friday and bumps the version once for the whole batch. Do not add a version
heading or touch VERSION mid-week._

### Added

- **ServerScrub learns from malware it confirms.** Every critical finding is
  fingerprinted before it is removed, and the fingerprint is kept in
  `database/learned-signatures.json`, which the scanner and the real-time
  monitor both read. The next identical copy, or the same code re-dropped with
  fresh random names, is found without anyone writing a rule; so is a file that
  fetches code from a server a confirmed loader used. A learned match is
  reported as medium severity, so policy quarantines it with a copy kept and
  never deletes on a fingerprint alone. Marking a finding "not malware" forgets
  everything learned from it. `serverscrub learn <file...>` teaches it from
  samples an operator removed by hand; `serverscrub learned` lists what it knows.
- **Detection for a December 2026 server compromise.** Five rules, in the
  scanner and the real-time monitor: a shell that evals the compressed tail of
  its own file (dropped into 117 accounts at once), a loader that downloads and
  runs PHP from a remote server, an eval hidden behind an escaped close tag,
  goto-scrambled droppers, and xNcrypt-packed shells. Extensionless payloads in
  the random `wp-content/im<hex>/` and five-hex folders are now read.
- **The real-time monitor looks for a compromise no file scan can see**, once a
  minute: programs running from a deleted file in `/dev/shm`, `/tmp` or
  `~/.local`, a process hidden behind a bind mount over `/proc/<pid>`, hidden
  files in `/etc/cron.d`, crontabs that decode and run a payload, and systemd
  units that hide their own process. Each is raised as a critical event; with
  auto-quarantine on, a self-deleted program running from a temp folder is
  paused, not killed (`kill -CONT <pid>` resumes it).

### Fixed

- **serverscrub.com told customers to run an installer that 404s.** The
  install command on the home and install pages pointed at
  `/serverscrub/code/get.sh`, a path the plugin's own global Alias shadows on
  the CDN host. Every page now gives `https://serverscrub.com/releases/get.sh`
  (plus the wget form on the install page), and the site validator refuses
  the old path.
- **`deploy-site.sh` left `status.html` owned by root.** The ownership step
  named four pages by hand and missed the fifth. It now walks the deploy
  manifest itself, so every published file belongs to the account user.
- **A 403 or 404 under `/releases/`, `/serverscrub/` or `/.well-known/` was
  redirected.** Those paths are promised never to be, but Apache fetches the
  error page (`/404.shtml`) with an internal request whose address is not
  exempt, so the error left as a 301 to `www.serverscrub.com/404.shtml`. A
  reader saw a redirect where there was a missing file, and a site deploy with
  no manifest published would have rolled back a correct block. The redirects
  now fire only on the client's own request. The CORS header on `/releases/`
  also survives an error page, so `status.html` can read a 403 instead of
  reporting that it could not tell. The Apache test now runs with
  ErrorDocument set and with DNS off.
- **The site's copy overclaimed.** "Fifteen modules" sat over sixteen cards,
  the home page said "15+", "installed in about a minute" had nothing behind
  it, and the WAF copy said "see what was blocked" about a WAF that can run in
  DetectionOnly. The counts and the timing are gone, and the WAF copy now says
  what it matched and whether it is blocking or only detecting.
- **The release status page could give a verdict from no reading.** When the
  browser could not read the CDN at all, the verdict fell through to "the
  manifest is current but the archive is missing". It now says it could not
  tell, in the neutral colour, and the status page reads the CDN at the apex
  URL that servers use rather than a relative path that would resolve on www.
  One row, the CDN's extracted `latest/VERSION`, still said "not published"
  when it had not been read; it now says so only on a real 404.
- **The site deploy checked `/releases/` on HTTPS only.** Its post-write
  check read `https://serverscrub.com/releases/latest.json` and nothing else,
  so a rule block that redirected `/releases/` on plain HTTP was verified and
  left live, and the deploy exited 0. It now probes `/releases/latest.json`,
  `/.well-known/` and `/serverscrub/` on both schemes, on the apex and on www
  when the rules send traffic there, and rolls back if any of them is
  redirected. Its `.htaccess` backups also no longer overwrite each other
  when two changes land in the same second, and each new backup is always
  named above the newest, so pruning can never delete the one just written.
- **Preflight lost the mock-env suite's output on Windows.** It decoded the
  suite's UTF-8 box drawing as cp1252, the reader thread died, and the pass
  count and any failure details disappeared; once decoded, echoing the
  suite's check mark aborted preflight. Suite output is now read and printed
  as UTF-8.
- **A detection could take a site's `.htaccess` away.** The automatic policy
  treated it like any other file, so one matched line could delete it,
  quarantine it or make it unreadable, and with it the site's rewrites, PHP
  handler and access rules. Such a finding is now left in place, kept active
  and raised as a high-severity event once per path, signature and content.
  The exception is a whole-file hash match on unchanged bytes, which may be
  quarantined but is never deleted outright. Bulk quarantine and delete skip
  `.htaccess` and say so; acting on one file works as before.
- **Four update and CDN tests "flaked" depending on the shell.** They took
  the first `bash` on PATH, which from PowerShell is WSL's empty launcher, so
  every preflight started from PowerShell failed them and every one started
  from Git Bash passed. That looked like a crash in two runs of three. All the
  Python tests that run shell scripts now share one locator
  (`tests/_bash.py`) that skips the WSL stub and finds Git Bash.

### Changed

- **New website design and logo.** The marketing site is redesigned around
  an original SVG mark and wordmark (website only; the plugin keeps its
  logo), on one shared stylesheet with no inline styles, no third-party
  resources and system fonts. Icons are rendered from `mark.svg` by
  `scripts/render-site-icons.py`, and `favicon.ico`, `robots.txt` and
  `sitemap.xml` now publish to the docroot.
- **One canonical address: `https://www.serverscrub.com/`.** `deploy-site.sh`
  merges a marked block into the docroot `.htaccess` (prepended, cPanel's
  own rules left byte-for-byte, backup first, refuses malformed markers) that
  sends HTTP to HTTPS and the apex to www and sets HSTS for a year without
  `includeSubDomains`. `/releases/`, `/serverscrub/` and `/.well-known/` are
  never redirected on either scheme or host, because the panel's update check
  treats a 301 in front of `latest.json` as unreadable. The apex-to-www rule
  is only enabled when `https://www` answers with a valid certificate, and
  after writing the block the deploy checks `/releases/latest.json` live and
  restores the backup if it is redirected, fails, or anything loops or 5xxs.

### Known limitations in this release

- **The tested build was not byte-identical to this one.** Shakaal's retest
  ran on 4.37.12-labelled code; only the version bump differs.
- **Learned variants miss some re-drops.** A copy of a learned shell with one
  extra comment line, or with a printable-text tail such as base64, does not
  match the learned signature. The `shell_self_tail_decompress` heuristic
  still catches those copies.
- **Not tested:** upgrade from 4.37.12, the UI, the monitor as a live daemon,
  cPanel mode, real ModSecurity, Exim and ClamAV, and 132-account scale.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
