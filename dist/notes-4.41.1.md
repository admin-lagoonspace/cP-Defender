# ServerScrub 4.41.1

[4.41.1] - 2026-12-17

### Added

- **A release needs a green test gate for its own code.** 4.41.0 shipped
  with a major fault that the new tiered suites showed afterwards: the
  self-check after an update reported a healthy install as broken. No
  release was tied to a suite result. Every test now has a tier (critical,
  major, cosmetic; `tests/tiers/tiers.tsv`, an unclassified test fails the
  run). `bash tests/tiers/run.sh gate` runs critical and major on Linux and
  in Docker scenarios, and records its verdict for the commit it judged. The
  release script refuses to push unless that verdict is green for the code
  being released, allowing only the version bump since (in config.php and
  index.html only lines where the version changed), and the verdict must list
  every critical and major test as passed. The release commit is matched
  to the judged one by its files, not its history, because a release is a
  squashed commit on main; a file moved away counts as deleted there.
  An interrupted run gives no verdict and no stamp. Cosmetic results are
  reported and never block. See docs/testing/README.md.

- **Scanners are refused at the WAF, before WordPress runs.** A scan spread over
  51 addresses of one /24 made 75% of all traffic on a production server: each
  address stayed under every per-address limit, and every missing page booted
  WordPress in PHP. It was stopped by hand rules. Those are now part of the
  product (rules 30120-30135): more than 60 missing pages or scripts in 60
  seconds from one address refuses it for 10 minutes. Missing images,
  stylesheets, script files, fonts and media never count, so a page with dead
  thumbnails cannot refuse its visitor, and a search crawler's dead links do
  not count (its requests for .php files do; the crawler name is not verified,
  so it buys nothing more). A /24 counter can be switched on; it is off by
  default and then refuses only the addresses of that network that made
  missing-page requests themselves, never a fresh address behind the same CDN
  or NAT. The first cut counted every 404 and refused shoppers, Googlebot, a
  CDN /24 and the server's own address in testing; it was never released. The cut-off
  browser name `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
  used by secret-file hunters is refused, as are requests for `.env`, `.git/`,
  shell histories, `.npmrc`, cloud and SSH keys and site backups such as
  `www.zip` or `dump.sql`. They block in Watching only too, like the PEAR
  rules, and the 403 is the static error page, never PHP. The window starts at
  the first missing page and does not slide, so a search crawler following dead
  links at a steady rate is not refused. The limits and a never-refuse list (IP
  addresses and networks only; anything else is refused and named) are on the
  WAF page. Every address of this server (interfaces, cPanel's main and added
  IPs, NAT public addresses) is exempt, so wp-cron and loopback requests are
  never refused. Refusals and the triggers appear on
  the WAF events page. Tested with the real module in docker/waf-scanblock.sh,
  with Elementor and WooCommerce traffic through docker/waf-pear.sh from an
  address the rules judge. A server that still has the hand rules (ids
  39000-39011) can keep them while it updates: the ids do not collide.
  The update names such a file and the command to retire it; it does not
  move it.

### Fixed

- **The self-check after an update reported a healthy install as broken.** On
  4.41.0 it said PASS 40 FAIL 8 on a cPanel server: all seven tables
  "missing" and the sign-in check failed with php-cgi's usage text. The
  tables were there and the panel answered. In the update's environment
  `php` was php-cgi, which cannot run the checks. The self-check now uses a
  PHP that says it is the command-line one, as the installer does, and if
  there is none it says that, once, instead of listing missing tables.
- **A PHP file written by the PEAR installer attack is caught when it appears.**
  On 3 December an attacker sent PHP's PEAR installer a request that wrote a
  web shell to a path the attacker named. The real-time monitor now checks
  each new PHP file against the account's Apache logs. If a request that was
  not refused named PEAR's `config-create` and that file's path, up to 5
  seconds before the file appeared, the file is treated as critical. It is
  moved to quarantine with a copy kept. A refused request, another file, or a
  request from earlier does not count. Only the end of each log is read.
- **The update's folder copy and its rollback no longer depend on rsync.** The
  updater copied each folder with rsync, and a copy that failed went
  unnoticed; the rollback used rsync too. 4.41.0 stops before anything
  changes when rsync is missing, and that check stays. Behind it, folders are
  now copied with rsync where it is installed and `cp` where it is not, and a
  copy that fails stops the update, names the folder and rolls back.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
