# ServerScrub 4.42.2

[4.42.2] - 2026-12-21

### Fixed
- **Bot Shield no longer firewalls people on one log line.** Every hour it
  blocked any address with a single matching request, on every site and port,
  for 24 hours: signed-in editors, allow-listed addresses and administrators
  included. A replay of one day on a production server named 208 addresses.
  - It now has HTTP flood's safeguards: allow list, addresses that used the
    panel, this server's own addresses (unreadable means nothing is blocked)
    and editors signed in to the site.
  - It needs repeated evidence within a day before it blocks. A request logged
    by nginx and Apache counts once. Requests of any age used to count, and old
    lines were read again every hour.
  - The first block lasts 1 hour, a repeat within 30 days 24 hours. An address
    whose block had ended could never be blocked again; now it can.
  - Well-known SEO and search crawlers are no longer blocked on sight: 138 of
    the 208. The HTTP flood limits still apply to them.
  - Each block records the requests behind it, in the log, the event and the
    Firewall page.
  - The Bot Shield switch in Settings did nothing. It now stops the hourly run
    and "Analyze Logs", and the page says so.
  - The scheduler log said "0 blocked, 0 already known" every hour, whatever
    had been blocked.
- **The HTTP flood guard no longer firewalls somebody editing their own
  WordPress site.** On 21 December it blocked a customer after 628 requests in
  five minutes of ordinary editing: the volume limit was 600 and counted every
  thumbnail. Ordinary page assets and genuine signed-in editing no longer count
  towards the limit, and the default is 3000 (a stored 600, the old default,
  moves to 3000 once). Real floods are still blocked, signed in or not. The
  not-found rule and endpoint reports keep their limits.
- **The guard no longer blocks the server's own address,** which it did on 20
  and 21 December. It asked the `ip` command, which cron cannot find, and
  took no answer for no addresses. It now reads them from the system's files.
  If none can be read it blocks nothing and says so, and the firewall refuses
  the server's own address whichever detector asks.
- **One request is counted once.** A request passed from nginx to Apache is in
  both logs of the site, and cPanel links each site log into the account's
  folder as well; the flood guard could count it two or three times.
- **WAF: a genuine Elementor save tripped our XSS rule 30105 (SERV-184).** On
  prod, on 21 Dec, rule 30105 ("XSS in a large request body") logged a
  logged-in Elementor save to admin-ajax.php. The WAF was in Watching mode, so
  it was only a log line. In Blocking mode the save would have been refused and
  the page lost. Saves on sites with a translation plugin (WPML, Polylang)
  were not recognised as Elementor saves, and two OWASP rules mistook ordinary
  page content (a form's dropdown, a phone number) for an attack. Genuine
  Elementor and Elementor Pro saves now pass, with or without a translation
  plugin; attacks are still refused.
  - New critical tier `waf-elementor-saves`, also a preflight step. Eight
    Elementor and Elementor Pro saves, built in Elementor 4.4.3's own field
    order, go through the real WAF in both modes, with and without `?lang=`.
    The tier fails if any is refused or logged by our rules or the OWASP
    verdict. It also checks that attacks sent alongside a save are still
    refused. On 4.42.1 it failed 18 checks, three of them 30105. These saves
    are built to the editor's format, not recorded from a browser.
- **Readers of per-site logs were blind to sites that log only to nginx
  (SERV-185).** Since 18 Dec, 279 of the 386 production sites log only to
  /var/log/nginx/domains (cPanel ea-nginx). The PEAR-installer write check read
  Apache's domlogs alone, so a config-create web shell on those sites was
  judged by its bytes only. Bot Shield read the server-wide access_log, which
  carries almost nothing on cPanel. HTTP flood listed both folders but stopped
  at the first one with files, so with nginx present it never read Apache's
  sites or cPanel's per-account folders. All of them now read one shared list
  (`SiteLogs`): both folders, per-account folders, each real folder once, byte
  logs skipped. The WAF page now has a per-site coverage card. For each feature it says "watched" or "not watched: <reason>",
  says whether ModSecurity in Apache sees the site (no, partly, yes or
  unknown), and can measure the last hour's gap for one site.
- **The WAF audit log no longer stores request bodies, and is capped at 400 MB
  (SERV-178).** Every refused request wrote its whole body to the audit log:
  a numeric Host header trips an OWASP rule, so about 100 such test requests
  with large bodies added about 1 GB, and nothing ever trimmed the file, on a
  server whose root filesystem has filled before. The log now keeps headers,
  the rule matches and the verdict (everything the events page reads) and no
  body: 200 refused 1 MB requests add under 1 MB in the Docker check. The
  scheduler empties it past 100 MB, keeps the newest 100 MB at most in a copy,
  3 copies in all, and makes no copy when the disk has no room for one: a copy
  of the whole log could itself fill the disk; the WAF health
  check warns when the filesystem holding it is over 90% full, or cannot tell.
  Applied on update when the WAF config is rewritten.
- **A site with a genuine form post over 2 MB can be excused from the 4.42.1
  limit, in the panel.** WAF > Large form posts takes a site and an optional
  path (an ACF options page, custom CSS in options.php, a billing admin
  template, a page builder save). Before, these got 413 with no way out:
  an exclusion for a site was written after the rule had already refused.
- Oversized form bodies are refused more consistently in Blocking mode.
- **Uninstall recognises more ways our own processes are started (SERV-155).**
  The php, python and shell options that take a value (`--php-ini`,
  `--define`, `-W`, `-X`, `--rcfile`, ...) are skipped when finding the
  script, so a scheduler started that way is stopped; `python -c` code is
  still never mistaken for one of ours.

### Changed
- Private working-document names moved out of the public `.gitignore` into
  each clone's own exclude file (SERV-181).
- The release gate no longer asks for a full test rerun when a release only
  adds or edits specs, design notes or `.gitignore` after testing.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
