# ServerScrub tiered test suites

The job of these suites is to make sure nothing ships that breaks a customer's
server. Each test belongs to one tier, and the tier decides whether a failure
stops the release.

| Tier | Blocks a release | What belongs here |
|---|---|---|
| **critical** | yes | A genuine file is taken or damaged. A site or billing system breaks (including Elementor and WooCommerce saves and checkout). The owner is locked out of the panel or SSH. An attack gets past our own rules, or reaches PHP after a deny. Install, upgrade or uninstall leaves a server broken (network or firewall dead, Apache failing). Data is lost in quarantine or restore. An update rolls back silently or reports a false success. |
| **major** | yes | Wrong verdicts or false alarms on real plugin, theme or cPanel files. Scans that are too slow or get stuck (mail storage). Settings lost on upgrade. WAF mode reset. A self-check that gives false results. Differences between Linux distributions. |
| **cosmetic** | never | Wording, layout, panel text. Reported only. |

## Commands (one per tier)

```bash
bash tests/tiers/run.sh critical
bash tests/tiers/run.sh major
bash tests/tiers/run.sh cosmetic
bash tests/tiers/run.sh gate        # critical + major: the release gate
bash tests/tiers/run.sh all
```

Options:
- `--only a,b` runs just those items. The result is reported as INCOMPLETE, never as a gate result.
- `--units-only` skips the Docker scenarios. Also reported as INCOMPLETE.
- `--list` prints the classification.
- `--report FILE` writes the result table as a TSV.

**Exit codes:** 0 green, 1 blocked, 2 usage or infrastructure error, 3 incomplete. A check that could not run counts as a failure, never as a pass.

**Output:** a table with one row per item that did not pass (tier, item, result, seconds, first failing line), followed by a count per tier and a `RESULT:` line.

## The release gate

A release is published only with a GREEN `gate` result for the code being released.

1. **Shakaal** runs `bash tests/tiers/run.sh gate` on a clean checkout of the GO commit.
   A complete gate run on a clean tree writes its verdict and result table to
   `<git-common-dir>/serverscrub-gate/<commit>.txt`. It is shared by every worktree and never
   committed. A dirty tree, `--only` or `--units-only` produces no usable stamp.
2. **Gabbar** never re-runs the suite. `scripts/publish.sh` calls `scripts/check-gate.sh`
   before the push. The release continues only if a stamp says GREEN (exit 0, complete) for
   that commit, or for an ancestor of it whose only later changes are the version bump:
   `VERSION`, `latest.json`, `dist/`, `CHANGELOG.md`, `backend/config/config.php` and
   `frontend/index.html`. Any other file changed since the GO commit means the result no longer
   covers the release. There is no override.
3. `bash scripts/check-gate.sh [REV]` answers the same question by hand.
4. **Release notes only.** A change to `CHANGELOG.md` alone, in any line, does not need a new
   gate run (user, 21 Dec 2026). The stamp carries over and `check-gate.sh` prints
   `result carried over from stamped commit <sha>`. It must be a plain-text edit of the same
   file: a rename, deletion, mode change, symlink or binary content is refused. Any other file
   changed beside it, code or docs (one byte is enough), still needs a full run.

### On the test server (SERV-255)

The gate runs on the test server, not in Docker on the Windows PC, under the
safety rules (one agent, holding the lock for the whole run; load at most nproc;
work under /home; health check at the end). `run.sh` there signs the stamp with
that server's own gate key and records `host` in it.

- Keep a copy of the server's key on the release machine as
  `~/.serverscrub/gate-hosts/<host>.key` (0600). `<host>` is the stamp's host line.
- Bring a stamp in with `bash scripts/check-gate.sh --import FILE`, then check
  as before. Every other rule applies unchanged: same tree, every critical and
  major row PASS, the private count, a clean tree at run time.
- A stamp naming a host whose key is not kept here, edited after signing, or
  signed with one host's key but naming another, is refused.

Docker stays only for the distributions the test server does not cover. The
tier images use AlmaLinux 8 and 9, Rocky Linux 8, Debian 12 and 13, and Ubuntu
22.04 and 24.04; the ones the test server itself does not run stay in Docker.
The test server's own distribution is to be recorded here at its first gate run
(not checked yet: no test-server access without the lock).

Cosmetic results are reported in the table and never block.

Shakaal's first handoff for these suites: `docs/findings/2026-12-16-tiered-suites-handoff.md`.

## What runs

**Units.** Every `tests/test_*.php` and `tests/test_*.py` is classified in
`tests/tiers/tiers.tsv`.
- A test file that is not classified fails the run, so new tests cannot hide.
- A classified file that no longer exists also fails.
- Units always run on Linux (AlmaLinux 8, PHP 7.4, sqlite 3.26) in the Docker test image, never on the Windows host.
- A file passes when it exits 0 and prints no FAIL line.

**Docker scenarios** (`docker/tiers/*.sh`) use real software. Each one starts its own containers.

| Scenario | Tier | What it proves |
|---|---|---|
| errordoc-matrix | critical | Real httpd + ModSecurity + CRS + PHP, 2 modes × 2 rule orders × with/without the cPanel error-page Alias, 60 probes. After a deny, PHP never runs: GET and POST, addon docroot, subfolder WordPress, a site with `ErrorDocument 403 /index.php`. Elementor saves, Woo checkout, WordPress's themed 404, 401 prompts and a site's own 403 page all still work. |
| upgrade-keeps | critical | The previous release's own `update.sh` installs the candidate on AlmaLinux 8 with systemd and Apache, once per WAF mode (On, DetectionOnly, Off). Every operator setting is kept, and so is the WAF mode. Apache, the database and services stay sound. Success means exactly the candidate is installed, as packed; a failure is reported and really rolled back. The candidate's own update to the next version also applies. |
| uninstall-network | critical | AlmaLinux 8 with firewalld, httpd and ModSecurity, plus a peer container. Install, protect (WAF On, one address blocked), uninstall. Afterwards the network still works in both directions, no DROP policy is left, nothing of ours remains in iptables, nft, ipset, Apache, cron or systemd, and Apache restarts. |
| waf-plain-httpd | critical | On plain Apache, the WAF the installer reports is the WAF Apache loads. |
| waf-nginx | critical | A real nginx with no Apache: the module is built, and the WAF refuses forged-cookie and padded attacks, floods and unreadable bodies in Blocking, refuses only PEAR and template paths in Watching, and passes Elementor and Gutenberg saves, menus and 100 MB uploads. |
| waf-elementor-saves | critical | Elementor and Elementor Pro editor saves (with and without a translation plugin's ?lang=) pass in Blocking mode and log nothing in Watching; attacks beside them are still refused (SERV-184). |
| http-flood-editor | critical | The real scheduler in cron's environment, plain Linux and cPanel shapes, nginx and Apache logs: an editor at work and the server's own address are never firewalled; a flood, and a flood of wp-admin without a session, are |
| compose-suite | critical | The cPanel-shaped seeded server: install, then the whole suite. This is the same step preflight runs. |
| selfcheck-truthful | major | The post-install/update self-check gives no false FAIL when `php` is php-cgi, and does catch a really missing table. |
| no-apache-waf | major | AlmaLinux, Debian and Ubuntu without Apache: the WAF is not offered, the install is refused and no package is added. On Debian with the distro rule set it is refused and says why, and Apache is untouched. On Debian with Apache it works. |
| linux-matrix | major | AlmaLinux 8/9, Rocky 8/9, Debian 12/13, Ubuntu 22.04/24.04. Each one installs, detects threats, leaves genuine files untouched and uninstalls cleanly. |

**Needs:** Docker. Scenarios that install packages need network access to the distribution mirrors only. Product hosts (licence, update, CDN, GitHub) are pointed at 127.0.0.1 in every container, so nothing phones home.

**Never:** production, or installing 4.40.3 or older anywhere. The previous-release zip comes from git tags, and nothing older than the tag before the candidate is used.

**Cleanup:** every scenario removes its containers, networks and temp folder on exit, pass or fail. The runner removes its own work folder. Test images are tagged with the hash of their Dockerfile, so a stale image is never reused.

## Production incidents and the test that holds each one

| Incident | Tier | Test |
|---|---|---|
| Genuine WP Toolkit / WPForms files quarantined (Dec 2026) | critical | test_genuine_by_hash, test_genuine_files_monitor, test_learned_signatures |
| WordPress ran after our 403 via the cPanel error page (4.40.5, 40/52 sites); CRS-first plus site ErrorDocument (4.40.6) | critical | errordoc-matrix, test_waf_deny_no_php |
| WAF left in DetectionOnly / mode reset by install (4.40.4) | critical | upgrade-keeps, test_waf_detectiononly_own_rules, test_waf_mode_one_control |
| 4.40.3 uninstall killed the test server's network | critical | uninstall-network, test_firewalld_teardown |
| Sign-in limit locked the owner out (4.41.0 candidate) | critical | test_signin_owner_floods, test_signin_limit |
| WAF offered and apache2-bin installed with no Apache (4.41.0 candidate) | major | no-apache-waf, test_waf_no_apache |
| Distributed 404 scan that nothing watched (Oct 2026) | major | test_httpflood |
| Scheduler ran 3× from cron.d backup copies | major | test_cron_backups |
| Ransomware-note README files (Apr 2026: scan halted, notes) | critical | test_mass_detection_bound, test_mass_detection_no_halt, test_mass_bound_lever |
| Softaculous one-time sign-on files | critical | test_softaculous_signon, test_softaculous_config_copy |
| Post-update self-check FAIL 8 "Table missing" because it ran php-cgi (prod, 16 Dec) | major | selfcheck-truthful |
| Elementor / WooCommerce / classic-editor saves refused | critical | errordoc-matrix (+ docker/waf-pear.sh) |

## Adding a test

1. Put the test in `tests/test_<name>.php` (or `.py`) or `docker/tiers/<name>.sh`.
2. Add a row to `tests/tiers/tiers.tsv` with its tier, kind (`unit` or `docker`), name and incident.
3. If in doubt between two tiers, choose the higher one.
4. Every new production incident becomes a test here before the fix ships.

## Not covered (say so in every report)

- cpsrvd, WHM AppConfig, LiveAPI and real EasyApache. Scenarios emulate the EA4 include layout.
- Real Exim delivery and real ClamAV signatures.
- Scale beyond a few seeded accounts.
- Real Elementor Pro and WooCommerce code. Their requests are replayed, the plugins are not installed.
