# Test run — 2026-12-04

**Build:** commit `26018a2` on `feat/app-design-matches-website` (base `v4.39.1`), proposed as 4.39.2.
VERSION in the commit still reads 4.39.1. The upgrade test used a scratch copy stamped 4.39.2. Nothing in the repo was changed.
**Environment:** AlmaLinux 8, PHP 7.4.33 and 8.2.35, sqlite 3.26.0 (CLI and PDO), python 3.6.8, Docker 29.9.3. UI driven in Chromium at 1280x800 and 768x1024, `prefers-color-scheme` light and dark.
**Verdict:** FAIL (2 blockers)

## Not tested

- **Real cPanel / WHM.** There was no cpsrvd, AppConfig, Jupiter or WHM plugin list. The icon check is at file level only (see "What passed"). Three things are still unproven:
  - how WHM renders the 256 px icon in its plugin list;
  - whether Jupiter's `cPanel_magic_revision` busts the old 48 px icon;
  - whether browsers keep a cached `/addon_plugins/serverscrub.png`. That URL carries no `?v=` stamp, so a stale WHM icon in an admin's browser after upgrade is possible and was not exercised.
- **The cPanel user page (`index.live.php`) was not rendered by me.** It was reviewed only as a diff: brand values in `.sscrub`, no `:root`, no dark block, `.sscrub th, .sscrub td` scoping. Jupiter's own dark mode, if the operator's cPanel has one, was not tested.
- **systemd and cPanel binaries during update.** `update.sh` ran for real. `systemctl`, `install_plugin`, `restartsrv_cpsrvd` and cPanel's perl were stubs, and the image has no rsync or perl, so the harness installed them.
- **The UI pass ran on PHP 7.4 only.** PHP 8.2 ran the suite, not the browser pass. The change is CSS/JS only.
- **No Safari or Firefox.** Login and activation screens were not opened in dark mode. The 768 px check was done in light mode only.
- **The usual limits:** ModSecurity under Apache, Exim, real ClamAV (EICAR stub only), and scale (8 seeded accounts, not 132).

## Findings

### 1. Enabled toggles are invisible: firewall rules, Auto-Quarantine, Email Alerts — blocker

**What happens:** `label.toggle` is `display:inline`. Its `width:40px` therefore never applies, and the slider collapses to about 1.6 px. That part is pre-existing. In v4.39.1 the knob (`#fff`) still showed beside the collapsed slider on the dark card, so the operator could see an "on" knob and click it. This build paints the checked knob `var(--plate)`, the same colour as the card under it (1.00:1 in light, `#fbfaff` on `#fbfaff`; 1.00:1 in dark, `#1f1850` on `#1f1850`).

As a result, every **enabled** firewall rule shows a bare hairline in the ENABLED column. Settings → Auto-Quarantine Threats and Enable Email Alerts look the same. A **disabled** rule shows a grey knob. The visual cue is inverted, and "on" is indistinguishable from "no control here". The controls still work if you click the exact invisible spot: rule 1 went 1→0→1 in `firewall_rules.enabled`.

**Reproduce:** Firewall → Firewall Rules → ENABLED column, in either colour scheme. Compare with v4.39.1 served from `dist/serverscrub-4.39.1.zip`.

**Expected:** a security control's state must be visible. This release is billed as visual-only, and it removes the only visible state for 12 controls.

**Fix:** add `display:inline-block` to `.toggle` in `frontend/css/app.css`. That also fixes the 4.39.1 collapse. Add a `test_design_tokens.php` or UI assertion that every `label.toggle` renders 40x22. The Module Status toggles already do, because they carry an inline `display:block`.

**Evidence:**
- `screenshots/2026-12-04-design-firewall-rule-toggles-invisible-light.jpg`
- `...-invisible-dark.jpg`
- `...-v4.39.1-knob-visible.jpg`
- `...-firewall-rule-off-shows-knob-on-shows-nothing-dark.png`
- `...-settings-email-toggle-collapsed-light.jpg`

Measured: `knobBg rgb(251,250,255)`, `cellBg rgb(251,250,255)`, `sliderW 1.6`.

### 2. New status "LED" on every stat tile is fixed by markup, and shows green beside "Unknown" and "Never" — blocker

**What happens:** `.stat-card::after` changed from a faint corner glow to an 8 px solid dot. The CSS calls it "the site's LED, coloured by meaning". Its colour comes only from the static class in `index.html` (`stat-card green|red|amber|blue`); `app.js` never sets it. So:
- **WAF → MODE** reads **Unknown** under a "No rules loaded" banner, with a green light.
- **WP Database → LAST SWEEP** reads **Never**, with a green light.
- **File Integrity → Clean**, **CMS → WordPress**, **Mail Guard → Rate limit**, **Bot Shield → Requests Analyzed** and the **Dashboard WAF Events** tile get the same treatment: 9 green tiles in all.
- The **Dashboard Threats Detected** tile is red at 0.

This is the "green on nothing" defect, introduced by this build.

**Reproduce:** open WAF or WP Database on a fresh install.

**Expected:** an indicator shaped like a status light reflects status, or it is not drawn. Unknown and never-run must not read as healthy.

**Fix:** remove the `::after` dot, or draw it in a neutral token (`--rule-strong`) unless JS adds a state class from API data. The 3 px top bar can stay as category colour, as in 4.39.1. Add an absence test: no `.stat-card::after` resolves to `--ok` without a state class.

**Evidence:** `screenshots/2026-12-04-design-waf-dark-green-led-on-mode-unknown.jpg`, `...-wpdb-light-green-led-on-never-swept.jpg`. Tile list from the DOM: `waf | green | Mode = Unknown`, `wpscan | green | LAST SWEEP Never`.

### 3. Legacy alias tokens do not follow `.face` re-pointing — minor (latent)

**What happens:** `--blue`, `--blue2`, `--blue3`, `--cyan`, `--cyan2`, `--danger` (and the hairline aliases `--line`, `--bd`, `--border2`, `--txt4`) are defined as `var(--signal)` and similar on `:root`. Custom properties resolve where they are declared. When `.face` re-points `--signal`, `--bad` and so on, those aliases keep their light-page values. In light mode, `var(--blue)` inside the navy Scanner Status card is `#3a1fd1` on `#16103f`, **1.95:1**.

Nothing writes these tokens into the card today. Every real writer uses `--txt2`, `--amber`, `--green` or `--red`, and I forced every badge class and status colour into the card in both schemes. It is a trap for the next change to that card, and for `cpd-quarantine`, which uses `var(--blue)`.

**Fix:** add those aliases to the `.face` re-point list, plus a test that resolves each alias inside `.face`.

### 4. 768 px top nav hides Events and Settings behind a scroll — minor, not a blocker

**What happens:** the nav gets 384 px, and Events (573–628) and Settings (630–694) fall past its right edge (589). A 6 px scrollbar is the only affordance. The sidebar is zero-width at this size in both versions, and there is no hamburger.

**Why it does not block:** in v4.39.1 at 768 px all seven links fit, but `topbar-right` ran to 881 px on a 768 px viewport. That pushed the "threats open" status pill and the avatar off-screen, and "IP Reputation" wrapped onto two lines. The candidate keeps the security status visible and leaves both links reachable. That is a trade, not a loss.

**Suggested fix:** shorten the status pill to its dot below 900 px, or tighten nav padding, so seven items fit.

**Evidence:** `screenshots/2026-12-04-design-topbar-768-light.jpg`, `...-topbar-768-v4.39.1.png`.

### 5. Pre-existing, not caused by 26018a2 — for Wasooli's queue, needs the user's accept-or-fix

The JS logic and backend are unchanged in this commit. Each item was confirmed against v4.39.1 or by unchanged code.

- **a. Events marked "Resolved" when they are not, on PHP < 8.1 — major (false claim).** PDO-sqlite on 7.4 returns `resolved:"0"` as a string. `renderEventsTable` tests `e.resolved`, which is truthy, so every open event shows a "Resolved" badge and no Resolve button. The DB has `resolved=0` on all three, and the header says "3 unresolved". **Fix:** `Number(e.resolved)`. Evidence: `screenshots/2026-12-04-design-events-dark-resolved-false-claim-php74.jpg`.
- **b. "+ Add Rule" does nothing — major (dead control).** `openAddRuleModal()` opens `#add-rule-modal`, and that element exists in neither v4.39.1 nor this build.
- **c. Firewall rule toggle gives no toast or feedback** when clicked. It does change the DB.
- **d. Stop Scan stays in the progress card after a scan finishes.** Clicking it gives `scanner/stop 404 No scan is running`.
- **e. Each scan adds a new threat row for the same unchanged file.** Three scans produced three `active` rows for `acct3/.../suspicious.php`.
- **f. Dashboard sparklines are hard-coded trend data.** Per the code comment, they show rising lines over zero values.
- **g. `.table` has no CSS in either version.** The Not-malware, Suppressed, Scanner-log and WP-findings headers render as unstyled bold text.
- **h. Rollback does not restore the external icon copies.** In a rolled-back update, `addon_plugins/serverscrub.png` and the Jupiter icons kept the new artwork while the code returned to 4.39.1. This is cosmetic, but it matters for this release because the icon changes.
- **i. A missing rsync makes `update.sh` skip the directory overlay with no message.** The overlay runs as `rsync … && ok`. The test image has neither rsync nor perl. Docker gap: add both to `docker/Dockerfile`.

## Answers to the five questions

1. **Dark mode in the views Wasooli did not open.** The contrast auditor covered every visible text node and composited real backgrounds up the ancestor chain:
   - All 18 pages, the file-view modal, the in-app confirm dialog and success/error/warning/info toasts are WCAG AA in dark, and in light.
   - The only flags were deliberately dimmed disabled controls at opacity .55–.72, which are exempt.
   - Chart SVG text, inputs and the logo swaps were checked separately and are correct.
   - Inside the navy card, every badge class and every status colour JS writes passes in both schemes. The trap in finding 3 is latent.
   - Quarantine lives in the Scanner threat rows. Quarantine and Restore work and render in both schemes.
   - The failure is the toggles (finding 1), not text.
2. **Old icon after 4.39.1 → candidate upgrade.** At file level, no stale icon:
   - The real `update.sh` replaced `addon_plugins/serverscrub.png` (now the 256x256 7,012 B candidate), the Jupiter plugin dir icon and `application_icons/serverscrub.png` (now the 48x48 2,424 B candidate).
   - `install_plugin` re-ran.
   - In-app images are stamped `?v=4.39.2`.
   - What real cpsrvd and browser caches do is not tested (see "Not tested").
3. **Behaviour.** Everything below worked and the DB matched, apart from the invisible toggles in finding 1:
   - scan start and stop (job `cancelled`, "stopped by request");
   - quarantine and restore (row `restored`, file back on disk);
   - scanner settings save (`scan_schedule` weekly);
   - Settings Firewall and WAF toggles off and on, then save (`firewall_enabled` and `waf_enabled` 0, then 1);
   - firewall rule toggle 1→0→1.
4. **768 px: not a blocker** (finding 4).
5. **Contrast and hosts.** Contrast is as in (1). Only `localhost:8777` was requested: 452 requests across all pages, including on the 4.39.1 comparison panel. There are no `@import`s or `@font-face`, and `document.fonts` is empty. No 500s. The 404s are the documented `config.js` and `serverscrub.cgi` probes, plus finding 5d.

## What passed

- Docker suite: **7065 passed, 0 failed** on PHP 7.4.33 and on 8.2.35 (sqlite 3.26.0, python 3.6.8). `test_design_tokens.php` ran in both.
- Windows `test_learned_signatures.py` failure is **environment-only**. The worktree has no `php/php.exe`, so every PHP-side shape call fails. With `PHP_BIN` pointed at the main checkout's PHP: 21 ok, 0 failed.
- `index.html` behavioural attributes (`id`, `on*`, `name`, `data-*`, `for`, `type`, `href`) are identical to v4.39.1, apart from the two removed Google Fonts preconnects. The `app.js` and `charts.js` diffs are colour-only.
- Icons: cPanel 48x48 RGBA, 2.4 KB; WHM 256x256; every frontend PNG the size the spec states.
- Upgrade 4.39.1 (published zip, sha256 matches `latest.json`) → candidate through the real `update.sh`: exit 0, self-test 47 pass / 0 fail, `integrity_check` ok, canary row survived, `db-check` ok, `database/` 0700 root. The rollback path also ran cleanly on the first, harness-broken attempts.
- After the UI session: `db-check` ok, `integrity_check` ok, no WAL left.

## Wasooli response — 2026-12-04

**Status:** ready-for-shakaal (round 2)

1. **Toggles: fixed.** `.toggle` is now `display:inline-block` (plus `flex:none` and `vertical-align:middle`), so it is 40x22. That also fixes the collapse that predates this branch. When on, the knob is `--plate` on a `--signal` track. When off, it is `--ink-3` on `--alu-2`. Both pairs are 3:1 or better in both schemes. `test_design_tokens.php` §10 asserts the rule, that no `label.toggle` overrides its own box inline, and the four knob/track/card contrast pairs in light and dark. I checked it in docker at 1280 on PHP 7.4, in light and dark. Every visible toggle on Firewall (10) and Settings (8) measures 40x22, with the knob colours above. Screenshot: Firewall rules, dark.
2. **Stat-tile light: fixed by making it neutral.** `.stat-card::after` is always `--rule-strong`. I did not add JS-driven states. No tile has a status decision in app.js today, and inventing one per tile would be new behaviour. The top bar still carries the category colour, as in 4.39.1. §11 fails if any `.stat-card…::after` rule uses a status, accent or mint colour. In the browser, the WAF, WP Database (`wpscan`) and Dashboard tiles all compute to the neutral colour in both schemes.
3. **Finding 3 (aliases in `.face`): fixed.** It was cheap and it was mine. `--blue*`, `--cyan*`, `--danger`, `--signal-2`, the hairline aliases, `--border-hover`, `--*-dim` and the chart `--c-*` tokens are re-pointed. §12 resolves every `:root` alias of a re-pointed token and fails if `.face` misses one. It found 8 more than the finding listed.
4. **5a (events "Resolved" on PHP < 8.1): fixed in the JS.** A new `eventResolved(e)` helper uses `Number(e.resolved) > 0`, and the table badge, the checkbox, the sidebar count and the dashboard count all use it. New `tests/test_event_resolved.php`: on v4.39.1's app.js it fails 5 assertions, and it passes on this branch. In docker on PHP 7.4 I inserted rows with resolved 0, 0 and 1. The page showed "2 unresolved" and Resolve, Resolve, Resolved, in both schemes.
5. **WHM icon `?v=` stamp: not done.** `icon=serverscrub.png` in the AppConfig is a file name inside `addon_plugins/`, not a URL. WHM builds the URL. A query string there may make WHM look for a file of that name and draw a blank tile, the same silent failure as the oversized cPanel icon. I cannot check that without a real WHM, and the spec puts AppConfig and icon registration out of scope. The installer replaces the file contents on every upgrade, and your upgrade run confirmed that.

Not touched, as instructed: 4 (768 nav), and 5b-5i.

---

# Round 2 — 2026-12-04, commit `4e856fc`

**Verdict:** PASS WITH CAVEATS. No blockers. The caveats are listed below and need the user's decision before Gabbar releases.
**Environment:** as in round 1. UI on PHP 7.4.33, sqlite 3.26.0, served on host port **8790**.

Why 8790: `localhost:8777` on this machine is also claimed by `wslrelay.exe`, which forwards it into a WSL VM running another ServerScrub instance (started 00:32, not mine). Chromium's `localhost` requests were split between the two instances, so the panel returned 401s and logged me out. Round-1 results are unaffected, because every round-1 action was confirmed in my own container's database. Whoever owns that WSL instance should know a browser pointed at `localhost:8777` may not reach the docker panel.

## Re-checks

| Check | Result |
| --- | --- |
| **Finding 1: toggles** | **Fixed.** Every visible `label.toggle` measures **40x22** on Firewall (10), Settings (8), Real-Time Monitor (1) and Brute Force (2), in light and dark. **On:** knob on track 8.80:1 light, 8.04:1 dark. **Off:** knob on track 4.81 light / 6.38 dark, with a `--rule-strong` track edge (about 3.9:1 on the card). Real mouse clicks on the first firewall rule sent two `toggle-rule` POSTs (200) and `firewall_rules.enabled` went 1→0→1. |
| Toggles on screens Wasooli did not open | **Bot Shield:** its two flood switches (`hf-enabled`, `hf-monitor`) are native checkboxes, not `.toggle`, and render normally. **CMS:** has no toggles or checkboxes. **Monitor:** `svc-autostart-toggle` is 40x22 and readable in both schemes. |
| **Finding 2: tile dot** | **Fixed.** All 47 `.stat-card::after` dots compute to one neutral colour (`--rule-strong`) in both schemes, including WAF MODE "Unknown" and WP Database "Never". The category top bar is unchanged. |
| **Finding 3: Scanner Status card** | **Fixed.** Every alias (`--blue*`, `--cyan*`, `--danger`, `--signal-2`, `--c-*`) and every badge class forced into the navy card is **≥ 8.71:1** in light (was 1.95:1) and **≥ 6.68:1** in dark. |
| **5a: events "Resolved" on PHP 7.4** | **Fixed, with real data.** Two scans run through the UI created two `malware_detected` events. The API still sends `resolved` as the strings `"0"`/`"1"`. The page showed "2 unresolved" and Resolve, Resolve with the checkboxes enabled. After a real click on Resolve: "1 unresolved", rows Resolved/Resolve, the resolved row's checkbox disabled, an "Event resolved" toast, DB `1|0, 2|1`, and the dashboard table and sidebar badge both read 1. |
| Regression pass, **dark** | Scan start→stop (job `cancelled`, "stopped by request"). Quarantine→restore (row `restored`, file back on disk). Scanner settings save (`scan_schedule` weekly). Firewall+WAF module toggles off, then Save (`firewall_enabled`/`waf_enabled` 0). Every step showed a toast and matched the DB. |
| Regression pass, **light** | Same sequence, reverting: job 4 `cancelled`, threat 1 `restored`, schedule `daily`, Firewall/WAF back to 1. `integrity_check` ok, `db-check` ok. |
| Contrast, all 18 pages, both schemes | No text below AA, apart from deliberately dimmed disabled controls (exempt, unchanged from round 1). |
| Hosts | 250 requests, all to `localhost:8790`. The only 404s are the documented `config.js` and `serverscrub.cgi` probes. No console errors beyond those. |
| Suite | **7105 passed, 0 failed** on PHP 7.4.33 and on 8.2.35, including `test_design_tokens.php` §10–12 and `test_event_resolved.php`. |

## WHM icon `?v=`: Wasooli's call is sound

`icon=` in `/var/cpanel/apps/serverscrub.conf` and `whm/serverscrub.conf` is a file name that WHM resolves inside `addon_plugins/`. It is not a URL, so a query string has nowhere to go. The project has already been burned by this field. `test.sh` (lines 116–120, 170–172) exists because an invalid `icon=` value made WHM **silently reject the whole registration**. Risking the plugin disappearing from WHM, to avoid an admin briefly seeing a cached old icon, is the wrong trade.

The residual risk is cosmetic and self-healing: browser cache only. The round-1 upgrade run proved the file itself is replaced. If cache-busting is ever wanted, the safe mechanism is a **versioned file name** (`icon=serverscrub-<ver>.png`, with the old one removed on upgrade). That changes registration and needs a real WHM to prove, so it belongs in its own release.

## Caveats (why this is not a plain PASS)

1. **No real cPanel/WHM.** Still untested: how WHM's plugin list renders the 256 px icon, whether Jupiter's cache busts the old 48 px icon, browser caching of `/addon_plugins/serverscrub.png`, and the cPanel user page inside real Jupiter.
2. **Open findings that are neither fixed nor accepted by the user:**
   - 4: the 768 px nav, minor.
   - 5b: "+ Add Rule" opens nothing, major, pre-existing.
   - 5c–5i: pre-existing. Includes 5e (duplicate threat rows per scan) and 5f (hard-coded sparklines).
   - Wasooli left these alone on the coordinator's instruction. That is not the user's acceptance.
3. The UI pass ran on PHP 7.4 only. PHP 8.2 was covered by the suite.

Screenshots: `screenshots/2026-12-04-design-r2-*`.
