# App design matches serverscrub.com

**Asked for:** "Design overhaul: match ServerScrub's app UI to the new serverscrub.com website. Copy its logo and colour palette, and recreate the site's UI experience across the whole app: WHM plugin, cPanel user plugin, and the WHM/cPanel login-screen logo."
**Status:** ready-for-shakaal
**Size:** Z (UI work on features that already shipped; see "Size" below)

## What the user is actually trying to achieve

One brand. Someone who reads serverscrub.com, starts a trial, and opens the
plugin should recognise it as the same product: the same "Switch S" mark, the
same lavender/navy/mint palette, the same type and the same calm, engineered
look. Today the site and the app look like two companies' products. The app
still uses the old shield logo, a purple-on-charcoal palette (`#7f5af0`) and
Inter from Google Fonts. The cPanel page uses colours sampled from the old
shield (`#001a3d`, `#0090f0`, `#00b03c`).

This is a reskin. No behaviour changes.

## What exists today

All references are to tag **v4.39.1** (released 2026-12-03 21:00). See
"Branch base" below. The main checkout is on an older branch.

**Source of truth: `website/` at v4.39.1.** It matches the live
https://serverscrub.com/assets/css/site.css (checked 2026-12-03).
- `website/assets/css/site.css` (405 lines). Its `:root` holds every colour
  with a contrast ratio noted beside it: `--alu #f2f1ff` page,
  `--alu-2 #e4e1fa`, `--plate #fbfaff`, `--ink #16103f`, `--ink-2 #4c4673`,
  `--rule #cbc6ea`, `--signal #3a1fd1`, `--signal-2 #2a149e`,
  `--on-ink #f2f1ff`, `--on-ink-2 #b9b3dd`, `--led #b9adff`, `--vent #2c2463`,
  `--screw #3d3480`, `--ok/--warn/--bad` with `-bg` pairs, `--mint #00c08b`,
  `--mint-2 #1fdca6`, `--on-mint #03261c`, `--mint-edge #007a59`. Type uses
  system stacks: display is Bahnschrift/DIN condensed at `font-stretch: 87.5%`
  and weight 600, body is system-ui, mono is ui-monospace. It also defines
  space tokens `--s1..--s9`, radii `--r-sm 4px`, `--r-md 8px` and
  `--r-plate 14px`, and the `.btn`, `.btn-signal`, `.btn-line` and `.plate`
  (navy faceplate) components.
- Rules stated in the stylesheet header: "Mint means *act*, never *healthy*: it
  fills .btn-signal and nothing else." "Hex colours live only in :root."
  System fonts on purpose: no third-party host sees a visitor.
- **The website has no dark mode.** There is no `prefers-color-scheme` rule.
  Its only dark surface is the navy `.plate` faceplate.
- Logo: `website/assets/img/logo.svg` (lockup) and `mark.svg`. Light and dark
  variants of the chosen design are in
  `docs/design/logo-2026-11-29/round-2/13-{lockup,mark}-{light,dark}.svg`.
  PNGs are rendered by `scripts/render-site-icons.py`, never edited by hand.

**WHM app, `frontend/`.** It opens in its own tab: the AppConfig has
`target=_blank` (install.sh:1890-1899). So it is a full document that owns its
own theme.
- `frontend/css/app.css` (824 lines). It is dark-only: `:root` at line 12 and
  no `prefers-color-scheme`. Primary is `#7f5af0`. Line 7 has
  `@import` Google Fonts Inter, and `frontend/index.html:10-11` preconnects to
  fonts.googleapis.com and fonts.gstatic.com.
- `frontend/index.html` (3980 lines) has 787 inline `style=""` attributes and
  89 colour literals. `frontend/js/app.js` has 50 colour literals and
  `frontend/js/charts.js` has 32.
- Images: `frontend/images/{logo.png, icon.png, icon-32.png, icon-64.png,
  icon-180.png}`. These are the old artwork. All are stamped `?v=<version>`,
  and JS-built images go through `assetUrl()`. This was the 4.1.x cache fix,
  and `tests/test_asset_cache.php` covers it.
- **ServerScrub-owned login screen:** `frontend/index.html:64-65`
  (`.login-logo`, `images/logo.png` with a blue drop-shadow). It is used in
  standalone and demo mode. There is also a loading screen at line 18 and the
  sidebar/topbar brand at lines 106 and 152.

**cPanel user plugin, `cpanel/serverscrub/index.live.php`** (1410 lines).
- It renders inside cPanel's own frame (4.22.3). All CSS is scoped to
  `.sscrub` (lines 163-324). It has no background, inherits cPanel's font, and
  has **deliberately no dark-mode block**. CHANGELOG 4.22.x: "A plugin does not
  get a vote on the control panel's theme." The palette at lines 179-185 was
  sampled from the old shield logo.
- Menu icon: `cpanel/serverscrub/serverscrub.png`. It **must be 48x48**:
  Jupiter silently draws nothing for larger icons (CHANGELOG, "No icon beside
  the cPanel menu entry"). `tests/test_cpanel_menu_entry.php:81-92` asserts
  this. Registration uses `install_plugin` plus a one-line dynamicui conf
  (install.sh:1962-2080).

**WHM menu icon:** `whm/serverscrub.png`. It is copied to `addon_plugins/` and
referenced by `icon=serverscrub.png` (install.sh:1872-1897). Its size is not
constrained.

**Tests that touch branding** (they must stay green): `test_rebrand.php:123-141`
asserts that the logo/icon files exist by name, that the login screen
references `images/logo.png`, and that there is no second shield SVG. Other
tests that reference these assets: `test_cpanel_menu_entry.php`,
`test_asset_cache.php`, `test_ui_wiring.php`, `test_navigation.php`,
`test_dashboard_overview.php`, `test_refresh_feedback.php`,
`test_install_wiring.php`. `test_ui_wiring.php:272` asserts the *absence* of an
exact inline-style string. Changing that markup is fine. The test only fails
if the old string comes back.

## Decisions taken (stated assumptions)

The user asked for this to run unattended. Each item below is a decision, not
a fact. Change any of them and the requirements change with it.

- **A1. Palette in dark mode.** The website has no dark theme, so the app's
  dark theme is **derived from the site's own navy faceplate**. Page and
  surfaces come from the `--ink`, `--vent` and `--screw` family. Text is
  `--on-ink` and `--on-ink-2`. Links and focus are `--led`. The action fill is
  `--mint-2`. Status colours get dark-mode values that meet the contrast rule
  in R4. Nothing in dark mode introduces a hue that is not on the site.
- **A2. WHM app follows the OS.** Light is the default, matching the site.
  Dark applies under `prefers-color-scheme: dark`. **No manual theme toggle**
  (see Out of scope). An admin who has used the dark-only app until now and
  whose OS is set to light will see it turn light. That is what "match the
  website" means.
- **A3. The cPanel page keeps its 4.22.x rules.** It stays scoped to `.sscrub`,
  keeps a transparent background, inherits cPanel's font and keeps **no
  `prefers-color-scheme` block**. It adopts the brand where a plugin
  legitimately can: the new mark, the site's accent and action colours, its
  status colours, button shapes and radii. It does not take the site's display
  font or page background, because inside cPanel's chrome those would make it
  look embedded rather than native. That was the exact defect fixed in 4.22.x.
- **A4. Filenames stay the same.** `frontend/images/logo.png`, `icon*.png`,
  `whm/serverscrub.png` and `cpanel/serverscrub/serverscrub.png` keep their
  names and get new contents. Existing tests and installer paths keep working,
  and the `?v=` stamping already defeats browser caching of changed contents.
  An SVG may ship next to them, but nothing that currently references a PNG is
  required to switch.
- **A5. Fonts are system stacks**, copied from the site. Google Fonts goes.
  This matches the site's stated reason: a security product should not make
  every admin's browser call a third party.
- **A6. Size is Z, not Y.** See "Size" below.
- **A7. "Login screen logo" means ServerScrub's own surfaces only:** the WHM
  menu icon, the cPanel menu icon, the plugin headers, and ServerScrub's own
  standalone/demo login and loading screens. **cPanel's and WHM's own login
  pages are not touched.** They belong to cPanel, an update would overwrite
  any change, and modifying them on a customer's server is not ServerScrub's
  place.

## Requirements

**Brand assets**

1. The WHM app, the cPanel page, the WHM menu, the cPanel menu and the
   standalone login and loading screens all show the "Switch S" mark or lockup
   from `website/assets/img/`. None of them shows the old shield.
2. Every raster icon is rendered from the SVG source by a script, the way
   `scripts/render-site-icons.py` renders the site's icons. No PNG is
   hand-edited. Rendering is a dev-time step, not an install-time step.
3. `cpanel/serverscrub/serverscrub.png` is exactly 48x48. `whm/serverscrub.png`
   keeps its current pixel dimensions. Favicons keep 32, 64 and 180.
4. On a dark surface, the logo uses the dark variant
   (`13-*-dark.svg`), or an equivalent whose cut-out knobs read correctly on
   that ground. The light lockup's `#3a1fd1` text does not appear on navy
   (1.95:1).

**Tokens and palette**

5. The WHM app's `:root` uses the site's token names and values for light
   mode: the `--alu` / `--ink` / `--signal` / `--mint` family plus `--s*`,
   `--r-*` and `--f-*`. Dark-mode values live in one
   `@media (prefers-color-scheme: dark)` block that redefines the same tokens.
6. Hex colour literals appear only in `:root` and the dark-mode block of
   `app.css`, and in the scoped variable block of the cPanel page. Inline
   `style=""` colours in `frontend/index.html`, and colours in `app.js` and
   `charts.js`, use `var(--token)`. JS that needs a computed colour (chart
   SVG, for example) reads it with `getComputedStyle`. It does not use a
   literal. A grep for `#[0-9a-fA-F]{3,6}\b` and `rgba?\(` outside those
   blocks returns only allow-listed exceptions, each with a one-line
   justification in the test.
7. Every text/background pair that the app uses has a contrast of at least
   **4.5:1** (normal text) or **3:1** (large text and UI component
   boundaries), in both light and dark. The ratio is written beside each
   token, the same way the site does it.
8. Mint fills action buttons only (`.btn-signal` and its equivalent). It is
   never used for "healthy", "protected" or "OK". Those use `--ok`. On a
   security product, the colour that means "press this" must not be confused
   with the colour that means "you are safe".
9. Status meaning does not depend on colour alone. Every place that today
   shows a state with a word or icon as well as colour keeps the word or icon.

**Type, spacing and components (WHM app and login screen)**

10. Headings use the site's display stack (`--f-display`, condensed, 600).
    Body uses `--f-body`, and code, paths and hashes use `--f-mono`.
11. Spacing and radii come from `--s*` and `--r-*`. Cards and panels look like
    the site's plates: `--plate` on light with `--rule` hairlines, and the
    `--ink` faceplate treatment kept for **at most one** emphasised surface
    per view (the site's "one faceplate per page" rule). For example, the
    dashboard's overall status card.
12. Buttons map to the site's `.btn`, `.btn-signal` and `.btn-line`.
    Destructive actions keep their existing distinct danger styling in
    `--bad`. They do not become mint.
13. Focus is visible on every interactive element: `--signal` outline on
    light, `--led` on dark, as on the site.
14. The login screen shows the lockup at its natural aspect ratio with no
    drop-shadow glow. It sits on `--alu` (light) or the dark page colour
    (dark).

**cPanel page**

15. The palette variables in the `.sscrub` block (lines 179-185) are replaced
    with brand values that meet R7 on cPanel Jupiter's white panel. No new
    selector outside `.sscrub`, no `:root` and no `prefers-color-scheme`.
    `test_cpanel_menu_entry.php` and every existing assertion about scoping
    still pass.

**No regressions**

16. No API call, element ID, `onclick` handler, `data-*` hook, form field or
    text string that a test or `app.js` depends on is renamed or removed.
    Markup may be restructured only where a style cannot be achieved
    otherwise. Every such change is listed in the commit message.
17. `tests/run-tests.sh` passes with no test deleted or weakened. A test may
    be edited only where it asserts an old colour value or the old shield. In
    that case it asserts the new value, not nothing.
18. No external request is made by the WHM app or the cPanel page on load: no
    Google Fonts, no CDN. A test asserts that `fonts.googleapis.com` and
    `fonts.gstatic.com` do not appear in `frontend/`.
19. The asset `?v=` stamp still applies to every image, CSS and JS reference,
    including any new SVG. `test_asset_cache.php` stays green and covers any
    new asset.

## Explicitly out of scope

- **cPanel's and WHM's own login pages**, and any cPanel/WHM theme, branding
  package or `/usr/local/cpanel/base/` customisation outside our plugin
  directory (A7).
- A manual light/dark toggle in the app (A2). If the user wants one, it is a
  separate spec.
- Dark mode for the cPanel page (A3).
- Any change to `website/`. It is the source, not the target.
- Copy and wording changes. Text stays as-is, apart from alt text that names
  the old logo.
- Changes to the WHM AppConfig, the dynamicui conf, `install_plugin` arguments
  or icon *registration*. Only the icon file contents change.
- New pages, new features and new data on any screen.
- Email templates and CLI output colours.

## Failure behaviour

- **A browser without `prefers-color-scheme` support** gets light mode, the
  default.
- **Bahnschrift/DIN not installed** (most Linux desktops): the stack falls
  through to `system-ui` exactly as the site does. Layout must not break or
  overflow when the fallback is wider than the condensed face. Check at
  1280 px and 768 px with a non-condensed fallback.
- **A cached old icon in cPanel or WHM**: the menu icon is served by cPanel,
  not by our page, so `?v=` does not reach it. The installer's existing
  unconditional cpsrvd restart is relied on. If the old icon persists in
  docker after install and restart, Shakaal reports it as a finding. It is
  not hidden.
- **A JS-built chart reads an empty token** (for example `getComputedStyle`
  before the stylesheet has loaded): the chart falls back to `currentColor`.
  It does not render black-on-navy or invisible strokes.
- **The render script is missing a dependency** on the dev machine: it fails
  loudly. Release tooling must never ship a zero-byte or stale PNG. A test
  asserts that every shipped icon is a valid PNG of the right dimensions.

## Resource bounds

- No new runtime work on the server. No new PHP, cron, daemon or filesystem
  walk. The change is static CSS, markup and image files.
- Asset weight: `app.css` may not grow by more than **25%** over v4.39.1
  (824 lines, measured in bytes at build). Each shipped PNG is at most
  **64 KB**. The 48x48 cPanel icon is at most **4 KB** (the old one and
  cPGuard's are about 1 KB).
- The page load makes zero third-party requests (R18).

## Acceptance criteria

Shakaal demonstrates each of these in `docker/compose.yml`, with screenshots
saved under `docs/findings/screenshots/`.

1. **WHM app, light:** the dashboard, scan results, quarantine, settings and
   login screen with the browser forced to light. The new lockup is shown. The
   page is `#f2f1ff`, and the primary actions are mint with dark text.
2. **WHM app, dark:** the same five views with the browser forced to dark. The
   dark logo variant is shown. No text is unreadable, and no element keeps a
   light-mode background.
3. **cPanel page:** the plugin page inside Jupiter with OS set to dark and to
   light. It renders identically both times (A3), sits on cPanel's background
   and uses cPanel's font.
4. **Icons registered:** after a fresh `install.sh` in docker, the WHM plugin
   list and the cPanel Security group both show the new mark. The cPanel icon
   file in `assets/application_icons/` is 48x48. The WHM one in
   `addon_plugins/` matches `whm/serverscrub.png` byte for byte.
5. **Upgrade path:** install v4.39.1, then upgrade to the candidate. Both menu
   icons change to the new mark without a manual step, and the app shows the
   new logo without a hard refresh (`?v=` stamp).
6. **Contrast:** a test computes the ratio for every token pair declared in
   R7, for light and dark, and fails below threshold.
7. **No literals:** a test enforces R6, with its allow-list.
8. **No third-party fonts:** a test enforces R18. In docker, the browser
   network log for the WHM app load shows no request to a host other than the
   server.
9. **Mint only on actions:** a test asserts that the mint tokens are used only
   by button selectors in `app.css` and the cPanel block.
10. **No regressions:** `tests/run-tests.sh` passes in full. Every test that
    was edited is listed with the reason it was edited (R17). Scan start,
    quarantine and settings save are exercised by clicking in docker in both
    themes and behave as on v4.39.1.
11. **Failure case:** with the display font unavailable (forced fallback),
    the dashboard at 768 px has no horizontal overflow.
12. **Failure case:** deleting one shipped PNG makes the icon-dimension test
    fail.

## Size

**Z → 4.39.2, not Y → 4.40.0.** The main session proposed Y. The written
convention decides this. CHANGELOG.md's header and
`scripts/check-version-bump.sh` lines 14-15 both say "UI work on an existing
feature" is a PATCH. That is exactly what this is: every screen already
shipped, and no new capability is added. The script counts `feat` commit
subjects. A Y bump whose commits are `style:`/`fix:` makes `publish.sh --strict`
refuse the release (lines 154-155: "MINOR bumped, but no commit is a
feature"). That would surface during the overnight ship with nobody awake to
override it. If the user wants this release to be a minor, that is the user's
call to make explicitly. Labelling the commits `feat:` to get past the check
is not acceptable.

## Branch base and dependencies

- **Base on tag `v4.39.1`.** The main checkout
  (`C:\Users\rohan\OneDrive\code\cP-Defender`) is on
  `fix/stale-channel-read-and-frozen-cdn` with VERSION 4.37.9 and an
  uncommitted, *older* copy of `website/`. `main` is at 4.38.1 and does not
  contain v4.39.1 (`git merge-base --is-ancestor v4.39.1 main` is false).
  Wasooli must not use the main checkout's `website/` as the source. Use
  `git show v4.39.1:website/...` or a worktree at v4.39.1. Note also that
  production may be on 4.39.0 or 4.39.1. The main session said 4.39.0, but the
  newest tag is v4.39.1.
- **Monetize gate: clear.** Multica SERV-1 and SERV-5 (website content) are
  done and in v4.39.1. SERV-4 (outreach) is in progress but touches no code.
  SERV-6 and SERV-11 are content and review work. None touches `website/` or
  the shared UI.
- **Conflict risk, not a blocker:** SERV-8 (quarantine restore), SERV-9
  (monitor pause cap) and SERV-10 (CSF testing-mode wording) are backlog
  product fixes that will edit `frontend/index.html` and possibly the cPanel
  page. If any of them moves to in-progress before this merges, whichever
  lands second rebases. Neither should be started in parallel tonight. The
  `C:/tmp/cpd-quarantine` and `C:/tmp/cpd-htaccess` worktrees may hold
  unmerged UI work. Wasooli checks them before starting.

## Open questions

None blocking. A1-A7 are decisions made under the user's instruction to
proceed unattended. Each one is reversible in a follow-up Z release.

## Implementation (Wasooli, 2026-12-04)

Branch `feat/app-design-matches-website` from `v4.39.1`, worktree `C:\tmp\cpd-design`.

**Conflict check before starting.** `C:/tmp/cpd-htaccess` changes nothing under
frontend/, cpanel/ or whm/. `C:/tmp/cpd-quarantine` is unmerged and edits
`frontend/index.html` and `frontend/js/app.js`. Its new markup uses
`var(--red)`, `var(--amber)`, `var(--txt2)`, `var(--txt3)` and `var(--blue)`, so
the old token names stay as aliases of the site tokens. That branch then renders
correctly in both schemes when it lands. Text conflicts in the same lines are
still possible, and whichever branch lands second rebases.

**What was done, by requirement**
- R1-R4: `scripts/render-app-icons.py` renders every app PNG from
  `website/assets/img/{logo,mark,favicon}.svg` with headless Chrome and Pillow.
  It reuses `render-site-icons.py`'s browser lookup and substitution. It
  renders all masters before writing anything, checks each one is non-blank,
  and re-opens every output to check its size. Dark variants use the 13-*-dark
  colours (#b9adff / #1fdca6, cut-out knobs). New files: `logo-dark.png`,
  `icon-dark.png` and `icon-64-dark.png`. `whm/serverscrub.png` is still 256,
  and the cPanel icon is 48x48 at 2.4 KB.
- Each light logo `<img>` has an `on-dark` twin. Both use `src=`, so
  `make-release.sh` stamps both with `?v=`; `<picture srcset>` would not be
  stamped. The dark block swaps them.
- R5-R8: `app.css` `:root` holds the site's tokens, values unchanged, plus
  `--ink-3`, `--rule-strong`, `--signal-bg`, `--on-bad` and the `--face*`
  faceplate family. There is one `prefers-color-scheme: dark` block, and it
  redefines every colour token. Each token carries its ratio, and the test
  recomputes the ratios. Mint fills `.btn-primary` only.
- R10-R14: display type for headings, numbers and buttons. The site's plates
  and radii are used. There is one faceplate per view: `.face` on the
  dashboard's Scanner Status card, which re-points the text and status tokens
  so its inline `var(--green)` etc. stay readable. There is a focus outline
  everywhere. The login shows the lockup at its natural ratio on `--alu`,
  with no glow.
- R15: the cPanel `.sscrub` variables now use the brand values, and there is
  still no `:root` and no dark block. `--paper`, `--mint*`, `--scrim` and
  `--lift` were added so that no literal is left outside the block.
- R18: the Inter `@import` and both preconnects are removed.

**Deviations, stated**
1. Charts do not use `getComputedStyle`. SVG colours are written as
   `style="stroke:var(--c-waf, currentColor)"` through `chartPaint()`, and the
   chart chrome uses `.ch-*` classes. The intent of R6 is met: there are no
   literals. An empty token still falls back to `currentColor`, as the failure
   case requires. A chart also follows an OS light/dark switch without being
   redrawn, which computed colours would not.
2. Two pre-existing CSS issues were changed because the reskin touched them.
   Both are called out here and in the CHANGELOG:
   - On the cPanel page, `.sscrub th, td` became `.sscrub th, .sscrub td`. The
     bare `td` padded every table in cPanel, and the new scoping assertion
     would otherwise need an allow-list entry for it.
   - `--bd` was never defined, and it is now an alias of `--rule`. Fourteen
     uses declared a border that never rendered. They now render as hairlines.
3. The "Update Now" button lost its inline amber-to-red gradient, so it is a
   plain mint `.btn-primary`. The flashing `.update-flash` button is
   `--warn`-tinted, not mint.
4. The framed-WHM escape page replaced its shield emoji with the mark, because
   R1 says no shield. Its link is now a `.btn-primary`.

**Tests edited (R17)**
- `tests/test_cpanel_menu_entry.php`: the three asserts for the old shield
  colours (`#00b03c`, `#001a3d`, `#0090f0`) now assert the new values.
- `tests/run-tests.sh` §4.3: "logo.png > 50000 bytes" measured the old raster
  shield, which was 188 KB. The new lockup is about 16 KB. The check now
  requires 2-64 KB **and** 731x128, read from the PNG header.

**New test:** `tests/test_design_tokens.php` (357 assertions). I checked that it
fails in each of these cases: a literal in app.js, a deleted icon-64.png, mint
on a badge, a 256px cPanel icon, and a light `--plate` in dark mode.

**Checked in the browser (docker panel, headless Chrome over CDP):** login,
dashboard, scanner and settings, in light and dark at 1280, and light at 768.
At 768 I also tried a non-condensed fallback for `--f-display`, and
`scrollWidth == innerWidth` on every view. No JS exceptions were thrown. The
only host requested was `localhost:8777`. The cPanel page (fallback wrapper,
not real Jupiter) renders byte-identically with the OS set to dark and to
light. This found one defect, which is fixed and has a test: the default
`.on-dark{display:none!important}` came after the dark block, so dark mode
showed no logo.

**Not done**
- Screenshots under `docs/findings/screenshots/`. That is Shakaal's acceptance
  step. My working shots are in the Wasooli session scratchpad.
- Real Jupiter, a WHM plugin list, and an install-then-upgrade icon check
  (acceptance criteria 3-5). This docker image has no cPanel.
- The 768px topbar nav scrolls horizontally inside the bar, so "Events" is
  partly hidden until you scroll it. The page itself does not overflow.
- The ~800 inline `style=""` attributes stay. They now resolve through the
  aliases. Moving them into classes would be a markup restructure that R16
  discourages.

**Look at hardest**
- Dark mode in views I did not open: WAF, firewall, IP reputation, events,
  modals and toasts. Any inline style that relied on the old dark-only
  `--bg0`/`--card` contrast with a hard-coded light text is the likely failure.
  I found none by grep, but did not click through every view.
- Light-on-light inside `.face` for anything JS writes with a colour that is
  not a token.
- The cPanel icon and WHM icon after install and upgrade in a real cPanel
  (cpsrvd icon caching).

**Results.** In docker, `run --rm test` passes 7065 assertions with 0 failing,
on PHP 7.4 and on PHP 8.2. The v4.39.1 baseline on 7.4 was 6708. Preflight on
Windows passes every check except the regression suite. There,
`test_learned_signatures.py` fails 7 "shape agrees between PHP and the
monitor" assertions, and it fails the same way on untouched v4.39.1 in this
worktree, so it comes from this machine and not from the change. It passes in
docker. `tests/run-tests.sh` passes 118 and fails 0.
