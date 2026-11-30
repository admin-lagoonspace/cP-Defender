# Website logo "Switch S" and its colour scheme

**Asked for:** "the user likes the website's design (layout, type, structure stay) but wanted a new logo, and allowed a full colour scheme change. From 14 options they chose number 13 'Switch S' with its palette." (as relayed by the launching session)
**Status:** built, ready-for-shakaal
**Size:** Z (restyle of a shipped site). Website only: no version bump, no VERSION/manifest edits, no plugin release.

## What the user is actually trying to achieve

Keep the site they like, replace the identity they do not. A visitor should see one brand: the two-switch mark, indigo lettering and mint action buttons. The picked preview showed indigo nav text and a mint "Order now" on `#f2f1ff`; that must be recognisable on the live page.

## What exists today (b6a86b9)

- `website/assets/css/site.css:15-38` colour tokens; hex is allowed only in `:root` (`check-site.py` fails otherwise).
- `logo.svg` (254x32), `mark.svg`, `favicon.svg` (the last two identical, 32x32). Rasters come from `scripts/render-site-icons.py`, which flattens `icon-180` on `INK = (0x1B,0x24,0x30)`.
- Each of the five pages has exactly six brand lines: icon svg, icon png, apple icon, stylesheet (lines 9-12; `status.html` 10-13), header `<img>` (23/24) and footer `<img>`.
- No `theme-color`, web manifest, `og:image`/`twitter:image`, inline `<svg>`, page `<style>`, `style=""` or JS colour in any page. `status.html` JS sets classes only. Nothing to change there; adding any of them is out of scope.
- No dark mode on the site (no `prefers-color-scheme`), so the lockup is always on a light ground (`--alu` masthead, `--alu-2` footer).
- Live headers for css/svg/ico/html: `Last-Modified` only, no `Cache-Control`, no `ETag`. Browsers therefore cache heuristically (about 10% of the file's age).
- `check-site.py` `local_path()` already strips `?query`, so versioned URLs still match the manifest.
- Wordmark: lowercase "serverscrub" against "ServerScrub" in text and `alt`. Same spelling; the case difference is accepted. No text changes.

## Decisions

- **D1. Knobs are real cut-outs** (one `path` per switch, `fill-rule="evenodd"`), not ground-coloured circles. A painted knob is wrong on the footer (`--alu-2`), in any browser tab, and anywhere else.
- **D2. Token names are kept**, values change; smallest diff. `--signal` = indigo on light grounds, `--led` = lavender on dark grounds, i.e. the two "ink" colours of the chosen palette. Comments that describe the old colours are fixed. Four tokens are added, for the action colour only.
- **D3. Mint means "act", never "healthy".** Links, LEDs, focus and step numbers do not use it; lavender LEDs also avoid lights on the hero reading as a live "all green" status.
- **D4. Dark faceplate and body text share `--ink` `#16103f`** (the palette's dark ground), as they share one token today. Indigo `#3a1fd1` is for lettering that identifies or acts: wordmark, nav, links.
- **D5. `logo.svg` and `mark.svg` must not contain a `prefers-color-scheme` rule.** In an `<img>` it would follow the visitor's OS and turn the wordmark lavender on the pale page (`#b9adff` on `--alu` is under 2:1). Only `favicon.svg` has one. No dark lockup is shipped, since no page places the lockup on a dark ground; the dark source stays in `docs/design/`.
- **D6. Raster favicons use one compromise violet.** PNG/ICO cannot respond to a dark tab and indigo is 1.32:1 on Chrome's `#35363a`. `#7c69ff` is the balance point (R6). It is used in `favicon.png` and `favicon.ico` only, never in CSS.

## Requirements

### Logo and icons

R1. `assets/img/logo.svg`: from `13-lockup-light.svg`, D1 applied, `viewBox="0 0 182.65 32" width="182.65" height="32"` (contents in `<g transform="scale(.5)">`, wordmark path data unchanged). Fills exactly `#3a1fd1` (top switch, wordmark) and `#00c08b` (bottom switch). `<title>ServerScrub</title>`, a short comment naming the source, no `<text>`, no stroke, at most 8 KB.

R2. `assets/img/mark.svg`: the same two switches, `viewBox="0 0 32 32"`. In the source's 64 grid (halve it, or use a scale group):

    M15.5 5H48.5A12.5 12.5 0 0 1 48.5 30H15.5A12.5 12.5 0 0 1 15.5 5ZM48.5 9.5A8 8 0 1 0 48.5 25.5A8 8 0 1 0 48.5 9.5Z
    M15.5 34H48.5A12.5 12.5 0 0 1 48.5 59H15.5A12.5 12.5 0 0 1 15.5 34ZM15.5 38.5A8 8 0 1 0 15.5 54.5A8 8 0 1 0 15.5 38.5Z

R3. `assets/img/favicon.svg`: redrawn on whole pixels at 16, `viewBox="0 0 32 32"` (looked at in Chrome at 16 and 32 on white, `#dee1e6`, `#35363a`, `#202124`):

    M8 2H24A6 6 0 0 1 24 14H8A6 6 0 0 1 8 2ZM24 4A4 4 0 1 0 24 12A4 4 0 1 0 24 4Z
    M8 18H24A6 6 0 0 1 24 30H8A6 6 0 0 1 8 18ZM8 20A4 4 0 1 0 8 28A4 4 0 1 0 8 20Z

Light `#3a1fd1` / `#00c08b`; inside an SVG `<style>`, `@media (prefers-color-scheme: dark)` gives `#b9adff` / `#1fdca6`.

R4. `scripts/render-site-icons.py` remains the only writer of rasters, and gives:

| File | Drawing | Colours | Ground |
|---|---|---|---|
| `favicon.png` 32 | favicon.svg shapes | `#7c69ff` / `#00c08b` | transparent |
| `favicon.ico` 16 + 32 | favicon.svg shapes | same | transparent |
| `mark-64.png` | mark.svg | `#3a1fd1` / `#00c08b` | transparent |
| `icon-180.png` | mark.svg at 132 px, centred | `#3a1fd1` / `#00c08b` | opaque `#f2f1ff` |

Headless Chrome may report a dark scheme, so the script must substitute explicit colours and remove the media rule before rasterising. The ICO's 16 px frame is downsampled from the 512 master, not from the 32. A substitution that matches nothing must abort. The empty-image check stays. Update its docstring.

R5. Sizes shown (equal in the HTML attributes and `site.css`): header 205x36; header at 559px and below 183x32 (CSS only); footer 228x40. The narrow masthead may be at most 8px taller than today; at 560px and up its height must not change.

R6. Icon contrast. Lavender on `#202124` 8.04, on `#35363a` 6.02. Indigo on white 9.14, on `#dee1e6` 6.97. Raster violet `#7c69ff`: white 3.95, `#202124` 4.08, `#35363a` 3.06, `#dee1e6` 3.01. Mint `#00c08b`: `#202124` 6.83, `#35363a` 5.12, white 2.36, `#dee1e6` 1.80. The mint bar is part of a logotype (exempt from WCAG contrast); the violet/indigo bar carries the 3:1.

### Tokens

R7. `:root` values. Tokens not listed stay.

| Token | New | Old | Role |
|---|---|---|---|
| `--alu` | `#f2f1ff` | `#e8ebee` | page |
| `--alu-2` | `#e4e1fa` | `#dde1e6` | inset bands, footer, code |
| `--plate` | `#fbfaff` | `#f6f7f8` | raised light surfaces |
| `--ink` | `#16103f` | `#1b2430` | text, dark faceplate and band |
| `--ink-2` | `#4c4673` | `#4a5563` | secondary text |
| `--rule` | `#cbc6ea` | `#c3c9d1` | hairlines (decorative) |
| `--signal` | `#3a1fd1` | `#2747d0` | links, nav, focus on light |
| `--signal-2` | `#2a149e` | `#1d37a6` | link hover |
| `--on-ink` | `#f2f1ff` | `#e8ebee` | text on dark |
| `--on-ink-2` | `#b9b3dd` | `#a9b3bf` | secondary text on dark |
| `--led` | `#b9adff` | `#6e94ff` | links, lights, focus on dark |
| `--vent` | `#2c2463` | `#2c3644` | perforation, borders on dark |
| `--screw` | `#3d3480` | `#3a4555` | screw heads |
| `--ok` | `#2e6614` | `#1d6b37` | status ok |
| `--ok-bg` | `#e6f2d9` | `#e3f1e7` | |
| `--warn`, `--bad`, their `-bg` | unchanged | | |
| `--mint` (new) | `#00c08b` | | primary button fill on light |
| `--mint-2` (new) | `#1fdca6` | | its hover; fill on the dark plate |
| `--on-mint` (new) | `#03261c` | | text on either mint |
| `--mint-edge` (new) | `#007a59` | | 1px button border on light |

R8. Rules that change. No other selector or property changes.
- `.btn-signal`: `background: var(--mint); color: var(--on-mint); border-color: var(--mint-edge)`. Hover: `background: var(--mint-2)`, text `--on-mint`.
- `.plate .btn-signal`: `background: var(--mint-2); border-color: transparent`. Hover: `background: var(--mint)`.
- `.bar nav a:not(.btn)` and its hover: text `var(--signal)` (was `--ink`).
- `.brand img`, its max-width 559px variant and `.foot-brand img`: sizes of R5.

R9. The only colour literals outside hex tokens, all in `site.css`:
- line 54 `--lift` and line 152 `.plate` shadow, `rgba(27, 36, 48, ..)` becomes `rgba(22, 16, 63, ..)`, same alphas;
- line 209 `.led` glow, `rgba(110, 148, 255, ..)` twice, becomes `rgba(185, 173, 255, ..)`, same alphas;
- neutral black/white rgba at 53, 54 (white part), 180, 181, 208, 285, 294 stay.
- SVG hex is in the three SVGs, all replaced by R1-R3.

R10. Comments: the file header ("Brushed-aluminium page, graphite faceplates"), "graphite" on `--ink`/`--led`, and every ratio in the token comments take the new meaning and the R12 numbers. Add one line stating D3. The metaphor names (plate, vent, screw, led) stay.

R11. **Where mint may be used** (`--mint`, `--mint-2`): as the fill of `.btn-signal`, and in the logo/icon files. Nowhere else. On light grounds it may never be text, an icon, a link, a rule or a focus ring, and as a fill it must carry `--on-mint` text and the `--mint-edge` border. It may never appear in an `.st-*` or `.is-*` rule. No page text uses it.

### Contrast (WCAG 2.x relative luminance, computed)

R12. Text, at least 4.5:1:

| Text | Ground | Ratio |
|---|---|---|
| `--ink` | `--alu` / `--alu-2` / `--plate` | 15.93 / 13.94 / 17.14 |
| `--ink-2` | `--alu` / `--alu-2` / `--plate` | 7.73 / 6.77 / 8.32 |
| `--signal` | `--alu` / `--alu-2` / `--plate` | 8.19 / 7.16 / 8.80 |
| `--signal-2` | `--alu` / `--alu-2` | 11.11 / 9.72 |
| `--on-ink` | `--ink` / `--vent` / `--screw` | 15.93 / 12.21 / 9.39 |
| `--on-ink-2` | `--ink` / `--vent` / `--screw` | 8.94 / 6.86 / 5.27 |
| `--led` | `--ink` / `--vent` / `--screw` | 8.88 / 6.81 / 5.24 |
| `--on-ink`, `--on-ink-2`, `--led` | `.band .cmd` (composites to `#100c2d`) | 16.90 / 9.49 / 9.42 |
| `--ink` (step numbers in band) | `--led` | 8.88 |
| `--on-mint` | `--mint` / `--mint-2` | 6.87 / 9.13 |
| `--ok` | `--plate` / `--ok-bg` | 6.68 / 5.97 |
| `--warn` | `--plate` / `--warn-bg` | 6.09 / 5.41 |
| `--bad` | `--plate` / `--bad-bg` | 6.29 / 5.31 |
| `--ink-2` | `--ok-bg` / `--warn-bg` / `--bad-bg` | 7.43 / 7.39 / 7.02 |
| `--ink` | `--ok-bg` / `--warn-bg` / `--bad-bg` | 15.31 / 15.22 / 14.46 |

Non-text, at least 3:1: focus `--signal` on `--alu` 8.19, `--led` on `--ink` 8.88; `--mint-edge` on `--alu` 4.79, `--alu-2` 4.19, `--plate` 5.15; on the plate, `--mint-2` on `--ink` 10.04 and `--mint` on `--ink` 7.55. Mint itself on `--alu`, `--alu-2` and `--plate` is 2.11, 1.85 and 2.27, hence R11. Indigo on `--ink` is 1.95: never use `--signal` on a dark ground. `--rule` (1.47 on `--alu`), `--vent` (1.30) and `--screw` (1.70 on `--ink`) are decorative and carry no meaning, as today.

R13. Status green stays apart from mint: `--ok` hue 101 against mint hue 163, always as text or border with its own wording, never as a filled button.

### Delivery

R14. Cache busting. On all five pages the stylesheet, `favicon.svg`, `favicon.png`, `icon-180.png` and both `logo.svg` URLs get `?v=` plus the first 8 hex digits of the file's SHA-256. Text files (`.css`, `.svg`) are hashed after CRLF to LF, so a Windows checkout agrees with Linux. `check-site.py` fails if any of these references lacks `v` or has a stale one, so this cannot rot. Filenames do not change (outside links, manifest). `/favicon.ico` is fetched by browsers without a query and may stay old in a cache until it expires: accepted.

R15. `htaccess.site` is **not** changed; no new cache headers. `/releases/`, `/serverscrub/` and `/.well-known/` stay unredirected. `deploy-site.sh` needs **no** manifest change: same paths, same arrays. Nothing is published by Wasooli.

R16. HTML edits are exactly the six brand lines per page (R5 sizes, R14 versions). Branch `fix/website-honest-claims` (547af88) changes HTML only from line 58 down in the content sections and adds a block to `tests/test_site_redesign.py` after line 163. Do not touch those ranges or take its content. Do not edit CHANGELOG.md (that branch does, and nothing here ships in the plugin).

R17. Tests that encode the old identity are updated, not deleted:
- `tests/test_site_redesign.py:180` icon link exact string: tolerate `?v=`.
- The stroke test there (`sw = ...`, about line 226) is keyed to `#1b2430`: replace with no stroke, fills exactly the R1 pair, no `<circle>`, no `prefers-color-scheme` in logo/mark, present in favicon.
- The aspect-ratio regex there (`logo\.svg"`) would match **nothing** once `?v=` is added and pass vacuously: fix it and assert exactly two matches per page.
- `seeded('a hex colour outside the :root tokens')` would fail merely because the hash is stale; assert the intended message in the output. Add seeds: missing `v`, stale `v`. `check-site.py` also enforces R11 (`var(--mint)` / `var(--mint-2)` only in `.btn-signal` rules), with a seed.
- `tests/test_cpanel_menu_entry.php:176` `src="/assets/img/logo.svg"`: tolerate `?v=`. Nothing else in it changes.

R18. The R12 ratios are asserted in `tests/test_site_redesign.py` by parsing `site.css` and computing luminance for every R12 token pair, so a later token edit that breaks contrast fails.

## Explicitly out of scope

Copy, layout, type, spacing; plugin icons and `frontend/images/*`; dark theme; OG image, theme-color, manifest; htaccess, redirects, Cache-Control; deploy; the honest-claims changes; `scripts/prep-logo.py`.

## Failure behaviour

- **Visitor has old HTML cached:** it asks for the unversioned `logo.svg`/`site.css`. Worst case is the new lockup letterboxed (SVG `meet`, not squeezed) in the old 222x28 box, or old CSS with the new logo, until the HTML expires. New HTML can never meet old CSS.
- **Browser without SVG favicons or the media query:** gets the raster violet icon, 3:1 on every ground in R6.
- **SVG fails to load:** the existing `alt` text shows.
- **No Chromium on the build machine:** the renderer aborts, existing PNGs untouched.

## Resource bounds

Static files only, no new requests. `logo.svg` at most 8 KB, each PNG at most 20 KB (existing tests), `site.css` growth under 1.5 KB. No server process, cron or filesystem walk.

## Acceptance criteria (Shakaal)

1. `python website/check-site.py` exits 0; `tests/test_site_redesign.py`, `tests/test_cpanel_menu_entry.php` and the rest of the suite pass through `docker/compose.yml` (`test` service). `docker/site-apache-test.sh` passes as run per its header: deploy, redirects, `/releases/` etc. unredirected, all assets 200.
2. Mutation: editing one byte of `site.css` without changing `v` makes check-site fail; setting `--ink-2` to `#9a96b8` makes the contrast test fail; `color: var(--mint)` on any non-button rule fails.
3. Browser, all five pages, at 1440x900, 768x1024 and 375x812, served from docker, not `file://`: no console error, no 404, no horizontal scroll. Screenshots before (b6a86b9) and after show identical layout; masthead height per R5 measured with `getBoundingClientRect`.
4. Contrast measured in the browser: for every visible text node on every page, computed colour against the effective (composited) background is at least 4.5:1, or 3:1 at 24px and up / 18.66px bold and up. Include hover and focus of nav, links and both buttons, the skip link, and status.html forced into ok, warn and bad. Report the minimum found per page. Gradients: take the worst stop.
5. Mint pixels: walking computed styles, `rgb(0, 192, 139)` / `rgb(31, 220, 166)` occurs only as `.btn-signal` background. The primary button border on light is `rgb(0, 122, 89)`.
6. Cut-outs: `logo.svg` and `mark-64.png` composited on white, `#16103f` and `#ff0000` show the ground through both knobs (sample the centre pixel of each).
7. Favicon: `favicon.svg`, `favicon.png` and both ICO frames at real 16 px and 32 px, on white, `#dee1e6`, `#35363a`, `#202124`. At 16 px two separate bars with at least one fully clear row between them, and each knob centre visibly the ground, top knob right, bottom knob left. With emulated dark scheme, `favicon.svg` is lavender while the header `logo.svg` stays indigo (D5).
8. `icon-180.png` has no alpha, corner pixel `#f2f1ff`, mark centred within 1px. Re-running the renderer, with the OS in dark mode too, reproduces the same pixels.
9. Cache: load at b6a86b9, serve this branch at the same origin, normal navigation to a page whose HTML is revalidated: new CSS and logo without a hard refresh.
10. `git diff --stat b6a86b9` touches only `website/`, `scripts/render-site-icons.py`, the two tests, this spec and `docs/design/`; nothing in `frontend/`, `backend/`, VERSION, CHANGELOG, `htaccess.site` or `deploy-site.sh`. `git merge-tree` with `fix/website-honest-claims` shows no conflict, and the merged tree passes 1.

## Open questions

None blocking. For the owner to know, not to answer before the build:
- Assumption: body text and headings use the dark navy `#16103f`; indigo is kept for wordmark, nav and links. The preview had no body text to settle it.
- The wordmark is outlined from Segoe UI Variable, a Microsoft font. Whether its licence allows outlines in a logo was not checked, and it matters if the mark is ever registered.
- On 2026-11-29 the live index, features, install and pricing pages were byte-identical to b6a86b9. If honest-claims is deployed first, deploy the merge of both, not this branch alone.

## Build notes (Wasooli, 2026-11-29)

Built as specified, with one requirement that could not be met as written.

- **R5 contradicts itself between 560 and about 655px.** The bar already wraps to two rows there, so its height includes the logo's. Measured on all five pages: 560, 580, 600, 620px go from 116.2 to 124.2 (+8). At 640px the narrower logo lets the bar fit one row: 116.2 to 76.2. From 660px up it is 76.2 before and after; at 559px and below +6. Holding the height would need a second size or a wider breakpoint, which R5 and R8 exclude. For the lead to decide.
- The exact-divisor icon sizes are box-averaged, not LANCZOS, so the two rows between the 16px bars stay fully clear. `icon-180` (132px mark) stays LANCZOS.
- `check-site.py` versions every `assets/` file a page loads, not only the five named ones, so a later addition cannot escape.
- Not covered: status.html was checked with its CDN and GitHub reads blocked, and its three states by forcing the classes.
