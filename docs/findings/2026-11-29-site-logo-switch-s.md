# Test run — 2026-11-29, website logo Switch S

**Build:** f172173 on feat/site-logo-switch-s (base b6a86b9). Website only, no version bump.
**Environment:** compose `test` service, AlmaLinux 8, PHP 7.4 and 8.2, python 3.6.8 (image built
2026-11-20, not rebuilt); httpd 2.4.37 in `serverscrub-waf:live`; site served by `httpd:2.4-alpine`;
headless Chrome driven over CDP. Throwaway clones, all containers and browsers removed afterwards.
**Verdict:** PASS WITH CAVEATS

The shipped files are right. No blocker and nothing wrong on any page. The caveats are a live redirect
defect this commit neither causes nor worsens (1), and gaps in what would catch a later mistake (2-4).

R5 is judged as relaxed by the lead: +8px at 560-620px is accepted.

## Not tested

- The real production deploy, cPanel/EA Apache, nginx in front of it. Production was only read (GET/HEAD).
- Firefox, Safari, iOS home-screen icon, Windows high-contrast. Chrome only.
- The icon in an actual tab strip: headless has none. Each file was rendered in a page at 16 and 32.
- DPR other than 1, print, zoom.
- Live status.html from the real origin (www): read cross-origin from 127.0.0.1 instead.
- "Too old" `/favicon.ico` in a visitor's cache (accepted in R14).
- Upgrade, panel UI, scans: not touched by this commit.

## Findings

### 1. Production 301s error responses under /releases/ and /.well-known/ — major, pre-existing, not this commit
**What happens:** a 403 or 404 on the apex under an exempt path is redirected to www.
`/releases/latest.json`, `get.sh`, `dist/`, the published zip and `/serverscrub/` are 200 and not redirected.
**Reproduce:**

    curl -sI https://serverscrub.com/releases/latest/VERSION
      301 -> https://www.serverscrub.com/403.shtml
    curl -sI https://serverscrub.com/releases/anything-missing
      301 -> https://www.serverscrub.com/404.shtml
    curl -sI https://serverscrub.com/.well-known/anything-missing
      301 -> https://www.serverscrub.com/404.shtml

**Cause:** with `ErrorDocument 403 /403.shtml`, Apache makes an internal request for `/403.shtml`, which is
not under an exempt path, so the rewrite fires on it. Reproduced in docker with b6a86b9's `htaccess.site`;
removing the ErrorDocument lines gives a plain 403/404. `site-apache-test.sh` has no ErrorDocument, so it
cannot see this. `htaccess.site` is identical in f172173.
**Effect:** update.sh (`-L`) ends on a 404 and UpdateChecker sees a non-200, so neither reads wrong data.
The redirect carries no CORS header, so status.html logs a console error and shows "could not tell" for
the extracted tree instead of the 403. It also breaks the stated rule that these paths are never
redirected, and `deploy-site.sh`'s "latest.json missing is a 404 warning" case would be a 301 in production.
**Also:** `/releases/latest/` itself is 403 in production, so `latest/VERSION` cannot be read by anybody.
**Expected:** the rules skip internal error requests (for example `REDIRECT_STATUS`), and the apache test has ErrorDocument on.

### 2. The renderer can publish a broken-image icon as favicon.png and exit 0 — minor
**What happens:** if the SVG does not load, Chrome draws its broken-image glyph. That is not fully
transparent, so the "empty image" check passes and favicon.png (162 bytes, pale grey, looks blank) and
favicon.ico are overwritten.
**Reproduce:** in a scratch clone remove `xmlns="..."` from favicon.svg, run `scripts/render-site-icons.py`: exit 0.
Refresh `?v=`: `check-site.py` is clean and `tests/test_site_redesign.py` says 214 passed, 0 failed.
**Expected:** abort unless the bar colours are present at known pixels. The check predates this commit.

**The builder's one blank favicon.png.** Not reproduced with the committed file: 300 loads
(150 each at 16 and 32, half via decode(), half via onload) gave one identical pixel sum per size; 12 of 12
fresh-profile screenshots of it showed the bars; PNG chunk CRCs are valid; the renderer gave identical bytes
in 5 runs. Two ways to see a blank do exist: reading the image before it has decoded (reproduced: pixel sum 0),
and the broken-image path above. Which one the builder hit is not known. A visitor's browser repaints after
decode, so the first cannot leave a blank icon; the second cannot happen without a bad SVG at build time.

### 3. No test looks at the raster pixels — minor
Mutations that survived (hashes refreshed): the old favicon.png, favicon.ico, icon-180.png or mark-64.png put
back one at a time; a fully transparent favicon.png. Dimensions and alpha mode are checked, the drawing is not.
A stale `?v=` does catch an unversioned swap of a referenced file, but favicon.ico and mark-64.png are not
referenced by a page, so nothing guards them.

### 4. Smaller test gaps — minor
Survived: favicon.svg's dark colour changed to `#16103f`; `fill-rule="evenodd"` dropped from one of logo.svg's
two bars (the knob fills in; one remaining occurrence satisfies the check); the narrow `.brand img` squeezed
to 183x26; nav text set to `--rule`, 1.47:1 (the test covers token pairs, not which rule uses them);
`VAR(--mint)`, `rgb(0, 192, 139)`, and a second token with mint's value.
None of these is in the shipped files: checked in the browser below.

### 5. site-apache-test.sh's 4 failures — test environment, not a defect
Identical on b6a86b9 and f172173 (90 passed, 4 failed, same four lines). The "www not reachable" case only
removes www from the container's hosts file. www has public DNS since 2026-11-27, so the name resolves to the
real production server (51.68.163.24), whose certificate is valid, and the probe correctly says usable.
With `--network none`: **94 passed, 0 failed on both commits.** The script should isolate DNS for that case;
until then its result depends on the internet and it contacts production.

### 6. Pre-existing on status.html — minor
The banner says "Nothing is outstanding" in green while one row says "could not tell". The verdict also took
14.7s because it downloads both archives in full. Unchanged by this commit.

## What passed

- **Suite:** PHP 7.4: base 5949, head 5994, merged 6061 assertions, 0 failed. PHP 8.2 head: 5994. `check-site.py` clean on all.
- **Deploy in docker, real Apache:** every asset installed and owned by serversc; `/releases/`, `/.well-known/`
  unredirected on good requests; rollback paths hold. `htaccess.site` and `deploy-site.sh` unchanged.
- **Layout:** 5 pages at 1440, 768, 660, 640, 620, 600, 580, 560, 559, 375, 320, before and after: no horizontal scroll,
  no broken image, no 404; block positions below the masthead identical except status.html, whose live content varies.
  Only console error is finding 1.
  Masthead before/after: 76.2/76.2 from 660 up; 640: 116.2/76.2 (now one row); 560-620: 116.2/124.2; 559 and below: 109.4/115.4.
  Looked at 600: clean two rows, nothing clipped or crowded.
- **Contrast, computed in Chrome, worst gradient stop:** minimum index 5.27, features 5.27, pricing 5.27, install 6.77,
  status 6.68; is-ok 5.97, is-warn 5.41, is-bad 5.31. Focus+hover text minimum 6.87. No failure. (Skip link forced to
  hover without focus is 1.43, but it is off screen then; focused it is 15.93.)
- **Focus:** all 18 tab stops on index show a 3px ring; worst ring against its ground 5.24.
- **Mint:** computed styles on all elements and pseudo-elements: only `.btn-signal` background. Light border `rgb(0, 122, 89)`.
- **Icons:** favicon.png 32 RGBA; ico 16+32, 32-bit; mark-64 RGBA; icon-180 RGB, no alpha, corner `#f2f1ff`, margins
  28/28/32/32. Knobs show white, `#16103f` and red. svg, png and ico at 16 and 32 on four grounds: two bars, clear rows
  between (7, 8 at 16px), top knob right, bottom knob left. Emulated dark: favicon.svg lavender, header logo stays indigo.
  Renderer repeats byte for byte, also with Chrome forced dark; a changed or missing bar aborts it.
- **Live status.html:** 4.37.12, banner is-ok in the new olive green, archives available. Readable.
- **Cache:** same origin, no ETag or Cache-Control, aged files: revalidated HTML brings the new CSS and logo without a hard
  refresh. Cached HTML keeps the whole old look, never a mix.
- **Mutations caught:** css, logo and png byte changes, missing and stale `v`, `v` in the wrong parameter, 8 mint misuses,
  hex outside `:root`, weak `--ink-2` and `--warn-bg`, button rules, logo sizes, scheme rules, an asset dropped from the
  manifest. A CRLF checkout correctly still passes.
- **Merge with fix/website-honest-claims (547af88):** clean in merge-tree and in a scratch clone; check-site clean, 281 site
  tests, full suite, and contrast/mint re-measured in the browser on the merged pages with no failure.
- **Leftovers:** no old token hex, rgba, "graphite", "aluminium", old logo size or unversioned asset reference under `website/`.
- **Live site** is still byte-identical to b6a86b9 (index, features, pricing, install, status, css, logo, ico).
- Diff scope as AC10, plus the builder's screenshots in `docs/findings/`. Six lines per page.
