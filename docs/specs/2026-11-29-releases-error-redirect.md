# Errors under the exempt paths must not be redirected

**Asked for:** "4xx/5xx under /releases/, /serverscrub/, /.well-known/ on serverscrub.com are 301ed to https://www.serverscrub.com/404.shtml (or 403.shtml)."
(Quoted from the task handed to Dagdu by the main session.)
**Status:** ready-for-shakaal
**Size:** Z (fix)

## What the user is actually trying to achieve

`/releases/`, `/serverscrub/` and `/.well-known/` are promised to be never
redirected. Anything reading them must see the real 403/404, not a 301.

## What exists today

`website/htaccess.site`: two 301 rules, each exempting the paths by
`%{REQUEST_URI}`. On an error Apache runs an internal request for the
ErrorDocument (`/404.shtml`). Its REQUEST_URI is not exempt, so the rules fire
and the error leaves as a 301. Existing tests miss it because
`docker/site-apache-test.sh` sets no ErrorDocument.

Confirmed live 2026-11-29 (`/releases/latest/VERSION`, `/serverscrub/nope`,
`/.well-known/nope`) and reproduced in `serverscrub-waf:live`, httpd 2.4.37.
Live is nginx in front of Apache.

Two side effects:

- `verify_exempt` (`scripts/deploy-site.sh` 241-275) requires a 404 with no
  Location when no manifest is published. With an ErrorDocument set it gets a
  301, so a correct block is rolled back. The existing docker case
  "no manifest: 404 is a warning, exit 0" fails as soon as ErrorDocument is on.
- `status.html` fetches the apex cross-origin from www. The 301 ends at
  `www/403.shtml`, outside `/releases/`, so it gets no CORS header and the 403
  is reported as "could not tell".

## Decisions (measured in the container unless marked)

**D1. Condition: `RewriteCond %{ENV:REDIRECT_STATUS} ^$`, in both rules.**
Only the client's own request is redirected, never one Apache makes internally.

| Question | Finding |
|---|---|
| Visible to mod_rewrite in .htaccess? | Yes on 2.4.37, for a 403 raised at access control and for a 404. |
| Why not `!^[45]`? | A `/releases/` file that another .htaccess rewrites internally arrives with status 200. `!^[45]` still 301s it (`301 www/target.html`); `^$` serves it 200. |
| Does `^$` lose a wanted redirect? | Not in any case tried: `/`, `/nope`, `/sub`, `/sub/`, a page.php run through an Action handler, and a front controller below our block all still 301, because our rules run on the first pass. DirectoryIndex did not suppress `/` or `/sub/`. |
| Spoofing | `REDIRECT_STATUS: 404` and `Redirect-Status: 404` request headers change nothing. |
| Loops | It only removes redirects, so it cannot add one. |
| ErrorDocument is a missing file, a real file, a directory, or PHP via Action | Direct 403/404 on the requested host (directory and PHP tested for 404 only). |
| ErrorDocument is text | Direct 404; no internal request is involved. |
| ErrorDocument is a remote URL | Apache itself sends a 302. Not ours to fix. |
| ea-nginx | Reasoned, not tested: the internal redirect is inside Apache and nginx only sees its result. Acceptance 5 confirms it. |

**D2. One intended side effect.** A 403 Apache raises at access control (before
rewrite) for an ordinary path now answers 403 on the requested host instead of
301 to `www/403.shtml`. Ordinary missing pages are unchanged: `/nope` still
301s to `www/nope` first, then 404.

**D3. HSTS: no change.** HTTPS and Host belong to the client's request, so the
header is correct on error responses. `/serverscrub/` is an Alias outside the
docroot, so its errors carry HSTS only when an error page in the docroot is
served. Accepted.

**D4. CORS: fix it here.** With no error-page file D1 alone is enough (live
appears to be in this state: its www 403 carries the header). If `403.shtml`
exists, the header is lost. Extend the existing expr, on one line:

    "expr=%{REQUEST_URI} =~ m#^/releases(/|$)# || %{THE_REQUEST} =~ m#^[A-Z]+ /releases(/|[ ?])#"

THE_REQUEST is the client's original request line and survives the internal
request. It is safe: the header is `*` without credentials, on public content,
and a client can only influence its own response. Encoded or doubled-slash
paths go without the header when an error-page file exists; accepted.

## Requirements

1. Both RewriteRules in `website/htaccess.site` gain the D1 condition as their
   first RewriteCond. No existing line of either rule changes.
2. The CORS expr becomes the D4 form. The HSTS rule is untouched.
3. Comments: the header says the exemption also covers error responses and why
   (the ErrorDocument request has its own URI); the CORS comment says why
   THE_REQUEST is there. BEGIN/END and ss:www markers stay as they are.
4. `docker/site-apache-test.sh`:
   a. `ErrorDocument 403 /403.shtml` and `404 /404.shtml` at server level.
   b. DNS off: empty `/etc/resolv.conf` after the `dnf` line and before the
      first deploy, and assert before the "www NOT reachable" deploy that
      `getent hosts www.serverscrub.com` fails. Nothing after setup may
      contact a public host. Works with and without `--network none`.
   c. New section: 3 paths x http/https x 403/404 (12 cases) on the apex, each
      asserting the exact status and no Location. A 403 is a file or directory
      with `Require all denied`; `/serverscrub/` needs its own in the httpd
      config because it is an Alias. Run the 12 with no error-page files and
      again with `403.shtml` and `404.shtml` present.
   d. The `/releases/` 403 and 404 carry exactly one
      `Access-Control-Allow-Origin: *` with and without those files;
      `/serverscrub/nope`, `/.well-known/nope` and www `/nope` carry none.
   e. Unchanged: `/nope` on http and on https apex 301s to
      `https://www.serverscrub.com/nope`; https www `/nope` is 404; a spoofed
      `REDIRECT_STATUS: 404` header on `/` still 301s. Plus: a `/releases/`
      path internally rewritten to a docroot page is 200 with no Location.
   f. www-disabled variant: http `/releases/nope` is 404 with no Location,
      http `/nope` 301s to the https apex.
   g. The new section removes its fixtures before later sections run.
5. `tests/test_site_redesign.py` section 7 (lines 256-270): for each rule also
   assert the D1 condition, and assert the CORS expr has both REQUEST_URI and
   THE_REQUEST. The existing pins stay valid unchanged. No change needed in
   `website/check-site.py`, `tests/test_ui_wiring.php` or
   `scripts/deploy-site.sh`.
6. CHANGELOG: one entry under `[Unreleased]` / `### Fixed`, directly after the
   "`deploy-site.sh` left `status.html` owned by root" entry (NOT at the end of
   Fixed, where `fix/website-honest-claims` adds its own). No VERSION change,
   no version heading.

## Merge compatibility

Checked against b6a86b9. `feat/site-logo-switch-s` (cb8180d) and
`fix/website-honest-claims` touch none of `htaccess.site`,
`site-apache-test.sh` and `deploy-site.sh`, and merge cleanly with each other.
Overlaps: `tests/test_site_redesign.py` (their last hunks end near original
line 238; ours is 256-270) and `CHANGELOG.md` (honest-claims only;
requirement 6). Keep edits inside those areas.

## Explicitly out of scope

- Whether `/releases/latest/` should be 403. Noted: it is 403 live today.
- The `status.html` banner.
- Noted, not fixed: `verify_exempt` prints "(not redirected)" for any 3xx under
  `/.well-known/` or `/serverscrub/` whose Location is not that same path, so
  it passes this very bug. Follow-up.
- Publishing 403/404 pages; nginx configuration.

## Failure behaviour

- mod_rewrite or mod_headers missing: IfModule guards unchanged, no 500.
- `REDIRECT_STATUS` set in httpd's own process environment or by a server-level
  SetEnvIf would disable the redirects. Not known to happen on cPanel;
  acceptance 5 would show it.

## Resource bounds

One string comparison per rule and one extra regex per response. No filesystem
or network work.

## Acceptance criteria

1. With the tests changed and `htaccess.site` unchanged, the docker script
   fails: all 12 cases of 4c in both passes, and "no manifest: 404 is a
   warning".
2. With the fix: 0 failures, run both normally and with `--network none`.
   (Prototype, 2026-11-29: the existing 94 cases with ErrorDocument on and DNS
   off gave 93/1 on the old block and 94/0 on the new one.)
3. Mutations: `!^[45]` in place of `^$` fails the rewritten-path case of 4e;
   dropping the THE_REQUEST half fails 4d; dropping the condition from either
   rule alone fails 4c.
4. `tests/test_site_redesign.py` and `website/check-site.py` pass; a trial
   merge with both branches has no conflicts and the tests still pass.
5. Post-deploy (nothing changes live until `deploy-site.sh` runs on prod):
   `curl -sI` of `/releases/nope`, `/releases/latest/VERSION`,
   `/serverscrub/nope`, `/.well-known/nope` on both schemes shows 403/404 and
   no Location; `http(s)://serverscrub.com/nope` is still 301 to www;
   `/releases/latest.json` is still a direct 200.

## Open questions

None blocking.

## Implementation notes (Wasooli, 2026-11-29)

- `docker/site-apache-test.sh`: 160 passed / 0 failed with Docker networking
  and with `--network none`; 120 / 40 with the old `htaccess.site` (all 24 runs
  of 4c and "no manifest: 404 is a warning" among the 40). `--network none`
  needs an image that already has mod_ssl and openssl (the script skips `dnf`
  when both are installed); the script header shows how to make one.
- Mutations: `!^[45]` fails 5 (the rewritten path), no THE_REQUEST fails 4
  (ACAO with error pages), http rule without the condition fails 16, https rule
  without it fails 31 (it also catches the http internal requests, because a
  second redirect rule sees them).
- `tests/test_site_redesign.py` 173 / 0 (170 / 3 on the old block). Docker
  suite 5953 passed against a baseline of 5949.
- Beyond the letter of requirement 4: the 4e checks run in both passes, the
  spoof check also covers `Redirect-Status`, and two body checks prove that the
  error page and the rewrite target were really served.
- The script does not cover an ErrorDocument that is a directory, PHP, text or
  remote; those were measured for D1 and are not regression-tested.
- Look hardest at: live ea-nginx (acceptance 5), which no container covers.
