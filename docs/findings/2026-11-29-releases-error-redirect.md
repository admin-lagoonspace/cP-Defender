# Test run: errors under the exempt paths, 2026-11-29

**Build:** f3f4333 on fix/releases-error-redirect (parent 90ae184, base b6a86b9)
**Environment:** AlmaLinux 8, httpd 2.4.37 + mod_ssl (plus httpd 2.4.71, nginx 1.27 and ModSecurity 2 for spot checks), PHP 7.4 / 8.2, python 3.6.8
**Verdict:** PASS WITH CAVEATS. No blocker, no major. The caveats are the untested list and minors 1 and 2.

## Not tested

- Real ea-nginx, ea-apache24, PHP-FPM / LSAPI / suPHP handlers, WHM. Acceptance 5 is a post-deploy check: **the fix is not live**. A HEAD of production today still gives 301 to www/404.shtml for a missing /releases/ file.
- status.html in a browser reading a cross-origin 403 (only the response header was checked).
- What the live docroot holds (other rules, password-protected directories, error pages, a /releases/.htaccess). The live file was not read.
- LiteSpeed, HTTP/2, real AutoSSL validation, ModSecurity with the real rule set (two one-line rules were used).
- A real PHP error document: a CGI shell script stood in for it.
- cpsrvd, WHM AppConfig, LiveAPI, real Exim, real ClamAV, scale: no container covers them.

## Findings

### 1. A Basic-auth 401 on an ordinary path is now sent over plain HTTP: minor

**What happens:** `http://serverscrub.com/auth/f.txt` (directory with `Require valid-user`) was 301 to www/401.shtml and is now a direct 401, so a browser prompts and would send the password in clear over http. HSTS helps only browsers that already saw https on that host. D2 in the spec names 403 only.
**Reproduce:** put an AuthType Basic .htaccess in a docroot subdirectory, request it on http with the old and the new block.
**Expected:** stated in the spec, and the live docroot checked for password-protected directories (not checked by me). The old block made such a directory unusable over http and over the apex, so this exposes a case that did not work before.

### 2. D2's side effect is wider than the spec says: minor (documentation)

Anything Apache refuses before our rules run now answers on the requested host and scheme, on ordinary paths too:

| Case (http or https apex) | Old | New |
|---|---|---|
| Require denied; a request for .htaccess | 301 www/403.shtml | 403 |
| ModSecurity deny 403, phase 1 and 2 | 301 www/403.shtml | 403 |
| Basic auth | 301 www/401.shtml | 401 |
| broken subdirectory .htaccess | 301 www/500.shtml | 500 |

The new answers are the honest ones (a WAF deny used to leave as a redirect). Side effects: these responses are no longer upgraded to https, and anything that counts Apache 403 responses (for example CSF LF_APACHE_403, if enabled) may see more of them; not checked on the server. Ordinary 404s are unchanged (301 to www first).

### 3. A rewrite rule placed ABOVE our block loses the canonical redirect: minor

**Reproduce:** `RewriteRule ^foo$ /bar.html [L]` above BEGIN. Old: 301 to www/bar.html. New: 200 on http and on the apex. Below the block, where deploy-site.sh puts it, both give 301 to www/foo. A WordPress front controller above the block behaves the same with old and new. Only a hand-arranged file is affected. The spec's "does not lose a wanted redirect" table did not try this case.

### 4. HSTS or CORS missing on some errors: minor

- No HSTS on https: /serverscrub/ errors without an error page, 503 and 200 there (accepted in D3; the 200 is unchanged), ModSecurity phase-1 denies, a broken .htaccess without an error page, `/releases%2f...` and `/releases/%00`. The old 301 carried it in the phase-1, broken-.htaccess, %2f and %00 cases.
- No CORS on /releases/: phase-1 denies, a broken-.htaccess 500 without an error page, %2f and %00 paths, uppercase paths. D4 accepts part of this; none matters to status.html.

### 5. Suite counts are 1 above the builder's: note

5950 at b6a86b9 and 5954 at f3f4333, against 5949 and 5953. The +4 matches. Not caused by .git being present (tried without, same). Cause not found; 0 failures everywhere.

### 6. Still redirected, not this commit: note

`/releases` and `/serverscrub` without a slash get mod_dir's 301 to the same host with a slash. `/.well-known` without a slash goes to www. A remote `ErrorDocument` gives Apache's own 302. A user's force-HTTPS rule below our block redirects the exempt paths on http. A TLS terminator that does not send X-Forwarded-Proto loops, old and new. `verify_exempt` still passes an exempt-path error redirected elsewhere (the spec's own follow-up).

## What passed

- `docker/site-apache-test.sh`: 160/0 networked (base image, dnf path) and 160/0 with `--network none`. No production contact: tcpdump on eth0 over a full networked run (packages preinstalled) saw only IPv6 link-local multicast and neighbour discovery, no DNS and no IP traffic. The dnf path contacts package mirrors before DNS is switched off; that part was not captured.
- Old htaccess.site: 120/40, as claimed. Mutations: `!^[45]` 155/5, no THE_REQUEST 156/4, http condition dropped 144/16, https dropped 129/31. test_site_redesign.py (Windows) is 173/0 on the candidate and fails on every mutant (2, 1, 1 and 1 failures); the old block fails 3.
- Own matrix, 256 requests per block: exempt and ordinary paths x http/https x apex/www x 200/401/403/404/500/503, with and without error pages. Redirects under exempt paths: new 0, old 108.
- 267 more per block: `/`, `/nope`, deep, query, index.html, encoded, uppercase, dot segments, double slash, trailing-dot and port Hosts, unknown Host, HEAD, Range (206), POST, OPTIONS, TRACE, HTTP/1.0, absolute-form. Ordinary redirects identical to the old block, no loops. REDIRECT_STATUS headers (four spellings), X-Forwarded-*, X-Original-URL and X-Rewrite-URL change nothing.
- ErrorDocument missing, file, directory (with and without slash), CGI, text, nonexistent path: direct status.
- nginx in front, three layouts (TLS to http with X-Forwarded-Proto; scheme-matching backend with cache; no X-Forwarded-Proto), with and without error pages: exempt redirects new 0, old 180. HEAD and Range fine.
- httpd 2.4.71 (http, no error pages): same result.
- WordPress front controller above and below, FallbackResource, DirectoryIndex CGI: no new redirect or loop.
- deploy-site.sh: fresh, upgrade over old, idempotent rerun, downgrade, with a cdn-sync style block below, with and without a manifest. Without a manifest the old block is wrongly rolled back and the new one deploys. A broken new block over a live old one, and a user rule that redirects /releases/, are restored byte-identical.
- Update client: UpdateChecker::httpGet reads latest.json and treats 403/404/500 as unreadable even when the error page is valid JSON. With an error page published, `curl -fsSL` of a missing zip exited 0 on the old block and saved the error page; on the new block it exits 22.
- Docker suite, PHP 7.4: b6a86b9 5950, f3f4333 5954, combined merge 6066; combined on PHP 8.2 6066. 0 failures.
- Combined merge with feat/site-logo-switch-s (cb8180d) and fix/website-honest-claims (547af88): no conflicts, test_site_redesign 285/0, check-site clean, Apache script 160/0.
