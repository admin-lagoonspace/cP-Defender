# SERV-250: downloads and updates only from serverscrub.com

Status: ready-for-shakaal
Branch: bug-serv-250 (from v4.43.1)
Source: coordinator brief, 2026-12-29. The ServerScrub Main ticket could not
be read from this session because no Multica tool was available. This file
records the brief as it was relayed.

## Brief

1. publish.sh pushes the dist zip, latest.json and v<ver>/ straight to
   serverscrub.com/releases over SSH, then verifies the live sha. cdn-sync.sh
   becomes unnecessary; it is kept working behind a flag until the switch.
2. Remove the GitHub channel from UpdateChecker::channels(), update.sh
   (GITHUB_BASE) and get.sh. latest.json from build.py carries no GitHub URLs.
3. website/status.html reads serverscrub.com only; the "GitHub mirror" rows go.
4. Update the tests that assert GitHub URLs. Third-party downloads stay as
   they are.

## W4 hand-off

What changed:
- **publish.sh 7a (push, the default)**: refuses a latest.json whose sha256 is
  not the zip's. Uploads the zip, the notes, latest.json, get.sh and this
  checkout's cdn-sync.sh to `~/.serverscrub-cdn/incoming/v<ver>/` over
  ssh/scp (BatchMode, bounded by timeouts). Then runs the **uploaded**
  cdn-sync.sh with `SG_SRC=file://...`, which reuses its checksum check, its
  atomic placement, the builds/ + latest/ + v<ver>/ layout and its public
  read-back. Any failure stops the release with nothing claimed.
- **7 (GitHub tag check)**: runs only with `SG_CDN_MODE=pull`.
- **7b**: in push mode the wait is 6 x 10 s, because only a cache can lag. In
  both modes it now downloads `dist/` and `v<ver>/` and compares each sha256
  with the build. A mismatch or an unreadable zip fails the release.
- **cdn-sync.sh**: SRC is `${SG_SRC:-<GitHub raw>}`, so the cron pull still
  works. A `~/.serverscrub-cdn/push-only` marker turns the pull off.
- **UpdateChecker / update.sh / upgrade.sh / get.sh**: the channel is
  serverscrub.com, plus the operator-named legacy host in update.sh/get.sh as
  before. The tag-listing helpers are kept as empty hooks, so the
  corroboration loops are untouched.
- **build.py / make-release.sh**: the manifest now reads:
  - url `.../releases/dist/`
  - mirror `.../releases/v<ver>/serverscrub-<ver>.zip`
  - notes `.../releases/v<ver>/CHANGELOG.md`

  build.py's CDN constant was `/serverscrub/code` (the Alias-shadowed path);
  it is now `/releases`.
- **status.html**: "published" is the cache-busted manifest on serverscrub.com.
  The GitHub mirror card is now "Per-build copy" (v<ver>/ zip); the element id
  `v-mirror` is kept. The "CDN behind" verdict became "extracted tree behind".
  privacy.html no longer says the page contacts GitHub.

Tests changed, all under brief item 4 and all disclosed:
- test_update_corroboration_panel.php and test_update_corroboration.py:
  - tags-API cases removed: incident-via-tag, tag order, tag without
    manifest, tag-path cache key.
  - two-channel cases now use a second file channel.
  - new assertions that no GitHub URL is requested, even when a GitHub base
    is passed in.
- test_update_panel_stale_channel.php: the first-answer rule is inverted. A
  newer GitHub manifest must now be ignored, and a dead CDN gives null.
- upgrade.sh pinned-prefix assertion: replaced with a channel assertion. A
  file channel's v<ver>/ has no update.sh, so the updater comes from
  `<channel>/latest/`.
- test_autoupdate, test_packaging, test_cron_and_cdn,
  test_release_mirror_verified, run-tests.sh 3.2/3.3: the GitHub expectations
  are reversed.
- New test: tests/test_serv250_push.py (critical), 50 checks. It runs the push
  block with ssh/scp stubbed, and runs cdn-sync.sh end to end from a
  file:// upload.
- Checked against v4.43.1: the new SERV-250 assertions fail there.

Not done:
- The server side. Nothing was run on prod, and the publish push has never
  reached the real host. Before the first push release, the user needs to:
  - put an SSH key for `serversc@serverscrub.com` on the publishing machine
    (`SG_CDN_SSH` / `SG_CDN_SSH_PORT` override the target);
  - after the first verified push, run
    `touch /home/serversc/.serverscrub-cdn/push-only` as serversc to stop
    the cron pull.
- latest.json and dist/latest.json are not edited (Gabbar's). build.py
  regenerates them on Friday.
- scripts/cdn-setup.sh, deploy-site.sh and the extract-notes "Full history"
  link still name GitHub. They are host-side and site tooling, not customer
  downloads, and are left out of scope.
- The full unit tier and the Docker runs were not done (Docker was busy).
  Targeted tests were run on Windows only.

Shakaal, look hardest at:
1. 7a's quoting of the remote command (`$HOME` expanded remotely). It has
   only been run against stubs.
2. Already-shipped servers: their update.sh still lists GitHub until they
   take this release, and the GitHub manifest keeps being committed, so
   nothing breaks during the transition.
3. Notes now point at `v<ver>/CHANGELOG.md`. That file exists only after the
   push has placed it. The panel link was on GitHub because the host was
   once empty.

Preflight (Windows, on the tree before the update_channels test fix):
- 1 problem, regression tests. One failure was test_update_channels
  (`${GITHUB_BASE}` hint). It is fixed in this commit and now gives 0 FAIL.
- The other is test_verdicts (2 assertions). It fails identically on
  v4.43.1 on this PC, so it is not caused by SERV-250.
- Passed: every static check, plugin gate (Docker), Elementor Pro gate,
  mock-env suite, docker cPanel install + suite, WAF plain 410/0, WAF
  Elementor 74/0, Mail Shield 96/0.
- Not rerun after the fix.

## Shakaal GO on 4aa0fbd2 with minors, plus the www part (W4)

- **#18, fixed: host key pinned.** scripts/release-known-hosts holds the
  ed25519, RSA and ECDSA keys for serverscrub.com and www.serverscrub.com.
  They are copied from the operator's existing known_hosts entry for that
  machine (the same IP, the same ed25519 key); nothing was fetched from the
  network. 7a runs ssh/scp with:
  - `StrictHostKeyChecking=yes`
  - `UserKnownHostsFile=<that file>` (`SG_CDN_KNOWN_HOSTS` overrides)
  - `GlobalKnownHostsFile=/dev/null` and `UpdateHostKeys=no`

  A mismatch prints HOST KEY MISMATCH and the pinned fingerprints, sends
  nothing and exits 1. A missing pin file refuses before connecting.
  Before the first release, the user should check the pinned ed25519
  fingerprint against the server console:
  SHA256:ImPmhTph+fyKgEk2dKIBieqW6xMEfFtHcHAel6DpDWE.
- **#19, noted, no prod change:** the prod cron runs a hand-copied
  cdn-sync.sh (/home/serversc/bin), which predates SG_SRC and the push-only
  marker. Until Shakaal replaces that copy (with the user's yes), `touch
  ~/.serverscrub-cdn/push-only` does NOT stop the cron pull from GitHub. The
  pull and the push publish the same build, so this does not break anything;
  the pull is simply still running. The push itself is unaffected, because
  7a runs the uploaded copy, never the one in ~/bin.
- **www:** https://www.serverscrub.com/releases is now the default in
  get.sh, update.sh, upgrade.sh, UpdateChecker (so the panel and update.sh
  read the same url), build.py and make-release.sh (manifest url, mirror and
  notes), cdn-sync.sh (read-back), publish.sh, deploy-site.sh (messages) and
  the webhook.php install note.
- **The bare serverscrub.com/releases is kept:** publish.sh 7b and cdn-sync
  both read the apex without -L, and anything but a 200 serving the new
  version fails the release. website/htaccess.site already exempts /releases
  on both hosts; test_packaging pins that. deploy-site's verify_exempt now
  fails on an https www /releases that does not answer (it only warned).
- **Not done:**
  - status.html still reads the apex. That is the url older installs read,
    and it was not in the list.
  - The SSH push target stays serversc@serverscrub.com (key pinned under
    both names).
  - latest.json is regenerated by build.py on Friday.
  - The full preflight was not rerun. Run instead: the static checks, the
    targeted PHP tests, and the python tests (push 64, mirror 67,
    corroboration 76).
