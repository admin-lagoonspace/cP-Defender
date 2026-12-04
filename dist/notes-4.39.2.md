# ServerScrub 4.39.2

[4.39.2] - 2026-12-04

### Changed

- **The panel now looks like serverscrub.com.** The site and the app looked
  like two companies' products. The app still showed the old shield logo, used
  a dark-only purple-on-charcoal palette and loaded Inter from Google Fonts on
  every open. The cPanel page used colours sampled from the shield. There were
  171 hard-coded colours in the WHM app's markup and scripts, and none of them
  had been checked for contrast.

  The WHM app, the cPanel page, both menu icons and the panel's own login,
  loading and activation screens now show the "Switch S" mark. The app uses
  the site's lavender, navy and mint palette, its system fonts, spacing and
  button shapes. The app is **light by default and dark when the operating
  system is dark**, with a lavender logo in dark mode. There is no manual
  switch. If an admin's OS is set to light, the app that was always dark
  turns light. Mint is used only on action buttons, never to mean "healthy".
  The status colours mean healthy. Colours now come from named tokens, each
  with its contrast ratio, and a test recomputes every pair in both modes.
  The app makes no request to Google Fonts or any other third party.

  The cPanel page keeps its 4.22.x rules: no dark mode of its own, cPanel's
  font and background. It takes the brand colours and the mark. One of its
  table rules was unscoped (`td`) and padded every table in the control panel.
  It is now scoped to the plugin. cPanel's and WHM's own login pages are not
  touched. The icons are rendered from the site's SVGs by
  `scripts/render-app-icons.py`, and the cPanel icon is still 48x48.

  The on/off switches now render at full size. Since at least 4.39.1, they
  had collapsed to a sliver about 1.6 px wide: the firewall rule switches,
  Auto-Quarantine and Email Alerts among them. Only the knob showed. During
  this rework the "on" knob was briefly the colour of the card, which would
  have hidden the switched-on state. Testing caught it before release.

  The small light in the corner of each stat tile is neutral. A first version
  coloured it from the tile's fixed category. It showed green beside "Mode:
  Unknown" and "Last sweep: Never", and that was caught in testing too.

### Fixed

- **Open security events showed as "Resolved" on PHP 7.4 to 8.0.** These
  PHP versions return the `resolved` column as the string `"0"`, and the page
  treated any non-empty value as resolved. Every open event got a grey
  "Resolved" badge and no Resolve button, while the header above said
  "3 unresolved". The page now reads the value as a number.

### Note for admins

- **The WHM app is now light by default.** It follows the operating system's
  dark mode: dark when the OS is dark, light otherwise. There is no switch in
  the app. If you were used to the old always-dark panel and your OS is set to
  light, the panel will open light after this update. That is expected.

### Known limitations

- **Not yet seen in a real cPanel/WHM.** Testing ran against the docker
  panel. How WHM's plugin list shows the new 256 px icon, whether Jupiter
  drops its cached copy of the old 48 px icon, and how the cPanel user page
  looks inside real Jupiter are unchecked. If WHM shows the old icon after the
  update, a browser refresh should clear it.
- **Problems that were already in 4.39.1 are still there.** This release does
  not fix them: at 768 px width the top navigation hides Events and Settings
  behind a scroll; "+ Add Rule" on the Firewall page opens nothing; each scan
  adds another threat row for the same unchanged file; and the dashboard
  sparklines show fixed trend lines rather than your server's numbers.
- **Rolling back does not put the old icons back.** If you roll back from
  4.39.2 to 4.39.1, the WHM and Jupiter menu icons keep the new artwork while
  the code returns to 4.39.1. This is cosmetic.
- **The full click-through ran on PHP 7.4 only.** PHP 8.2 was covered by the
  automated suite (7105 tests passing on both 7.4 and 8.2), not by hand.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
