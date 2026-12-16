# ServerScrub 4.40.5

[4.40.5] - 2026-12-16

### Fixed

- **The WAF's own rules only warned while the WAF was in Detection only.** On
  the production server the WAF sat in Detection only, so 4.40.4's new PEAR and
  ../ rules matched the attack and let it through with a 200. No request was
  refused on any account from 1 to 10 December, when the site was taken over.
  ServerScrub's own critical rules now block in both Blocking and Detection
  only; with the WAF Off, no rule runs. The OWASP rule set still follows the
  mode chosen. Checked on the real ModSecurity with the rule
  set loaded: in both modes the attacks are refused and Elementor saves pass.
- **The panel said "Detection only" for a WAF that blocks nothing.** It now
  says "Watching only, not blocking", and the status starts with THE WAF IS
  ONLY WATCHING, NOT BLOCKING.
- **Installing or updating could reset the WAF to Detection only.** The
  installer always wrote Detection only, and an update re-applied whatever
  the config file said. The mode chosen in the panel or the CLI is now
  recorded separately and kept by installs and updates. A first install still
  starts in Detection only. A server whose choice was never recorded keeps the
  mode in its config file.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
