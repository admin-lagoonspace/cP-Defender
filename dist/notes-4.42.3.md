# ServerScrub 4.42.3

[4.42.3] - 2026-12-22

### Changed
- **Rewording the release notes no longer needs a new full test run.** 4.42.2
  was refused at publish over a wording change alone. Now a change to the
  release notes keeps the last green result, and the check names the commit it
  came from. Any other change still needs a full run.

### Fixed
- **Every block-editor save wrote a WAF error to the log.** One OWASP SQL rule
  could not finish on a page of a few dozen paragraphs and logged that for each
  save; it now stands aside on the page field alone, as 942100 already did.
- **A full scan no longer ends as 'error' because other jobs were writing when
  it finished.** A nightly scan read every account and was then marked failed,
  with no reason, because other scheduled jobs were busy at that moment. Its
  findings were kept, but the dashboard showed a failed scan. The end of a scan
  now waits its turn, and a scan that does fail says why.
- **A packed spam page in front of a site's own index.php is found**
  (SERV-193), by the scan and the live monitor, and reported as critical.
- **A cleaned site no longer goes on serving a removed spam page from the web
  cache** (SERV-193). On cPanel servers with nginx the account's cache is
  emptied when a file is quarantined or deleted.
- **WAF: a firewall gap was closed (SERV-187, SERV-188).** An update applies it
  to existing servers.
- **An archive is reported, never moved (SERV-56).** Our own rules could
  quarantine or delete a zip or backup, a customer's backup included. Scans,
  the live monitor and auto-quarantine now leave archives in place and the
  panel says "Reported, not moved". You can still quarantine or delete one
  yourself from its row.
- **The file that kept re-infecting index.php is now found (SERV-63).** On two
  sites a fake plugin rewrote index.php over and over; repairs stopped, but the
  plugin itself was missed. The scan and the live monitor now report it as
  critical, by what it does rather than its name. It is reported, never moved,
  and the repeated-repair alert names it. The check adds little to scan time.
- **The release gate check no longer reports a failed item that does not
  exist (SERV-156).** A release that passed everything showed "0/1 passed".
- **A site's own proxy is no longer blocked (SERV-192).** On 21 December the
  sign-in guard blocked a proxy in front of a customer site and its visitors
  got errors. The sign-in guard, HTTP flood, Bot Shield and the scanner now
  recognise such a proxy, and blocks of one made before the update are lifted
  once. Blocks an operator made stay.
- **HTTP flood and Bot Shield judge the right visitor behind Cloudflare**
  (SERV-192).
- **HTTP flood, Bot Shield and the WAF log no longer lose a visitor behind
  Cloudflare or a site's own proxy**; the visitor is counted and can be
  blocked as usual.
- **The panel no longer states things nobody checked (SERV-167 to 170).**
  - "Web attacks blocked" was always 0: it counted `block`, a word nothing has
    written since 4.33.0, and gave real refusals as "logged, not blocked". It
    now counts blocked, dropped and redirected requests, and gives events with
    no recorded outcome apart. "WAF Blocks" in the attack timeline counted
    every event; it counts the same outcomes now.
  - PHP hardening showed 0 critical, 0 high, 0 medium and 0 hardened on every
    server: the page read names the server does not send.
  - Settings, Module Status had switches for the firewall, the WAF and IP
    reputation that did nothing: turning one off changed nothing on the
    server. They are gone; Bot Shield's works and stays. The page now shows
    whether each module is really running, as measured, and why not. No
    protection was added or removed.
  - On a server with no firewall, brute force, Bot Shield and HTTP flood
    showed blocks with no note; they now say "not enforced" and why.
  - A list that could not be read said "none" (threats, events, WAF events,
    blocked addresses, bots, mail queue). It now says it could not be read.
  - File integrity said "system is clean" with no baseline; applications, the
    database sweep, open threats and mail senders showed 0 before any check.
    Each says "not checked yet".
  - The unresolved badges counted only the ten newest events. Mail on a server
    with no Exim was counted as a layer needing attention.
  - Per-day bars: axis labels read 1, 1, 1, 0, 0; a day that could not be
    counted was drawn as 0 and is now a gap. "Threats found" showed stopped
    threats and is named so.
- **The scanner list could hide the worst open finding (SERV-173).** The panel
  sorted by severity only within the page it held, so with more than 50
  findings a critical one could sit on page 2. The server now orders every
  page: open findings first, then by severity, then newest. The file column
  showed the account home as "~/" with the real path only on hover, which a
  phone does not have; it shows the full path. A quarantined file shows the
  day it was quarantined beside the day it is deleted, and "Quarantine
  selected" is off when nothing selected is open. Acting on many files at
  once now skips archives, as the scanner does; one can still be handled
  from its own row.
- **A new install on a server without cPanel no longer gets cPanel's firewall
  rules (SERV-173).** Existing installs keep theirs; an update removes none.
- **The dashboard and page buttons did not fit a phone (SERV-172).** At 375 px
  the per-day charts were cut off beside the alerts, and the scanner buttons
  made the page scroll sideways. They now stack and wrap.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
