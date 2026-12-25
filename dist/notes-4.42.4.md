# ServerScrub 4.42.4

[4.42.4] - 2026-12-25

### Fixed
- **Visitors behind Cloudflare are now blocked correctly at the web server
  (SERV-195).** The panel calls such a block "blocked" only once it is in
  force, and otherwise says why not.
- **Verified search and AI crawlers are no longer counted as floods
  (SERV-196).** The flood guard counted Googlebot, then logged a failed block
  for each run: about 470 lines in a few hours, 26 at ERROR. GPTBot and
  ClaudeBot were blocked on cleaned sites' dead links. Verified crawlers are
  now left out, with one summary line per run.
- **Address ranges on the allow list now protect (SERV-202).** A range on
  the allow list was saved and shown but protected nothing: only exact
  addresses counted. Ranges now count for every guard and for manual blocks.
  Entries are checked on save, and a bad line is refused by number. The
  panel shows the blocks each entry prevented in the last 7 days.
- **A full scan skipped part of a site every night (SERV-203).** A scan path
  written with a doubled slash at its end gave folder names like "a//b",
  while Linux reports the folder opened as "a/b". The check that catches a
  folder swapped for a link read every folder below such a path as swapped,
  and named it "not walked": on one server 133 folders of one WordPress site,
  in every full scan. Paths now have one form from the scan path down, so
  those folders are walked; a folder really swapped is still refused and
  named.
- **Releases now require the complete test suite (SERV-198).** A release
  could pass its checks without every test having run. It is now refused
  unless all of them ran and passed.
- **ServerScrub's own logs were never rotated (SERV-197).** On one server
  monitor.log reached 134 MB, and the logs folder 256 MB, against a 50 MB
  cap. The cap was applied only by the Storage page's maintenance action,
  which renamed monitor.log aside; the monitor kept writing into the renamed
  file, and no renamed copy was ever removed. Every ServerScrub log is now
  checked by the scheduler: monitor.log against its setting, the others
  against 20 MB. The newest part goes to a numbered copy and the log is
  emptied in place, so the monitor keeps writing. There are at most 3 copies
  and they stay within the caps, oldest removed first. Other software's logs
  are never touched. The Storage page shows each log against its cap and
  says when rotation failed. Oversized logs from before are trimmed at the
  first check after the update.
- **Parts of the panel could not be used from the keyboard (SERV-171).** The
  six mail-queue tiles that open a list, the monitor's and scan's profile
  choices, and the country grid under geo-blocking answered only to a mouse
  click. They now take focus, answer Enter and Space, and show a focus ring.
  An axe-core run over all 19 pages also found 21 switches and fields with
  no name a screen reader could say, and a log list that could not be
  scrolled from the keyboard. Each has a name now. The run then showed no
  critical or serious finding on any page, and every one of 336 visible
  controls could take focus.
- **The sign-in limit test failed at random (SERV-153).** In 9 of 20 runs on
  a Linux test box it crashed at the restart step. The test's own panel,
  started again on the same port, exited because the port was not yet free,
  and the next try met "connection refused". The test now waits for the old
  server to let go of the port, starts the new one again if it exits, and
  reports a server that never comes up as a failure. The limit itself is
  checked exactly as before: 20 of 20 runs passed, and a build that allows 7
  tries in a burst still fails.
- **A full scan read the live MySQL data folder (SERV-210).** On one server
  the database data folder sat under /home, and the full scan read its live
  InnoDB files: scan 12711 ran at 21 KB/s for more than 15 hours, putting
  load on every customer's database for files no rule can judge. Database
  data folders are now found automatically and handled with a light check
  instead of a full read, and each is named under "Not scanned". The same
  applies on plain Linux installs.
- **Softaculous's sign-on files are no longer listed (SERV-204).** Every
  "sign in to WordPress" from cPanel writes a one-time file that deletes
  itself; each was listed, and each repeat as "returned". These files are no
  longer listed, and old rows for files that are gone are closed once.
- **JetBackup's daemon was reported while the package database was broken
  (SERV-205).** A broken rpm database answers "not owned by any package" for
  every file, and the check read that as "not JetBackup". A lookup that fails
  now counts as unknown, and genuine hosting software is not reported.
- **"Not malware" did not stick when a finding was closed outside the panel
  (SERV-206).** The same file at the same place was raised again hours later.
  Such a finding now counts as a verdict, and `serverscrub not-malware <id>`
  does from a shell what the panel's button does.
- **Mail Shield switched off no longer looks like a fault (SERV-207).** The
  card says it is off, mentions ClamAV only when your own Exim block calls it,
  and empty counts say how to get them.
- **A long encoded string alone no longer quarantines a file (SERV-209).** A
  site builder's contact-form handler keeps its form definitions as one base64
  string of JSON. Republishing the site wrote it again, the monitor quarantined
  it in the same second, and the live form stopped working. Such data files
  are no longer quarantined. Files already quarantined for this reason alone
  are listed once under Settings with a Restore button. None is restored
  automatically.
- **Quarantined files are kept for the time set in Settings.** A file
  quarantined automatically for a high or critical finding was deleted after
  five days, whatever the quarantine period said; on 22 December a customer's
  whole account backup went that way. Now nothing is deleted before the period
  you set, unless you chose deletion for that severity. Archives and findings
  that are only reported are never deleted on a schedule. Files already held
  get their dates redone on upgrade, never sooner. Each deletion is logged as a
  warning that names the files.
- **Dealt-with findings stay listed for a year (SERV-199).** They left the list
  after seven days, a period shown nowhere. The period is now in Settings, and
  the clean-up warns how many it removed.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
