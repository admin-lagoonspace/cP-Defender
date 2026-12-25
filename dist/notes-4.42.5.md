# ServerScrub 4.42.5

[4.42.5] - 2026-12-25

### Fixed
- **JetBackup's programs are checked even when the package database is
  failing (SERV-211).** ServerScrub keeps a daily record of JetBackup's
  package files and checks against it when rpm or dpkg cannot answer. The
  same applies on plain Linux installs.
- **The scan engine's service was logged as failed at the end of every
  scan.** When a scan finishes, ServerScrub stops serverscrub-scanav, which
  is normal. The engine's wrapper script then exited with code 143, so
  systemd wrote "Failed with result 'exit-code'" to the journal. That made a
  routine stop look the same as a real crash. A stop now exits with 0. If
  the engine dies on its own, the service is still recorded as failed.
- **The release check could change its own setting when asked to check a
  version (SERV-215).** Given a version together with the option that sets
  how many private tests a release needs, it set the number and reported
  success without checking the version. It now refuses that combination and
  leaves the number unchanged. Releases were not affected.
- **Quarantine clean-up no longer reports a clock fault after a pause
  (SERV-216).** When clean-up was switched back on after days off, the first
  run said "the clock has moved forward N days". It now says when the last
  clean-up was and that a pause or a server that was off is the usual reason.
  The safety is the same: nothing is deleted until three runs over two days
  agree.
- **The live monitor contains a file that runs encoded code even when it cannot
  reach the policy (SERV-214).** Plain encoded data is still left alone.
- **Hidden PHP in library folders and behind picture bytes is now caught
  (SERV-200).** Such files are quarantined by the scan and the live monitor.
  The known files from this incident are recognised by fingerprint.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
