# ServerScrub 4.39.1

[4.39.1] - 2026-12-03

### Security

- Reports, scan status, scan requests and `.htaccess` settings are now written
  as the account. Please update. 4.37.12 and earlier are affected; how far back
  was not checked.

### Fixed

- **Fixes a quarantine issue that could delete files it should have kept.**
  Quarantined files were deleted early, and findings lost track of files still
  held. The clean-up went by file modification time, which moving a
  file within a filesystem keeps. A file last changed 30 days ago was
  quarantined and deleted the same night, while the panel said seven days; on
  another filesystem the same file survived. Findings quarantined by the
  button recorded no path and no time, got a deadline counted from detection, and were closed with the file still on
  disk. "Run Cleanup Now" with retention 0 deleted everything. A quarantine
  volume that was not mounted looked like every file having gone.

  A file is now deleted automatically only when a finding records that it was
  quarantined, when, and a deadline that has passed; everything missing,
  unreadable or ambiguous is kept. A time before detection, or before the last
  clean-up when it was written, is not believed, nor a deadline before the
  quarantine. The nightly clean-up, `quarantine prune`
  and "Run Cleanup Now" share that one rule, and modification time is not part
  of it. The button keeps files for the retention period (7 days by default),
  whatever the severity; automatic quarantine keeps its 5 and 7 days. Retention
  0 means never delete automatically, everywhere; blank or nonsense deletes
  nothing and is shown as invalid. The clean-up, `quarantine
  prune` and the panel do not close, archive or remove a finding while its file
  is known to be held, nor when that cannot be established: a directory not
  mounted, or more than one copy. Such findings stay and say why. Marking a
  finding "not malware" still closes it with the file kept. Deleting a
  quarantined finding from the panel deletes its quarantined copy, not whatever
  is at the original path. A copy is deleted for a finding only at
  the path it recorded or, where the quarantine was moved, under the same date
  with the same bytes; after a reinstall, having an older file's name and number
  is not enough.

  If the clock has moved more than 3 days since the last clean-up (10 on a
  weekly schedule), or back by more than an hour, the clean-up deletes nothing
  and says so. If the clock is right, it resumes once three runs agree over two
  days. After a clean-up or delete the Storage page counts again, and it says
  when it counted.

  Also fixed on the way: a blank or non-numeric `policy_medium_days` or
  `policy_low_days` deleted findings outright with no copy; quarantining the
  same finding twice in a day, or moving the quarantine, could overwrite a file
  already held; the installer's move without rsync could delete a file
  quarantined while it ran; changing
  the quarantine directory forgot the old one; and the updater's low-disk hint
  suggested a command that deletes files.

  **The upgrade itself deletes no quarantined file.** A clean-up by the old
  version already running while the files are replaced can still finish, by its
  old rule. Files that match their finding, and whose quarantine time can be
  established, get at least seven
  days from the upgrade, unless an operator runs `quarantine prune` with a
  number of days, which goes by age alone. The rest are
  kept with no deadline until someone removes them, and the Storage page counts
  them and says why. **Quarantine will use more disk than before.** The panel
  warns below 10% free; nothing is deleted early to make room.

- **The site promised things the code does not do.** It said ServerScrub
  reconciles with cPHulk (it reads only whether cPHulk is on), that scans and
  the whole product stand aside for backups (only the real-time monitor
  pauses, while a JetBackup or rsync job runs), that its rules live in a namespaced chain
  (with CSF they are ordinary `csf.deny` entries), that it falls back to
  nftables without CSF (on cPanel the installer adds `cpanel-csf` in TESTING
  mode), and that a false positive is always recoverable (the daily clean-up
  normally removes a file last changed more than a week ago the first time it
  runs, and afterwards ServerScrub may be unable to restore a file even if it
  is still on disk). It also called quarantined files evidence that an upgrade
  never removes, beside that same clean-up. The removal text named
  `/home/malscan_quarantine`, which is not where quarantine is kept, and did not
  say that the database goes, taking the ability to restore with it. The
  wording is corrected, and `tests/test_site_redesign.py` now fails if any of
  these claims returns.
  It also no longer says every account is scanned, that the WAF arrives
  configured, or that blocks lift the moment they expire, and it now shows the
  3-day trial instead of asking for a key first.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
