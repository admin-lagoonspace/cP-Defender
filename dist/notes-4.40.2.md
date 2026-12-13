# ServerScrub 4.40.2

[4.40.2] - 2026-12-13

### Fixed

- **Two malware rules excused files for something the files did not do
  (SERV-61).** The rule for password-free logins and the rule for self-rebuilding
  loaders each step aside for a genuine kind of file. Both checks were looser
  than the reason behind them, in the scanner and in the real-time monitor. They
  now check the reason itself. Everything 4.40.1 quarantined is still
  quarantined. Where a finding alone does not prove malice, it is reported and
  left for a person, by the scan, the monitor and contain-active alike; the
  operator's own Quarantine and Delete still work on it.
- **A script that writes administrators straight into the database was not
  found (SERV-68).** A 2.7 KB file with a random name in a web root inserted two
  new WordPress administrators for every visit, without loading WordPress. That
  file is now known by its hash, and the new `sql_admin_creator` rule, in the
  scan and in the monitor, finds its variants. Genuine recovery, import,
  migration and staging tools are not quarantined.
- **A 1.5 MB packed web shell was only reported, for its file name
  (SERV-69).** All but 5 KB of it was one line. That file is now known by its
  hash, and the new `packed_web_shell` rule runs in every kind of scan and in
  the monitor. Encoded modules of genuine software are not quarantined by it.
- **PHP that belongs to another customer is reported (SERV-69).** The shell was
  owned by a different account from the site it sat in. A PHP file in one
  customer's home owned by another customer account is now a finding that names
  the owner, for review.
- **181 more fingerprints ship (SERV-70).** All come from files confirmed as
  malware on a production server, 67 of them on December 13. Both engines treat
  an exact copy as confirmed malware. An existing server gets them with the
  update and keeps what it learned itself; the monitor picks them up without a
  restart. Coverage of more file types follows in the next update.
- **contain-active acted on rules that only report.** The scan and the monitor
  left some findings for review, and then `contain-active` quarantined them. It
  now lists them as report only.
- **Scans are fast on servers whose clamd is set up for mail (SERV-62).** 4.40.1
  uses the server's clamd only when it scans as much as clamscan does. On a
  production cPanel host it did not (`PhishingSignatures no`), so that host
  stayed on clamscan at about 4,000 files an hour. The scanner now starts a
  clamd of its own for a scan of more than two batches: same signatures and
  settings as our clamscan command, its own config, socket, log and process name,
  and gone within a minute of the last scan ending, however it ended. The
  server's shared clamd is never edited, restarted or signalled. Order: our own
  clamd, then the shared one, then clamscan, and the log says why each earlier
  one was not used. In docker (AlmaLinux 8, systemd, cgroup v2, real signature
  database, limit 30%): loading took 31 s, memory peaked near 1 GB, and
  detections were identical to clamscan's on the test set.

  It needs systemd, a clamd binary and 3 GB of free memory, and is killed by the
  kernel at 2.5 GB. If it dies or hangs mid-scan, the batch is re-scanned by
  clamscan and the job finishes there. `scan_own_clamd` = 0 turns it off.

  Found in testing, before release: on a loaded machine 12 of 142 starts stopped a
  healthy daemon, and the whole job ran on clamscan. The start took a missing
  `/run/serverscrub-scanav` to mean the daemon had exited, but systemd makes that
  directory a moment after it reports the unit started. Now systemd's own state for
  the unit decides. If that cannot be read, the directory may be missing for 60 s.

- **The CPU limit covers the process doing the scanning, and the panel says when
  it does not.** The shared clamd took 70-95% of a core against a limit of 30%
  while the panel said "In force". Our own clamd runs under a kernel CPU quota,
  read back from the kernel after it starts; if it is not there, the daemon is
  not used. The panel now reports on the running scan, or the last one and says
  so. Over the shared clamd it says the limit is not applied.

- **`PhishingScanURLs no` on the shared clamd was not noticed.** With it off, a
  mail file with a spoofed link that clamscan reports came back clean, with
  nothing in the log. That clamd is now refused by name. The cost: a server with
  that setting and less than 3 GB free goes back to clamscan's speed.

- **A clamscan that never ran counted as a clean batch.** On a server without
  systemd quotas but with cpulimit installed, we passed cpulimit an option
  (`-f`) the EPEL build does not have. It printed its usage and exited 1,
  clamscan did not start, and every file was counted as scanned. The option is
  fixed, cpulimit is now tried before it is used, and it limits clamscan itself
  and not only its wrapper. Any clamscan run that gives no answer (killed, no
  signatures, never started) now leaves its files "not scanned" and the job
  incomplete.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
