# ServerScrub 4.40.1

[4.40.1] - 2026-12-12

### Fixed

- **File scans use clamd when it is running (SERV-52).** A full /home scan
  on a production host ran at about 1.5 files/s. Every batch of 200 files
  started a fresh clamscan, and every clamscan loaded the whole signature
  database before it read a single file -- while a clamd with that database
  already in memory sat on the same host unused. The scanner now checks once
  per job for clamdscan, a clamd config, its socket and a PING/PONG within
  5 s, and if all hold it hands each batch to clamd with `--fdpass` (clamd
  runs unprivileged and cannot open customer files itself). The clamd client
  keeps timeout, nice and ionice but not the CPU quota, which would only have
  capped the thin client. In docker, on the same 5,000-file tree with one
  worker: 115 files/s on clamd against 18.8 on clamscan, 6.1x.
  Docker has no systemd, so that clamscan ran without the 20% CPU quota it
  gets in production; the production gap should be wider, but has not yet
  been measured there.

  It is not used whenever it could scan less than clamscan: clamd limits
  below 50M/200M (a missing value counts as ClamAV's compiled default, and
  only 1.0+ is credited with the larger ones), a file type switched off, an
  ExcludePath, or DetectPUA on. Each falls back to clamscan with the reason
  in the log (`scan engine: clamscan (...)`). If clamd fails mid-batch, the
  detections it printed are kept, every file it did not report is re-scanned
  by clamscan, and the rest of the job stays on clamscan
  (`scan engine: clamd -> clamscan after batch error`). The runaway and
  orphan reapers now match `clamdscan` too -- 'clamdscan' does not contain
  'clamscan' -- and still never touch clamd. The orphan reaper also matches by
  session as well as process group: GNU timeout moves itself and its child
  into a group of its own, so matching the worker's group had never found a
  leftover clamscan either. `--multiscan` is not used: detections were
  identical with it, but it was no faster (119 against 115 files/s).

  A clamd that stops answering is a failure too. Before review, a batch
  timeout on the clamd path was "abandoned" as on the clamscan path: with
  clamd stopped mid-scan, 6 of 6 later batches were dropped, an EICAR file
  was never reported and the job said 601 files scanned. A timed-out clamd
  batch now goes to clamscan like any other failure. And no engine's
  abandoned batch counts as scanned any more -- clamscan's included, which
  4.40.0 counted in full -- only files an engine returned a result for; the
  rest are logged as not scanned and the account is reported incomplete.
  clamdscan 1.4's `ERROR: Can't access file` for a file deleted since the
  walk no longer pushes the job onto clamscan, and files over 50M are no
  longer sent to clamd, whose MaxFileSize may be larger: clamd flagged a
  51 MB file that clamscan skipped.

  The docker test image now carries ClamAV, clamd and the real signature
  database; `tests/probes/probe_clamd_engine.php` measures the speed and
  demonstrates parity, fallback and reaping there. The plugin installer does
  not install or enable clamd.

- **Two update checks in the same second no longer share a cache key.** Each
  check adds a one-off value to its request so a proxy cannot answer it with
  an old copy. That value was the time plus three random digits, so two checks
  in one second matched about 1 time in 900 and the second could be answered
  from the first one's cached reply. It is now random bytes.

### Changed

- **The release gate no longer fails on five official plugin files.** No
  detection rule changed in this release. The gate, which scans popular
  wordpress.org plugins before each release, stopped on five files: one each
  in Copy & Delete Posts 1.6.0, KiviCare 4.5.6 and Cookie Law Info 3.6.0, and
  two in WP Travel Engine 6.9.3. It looked up the official checksums live, and
  a failed lookup meant the file was not cleared. The exact hashes of those
  five files are now pinned in the gate. Installed servers are not affected by
  this: they clear official plugin files by checking them against the
  checksums wordpress.org publishes, as 4.40.0 did.

### Note for admins

- **A scan whose batches time out now ends `incomplete`, not `done`.** Files
  no engine returned a result for are no longer counted as scanned, on either
  engine. The dashboard's last-scan age and files-scanned read completed
  scans only, so a server whose nightly scan keeps hitting batch timeouts will
  show its last clean scan getting older. Look for `was abandoned` in the scan
  log if that happens.

### Known limitations

- **clamd can flag archives that clamscan does not.** The 50M cut-off is
  applied to the file on disk, but ClamAV's size limits also apply to the
  members inside an archive. clamd's compiled defaults (100M per file, 400M
  total) are higher than the limits clamscan is run with (50M/200M), so a small
  zip holding a 60 MB member, or 225 MB of members in total, is detected on
  clamd and passed on clamscan. The difference only ever adds detections; it
  never removes one.

- **A server that cannot fetch wordpress.org checksums may still flag those
  five plugin files.** Without the checksum list an official file cannot be
  told from a modified one, so it is reported, and the live monitor can
  quarantine it. If one of them is flagged, check that the server can reach
  downloads.wordpress.org, then restore the file from quarantine.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
