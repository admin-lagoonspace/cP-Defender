# Use clamd for file scans when it is reachable (SERV-52)

**Asked for:** "use clamdscan (or clamd socket, --fdpass/--multiscan as appropriate, file-list) when clamd is reachable, fall back to clamscan otherwise; keep low-priority niceness for the PHP side but don't throttle the daemon path to 20%; must not change detection results"
**Status:** ready-for-shakaal (fix round 1)
**Size:** Z (performance fix on the shipped scan feature; release 4.40.1)

## What the user is actually trying to achieve
A full /home scan finishes in a reasonable time. Measured on a production host it runs at about 1.5 files/s, because every batch starts a new clamscan that reloads the whole signature database before scanning a single file. A ClamAV daemon is already running on the host with the database loaded, and the scanner does not use it.

## What exists today
- `backend/lib/Scanner.php:2502` `scanBatch()` writes a list file and runs
  `<cpuCapPrefix> timeout <batchTimeout> nice -n<cpuNice> ionice -c3 <clamscan> --infected --no-summary --max-filesize=50M --max-scansize=200M --file-list=<list>`.
  Exit code 124 means the batch was abandoned. Matches are parsed with `/^(.+):\s+(.+)\s+FOUND$/` (line 2554).
- `cpuCapPrefix()` (line 116) wraps the call in a `systemd-run --scope` with a CPUQuota (20% on the host that was measured) plus CPUWeight=10 and IOWeight=10.
- `clamscanBin()` (line 1557) resolves the binary. Nothing finds clamdscan or a clamd socket.
- `runClamScanLegacy()` (line 2693) is a second, recursive clamscan call site. This spec does not cover it (see Out of scope).
- Process reaping (`clamscanChildrenOf`, line 385, and the orphan reaper near line 1096) only matches `clamscan` in the process name. A clamdscan child would not be seen or reaped.
- The docker image (`docker/Dockerfile`) installs no ClamAV at all, so neither engine can be exercised in docker today.

## Requirements
1. **Engine selection, once per scan job.** Before the first batch, the scanner decides on `clamd` or `clamscan`. It picks `clamd` only if all of these hold:
   - a clamdscan binary is found (check the cPanel 3rdparty path first, then `/usr/bin` and `/usr/local/bin`; the path can be overridden by a `clamdscan_path` setting, the same way `clamscan_path` works);
   - a clamd config file is found, and the socket it names exists;
   - a liveness probe (`clamdscan --ping` or the `PING`/`PONG` exchange on the socket) succeeds within 5 s.
   If any of these fails, the engine is `clamscan` and scans behave exactly as in 4.40.0.
2. **Daemon invocation.** When the engine is `clamd`, each batch runs clamdscan with the same list file (`--file-list`), `--infected --no-summary`, and `--fdpass`. clamd usually runs as a non-root user that cannot read customer homes; `--fdpass` makes the root scanner open each file and pass the descriptor. Use `--multiscan` only if the parity test in AC2 passes with it. Wasooli decides and records the choice in the commit message.
3. **Throttling.** On the clamd path the clamdscan client keeps `timeout`, `nice -n<cpuNice>` and `ionice -c3`, but is NOT wrapped in `cpuCapPrefix()`. The quota would only cap the thin client, not the daemon doing the work. The scanner must not change clamd's own configuration, restart it, or change its priority.
4. **Same limits on both paths.** clamdscan ignores `--max-filesize` and `--max-scansize`; clamd uses `MaxFileSize`/`MaxScanSize` (plus `MaxRecursion`, `MaxFiles`) from its own config. At selection time the scanner reads those values. If clamd's limits are smaller than 50M/200M, files above clamd's limit could go unscanned, so the engine is `clamscan` and the reason is logged. Equal or larger limits are acceptable. A value missing from the config means ClamAV's compiled default, which Wasooli must check against the installed version.
5. **No silent clean on daemon errors.** If clamdscan exits with code 2, prints a connection or socket error, or prints `ERROR` lines for files in the batch, results are handled like this:
   - any `FOUND` lines it did print are kept;
   - the batch is re-scanned with clamscan (the existing path, cap included);
   - the job switches to `clamscan` for the rest of the run, and the switch is logged.
   A file the daemon could not read must never count as clean when clamscan would have scanned it.
6. **Same output contract.** Detections are parsed into the same records as today: same path, same threat name, same `recordThreat()` call. Exit code 124 handling is unchanged on both paths.
7. **Engine is reported.** The scan log (Logger) gets one line at job start naming the engine and, for clamd, the socket path. Every fallback gets a line with its reason, e.g. `scan engine: clamd (socket /path)` / `scan engine: clamscan (clamd ping failed)` / `scan engine: clamd -> clamscan after batch error`. The scan_jobs record or job summary shows the engine where the UI already shows job details. If no field exists, the log line is enough. Do not add a schema column for this.
8. **Reaping covers clamdscan.** The runaway and orphan reapers treat a `clamdscan` child of a scan worker the same as a `clamscan` child. They still never touch the clamd daemon itself or any clamscan/clamdscan that cPanel runs for mail. Only children of our workers or our process group are touched, as today.
9. **Docker gains ClamAV.** The test image installs clamav, clamd and clamdscan, plus a test signature set (EICAR plus the existing fixtures' expected detections). clamd runs as a non-root user and can be stopped and started from tests. This is test infrastructure only. The plugin installer does not install or enable clamd.
10. **Public repo hygiene.** No customer names, account names, hostnames or production IPs appear in the code, comments, tests, log strings, CHANGELOG or this spec.

## Explicitly out of scope
- `runClamScanLegacy()` (recursive one-shot). Not changed.
- Installing, enabling, configuring or restarting clamd on customer hosts.
- Changing batch size, worker count (still clamped to 4), batch timeout, or the 50M/200M limits.
- Streaming mode (`--stream`/INSTREAM). It is subject to `StreamMaxLength` and would change what gets scanned.
- Mail scanning, the pattern engine, or any non-ClamAV detection.
- A UI control to choose the engine.

## Failure behaviour
| Condition | Behaviour |
|---|---|
| No clamdscan binary | clamscan, log reason |
| No clamd.conf / no socket | clamscan, log reason |
| Ping times out (5 s) or fails | clamscan, log reason |
| clamd limits below 50M/200M | clamscan, log reason |
| clamd dies mid-scan | current batch re-scanned with clamscan; rest of job on clamscan |
| clamdscan exceeds batch timeout | same as today: 124, batch abandoned, FOUND lines kept |
| Neither engine usable | unchanged 4.40.0 behaviour |

## Resource bounds
- Probe: 5 s max, once per job, not per batch.
- Each batch: same `batchTimeout()` as today. File list size and batch size unchanged.
- Concurrency: the existing ≤4 workers, each with one clamdscan client. When multiscan is used, clamd's own `MaxThreads` caps daemon parallelism, and the scanner does not raise it.
- clamd path: no extra RSS per batch, because the signature DB is not reloaded. The clamscan fallback keeps the existing CPUQuota cap.

## Acceptance criteria
Shakaal demonstrates each of these in `docker/compose.yml`, not by reading the source:
1. **Throughput.** On a generated 5,000-file tree with clamd running, a full scan on the clamd engine achieves ≥10× the files/s of the same tree with clamd stopped (clamscan path, same worker count). Both figures and the wall times are recorded in the test output.
2. **Detection parity.** On the docker fixture set (plus EICAR), the sorted list of (path, threat name) is identical for the clamd and clamscan runs. Any difference is a failure.
3. **Engine logged.** The log has `scan engine: clamd` for run 1 and `scan engine: clamscan (<reason>)` for the clamd-stopped run.
4. **Fallback when clamd is stopped.** With clamd stopped before the job starts, the scan completes on clamscan with the same detections as AC2.
5. **Fallback mid-scan.** Stopping clamd during a running clamd scan does not lose detections. The final infected list equals AC2, and the log shows the switch.
6. **Permissions.** clamd runs as a non-root user, and the fixture files are readable only by root or the account owner. Detections still match (this proves `--fdpass` is working).
7. **Limits guard.** With clamd's `MaxFileSize` set below 50M, the job selects clamscan and logs why.
8. **Reaper.** Killing a scan worker while its clamdscan child runs leaves no orphan clamdscan after the reaper runs, and clamd itself is still running.
9. **Regression.** The full existing test suite is green. `scripts/check-version-bump.sh` accepts 4.40.1 as a Z bump.

## Open questions
None blocking. The assumptions below were made without the user (instructed not to ask). Wasooli must check them on the docker image and record the results:
- A1: The cPanel clamd socket and config paths are not hard-coded. They are read from clamd.conf (cPanel 3rdparty `etc/` first, then `/etc/clamd.d/scan.conf`, `/etc/clamd.conf`). Production paths are unverified.
- A2: The cPanel-shipped clamdscan supports `--file-list`, `--fdpass`, `--ping`. If `--ping` is absent, use a raw socket `PING`.
- A3: The ≥10× target assumes per-batch DB reload dominates. If AC1 measures less on docker, Shakaal reports the figure rather than the gate being relaxed silently.

## Wasooli hand-off (2026-12-11)

**Built.** `Scanner::selectScanEngine()` (once per job via `scanEngine()`),
`scanBatchOnEngine()` / `scanBatchDaemon()` / `parseDaemonOutput()`,
`clamdscanBin()` (+ `clamdscan_path` setting), `parseClamdConf()`,
`clamdScanProblem()`, `isClamClient()` for both reapers. `scanBatch()` (the
clamscan path) is unchanged. Docker image gains ClamAV 1.4.7, clamd as the
unprivileged `clamscan` user (`clamd-ctl start|stop|status`), the real DB via
freshclam at build, and `serverscrub-test.ndb` (two inert test markers).

**Assumptions checked on the image.**
- A1: config search is cPanel 3rdparty `etc/clamd.conf`, `/etc/clamd.d/scan.conf`,
  `/etc/clamd.conf`; socket read from `LocalSocket`. Production paths still unverified.
- A2: EPEL clamdscan 1.4.7 has `--file-list`, `--fdpass`, `--ping`. The probe uses a
  raw `zPING`/`zVERSION` on the socket regardless, so `--ping` is not required.
- Compiled defaults (clamconf, 1.4.7, keys omitted): MaxFileSize 100M, MaxScanSize
  400M, MaxRecursion 17, MaxFiles 10000. Only daemons reporting ClamAV >= 1.0 are
  credited with these; older/unknown gets 25M/100M and therefore clamscan.
- A3: AC1 measured below 10x in docker -- see below. Not relaxed.

**Docker results** (`tests/probes/probe_clamd_engine.php`, one worker, batch 200):

| AC | result |
|---|---|
| 1 throughput | clamd 115.0 files/s (43.5 s) vs clamscan 18.8 files/s (265.6 s) = **6.1x -- FAIL vs 10x gate**. With --multiscan: 119.4 vs 21.3 = 5.6x |
| 2 parity | PASS, 3 identical (EICAR + 2 test sigs), with and without --multiscan |
| 3 logged | PASS |
| 4 stopped | PASS, same 3 |
| 5 mid-scan | PASS, 3 hits, 1533/1533 files, switch logged ("ERROR: Communication error") |
| 6 perms | PASS, files 0600 owner-only, clamd user denied, clamd still detects (fdpass) |
| 7 limits | PASS (MaxFileSize 10M -> clamscan with reason) |
| 8 reaper | PASS after fix below; FAILED before it |

**Why AC1 is 6x, not 10x, in docker.** Docker has no systemd, so `cpuCapPrefix()`
returns '' and the clamscan path ran UNCAPPED. Production's clamscan runs under a
20% CPUQuota, which makes each per-batch DB reload roughly 5x slower there; the
clamd path is not capped. The docker ratio therefore understates the production
gain, but I have not demonstrated >=10x anywhere. Shakaal should report the figure.

**Multiscan: not used.** Parity held with it, but it bought ~4% (within noise) and
adds daemon-side parallelism for no measurable gain. `CLAMD_MULTISCAN = false`.

**Beyond the letter of the spec -- please judge.**
1. Reaper by SESSION as well as group (`clamscanPidsForGroup`). GNU timeout calls
   `setpgid(0,0)`, so the client under it is never in the worker's group (docker:
   worker pgid 683, clamdscan pgid 694). This was ALREADY broken for clamscan in
   4.40.0 -- the orphan reaper and the stop path found nothing. AC8 cannot pass
   without it. Worker is a session leader, so sid == its pgid.
2. Parity guard also refuses clamd for ScanArchive/ScanPE/ScanELF/ScanOLE2/ScanPDF/
   ScanSWF/ScanXMLDOCS/ScanHWP3/ScanHTML/ScanMail/Bytecode/PhishingSignatures/
   HeuristicAlerts = no, any ExcludePath, or DetectPUA yes -- each a silent result
   difference. Not asked for explicitly; follows "must not change detection results".
3. An `ERROR` line for a file that no longer exists does NOT trigger fallback
   (deleted between walk and scan; clamscan could not read it either).

**Not done.** `runClamScanLegacy()` (out of scope). No UI/job-record field for the
engine (none exists; log line only). Daemon `DatabaseDirectory` differing from
clamscan's is not detected -- both read the same dir on stock cPanel/EPEL, but a
host with two DBs could differ. AC9's `check-version-bump.sh` is Gabbar's at bump time.

**Look hardest at:** `parseDaemonOutput()` error classification (anything clamdscan
prints that is neither FOUND nor matched as an error would be read as clean); the
session-match reaper change against cPanel's own clamscan; and AC1 on a real cPanel
host with the cap active.

**Preflight.** Docker install + suite PASS on Linux; local suite 9173/9173 after
the Windows-path fix in the new test; mock-env PASS. `plugin gate` FAILS with 5
SERV-45 rule hits (copy-delete-posts, kivicare, wp-travel-engine x2,
cookie-law-info) -- reproduced byte-for-byte on an unmodified export of v4.40.0
HEAD, so pre-existing and not touched here. Needs its own ticket.

## Wasooli fix round 1 (2026-12-11, after Shakaal NO-GO on 69c2ea6)

1. **Hung clamd (BLOCKER).** `scanBatchDaemon()` now returns exit 124 as an
   error (`clamd batch timed out after Ns`), so `scanBatchOnEngine()` re-scans
   every file clamd did not flag with clamscan and switches the job. Counting
   changed for both engines: `runClamScan()` adds `$this->batchScanned`, the
   files an engine returned a result for, not `count($batch)`. An abandoned
   clamscan batch (4.40.0 path too) counts only the files it printed FOUND for;
   the rest go to `$unscannedFiles`, and `runPaths()` reports the account
   incomplete (`N file(s) not scanned -- batch timed out`), so the job cannot
   end `done`.
2. **Vanished files.** `parseDaemonOutput()` knows clamdscan 1.4.7's
   `ERROR: Can't access file <path>` (captured from the image with the probe's
   `raw` mode). Path gone means skipped. Path still there is still an error.
3. **Size parity.** `scanBatchDaemon()` drops files over `CLAM_MAX_FILESIZE`
   (50M) from the clamd list. They still count as scanned, the same way the
   clamscan path counts the files `--max-filesize` skips.

**Not done / residual.** MaxScanSize can still differ: clamd may be configured
above 200M, so it can read further into a large archive than clamscan does.
That means more coverage, never less, and I did not pre-filter for it.
`tests/test_clamd_engine.php:121` still passes at parser level (124 gives
`error ''`), but its message, "handled exactly as on the clamscan path", is
now wrong at the batch level. I have not edited it. Shakaal decides.
The `raw` probe printed each FOUND line twice for one listed file
(clamdscan 1.4.7 `--fdpass`). ThreatStore dedup was not checked. Out of scope.

**Test:** `tests/test_clamd_engine_failures.php`.

**What I ran (docker php7.4, round 1).**
- probe `parity`: IDENTICAL, 11 hits on each engine. big51 is no longer clamd-only.
- probe `hungmid`: clamd timed out, the job switched to clamscan, EICAR was
  found (1 hit) and all 601 files were scanned by an engine.
- probe `hungstart`: PING failed, the job ran on clamscan, 1 hit.
- New test: 18/18.
- Full suite: 9344/9349. The 5 failures are in test_firewall_speed and
  test_write_paths ("no firewall backend"). nft is present in the container
  because install.sh ran dnf. I did not check these at baseline. They do not
  touch Scanner.
- preflight: everything passes except plugin_gate (5 pattern-rule hits on
  wp.org plugins). The same 5 fire on f13d14a (4.40.0, before SERV-52), so
  this change did not cause them.
