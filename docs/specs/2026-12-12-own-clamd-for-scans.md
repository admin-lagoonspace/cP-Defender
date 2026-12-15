# Scan with our own clamd when the shared one is set up for mail (SERV-62)

**Asked for:** "The product must not edit that shared config or restart that clamd" / "No silent loss of detection versus clamscan; any difference must be deliberate and shown in the scan log" / "the spec must say how the limit is honoured or what the panel says when it is not" (from the SERV-62 brief)
**Status:** ready-for-shakaal
**Size:** Z. It repairs engine selection in the shipped file scan (SERV-52). Nothing is installed or enabled permanently, and there is no new screen. If Gabbar reads a job-scoped daemon as architecture, raise it before release.

## What the user is actually trying to achieve
Fast scans on an ordinary cPanel server, without the operator editing the mail
system's config, without missing anything clamscan finds, and within the CPU
limit they set.

## What exists today
All in `backend/lib/Scanner.php` at v4.40.1.

- `selectScanEngine()` (1803) knows one clamd: the host's. `clamdScanProblem()`
  (1730) refuses it if `PhishingSignatures` is `no`. One production cPanel host had
  exactly that, so it stayed on clamscan. Its file mtime suggests a stock cPanel
  config; **unconfirmed**, and cPanel's documentation gives no default.
- With the option set to `yes` by the operator, that host went from about 4,000 to
  about 57,000 files/h averaged over an hour. The rate varies a lot with file size.
- **The refusal is correct.** Measured 2026-12-12 in the docker image (ClamAV
  1.4.7, database 28208): with phishing signatures off, an `HTML.Phishing.*` test
  signature stopped matching. At least 598 signatures in that database have the
  `HTML.Phishing` / `Email.Phishing` names this affects. Phishing pages are a
  common thing to find in a hacked account.
- **Gap in 4.40.1:** `PhishingScanURLs no` is not checked. In the same test,
  turning it off lost `Heuristics.Phishing.Email.SSL-Spoof` on a mail file that
  default clamscan reports. The same host has it set to `no`, so since the operator's
  edit its scans can miss this class of detection, with nothing in the log.
- `cpuCapPrefix()` (116) caps clamscan in a systemd scope. `scanBatchDaemon()`
  (2936) deliberately leaves it off because it would cap only the thin client. clamd
  took about 70-95% of one core in snapshots, against a limit of 30%.
- `renderCpuCapMode()` (`frontend/js/app.js` 5308) says "In force: cgroup CPU quota
  at N% of one core" even while clamd does the work. That is a false claim.

## Options weighed

| Option | For | Against |
|---|---|---|
| **(a) Our own clamd, for the scan only. RECOMMENDED** | Same options as clamscan; can be CPU-capped; mail untouched | A second signature database in RAM (the shared one uses 1.2-1.8 GB); start-up time; lifecycle to manage |
| (b) Shared clamd with phishing off, loss logged | No extra RAM; simple | Drops real detections; cannot be capped without capping mail |
| (c) Shared clamd plus a clamscan pass for phishing only | No large daemon | Two passes per file, a signature subset to maintain, still uncapped |

(b) fails on detection and on the CPU limit. A log line does not make missed
phishing pages acceptable in a security product.

## Requirements

**Choosing the engine**
1. Order for a job: own clamd, then shared clamd, then clamscan. Each rejected
   engine's reason is in the scan log.
2. The own clamd is started only if all hold: a clamd and a suitable clamdscan
   binary exist; systemd accepts a CPU quota and memory limit; `MemAvailable` is at
   least 3 GB; and the job has more than 2 batches of files. Smaller jobs do not
   start one. They use an own clamd that is already running, else order as in 1.
3. The shared clamd keeps every 4.40.1 check and is also refused when
   `PhishingScanURLs` is off. `PhishingSignatures no` stays a refusal.

**Detection**
4. The own clamd uses the same signature directory as clamscan and settings
   equivalent to the product's clamscan command: 50M file, 200M scan size, phishing
   signatures and phishing URL checks on, all file types on, no exclusions, PUA off.
   No setting is left to a default that differs from clamscan's.
5. It gives the same detections as clamscan on the same files. Any difference found
   in testing is fixed, or is named in the scan log and the CHANGELOG.

**Leaving mail alone**
6. The product never writes the shared clamd's config, and never restarts, signals
   or re-prioritises that daemon. The own clamd has its own config, socket, PID file
   and log, none under cPanel's directories.
7. Only root can connect to the own socket. (Anyone who can reach a clamd socket can
   send it SHUTDOWN.)
8. The own daemon cannot be mistaken for the mail clamd: cPanel's service status and
   restart act on the mail clamd only, and a stopped mail clamd still shows as down
   while ours runs.

**Lifecycle**
9. At most one own clamd per server, shared by concurrent jobs. It stops within 60 s
   of the last job ending by any route: done, failed, cancelled or worker killed.
   Uninstalling the plugin stops it. It is never enabled at boot.
10. It can be turned off with one setting, `scan_own_clamd` (default `1`).

**CPU limit**
11. The own clamd runs under a kernel quota equal to `cpu_limit_percent` of one core,
    including while it loads signatures. The limit is for the daemon, not per job.
    With the hard cap off, or the limit at 100, it runs without a quota.
12. The shared clamd is never capped. When a scan uses it, the log and the panel say
    so: "Not applied to this scan: it is using the server's shared ClamAV service,
    which also checks mail, so the N% limit does not cover it."
13. The panel reports what the running scan is using, or, with none running, what the
    last one used, labelled as such. "In force" appears only when the process doing
    the scanning is under the quota. If unknown, it says unknown.

**Log line**
14. One of these per job, plus one on any change of engine:
    - `scan engine: own clamd (cpu limit 30% of one core; shared clamd not used: PhishingSignatures is off)`
    - `scan engine: shared clamd (socket ...; cpu limit not applied; own clamd: 2.1 GB free, needs 3 GB)`
    - `scan engine: clamscan (own clamd: ...; shared clamd: ...)`

## Explicitly out of scope
- Editing the shared config, or advising the operator to. Whether the earlier manual
  edit is reverted is the operator's decision.
- An always-on ServerScrub daemon, or using this one for real-time monitoring.
- Installing ClamAV, capping or pacing the shared clamd, multiscan,
  `runClamScanLegacy()`, and capping the PHP worker.

## Failure behaviour

| Situation | Result |
|---|---|
| RAM below 3 GB, or `MemAvailable` unreadable | Do not start; next engine; reason logged |
| No systemd quota (some containers) | Do not start; next engine |
| Start fails, or no PONG by the deadline | Stop and clean up; next engine; not retried in that job |
| Crash, memory limit hit, or batch timeout mid-scan | SERV-52 rule: keep FOUND lines, re-scan the rest with clamscan, finish the job on clamscan |
| Leftover socket or daemon from a dead worker | Reused only if it answers and its settings still match; else removed. Only ours is ever signalled |
| Cancel while signatures load | Job stops as usual; daemon gone within 60 s |
| `cpu_limit_percent` changed mid-scan | Applies at the next daemon start; panel shows the value in force |

## Resource bounds
- RAM: 3 GB available to start, checked once per start. Kernel memory limit 2.5 GB,
  so an overrun kills our daemon rather than a customer process. Signature reloads
  must not hold two databases in memory.
- Start-up deadline: 600 s. At a low quota, loading takes minutes.
- One daemon, one start attempt per job, 5 s PING, existing batch timeout.
- Signature changes are picked up within 1 hour on a long scan.
- Own log capped at 1 MB. No new filesystem walk.
- Expected speed at 30%: roughly 18,000-24,000 files/h, scaled from the figures
  above. **An estimate, not a promise**; measure it.

## Acceptance criteria
Lifecycle and quota checks need a systemd-enabled AlmaLinux 8 container or VM; the
normal docker image has no systemd. State which was used for each.

1. **Regression case.** Shared `clamd.conf` fixture whose active lines are `PidFile`,
   `LocalSocket /run/clamav/clamd.sock`, `FixStaleSocket yes`, `ScanMail yes`,
   `PhishingSignatures no`, `PhishingScanURLs no`. A job of more than 2 batches uses
   the own clamd and logs the first line in 14. The fixture's checksum and the shared
   daemon's PID are unchanged afterwards.
2. Same fixture with `PhishingSignatures yes`: the shared clamd is still refused,
   naming `PhishingScanURLs`. With both `yes`, it is accepted.
3. Parity, own clamd against clamscan: identical file and signature-name lists for
   EICAR, an `HTML.Phishing.*` test signature, a spoofed-link `.eml`, a PHP shell, a
   51 MB file, a small zip with a 60 MB member, and a clean tree. Both report the
   same number of loaded signatures.
4. With the limit at 30, the daemon's CPU time from its cgroup is at most 33% of one
   core over any 60 s, during loading and scanning. Record files/h.
5. With available RAM reported as 2.9 GB, no daemon starts, the job completes on the
   next engine and the log gives both numbers.
6. Kill the own daemon mid-batch, and separately SIGSTOP it: EICAR in that batch is
   still reported, no file counts as scanned without a result, the job completes.
7. After done, cancel, and `kill -9` of the worker: no own daemon, socket or unit
   after 60 s. The shared clamd still answers PING.
8. Two concurrent jobs: one own daemon, and it survives the first job ending.
9. A non-root user cannot connect to the own socket.
10. Panel wording is checked in a browser for own clamd, shared clamd, clamscan and
    unknown. "In force" never appears for the shared clamd.
11. A 2-batch job starts no daemon.

## Open questions
None blocks the build. These are **assumptions** to check before release:

- **A1.** The config above is cPanel's stock file. Unconfirmed, and the design does
  not rely on it. Do not state it as fact in the CHANGELOG.
- **A2.** cPanel ships a `clamd` binary beside its `clamdscan`. Path not verified. If
  none is found, the own clamd is skipped with that reason.
- **A3.** cPanel's service check and restart may match clamd by process name.
  Unverified. Requirement 8 needs a check on a real cPanel host, read-only unless the
  operator approves a restart. Use a distinct process name either way.
- **A4.** 3 GB and 2.5 GB come from one host's 1.2-1.8 GB. Re-measure our daemon's
  peak, including a signature reload, and adjust with the figure recorded.
- **A5.** Preferring an uncapped shared clamd to a capped clamscan when the own one
  cannot run keeps 4.40.1's behaviour. It is disclosed, not hidden.
- **A6.** Consequence of requirement 3: a host with `PhishingScanURLs no` and under
  3 GB available returns to clamscan speed. Accepted, because the alternative is the
  silent loss described above. Put it in the CHANGELOG.

## Build notes (Wasooli, 2026-12-12)

Code: `backend/lib/OwnClamd.php` (all of the daemon), `backend/daemon/scan-av.sh`
(its supervisor), `Scanner::scanEngine()`, `flushBatch()`, `clamscanFailure()`,
`engineReport()`, and `cpuCapText()` in `frontend/js/app.js`.
Tests: `tests/test_own_clamd.php` in the suite; `tests/probes/probe_own_clamd.php`
for the lifecycle, in `docker/Dockerfile.systemd`.

How it stops: each worker holds a shared flock; the supervisor stops the daemon once
it can take the lock exclusively three times, 5 s apart. The kernel drops the lock of
a killed worker. A stuck supervisor is stopped by `reapStaleJobs()`.

### Measured in docker
AlmaLinux 8, systemd 239, **cgroup v2**, ClamAV 1.4.7, database 28208, limit 30%.

| Criterion | Result |
|---|---|
| 1 log line, shared config and PID | as specified, unchanged |
| 2 `PhishingScanURLs` | refused by name; both `yes` accepted |
| 3 parity | identical 5 detections, 456 files, 3,628,216 signatures on both |
| 4 CPU, worst 60 s | 30%. Loading 31 s. 110,928 files/h on 6,000 files of about 1.7 KB; real sites will be slower |
| 5 2.9 GB free | no daemon, both numbers logged |
| 6 kill, SIGSTOP | EICAR reported, 1,601 of 1,601 files, finished on clamscan |
| 7 done, cancel, `kill -9` | gone in 13, 16 and 15 s; shared clamd answers, same PID |
| 8 two jobs | one daemon, survives the first ending |
| 9 non-root connect | refused |
| 10 panel | wording run in headless Chrome for 15 states, not in a logged-in panel |
| 11 two batches | no daemon |

### Assumptions
- **A4, checked:** peak 963 MB, 974 MB through a signature reload. The 3 GB and 2.5 GB
  were kept: the shared one on a production host used 1.2-1.8 GB.
- **A1, A2, A3: only a real cPanel host can answer.** Also there: the quota and
  memory limit on **cgroup v1** (stock AlmaLinux 8; the reader is unit-tested on v1
  files, but systemd has not been seen setting them), that cPanel's clamd runs from a
  copy in our directory, that its clamconf names clamscan's signature directory,
  and files/h on real sites.

### Differences from the text above
- A 2.5 GB daemon has no swap either (`MemorySwapMax=0`, cgroup v2 only).
- Time spent waiting for the daemon to load does not count against a quick scan's
  per-account and whole-run limits.
- Added: `clamd_path`, read if set, like `clamscan_path`.
- Found and fixed because the panel claimed it: the `cpulimit` fallback could not run
  (`-f` is not an option of EPEL's build), and a clamscan that never ran counted as a
  clean batch. With `-i` it holds a child to 30%; without, the child takes 100%.
- Not changed: one file the daemon cannot read still moves the whole job to clamscan,
  as in SERV-52.

### Fix after Shakaal's first pass (Wasooli, 2026-12-13)

Blocker: `OwnClamd::start()` read a missing runtime directory as "it exited". A
`Type=simple` unit is active once forked, and the forked process makes the directory,
so on a loaded machine the check came first (12 of 142 starts; 0 of 120 idle).

- `unitEnded()` asks `systemctl show -p ActiveState` once a second. `inactive`,
  `failed` and `deactivating` are a failed start. No answer is not evidence.
- Second line: the directory missing for 60 s without a break is a failed start.
- Unchanged: ownership and permission checks, CPU and memory read-back, lease, stop.
- Tests: section 9 of `tests/test_own_clamd.php` (stand-in systemd, exact delays), and
  `slowdir` and `failstart` in the probe (real systemd, the unit held on a FIFO before
  it makes its directory). `slowdir` fails on the code before this fix.
- Seams for the tests: `$binDirs`, `$runDirGrace`, and `/run/systemd/system` is now
  looked for under `$runBase`. The production values are the same as before.
- Not changed: the three minors.

## Addition 2026-12-14: the limit follows the load

Asked for: scans at 13 to 23 files/s on an 8-core server that was a third to a
half idle.

- `OwnClamd::ceiling()`: `cpu_limit_percent` of the machine, at most
  `scan_cpu_share_max` (25) percent of it, never below `cpu_limit_percent` of one
  core. 8 cores: 200 % of one core. 1 or 2 cores: unchanged.
- `OwnClamd::want()`: half of (idle + the daemon's own use), in steps of 50 up, at
  once down; the old limit when the load average without our own work is above the
  number of cores, and when `/proc` cannot be read. Waiting for the disk is not idle.
- `OwnClamd::pace()` writes the quota of our own unit in the cgroup file (v1 and v2)
  and reads it back. Not `systemctl set-property`: it leaves a drop-in for the next
  start. A `daemon-reload` puts the old limit back until the next look.
- `Scanner::ask()` sends an untroubled batch over 1 to 4 `clamdscan`. After a cut-off
  it is one again, so the first file without an answer is still the slow one.
- `--multiscan` does nothing with `--file-list`, so it was no way to do this.

**Measured** (systemd image, ClamAV 1.4.7 with the full database, cgroup v2, 16
cores, 12,068 files of genuine packages and samples, same tree and an empty
database each time):

| | files/s | clamd, % of one core | memory of the daemon |
|---|---|---|---|
| before | 54.6 | 49 | 993 MB |
| share 12 (192 %, as on 8 cores) | 153.3 | 149 | 991 MB |
| share 25 (400 %) | 196.9 | 200 | 997 MB |

The 107 findings were the same each time. With 16 busy processes the quota was back
at 50 % within about 12 s and rose again within 16 s of their end. A stop took 0.2 s,
the daemon was gone within 20 s, and the next scan found the same 107.

**Not proven here:** cgroup v1 on a real kernel (only its files in a test), and the
gain on a production disk.

**Not done: skipping files unchanged since a clean scan.** There is no such memory
today; only clamd's own cache, which ends with the daemon. Our rules judge a file by
its place, its neighbours and what is recorded in the database, so "this file has not
changed" does not mean "the answer has not changed". It needs its own spec.
