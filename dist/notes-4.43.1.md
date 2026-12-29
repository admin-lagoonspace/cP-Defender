# ServerScrub 4.43.1

[4.43.1] - 2026-12-28

### Fixed
- **Turning Mail Shield on or off hung the WHM panel (SERV-231, critical).**
  Every command Mail Shield ran was wrapped in `timeout N` without a kill,
  and its output was read until the pipe closed. An Exim that ignored SIGTERM
  during the config self-test kept running, so the request never returned:
  one enable held the panel for 5.7 hours. The Docker Exim exits on TERM, so
  no test caught it. Each command now gets TERM at its limit and KILL 5
  seconds later, sent to its whole process group. Children that leave the
  group are killed as well; a real Exim does this for every `${run}` child,
  and one was found still running on the test server. Output is read without
  blocking and the call always returns within the limit plus 10 seconds.
  A timed-out step counts as failed, never done. Enable and repair roll back
  with the hand-written block restored byte for byte, and one alert names
  the step and the command. Disable still finishes, because removing our
  block must not be undone by a test message that never came back; it
  reports that the message was not verified. Enable, disable and repair now
  run as a background job. The panel gets an answer at once and polls until
  the job finishes. The same bounded runner now covers part of Firewall,
  MailGuard, MailQueue, MailShieldStore, NginxCache, OwnClamd, Scanner and
  MailboxInventory. Some commands in Firewall, MailGuard, MailQueue,
  OwnClamd and Scanner still run without a time limit in this release; they
  are bounded in 4.43.2.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
