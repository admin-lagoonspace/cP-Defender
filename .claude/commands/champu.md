---
description: Hand a task to Champu — delivery watchdog.
argument-hint: <what to check, or leave empty to check everything in flight>
---

Use the Agent tool with `subagent_type: "champu"` and pass the task below as the
prompt, along with the session's subagents directory, the worktrees in use, the
running agents' ids and the handoff file path.

Champu finds development, testing and release work that has stalled, died or
ended without a result, and restarts it from where it stopped.
Champu also runs the 2-hourly production gap check (read-only) and hands new
detection gaps to Dagdu. Champu does not write product code, judge quality,
approve or release. If it reports a restart
it could not send, send that message to the named agent yourself.

Task (if empty: check everything in flight):

$ARGUMENTS
