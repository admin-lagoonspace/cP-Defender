---
description: Hand a task to Gabbar — release manager.
argument-hint: <release task, or leave empty to cut the ready release>
---

Use the Agent tool with `subagent_type: "gabbar"` and pass the task below as the prompt.

Gabbar gathers the week's unreleased work, decides the version bump, assembles
the changelog, publishes, and mirrors to the CDN. Releases go out any day, as
soon as Shakaal says GO on the exact commit and the gate is green. That GO is
the user's standing go-ahead (user, 29 and 30 Dec 2026): tell Gabbar to publish,
never ask the user again. Without Shakaal's GO, say so rather than releasing
untested work.

Gabbar does not write product code.

Task (if empty: cut the release that has Shakaal's GO):

$ARGUMENTS
