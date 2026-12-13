#!/bin/bash
# Cheap facts for Champu: no transcript contents, no network, changes nothing.
# Usage: pipeline-status.sh <subagents-dir> [worktree ...]
T="${1:?subagents directory needed}"; shift; now=$(date +%s)
echo "now $(date '+%F %H:%M')"
echo "== agent output, most recent first (minutes since last write)"
ls -t "$T"/agent-*.jsonl 2>/dev/null | head -6 | while read -r f; do
  echo "$(( (now - $(stat -L -c %Y "$f")) / 60 )) min  $(basename "$f" .jsonl)"; done
for w in "$@"; do
  [ -d "$w" ] || { echo "== $w MISSING"; continue; }
  echo "== $w $(git -C "$w" branch --show-current)"
  echo "last commit $(( (now - $(git -C "$w" log -1 --format=%ct)) / 60 )) min ago: $(git -C "$w" log -1 --format='%h %s' | cut -c1-80)"
  echo "uncommitted files: $(git -C "$w" status --short | wc -l)"; done
echo "== containers"; docker ps --format '{{.Names}}  {{.Status}}' 2>&1 | head -12
