#!/usr/bin/env bash
# Nudge: if extension code changed since the last tag but its CHANGELOG didn't,
# print a draft entry to copy/paste. Never fails the push.
set -uo pipefail
LAST_TAG=$(git describe --tags --abbrev=0 2>/dev/null) || exit 0
EXT=packages/vscode-extension
CODE_CHANGED=$(git diff --name-only "$LAST_TAG"..HEAD -- "$EXT/src" "$EXT/package.json")
LOG_CHANGED=$(git diff --name-only "$LAST_TAG"..HEAD -- "$EXT/CHANGELOG.md")
if [ -n "$CODE_CHANGED" ] && [ -z "$LOG_CHANGED" ]; then
  echo "⚠ vscode-extension changed since $LAST_TAG but $EXT/CHANGELOG.md was not updated."
  echo "Draft entry (copy/paste and edit):"
  echo
  echo "## <next version>"
  git log "$LAST_TAG"..HEAD --oneline -- "$EXT" | sed 's/^[a-f0-9]* /- /'
fi
exit 0
