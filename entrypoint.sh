#!/bin/sh
set -e

# Git 2.35.2+ refuses to run in directories owned by a different user (the
# runner vs. root inside the Docker container). Mark the mounted workspace safe.
git config --global --add safe.directory "${GITHUB_WORKSPACE:-/github/workspace}"

# The runner passes file-command paths as host-absolute paths (e.g.
# /home/runner/work/_temp/_runner_file_commands/step_summary_xxx.md).
# Inside the Docker container that directory is mounted as /github/file_commands/.
# Remap each variable so Python can open() the correct container path.
_remap() {
    [ -n "$1" ] && printf '/github/file_commands/%s' "$(basename "$1")" || printf ''
}
GITHUB_STEP_SUMMARY=$(_remap "$GITHUB_STEP_SUMMARY")
GITHUB_OUTPUT=$(_remap "$GITHUB_OUTPUT")
GITHUB_ENV=$(_remap "$GITHUB_ENV")
GITHUB_STATE=$(_remap "$GITHUB_STATE")
GITHUB_PATH=$(_remap "$GITHUB_PATH")
export GITHUB_STEP_SUMMARY GITHUB_OUTPUT GITHUB_ENV GITHUB_STATE GITHUB_PATH

exec python -m audit_packs_action.cli "$@"
