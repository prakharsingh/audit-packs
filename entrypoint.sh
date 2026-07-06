#!/bin/sh
set -e
# Git 2.35.2+ refuses to run in directories owned by a different user (the
# runner vs. root inside the Docker container). Mark the mounted workspace safe.
git config --global --add safe.directory "${GITHUB_WORKSPACE:-/github/workspace}"
exec python -m audit_packs_action.cli "$@"
