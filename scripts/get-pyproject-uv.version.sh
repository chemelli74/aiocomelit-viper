#!/usr/bin/env bash
set -euo pipefail

awk -F '"' '
  /^\[tool\.uv-version\]/ { found = 1; next }
  found && /^version =/ { print $2; exit }
' pyproject.toml
