#!/usr/bin/env bash
set -euo pipefail

export UV_LINK_MODE=copy
UV_VERSION=$("$(dirname "$0")/get-pyproject-uv.version.sh")
if ! uv --version 2>/dev/null | grep -q "$UV_VERSION"; then
  pipx install "uv==$UV_VERSION" --force
fi
if ! prek --version >/dev/null 2>&1; then
  uv tool install prek
fi
uv sync --all-groups
prek install --overwrite
