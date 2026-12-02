#!/bin/sh
# Keep dependency downloads, build caches, and temporary files inside this project.
set -eu
SAILLET_PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export GOPATH="$SAILLET_PROJECT_ROOT/.cache/go"
export GOMODCACHE="$SAILLET_PROJECT_ROOT/.cache/gomod"
export GOCACHE="$SAILLET_PROJECT_ROOT/.cache/gobuild"
export GOTMPDIR="$SAILLET_PROJECT_ROOT/.cache/tmp"
export TMPDIR="$SAILLET_PROJECT_ROOT/.cache/tmp"
export npm_config_cache="$SAILLET_PROJECT_ROOT/.cache/npm"
export CLANG_MODULE_CACHE_PATH="$SAILLET_PROJECT_ROOT/.cache/clang"
export GOTOOLCHAIN=local
export TEST_TELEMETRY_DIR="$SAILLET_PROJECT_ROOT/.cache/telemetry"
mkdir -p "$GOPATH" "$GOMODCACHE" "$GOCACHE" "$GOTMPDIR" "$npm_config_cache" "$CLANG_MODULE_CACHE_PATH" "$TEST_TELEMETRY_DIR"
printf 'off\n' > "$TEST_TELEMETRY_DIR/mode"
if [ "$#" -eq 0 ]; then
  echo "usage: sh scripts/project-env.sh command [args...]" >&2
  exit 2
fi
exec "$@"
