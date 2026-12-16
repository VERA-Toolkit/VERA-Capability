#!/usr/bin/env bash
# Local check for the independent VERA-Capability module.
# Real-PostgreSQL acceptance requires VERA_TEST_PG_DSN; without it the PG
# tests explicitly SKIP and only database-free checks run.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
export GOWORK=off

if ! command -v go >/dev/null 2>&1; then
  go_bin="${VERA_GO_BINARY:-}"
  if [[ -z "$go_bin" && -f /c/msys64/ucrt64/bin/go.exe ]]; then
    go_bin=/c/msys64/ucrt64/bin/go.exe
  fi
  if [[ -n "$go_bin" && -f "$go_bin" ]]; then
    go_dir="$(cd -- "$(dirname -- "$go_bin")" && pwd)"
    go_root_candidate="$(dirname -- "$go_dir")/lib/go"
    if [[ -d "$go_root_candidate" ]]; then
      export GOROOT="$go_root_candidate"
    fi
    export PATH="$go_dir:$PATH"
  fi
fi
if ! command -v go >/dev/null 2>&1; then
  printf 'Go SDK not found; set VERA_GO_BINARY or put go on PATH.\n' >&2
  exit 127
fi

unformatted="$(gofmt -l .)"
if [[ -n "$unformatted" ]]; then
  printf 'Unformatted Go files:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test ./... -count=1 "$@"
go build ./...
if [[ -z "${VERA_TEST_PG_DSN:-}" ]]; then
  printf 'NOTE: VERA_TEST_PG_DSN is unset; real-PostgreSQL tests were skipped and are not acceptance evidence.\n' >&2
fi
