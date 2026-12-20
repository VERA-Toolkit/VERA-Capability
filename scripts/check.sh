#!/usr/bin/env bash
# Acceptance check for the independent VERA-Capability module.
#
# Default (acceptance): requires VERA_TEST_PG_DSN (real PostgreSQL is the only
# accepted backend) and asserts an exact test result: exit 0, FAIL=0, SKIP=0
# and PASS equal to VERA_CAPABILITY_EXPECTED_PASS (default below). A missing
# DSN, any skipped test or a changed test count fails the gate.
#
# --unit: opt-in database-free quick check. PostgreSQL tests are skipped and
# the run is explicitly NOT acceptance evidence (prints "UNIT MODE").
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
export GOWORK=off

mode=acceptance
extra_test_args=()
for arg in "$@"; do
  case "$arg" in
    --acceptance) mode=acceptance ;;
    --unit) mode=unit ;;
    *) extra_test_args+=("$arg") ;;
  esac
done

EXPECTED_PASS="${VERA_CAPABILITY_EXPECTED_PASS:-49}"

if [[ "$mode" == acceptance && -z "${VERA_TEST_PG_DSN:-}" ]]; then
  printf 'ACCEPTANCE FAILED: VERA_TEST_PG_DSN is required; real PostgreSQL is the only acceptance backend.\n' >&2
  printf 'For a database-free, non-acceptance quick check run: bash scripts/check.sh --unit\n' >&2
  exit 2
fi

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
go build ./...

test_log="$(mktemp)"
trap 'rm -f "$test_log"' EXIT
if [[ ${#extra_test_args[@]} -gt 0 ]]; then
  set +e
  go test ./... -count=1 -v "${extra_test_args[@]}" 2>&1 | tee "$test_log"
  test_exit=${PIPESTATUS[0]}
  set -e
else
  set +e
  go test ./... -count=1 -v 2>&1 | tee "$test_log"
  test_exit=${PIPESTATUS[0]}
  set -e
fi
if [[ "$test_exit" -ne 0 ]]; then
  printf 'ACCEPTANCE FAILED: go test exited %s\n' "$test_exit" >&2
  exit "$test_exit"
fi
pass=$(grep -c -- '--- PASS:' "$test_log" || true)
fail=$(grep -c -- '--- FAIL:' "$test_log" || true)
skip=$(grep -c -- '--- SKIP:' "$test_log" || true)
if [[ "$mode" == unit ]]; then
  printf 'UNIT MODE (not acceptance evidence): exit=0 PASS=%s FAIL=%s SKIP=%s\n' "$pass" "$fail" "$skip" >&2
  exit 0
fi
if [[ "$fail" -ne 0 || "$skip" -ne 0 || "$pass" -ne "$EXPECTED_PASS" ]]; then
  printf 'ACCEPTANCE FAILED: exit=0 FAIL=%s SKIP=%s PASS=%s expected_PASS=%s\n' \
    "$fail" "$skip" "$pass" "$EXPECTED_PASS" >&2
  exit 1
fi
printf 'ACCEPTANCE PASS: exit=0 PASS=%s SKIP=0 FAIL=0\n' "$pass"
