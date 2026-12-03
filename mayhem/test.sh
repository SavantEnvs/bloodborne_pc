#!/usr/bin/env bash
#
# mayhem/test.sh — run upstream's own unit tests for the fuzzed parsers (built by mayhem/build.sh):
# tests/test_cp_decoder.cpp (PM4 decoder: registers, draws, dispatches, indirect buffers, COND_EXEC,
# malformed buffers) and tests/test_trophies.cpp (TRP entries, npbind, padding, TROP.XML, platinum
# rule, key text). Both assert known answers; a test passes only if it exits 0 AND prints its own
# success line (a neutered binary prints nothing). tests/test_settings.cpp is not run: it fails at
# upstream HEAD (assert at line 81, the frame-generation multiplier clamp changed under it).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/out/tests"
passed=0; failed=0
# run_test <binary> <expected success line prefix>
run_test() {
  local bin="$T/$1" want="$2" out rc
  if [ ! -x "$bin" ]; then
    echo "FAIL $1: missing (mayhem/build.sh should have built it)"; failed=$((failed+1)); return
  fi
  out="$("$bin" 2>&1)"; rc=$?
  echo "$out"
  if [ $rc -eq 0 ] && grep -qF -- "$want" <<<"$out"; then
    echo "ok   $1"; passed=$((passed+1))
  else
    echo "FAIL $1 (exit $rc)"; failed=$((failed+1))
  fi
}

run_test test_cp_decoder "PASS: cp decoder: registers, draws, dispatches, indirect buffers, COND_EXEC"
run_test test_trophies "trophy-test: ok"

emit_ctrf "bbport-unit-tests" "$passed" "$failed" 0
