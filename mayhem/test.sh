#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# Runs upstream's own unit tests for the harnessed code, built by mayhem/build.sh with normal flags:
#   mayhem/build/ols_unittest  — one UnitTest++ binary: upstream's LIGHT tier and the FULL-tier tests that
#                                link without the TLS layer (LIGHT_TESTS/FULL_TESTS in mayhem/build.sh)
#   mayhem/build/http_moovtest — test/http/moovtest.cpp (MP4 moov known-answer fixtures)
B="$SRC/mayhem/build"
for t in "$B/ols_unittest" "$B/http_moovtest"; do
  [ -x "$t" ] || { echo "missing $t — mayhem/build.sh did not build it" >&2; emit_ctrf "unittest-cpp" 0 1 0; exit 1; }
done
passed=0; failed=0
# Some suites (gzipbuftest) write scratch files into the cwd, so run it from a scratch directory; it finds
# the source tree from its own absolute path (test/unittest_helpers.cpp get_server_root).
scratch=$(mktemp -d "${TMPDIR:-/tmp}/ols_unittest.XXXXXX")
out=$(cd "$scratch" && "$B/ols_unittest" 2>&1); rc=$?
rm -rf "$scratch"
echo "$out"
# UnitTest++ prints "Success: N tests passed." or "FAILURE: F out of N tests failed (...)."
if [[ $rc -eq 0 && "$out" =~ Success:\ ([0-9]+)\ tests?\ passed ]]; then
  passed=$((passed + BASH_REMATCH[1]))
elif [[ "$out" =~ FAILURE:\ ([0-9]+)\ out\ of\ ([0-9]+)\ tests ]]; then
  failed=$((failed + BASH_REMATCH[1])); passed=$((passed + BASH_REMATCH[2] - BASH_REMATCH[1]))
else
  echo "ols_unittest: no UnitTest++ summary (rc=$rc)" >&2; failed=$((failed + 1))
fi
# moovtest exits 0 only when every fixture parses to the expected sample tables; it prints nothing
# on success and the failing fixture name on stderr otherwise.
err=$("$B/http_moovtest" 2>&1 >/dev/null); rc=$?
if [ $rc -eq 0 ] && [ -z "$err" ]; then
  passed=$((passed + 1))
else
  echo "http_moovtest failed (rc=$rc): $err" >&2; failed=$((failed + 1))
fi
emit_ctrf "unittest-cpp" "$passed" "$failed" 0
