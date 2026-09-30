#!/usr/bin/env bash
# Disentangle max_request_bytes from the HTTP/2 flow-control window.
#
# WHY THIS RUN EXISTS
#   The multiframe run established that HTTP/2 does enforce the bound for large bodies:
#
#     limit = 65536    H1: 413 iff size > 65536          (exact)
#                      H2: 200 at 65537, 413 at 100000   (threshold well above the limit)
#
#   That confirms the divergence is a delivery effect rather than an absent bound. But it cannot say
#   WHICH quantity sets the HTTP/2 threshold, because 65536 is simultaneously
#     (a) the configured max_request_bytes, and
#     (b) Envoy's default HTTP/2 initial stream window.
#   The two coincide, so the run is confounded.
#
#   Two competing accounts, with very different consequences for an operator:
#
#     LIMIT-DRIVEN   The threshold tracks max_request_bytes. HTTP/2 enforces the configured bound,
#                    just imprecisely -- it overshoots by up to one window. Bad, but bounded, and
#                    the configured value still governs.
#
#     WINDOW-DRIVEN  The threshold tracks the flow-control window and is largely independent of
#                    max_request_bytes. Then on HTTP/2 the configured limit is NOT the operative
#                    bound: a body below the window is admitted no matter how small the limit is.
#                    This is the more serious finding, and it would mean an operator who sets
#                    max_request_bytes=32 as a fail-closed backstop actually has a ~64 KiB one.
#
#   The discriminating configuration is a limit far below the window. If a 32-byte limit still
#   admits ~64 KiB on HTTP/2 and only rejects above the window, the account is window-driven.
#
# MATRIX
#   A. limit=32     sizes spanning the window          -> is the threshold at the window?
#   B. limit=1024   same sizes                         -> does the threshold move with the limit?
#   C. limit=65536  sizes between 65537 and 100000     -> narrow the crossover seen already
#
#   A and B share sizes on purpose: if their thresholds are identical, the limit is not what sets
#   the HTTP/2 boundary.
#
# COST
#   The patch is byte-identical to run_http2_experiment.sh, so bazel's action cache should hit and
#   no recompilation is needed. Expect the three runs only.
#
set -uo pipefail

REPO_ROOT="${INERT_ROOT:-$HOME/Work/inert}"
ENVOY_DIR="$REPO_ROOT/third_party/envoy"
FIXTURE="$REPO_ROOT/harness/ext_authz_boundary_probe_test.cc"
TARGET="//test/extensions/inert:ext_authz_boundary_probe_test"
LOG_DIR="${LOG_DIR:-/tmp/h2-threshold}"

export USE_BAZEL_VERSION="${USE_BAZEL_VERSION:-8.7.0}"
export BAZELISK_BASE_URL="${BAZELISK_BASE_URL:-https://github.com/bazelbuild/bazel/releases/download}"

BAZEL="$(command -v bazelisk || command -v bazel)"
[[ -n "$BAZEL" ]]   || { echo "FATAL: no bazelisk/bazel on PATH"; exit 1; }
[[ -f "$FIXTURE" ]] || { echo "FATAL: fixture not found: $FIXTURE"; exit 1; }

mkdir -p "$LOG_DIR"
BACKUP="$LOG_DIR/fixture.orig.cc"
cp "$FIXTURE" "$BACKUP"
restore() { cp "$BACKUP" "$FIXTURE"; echo; echo "[restored $FIXTURE]"; }
trap restore EXIT

echo "=== 1/3  Patching (identical to previous run, so the build should cache-hit) ==="
python3 - "$FIXTURE" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old_limit = "constexpr uint32_t kMaxRequestBytes = 32;"
new_limit = """// Patched by run_http2_experiment.sh: runtime-configurable so one binary serves both runs.
uint32_t maxRequestBytes() {
  if (const char* v = std::getenv("INERT_MAX_REQUEST_BYTES")) {
    return static_cast<uint32_t>(std::strtoul(v, nullptr, 10));
  }
  return 32;
}"""
assert old_limit in s, "limit anchor missing"
s = s.replace(old_limit, new_limit)
s = s.replace("buffer->set_max_request_bytes(kMaxRequestBytes);",
              "buffer->set_max_request_bytes(maxRequestBytes());")
old_sizes = "  const std::vector<size_t> sizes = {0, 1, 16, 31, 32, 33, 48, 70};"
new_sizes = """  std::vector<size_t> sizes = {0, 1, 16, 31, 32, 33, 48, 70};
  if (const char* v = std::getenv("INERT_BODY_SIZES")) {
    sizes.clear();
    std::stringstream ss(v);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
      if (!tok.empty()) {
        sizes.push_back(static_cast<size_t>(std::strtoul(tok.c_str(), nullptr, 10)));
      }
    }
  }
  std::cerr << "SWEEP max_request_bytes=" << maxRequestBytes() << " sizes=" << sizes.size()
            << std::endl;"""
assert old_sizes in s, "sizes anchor missing"
s = s.replace(old_sizes, new_sizes)
s = s.replace('#include <chrono>', '#include <chrono>\n#include <cstdlib>\n#include <sstream>', 1)
open(p, "w").write(s)
print("  patched OK")
PY
[[ $? -eq 0 ]] || { echo "FATAL: patch failed"; exit 1; }

cd "$ENVOY_DIR" || exit 1
echo
echo "=== 2/3  Build (expect a cache hit) ==="
"$BAZEL" build "$TARGET" 2>&1 | tail -3
if [[ ${PIPESTATUS[0]} -ne 0 ]]; then echo "FATAL: build failed"; exit 1; fi

# Sizes straddling the 65536 default window, plus points well past it.
WINDOW_SWEEP="1024,16384,32768,65535,65536,65537,98304,131072"

run() {
  local name="$1" mrb="$2" sizes="$3"
  echo
  echo "--- $name: max_request_bytes=$mrb ---"
  "$BAZEL" test "$TARGET" \
    --test_output=all --cache_test_results=no --test_timeout=1800 \
    --test_env=INERT_MAX_REQUEST_BYTES="$mrb" \
    --test_env=INERT_BODY_SIZES="$sizes" \
    > "$LOG_DIR/$name.log" 2>&1

  # Collapse the 10 parameterisations: report per (protocol, size), flagging any disagreement.
  python3 - "$LOG_DIR/$name.log" <<'PY'
import re, sys, collections
rows = collections.defaultdict(set)
for line in open(sys.argv[1], errors="ignore"):
    m = re.search(r'^BOUNDARY (\S+) bytes=(\d+) status=(\S+)', line)
    if not m:
        continue
    params, size, status = m.group(1), int(m.group(2)), m.group(3)
    proto = "HTTP/2 " if "Http2Downstream" in params else "HTTP/1.1"
    rows[(proto, size)].add(status)
print(f"    {'size':>8}  {'HTTP/1.1':>10}  {'HTTP/2':>10}")
sizes = sorted({s for _, s in rows})
for s in sizes:
    def cell(p):
        v = rows.get((p, s), set())
        if not v:
            return "-"
        return next(iter(v)) if len(v) == 1 else "MIXED:" + "/".join(sorted(v))
    print(f"    {s:>8}  {cell('HTTP/1.1'):>10}  {cell('HTTP/2 '):>10}")
PY
}

echo
echo "=== 3/3  Three configurations ==="
run "limit32"    32    "$WINDOW_SWEEP"
run "limit1024"  1024  "$WINDOW_SWEEP"
run "limit65536" 65536 "65537,70000,80000,90000,98304"

cat <<'INTERPRET'

==============================================================================
HOW TO READ THIS

Compare where HTTP/2 flips from 200 to 413 in limit32 versus limit1024.

  * Both flip at the SAME size (just above 65536)
        -> WINDOW-DRIVEN. The HTTP/2 threshold is set by the flow-control window, not by
           max_request_bytes. The configured limit is not the operative bound on HTTP/2 at all:
           any body below the window is admitted regardless of how small the limit is. Report this
           as the headline -- it is materially worse than "the bound is imprecise", because an
           operator who sets a 32-byte backstop actually has a ~64 KiB one.

  * The flip MOVES with the limit (limit1024 flips earlier than limit32)
        -> LIMIT-DRIVEN. HTTP/2 does enforce the configured bound, overshooting by roughly one
           window. Report the overshoot and its size.

  * HTTP/1.1 should flip at exactly limit+1 in both, which is the control. If it does not, something
    other than the codec is in play and neither conclusion above is safe.

limit65536 narrows the crossover already observed between 65537 (admitted) and 100000 (rejected).

Any MIXED cell means the 10 parameterisations disagreed -- that would be the first
non-determinism seen in this experiment and must be investigated, not averaged.
==============================================================================
INTERPRET
