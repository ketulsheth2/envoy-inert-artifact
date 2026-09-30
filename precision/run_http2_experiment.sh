#!/usr/bin/env bash
# Run the HTTP/2 mechanism experiment for paper section VII-E.
#
# WHAT THIS TESTS
#   Source reading at v1.39.0 shows ext_authz never enforces max_request_bytes itself when
#   allow_partial_message=false: isBufferFull() returns false unconditionally (ext_authz.cc:1180).
#   It delegates the bound to the generic stream buffer via setBufferLimit() (ext_authz.cc:464), so
#   the 413 is produced by FilterManager::requestDataTooLarge() (filter_manager.cc:569) -- a
#   component that cannot see the pending authorization decision.
#
#   Whether that path is reached depends on codec framing of end_stream:
#     HTTP/1.1  body arrives as decodeData(data,false); end_stream comes separately (:1300, :1354)
#               -> buffer fills -> 413 before any authz call.
#     HTTP/2    a DATA frame with END_STREAM sets remote_end_stream_ before dispatch (:1268-69) so
#               sendEndStream() is true and body+end_stream arrive in ONE call -> ext_authz takes
#               the end_stream branch -> the limit is never consulted -> failure_mode_allow -> 200.
#
#   PREDICTION: the divergence is a framing race, so it should disappear once the body cannot be
#   delivered in a single frame carrying END_STREAM.
#
#   The published sweep could not have caught this: bodies of 0..70 bytes against
#   max_request_bytes=32 all fit in one DATA frame.
#
# DESIGN NOTE (why two runs, one build)
#   The patch makes both the limit and the body sizes read from the environment, so the binary is
#   built once and run twice. Run 1 reproduces the published result exactly. Run 2 uses a 64 KiB
#   limit with multi-frame bodies. The limit is raised in run 2 deliberately: with a 32-byte stream
#   buffer limit, HTTP/2 flow control gives a degenerate window and a large body can stall rather
#   than answer the question.
#
# SAFETY
#   harness/ext_authz_boundary_probe_test.cc is backed up and restored on exit, including on error.
#
set -uo pipefail

REPO_ROOT="${INERT_ROOT:-$HOME/Work/inert}"
ENVOY_DIR="$REPO_ROOT/third_party/envoy"
FIXTURE="$REPO_ROOT/harness/ext_authz_boundary_probe_test.cc"
TARGET="//test/extensions/inert:ext_authz_boundary_probe_test"
LOG_DIR="${LOG_DIR:-/tmp/h2-mechanism}"

export USE_BAZEL_VERSION="${USE_BAZEL_VERSION:-8.7.0}"
# releases.bazel.build is blocked on this network; the GitHub mirror serves the same artifacts.
export BAZELISK_BASE_URL="${BAZELISK_BASE_URL:-https://github.com/bazelbuild/bazel/releases/download}"

BAZEL="$(command -v bazelisk || command -v bazel)"
[[ -n "$BAZEL" ]]        || { echo "FATAL: neither bazelisk nor bazel on PATH"; exit 1; }
[[ -f "$FIXTURE" ]]      || { echo "FATAL: fixture not found: $FIXTURE"; exit 1; }
[[ -d "$ENVOY_DIR" ]]    || { echo "FATAL: no envoy checkout: $ENVOY_DIR (run: make envoy)"; exit 1; }
[[ -e "$ENVOY_DIR/test/extensions/inert" ]] || { echo "FATAL: not grafted (run: make graft)"; exit 1; }

mkdir -p "$LOG_DIR"
BACKUP="$LOG_DIR/fixture.orig.cc"
cp "$FIXTURE" "$BACKUP"
restore() { cp "$BACKUP" "$FIXTURE"; echo; echo "[restored $FIXTURE from backup]"; }
trap restore EXIT

echo "=== 1/4  Patching fixture to read limit and sizes from the environment ==="
python3 - "$FIXTURE" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()

# Make the limit runtime-configurable.
old_limit = "constexpr uint32_t kMaxRequestBytes = 32;"
new_limit = """// Patched by run_http2_experiment.sh: runtime-configurable so one binary serves both runs.
uint32_t maxRequestBytes() {
  if (const char* v = std::getenv("INERT_MAX_REQUEST_BYTES")) {
    return static_cast<uint32_t>(std::strtoul(v, nullptr, 10));
  }
  return 32;
}"""
assert old_limit in s, "limit constant not found; fixture changed?"
s = s.replace(old_limit, new_limit)
s = s.replace("buffer->set_max_request_bytes(kMaxRequestBytes);",
              "buffer->set_max_request_bytes(maxRequestBytes());")

# Make the size sweep runtime-configurable.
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
assert old_sizes in s, "sizes vector not found; fixture changed?"
s = s.replace(old_sizes, new_sizes)

# Includes the patch depends on.
s = s.replace('#include <chrono>', '#include <chrono>\n#include <cstdlib>\n#include <sstream>', 1)

open(p, "w").write(s)
print("  patched OK")
PY
[[ $? -eq 0 ]] || { echo "FATAL: patch failed"; exit 1; }

cd "$ENVOY_DIR" || exit 1

echo
echo "=== 2/4  Building (warm cache: minutes; cold: 1-2 h) ==="
"$BAZEL" build "$TARGET" 2>&1 | tail -4
# shellcheck disable=SC2181
if [[ ${PIPESTATUS[0]} -ne 0 ]]; then echo "FATAL: build failed"; exit 1; fi

run_sweep() {
  local name="$1" mrb="$2" sizes="$3"
  echo
  echo "--- run: $name  (max_request_bytes=$mrb) ---"
  "$BAZEL" test "$TARGET" \
    --test_output=all \
    --cache_test_results=no \
    --test_timeout=1800 \
    --test_env=INERT_MAX_REQUEST_BYTES="$mrb" \
    --test_env=INERT_BODY_SIZES="$sizes" \
    > "$LOG_DIR/$name.log" 2>&1
  grep -E '^(BOUNDARY|SWEEP)' "$LOG_DIR/$name.log" | sort -u || echo "  (no output; see $LOG_DIR/$name.log)"
}

echo
echo "=== 3/4  Run 1: reproduce the published result (single-frame bodies) ==="
run_sweep "published" 32 "0,1,16,31,32,33,48,70"

echo
echo "=== 4/4  Run 2: multi-frame bodies, 64 KiB limit (the prediction) ==="
run_sweep "multiframe" 65536 "32768,65535,65536,65537,100000,200000"

cat <<'INTERPRET'

==============================================================================
HOW TO READ THIS

Run 1 (published) should be unchanged from the paper:
  HTTP/1.1  sizes >= 32  -> status=413, admitted=no
  HTTP/2    every size   -> status=200, admitted=yes

Run 2 is the test. Look only at the HTTP/2 rows for sizes above 65536:

  * status=413  -> PREDICTION CONFIRMED. The divergence is a framing race: once the first DATA
                   frame cannot carry END_STREAM, the buffer watermark fires and the documented
                   precedence takes effect. Section VII-E can state the mechanism as established
                   by execution rather than by source reading, and the falsifiable-prediction
                   paragraph becomes a confirmed one.

  * status=200  -> PREDICTION REFUTED. The end_stream branch is not the whole story, and HTTP/2 has
                   no effective bound at any size tested. Do not soften this: rewrite VII-E, and
                   report that max_request_bytes is not a fail-closed bound on HTTP/2 at all. This
                   is the more serious finding of the two.

  * status=TIMEOUT -> inconclusive for that cell, most likely flow-control stall rather than a
                   verdict. Re-run that size with a larger limit (e.g. INERT_MAX_REQUEST_BYTES
                   above the body size) to separate a stall from a decision.

Full logs: in the directory printed above. The fixture is restored automatically.
==============================================================================
INTERPRET
