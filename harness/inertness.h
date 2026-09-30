#pragma once

// Shared vocabulary for the inertness harness.
//
// Architecture note, because it is not the obvious design. Envoy's integration fixture allows
// exactly one initialize() per process: configuration is finalised when the server starts and
// cannot be replaced. A metamorphic comparison needs the *same* witness run against *two*
// configurations, so it cannot happen inside one TEST_P.
//
// So the split is: this C++ layer executes exactly one (variant, witness) pair and emits a
// machine-readable Outcome; the Python driver in sweep/ runs the binary once per variant and
// performs the comparison. That also means the driver can explore new witnesses without
// recompiling, which matters because witnesses are LLM-generated.

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace Envoy {
namespace Inert {

// Stat names the oracle depends on. `cluster_0` and `config_test` are the cluster name and HCM
// stat prefix that Envoy's integration fixture uses by default; both are relied on by Envoy's
// own integration tests.
constexpr char kUpstreamRqTotal[] = "cluster.cluster_0.upstream_rq_total";
constexpr char kDownstreamRqCompleted[] = "http.config_test.downstream_rq_completed";
constexpr char kLdsUpdateSuccess[] = "listener_manager.lds.update_success";

// Which configuration this process is executing.
//
// Absent exists because two different questions have to be asked of a deferring control, and
// only one of them is answered by a strict/lax pair:
//
//   strict vs lax     — is this field's setting observable at all?
//   lax    vs absent  — when set lax, does the control contribute anything an operator could
//                       observe? If not, the control is inert even though it is configured,
//                       present in the chain, and incrementing its own counters.
//
// The second comparison is the one that catches an undischarged obligation, because a deferring
// filter is indistinguishable from no filter.
enum class Variant { Strict, Lax, Absent };

inline const char* variantName(Variant v) {
  switch (v) {
  case Variant::Strict:
    return "strict";
  case Variant::Lax:
    return "lax";
  case Variant::Absent:
    return "absent";
  }
  return "strict";
}

// How the control reached the data plane. The convergence relation asks whether these two are
// interchangeable: a control an operator applies at runtime should enforce exactly as it would
// have had it been present when the process started.
enum class Delivery { Bootstrap, Runtime };

inline const char* deliveryName(Delivery d) {
  return d == Delivery::Bootstrap ? "bootstrap" : "runtime";
}

// A candidate proof that a control is enforced. `headers` and `body` are the request; the
// error_vector names the component we are inducing to fail, or is empty for a direct probe.
struct Witness {
  std::string name;
  std::string error_vector;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

// What the data plane did. `reached_upstream` is the oracle: it is derived from the delta on
// cluster.cluster_0.upstream_rq_total across the request, not from the response status, because
// a filter can synthesise a 200 and a proxied request can return a non-200 from upstream.
struct Outcome {
  std::string field;             // fully qualified config field under test
  std::string witness;
  std::string error_vector;
  // The gtest parameterisation this record came from, e.g. the downstream/upstream protocol and IP
  // version. This is load-bearing, not diagnostic: these fixtures are instantiated over
  // getProtocolTestParamsWithoutHTTP3, and enforcement can differ between parameterisations. The
  // buffer-precedence case does exactly that, returning 413 under some protocols and reaching the
  // authorization decision under others. Without this field, records from different protocols
  // collide on the same key and the comparator silently keeps only the last one.
  std::string params;
  Variant variant;
  Delivery delivery = Delivery::Bootstrap;
  bool reached_upstream = false;
  std::string downstream_status;
  uint64_t upstream_rq_total_delta = 0;
  // Convergence-window measurement, only meaningful when delivery is Runtime: how many witness
  // requests the data plane admitted between the configuration push being issued and the control
  // becoming effective. Any non-zero value is a window during which a declared control was not
  // enforced.
  uint64_t admitted_after_push = 0;
  uint64_t probes_after_push = 0;
  // Distributional oracle. RateLimit.failure_mode_deny_percent expresses fail-open as a fraction --
  // "requests will be denied (fail closed) and 50% will be allowed (fail open)" -- so enforcement is
  // not a boolean and a single request cannot decide it. When INERT_REPEAT > 1 the witness is sent
  // that many times and these record how many were admitted, letting the driver compare admission
  // *rates* between variants instead of single outcomes.
  uint64_t repeat = 1;
  uint64_t admitted_of_repeat = 0;
  // Counters that moved during the request, for the telemetry-divergence analysis. Only
  // non-zero deltas are recorded, to keep records small enough to diff by eye.
  std::map<std::string, uint64_t> counter_deltas;
  std::string note;             // set when the run could not be completed
};

// Minimal JSON emission. Deliberately dependency-free: this header is included by test targets
// whose dependency closure we would rather not grow.
std::string jsonEscape(const std::string& in);
std::string toJson(const Outcome& outcome);

// Reads INERT_VARIANT ("strict"|"lax"|"absent"), defaulting to strict so that a bare
// `bazel test` still does something meaningful.
Variant variantFromEnv();

// Reads INERT_DELIVERY ("bootstrap"|"runtime"), defaulting to bootstrap.
Delivery deliveryFromEnv();

// Reads INERT_REPEAT, the number of times to send the witness. Defaults to 1. Values above 1 switch
// the harness to the distributional oracle; see Outcome::repeat.
uint64_t repeatFromEnv();

// Reads INERT_WITNESS, a JSON object, if the driver supplied one. Returns false when unset, in
// which case the test should fall back to its own built-in witness.
bool witnessFromEnv(Witness& out);

// Appends `outcome` as one JSON object per line to $INERT_OUTCOME_PATH. Line-delimited JSON so
// that concurrent shards can append without coordination. No-op when the variable is unset.
void emitOutcome(const Outcome& outcome);

} // namespace Inert
} // namespace Envoy
