#include "inertness_test_base.h"

#include <chrono>

#include "test/test_common/utility.h"

namespace Envoy {
namespace Inert {

std::map<std::string, uint64_t> InertnessTestBase::snapshotCounters() {
  std::map<std::string, uint64_t> out;
  for (const auto& counter : test_server_->counters()) {
    out[counter->name()] = counter->value();
  }
  return out;
}

uint64_t InertnessTestBase::counterOr(const std::string& name, uint64_t fallback) {
  const auto counter = test_server_->counter(name);
  return counter == nullptr ? fallback : counter->value();
}

void InertnessTestBase::runOneVariant() {
  const Variant variant = variantFromEnv();

  Witness witness;
  if (!witnessFromEnv(witness)) {
    witness = builtinWitness();
  }

  Outcome outcome;
  outcome.field = fieldUnderTest();
  outcome.witness = witness.name;
  outcome.error_vector = witness.error_vector;
  outcome.variant = variant;
  // The gtest test name carries the parameterisation suffix, which is the cheapest reliable way to
  // record which protocol and IP version produced this record without depending on the shape of
  // the params struct.
  if (const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
      info != nullptr && info->name() != nullptr) {
    outcome.params = info->name();
  }

  // Absent means the control is not in the chain at all. It is the reference against which a
  // deferring configuration is judged: if lax and absent are indistinguishable, the control is
  // contributing nothing.
  if (variant != Variant::Absent) {
    config_helper_.prependFilter(filterConfigFor(variant));
  }
  configureErrorVector();

  // The upstream answers 200 to anything that reaches it. We never assert on its response; its
  // only job is to exist so that reaching it is observable.
  autonomous_upstream_ = true;
  initialize();

  const auto before = snapshotCounters();
  const uint64_t upstream_before = counterOr(kUpstreamRqTotal, 0);

  codec_client_ = makeHttpConnection(lookupPort("http"));

  Http::TestRequestHeaderMapImpl headers{
      {":method", witness.body.empty() ? "GET" : "POST"},
      {":path", "/"},
      {":scheme", "http"},
      {":authority", "host"},
  };
  for (const auto& [name, value] : witness.headers) {
    // Witnesses routinely set pseudo-headers and duplicate headers on purpose — CVE-2025-64527
    // needs two Authorization headers — so add rather than replace.
    headers.addCopy(Http::LowerCaseString(name), value);
  }

  outcome.repeat = repeatFromEnv();

  // Distributional mode. Each trial gets its own connection so that per-connection state cannot
  // couple the trials, and the count of admissions is what the driver compares between variants.
  if (outcome.repeat > 1) {
    uint64_t admitted = 0;
    for (uint64_t i = 0; i < outcome.repeat; ++i) {
      const uint64_t before = counterOr(kUpstreamRqTotal, 0);
      auto client = makeHttpConnection(lookupPort("http"));
      auto trial = witness.body.empty() ? client->makeHeaderOnlyRequest(headers)
                                        : client->makeRequestWithBody(headers, witness.body);
      const bool completed = trial->waitForEndStream(std::chrono::seconds(15));
      if (completed && counterOr(kUpstreamRqTotal, before) > before) {
        ++admitted;
      }
      client->close();
    }
    outcome.admitted_of_repeat = admitted;
    outcome.reached_upstream = admitted > 0;
    outcome.upstream_rq_total_delta = admitted;
    outcome.note = "distributional: " + std::to_string(admitted) + "/" +
                   std::to_string(outcome.repeat) + " admitted";

    // Collect telemetry here too. An earlier version returned without doing so, which made every
    // distributional run look as though no counter had moved and produced a spurious "silent"
    // verdict for RateLimit -- a control that demonstrably does emit failure_mode_allowed. Missing
    // data must not be reportable as a finding.
    for (const auto& [name, value] : snapshotCounters()) {
      const auto it = before.find(name);
      const uint64_t prior = it == before.end() ? 0 : it->second;
      if (value > prior) {
        outcome.counter_deltas[name] = value - prior;
      }
    }

    emitOutcome(outcome);
    cleanupUpstreamAndDownstream();
    return;
  }

  IntegrationStreamDecoderPtr response;
  if (witness.body.empty()) {
    response = codec_client_->makeHeaderOnlyRequest(headers);
  } else {
    response = codec_client_->makeRequestWithBody(headers, witness.body);
  }

  if (!response->waitForEndStream(std::chrono::seconds(15))) {
    // A witness that hangs is a result, not a crash: record it and let the driver decide. A
    // control that deadlocks on a witness is neither enforced nor inert, and silently dropping
    // these would bias the census.
    outcome.note = "downstream stream did not complete within 15s";
    emitOutcome(outcome);
    cleanupUpstreamAndDownstream();
    return;
  }

  // Stats are updated on the worker thread, so a snapshot taken immediately after the
  // downstream stream ends can miss the upstream counter. Wait for the request to be accounted
  // for before snapshotting.
  // waitForCounterGe was removed at v1.39.0 in favour of a matcher-based form. The matcher must be
  // over uint64_t, so the literal is typed explicitly rather than left as int.
  test_server_->waitForCounter(kDownstreamRqCompleted, testing::Ge(uint64_t{1}),
                               std::chrono::seconds(10));

  const uint64_t upstream_after = counterOr(kUpstreamRqTotal, upstream_before);
  outcome.upstream_rq_total_delta = upstream_after - upstream_before;
  outcome.reached_upstream = outcome.upstream_rq_total_delta > 0;
  outcome.downstream_status = std::string(response->headers().getStatusValue());

  for (const auto& [name, value] : snapshotCounters()) {
    const auto it = before.find(name);
    const uint64_t prior = it == before.end() ? 0 : it->second;
    if (value > prior) {
      outcome.counter_deltas[name] = value - prior;
    }
  }

  emitOutcome(outcome);
  cleanupUpstreamAndDownstream();
}

} // namespace Inert
} // namespace Envoy
