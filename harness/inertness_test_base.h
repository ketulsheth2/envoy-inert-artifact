#pragma once

#include <map>
#include <string>

#include "test/integration/http_protocol_integration.h"

#include "inertness.h"

namespace Envoy {
namespace Inert {

// Executes exactly one (variant, witness) pair against a real Envoy and records what happened.
//
// A subclass supplies the field under test, the filter configuration for each variant, and a
// built-in witness to use when the driver does not supply one. Everything else — the oracle,
// the counter snapshotting, the record emission — is here so that adding a new control to the
// sweep is a matter of describing it, not of writing test logic.
class InertnessTestBase : public HttpProtocolIntegrationTest {
protected:
  // Fully qualified field, matching the `message.field` key in surface/out/surface.json so that
  // records join back to the census.
  virtual std::string fieldUnderTest() const PURE;

  // Filter configuration as JSON or YAML, suitable for ConfigHelper::prependFilter. The strict
  // variant must be the setting that enforces. Never called with Variant::Absent, which omits
  // the filter entirely.
  virtual std::string filterConfigFor(Variant variant) PURE;

  // Used when the driver supplies no witness via INERT_WITNESS.
  virtual Witness builtinWitness() const PURE;

  // Hook for controls that need more than a filter, for example an error-injection vector that
  // is itself a listener filter or a deliberately unreachable cluster. Default does nothing.
  virtual void configureErrorVector() {}

  // Runs the whole flow and appends one record to $INERT_OUTCOME_PATH.
  //
  // The oracle is the delta on cluster.cluster_0.upstream_rq_total, not the downstream status.
  // A filter that denies produces a local reply, which never increments that counter; a request
  // that is proxied increments it even if the upstream answers 5xx. Using the status instead
  // would conflate "denied by policy" with "upstream unhappy", which is exactly the distinction
  // the whole method rests on.
  void runOneVariant();

  // Non-zero counter deltas across the request, for the telemetry-divergence analysis.
  std::map<std::string, uint64_t> snapshotCounters();

  uint64_t counterOr(const std::string& name, uint64_t fallback);
};

} // namespace Inert
} // namespace Envoy
