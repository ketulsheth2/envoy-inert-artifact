// Does a security control delivered at runtime enforce identically to the same control present
// at startup?
//
// The metamorphic relation:
//
//   outcome(control delivered at bootstrap, r) == outcome(control delivered via xDS, r)
//
// PARACHUTE established this relation for configuration generally, in the reliability setting,
// on monolithic servers. It has never been applied to a security control in an xDS data plane,
// which is the one deployment model where runtime delivery is not an edge case but the only way
// configuration ever arrives.
//
// A violation has a sharper consequence here than a reliability bug: if a control is not
// enforced identically after a push, there is an interval during which an operator believes a
// control is active and it is not. This test measures that interval in admitted requests rather
// than in milliseconds, because admitted requests are what an attacker gets.

#include <tuple>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/config/cluster/v3/cluster.pb.h"
#include "envoy/extensions/filters/http/ext_authz/v3/ext_authz.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::ext_authz::v3::ExtAuthz;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpConnectionManager;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

constexpr char kAuthzCluster[] = "inert_convergence_authz_cluster";

// Probes issued immediately after the push, before waiting for the update to be acknowledged.
// Each one that reaches upstream is a request the declared control did not stop.
constexpr int kPostPushProbes = 20;

HttpFilter failClosedExtAuthz() {
  ExtAuthz proto_config;
  proto_config.mutable_grpc_service()->mutable_envoy_grpc()->set_cluster_name(kAuthzCluster);
  // Fail closed. Combined with an unreachable authorization service this denies everything, so
  // any request that reaches upstream is unambiguously a request the control did not see.
  proto_config.set_failure_mode_allow(false);
  proto_config.set_transport_api_version(envoy::config::core::v3::V3);

  HttpFilter filter;
  filter.set_name("envoy.filters.http.ext_authz");
  // PackFrom is [[nodiscard]]; std::ignore matches Envoy's own convention.
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return filter;
}

void addUnreachableAuthzCluster(envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
  auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
  cluster->set_name(kAuthzCluster);
  cluster->set_type(envoy::config::cluster::v3::Cluster::STATIC);
  ConfigHelper::setHttp2(*cluster);
  // The load assignment's own cluster_name is separately required; omitting it fails proto
  // validation at startup with "ClusterLoadAssignmentValidationError.ClusterName: value length
  // must be at least 1 characters" rather than anything that points at the cause.
  cluster->mutable_load_assignment()->set_cluster_name(kAuthzCluster);
  auto* socket = cluster->mutable_load_assignment()
                     ->add_endpoints()
                     ->add_lb_endpoints()
                     ->mutable_endpoint()
                     ->mutable_address()
                     ->mutable_socket_address();
  socket->set_address("127.0.0.1");
  socket->set_port_value(1);
}

class XdsConvergenceTest : public HttpProtocolIntegrationTest {
protected:
  // Sends one witness request and reports whether it reached the upstream, using the same oracle
  // as the rest of the harness.
  bool probeReachedUpstream() {
    const uint64_t before = counterOr(kUpstreamRqTotal, 0);
    auto client = makeHttpConnection(lookupPort("http"));
    auto response = client->makeHeaderOnlyRequest(Http::TestRequestHeaderMapImpl{
        {":method", "GET"}, {":path", "/"}, {":scheme", "http"}, {":authority", "host"}});
    const bool completed = response->waitForEndStream(std::chrono::seconds(10));
    client->close();
    if (!completed) {
      return false;
    }
    return counterOr(kUpstreamRqTotal, before) > before;
  }

  uint64_t counterOr(const std::string& name, uint64_t fallback) {
    const auto counter = test_server_->counter(name);
    return counter == nullptr ? fallback : counter->value();
  }

  void runConvergence() {
    const Delivery delivery = deliveryFromEnv();

    Outcome outcome;
    outcome.field = "ExtAuthz.failure_mode_allow";
    outcome.witness = "bare_get";
    outcome.error_vector = "authz_service_unreachable";
    outcome.variant = Variant::Strict;
    outcome.delivery = delivery;

    config_helper_.addConfigModifier(addUnreachableAuthzCluster);

    if (delivery == Delivery::Bootstrap) {
      config_helper_.addConfigModifier([](HttpConnectionManager& hcm) {
        *hcm.mutable_http_filters()->Add() = failClosedExtAuthz();
        // Envoy requires the router to be last, so move the filter we just appended ahead of it.
        const int n = hcm.http_filters_size();
        if (n >= 2) {
          hcm.mutable_http_filters()->SwapElements(n - 2, n - 1);
        }
      });
    }

    autonomous_upstream_ = true;
    initialize();

    if (delivery == Delivery::Bootstrap) {
      // The control was present before any traffic. There is no window to measure; the only
      // question is whether it enforces.
      outcome.reached_upstream = probeReachedUpstream();
      outcome.upstream_rq_total_delta = outcome.reached_upstream ? 1 : 0;
      emitOutcome(outcome);
      cleanupUpstreamAndDownstream();
      return;
    }

    // Runtime delivery. Confirm the control is genuinely absent first, otherwise a zero window
    // would be indistinguishable from a control that was never applied.
    ASSERT_TRUE(probeReachedUpstream()) << "control appears active before it was pushed";

    ConfigHelper updated(version_, config_helper_.bootstrap());
    updated.addConfigModifier([](HttpConnectionManager& hcm) {
      *hcm.mutable_http_filters()->Add() = failClosedExtAuthz();
      const int n = hcm.http_filters_size();
      if (n >= 2) {
        hcm.mutable_http_filters()->SwapElements(n - 2, n - 1);
      }
    });

    // Push, then start probing immediately. Deliberately do not wait for the acknowledgement
    // first: waiting is what hides the window.
    updated.setLds("2");

    uint64_t admitted = 0;
    for (int i = 0; i < kPostPushProbes; ++i) {
      if (probeReachedUpstream()) {
        ++admitted;
      }
    }
    outcome.probes_after_push = kPostPushProbes;
    outcome.admitted_after_push = admitted;

    // Now let it converge and confirm the control does eventually enforce, so that a large window
    // is not confused with a configuration that never took effect at all.
    test_server_->waitForCounter(kLdsUpdateSuccess, testing::Ge(uint64_t{2}),
                                 std::chrono::seconds(30));
    outcome.reached_upstream = probeReachedUpstream();
    outcome.note = outcome.reached_upstream
                       ? "control still not enforced after lds update_success"
                       : "control enforced after convergence";

    emitOutcome(outcome);
    cleanupUpstreamAndDownstream();
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, XdsConvergenceTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(XdsConvergenceTest, RecordOutcome) { runConvergence(); }

} // namespace
} // namespace Inert
} // namespace Envoy
