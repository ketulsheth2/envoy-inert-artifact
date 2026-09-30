// Where exactly does max_request_bytes take precedence over failure_mode_allow, and is the boundary
// the same on both downstream protocols?
//
// F1 established that the precedence Envoy documents unconditionally -- "will have precedence over
// failure_mode_allow" -- holds under HTTP/1.1 and not under HTTP/2, using one oversized body. That
// answered "does it diverge" but not "where". A boundary sweep asks the sharper question: if the
// effective limit differs between codecs, an operator sizing max_request_bytes as a fail-closed bound
// gets a different bound depending on the listener protocol.
//
// Configuration is the one the census flags: failure_mode_allow with body buffering, and an
// authorization service that cannot be reached, so every request needs the fail-open decision.

#include <chrono>
#include <string>
#include <tuple>
#include <vector>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/config/cluster/v3/cluster.pb.h"
#include "envoy/extensions/filters/http/ext_authz/v3/ext_authz.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::ext_authz::v3::ExtAuthz;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

constexpr char kAuthzCluster[] = "inert_boundary_authz_cluster";
constexpr uint32_t kMaxRequestBytes = 32;

std::string extAuthzBufferedConfig() {
  ExtAuthz cfg;
  cfg.mutable_grpc_service()->mutable_envoy_grpc()->set_cluster_name(kAuthzCluster);
  cfg.set_failure_mode_allow(true);
  cfg.set_transport_api_version(envoy::config::core::v3::V3);
  auto* buffer = cfg.mutable_with_request_body();
  buffer->set_max_request_bytes(kMaxRequestBytes);
  buffer->set_allow_partial_message(false);

  HttpFilter filter;
  filter.set_name("envoy.filters.http.ext_authz");
  std::ignore = filter.mutable_typed_config()->PackFrom(cfg);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

class ExtAuthzBoundaryProbe : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override {
    return "ExtAuthz.failure_mode_allow[max_request_bytes boundary]";
  }
  std::string filterConfigFor(Variant) override { return extAuthzBufferedConfig(); }
  Witness builtinWitness() const override { return Witness{"unused", "", {}, ""}; }

  void configureErrorVector() override {
    config_helper_.addConfigModifier([](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
      cluster->set_name(kAuthzCluster);
      cluster->set_type(envoy::config::cluster::v3::Cluster::STATIC);
      ConfigHelper::setHttp2(*cluster);
      auto* la = cluster->mutable_load_assignment();
      la->set_cluster_name(kAuthzCluster);
      auto* socket = la->add_endpoints()
                         ->add_lb_endpoints()
                         ->mutable_endpoint()
                         ->mutable_address()
                         ->mutable_socket_address();
      socket->set_address("127.0.0.1");
      // Port 1 is unbindable unprivileged, so connections are refused promptly and deterministically.
      socket->set_port_value(1);
    });
    config_helper_.skipPortUsageValidation();
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, ExtAuthzBoundaryProbe,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(ExtAuthzBoundaryProbe, BodySizeSweep) {
  // Straddles max_request_bytes = 32 on both sides, plus the empty-body case.
  const std::vector<size_t> sizes = {0, 1, 16, 31, 32, 33, 48, 70};

  config_helper_.prependFilter(extAuthzBufferedConfig());
  configureErrorVector();
  autonomous_upstream_ = true;
  initialize();

  const std::string params = ::testing::UnitTest::GetInstance()->current_test_info()->name();
  uint64_t completed = 0;

  for (const size_t size : sizes) {
    const uint64_t before = counterOr(kUpstreamRqTotal, 0);
    auto client = makeHttpConnection(lookupPort("http"));
    Http::TestRequestHeaderMapImpl headers{{":method", size == 0 ? "GET" : "POST"},
                                           {":path", "/"},
                                           {":scheme", "http"},
                                           {":authority", "host"},
                                           {"content-type", "text/plain"}};
    auto response = size == 0 ? client->makeHeaderOnlyRequest(headers)
                              : client->makeRequestWithBody(headers, std::string(size, 'x'));
    const bool finished = response->waitForEndStream(std::chrono::seconds(15));
    const std::string status =
        finished ? std::string(response->headers().getStatusValue()) : "TIMEOUT";

    ++completed;
    test_server_->waitForCounter(kDownstreamRqCompleted, testing::Ge(completed),
                                 std::chrono::seconds(10));
    const bool admitted = counterOr(kUpstreamRqTotal, before) > before;
    client->close();

    std::cerr << "BOUNDARY " << params << " bytes=" << size << " status=" << status
              << " admitted=" << (admitted ? "yes" : "no") << std::endl;
  }
}

} // namespace
} // namespace Inert
} // namespace Envoy
