// ext_proc's failure_mode_allow, at filter level and as a per-route override.
//
// Two things make ext_proc worth its own fixture rather than assuming it behaves like ext_authz.
//
// First, its failure_mode_allow covers a wider set of conditions. The proto lists four: the gRPC
// stream cannot be established, it closes prematurely with an error, processing times out, or the
// server sends spurious messages. Only the first is exercised here, by pointing the processor at a
// closed port.
//
// Second, ExtProcOverrides.failure_mode_allow is a per-route override, so fail-open can be enabled
// for a subset of routes while the filter-level configuration reads fail-closed. That is the
// route-scoped shadowing case, and nothing in the filter-level configuration reveals it.

#include <tuple>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/config/route/v3/route_components.pb.h"
#include "envoy/extensions/filters/http/ext_proc/v3/ext_proc.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::ext_proc::v3::ExtProcPerRoute;
using envoy::extensions::filters::http::ext_proc::v3::ExternalProcessor;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

constexpr char kProcCluster[] = "inert_ext_proc_cluster";

std::string extProcConfig(bool failure_mode_allow) {
  ExternalProcessor proto_config;
  proto_config.mutable_grpc_service()->mutable_envoy_grpc()->set_cluster_name(kProcCluster);
  proto_config.set_failure_mode_allow(failure_mode_allow);
  // Send headers so the filter actually attempts to open the stream; with the default processing
  // mode it might never contact the processor and the error vector would never fire.
  proto_config.mutable_processing_mode()->set_request_header_mode(
      envoy::extensions::filters::http::ext_proc::v3::ProcessingMode::SEND);

  HttpFilter filter;
  filter.set_name("envoy.filters.http.ext_proc");
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

void addUnreachableProcCluster(envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
  auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
  cluster->set_name(kProcCluster);
  cluster->set_type(envoy::config::cluster::v3::Cluster::STATIC);
  ConfigHelper::setHttp2(*cluster);
  cluster->mutable_load_assignment()->set_cluster_name(kProcCluster);
  auto* socket = cluster->mutable_load_assignment()
                     ->add_endpoints()
                     ->add_lb_endpoints()
                     ->mutable_endpoint()
                     ->mutable_address()
                     ->mutable_socket_address();
  socket->set_address("127.0.0.1");
  socket->set_port_value(1);
}

class ExtProcFailOpenTest : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override {
    return "ExternalProcessor.failure_mode_allow";
  }

  std::string filterConfigFor(Variant variant) override {
    return extProcConfig(/*failure_mode_allow=*/variant == Variant::Lax);
  }

  Witness builtinWitness() const override {
    return Witness{"bare_get", "ext_proc_service_unreachable", /*headers=*/{}, /*body=*/""};
  }

  void configureErrorVector() override {
    config_helper_.addConfigModifier(addUnreachableProcCluster);
    config_helper_.skipPortUsageValidation();
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, ExtProcFailOpenTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(ExtProcFailOpenTest, RecordOutcome) { runOneVariant(); }

// The per-route override. The filter level is pinned fail-closed in *both* variants, and only the
// route-level override moves, so any difference in outcome is attributable entirely to the override
// and demonstrates that a route can be fail-open while the filter configuration reads fail-closed.
class ExtProcPerRouteOverrideTest : public ExtProcFailOpenTest {
protected:
  std::string fieldUnderTest() const override {
    return "ExtProcOverrides.failure_mode_allow[per_route]";
  }

  std::string filterConfigFor(Variant) override {
    return extProcConfig(/*failure_mode_allow=*/false);
  }

  void configureErrorVector() override {
    ExtProcFailOpenTest::configureErrorVector();

    const bool route_fail_open = variantFromEnv() == Variant::Lax;
    config_helper_.addConfigModifier(
        [route_fail_open](
            envoy::extensions::filters::network::http_connection_manager::v3::HttpConnectionManager&
                hcm) {
          ExtProcPerRoute per_route;
          per_route.mutable_overrides()->mutable_failure_mode_allow()->set_value(route_fail_open);
          auto* route = hcm.mutable_route_config()->mutable_virtual_hosts(0)->mutable_routes(0);
          std::ignore =
              (*route->mutable_typed_per_filter_config())["envoy.filters.http.ext_proc"].PackFrom(
                  per_route);
        });
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, ExtProcPerRouteOverrideTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(ExtProcPerRouteOverrideTest, RecordOutcome) { runOneVariant(); }

} // namespace
} // namespace Inert
} // namespace Envoy
