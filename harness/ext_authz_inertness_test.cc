// Two questions about ext_authz.
//
// 1. Is failure_mode_allow observable? Point the authorization service at a closed port so the
//    gRPC call always fails, then compare strict against lax. This is the positive control: if
//    the harness cannot detect enforcement here, no inertness result it produces means anything.
//
// 2. Is failure_mode_allow inert in the presence of an oversized request body? Envoy documents
//    BufferSettings.max_request_bytes as having "precedence over failure_mode_allow". If that is
//    accurate then with a body over the limit, strict and lax become indistinguishable — both
//    return 413 — and the operator's fail-open setting has no effect for those requests.

#include <tuple>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/extensions/filters/http/ext_authz/v3/ext_authz.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::ext_authz::v3::ExtAuthz;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

constexpr char kAuthzCluster[] = "inert_ext_authz_cluster";

// max_request_bytes is set small so a modest witness body crosses it. The 32 is arbitrary but
// must stay well under the witness body length in kOversizedBody.
constexpr uint32_t kMaxRequestBytes = 32;
constexpr char kOversizedBody[] =
    "0123456789012345678901234567890123456789012345678901234567890123456789";

std::string extAuthzConfig(bool failure_mode_allow, bool buffer_body) {
  ExtAuthz proto_config;
  auto* grpc = proto_config.mutable_grpc_service()->mutable_envoy_grpc();
  grpc->set_cluster_name(kAuthzCluster);
  proto_config.set_failure_mode_allow(failure_mode_allow);
  proto_config.set_transport_api_version(envoy::config::core::v3::V3);

  if (buffer_body) {
    auto* buffer = proto_config.mutable_with_request_body();
    buffer->set_max_request_bytes(kMaxRequestBytes);
    // allow_partial_message stays false, which is what makes an oversized body a 413 rather than
    // a truncated authorization check.
    buffer->set_allow_partial_message(false);
  }

  HttpFilter filter;
  filter.set_name("envoy.filters.http.ext_authz");
  // PackFrom is [[nodiscard]]. std::ignore is the convention used throughout Envoy's own
  // integration tests, for example test/integration/cluster_filter_integration_test.cc.
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

// The error-injection vector: a cluster whose only endpoint is a port nothing listens on, so
// every authorization call fails with a connection error. This is the reproducible stand-in for
// the three CVEs' vectors, all of which reduced to "make the gRPC call to the authorization
// service fail".
class ExtAuthzFailOpenTest : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override { return "ExtAuthz.failure_mode_allow"; }

  std::string filterConfigFor(Variant variant) override {
    return extAuthzConfig(/*failure_mode_allow=*/variant == Variant::Lax,
                          /*buffer_body=*/bufferBody());
  }

  virtual bool bufferBody() const { return false; }

  Witness builtinWitness() const override {
    return Witness{"unreachable_authz", "authz_service_unreachable", /*headers=*/{}, /*body=*/""};
  }

  void configureErrorVector() override {
    config_helper_.addConfigModifier([](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
      cluster->set_name(kAuthzCluster);
      cluster->set_type(envoy::config::cluster::v3::Cluster::STATIC);
      ConfigHelper::setHttp2(*cluster);

      auto* endpoint = cluster->mutable_load_assignment();
      endpoint->set_cluster_name(kAuthzCluster);
      auto* socket = endpoint->add_endpoints()
                         ->add_lb_endpoints()
                         ->mutable_endpoint()
                         ->mutable_address()
                         ->mutable_socket_address();
      socket->set_address("127.0.0.1");
      // Port 1 is reserved and unbindable by an unprivileged process, so connections are refused
      // promptly and deterministically rather than timing out.
      socket->set_port_value(1);
    });
    // The authz cluster's port does not come from the fake-upstream pool, so the usual
    // port-accounting check in finalize() must not be applied to it.
    config_helper_.skipPortUsageValidation();
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, ExtAuthzFailOpenTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(ExtAuthzFailOpenTest, RecordOutcome) { runOneVariant(); }

// Same control, same unreachable authorization service, but now with body buffering configured
// and a witness body that exceeds max_request_bytes. If Envoy's documented precedence holds,
// strict and lax collapse to the same outcome and failure_mode_allow is inert for this request
// class.
class ExtAuthzBufferPrecedenceTest : public ExtAuthzFailOpenTest {
protected:
  std::string fieldUnderTest() const override {
    return "ExtAuthz.failure_mode_allow[BufferSettings.max_request_bytes]";
  }

  bool bufferBody() const override { return true; }

  Witness builtinWitness() const override {
    return Witness{"oversized_body_with_unreachable_authz", "buffer_limit_precedence",
                   /*headers=*/{{"content-type", "text/plain"}}, kOversizedBody};
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, ExtAuthzBufferPrecedenceTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(ExtAuthzBufferPrecedenceTest, RecordOutcome) { runOneVariant(); }

} // namespace
} // namespace Inert
} // namespace Envoy
