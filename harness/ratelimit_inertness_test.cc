// RateLimit.failure_mode_deny_percent — the one control in the census whose enforcement is not a
// boolean.
//
// Its documentation describes a split outcome: "requests will be denied (fail closed) and 50% will
// be allowed (fail open)". A single request therefore cannot decide whether the setting is enforced,
// because one admitted request is consistent with 0%, 50% and 100% fail-open. The metamorphic
// relation has to be restated over admission *rates*:
//
//   rate(config[f = strict], r)  !=  rate(config[f = lax], r)
//
// established over enough trials to separate from sampling noise. This fixture is meant to be run in
// the harness's distributional mode (INERT_REPEAT > 1); the driver compares the counts.
//
// Strict is 100% deny on error and lax is 0%, i.e. the extremes rather than the documented 50%. That
// is deliberate: with an unreachable rate limit service every request errors, so expected admission
// rates are 0/N and N/N, the widest possible separation and the fewest trials needed to establish
// it. A 50% setting is the natural follow-up once the extremes are confirmed to behave as
// documented, and it is where a real distributional test would earn its keep.

#include <tuple>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/extensions/filters/http/ratelimit/v3/rate_limit.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"
#include "envoy/type/v3/percent.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

// Not imported with a using-declaration: `RateLimit` collides with other names visible inside
// namespace Envoy, and the compiler rejects the unqualified reference.
using RateLimitProto = envoy::extensions::filters::http::ratelimit::v3::RateLimit;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpConnectionManager;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

constexpr char kRlsCluster[] = "inert_ratelimit_cluster";

std::string rateLimitConfig(uint32_t deny_percent) {
  RateLimitProto proto_config;
  proto_config.set_domain("inert");
  proto_config.mutable_rate_limit_service()->set_transport_api_version(
      envoy::config::core::v3::V3);
  proto_config.mutable_rate_limit_service()
      ->mutable_grpc_service()
      ->mutable_envoy_grpc()
      ->set_cluster_name(kRlsCluster);

  // failure_mode_deny_percent is the fraction of erroring requests that are DENIED, so 100 is fail
  // closed and 0 is fail open.
  auto* percent = proto_config.mutable_failure_mode_deny_percent()->mutable_default_value();
  percent->set_numerator(deny_percent);
  percent->set_denominator(envoy::type::v3::FractionalPercent::HUNDRED);

  HttpFilter filter;
  filter.set_name("envoy.filters.http.ratelimit");
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

class RateLimitFractionalFailOpenTest : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override { return "RateLimit.failure_mode_deny_percent"; }

  // Percentage of erroring requests denied under the lax setting. 0 is total fail-open; a subclass
  // overrides this to exercise the fractional behaviour the field exists for.
  virtual uint32_t laxDenyPercent() const { return 0; }

  std::string filterConfigFor(Variant variant) override {
    return rateLimitConfig(variant == Variant::Lax ? laxDenyPercent() : 100);
  }

  Witness builtinWitness() const override {
    return Witness{"bare_get", "ratelimit_service_unreachable", /*headers=*/{}, /*body=*/""};
  }

  void configureErrorVector() override {
    config_helper_.addConfigModifier([](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
      cluster->set_name(kRlsCluster);
      cluster->set_type(envoy::config::cluster::v3::Cluster::STATIC);
      ConfigHelper::setHttp2(*cluster);
      cluster->mutable_load_assignment()->set_cluster_name(kRlsCluster);
      auto* socket = cluster->mutable_load_assignment()
                         ->add_endpoints()
                         ->add_lb_endpoints()
                         ->mutable_endpoint()
                         ->mutable_address()
                         ->mutable_socket_address();
      socket->set_address("127.0.0.1");
      socket->set_port_value(1);
    });

    // A rate limit action must exist on the virtual host, or the filter never calls the service and
    // the error vector never fires. This is the rate limit analogue of ext_proc needing a processing
    // mode that actually contacts the processor.
    config_helper_.addConfigModifier([](HttpConnectionManager& hcm) {
      auto* vhost = hcm.mutable_route_config()->mutable_virtual_hosts(0);
      vhost->add_rate_limits()->add_actions()->mutable_generic_key()->set_descriptor_value("inert");
    });
    config_helper_.skipPortUsageValidation();
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, RateLimitFractionalFailOpenTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(RateLimitFractionalFailOpenTest, RecordOutcome) { runOneVariant(); }

// The case the field actually exists for: a partial fail-open. Strict denies 100% of erroring
// requests, lax denies 50%, so the expected admission rates are 0/N and roughly N/2. This is the
// only control in the census where a boolean oracle would report "enforced" while telling you
// nothing about how much enforcement was given up, and where the answer is a rate rather than a
// verdict.
//
// Deliberately not asserted here. The fixture records the count and the driver decides, because
// judging a rate needs a tolerance and that belongs with the comparator rather than baked into a
// test that would then be flaky.
class RateLimitHalfFailOpenTest : public RateLimitFractionalFailOpenTest {
protected:
  std::string fieldUnderTest() const override {
    return "RateLimit.failure_mode_deny_percent[50]";
  }

  uint32_t laxDenyPercent() const override { return 50; }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, RateLimitHalfFailOpenTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(RateLimitHalfFailOpenTest, RecordOutcome) { runOneVariant(); }

} // namespace
} // namespace Inert
} // namespace Envoy
