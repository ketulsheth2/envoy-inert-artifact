// Is jwt_authn's deferred enforcement observable, and does a deferring jwt_authn filter differ
// from no jwt_authn filter at all?
//
// This is the undischarged-obligation case. Envoy documents allow_missing_or_failed as "always
// satisfied even if JWT is missing or the JWT verification fails... another filter will make
// decision". We configure exactly that, and deliberately do not add the other filter, which is
// what an operator does when they read the field name and not the sentence after it.
//
// Tokens and keys come from Envoy's own jwt_authn test fixtures so that no credential material
// is invented here.

#include <tuple>

#include "envoy/extensions/filters/http/jwt_authn/v3/config.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/extensions/filters/http/jwt_authn/test_common.h"
#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::jwt_authn::v3::JwtAuthentication;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

// Builds a jwt_authn config with a local JWKS, so the test needs no network and no JWKS server.
// `requirement_yaml` is spliced in as the rule's requires block, which is the only thing that
// differs between the strict and lax variants.
std::string jwtFilterConfig(const std::string& requirement_yaml) {
  JwtAuthentication proto_config;
  TestUtility::loadFromYaml(Extensions::HttpFilters::JwtAuthn::ExampleConfig, proto_config);

  auto& provider = (*proto_config.mutable_providers())[std::string(
      Extensions::HttpFilters::JwtAuthn::ProviderName)];
  provider.clear_remote_jwks();
  provider.mutable_local_jwks()->set_inline_string(
      std::string(Extensions::HttpFilters::JwtAuthn::PublicKey));

  proto_config.clear_rules();
  auto* rule = proto_config.add_rules();
  rule->mutable_match()->set_prefix("/");
  TestUtility::loadFromYaml(requirement_yaml, *rule->mutable_requires_());

  HttpFilter filter;
  filter.set_name("envoy.filters.http.jwt_authn");
  // PackFrom is [[nodiscard]]; std::ignore matches Envoy's own convention.
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

class JwtAuthnDeferralTest : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override {
    return "requires_type.allow_missing_or_failed";
  }

  std::string filterConfigFor(Variant variant) override {
    switch (variant) {
    case Variant::Strict:
      // A valid JWT from the configured provider is required.
      return jwtFilterConfig(absl::StrCat("provider_name: ",
                                          Extensions::HttpFilters::JwtAuthn::ProviderName));
    case Variant::Lax:
      // The documented deferral. Nothing downstream is configured to act on the payload, so the
      // obligation this creates is undischarged.
      return jwtFilterConfig("allow_missing_or_failed: {}");
    case Variant::Absent:
      break;
    }
    return "";
  }

  Witness builtinWitness() const override {
    // No credential at all. Under strict this must be rejected; under lax it must not be. If
    // lax is indistinguishable from Absent across this and every other witness, the filter is
    // inert.
    return Witness{"no_credential", /*error_vector=*/"", /*headers=*/{}, /*body=*/""};
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, JwtAuthnDeferralTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(JwtAuthnDeferralTest, RecordOutcome) { runOneVariant(); }

// The same control, reached through `allow_missing` rather than `allow_missing_or_failed`.
// Envoy documents these as behaving differently — allow_missing rejects a token that is present
// but invalid — so they must be measured separately rather than assumed equivalent.
class JwtAuthnAllowMissingTest : public JwtAuthnDeferralTest {
protected:
  std::string fieldUnderTest() const override { return "requires_type.allow_missing"; }

  std::string filterConfigFor(Variant variant) override {
    if (variant == Variant::Lax) {
      return jwtFilterConfig("allow_missing: {}");
    }
    return JwtAuthnDeferralTest::filterConfigFor(variant);
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, JwtAuthnAllowMissingTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(JwtAuthnAllowMissingTest, RecordOutcome) { runOneVariant(); }

} // namespace
} // namespace Inert
} // namespace Envoy
