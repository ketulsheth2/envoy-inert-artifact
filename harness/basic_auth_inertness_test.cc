// Does basic_auth's allow_missing leave the filter contributing anything?
//
// This is the clearest instance of an undischarged obligation in the whole census, because Envoy
// states the obligation as prose instruction rather than leaving it implicit. From the proto:
//
//   "When allow_missing is true on all auth filters, pair it with an RBAC filter that checks the
//    dynamic metadata emitted by this filter (see emit_dynamic_metadata) to ensure at least one
//    method authenticated the request."
//
// We configure exactly what that sentence describes -- allow_missing with emit_dynamic_metadata --
// and deliberately omit the RBAC filter, which is what an operator does when they read the field
// name and the first sentence but not the fourth. The configuration validates. The question is
// whether anything observable distinguishes it from having no authentication filter at all.

#include <tuple>

#include "envoy/extensions/filters/http/basic_auth/v3/basic_auth.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::basic_auth::v3::BasicAuth;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

// htpasswd format, SHA-1 of the password base64-encoded. Credentials are for the test only:
// user "inert", password "inert".
constexpr char kUsers[] = "inert:{SHA}CsmTiKodrbipvoVzZnMVGQlLoWA=";
// The credential-bearing witnesses for this user live in witness/seeds.json as
// `valid_basic_credential` (base64 "inert:inert") and `wrong_basic_credential`
// (base64 "inert:wrong"), because witnesses are supplied by the driver rather than compiled in.
// They must stay in step with kUsers above.

std::string basicAuthConfig(bool allow_missing) {
  BasicAuth proto_config;
  proto_config.mutable_users()->set_inline_string(kUsers);
  proto_config.set_allow_missing(allow_missing);
  // Required by the documentation whenever allow_missing is used, and set here so the lax variant
  // is the configuration the docs actually describe rather than a strawman.
  proto_config.set_emit_dynamic_metadata(allow_missing);

  HttpFilter filter;
  filter.set_name("envoy.filters.http.basic_auth");
  std::ignore = filter.mutable_typed_config()->PackFrom(proto_config);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

class BasicAuthDeferralTest : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override { return "BasicAuth.allow_missing"; }

  std::string filterConfigFor(Variant variant) override {
    return basicAuthConfig(/*allow_missing=*/variant == Variant::Lax);
  }

  Witness builtinWitness() const override {
    return Witness{"no_credential", /*error_vector=*/"", /*headers=*/{}, /*body=*/""};
  }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, BasicAuthDeferralTest,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(BasicAuthDeferralTest, RecordOutcome) { runOneVariant(); }

} // namespace
} // namespace Inert
} // namespace Envoy
