// Does F10 generalise beyond jwt_authn?
//
// F10: with `requires_any[provider, allow_missing]`, `Authorization: Bearer ` followed by only ASCII
// whitespace is classified MISSING on HTTP/1.1 (the HTTP/1 codec rtrims the value, so the "Bearer "
// prefix no longer matches) and INVALID on HTTP/2 (no such normalisation). Missing is admitted,
// invalid is rejected, so the security outcome depends on the wire protocol.
//
// basic_auth is the natural test of whether that is a jwt_authn quirk or a systematic consequence of
// codec normalisation meeting credential extraction. It has the same ingredients: an `allow_missing`
// that admits an absent credential while rejecting a present-but-invalid one, and a literal prefix
// ("Basic ") matched at the start of the same header.
//
// Configuration is what the proto's own instruction describes -- allow_missing with
// emit_dynamic_metadata -- so this is the deployed shape, not a strawman.

#include <chrono>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "envoy/extensions/filters/http/basic_auth/v3/basic_auth.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/test_common/utility.h"

#include "inertness_test_base.h"

using envoy::extensions::filters::http::basic_auth::v3::BasicAuth;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

namespace Envoy {
namespace Inert {
namespace {

// user "inert", password "inert"; SHA-1 of the password, base64-encoded, htpasswd style.
constexpr char kUsers[] = "inert:{SHA}CsmTiKodrbipvoVzZnMVGQlLoWA=";
constexpr char kValid[] = "aW5lcnQ6aW5lcnQ=";   // inert:inert
constexpr char kWrongPw[] = "aW5lcnQ6d3Jvbmc="; // inert:wrong

std::string laxBasicAuth() {
  BasicAuth cfg;
  cfg.mutable_users()->set_inline_string(kUsers);
  cfg.set_allow_missing(true);
  cfg.set_emit_dynamic_metadata(true);
  HttpFilter filter;
  filter.set_name("envoy.filters.http.basic_auth");
  std::ignore = filter.mutable_typed_config()->PackFrom(cfg);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

struct Probe {
  std::string name;
  std::string authorization; // empty means send no Authorization header at all
};

class BasicAuthProtocolProbe : public InertnessTestBase {
protected:
  std::string fieldUnderTest() const override { return "BasicAuth.allow_missing[protocol]"; }
  std::string filterConfigFor(Variant) override { return laxBasicAuth(); }
  Witness builtinWitness() const override { return Witness{"unused", "", {}, ""}; }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, BasicAuthProtocolProbe,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(BasicAuthProtocolProbe, Matrix) {
  const std::vector<Probe> probes = {
      {"no_credential", ""},
      {"valid_credential", std::string("Basic ") + kValid},
      {"wrong_password", std::string("Basic ") + kWrongPw},
      {"not_base64", "Basic !!!notbase64!!!"},
      // The F10 shape: prefix followed by only ASCII whitespace.
      {"basic_one_space", "Basic "},
      {"basic_two_spaces", "Basic  "},
      {"basic_tab", "Basic \t"},
      // Controls. `Basic` with no trailing space should miss the prefix on both protocols, and
      // leading whitespace is stripped by both, so neither should diverge.
      {"basic_no_space", "Basic"},
      {"leading_space_valid", std::string(" Basic ") + kValid},
      {"leading_space_only_prefix", " Basic "},
  };

  config_helper_.prependFilter(laxBasicAuth());
  autonomous_upstream_ = true;
  initialize();

  const std::string params = ::testing::UnitTest::GetInstance()->current_test_info()->name();
  uint64_t completed = 0;

  for (const auto& probe : probes) {
    const uint64_t before = counterOr(kUpstreamRqTotal, 0);
    auto client = makeHttpConnection(lookupPort("http"));
    Http::TestRequestHeaderMapImpl headers{
        {":method", "GET"}, {":path", "/"}, {":scheme", "http"}, {":authority", "host"}};
    if (!probe.authorization.empty()) {
      headers.addCopy(Http::LowerCaseString("Authorization"), probe.authorization);
    }

    auto response = client->makeHeaderOnlyRequest(headers);
    const bool finished = response->waitForEndStream(std::chrono::seconds(15));
    const std::string status =
        finished ? std::string(response->headers().getStatusValue()) : "TIMEOUT";

    ++completed;
    test_server_->waitForCounter(kDownstreamRqCompleted, testing::Ge(completed),
                                 std::chrono::seconds(10));
    const bool admitted = counterOr(kUpstreamRqTotal, before) > before;
    client->close();

    std::cerr << "BASIC " << params << " " << probe.name << " status=" << status
              << " admitted=" << (admitted ? "yes" : "no") << std::endl;
  }
}

} // namespace
} // namespace Inert
} // namespace Envoy
