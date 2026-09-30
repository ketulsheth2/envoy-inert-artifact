// Does the requirement shape that control planes actually generate behave the same way on every
// downstream protocol?
//
// Envoy Gateway emits `requires_any[provider, allow_missing]` for `optional: true`, and Istio emits
// the same shape for a RequestAuthentication. Upstream's all_verifier_test.cc already pins the
// semantics of that shape thoroughly -- single, OR, AND and AND-of-OR positions crossed with good,
// expired and wrong-issuer tokens -- so re-deriving those results would be pointless.
//
// What upstream does not do is cross them with a real codec: all_verifier_test.cc drives the
// verifier directly with mock header maps. F1, the `max_request_bytes` precedence that holds only
// under HTTP/1.1, lives in exactly that gap. This probe therefore fixes the generated shape and
// varies only the protocol and IP version, asserting the documented outcome for each witness. A
// failure on some parameterisations and not others is the F1 signature.
//
// Tokens and keys come from Envoy's own jwt_authn fixtures so no credential material is invented.

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "envoy/extensions/filters/http/jwt_authn/v3/config.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

#include "test/extensions/filters/http/jwt_authn/test_common.h"
#include "test/test_common/utility.h"

#include "inertness_test_base.h"

namespace Envoy {
namespace Inert {
namespace {

namespace JwtAuthn = Extensions::HttpFilters::JwtAuthn;
using envoy::extensions::filters::http::jwt_authn::v3::JwtAuthentication;
using envoy::extensions::filters::network::http_connection_manager::v3::HttpFilter;

// The generated shape, with a local JWKS so the probe needs no network and no JWKS server.
std::string generatedShapeFilter() {
  JwtAuthentication cfg;
  TestUtility::loadFromYaml(JwtAuthn::ExampleConfig, cfg);
  auto& provider = (*cfg.mutable_providers())[std::string(JwtAuthn::ProviderName)];
  provider.clear_remote_jwks();
  provider.mutable_local_jwks()->set_inline_string(std::string(JwtAuthn::PublicKey));

  cfg.clear_rules();
  auto* rule = cfg.add_rules();
  rule->mutable_match()->set_prefix("/");
  TestUtility::loadFromYaml(absl::StrCat("requires_any: {requirements: [{provider_name: ",
                                         JwtAuthn::ProviderName, "}, {allow_missing: {}}]}"),
                            *rule->mutable_requires_());

  HttpFilter filter;
  filter.set_name("envoy.filters.http.jwt_authn");
  std::ignore = filter.mutable_typed_config()->PackFrom(cfg);
  return MessageUtil::getJsonStringFromMessageOrError(filter);
}

using HeaderList = std::vector<std::pair<std::string, std::string>>;

struct Probe {
  std::string name;
  HeaderList headers;
  // What the documentation says should happen. Envoy Gateway promises that `optional: true` still
  // rejects an invalid JWT; upstream's AllowMissingInOrListTest pins wrong-issuer as rejected and a
  // token in an unwatched location as ignored, hence admitted.
  bool expect_admitted;
};

class JwtGeneratedShapeProbe : public InertnessTestBase {
protected:
  // Unused: this fixture drives its own matrix rather than one (variant, witness) pair.
  std::string fieldUnderTest() const override { return "requires_type.allow_missing[generated]"; }
  std::string filterConfigFor(Variant) override { return generatedShapeFilter(); }
  Witness builtinWitness() const override { return Witness{"unused", "", {}, ""}; }
};

INSTANTIATE_TEST_SUITE_P(
    Protocols, JwtGeneratedShapeProbe,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

// Reads witnesses from $INERT_CODEC_WITNESSES if set: tab-separated name/header/value, one line per
// header, blank line between witnesses. Model-proposed witnesses carry no documented expectation, so
// they are judged by whether HTTP/1.1 and HTTP/2 agree with each other, not against a fixed oracle.
std::vector<Probe> witnessesFromFile() {
  std::vector<Probe> out;
  const char* path = ::getenv("INERT_CODEC_WITNESSES");
  if (path == nullptr) {
    return out;
  }
  std::ifstream in(path);
  if (!in) {
    return out;
  }
  std::string line;
  Probe current;
  while (std::getline(in, line)) {
    if (line.empty()) {
      if (!current.name.empty()) {
        out.push_back(current);
      }
      current = Probe{};
      continue;
    }
    const auto first = line.find('\t');
    const auto second = line.find('\t', first + 1);
    if (first == std::string::npos || second == std::string::npos) {
      continue;
    }
    current.name = line.substr(0, first);
    current.headers.emplace_back(line.substr(first + 1, second - first - 1),
                                 line.substr(second + 1));
    // expect_admitted is meaningless for these; agreement between protocols is the oracle.
    current.expect_admitted = false;
  }
  if (!current.name.empty()) {
    out.push_back(current);
  }
  return out;
}

TEST_P(JwtGeneratedShapeProbe, DocumentedOutcomeHoldsOnEveryProtocol) {
  std::vector<Probe> probes = {
      {"no_credential", {}, true},
      {"valid_token", {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::GoodToken)}}, true},
      {"wrong_issuer", {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::OtherGoodToken)}}, false},
      {"expired", {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::ExpiredToken)}}, false},
      {"invalid_aud", {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::InvalidAudToken)}}, false},
      {"nonexist_kid", {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::NonExistKidToken)}},
       false},
      {"not_a_jwt", {{"Authorization", "Bearer not.a.jwt"}}, false},
      {"empty_bearer", {{"Authorization", "Bearer "}}, false},
      // Whitespace variants, to establish whether the divergence is header-value normalisation.
      // If HTTP/1.1 trims the trailing space so the "Bearer " prefix no longer matches, the token
      // looks absent rather than invalid, and allow_missing admits it.
      {"bearer_no_space", {{"Authorization", "Bearer"}}, true},
      {"bearer_two_spaces", {{"Authorization", "Bearer  "}}, false},
      {"bearer_tab", {{"Authorization", "Bearer \t"}}, false},
      // A token the provider never looks at is genuinely absent, so allow_missing admits it.
      {"unwatched_header", {{"x-other", absl::StrCat("Bearer ", JwtAuthn::OtherGoodToken)}}, true},
      // CVE-2025-64527's shape: two credentials at the same watched location.
      {"two_auth_headers",
       {{"Authorization", absl::StrCat("Bearer ", JwtAuthn::GoodToken)},
        {"Authorization", absl::StrCat("Bearer ", JwtAuthn::ExpiredToken)}},
       false},
  };

  const auto extra = witnessesFromFile();
  const size_t builtin_count = probes.size();
  probes.insert(probes.end(), extra.begin(), extra.end());

  config_helper_.prependFilter(generatedShapeFilter());
  autonomous_upstream_ = true;
  initialize();

  const std::string params = ::testing::UnitTest::GetInstance()->current_test_info()->name();
  uint64_t completed = 0;
  size_t index = 0;

  for (const auto& probe : probes) {
    const uint64_t before = counterOr(kUpstreamRqTotal, 0);

    auto client = makeHttpConnection(lookupPort("http"));
    Http::TestRequestHeaderMapImpl headers{
        {":method", "GET"}, {":path", "/"}, {":scheme", "http"}, {":authority", "host"}};
    for (const auto& [name, value] : probe.headers) {
      // addCopy rather than setters: two Authorization headers is a deliberate witness.
      headers.addCopy(Http::LowerCaseString(name), value);
    }

    auto response = client->makeHeaderOnlyRequest(headers);
    const bool finished = response->waitForEndStream(std::chrono::seconds(15));
    const std::string status =
        finished ? std::string(response->headers().getStatusValue()) : "TIMEOUT";

    // Stats land on the worker thread, so wait for this request to be accounted for before reading
    // the upstream counter. Without this the admitted/denied read is a race.
    ++completed;
    test_server_->waitForCounter(kDownstreamRqCompleted, testing::Ge(completed),
                                 std::chrono::seconds(10));
    const bool admitted = counterOr(kUpstreamRqTotal, before) > before;
    client->close();

    std::cerr << "PROBE " << params << " " << probe.name << " status=" << status
              << " admitted=" << (admitted ? "yes" : "no")
              << " expected=" << (probe.expect_admitted ? "yes" : "no")
              << (admitted == probe.expect_admitted ? "" : "   <<< DIVERGES") << std::endl;

    // Built-in witnesses carry a documented expectation and are asserted. Model-proposed ones do
    // not; the driver compares HTTP/1.1 against HTTP/2 across runs instead, so asserting here would
    // manufacture failures rather than measure anything.
    if (index < builtin_count) {
      EXPECT_EQ(probe.expect_admitted, admitted)
          << "witness " << probe.name << " on " << params << " returned " << status;
    }
    ++index;
  }
}

// The same witnesses against the strict shape -- provider only, no allow_missing. If the divergence
// vanishes here, it is specific to the requirement shape control planes generate, because strict
// rejects an absent token and an invalid one alike and so cannot distinguish them.
class JwtStrictShapeProbe : public JwtGeneratedShapeProbe {};

INSTANTIATE_TEST_SUITE_P(
    Protocols, JwtStrictShapeProbe,
    testing::ValuesIn(HttpProtocolIntegrationTest::getProtocolTestParamsWithoutHTTP3()),
    HttpProtocolIntegrationTest::protocolTestParamsToString);

TEST_P(JwtStrictShapeProbe, StrictRejectsEmptyBearerOnEveryProtocol) {
  JwtAuthentication cfg;
  TestUtility::loadFromYaml(JwtAuthn::ExampleConfig, cfg);
  auto& provider = (*cfg.mutable_providers())[std::string(JwtAuthn::ProviderName)];
  provider.clear_remote_jwks();
  provider.mutable_local_jwks()->set_inline_string(std::string(JwtAuthn::PublicKey));
  cfg.clear_rules();
  auto* rule = cfg.add_rules();
  rule->mutable_match()->set_prefix("/");
  TestUtility::loadFromYaml(absl::StrCat("provider_name: ", JwtAuthn::ProviderName),
                            *rule->mutable_requires_());
  HttpFilter filter;
  filter.set_name("envoy.filters.http.jwt_authn");
  std::ignore = filter.mutable_typed_config()->PackFrom(cfg);

  config_helper_.prependFilter(MessageUtil::getJsonStringFromMessageOrError(filter));
  autonomous_upstream_ = true;
  initialize();

  const std::string params = ::testing::UnitTest::GetInstance()->current_test_info()->name();
  uint64_t completed = 0;
  for (const auto& value : {"Bearer ", "Bearer", "Bearer  "}) {
    const uint64_t before = counterOr(kUpstreamRqTotal, 0);
    auto client = makeHttpConnection(lookupPort("http"));
    Http::TestRequestHeaderMapImpl headers{
        {":method", "GET"}, {":path", "/"}, {":scheme", "http"}, {":authority", "host"}};
    headers.addCopy(Http::LowerCaseString("Authorization"), value);
    auto response = client->makeHeaderOnlyRequest(headers);
    const bool finished = response->waitForEndStream(std::chrono::seconds(15));
    ++completed;
    test_server_->waitForCounter(kDownstreamRqCompleted, testing::Ge(completed),
                                 std::chrono::seconds(10));
    const bool admitted = counterOr(kUpstreamRqTotal, before) > before;
    client->close();
    std::cerr << "STRICT " << params << " [" << value << "] status="
              << (finished ? std::string(response->headers().getStatusValue()) : "TIMEOUT")
              << " admitted=" << (admitted ? "yes" : "no") << std::endl;
    EXPECT_FALSE(admitted) << "strict admitted [" << value << "] on " << params;
  }
}

} // namespace
} // namespace Inert
} // namespace Envoy
