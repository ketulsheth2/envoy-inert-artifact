// Standalone self-test for the parts of the harness that do not depend on Envoy.
//
// `inertness.cc` is deliberately dependency-free so that the witness parser and the JSON emitter
// -- the most error-prone hand-written code here -- can be tested in seconds without building
// Envoy. The \u00XX round trip matters most: several error-injection vectors depend on carrying
// bytes that are not valid UTF-8, and silently dropping them would invalidate those witnesses
// while still producing plausible-looking results.
//
// Build and run:
//   clang++ -std=c++20 -Wall -Wextra -o /tmp/selftest inertness.cc inertness_selftest.cc && /tmp/selftest

#include <cstdio>
#include <cstdlib>
#include <string>

#include "inertness.h"

using namespace Envoy::Inert;

static int failures = 0;

static void check(bool ok, const char* what) {
  std::printf("%-58s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) {
    ++failures;
  }
}

static void checkEq(const std::string& got, const std::string& want, const char* what) {
  const bool ok = got == want;
  std::printf("%-58s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) {
    std::printf("    want: %s\n    got:  %s\n", want.c_str(), got.c_str());
    ++failures;
  }
}

int main() {
  // --- jsonEscape -------------------------------------------------------------------
  checkEq(jsonEscape("plain"), "plain", "jsonEscape passes printable ASCII");
  checkEq(jsonEscape("a\"b"), "a\\\"b", "jsonEscape escapes quote");
  checkEq(jsonEscape("a\\b"), "a\\\\b", "jsonEscape escapes backslash");
  checkEq(jsonEscape("a\nb"), "a\\nb", "jsonEscape escapes newline");
  // The critical one: invalid UTF-8 must survive as \u00XX, not as raw bytes that would make the
  // emitted record unparseable by the Python driver.
  checkEq(jsonEscape(std::string("a\xff\xfe")), "a\\u00ff\\u00fe",
          "jsonEscape encodes non-UTF-8 bytes as \\u00XX");
  checkEq(jsonEscape(std::string("\x01")), "\\u0001", "jsonEscape encodes control bytes");

  // --- variant and delivery parsing ------------------------------------------------
  unsetenv("INERT_VARIANT");
  check(variantFromEnv() == Variant::Strict, "variant defaults to strict when unset");
  setenv("INERT_VARIANT", "lax", 1);
  check(variantFromEnv() == Variant::Lax, "variant parses lax");
  setenv("INERT_VARIANT", "absent", 1);
  check(variantFromEnv() == Variant::Absent, "variant parses absent");
  setenv("INERT_VARIANT", "nonsense", 1);
  check(variantFromEnv() == Variant::Strict, "variant falls back to strict on garbage");

  unsetenv("INERT_DELIVERY");
  check(deliveryFromEnv() == Delivery::Bootstrap, "delivery defaults to bootstrap");
  setenv("INERT_DELIVERY", "runtime", 1);
  check(deliveryFromEnv() == Delivery::Runtime, "delivery parses runtime");

  // --- witness parsing --------------------------------------------------------------
  Witness w;
  unsetenv("INERT_WITNESS");
  check(!witnessFromEnv(w), "witnessFromEnv false when unset");

  setenv("INERT_WITNESS", "{\"name\":\"no_credential\",\"error_vector\":\"\",\"headers\":[],\"body\":\"\"}", 1);
  w = Witness{};
  check(witnessFromEnv(w), "parses a witness with no headers");
  checkEq(w.name, "no_credential", "  name");
  check(w.headers.empty(), "  headers empty");

  // Two headers with the same name: CVE-2025-64527 needs exactly this, so it must survive.
  setenv("INERT_WITNESS",
         "{\"name\":\"two_authorization_headers\",\"error_vector\":\"jwks_fetch_failure\","
         "\"headers\":[[\"authorization\",\"Bearer a\"],[\"authorization\",\"Bearer b\"]],"
         "\"body\":\"\"}",
         1);
  w = Witness{};
  check(witnessFromEnv(w), "parses duplicate header names");
  check(w.headers.size() == 2, "  two headers retained");
  if (w.headers.size() == 2) {
    checkEq(w.headers[0].first, "authorization", "  header 0 name");
    checkEq(w.headers[0].second, "Bearer a", "  header 0 value");
    checkEq(w.headers[1].second, "Bearer b", "  header 1 value");
  }
  checkEq(w.error_vector, "jwks_fetch_failure", "  error_vector");

  // The \u00XX round trip through the parser, mirroring the seed witness for CVE-2023-27488.
  setenv("INERT_WITNESS",
         "{\"name\":\"non_utf8_header_value\",\"error_vector\":\"grpc_invalid_protobuf\","
         "\"headers\":[[\"x-inert-probe\",\"a\\u00ffb\\u00fec\"]],\"body\":\"\"}",
         1);
  w = Witness{};
  check(witnessFromEnv(w), "parses \\u00XX escapes");
  if (!w.headers.empty()) {
    checkEq(w.headers[0].second, std::string("a\xff") + "b" + "\xfe" + "c",
            "  \\u00XX decoded to raw invalid-UTF-8 bytes");
  }

  setenv("INERT_WITNESS",
         "{\"name\":\"oversized_body\",\"error_vector\":\"buffer_limit_precedence\","
         "\"headers\":[[\"content-type\",\"text/plain\"]],\"body\":\"0123456789\"}",
         1);
  w = Witness{};
  check(witnessFromEnv(w), "parses a witness with a body");
  checkEq(w.body, "0123456789", "  body");

  // Escaped quote inside a header value must not terminate the string early.
  setenv("INERT_WITNESS",
         "{\"name\":\"quoted\",\"headers\":[[\"x-q\",\"a\\\"b\"]],\"body\":\"\"}", 1);
  w = Witness{};
  check(witnessFromEnv(w), "parses escaped quote in a value");
  if (!w.headers.empty()) {
    checkEq(w.headers[0].second, "a\"b", "  escaped quote decoded");
  }

  // Missing name is a hard reject: an unnamed witness cannot be joined back to a verdict.
  setenv("INERT_WITNESS", "{\"headers\":[],\"body\":\"\"}", 1);
  w = Witness{};
  check(!witnessFromEnv(w), "rejects a witness with no name");

  // --- outcome emission -------------------------------------------------------------
  Outcome o;
  o.field = "ExtAuthz.failure_mode_allow";
  o.witness = "bare_get";
  o.error_vector = "authz_service_unreachable";
  o.variant = Variant::Lax;
  o.delivery = Delivery::Bootstrap;
  o.reached_upstream = true;
  o.downstream_status = "200";
  o.upstream_rq_total_delta = 1;
  o.counter_deltas["http.config_test.ext_authz.failure_mode_allowed"] = 1;
  const std::string j = toJson(o);
  check(j.find("\"variant\":\"lax\"") != std::string::npos, "toJson emits variant");
  check(j.find("\"delivery\":\"bootstrap\"") != std::string::npos, "toJson emits delivery");
  check(j.find("\"reached_upstream\":true") != std::string::npos, "toJson emits bool unquoted");
  // Counter names are emitted fully qualified, so assert the whole key rather than the leaf.
  check(j.find("\"http.config_test.ext_authz.failure_mode_allowed\":1") != std::string::npos,
        "toJson emits counter deltas under the fully qualified name");
  check(j.front() == '{' && j.back() == '}', "toJson is a single object");

  // A record the Python driver cannot parse is worthless, and the invalid-UTF-8 payloads are
  // exactly what would break it, so emit one and let the driver's parser be the judge.
  Outcome hostile;
  hostile.field = "probe";
  hostile.witness = "non_utf8";
  hostile.downstream_status = std::string("\xff\xfe\x01");
  hostile.counter_deltas[std::string("weird.\xff.counter")] = 7;
  std::printf("\nJSON for the Python round-trip check:\n%s\n", toJson(hostile).c_str());

  std::printf("\n%s (%d failure%s)\n", failures == 0 ? "PASS" : "FAIL", failures,
              failures == 1 ? "" : "s");
  return failures == 0 ? 0 : 1;
}
