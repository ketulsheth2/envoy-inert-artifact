#!/usr/bin/env python3
"""Measure classifier precision on a labelled sample of the security-relevant census.

Why this exists: the paper concedes that recall is unmeasured, and a reviewer correctly pointed out
that leaving precision unmeasured too means the census carries no quality figure at all. Recall needs
a ground-truth set of all non-enforcement fields in Envoy, which does not exist. Precision does not:
it needs only a labelled sample of what the classifier returned.

Method. Take the 56 v3 security-relevant findings. Draw a reproducible random sample. Label each as
TP or FP against a written rule, applied to the field's own documentation:

  TP -- the field, when set to its lax value, can cause a security control to decline to enforce,
        or can override/nullify another field that does.
  FP -- the match is a documentation artefact: the field cannot affect whether enforcement happens
        (e.g. it changes a diagnostic, a name, a timeout with no enforcement consequence), or the
        matched prose describes something other than this field's behaviour.

Labels live in LABELS below with a one-line justification each, so the judgement is auditable rather
than asserted. A Wilson score interval is reported because the sample is small and a normal
approximation misbehaves near 1.0.

Usage:
    python3 precision.py --surface /path/to/surface.json [--n 56] [--seed 20260929]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from pathlib import Path

# Hand labels, keyed by "proto::message::field". Each value is (label, justification).
# TP = true positive (genuine non-enforcement control), FP = false positive (documentation artefact).
LABELS: dict[str, tuple[str, str]] = {
    # ---- DEFERRAL (3): all genuine; these are the paper's central objects. ----
    "envoy/extensions/filters/http/basic_auth/v3/basic_auth.proto::BasicAuth::allow_missing":
        ("TP", "satisfies the control with no credential, deferring the decision to another filter"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::requires_type::allow_missing":
        ("TP", "requirement satisfied when JWT absent; decision deferred"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::requires_type::allow_missing_or_failed":
        ("TP", "requirement always satisfied, even on verification failure"),

    # ---- FAIL_OPEN (8): all genuine; each admits traffic when its machinery errors. ----
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::ExtAuthz::failure_mode_allow":
        ("TP", "accepts the request when the authorization service cannot be reached"),
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::ExtAuthz::failure_mode_allow_header_add":
        ("TP", "governs disclosure of a fail-open event; changes what is reported about non-enforcement"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::ExternalProcessor::failure_mode_allow":
        ("TP", "does not fail closed when the gRPC stream cannot be opened"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::ExtProcOverrides::failure_mode_allow":
        ("TP", "per-route override of the above; shadows the filter-level setting"),
    "envoy/extensions/filters/http/ratelimit/v3/rate_limit.proto::RateLimit::failure_mode_deny_percent":
        ("TP", "fractional fail-open on rate-limit service error"),
    "envoy/extensions/filters/network/ext_authz/v3/ext_authz.proto::ExtAuthz::failure_mode_allow":
        ("TP", "network-level: allows traffic when authorization service does not respond"),
    "envoy/extensions/filters/network/ext_proc/v3/ext_proc.proto::NetworkExternalProcessor::failure_mode_allow":
        ("TP", "network-level: does not close the connection on stream failure"),
    "envoy/extensions/filters/udp/udp_proxy/session/ext_authz/v3/ext_authz.proto::FilterConfig::failure_mode_allow":
        ("TP", "UDP session established and forwarded upstream on authorization error"),

    # ---- BYPASS (3). ----
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::CheckSettings::disable_request_body_buffering":
        ("TP", "disables body buffering the authorization decision was configured to use"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::JwtAuthentication::bypass_cors_preflight":
        ("TP", "skips JWT verification entirely for requests shaped as CORS preflight"),
    "envoy/service/network_ext_proc/v3/network_external_processor.proto::ProcessingResponse::close_stream_to_ext_proc_server":
        ("TP", "subsequent data bypasses the filter as if configured in SKIP mode"),

    # ---- SCOPE_OVERRIDE (8): 7 genuine, 1 artefact. ----
    "envoy/extensions/filters/http/rbac/v3/rbac.proto::RBACPerRoute::rbac":
        ("TP", "if absent, RBAC is disabled for the route: a security control silently off per-route"),
    "envoy/extensions/filters/http/api_key_auth/v3/api_key_auth.proto::ApiKeyAuthPerRoute::credentials":
        ("TP", "per-route credentials replace the filter-level set, changing who authenticates"),
    "envoy/extensions/filters/http/api_key_auth/v3/api_key_auth.proto::ApiKeyAuthPerRoute::key_sources":
        ("TP", "per-route key sources replace filter-level, changing where the credential is read from"),
    "envoy/extensions/filters/http/api_key_auth/v3/api_key_auth.proto::ApiKeyAuthPerRoute::forwarding":
        ("TP", "per-route forwarding replaces filter-level; governs credential propagation upstream"),
    "envoy/extensions/filters/http/rate_limit_quota/v3/rate_limit_quota.proto::RateLimitQuotaOverride::bucket_matchers":
        ("TP", "fully overrides less-specific bucket matchers, changing which requests are limited"),
    "envoy/extensions/filters/http/ratelimit/v3/rate_limit.proto::RateLimitPerRoute::rate_limits":
        ("TP", "per-route rate limits cause filter-level limits to be ignored"),
    "envoy/extensions/filters/http/ratelimit/v3/rate_limit.proto::RateLimitPerRoute::domain":
        ("TP", "overrides the domain, which selects the limit set applied"),
    "envoy/config/core/v3/proxy_protocol.proto::ProxyProtocolConfig::added_tlvs":
        ("FP", "precedence between transport- and host-level TLV defaults; a metadata-population "
               "ordering rule with no enforcement decision attached"),

    # ---- PRECEDENCE (34): the largest and weakest category, as the paper concedes. ----
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::BufferSettings::max_request_bytes":
        ("TP", "documented to take precedence over failure_mode_allow; the paper measures this"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::override::overrides":
        ("TP", "a more specific config overrides a 'disabled' flag set in a less-specific one"),
    "envoy/extensions/filters/http/oauth2/v3/oauth.proto::OAuth2Config::allow_failed_matcher":
        ("TP", "matching requests skip authentication; takes precedence over deny_redirect_matcher"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::JwtProvider::max_lifetime":
        ("TP", "takes precedence over require_expiration, altering token-validity enforcement"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::ProviderWithAudiences::audiences":
        ("TP", "overrides the provider's audiences, changing which tokens are accepted"),
    "envoy/extensions/filters/http/jwt_authn/v3/config.proto::JwtProvider::forward":
        ("TP", "no effect for cookie-extracted JWTs: a documented gap in credential forwarding"),
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::ExtAuthz::disallowed_headers":
        ("TP", "overrides allowed_headers, changing what the authorizer sees and so its decision"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::HeaderForwardingRules::disallowed_headers":
        ("TP", "overrides allowed_headers for the processing server, changing its inputs"),
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::ExtAuthz::metadata_context_namespaces":
        ("TP", "selects the metadata an authorizer receives; the discharge channel for deferral"),
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::ExtAuthz::typed_metadata_context_namespaces":
        ("TP", "as above, for typed metadata"),
    "envoy/extensions/filters/http/csrf/v3/csrf.proto::CsrfPolicy::shadow_enabled":
        ("TP", "evaluates the CSRF policy without enforcing it: declared-but-not-enforced by design"),
    "envoy/extensions/filters/http/local_ratelimit/v3/local_rate_limit.proto::LocalRateLimit::rate_limits":
        ("TP", "causes route-level rate_limits to be ignored"),
    "envoy/extensions/filters/http/ratelimit/v3/rate_limit.proto::RateLimit::rate_limits":
        ("TP", "per-route rate_limits take precedence over this field"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::ExternalProcessor::observability_mode":
        ("TP", "responses ignored, so the processor cannot affect the request: enforcement removed"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::ExternalProcessor::allow_mode_override":
        ("TP", "permits the server to change processing mode, altering what is inspected"),
    "envoy/extensions/filters/http/ext_authz/v3/ext_authz.proto::BufferSettings::pack_as_bytes":
        ("FP", "encoding of the buffered body for the gRPC service; no enforcement consequence"),
    "envoy/extensions/common/ratelimit/v3/ratelimit.proto::RateLimitDescriptor::hits_addend":
        ("FP", "overrides a request-level cost value; a quota-accounting detail, not enforcement"),
    "envoy/extensions/filters/http/api_key_auth/v3/api_key_auth.proto::KeySource::query":
        ("FP", "precedence among credential locations; the credential is still required"),
    "envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto::ExternalProcessor::send_body_without_waiting_for_header_response":
        ("FP", "streaming-order optimisation; ignored outside one body mode"),
    "envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto::ProcessingMode::request_header_mode":
        ("FP", "matched on a note that the field is ignored in mode_override; not non-enforcement"),
    "envoy/service/ext_proc/v3/external_processor.proto::CommonResponse::clear_route_cache":
        ("FP", "route-cache invalidation; the matched prose is a direction-specific ignore rule"),
    "envoy/service/ext_proc/v3/external_processor.proto::HeaderMutation::remove_headers":
        ("FP", "pseudo-headers ignored in mutations; a protection, if anything, not a bypass"),
    "envoy/service/ext_proc/v3/external_processor.proto::HeaderMutation::set_headers":
        ("FP", "as above: refuses to set :method/:authority/:scheme/host"),
    "envoy/service/ext_proc/v3/external_processor.proto::ProcessingRequest::observability_mode":
        ("FP", "the wire-level mirror of the config field; not itself a configurable control"),
    "envoy/service/ext_proc/v3/external_processor.proto::ProcessingResponse::mode_override":
        ("FP", "ignored unless allow_mode_override is set; the control is that field, counted above"),
    "envoy/service/ratelimit/v3/rls.proto::Quota::id":
        ("FP", "empty id ignored; a quota-identity detail"),
    "envoy/service/ratelimit/v3/rls.proto::RateLimitRequest::hits_addend":
        ("FP", "invalid values ignored; input validation, not non-enforcement"),
    "envoy/extensions/transport_sockets/tls/v3/common.proto::CertificateValidationContext::suppress_client_ca_list":
        ("FP", "omits the CA list hint from CertificateRequest; validation itself is unchanged"),
    "envoy/extensions/transport_sockets/tls/v3/common.proto::SubjectAltNameMatcher::oid":
        ("FP", "ignored for SAN types other than OTHER_NAME; a matcher-applicability rule"),
    "envoy/extensions/transport_sockets/tls/v3/common.proto::TlsCertificate::private_key_provider":
        ("FP", "precedence among key-material sources; no validation is skipped"),
    "envoy/extensions/transport_sockets/tls/v3/common.proto::TlsParameters::cipher_suites":
        ("FP", "no effect under TLS 1.3; a version-applicability note"),
    "envoy/extensions/transport_sockets/tls/v3/tls.proto::CommonTlsContext::tls_certificate_sds_secret_configs":
        ("FP", "ignored when a provider instance is set; source precedence for certificates"),
    "envoy/extensions/transport_sockets/tls/v3/tls.proto::CommonTlsContext::tls_certificates":
        ("FP", "as above: certificate source precedence"),
    "envoy/extensions/transport_sockets/tls/v3/tls.proto::DownstreamTlsContext::prefer_client_ciphers":
        ("FP", "cipher-preference ordering, no effect under TLS 1.3"),
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval; behaves sensibly when k == n, unlike the normal approximation."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def key_of(f: dict) -> str:
    return f"{f['proto']}::{f['message']}::{f['field']}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--surface", required=True, type=Path)
    ap.add_argument("--n", type=int, default=56, help="sample size; default is the whole population")
    ap.add_argument("--seed", type=int, default=20260929)
    ap.add_argument("--emit-template", action="store_true",
                    help="print an unlabelled template for the sample and exit")
    args = ap.parse_args()

    data = json.loads(args.surface.read_text())
    population = [
        f for f in data["findings"]
        if f.get("security_relevant") and f.get("api_version") == "v3"
    ]
    population.sort(key=key_of)  # deterministic order before sampling

    n = min(args.n, len(population))
    rng = random.Random(args.seed)
    sample = population if n == len(population) else rng.sample(population, n)
    sample.sort(key=key_of)

    if args.emit_template:
        for f in sample:
            ev = " ".join((f.get("evidence") or "").split())[:150]
            print(f'    "{key_of(f)}":\n        ("", "{f["category"]} | {f["field_type"]} | {ev}"),')
        return 0

    labelled = [(f, *LABELS[key_of(f)]) for f in sample if key_of(f) in LABELS]
    missing = [key_of(f) for f in sample if key_of(f) not in LABELS]
    if missing:
        print(f"ERROR: {len(missing)} sampled findings are unlabelled:", file=sys.stderr)
        for m in missing[:10]:
            print(f"  {m}", file=sys.stderr)
        return 1

    tp = sum(1 for _, lab, _ in labelled if lab == "TP")
    fp = sum(1 for _, lab, _ in labelled if lab == "FP")
    total = tp + fp
    lo, hi = wilson(tp, total)

    print(f"population (v3, security-relevant): {len(population)}")
    print(f"sample size:                        {total} (seed {args.seed})")
    print(f"true positives:                     {tp}")
    print(f"false positives:                    {fp}")
    print(f"precision:                          {tp / total:.3f}")
    print(f"95% Wilson interval:                [{lo:.3f}, {hi:.3f}]")

    print("\nprecision by category:")
    cats: dict[str, list[str]] = {}
    for f, lab, _ in labelled:
        cats.setdefault(f["category"], []).append(lab)
    for cat in sorted(cats):
        labs = cats[cat]
        k = labs.count("TP")
        print(f"  {cat:<15} {k}/{len(labs)} = {k / len(labs):.3f}")

    if fp:
        print("\nfalse positives and why:")
        for f, lab, why in labelled:
            if lab == "FP":
                print(f"  {key_of(f)}\n      {why}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
