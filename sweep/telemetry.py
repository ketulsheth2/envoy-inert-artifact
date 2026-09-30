#!/usr/bin/env python3
"""Would the data plane's own telemetry tell an operator the control did not enforce?

Inertness is bad. Inertness a dashboard reports as healthy enforcement is worse, and that is the
distinction between `control inertness` and `silent inertness` in CONTEXT.md.

The counter names below are transcribed from Envoy's stat macros at the pin, not recalled:

Transcribed from every filter in the census, not a sample:

  fail-open filters
  * ext_authz           http/ext_authz/ext_authz.h              ALL_EXT_AUTHZ_FILTER_STATS
  * ext_authz_network   network/ext_authz/ext_authz.h           ALL_TCP_EXT_AUTHZ_STATS
  * ext_proc            http/ext_proc/ext_proc.h                ALL_EXT_PROC_FILTER_STATS
  * ext_proc_network    network/ext_proc/ext_proc.h             ALL_NETWORK_EXT_PROC_FILTER_STATS
  * ext_authz_udp       udp/udp_proxy/session_filters/ext_authz/ext_authz.h
                                                                ALL_UDP_SESSION_EXT_AUTHZ_STATS
  * ratelimit           filters/common/ratelimit/stat_names.h    StatNames

  deferral filters
  * jwt_authn           http/jwt_authn/stats.h                  ALL_JWT_AUTHN_FILTER_STATS
  * basic_auth          http/basic_auth/basic_auth_filter.h     ALL_BASIC_AUTH_STATS

The split is universal over the census with no exceptions: 6 of 6 fail-open filters emit
`failure_mode_allowed`; 0 of 2 deferral filters emit anything equivalent. Envoy reports when it
fails open and never reports when it defers.

Re-verify with `make envoy-verify` before publication; a filter gaining a counter would change a
result here.

Run directly to print the static audit, which needs no experiment:

    ./telemetry.py --audit
"""

from __future__ import annotations

import argparse
import json
import sys

# Three tiers, because "the counter moved" and "the counter told you the truth" are different
# claims:
#
#   activity -- increments during normal operation. Seeing these move tells an operator the filter
#               is alive. It says nothing about whether the filter enforced.
#   warning  -- increments only on an abnormal path, but is ambiguous about the outcome. For
#               example ext_authz.error moves whether the request was then allowed or denied.
#   honest   -- increments if and only if the control declined to enforce. This is the only tier
#               that makes non-enforcement observable.
FILTER_TELEMETRY: dict[str, dict[str, list[str]]] = {
    "ext_authz": {
        "activity": ["ok", "denied", "disabled", "invalid", "shadow_denied"],
        "warning": ["error", "shadow_error"],
        "honest": ["failure_mode_allowed"],
    },
    "jwt_authn": {
        "activity": [
            "allowed",
            "denied",
            "jwks_fetch_success",
            "jwt_cache_hit",
            "jwt_cache_miss",
        ],
        "warning": ["jwks_fetch_failed", "cors_preflight_bypassed"],
        # Nothing here. jwt_authn increments `allowed` both when a token verified and when
        # allow_missing_or_failed was configured and no token was present. The two are
        # indistinguishable in telemetry.
        "honest": [],
    },
    "basic_auth": {
        "activity": ["allowed", "denied"],
        "warning": [],
        # allow_missing has no dedicated counter either. This is the complete stat set for the
        # filter: two counters, neither of which distinguishes a validated credential from an
        # absent one that allow_missing waved through.
        "honest": [],
    },
    "ext_authz_network": {
        "activity": ["ok", "denied", "total", "disabled", "cx_closed"],
        "warning": ["error"],
        "honest": ["failure_mode_allowed"],
    },
    "ext_proc_network": {
        "activity": [
            "streams_started",
            "streams_closed",
            "stream_msgs_sent",
            "stream_msgs_received",
            "read_data_sent",
            "write_data_sent",
        ],
        "warning": [
            "streams_grpc_error",
            "stream_open_failures",
            "message_timeouts",
            "spurious_msgs_received",
            "connections_reset",
        ],
        "honest": ["failure_mode_allowed"],
    },
    "ext_authz_udp": {
        "activity": ["ok", "denied", "total"],
        "warning": ["error", "buffer_overflow"],
        "honest": ["failure_mode_allowed"],
    },
    "ratelimit": {
        "activity": ["ok", "over_limit"],
        "warning": ["error"],
        "honest": ["failure_mode_allowed"],
    },
    "ext_proc": {
        "activity": [
            "streams_started",
            "streams_closed",
            "stream_msgs_sent",
            "stream_msgs_received",
            "immediate_responses_sent",
        ],
        "warning": [
            "streams_failed",
            "message_timeouts",
            "spurious_msgs_received",
            "http_not_ok_resp_received",
        ],
        "honest": ["failure_mode_allowed"],
    },
}

# Which filter owns each field in the census, so a verdict can be joined to a stat namespace.
FIELD_TO_FILTER: dict[str, str] = {
    "ExtAuthz.failure_mode_allow": "ext_authz",
    "ExtAuthz.failure_mode_allow_header_add": "ext_authz",
    "ExtAuthz.failure_mode_allow[BufferSettings.max_request_bytes]": "ext_authz",
    "BufferSettings.max_request_bytes": "ext_authz",
    "requires_type.allow_missing_or_failed": "jwt_authn",
    "requires_type.allow_missing": "jwt_authn",
    "BasicAuth.allow_missing": "basic_auth",
    "ExternalProcessor.failure_mode_allow": "ext_proc",
    "ExtProcOverrides.failure_mode_allow": "ext_proc",
    "NetworkExternalProcessor.failure_mode_allow": "ext_proc_network",
    # Same field name, different filter, separate stat namespace: the network and UDP variants are
    # distinct implementations and had to be checked separately rather than assumed to match HTTP.
    "ExtAuthz.failure_mode_allow[network]": "ext_authz_network",
    "FilterConfig.failure_mode_allow": "ext_authz_udp",
    "RateLimit.failure_mode_deny_percent": "ratelimit",
}


def filter_for(field: str) -> str | None:
    return FIELD_TO_FILTER.get(field)


def static_audit() -> list[dict]:
    """Which controls can be non-enforcing without any counter revealing it.

    This needs no experiment: it follows from the filters' stat definitions. It is therefore
    publishable in the letter, which carries no tool and no new vulnerability.
    """
    rows = []
    for field, filter_name in sorted(FIELD_TO_FILTER.items()):
        spec = FILTER_TELEMETRY.get(filter_name)
        if spec is None:
            continue
        rows.append({
            "field": field,
            "filter": filter_name,
            "honest_counters": spec["honest"],
            "silent_by_construction": not spec["honest"],
        })
    return rows


def classify_run(field: str, counter_deltas: dict[str, int]) -> dict:
    """Given one lax-variant run, decide what its telemetry communicated.

    Counter names arrive fully qualified, e.g. `http.config_test.jwt_authn.allowed`, so matching is
    on suffix against the filter's namespace.
    """
    filter_name = filter_for(field)
    if filter_name is None:
        return {"filter": None, "verdict": "unknown_filter"}

    spec = FILTER_TELEMETRY[filter_name]
    prefix = f".{filter_name}."
    moved = {"activity": [], "warning": [], "honest": [], "other": []}

    for name, delta in counter_deltas.items():
        if prefix not in name or delta <= 0:
            continue
        leaf = name.split(prefix, 1)[1]
        for tier in ("honest", "warning", "activity"):
            if leaf in spec[tier]:
                moved[tier].append(leaf)
                break
        else:
            moved["other"].append(leaf)

    if moved["honest"]:
        verdict = "disclosed"          # telemetry revealed non-enforcement
    elif moved["warning"]:
        verdict = "hinted"             # an operator could infer it, but only by inference
    elif moved["activity"]:
        verdict = "silent"             # reports a healthy filter and nothing else
    else:
        verdict = "invisible"          # the filter did not report at all

    return {"filter": filter_name, "verdict": verdict, "moved": moved}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--audit", action="store_true", help="print the static telemetry audit")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if not args.audit:
        ap.print_help()
        return 0

    rows = static_audit()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0

    silent = [r for r in rows if r["silent_by_construction"]]
    print("Static telemetry audit: can this control fail to enforce with no counter revealing it?")
    print()
    for r in rows:
        mark = "SILENT BY CONSTRUCTION" if r["silent_by_construction"] else "disclosed"
        counters = ", ".join(r["honest_counters"]) or "-"
        print(f"  {mark:<22}  {r['field']:<52} honest counters: {counters}")
    print()
    print(f"{len(silent)} of {len(rows)} controls can be non-enforcing with no counter revealing it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
