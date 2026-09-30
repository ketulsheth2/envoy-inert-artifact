# The metamorphic inertness harness

## Build model: graft, do not build out of tree

These targets are grafted into an Envoy source tree at `test/inert/` and built with Envoy's own
bazel. Building out of tree with Envoy as an external repository does not work cleanly, because
Envoy's test libraries are not all exported for external visibility, and
`http_protocol_integration_lib` in particular pulls in test-only targets whose visibility is
scoped to `//test/...`.

```sh
make envoy          # clone the pin
make graft          # symlink harness/ into third_party/envoy/test/inert
cd third_party/envoy
bazel test //test/inert:ext_authz_inertness_test
```

The graft is a symlink, so edits in `harness/` take effect immediately and the repository stays
the single source of truth.

## Two-process architecture, and why

Envoy's integration fixture permits exactly one `initialize()` per process. Configuration is
finalised when the server starts and cannot be swapped. A metamorphic comparison needs one
witness run against two or three configurations, so it cannot live inside a single `TEST_P`.

So the C++ layer executes exactly one `(variant, delivery, witness)` combination and appends a
JSON record to `$INERT_OUTCOME_PATH`. The Python driver in [`../sweep/`](../sweep) runs the
binary once per combination and performs the comparison.

This is not just a workaround. It also means new witnesses need no recompilation, which matters
because witnesses are generated rather than written.

## Interface

| Variable | Values | Meaning |
| --- | --- | --- |
| `INERT_VARIANT` | `strict`, `lax`, `absent` | Which configuration to run. `absent` omits the control entirely. |
| `INERT_DELIVERY` | `bootstrap`, `runtime` | Whether the control is present at startup or pushed via LDS afterwards. |
| `INERT_WITNESS` | JSON object | Witness to use. Falls back to the test's built-in witness when unset. |
| `INERT_OUTCOME_PATH` | path | Line-delimited JSON output. Appended to, so shards need no coordination. |

Witness JSON shape:

```json
{
  "name": "two_authorization_headers",
  "error_vector": "jwks_fetch_failure",
  "headers": [["authorization", "Bearer a"], ["authorization", "Bearer b"]],
  "body": ""
}
```

`\u00XX` escapes survive the round trip intact, which is required: several error-injection
vectors depend on carrying bytes that are not valid UTF-8.

## The oracle

`reached_upstream` is derived from the delta on `cluster.cluster_0.upstream_rq_total`, **not**
from the downstream response status. A filter that denies produces a local reply, which never
increments that counter; a request that is proxied increments it even when the upstream answers
5xx. Using the status would conflate "denied by policy" with "upstream unhappy", which is the
one distinction the whole method rests on.

## What is here

| File | Control under test |
| --- | --- |
| `jwt_authn_inertness_test.cc` | `allow_missing_or_failed` and `allow_missing`, the undischarged-obligation case |
| `basic_auth_inertness_test.cc` | `allow_missing`, where the obligation is stated as prose instruction |
| `ext_authz_inertness_test.cc` | `failure_mode_allow`, plus whether `max_request_bytes` renders it inert |
| `ext_proc_inertness_test.cc` | `failure_mode_allow` at filter level, and the per-route override |
| `ratelimit_inertness_test.cc` | `failure_mode_deny_percent`, at the extremes and at the documented 50% |
| `xds_convergence_test.cc` | Whether a runtime-delivered control enforces as a bootstrap one does |

Eight of the eleven census controls are covered. The three that are not — network `ext_authz`,
network `ext_proc`, and UDP session `ext_authz` — are all non-HTTP and need a second fixture base:
`InertnessTestBase` derives from `HttpProtocolIntegrationTest` and its oracle is
`cluster.cluster_0.upstream_rq_total`, whereas those would derive from `BaseIntegrationTest`, use
`upstream_cx_total`, and take a raw byte payload rather than headers as the witness.

## Distributional mode

`RateLimit.failure_mode_deny_percent` expresses fail-open as a fraction, so a single request cannot
decide whether it is enforced: one admitted request is consistent with 0%, 50% and 100% fail-open.
Setting `INERT_REPEAT` above 1 sends the witness that many times, each on its own connection, and
records `admitted_of_repeat` so the driver can compare admission *rates*.

Choose the trial count before looking at the result. A first run of 60 trials against a 50% setting
gave 63.3% admitted, 2.07 standard deviations out, which looks like a discrepancy; 600 trials gave
48.8%, well within noise. `sweep/targets.json` sets `repeat` per field for this reason.

The `ExtAuthzFailOpenTest` case is the **positive control**. If the harness cannot detect that
`failure_mode_allow` is enforced when the authorization service is unreachable, no inertness
result it reports means anything, and that test failing is a harness bug rather than a finding.

## Build status: compiles, links, and the positive control passes

Built and run against upstream v1.39.0 on macOS arm64. All three binaries link, and
`ExtAuthzFailOpenTest` distinguishes strict from lax, which is the precondition for trusting
anything else this harness reports.

Four real errors were found and fixed by compiling, none of which static review had caught:

1. **`envoy_cc_test` no longer accepts `extension_names`** at v1.39.0. The correct rule is
   `envoy_extension_cc_test` from `//test/extensions:extensions_build_system.bzl`.
2. **The graft location is not arbitrary.** Extension `:config` targets carry
   `EXTENSION_CONFIG_VISIBILITY`, whose `//:extension_config` package group lists
   `//test/extensions/...` but not `//test/...`. Grafting at `test/inert/` fails analysis with a
   visibility error on every filter config target; it must be `test/extensions/inert/`.
3. **`Any::PackFrom` is `[[nodiscard]]`.** Envoy's own convention is `std::ignore = ...`.
4. **`waitForCounterGe` was removed**, replaced by
   `waitForCounter(name, testing::Ge(value), timeout)` with a `Matcher<uint64_t>`.

A fifth problem was found by *running* rather than compiling, and it was the most consequential:
`Outcome` did not record the gtest parameterisation, so the ten records these fixtures emit per
run — one per protocol and IP-version combination — collided on the same comparator key and only
the last survived. That silently hid protocol-dependent enforcement. `Outcome::params` now carries
the parameterisation and the comparator keys on it.

Two items from the original risk list turned out to be non-issues:
`ConfigHelper::skipPortUsageValidation()` with an invented authz port works, and the
`ConfigHelper(version_, bootstrap)` constructor is unchanged at v1.39.0.

## Environment notes

Two portable build notes:

- `--macos_minimum_os=11.0` is required on macOS or gRPC fails to compile: without a deployment
  target, clang assumes a baseline older than 10.13 and rejects aligned `new`/`delete`.
- Behind a TLS-intercepting corporate proxy, Bazel's bundled JVM does not consult the OS trust
  store, so downloads fail. Supply a JKS truststore, and if an archive arrives truncated, provide
  that dependency from a local clone via `--override_repository`.
