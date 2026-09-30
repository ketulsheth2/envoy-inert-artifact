# The enforcement surface of upstream Envoy v1.39.0

Analysis of the generated census in [`surface/out/census.md`](../surface/out/census.md).
The census is machine-generated and regenerable; this document is the interpretation, and it
is what the papers draw on.

## Headline counts

Against 691 protos at tag `v1.39.0`, restricted to `v3` and to protos that carry security
controls:

| Category | Count | Automatically drivable |
| --- | --- | --- |
| Deferred enforcement | 3 | 3 |
| Fail-open enforcement | 8 | 6 |
| Precedence nullification | 34 | 9 |
| Scope override | 8 | 0 |
| Bypass | 3 | 3 |

"Automatically drivable" means the field is a boolean or a `oneof` member of type `Empty`, so
its strict and lax settings are mechanically derivable and the harness can toggle it without
a human choosing values.

## Finding 1 — the fail-open surface is three times wider than the CVEs suggest

All three known CVEs land on HTTP `ext_authz`. The census shows `failure_mode_allow` is not an
`ext_authz` idiom but an architectural one, present across three different filter classes:

- HTTP filters — `ExtAuthz`, `ExternalProcessor` (ext_proc)
- Network filters — `ExtAuthz`, `NetworkExternalProcessor`
- UDP proxy session filters — `FilterConfig` in `udp/udp_proxy/session/ext_authz`

The UDP case matters because it is the least studied. Its prose is unambiguous: "When set to
true, the new session is established and traffic is forwarded to the upstream." A fail-open
authorization decision on a datagram session establishes the session, and nothing in the
literature has looked at it.

## Finding 2 — Envoy documents an enforcement obligation it cannot verify

`BasicAuth.allow_missing` is a better motivating example than the `jwt_authn` field the CVEs
implicate, because the obligation is stated as prose instruction to the operator:

> When `allow_missing` is `true` on all auth filters, pair it with an RBAC filter that checks
> the dynamic metadata emitted by this filter (see `emit_dynamic_metadata`) to ensure at least
> one method authenticated the request.

This is an **undischarged obligation** waiting to happen. The documentation states a
requirement — add an RBAC filter, and have it read this filter's dynamic metadata — that no
part of xDS can express, no validator can check, and no telemetry reports on. An operator who
sets `allow_missing: true` on two auth filters to get OR semantics, and who does not read to
the end of the comment, has silently disabled authentication. The configuration validates. The
filters both report as configured.

`jwt_authn`'s `allow_missing_or_failed` says the same thing more tersely — "another filter
will make decision" — and `jwt_authn`'s `allow_missing` repeats it. Three fields, three
filters, one unverifiable promise.

## Finding 3 — fail-open is overridable per route, and re-enablable

Two ext_proc fields compose into something neither documents alone:

- `ExtProcOverrides.failure_mode_allow` is "the per-route override of `failure_mode_allow`",
  so fail-open can be switched on for a subset of routes while the filter-level configuration
  reads fail-closed.
- `override.overrides` states that "a set of overrides in a more specific configuration will
  override a *disabled* flag set in a less-specific one."

So a more specific route can re-enable a filter that a less specific configuration disabled,
and independently flip it to fail-open. The composite reachable state — filter believed
disabled at one scope, active but fail-open at another — is not described anywhere.

## Finding 4 — one field is documented as nullifying another's security semantics

`BufferSettings.max_request_bytes` in HTTP `ext_authz` carries an explicit note:

> This setting will have precedence over `failure_mode_allow`.

This is the clean instance of the interaction class ConfigX formalised, except it is
load-bearing for an authorization decision rather than for a performance knob. It is also the
only case in the census where Envoy names the field being nullified, which makes it the
easiest to test and the right first target for the harness.

## Finding 5 — enforcement can be fractional

`RateLimit.failure_mode_deny_percent` expresses fail-open as a percentage: "requests will be
denied (fail closed) and 50% will be allowed (fail open)." Inertness for this field is not
binary but statistical, and the metamorphic relation has to be restated in distributional
terms: strict and lax settings must produce *different denial rates*, established over enough
trials to separate from sampling noise. This is the one field in the census our current
oracle cannot decide, and it should be named as future work rather than quietly skipped.

## Classifier limitations, to state in the paper

The classifier deliberately over-collects. Precision comes from execution, not from pattern
matching, so these are acceptable but must be disclosed:

- **PRECEDENCE is a candidate set, not a finding set.** Several of its 34 hits are benign, for
  instance `disallowed_headers` overriding `allowed_headers` when a header matches both. The
  harness triages them; the census does not.
- **Prose-only detection.** A field whose nullifying behaviour is implemented but undocumented
  is invisible to the extractor. This biases us toward well-documented filters and is the
  strongest argument for adding a source-level pass over
  `source/extensions/filters/` in future work.
- **Recall is unmeasured.** We can report how many candidates execution confirms, but we have
  no ground truth for how many deferral or fail-open fields the classifier missed. The three
  CVEs give three known-positive anchors, and all three are recovered.
- **Security relevance is path-based.** A control in a proto whose path does not match the
  security path list is excluded, which is a heuristic and will misclassify at the margins.

## What this feeds

The 3 deferral plus 8 fail-open fields, and the 9 automatically drivable precedence
candidates, are the input matrix for the sweep in [`sweep/`](../sweep/). Their strict and lax
values come straight from `surface/out/surface.json`.
