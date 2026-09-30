# Control planes ship deferred enforcement to their users

Analysis of the measurement in [`prevalence/out/prevalence.md`](../prevalence/out/prevalence.md),
run 2026-08-04. Counts are cached under `prevalence/out/cache/` with the queries that produced
them.

## Headline

**Five of seven determinable** open-source xDS control planes reference a deferral or fail-open
field: Istio, Consul, Emissary, Contour, and Envoy Gateway.

The denominator is seven, not eight, and that correction matters. Every zero was re-checked
org-wide and against a control query asking whether the repository mentions external authorization
at all:

- **Kuma** and **Cilium** are genuinely absent. Both reference `ext_authz` (5 and 19 files
  respectively) so they are being measured in the right place, and both return zero for all four
  field spellings across their entire organisation.
- **Gloo is indeterminate and is excluded from the denominator.** `repo:solo-io/gloo ext_authz`
  returns **zero**, which cannot be true of a product that has an external authorization feature.
  Gloo's Envoy translation for external auth is not in that repository and appears not to be public
  at all. Organisation-wide, solo-io returns 33 hits for `FailureModeAllow`, but every one is in
  `solo-io/workshops` (24), `solo-io/gitops-library` (7), or `solo-io/ext-proc-examples` (2) —
  training and example material, not product source. The measurement cannot speak to Gloo, and
  reporting it as absent would have been wrong.

A smaller observation worth one sentence in the paper: those 31 workshop and GitOps-example files
mean the pattern also propagates through the material that *teaches* operators how to configure
these products, not only through generated configuration.

The counts are less interesting than *how* the five reference it, because two distinct exposure
modes fall out of the evidence, and only one of them is the operator's fault.

## Exposure mode 1 — the control plane sets it, and the operator never sees it

Istio and Contour set fail-open in generated configuration from their own code:

- `pilot/pkg/security/authz/builder/extauthz.go` — Istio's **authorization** builder
- `pilot/pkg/xds/filters/filters.go`, `pilot/pkg/networking/core/route/route.go`
- `internal/envoy/v3/listener.go` — Contour's listener builder
- `design/global-external-authorization-design.md` — Contour's design document for global
  external authorization

An operator reading their own Istio or Contour resources sees no fail-open setting anywhere,
because it is not in their resources. It is in the translation. This is
intent-to-config divergence in its purest form: the enforcement semantics of the deployed
configuration are not derivable from the configuration the operator wrote.

## Exposure mode 2 — the field is promoted into the control plane's own API

Emissary carries `failure_mode_allow` in its CRD schema, in two API versions and in the
published Helm chart:

- `pkg/api/getambassador.io/v2/crd_authservice.go`
- `pkg/api/getambassador.io/v3alpha1/crd_authservice.go`
- `charts/emissary-crds/templates/authservices.yaml`

Consul compiles it out of its authorization primitive. `agent/xds/jwt_authn.go` emits
`allow_missing_or_failed`, and four golden fixtures confirm the shape of the output, including
`intention-with-path.golden` and `top-level-provider-with-permission.golden`. Consul intentions
are the mechanism operators use to express service-to-service authorization, and they compile to
configuration containing the deferral field.

## The smoking gun: deferral shipped as a feature

Envoy Gateway is the strongest single piece of evidence in the measurement, because it did not
inherit the pattern — it deliberately added it. From its own release notes:

```
release-notes/current/new_features/9313-support-failopen-to-tolerate-invalid-jwt.md
```

A new feature, to fail open on invalid JWTs. And it is reachable from the user-facing API:
`internal/gatewayapi/securitypolicy.go` translates a Gateway API `SecurityPolicy` into the
deferral, with `internal/xds/translator/jwt.go` emitting it and
`testdata/in/xds-ir/jwt-allow-missing-or-failed.yaml` fixing the expected output.

So an operator writes a `SecurityPolicy` — a resource whose name asserts it is a security
control — and receives a JWT requirement that is satisfied when verification fails. Envoy
Gateway is the CNCF Gateway API reference implementation for Envoy, so this is the pattern's
forward trajectory, not its legacy.

Worth stating carefully in the paper: this is a *documented, intentional* feature responding to
real operator demand for availability. The finding is not that anyone did something stupid. The
finding is that the resulting configuration has no mechanism by which anyone can verify the
enforcement obligation it creates is discharged.

## Configuration prevalence, weak but not nothing

| Probe | Files |
| --- | --- |
| `failure_mode_allow`, any language | 2,344 |
| `failure_mode_allow`, YAML | 928 |
| `failure_mode_allow: true`, YAML | **136** |
| `allow_missing_or_failed`, any language | 490 |
| `allow_missing_or_failed`, YAML | 41 |

The quotable figure is 136 public YAML files that explicitly enable fail-open authorization.
Report it as what it is: a lower bound on an index that over-represents examples and tests and
excludes essentially all production configuration. It establishes that the pattern is used, not
how often it is deployed.

## Threats to this measurement

- **Resolved: Gloo.** Investigated and reclassified as indeterminate; see the headline. The general
  lesson is now built into the tool: a single-repository zero is never reported as absence without
  an org-wide re-check and a control query.
- **Resolved: Kuma and Cilium.** Confirmed absent org-wide, with the `ext_authz` control query
  establishing that both were measured in the right repository.
- **A reference is not an emission.** Some counts are tests, golden files, and documentation.
  The claim supported is that the project's surface includes the field; establishing that a
  given code path emits it into a live configuration requires reading the code, which is what
  the sample paths above are for.
- **Counts drift.** Every figure must be re-run and re-cached immediately before submission, and
  the paper should state the date.

## What this feeds

Two things. In the letter, this is the prevalence result: the pattern is not an Envoy curiosity
but something five of seven determinable control planes propagate, two of them into their own
user-facing APIs. In the DSN paper, these five control planes are the source of the
*generated* configurations the sweep should target, because generated combinations are the ones
Envoy's own test suite never exercises.
