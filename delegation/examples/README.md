# xds-policy-tools

Checks whether a deferred security decision in an Envoy filter chain is actually made by something.

## The problem

Several Envoy filters can be configured to satisfy a security requirement without enforcing it, on the
premise that a later filter renders the decision. `jwt_authn`'s `allow_missing_or_failed` is the
clearest case: its documentation says the requirement is "always satisfied even if JWT is missing or
the JWT verification fails... another filter will make decision."

Nothing in Envoy or xDS checks that such a filter exists. If none does, the requirement is simply gone:
the configuration validates, the filter reports itself healthy, and requests with no credential are
served.

It is checkable, though, because the filter chain and its routes are fully known when a configuration
is loaded. That is what this does.

## What it checks

For a deferring filter D and a later filter E, discharge requires four things:

1. **Channel** — E reads the dynamic-metadata namespace D writes.
2. **Capability** — E can terminate a request with a denial.
3. **Scope** — E is active on the same routes as D.
4. **Coverage** — E denies every request D deferred on.

Conditions 1 to 3 are checked. Condition 4 asks whether a predicate over claims rejects every
unauthenticated request, which is undecidable in general and is deliberately not attempted. A
`discharged` verdict therefore means *something is configured to decide*, never *the decision is
correct*.

The unit of analysis is the **route**, not the listener. Control planes select which requirement
applies through a per-route `requirement_name`, and may put the deciding policy in a route's
`typed_per_filter_config` while leaving an empty filter on the listener. A listener-level check both
over-reports and under-reports.

Bias runs toward `undischarged`: a candidate must demonstrate both channel and capability, so an RBAC
matcher with no explicit DENY action is not credited.

## Two traps it avoids

- **RBAC with `action: LOG`** reads the metadata, evaluates the policy, records the outcome, and admits
  the request. It is a discharger by name and by namespace, and it discharges nothing.
- **`ext_authz`** can only act on the metadata if `metadata_context_namespaces` carries the namespace;
  otherwise the metadata never reaches the authorization service.

## The examples

Five minimal listeners in `examples/`, each carrying the same deferred decision and differing in one
thing:

| File | Difference | Verdict |
| --- | --- | --- |
| `01-undischarged.yaml` | nothing after `jwt_authn` but the router | `undischarged` |
| `02-discharged.yaml` | an RBAC filter that reads the label and can deny | `discharged` |
| `03-log-only.yaml` | the same RBAC, but `action: LOG` | `undischarged` |
| `04-wrong-namespace.yaml` | RBAC denies, but on client IP, not on the token | `undischarged` |
| `05-disabled-on-route.yaml` | correct RBAC, switched off for one route | `partially_discharged` |

Numbers 3, 4 and 5 are the point. All three contain an RBAC filter, so any check that matches on filter
names calls them safe. Number 5 is identical to 2 at the listener, so an operator auditing the filter
list sees a correct configuration.

## Running it

```bash
python3 check_delegation.py --root examples --out out   # then read out/delegation.md
python3 check_delegation.py --selftest                  # 15 synthetic cases, every verdict
```

Python 3.9 or later, no dependencies. YAML is parsed with PyYAML if it is installed and with the system
Ruby otherwise, so nothing needs installing on macOS or most Linux images.

It also accepts a directory of real control-plane output — a translator's golden fixtures, or an Envoy
`/config_dump` — with `--root`. Files it cannot parse are named in the report rather than skipped
silently.

## What would make this enforceable

This is a checker: it reads a configuration and reports. It cannot be the basis for *rejecting* one,
because a deferral never states what it is waiting for — not the filter, not the label, not the
capability. The rule it fails is a rule this tool invented, and an operator never agreed to it.

Today the deferral says only that something else will decide:

```yaml
requirements:
- providerName: example
- allowMissingOrFailed: {}          # something else will decide. what? unspecified.
```

The fix is to let it name its own condition. **These fields do not exist in Envoy; this is the
proposal:**

```yaml
requirements:
- providerName: example
- allowMissingOrFailed:
    dischargedBy:
      consumesMetadata: envoy.filters.http.jwt_authn   # who must read what I wrote
      capability: DENY                                 # and must be able to reject
```

Plus the case a static check cannot settle, because the decision may legitimately live outside the
chain — in a sidecar, at another hop, or in the application:

```yaml
- allowMissingOrFailed:
    dischargedExternally:
      reason: "enforced by the application tier"
```

That is not a loophole. It converts a silent gap into a written assertion, which shows up in review and
in an audit, and it is what keeps a standard from being worked around.

The exact shape is negotiable. Two properties are not: the obligation must name the metadata namespace
whose consumption constitutes discharge, and it must require that the consumer can reject. Without the
second half, `action: LOG` satisfies it.

### Rollout, in this order

1. **Observe.** Count chains whose obligations are undischarged and expose it as a metric at
   configuration load. Non-breaking, and it closes an observability gap that exists today: a deferring
   filter's counters cannot distinguish a verified allow from a deferred one.
2. **Require an acknowledgement.** Refuse the configuration unless the check passes or it carries an
   explicit `dischargedExternally`. Most of the value is here, and a control plane can adopt it alone.
3. **Reject.** Refuse outright, once the first two have established the false-positive rate.

Admission-time checking is not new machinery to be built. Envoy Gateway's `SecurityPolicy` already
carries a CEL admission rule on its JWT type rejecting `optional` and `failOpen` together, while the
security obligation stated in that type's own documentation goes unchecked. The mechanism is running;
it is pointed at the smaller constraint.

## Limits

- Fixtures are not deployments. Scanning a translator's test output tells you what it emits under test.
- Condition 4 is not attempted, per above.
- `lua`, Wasm and custom filters are reported as `unverifiable`: they can end a request, but their
  decision logic is not inspectable, so discharge must be asserted by an operator rather than inferred.

## License

Apache 2.0.
