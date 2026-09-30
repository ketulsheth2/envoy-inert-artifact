# Declared but Not Enforced — Research Artifact

Artifact for *Declared but Not Enforced: Silently Inert Security Controls in Envoy Data Planes*.

A security control is **silently inert** when it is present in the configuration, declines to
enforce at runtime, and leaves no counter that distinguishes "verified and allowed" from
"not verified, allowed anyway." This artifact contains the census, the execution harness, the
generated-configuration analysis, and the measurement scripts behind every number in the paper.

All Envoy results are against **unmodified upstream Envoy v1.39.0** (see `ENVOY_PIN`). Nothing here
patches Envoy; the harness only adds test targets.

## Layout

| Path | What it is |
|---|---|
| `surface/` | Census of all 691 v3 Protocol Buffer schemas → 56 security-relevant fields → 11 controls that decline to enforce |
| `sweep/` | Metamorphic sweep driving nine configurations; relations R1 (enforcement), R2 (inertness), R3 (silence) |
| `harness/` | C++ integration fixtures, built against Envoy's own test framework |
| `witness/` | Model-generated witness synthesis and yield-by-model data |
| `prevalence/`, `delegation/` | Control-plane analysis: which planes emit deferral, and whether anything discharges it |
| `precision/` | Classifier precision labelling, and the three HTTP/2 boundary experiments |
| `istio-probe/` | Runs Istio's real config-generation pipeline and scans the chains it emits |
| `docs/` | Design notes and two ADRs |

## Reproducing

### Census, sweep, precision (no build required)

Verified to run from a clean checkout of this artifact:

```bash
# Classifier precision (36/56 = 0.643, Wilson [0.512, 0.755]) and per-category breakdown
python3 precision/precision.py --surface surface/out/surface.json

# Checks L_eff against all 35 recorded HTTP/2 observations; expect 0 mismatches
python3 precision/validate_h2_bound_model.py

# Re-derive the census from Envoy's protos (needs an Envoy checkout, see below)
python3 surface/extract_surface.py --api-root third_party/envoy/api --out surface/out/

# Re-analyse recorded sweep outcomes without re-running the harness
python3 sweep/run_sweep.py --analyze sweep/out/outcomes.jsonl
```

Every script takes `--help`.

### Execution harness (needs Bazel and an Envoy checkout)

```bash
git clone --depth 1 --branch v1.39.0 https://github.com/envoyproxy/envoy.git third_party/envoy
mkdir -p third_party/envoy/test/extensions/inert
cp harness/* third_party/envoy/test/extensions/inert/
cd third_party/envoy
bazel test //test/extensions/inert:all
```

Each fixture runs over ten parameterisations: HTTP/1.1 and HTTP/2 downstream, IPv4 and IPv6, and
both the nghttp2 and oghttp2 codecs.

### The HTTP/2 boundary result

`precision/run_http2_experiment.sh` reproduces the published boundary sweep and then the multi-frame
run; `precision/refine_http2_threshold.sh` sweeps three configured limits to establish which quantity
sets the HTTP/2 threshold. Both patch a fixture in place and restore it on exit via `trap`.

The finding: on HTTP/1.1 `max_request_bytes` is exact, while on HTTP/2 the effective bound is the
configured limit **rounded up to a whole DATA frame**,

    L_eff = F * (floor(L / F) + 1),    F = 16384 (default SETTINGS_MAX_FRAME_SIZE)

because only the final DATA frame carries `END_STREAM`. So a configured limit of 32 bytes admits
16,384 — a 512-fold overshoot — and on HTTP/2 the bound is never tighter than one frame at any
setting. `validate_h2_bound_model.py` checks this closed form against all 35 recorded observations
across three limits. The law is characterised at the default frame size only; `F` is negotiated and
is not a security parameter.

### Istio probe

This runs Istio's own config generator, so it needs an Istio source tree:

```bash
git clone https://github.com/istio/istio.git
git -C istio checkout e17de9b1baae628416c07f922c7125f9fdb0fcc4
cd istio-probe && go test -v ./...      # go.mod expects ../istio
```

Four scenarios. **A** `RequestAuthentication` alone emits `allow_missing` with
`payload_in_metadata` and no RBAC in the chain — an **undischarged** enforcement obligation.
**C**, the same plus an `AuthorizationPolicy`, is **discharged**. C is the load-bearing control: it
proves the scan can see a discharger, so A is a property of Istio's output rather than an artefact
of the instrument. **B** (`presence: REQUIRED`) and **D** (RBAC alone) are negative controls, and B
additionally asserts non-vacuity — a `jwt_authn` filter must actually appear.

## Scope of this release

Some material is withheld under an **unexpired coordinated-disclosure embargo** with upstream. One
probe and its build target are therefore absent, and a small number of source comments and
docstrings have been generalised. Nothing load-bearing for any claim in the paper is affected: every
result the paper reports is reproducible from what is here. The withheld material will be released
once the embargo expires.

## Citing

Citation metadata will be added on publication. The archived release will carry a DOI.

## License

Apache-2.0, matching upstream Envoy, so harness code derived from Envoy's integration test framework
can be redistributed. See `LICENSE`.
