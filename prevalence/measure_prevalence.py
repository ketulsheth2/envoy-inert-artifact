#!/usr/bin/env python3
"""Measure how widely xDS control planes emit deferred-enforcement and fail-open settings.

Two measurements, with very different evidentiary weight:

  1. EMITTER CENSUS (primary). Over a closed, enumerated population of major open-source xDS
     control planes, does each one's source emit deferral or fail-open fields, and does it
     surface them in its own user-facing API? Small N, high confidence, hand-verifiable.

  2. CONFIG PREVALENCE (secondary). How often the patterns appear in public configuration.
     GitHub code search counts are approximate and its index is not a random sample of
     deployed configuration, so these are indicative only and must be reported as such.

Requires an authenticated `gh`. Code search is limited to 10 requests/minute, so every query
is cached on disk; re-runs are free and the cache is what the paper cites.

Usage:
    ./measure_prevalence.py --out out/
    ./measure_prevalence.py --out out/ --offline    # report from cache only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import time

# --- Population -----------------------------------------------------------------------
#
# Every open-source project we could identify that generates Envoy xDS configuration and is in
# meaningful production use. Enumerating the population is what lets us state a denominator;
# additions must be justified in the paper, not added silently.

CONTROL_PLANES: list[dict[str, str]] = [
    {"repo": "istio/istio", "name": "Istio", "org": "istio"},
    {"repo": "hashicorp/consul", "name": "Consul", "org": "hashicorp"},
    {"repo": "emissary-ingress/emissary", "name": "Emissary (Ambassador)", "org": "emissary-ingress"},
    {"repo": "solo-io/gloo", "name": "Gloo", "org": "solo-io"},
    {"repo": "kumahq/kuma", "name": "Kuma", "org": "kumahq"},
    {"repo": "projectcontour/contour", "name": "Contour", "org": "projectcontour"},
    {"repo": "envoyproxy/gateway", "name": "Envoy Gateway", "org": "envoyproxy"},
    {"repo": "cilium/cilium", "name": "Cilium", "org": "cilium"},
]

# A zero for a single repository is not evidence of absence: the project's Envoy translation may
# live in another repository, or not be public at all. So every zero is re-checked org-wide, and a
# further control query asks whether the repository mentions external authorization at all. A repo
# that returns zero for BOTH the field and `ext_authz` is being measured in the wrong place, and is
# reported as INDETERMINATE rather than as absent.
#
# This check is what reclassified Gloo. `repo:solo-io/gloo ext_authz` returns 0, which cannot be
# true of a product with an external authorization feature, and the org-wide hits for solo-io are
# all in workshops and example repositories rather than product source. Gloo's implementation is
# not public, so the measurement cannot speak to it.
ABSENCE_CONTROL_QUERY = "ext_authz"

# Both spellings matter. Control planes written in Go manipulate generated protobuf structs, so
# the field appears in CamelCase in source and snake_case only in test fixtures and docs.
PATTERNS: list[dict[str, str]] = [
    {"id": "fma_snake", "q": "failure_mode_allow", "category": "FAIL_OPEN", "form": "snake_case"},
    {"id": "fma_camel", "q": "FailureModeAllow", "category": "FAIL_OPEN", "form": "CamelCase"},
    {"id": "amof_snake", "q": "allow_missing_or_failed", "category": "DEFERRAL", "form": "snake_case"},
    {"id": "amof_camel", "q": "AllowMissingOrFailed", "category": "DEFERRAL", "form": "CamelCase"},
]

# Config prevalence probes. Deliberately few, because each is weak evidence.
GLOBAL_PROBES: list[dict[str, str]] = [
    {"id": "cfg_fma_yaml", "q": "failure_mode_allow language:YAML", "note": "fail-open in YAML config"},
    {"id": "cfg_fma_true", "q": '"failure_mode_allow: true" language:YAML', "note": "fail-open explicitly enabled"},
    {"id": "cfg_amof_yaml", "q": "allow_missing_or_failed language:YAML", "note": "deferral in YAML config"},
    {"id": "cfg_amof_all", "q": "allow_missing_or_failed", "note": "deferral, any language"},
    {"id": "cfg_fma_all", "q": "failure_mode_allow", "note": "fail-open, any language"},
]

THROTTLE_SECONDS = 7.0  # 10 req/min ceiling with headroom.


def cache_path(cache_dir: pathlib.Path, query: str) -> pathlib.Path:
    digest = hashlib.sha256(query.encode()).hexdigest()[:16]
    return cache_dir / f"{digest}.json"


def code_search(query: str, cache_dir: pathlib.Path, offline: bool) -> dict:
    """Return {'query', 'total_count', 'sample': [...]} using the cache when possible."""
    path = cache_path(cache_dir, query)
    if path.exists():
        return json.loads(path.read_text())
    if offline:
        return {"query": query, "total_count": None, "sample": [], "error": "not cached"}

    time.sleep(THROTTLE_SECONDS)
    cmd = ["gh", "api", "-X", "GET", "/search/code", "-f", f"q={query}",
           "--jq", "{total_count, sample: [.items[0:5][] | {repo: .repository.full_name, path}]}"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        result = {"query": query, "total_count": None, "sample": [],
                  "error": proc.stderr.strip()[:300]}
    else:
        try:
            parsed = json.loads(proc.stdout)
            result = {"query": query, "total_count": parsed.get("total_count"),
                      "sample": parsed.get("sample", [])}
        except json.JSONDecodeError:
            result = {"query": query, "total_count": None, "sample": [],
                      "error": f"unparseable: {proc.stdout[:200]}"}

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n")
    return result


def render(emitters: list[dict], globals_: list[dict], generated: str) -> str:
    out: list[str] = []
    out.append("# Control-plane emission of deferral and fail-open settings")
    out.append("")
    out.append(f"Generated by `prevalence/measure_prevalence.py` on {generated}.")
    out.append("Do not edit by hand; regenerate with `make prevalence`.")
    out.append("")

    out.append("## Emitter census")
    out.append("")
    out.append(
        "For each control plane, the number of matching files GitHub code search reports in "
        "that repository. A non-zero count means the project's own source, tests, or "
        "documentation references the field, which is evidence that it emits or exposes it."
    )
    out.append("")
    header = "| Control plane | " + " | ".join(p["q"] for p in PATTERNS) + " | Status |"
    out.append(header)
    out.append("| --- " * (len(PATTERNS) + 2) + "|")
    n_any = 0
    n_indeterminate = 0
    for row in emitters:
        counts = []
        total = 0
        for p in PATTERNS:
            c = row["counts"].get(p["id"])
            counts.append("?" if c is None else str(c))
            total += c or 0
        if total:
            n_any += 1
        if row.get("status") == "indeterminate":
            n_indeterminate += 1
        out.append(f"| {row['name']} | " + " | ".join(counts) + f" | {row.get('status', '?')} |")
    out.append("")

    determinable = len(emitters) - n_indeterminate
    out.append(
        f"**{n_any} of {determinable}** determinable control planes reference at least one "
        f"deferral or fail-open field. {n_indeterminate} could not be determined and is excluded "
        "from the denominator rather than counted as absent."
    )
    out.append("")
    out.append("Status meanings:")
    out.append("")
    out.append("- `references` — the repository references at least one of the fields.")
    out.append("- `absent` — zero in the repository and zero across the whole organisation, while "
               "the repository does reference `ext_authz`, so it is being measured in the right "
               "place and genuinely does not use these fields.")
    out.append("- `elsewhere_in_org` — zero in this repository but non-zero in the organisation.")
    out.append("- `indeterminate` — zero for the fields *and* zero for `ext_authz`, meaning the "
               "relevant implementation is not in this repository and may not be public. No claim "
               "can be made either way.")
    out.append("")

    out.append("### Confirmed emission sites")
    out.append("")
    out.append(
        "Sample paths returned by the search, which are the citable evidence. These are the "
        "ones to verify by hand before publication."
    )
    out.append("")
    for row in emitters:
        hits = [(pid, s) for pid, samples in row["samples"].items() for s in samples]
        if not hits:
            continue
        out.append(f"- **{row['name']}** (`{row['repo']}`)")
        seen: set[str] = set()
        for pid, s in hits:
            path = s.get("path", "?")
            if path in seen:
                continue
            seen.add(path)
            out.append(f"  - `{path}` — matched `{pid}`")
    out.append("")

    out.append("## Config prevalence, indicative only")
    out.append("")
    out.append("| Probe | Matching files | Note |")
    out.append("| --- | --- | --- |")
    for g in globals_:
        c = g["total_count"]
        out.append(f"| `{g['q']}` | {'?' if c is None else c} | {g['note']} |")
    out.append("")

    out.append("## Methodology limitations, to state in the paper")
    out.append("")
    out.append(
        "- GitHub code search returns **approximate** counts and caps result sets, so these are "
        "lower bounds on the indexed corpus, not counts of deployed configuration."
    )
    out.append(
        "- The index is not a random sample of production configuration. Public repositories "
        "over-represent examples, tests, and vendored copies, and under-represent private "
        "production config. No claim about deployment rates can rest on this."
    )
    out.append(
        "- A textual match does not establish that a field is set to its lax value, only that it "
        "is referenced. The emitter census is therefore evidence of *exposure*, not of "
        "misconfiguration."
    )
    out.append(
        "- Counts drift as the index updates. Every number here is cached under "
        "`prevalence/out/cache/` with the query that produced it, and the cache is what the "
        "paper cites."
    )
    out.append("")
    return "\n".join(out)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(repo_root / "prevalence" / "out"))
    ap.add_argument("--offline", action="store_true", help="report from cache, issue no queries")
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out)
    cache_dir = out_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    total_queries = len(CONTROL_PLANES) * len(PATTERNS) + len(GLOBAL_PROBES)
    uncached = sum(
        1
        for q in [f"{p['q']} repo:{cp['repo']}" for cp in CONTROL_PLANES for p in PATTERNS]
        + [g["q"] for g in GLOBAL_PROBES]
        if not cache_path(cache_dir, q).exists()
    )
    if not args.offline and uncached:
        eta = uncached * THROTTLE_SECONDS / 60
        print(f"{uncached}/{total_queries} queries uncached; ~{eta:.1f} min at {THROTTLE_SECONDS}s throttle")

    emitters: list[dict] = []
    for cp in CONTROL_PLANES:
        counts: dict[str, int | None] = {}
        samples: dict[str, list] = {}
        for p in PATTERNS:
            res = code_search(f"{p['q']} repo:{cp['repo']}", cache_dir, args.offline)
            counts[p["id"]] = res.get("total_count")
            if res.get("sample"):
                samples[p["id"]] = res["sample"]
            print(f"  {cp['name']:<24} {p['q']:<24} {res.get('total_count')}")

        total = sum(c or 0 for c in counts.values())
        status = "references"
        org_counts: dict[str, int | None] = {}
        control_count: int | None = None

        if total == 0:
            # Distinguish genuine absence from measuring the wrong repository.
            for p in PATTERNS:
                res = code_search(f"{p['q']} org:{cp['org']}", cache_dir, args.offline)
                org_counts[p["id"]] = res.get("total_count")
            control = code_search(
                f"{ABSENCE_CONTROL_QUERY} repo:{cp['repo']}", cache_dir, args.offline
            )
            control_count = control.get("total_count")
            org_total = sum(c or 0 for c in org_counts.values())

            if control_count == 0:
                status = "indeterminate"
            elif org_total > 0:
                status = "elsewhere_in_org"
            else:
                status = "absent"
            print(f"  {cp['name']:<24} {'[zero: org-wide]':<24} {org_total} "
                  f"({ABSENCE_CONTROL_QUERY} in repo: {control_count}) -> {status}")

        emitters.append({**cp, "counts": counts, "samples": samples, "status": status,
                         "org_counts": org_counts, "absence_control_count": control_count})

    globals_: list[dict] = []
    for g in GLOBAL_PROBES:
        res = code_search(g["q"], cache_dir, args.offline)
        globals_.append({**g, "total_count": res.get("total_count"), "sample": res.get("sample", [])})
        print(f"  {'[global]':<24} {g['q'][:44]:<44} {res.get('total_count')}")

    generated = time.strftime("%Y-%m-%d")
    (out_dir / "prevalence.json").write_text(
        json.dumps({"generated": generated, "emitters": emitters, "global_probes": globals_}, indent=2) + "\n"
    )
    (out_dir / "prevalence.md").write_text(render(emitters, globals_, generated))
    print(f"wrote {out_dir/'prevalence.json'} and {out_dir/'prevalence.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
