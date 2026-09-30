#!/usr/bin/env python3
"""Analyse Envoy configuration that control planes actually generate.

The prevalence census in `measure_prevalence.py` establishes that a control plane's *source*
references a deferral or fail-open field. That is weaker than it sounds: a reference could be a
constant, a test, or a doc. This script closes the gap by reading the control planes' own golden
files -- the fixtures that pin their generated Envoy output -- and reporting which deferral and
fail-open settings appear in configuration they emit, and at what value.

Golden files are the right evidence because they are the projects' own assertions about what they
produce. If `allow_missing_or_failed` appears in a golden file, that project generates it.

Fetched over the GitHub contents API rather than cloned, so the exact commit is recorded for
citation and the whole repositories are not required.

Usage:
    ./analyse_generated.py --out out/
    ./analyse_generated.py --out out/ --offline
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys

# Golden and generated-output files identified from the sample paths returned by the source census.
# Each is a file where the project pins what it emits to Envoy.
TARGETS: list[dict[str, str]] = [
    # Consul: xDS generator goldens. `intention-with-path` matters most, because Consul intentions
    # are the primitive operators use to express service-to-service authorization.
    {"repo": "hashicorp/consul", "path": "agent/xds/testdata/jwt_authn/local-provider.golden"},
    {"repo": "hashicorp/consul", "path": "agent/xds/testdata/jwt_authn/remote-provider.golden"},
    {"repo": "hashicorp/consul", "path": "agent/xds/testdata/jwt_authn/intention-with-path.golden"},
    {"repo": "hashicorp/consul",
     "path": "agent/xds/testdata/jwt_authn/top-level-provider-with-permission.golden"},
    # Envoy Gateway: translator output fixtures. These are generated from Gateway API
    # SecurityPolicy resources.
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/out/xds-ir/jwt-allow-missing-or-failed.listeners.yaml"},
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/out/xds-ir/ext-auth.listeners.yaml"},
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/out/xds-ir/ext-auth-path-override.listeners.yaml"},
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/out/xds-ir/ext-proc.listeners.yaml"},
    # Input sides, so the evidence is self-contained and shows what an operator writes to get the
    # generated output. Fetching these is not optional: without ext-auth.yaml it looks as though
    # Envoy Gateway defaults fail-open on, when in fact its input requests `failOpen: true` for one
    # of three routes and the translator maps it faithfully.
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/in/xds-ir/jwt-allow-missing-or-failed.yaml"},
    {"repo": "envoyproxy/gateway",
     "path": "internal/xds/translator/testdata/in/xds-ir/ext-auth.yaml"},
]

# Input files use the control plane's own vocabulary rather than Envoy's, so a second pattern set is
# needed to recognise the operator-facing spelling of the same choice.
INPUT_PATTERNS: list[tuple[str, str, str]] = [
    ("FAIL_OPEN", "failOpen", r"fail_?[Oo]pen"),
]

# What we look for in generated output, and whether finding it is a deferral or a fail-open.
PATTERNS: list[tuple[str, str, str]] = [
    ("DEFERRAL", "allow_missing_or_failed", r"allow_?[Mm]issing_?[Oo]r_?[Ff]ailed"),
    ("DEFERRAL", "allow_missing", r"allow_?[Mm]issing(?![_A-Za-z])"),
    ("FAIL_OPEN", "failure_mode_allow", r"failure_?[Mm]ode_?[Aa]llow(?!_?[Hh]eader)"),
    ("FAIL_OPEN", "failure_mode_allow_header_add", r"failure_?[Mm]ode_?[Aa]llow_?[Hh]eader_?[Aa]dd"),
]

# Whether the setting is switched on. YAML and JSON goldens both appear, so accept either shape, and
# treat a bare `allow_missing_or_failed: {}` (a oneof member of type Empty) as enabled by presence.
ENABLED_RE = re.compile(r":\s*(true|\{\s*\}|\{\})", re.IGNORECASE)


def fetch(repo: str, path: str, cache: pathlib.Path, offline: bool) -> dict:
    key = hashlib.sha256(f"{repo}/{path}".encode()).hexdigest()[:16]
    cached = cache / f"{key}.json"
    if cached.exists():
        return json.loads(cached.read_text())
    if offline:
        return {"repo": repo, "path": path, "error": "not cached"}

    proc = subprocess.run(
        ["gh", "api", f"/repos/{repo}/contents/{path}", "--jq", "{content, sha}"],
        capture_output=True, text=True)
    if proc.returncode != 0:
        rec = {"repo": repo, "path": path, "error": proc.stderr.strip()[:200]}
    else:
        try:
            payload = json.loads(proc.stdout)
            text = base64.b64decode(payload["content"]).decode("utf-8", errors="replace")
            rec = {"repo": repo, "path": path, "blob_sha": payload["sha"], "text": text}
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            rec = {"repo": repo, "path": path, "error": f"unparseable: {exc}"}

    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(rec, indent=2) + "\n")
    return rec


def analyse(text: str, is_input: bool = False) -> list[dict]:
    hits: list[dict] = []
    lines = text.splitlines()
    for category, name, pattern in PATTERNS + (INPUT_PATTERNS if is_input else []):
        rx = re.compile(pattern)
        for i, line in enumerate(lines, 1):
            if not rx.search(line):
                continue
            hits.append({
                "category": category,
                "setting": name,
                "line": i,
                "text": line.strip()[:160],
                # Presence in generated output is the finding; whether it is switched on determines
                # whether that output is non-enforcing or merely capable of it.
                "enabled": bool(ENABLED_RE.search(line)) or line.strip().endswith("{}"),
            })
    return hits


def render(records: list[dict]) -> str:
    out: list[str] = []
    out.append("# Deferral and fail-open settings in generated Envoy configuration")
    out.append("")
    out.append("Generated by `prevalence/analyse_generated.py`. Do not edit by hand.")
    out.append("")
    out.append(
        "Each file below is a control plane's own golden or output fixture: the project's pinned "
        "assertion about the Envoy configuration it produces. A setting appearing here is emitted "
        "by that project, which is stronger evidence than a source reference."
    )
    out.append("")

    ok = [r for r in records if "text" in r]
    with_hits = [r for r in ok if r["hits"]]
    out.append(f"{len(ok)} generated files fetched, {len(with_hits)} containing at least one "
               f"deferral or fail-open setting.")
    out.append("")

    out.append("| Repo | File | Side | Settings found | Enabled |")
    out.append("| --- | --- | --- | --- | --- |")
    for r in ok:
        settings = sorted({h["setting"] for h in r["hits"]}) or ["-"]
        enabled = sorted({h["setting"] for h in r["hits"] if h["enabled"]}) or ["-"]
        short = r["path"].split("/")[-1]
        side = "input" if r.get("is_input") else "generated"
        out.append(f"| `{r['repo']}` | `{short}` | {side} | {', '.join(settings)} | "
                   f"{', '.join(enabled)} |")
    out.append("")
    out.append(
        "The input rows matter for attribution. Envoy Gateway's `ext-auth.yaml` input requests "
        "`failOpen: false`, `false`, and `true` across three routes, and its translator maps that "
        "faithfully (`config.FailureModeAllow = *extAuth.FailOpen`). So the `failureModeAllow: true` "
        "in the generated output is an operator's explicit choice, **not** a control-plane default. "
        "Do not claim otherwise."
    )
    out.append("")

    out.append("## Evidence")
    out.append("")
    for r in ok:
        if not r["hits"]:
            continue
        out.append(f"### `{r['repo']}` — `{r['path']}`")
        out.append("")
        out.append(f"blob `{r.get('blob_sha','?')[:12]}`")
        out.append("")
        for h in r["hits"]:
            flag = " **(enabled)**" if h["enabled"] else ""
            out.append(f"- line {h['line']} — `{h['setting']}` [{h['category']}]{flag}")
            out.append(f"  - `{h['text']}`")
        out.append("")

    failed = [r for r in records if "text" not in r]
    if failed:
        out.append("## Could not fetch")
        out.append("")
        for r in failed:
            out.append(f"- `{r['repo']}` `{r['path']}` — {r.get('error','?')}")
        out.append("")
        out.append("A path that 404s most likely moved upstream. Re-locate it before relying on any "
                   "count here, and pin the commit when citing.")
        out.append("")
    return "\n".join(out)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(repo_root / "prevalence" / "out"))
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out)
    cache = out_dir / "generated_cache"
    cache.mkdir(parents=True, exist_ok=True)

    records: list[dict] = []
    for t in TARGETS:
        rec = fetch(t["repo"], t["path"], cache, args.offline)
        rec["is_input"] = "/testdata/in/" in t["path"]
        if "text" in rec:
            rec["hits"] = analyse(rec["text"], is_input=rec["is_input"])
            n_on = sum(1 for h in rec["hits"] if h["enabled"])
            print(f"  {t['repo']:<24} {t['path'].split('/')[-1]:<46} "
                  f"{len(rec['hits'])} hits, {n_on} enabled")
        else:
            print(f"  {t['repo']:<24} {t['path'].split('/')[-1]:<46} FAILED: {rec.get('error','')[:60]}")
        records.append(rec)

    (out_dir / "generated.json").write_text(json.dumps(records, indent=2) + "\n")
    (out_dir / "generated.md").write_text(render(records))
    print(f"wrote {out_dir/'generated.json'} and {out_dir/'generated.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
