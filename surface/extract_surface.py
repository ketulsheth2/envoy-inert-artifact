#!/usr/bin/env python3
"""Enumerate Envoy's deferred-enforcement and fail-open configuration surface.

Reads Envoy's own .proto files and emits every field that either declines to enforce a
security control, permits traffic when evaluation errors, or overrides another field's
enforcement semantics.

The classifier is deliberately evidence-carrying: every record quotes the proto comment that
justified its classification, with a file and line reference, so a reviewer can audit any
finding without rerunning the tool.

Usage:
    ./extract_surface.py --api-root ../third_party/envoy/api --out out/
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from collections import Counter, defaultdict

# --- Classification rules -------------------------------------------------------------
#
# Each category pairs name patterns (matched against the field identifier) with comment
# patterns (matched against the field's doc comment, lowercased). A field is classified if
# either kind of pattern hits. Categories are checked in the order listed; a field takes the
# first category it matches, and the matching pattern is recorded as evidence.
#
# The comment patterns were derived by reading the protos for the three filters implicated in
# CVE-2023-27488, CVE-2024-23324, and CVE-2025-64527, then generalised. They are intended to
# over-collect: precision comes from the execution harness, not from this classifier.

CATEGORIES: list[tuple[str, str, list[str], list[str]]] = [
    (
        "DEFERRAL",
        "Satisfies a security control without enforcing it, expecting another component to decide.",
        [r"^allow_missing$", r"^allow_missing_or_failed$"],
        [
            r"always satisfied even if",
            r"another filter will make decision",
            r"only verify\b.*\bpass",
            r"requirement is satisfied if .* is missing",
            r"pass the verified .* to another filter",
        ],
    ),
    (
        "FAIL_OPEN",
        "Permits traffic when the machinery evaluating the control errors.",
        [r"^failure_mode_allow$", r"^failure_mode_allow_header_add$"],
        [
            r"accept\b[^.]*even if\b[^.]*(has failed|failed)",
            r"allow(ed)?\b[^.]*if\b[^.]*(communication|service)\b[^.]*fail",
            r"fail(s)? open",
            r"request(s)? (will be |are )?allowed\b[^.]*error",
            r"on error[^.]*allow",
        ],
    ),
    (
        "PRECEDENCE",
        "Nullifies another field's enforcement semantics within the same scope. "
        "This is the interaction class ConfigX describes, but load-bearing for a security decision.",
        [],
        [
            r"precedence over",
            r"takes precedence",
            r"will (be )?override",
            r"has no effect",
            r"will be ignored",
            r"is ignored\b",
            r"overrides the",
        ],
    ),
    (
        "SCOPE_OVERRIDE",
        "Replaces a filter-level control at a narrower scope, so the control can be absent on a "
        "subset of routes while the filter-level configuration still shows it enabled.",
        [],
        [],  # Assigned by reclassification, not by pattern. See reclassify_scope().
    ),
    (
        "BYPASS",
        "Disables or narrows a check that would otherwise apply.",
        [],
        [
            r"bypass(es|ed)?\b",
            r"skip(s|ped)? .*(check|validation|verification)",
            r"disable(s|d)? .*(check|validation|verification)",
            r"without (any )?validation",
            r"no longer (be )?(checked|validated|verified)",
        ],
    ),
]

# Path fragments marking a proto as carrying security controls. Used to separate
# security-relevant findings from merely operational ones (compression, tracing, stats).
SECURITY_PATHS = (
    "ext_authz",
    "ext_proc",
    "jwt_authn",
    "rbac",
    "ratelimit",
    "rate_limit",
    "local_ratelimit",
    "rate_limit_quota",
    "oauth2",
    "basic_auth",
    "api_key_auth",
    "csrf",
    "cors",
    "transport_sockets/tls",
    "tls_inspector",
    "proxy_protocol",
    "credential_injector",
    "set_metadata",
    "header_mutation",
)

# Booleans have an obvious strict/lax pair; other types need a human or the witness
# synthesiser to supply one. Recorded so the harness knows which fields it can drive
# automatically.
BOOL_TYPES = {"bool"}

# A PRECEDENCE hit is really a narrower-scope override, not a nullification, when it lives in a
# per-route message or when its prose talks about replacing filter-level configuration. Those are
# intended semantics; they matter to us only because a control can go missing on a route subset.
SCOPE_MESSAGE_RE = re.compile(r"(PerRoute|PerHost|PerFilter|Override(s)?|RouteConfig)$")
SCOPE_EVIDENCE_RE = re.compile(
    r"filter[- ]level|route[- ]level|per[- ]route|this configuration will be used|"
    r"host level configuration|virtual host",
    re.IGNORECASE,
)

FIELD_RE = re.compile(
    r"^\s*(?:(repeated|optional)\s+)?"          # label
    r"([A-Za-z_][A-Za-z0-9_.]*)\s+"             # type
    r"([a-z_][a-z0-9_]*)\s*=\s*(\d+)\s*"        # name = number
    r"(\[[^;]*\])?\s*;",                        # options
)
COMMENT_RE = re.compile(r"^\s*//\s?(.*)$")
# Envoy doc directives that are not prose: [#next-free-field: 7], [#comment: ...], etc.
DIRECTIVE_RE = re.compile(r"^\s*\[#[a-z-]+:")


@dataclasses.dataclass
class Finding:
    category: str
    proto: str
    line: int
    message: str
    field: str
    field_type: str
    field_number: int
    api_version: str
    security_relevant: bool
    auto_drivable: bool
    strict_value: str | None
    lax_value: str | None
    matched_on: str
    pattern: str
    evidence: str

    def key(self) -> str:
        return f"{self.proto}::{self.message}.{self.field}"


def api_version(path: str) -> str:
    for v in ("v3", "v4alpha", "v2alpha", "v2", "v1"):
        if f"/{v}/" in path:
            return v
    return "unknown"


def enclosing_message(lines: list[str], idx: int) -> str:
    """Walk backwards to the nearest `message X {` at lower brace depth."""
    depth = 0
    for i in range(idx, -1, -1):
        line = lines[i]
        depth += line.count("}") - line.count("{")
        if depth < 0:
            m = re.search(r"\b(?:message|oneof)\s+([A-Za-z_][A-Za-z0-9_]*)", line)
            if m:
                return m.group(1)
            depth = 0
    return "?"


def doc_comment(lines: list[str], idx: int) -> str:
    """Contiguous // comment block immediately above line idx, oldest first."""
    out: list[str] = []
    i = idx - 1
    while i >= 0:
        m = COMMENT_RE.match(lines[i])
        if not m:
            break
        text = m.group(1)
        if not DIRECTIVE_RE.match(text):
            out.append(text)
        i -= 1
    return " ".join(reversed(out)).strip()


def classify(field: str, comment: str) -> tuple[str, str, str, str] | None:
    """Return (category, matched_on, pattern, evidence) or None."""
    low = comment.lower()
    for category, _desc, name_pats, comment_pats in CATEGORIES:
        for pat in name_pats:
            if re.search(pat, field):
                return category, "name", pat, comment or "(no doc comment)"
        for pat in comment_pats:
            m = re.search(pat, low)
            if m:
                start = max(0, m.start() - 60)
                end = min(len(comment), m.end() + 90)
                return category, "comment", pat, comment[start:end].strip()
    return None


def scan(proto: pathlib.Path, api_root: pathlib.Path) -> list[Finding]:
    rel = str(proto.relative_to(api_root))
    try:
        lines = proto.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        return []

    findings: list[Finding] = []
    for idx, line in enumerate(lines):
        fm = FIELD_RE.match(line)
        if not fm:
            continue
        _label, ftype, fname, fnum, _opts = fm.groups()
        comment = doc_comment(lines, idx)
        verdict = classify(fname, comment)
        if verdict is None:
            continue
        category, matched_on, pattern, evidence = verdict
        message = enclosing_message(lines, idx)
        if category == "PRECEDENCE" and (
            SCOPE_MESSAGE_RE.search(message) or SCOPE_EVIDENCE_RE.search(evidence)
        ):
            category = "SCOPE_OVERRIDE"

        is_bool = ftype in BOOL_TYPES
        # For a fail-open or deferral boolean, "strict" is the setting that enforces.
        strict, lax = (None, None)
        if is_bool:
            strict, lax = ("false", "true") if category in ("FAIL_OPEN", "BYPASS") else ("false", "true")
        elif ftype.endswith("Empty"):
            # A oneof member of type Empty is a deferral selector: present means defer.
            strict, lax = ("absent", "present")

        findings.append(
            Finding(
                category=category,
                proto=rel,
                line=idx + 1,
                message=message,
                field=fname,
                field_type=ftype,
                field_number=int(fnum),
                api_version=api_version("/" + rel),
                security_relevant=any(p in rel for p in SECURITY_PATHS),
                auto_drivable=is_bool or ftype.endswith("Empty"),
                strict_value=strict,
                lax_value=lax,
                matched_on=matched_on,
                pattern=pattern,
                evidence=evidence,
            )
        )
    return findings


def render_census(findings: list[Finding], pin: str) -> str:
    live = [f for f in findings if f.api_version == "v3"]
    sec = [f for f in live if f.security_relevant]

    out: list[str] = []
    out.append("# Enforcement surface census")
    out.append("")
    out.append(f"Generated by `surface/extract_surface.py` against upstream Envoy **{pin}**.")
    out.append("Do not edit by hand; regenerate with `make surface`.")
    out.append("")
    out.append(
        f"{len(findings)} classified fields across all API versions; {len(live)} in v3; "
        f"{len(sec)} of those in security-control protos."
    )
    out.append("")

    out.append("## By category, v3 only")
    out.append("")
    out.append("| Category | All v3 | Security protos | Auto-drivable |")
    out.append("| --- | --- | --- | --- |")
    for category, _desc, _n, _c in CATEGORIES:
        rows = [f for f in live if f.category == category]
        srows = [f for f in rows if f.security_relevant]
        arows = [f for f in srows if f.auto_drivable]
        out.append(f"| {category} | {len(rows)} | {len(srows)} | {len(arows)} |")
    out.append("")

    for category, desc, _n, _c in CATEGORIES:
        rows = sorted(
            (f for f in live if f.category == category and f.security_relevant),
            key=lambda f: (f.proto, f.line),
        )
        if not rows:
            continue
        out.append(f"## {category}")
        out.append("")
        out.append(desc)
        out.append("")
        for f in rows:
            drive = ""
            if f.auto_drivable:
                drive = f" — strict `{f.strict_value}` vs lax `{f.lax_value}`"
            out.append(f"- **`{f.message}.{f.field}`** (`{f.field_type}`){drive}")
            out.append(f"  - `{f.proto}:{f.line}`")
            out.append(f"  - matched on {f.matched_on} via `{f.pattern}`")
            out.append(f"  - > {f.evidence}")
        out.append("")

    by_proto: dict[str, int] = Counter(f.proto for f in sec)
    out.append("## Security protos ranked by finding count")
    out.append("")
    for proto, n in sorted(by_proto.items(), key=lambda kv: (-kv[1], kv[0])):
        out.append(f"- {n} — `{proto}`")
    out.append("")
    return "\n".join(out)


def read_pin(repo_root: pathlib.Path) -> str:
    pin = repo_root / "ENVOY_PIN"
    if not pin.exists():
        return "unknown"
    for line in pin.read_text().splitlines():
        if line.startswith("ENVOY_TAG="):
            return line.split("=", 1)[1].strip()
    return "unknown"


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--api-root", default=str(repo_root / "third_party" / "envoy" / "api"))
    ap.add_argument("--out", default=str(repo_root / "surface" / "out"))
    args = ap.parse_args()

    api_root = pathlib.Path(args.api_root).resolve()
    if not api_root.is_dir():
        print(f"api root not found: {api_root}", file=sys.stderr)
        print("Run: make envoy   (clones the pin from ENVOY_PIN)", file=sys.stderr)
        return 2

    protos = sorted(api_root.rglob("*.proto"))
    findings: list[Finding] = []
    for p in protos:
        findings.extend(scan(p, api_root))

    # Deduplicate: the same field can appear in both a v2 and v3 proto.
    seen: dict[str, Finding] = {}
    for f in findings:
        seen.setdefault(f.key(), f)
    findings = sorted(seen.values(), key=lambda f: (f.category, f.proto, f.line))

    pin = read_pin(repo_root)
    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "envoy_pin": pin,
        "api_root": str(api_root),
        "protos_scanned": len(protos),
        "findings": [dataclasses.asdict(f) for f in findings],
    }
    (out_dir / "surface.json").write_text(json.dumps(payload, indent=2) + "\n")
    (out_dir / "census.md").write_text(render_census(findings, pin))

    by_cat: dict[str, int] = Counter(f.category for f in findings)
    live_sec = [f for f in findings if f.api_version == "v3" and f.security_relevant]
    print(f"scanned {len(protos)} protos from {pin}")
    for cat in sorted(by_cat):
        print(f"  {cat:<11} {by_cat[cat]}")
    print(f"  {'v3+security':<11} {len(live_sec)}")
    print(f"wrote {out_dir/'surface.json'} and {out_dir/'census.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
