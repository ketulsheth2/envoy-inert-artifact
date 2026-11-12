#!/usr/bin/env python3
"""Decide, per route, whether a deferred security decision is discharged by a later filter.

This is the admission-time check the paper proposes, implemented against real control-plane output.
It supersedes the textual pass in `generated/scan_generated.py`, whose own threats-to-validity
section records why grepping cannot answer this: it matched a discharger by name, so an RBAC filter
scoped to another route, or one whose policy never reads the deferring filter's metadata, both
counted as discharged.

The question decomposes into four conditions on a deferring filter D and a later filter E:

  1. CHANNEL     E reads the dynamic-metadata namespace D writes.
  2. CAPABILITY  E can terminate a request with a denial.
  3. SCOPE       E is active on the same routes as D.
  4. COVERAGE    E denies every request D deferred on.

1-3 are checked. 4 is undecidable in general -- it asks whether a predicate over claims rejects
every unauthenticated request -- and is deliberately not attempted. A verdict of `discharged`
therefore means "something is configured to decide", never "the decision is correct".

**The unit of analysis is the route, not the listener.** Envoy Gateway selects which JWT requirement
applies through a per-route `requirementName` into the listener's `requirement_map`, and puts RBAC
policy in the route's `typed_per_filter_config` while leaving an empty RBAC filter on the listener.
So a listener-level check would both over-report (counting a requirement_map entry no route selects)
and under-report (missing a discharger that exists only per route). This repository has already made
the analogous mistake once, when a per-file scan was used to answer a per-chain question, so the
route join is done properly here rather than approximated.

Two traps that a name-matching check falls into, both real and both handled:

  * RBAC with `action: LOG` reads the metadata, evaluates the policy, records the outcome, and
    permits the request. It is a discharger by name and by namespace, and it discharges nothing.
  * `ext_authz` can only act on the metadata if `metadata_context_namespaces` carries the
    namespace; otherwise the metadata never reaches the authorization service.

Bias is deliberately toward reporting *undischarged*: a candidate has to demonstrate both halves.
The old scan biased the other way, so the two bracket the truth.

Serialisations differ. Envoy Gateway emits protojson camelCase YAML, Consul emits JSON goldens, and
Envoy's own /config_dump uses snake_case. Keys are normalised once rather than matched twice.

Usage:
    ./check_delegation.py --root ../.generated --out out/
    ./check_delegation.py --selftest      # synthetic chains covering every verdict
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterator

HCM = "envoy.filters.network.http_connection_manager"
JWT_AUTHN = "envoy.filters.http.jwt_authn"
BASIC_AUTH = "envoy.filters.http.basic_auth"
RBAC = "envoy.filters.http.rbac"
EXT_AUTHZ = "envoy.filters.http.ext_authz"

# Filters that can end a request but whose decision logic is not inspectable, so discharge may be
# asserted by an operator and never inferred here.
OPAQUE = ("envoy.filters.http.lua", "envoy.filters.http.wasm", "envoy.filters.http.golang")

DEFERRAL_FIELDS = ("allow_missing_or_failed", "allow_missing")

# Parsing every fixture costs a subprocess per YAML file, so skip files that cannot contain a chain,
# a route table, or a discharger. Counted and reported, because a silent filter is how measurements
# go wrong.
OF_INTEREST = re.compile(
    r"allow_?[Mm]issing|http\.jwt_authn|http\.basic_auth|http\.rbac|http\.ext_authz"
    r"|virtual_?[Hh]osts|http_?[Ff]ilters|failure_?[Mm]ode", re.MULTILINE)

CAMEL = re.compile(r"(?<!^)(?=[A-Z])")


def snake(name: str) -> str:
    return CAMEL.sub("_", name).lower()


def norm(obj: Any) -> Any:
    """Normalise protojson camelCase keys to snake_case, recursively. Values are untouched, so type
    URLs and filter names survive. `@type` is preserved verbatim."""
    if isinstance(obj, dict):
        return {(k if k.startswith("@") else snake(k)): norm(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [norm(v) for v in obj]
    return obj


def load(path: pathlib.Path) -> Any:
    """Parse JSON directly; hand YAML to PyYAML if installed, else to the system Ruby, whose psych
    is in its standard library. The fallback exists because installing Python packages through a
    TLS-intercepting proxy is unreliable here, and shelling out is more honest than vendoring a
    partial YAML implementation."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix in (".json", ".golden"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    try:
        import yaml  # type: ignore
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
        return docs[0] if len(docs) == 1 else docs
    except ImportError:
        pass
    proc = subprocess.run(
        ["ruby", "-ryaml", "-rjson", "-e",
         "d=YAML.load_stream(STDIN.read).compact; puts((d.size==1 ? d[0] : d).to_json)"],
        input=text, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError(f"cannot parse {path.name}: {proc.stderr.strip()[:200]}")
    return json.loads(proc.stdout)


# --------------------------------------------------------------------------- model

@dataclass
class Obligation:
    filter_name: str
    field: str
    namespace: str
    writes_metadata: bool


@dataclass
class Candidate:
    filter_name: str
    origin: str          # listener | route
    tier: str            # verifiable | conditional | opaque
    reads_namespace: bool
    can_deny: bool
    why: str

    @property
    def passes(self) -> bool:
        return self.reads_namespace and self.can_deny


@dataclass
class RouteVerdict:
    route: str
    obligation: Obligation | None
    candidates: list[Candidate]
    verdict: str
    notes: list[str] = field(default_factory=list)
    check_ns: int = 0


@dataclass
class Chain:
    source: str
    listener: str
    route_config: str | None
    filters: list[dict]
    scope: str                                   # whole-chain | single-filter
    routes: list[RouteVerdict] = field(default_factory=list)
    verdict: str = "no_obligation"
    notes: list[str] = field(default_factory=list)
    # A chain that pairs jwt_authn with a filter able to enforce on its metadata, but configures no
    # deferral. Counted because it answers the question the paper leaves open: can the translator
    # emit the discharging pair at all, or does it lack the capability?
    pairing_without_deferral: bool = False


def filter_name(f: dict) -> str:
    n = f.get("name") or ""
    if n.startswith("envoy.filters."):
        return n
    url = (f.get("typed_config") or {}).get("@type", "")
    m = re.search(r"envoy\.extensions\.filters\.(http|network)\.([a-z_0-9]+)\.", url)
    return f"envoy.filters.{m.group(1)}.{m.group(2)}" if m else n


def find_str(obj: Any, key: str) -> list[str]:
    """Every string value stored under `key`, at any depth."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key and isinstance(v, str):
                out.append(v)
            else:
                out.extend(find_str(v, key))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(find_str(v, key))
    return out


def has_key(obj: Any, key: str) -> bool:
    if isinstance(obj, dict):
        return key in obj or any(has_key(v, key) for v in obj.values())
    if isinstance(obj, list):
        return any(has_key(v, key) for v in obj)
    return False


# --------------------------------------------------------------------------- extraction

def chains_from(cfg: Any, source: str) -> list[Chain]:
    """Recover HTTP filter chains from a listener list, a listener, a bare HCM, or a bare filter.

    The last of these is Consul's per-filter golden format. Absence of a discharger there is an
    artifact of the format, so it is marked single-filter and excluded from any undischarged count.
    """
    out: list[Chain] = []

    def from_listener(l: dict) -> None:
        fcs = list(l.get("filter_chains") or [])
        if l.get("default_filter_chain"):
            fcs.append(l["default_filter_chain"])
        for fc in fcs:
            for nf in fc.get("filters") or []:
                if filter_name(nf) != HCM:
                    continue
                tc = nf.get("typed_config") or {}
                hf = tc.get("http_filters") or []
                if not hf:
                    continue
                out.append(Chain(
                    source=source,
                    listener=fc.get("name") or l.get("name") or "?",
                    route_config=((tc.get("rds") or {}).get("route_config_name")
                                  or (tc.get("route_config") or {}).get("name")),
                    filters=hf,
                    scope="whole-chain" if len(hf) > 1 else "single-filter"))

    def dispatch(o: Any) -> None:
        if isinstance(o, list):
            for x in o:
                dispatch(x)
        elif isinstance(o, dict):
            if "filter_chains" in o or "default_filter_chain" in o:
                from_listener(o)
            elif "HttpConnectionManager" in (o.get("typed_config") or {}).get("@type", ""):
                hf = (o["typed_config"].get("http_filters") or [])
                if hf:
                    out.append(Chain(source, o.get("name") or "?", None, hf,
                                     "whole-chain" if len(hf) > 1 else "single-filter"))
            elif "http_filters" in o:
                hf = o["http_filters"] or []
                out.append(Chain(source, o.get("stat_prefix") or "?", None, hf,
                                 "whole-chain" if len(hf) > 1 else "single-filter"))
            elif filter_name(o).startswith("envoy.filters.http."):
                out.append(Chain(source, "(fragment)", None, [o], "single-filter"))

    dispatch(cfg)
    return out


def route_tables(cfg: Any) -> Iterator[dict]:
    if isinstance(cfg, list):
        for x in cfg:
            yield from route_tables(x)
    elif isinstance(cfg, dict):
        if cfg.get("virtual_hosts") and cfg.get("name"):
            yield cfg
        else:
            for v in cfg.values():
                yield from route_tables(v)


def routes_of(route_cfg: dict) -> Iterator[tuple[str, dict]]:
    for vh in route_cfg.get("virtual_hosts") or []:
        for r in vh.get("routes") or []:
            yield f"{vh.get('name','?')}/{r.get('name','?')}", r


# --------------------------------------------------------------------------- conditions

def jwt_requirement_defers(req: Any) -> str | None:
    for fld in DEFERRAL_FIELDS:
        if has_key(req, fld):
            return fld
    return None


def obligation_for_route(f: dict, route: dict | None) -> Obligation | None:
    """The deferral in effect on one route, resolving the per-route requirement indirection.

    `jwt_authn` has no `emit_dynamic_metadata`; it writes through `payload_in_metadata` on each
    provider. Testing the wrong field is what made an earlier analysis report "no metadata anywhere"
    for configurations that all set it.
    """
    name = filter_name(f)
    tc = f.get("typed_config") or {}
    per = ((route or {}).get("typed_per_filter_config") or {}).get(name)

    if name == JWT_AUTHN:
        if isinstance(per, dict) and per.get("disabled") is True:
            return None
        writes = bool(find_str(tc.get("providers") or {}, "payload_in_metadata"))
        req_name = (per or {}).get("requirement_name") if isinstance(per, dict) else None
        if req_name:
            req = (tc.get("requirement_map") or {}).get(req_name)
            if req is None:
                return None
            fld = jwt_requirement_defers(req)
        elif isinstance(per, dict) and per.get("requirement_map"):
            fld = jwt_requirement_defers(per["requirement_map"])
        else:
            # No per-route selection: the listener-level rules or requirement_map apply.
            fld = jwt_requirement_defers(tc.get("rules") or tc.get("requirement_map") or {})
        return Obligation(name, fld, JWT_AUTHN, writes) if fld else None

    if name == BASIC_AUTH and tc.get("allow_missing") is True:
        return Obligation(name, "allow_missing", BASIC_AUTH, bool(tc.get("emit_dynamic_metadata")))
    return None


def rbac_can_deny(rbac: dict) -> tuple[bool, str]:
    """Whether an RBAC configuration can reject, across both APIs it may be written in.

    Legacy: `rules.action` is ALLOW (deny anything unmatched), DENY, or LOG. LOG evaluates the
    policy and permits regardless, so it is a discharger by name only.
    Matcher API: actions are per match, under `on_match`/`on_no_match`, and an explicit DENY is
    required before we credit it. That is the conservative reading and biases toward undischarged.
    """
    if "rules" in rbac or "action" in rbac:
        rules = rbac.get("rules") or rbac
        action = str(rules.get("action") or "ALLOW").upper()
        if action == "LOG":
            return False, "action LOG evaluates the policy and permits regardless"
        return True, f"action {action}"
    actions = {a.upper() for a in find_str(rbac, "action")}
    if "DENY" in actions:
        return True, "matcher API with an explicit DENY action"
    if actions:
        return False, f"matcher API actions {sorted(actions)} include no DENY"
    return False, "no action found"


def classify(f: dict, origin: str, namespace: str, route: dict | None) -> Candidate | None:
    """Classify one candidate discharger, merging any per-route override over the listener config."""
    name = filter_name(f)
    tc = dict(f.get("typed_config") or {})
    per = ((route or {}).get("typed_per_filter_config") or {}).get(name)
    if isinstance(per, dict):
        if per.get("disabled") is True:
            return Candidate(name, "route", "verifiable", False, False, "disabled on this route")
        # RBACPerRoute wraps the policy in `rbac`; an empty one switches the filter off for the route.
        if "RBACPerRoute" in per.get("@type", ""):
            if not per.get("rbac"):
                return Candidate(name, "route", "verifiable", False, False,
                                 "empty RBACPerRoute switches the filter off for this route")
            tc = {"rules_or_matcher": True, **per["rbac"]}
        else:
            tc = {**tc, **per}

    if name == RBAC:
        body = tc.get("rules") if "rules" in tc else tc
        if not body or (isinstance(body, dict) and not any(
                k in body for k in ("rules", "matcher", "policies", "action", "rules_or_matcher"))):
            return Candidate(name, origin, "verifiable", False, False,
                             "no policy at this scope, so nothing is evaluated here")
        can_deny, why = rbac_can_deny(tc if "rules" not in tc else tc)
        reads = namespace in find_str(tc, "filter")
        if not reads:
            why += "; policy does not reference the namespace"
        return Candidate(name, origin, "verifiable", reads, can_deny, why)

    if name == EXT_AUTHZ:
        ns = tc.get("metadata_context_namespaces") or []
        reads = namespace in ns
        return Candidate(name, origin, "conditional", reads, True,
                         "forwards the namespace to the authorization service" if reads
                         else "metadata_context_namespaces does not carry the namespace")

    if name in OPAQUE:
        return Candidate(name, origin, "opaque", False, True,
                         "can end a request; decision logic not inspectable")
    return None


def check_route(chain: Chain, route_name: str, route: dict | None) -> RouteVerdict:
    """Apply conditions 1-3 for one route. Timed: this is the cost an admission check would pay."""
    t0 = time.perf_counter_ns()
    ob: Obligation | None = None
    later: list[dict] = []
    for i, f in enumerate(chain.filters):
        ob = obligation_for_route(f, route)
        if ob:
            later = chain.filters[i + 1:]
            break

    rv = RouteVerdict(route=route_name, obligation=ob, candidates=[], verdict="no_obligation")
    if ob is None:
        rv.check_ns = time.perf_counter_ns() - t0
        return rv

    if chain.scope == "single-filter":
        rv.verdict = "indeterminate_fragment"
        rv.notes.append("single-filter fixture; absence of a discharger is vacuous")
        rv.check_ns = time.perf_counter_ns() - t0
        return rv

    for f in later:
        c = classify(f, "listener", ob.namespace, route)
        if c:
            rv.candidates.append(c)
    # A discharger can exist only per route, with no listener-level filter of that name at all.
    seen = {c.filter_name for c in rv.candidates}
    for name, per in ((route or {}).get("typed_per_filter_config") or {}).items():
        if name in seen or name == ob.filter_name:
            continue
        c = classify({"name": name, "typed_config": {}}, "route", ob.namespace, route)
        if c:
            rv.candidates.append(c)

    if not ob.writes_metadata:
        rv.notes.append("the deferring filter writes no metadata, so nothing could discharge it")

    passing = [c for c in rv.candidates if c.passes]
    opaque = [c for c in rv.candidates if c.tier == "opaque"]
    if passing:
        rv.verdict = "discharged"
        rv.notes.append("; ".join(f"{c.filter_name} ({c.origin}): {c.why}" for c in passing))
    elif opaque:
        rv.verdict = "unverifiable"
        rv.notes.append("only opaque candidates; discharge must be asserted, not inferred")
    else:
        rv.verdict = "undischarged"
        if not rv.candidates:
            rv.notes.append("no filter after the deferring one can deny")
        for c in rv.candidates:
            rv.notes.append(f"{c.filter_name} ({c.origin}) rejected: {c.why}")
    rv.check_ns = time.perf_counter_ns() - t0
    return rv


WORST = ["discharged", "unverifiable", "partially_discharged", "undischarged",
         "indeterminate_fragment"]


def pairs_without_deferral(chain: Chain, rc: dict) -> bool:
    """Whether this chain would have passed the check, had it configured a deferral.

    The interesting question about a control plane is not only whether it emits undischarged
    deferrals, but whether it can emit the pairing at all. A chain containing `jwt_authn` and a
    filter that reads its metadata and can deny demonstrates the capability; the gap is then that
    nothing ties the two features together.
    """
    names = [filter_name(f) for f in chain.filters]
    if JWT_AUTHN not in names:
        return False
    later = chain.filters[names.index(JWT_AUTHN) + 1:]
    for _, route in routes_of(rc):
        cands = [classify(f, "listener", JWT_AUTHN, route) for f in later]
        per = (route.get("typed_per_filter_config") or {})
        seen = {filter_name(f) for f in later}
        cands += [classify({"name": n, "typed_config": {}}, "route", JWT_AUTHN, route)
                  for n in per if n not in seen and n != JWT_AUTHN]
        if any(c and c.passes for c in cands):
            return True
    return False


def fixture_case(source: str) -> str:
    """The test case a fixture belongs to: its directory plus the filename up to the first dot.

    Route configurations must be joined within a case. Envoy Gateway names dozens of unrelated
    fixtures' route tables `first-listener`, so a global index keyed on the route config name alone
    silently joins a listener against another test's routes -- and the wrong routes produce a
    confident wrong verdict. Found by noticing a two-route fixture reporting one route.
    """
    p = pathlib.PurePosixPath(source)
    return str(p.parent / p.name.split(".", 1)[0])


def check(chain: Chain, route_cfgs: dict[tuple[str, str], Any]) -> None:
    rc = route_cfgs.get((fixture_case(chain.source), chain.route_config or ""))
    if rc is None:
        rv = check_route(chain, "(no route configuration)", None)
        chain.routes = [rv] if rv.verdict != "no_obligation" else []
        chain.verdict = rv.verdict
        if rv.verdict not in ("no_obligation", "indeterminate_fragment"):
            chain.notes.append(
                "condition 3 not evaluated: no route table for this fixture case"
                + (f" ({chain.route_config})" if chain.route_config else ""))
        return

    for name, route in routes_of(rc):
        rv = check_route(chain, name, route)
        if rv.verdict != "no_obligation":
            chain.routes.append(rv)
    if not chain.routes:
        chain.verdict = "no_obligation"
        chain.pairing_without_deferral = pairs_without_deferral(chain, rc)
        return
    verdicts = {r.verdict for r in chain.routes}
    if len(verdicts) > 1 and "discharged" in verdicts:
        chain.verdict = "partially_discharged"
        chain.notes.append(
            f"{sum(1 for r in chain.routes if r.verdict == 'discharged')} of {len(chain.routes)} "
            "deferring routes are discharged")
    else:
        chain.verdict = sorted(verdicts, key=lambda v: WORST.index(v))[-1]


# --------------------------------------------------------------------------- reporting

def render(chains: list[Chain], parse_ns: int, files: int, parsed: int,
           commits: dict[str, str], unparseable: list[tuple[str, str]] | None = None) -> str:
    o: list[str] = []
    o.append("# Is a deferred decision discharged? A route-level check")
    o.append("")
    o.append("Generated by `delegation/check_delegation.py`. Do not edit by hand.")
    o.append("")
    for name, sha in sorted(commits.items()):
        o.append(f"- `{name}` at `{sha}`")
    o.append("")

    withob = [c for c in chains if c.verdict != "no_obligation"]
    whole = [c for c in withob if c.scope == "whole-chain"]
    rvs = [r for c in withob for r in c.routes]
    counts: dict[str, int] = {}
    for c in withob:
        counts[c.verdict] = counts.get(c.verdict, 0) + 1

    o.append(f"{files} files in the corpora, {parsed} parsed after filtering, "
             f"{len(chains)} HTTP filter chains recovered. {len(withob)} chains carry a deferred "
             f"decision, {len(whole)} of them as whole chains, covering {len(rvs)} routes.")
    o.append("")
    o.append("| Chain verdict | Chains |")
    o.append("| --- | --- |")
    for k in WORST:
        if counts.get(k):
            o.append(f"| {k} | {counts[k]} |")
    o.append("")

    pairing = [c for c in chains if c.pairing_without_deferral]
    if pairing:
        o.append(f"A further **{len(pairing)} chains pair `jwt_authn` with a filter that reads its "
                 "metadata and can deny, while configuring no deferral.** The translator is "
                 "therefore capable of emitting the discharging pair; what is missing is anything "
                 "that ties the pair to the deferral. In this corpus the two features are disjoint: "
                 "every chain that defers lacks a discharger, and every chain with a discharger "
                 "does not defer.")
        o.append("")
        for c in pairing:
            names = " -> ".join(filter_name(f).rsplit(".", 1)[-1] for f in c.filters)
            o.append(f"- `{pathlib.Path(c.source).name}` / {c.listener} --- {names}")
        o.append("")

    o.append("## Per chain")
    o.append("")
    o.append("| Source | Listener | Deferral | Chain | Routes | Verdict |")
    o.append("| ---------------------------- | ------------ | ------------------- | -------------------- | ------ | ------------ |")
    for c in sorted(withob, key=lambda x: (WORST.index(x.verdict), x.source)):
        flds = ", ".join(sorted({r.obligation.field for r in c.routes if r.obligation}))
        names = " -> ".join(filter_name(f).rsplit(".", 1)[-1] for f in c.filters)
        o.append(f"| `{pathlib.Path(c.source).name}` | {c.listener[:44]} | `{flds}` | {names} | "
                 f"{len(c.routes)} | **{c.verdict}** |")
    o.append("")

    detail = [c for c in withob if c.scope == "whole-chain"]
    if detail:
        o.append("## Why, per route")
        o.append("")
        for c in detail:
            o.append(f"**`{pathlib.Path(c.source).name}` / {c.listener}** --- {c.verdict}")
            for n in c.notes:
                o.append(f"  - {n}")
            for r in c.routes:
                o.append(f"  - `{r.route}` --- {r.verdict}"
                         + (f": {r.notes[0]}" if r.notes else ""))
            o.append("")

    times = [r.check_ns for c in chains for r in c.routes if r.check_ns]
    if times:
        o.append("## Cost")
        o.append("")
        o.append("The check walks the filters after the deferring one and consults that route's "
                 "overrides, so its cost is linear in chain length and chains are short. Parsing is "
                 "reported separately because an admission controller receives typed objects rather "
                 "than YAML, and attributing deserialisation to the check would overstate it. The "
                 "parse figure here is dominated by one subprocess per YAML file, which is an "
                 "artifact of this environment rather than of the method.")
        o.append("")
        o.append("| Measure | Value |")
        o.append("| --- | --- |")
        o.append(f"| Routes checked | {len(times)} |")
        o.append(f"| Median per route | {statistics.median(times)/1000:.1f} \u00b5s |")
        o.append(f"| Mean per route | {statistics.fmean(times)/1000:.1f} \u00b5s |")
        _st = sorted(times)
        def _pct(p: float) -> float:
            if len(_st) == 1:
                return float(_st[0])
            k = (len(_st) - 1) * p
            lo, hi = int(k), min(int(k) + 1, len(_st) - 1)
            return _st[lo] + (_st[hi] - _st[lo]) * (k - lo)
        # Percentiles are withheld below 20 routes: with n this small a "p95" is an
        # interpolation between the two slowest samples and reports nothing the max does
        # not already report, more honestly.
        if len(times) >= 20:
            o.append(f"| p95 per route | {_pct(0.95)/1000:.1f} \u00b5s |")
            o.append(f"| p99 per route | {_pct(0.99)/1000:.1f} \u00b5s |")
        o.append(f"| Slowest route | {max(times)/1000:.1f} \u00b5s |")
        o.append(f"| All routes, total | {sum(times)/1e6:.3f} ms |")
        o.append(f"| Parsing, {parsed} files | {parse_ns/1e6:.0f} ms |")
        o.append("")

    o.append("## What this does not establish")
    o.append("")
    o.append("- **Condition 4 is not attempted.** A `discharged` verdict means a later filter reads "
             "the namespace and can deny, not that its policy denies every request the deferring "
             "filter admitted. That is predicate implication and undecidable in general.")
    o.append("- **Bias is toward `undischarged`.** A candidate must demonstrate both halves, so an "
             "RBAC matcher with no explicit DENY is not credited. The textual scan in `generated/` "
             "biases the other way, so the two bracket the truth.")
    o.append("- **Fixtures are not deployments.** These are the projects' own translator outputs "
             "under test.")
    for path, err in (unparseable or []):
        o.append(f"- **Unparseable, so not checked:** `{path}` --- {err}")
    o.append("")
    return "\n".join(o)


# --------------------------------------------------------------------------- selftest

def selftest() -> int:
    """Synthetic chains for every verdict, because the corpus does not contain them all.

    The corpus has no chain that both defers and pairs a discharger, so without this the positive
    path and the LOG, wrong-namespace, per-route-disabled and opaque paths would all be unexercised
    code backing a published claim.
    """
    def jwt(defers: bool = True, writes: bool = True) -> dict:
        req = {"requires_any": {"requirements": [{"provider_name": "p"}]
                                + ([{"allow_missing_or_failed": {}}] if defers else [])}}
        prov: dict = {"p": {"issuer": "x"}}
        if writes:
            prov["p"]["payload_in_metadata"] = "claims"
        return {"name": JWT_AUTHN, "typed_config": {"providers": prov, "requirement_map": {"r": req}}}

    def rbac(action: str = "ALLOW", ns: str | None = JWT_AUTHN) -> dict:
        principal = {"metadata": {"filter": ns, "path": [{"key": "claims"}]}} if ns else {"any": True}
        return {"name": RBAC, "typed_config": {"rules": {
            "action": action, "policies": {"p": {"principals": [principal],
                                                 "permissions": [{"any": True}]}}}}}

    router = {"name": "envoy.filters.http.router", "typed_config": {}}
    cases: list[tuple[str, Chain, dict | None, str]] = [
        ("RBAC ALLOW reading the namespace",
         Chain("t", "l", "rc", [jwt(), rbac(), router], "whole-chain"), None, "discharged"),
        ("RBAC LOG cannot deny",
         Chain("t", "l", "rc", [jwt(), rbac("LOG"), router], "whole-chain"), None, "undischarged"),
        ("RBAC not referencing the namespace",
         Chain("t", "l", "rc", [jwt(), rbac("ALLOW", None), router], "whole-chain"), None,
         "undischarged"),
        ("nothing after the deferral",
         Chain("t", "l", "rc", [jwt(), router], "whole-chain"), None, "undischarged"),
        ("no deferral configured",
         Chain("t", "l", "rc", [jwt(defers=False), router], "whole-chain"), None, "no_obligation"),
        ("deferring filter writes no metadata",
         Chain("t", "l", "rc", [jwt(writes=False), rbac(), router], "whole-chain"), None,
         "discharged"),
        ("ext_authz forwarding the namespace",
         Chain("t", "l", "rc", [jwt(), {"name": EXT_AUTHZ, "typed_config": {
             "metadata_context_namespaces": [JWT_AUTHN]}}, router], "whole-chain"), None,
         "discharged"),
        ("ext_authz not forwarding it",
         Chain("t", "l", "rc", [jwt(), {"name": EXT_AUTHZ, "typed_config": {}}, router],
               "whole-chain"), None, "undischarged"),
        ("lua is opaque",
         Chain("t", "l", "rc", [jwt(), {"name": "envoy.filters.http.lua", "typed_config": {}},
                                router], "whole-chain"), None, "unverifiable"),
        ("discharger disabled on the route",
         Chain("t", "l", "rc", [jwt(), rbac(), router], "whole-chain"),
         {"name": "r1", "typed_per_filter_config": {RBAC: {"disabled": True}}}, "undischarged"),
        ("empty RBACPerRoute switches it off",
         Chain("t", "l", "rc", [jwt(), rbac(), router], "whole-chain"),
         {"name": "r1", "typed_per_filter_config": {RBAC: {
             "@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"}}},
         "undischarged"),
        ("route selects a non-deferring requirement",
         Chain("t", "l", "rc", [jwt(), router], "whole-chain"),
         {"name": "r1", "typed_per_filter_config": {JWT_AUTHN: {"requirement_name": "absent"}}},
         "no_obligation"),
        ("jwt_authn disabled on the route",
         Chain("t", "l", "rc", [jwt(), router], "whole-chain"),
         {"name": "r1", "typed_per_filter_config": {JWT_AUTHN: {"disabled": True}}},
         "no_obligation"),
        ("policy only per route, no listener filter",
         Chain("t", "l", "rc", [jwt(), router], "whole-chain"),
         {"name": "r1", "typed_per_filter_config": {RBAC: {
             "@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute",
             "rbac": {"action": "DENY", "policies": {"p": {
                 "principals": [{"metadata": {"filter": JWT_AUTHN, "path": [{"key": "claims"}]}}],
                 "permissions": [{"any": True}]}}}}}},
         "discharged"),
        ("single-filter fragment stays indeterminate",
         Chain("t", "(fragment)", None, [jwt()], "single-filter"), None, "indeterminate_fragment"),
    ]

    failures = 0
    for label, chain, route, expect in cases:
        rv = check_route(chain, route.get("name", "r") if route else "(none)", route)
        got = rv.verdict
        ok = got == expect
        failures += 0 if ok else 1
        print(f"  {'ok  ' if ok else 'FAIL'} {label}: {got}"
              + ("" if ok else f" (expected {expect})"))
    print(f"{len(cases) - failures}/{len(cases)} selftest cases pass")
    return 1 if failures else 0


# --------------------------------------------------------------------------- main

def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=str(repo / ".generated"))
    ap.add_argument("--out", default=str(repo / "delegation" / "out"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    root = pathlib.Path(args.root)
    if not root.is_dir():
        print(f"no corpus at {root}. Run `make generated`.", file=sys.stderr)
        return 2

    paths = [p for p in sorted(root.rglob("*"))
             if p.is_file() and p.suffix in (".golden", ".yaml", ".yml", ".json")]

    parse_ns = 0
    parsed = 0
    unparseable: list[tuple[str, str]] = []
    chains: list[Chain] = []
    route_cfgs: dict[tuple[str, str], Any] = {}
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not OF_INTEREST.search(text):
            continue
        t0 = time.perf_counter_ns()
        try:
            cfg = norm(load(p))
        except Exception as exc:
            # Never silent: a file skipped here shrinks the denominator without shrinking the
            # confidence of the report, which is how the earlier scans in this repository went wrong.
            unparseable.append((str(p.relative_to(root)), str(exc)[:120]))
            continue
        parse_ns += time.perf_counter_ns() - t0
        parsed += 1
        case = fixture_case(str(p.relative_to(root)))
        for rc in route_tables(cfg):
            route_cfgs[(case, rc["name"])] = rc
        chains.extend(chains_from(cfg, str(p.relative_to(root))))

    for c in chains:
        check(c, route_cfgs)

    commits: dict[str, str] = {}
    for d in sorted(x for x in root.iterdir() if (x / ".git").exists()):
        pr = subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"],
                            capture_output=True, text=True)
        if pr.returncode == 0:
            commits[d.name] = pr.stdout.strip()

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "delegation.md").write_text(
        render(chains, parse_ns, len(paths), parsed, commits, unparseable))
    (out_dir / "delegation.json").write_text(json.dumps({
        "files": len(paths), "parsed": parsed,
        "route_configs_indexed": sorted(f"{c}::{n}" for c, n in route_cfgs),
        "chains": [{
            "source": c.source, "listener": c.listener, "scope": c.scope,
            "route_config": c.route_config, "verdict": c.verdict, "notes": c.notes,
            "filters": [filter_name(f) for f in c.filters],
            "routes": [{"route": r.route, "verdict": r.verdict, "notes": r.notes,
                        "check_ns": r.check_ns,
                        "obligation": vars(r.obligation) if r.obligation else None,
                        "candidates": [vars(x) for x in r.candidates]} for r in c.routes],
        } for c in chains if c.verdict != "no_obligation"],
    }, indent=2) + "\n")

    withob = [c for c in chains if c.verdict != "no_obligation"]
    for path, err in unparseable:
        print(f"  WARNING unparseable, not checked: {path}: {err}", file=sys.stderr)
    print(f"{len(paths)} files, {parsed} parsed, {len(chains)} chains, "
          f"{len(withob)} with a deferred decision")
    for k in WORST:
        n = sum(1 for c in withob if c.verdict == k)
        if n:
            print(f"  {k:<24} {n}")
    times = [r.check_ns for c in chains for r in c.routes if r.check_ns]
    if times:
        _s = sorted(times)
        def _q(p: float) -> float:
            if len(_s) == 1:
                return float(_s[0])
            k = (len(_s) - 1) * p
            lo, hi = int(k), min(int(k) + 1, len(_s) - 1)
            return _s[lo] + (_s[hi] - _s[lo]) * (k - lo)
        tail = (f", p95 {_q(0.95)/1000:.1f} us, p99 {_q(0.99)/1000:.1f} us"
                if len(times) >= 20 else "")
        print(f"  {len(times)} routes checked, median {statistics.median(times)/1000:.1f} us"
              f"{tail}, max {max(times)/1000:.1f} us")
    print(f"wrote {out_dir/'delegation.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
