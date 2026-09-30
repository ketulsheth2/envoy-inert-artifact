#!/usr/bin/env python3
"""Synthesise witness requests for the drivable enforcement surface.

A witness is a request that distinguishes a control's strict setting from its lax setting. The
model proposes; execution decides. Nothing the model says about expected behaviour is recorded as
a result, and `rationale` is carried through for human readers only -- it is never parsed and
never compared against what the harness observes.

Two guards keep the model honest:

  * Every generated witness is structurally validated and normalised before it is written. A
    witness that fails validation is dropped with a reason, and the drop is counted.
  * The hand-written seeds in seeds.json are always included. They encode the request shapes from
    the three published CVEs, so the sweep has a known-good baseline whose detection rate can be
    reported separately from the model's.

Usage:
    ./synthesize.py --surface ../surface/out/surface.json --out out/           # needs a model
    ./synthesize.py --surface ../surface/out/surface.json --out out/ --offline # seeds only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

MODEL = os.environ.get("INERT_MODEL", "claude-sonnet-4-5-20250929")
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"

# Vertex AI backend. Preferred over a direct vendor API because it authenticates with an existing
# gcloud identity, needs no long-lived key in the environment, and gives access to several model
# families through one interface -- which matters because the point is to measure whether witness
# quality is model-dependent, not to showcase one model.
VERTEX_PROJECT = os.environ.get("INERT_VERTEX_PROJECT", "")
VERTEX_LOCATION = os.environ.get("INERT_VERTEX_LOCATION", "us-central1")

# Gemini 2.5 spends a substantial and unpredictable share of its budget on thinking tokens before
# emitting any text. Left uncapped it spent 7,864 of an 8,192 allowance on thoughts and truncated the
# JSON mid-string, so the budget covers thoughts plus output and the thinking share is capped
# explicitly. Capping also makes cost and output length comparable across models, which matters when
# the whole point is a per-model comparison.
VERTEX_MAX_OUTPUT_TOKENS = 8192
VERTEX_THINKING_BUDGET = int(os.environ.get("INERT_THINKING_BUDGET", "1024"))

MAX_BODY_BYTES = 4096
MAX_HEADERS = 12
# Pseudo-headers are supplied by the harness; a model that sets them would silently change the
# request line and make outcomes incomparable across witnesses.
FORBIDDEN_HEADERS = {":method", ":path", ":scheme", ":authority", ":protocol", "host"}
NAME_RE = re.compile(r"^[a-z0-9_]{3,64}$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")


def load_prompt_template() -> str:
    return (pathlib.Path(__file__).resolve().parent / "prompt.md").read_text()


def source_excerpt(envoy_root: pathlib.Path, proto: str) -> str:
    """Best-effort filter source for the control, to ground the model in behaviour not prose.

    Maps a proto path to the corresponding source directory. Returns an empty section when the
    mapping fails, which is common and not worth failing over.
    """
    m = re.search(r"envoy/extensions/filters/(\w+)/(\w+)/v3/", proto)
    if not m:
        return ""
    kind, name = m.group(1), m.group(2)
    src = envoy_root / "source" / "extensions" / "filters" / kind / name
    if not src.is_dir():
        return ""
    parts: list[str] = []
    for candidate in sorted(src.glob("*.cc"))[:2]:
        text = candidate.read_text(encoding="utf-8", errors="replace")
        parts.append(f"### `{candidate.name}` (first 120 lines)\n\n```cpp\n"
                     + "\n".join(text.splitlines()[:120]) + "\n```")
    if not parts:
        return ""
    return "## Implementation, for grounding\n\n" + "\n\n".join(parts)


def build_prompt(template: str, finding: dict, excerpt: str) -> str:
    out = template
    for key, value in {
        "FIELD": f"{finding['message']}.{finding['field']}",
        "TYPE": finding["field_type"],
        "PROTO": finding["proto"],
        "LINE": str(finding["line"]),
        "CATEGORY": finding["category"],
        "STRICT": str(finding.get("strict_value")),
        "LAX": str(finding.get("lax_value")),
        "EVIDENCE": finding["evidence"].replace("\n", " "),
        "SOURCE_EXCERPT": excerpt,
    }.items():
        out = out.replace("{{" + key + "}}", value)
    return out


def vertex_token() -> str:
    """Access token from the ambient gcloud identity. No key material is stored or logged."""
    proc = subprocess.run(["gcloud", "auth", "print-access-token"],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gcloud auth print-access-token failed: {proc.stderr.strip()[:200]}")
    return proc.stdout.strip()


# Vertex hosts three families behind three different request shapes, and each reports token usage
# under different key names. Model family is inferred from the id so the caller only ever passes a
# model string, and usage is normalised so per-model cost is comparable.
#
# Regions matter and the wrong one produces a 404 indistinguishable from a model that was never
# enabled. Enumerate what a project actually offers before guessing:
#
#   curl -H "Authorization: Bearer $(gcloud auth print-access-token)" \
#        -H "x-goog-user-project: $PROJECT" \
#        https://$LOC-aiplatform.googleapis.com/v1beta1/publishers/anthropic/models
#
# Critically, being *listed* in a region does not mean being *servable* there. us-central1 lists the
# full Anthropic line-up but answers rawPredict with 400 "is not servable in region us-central1";
# us-east5 and europe-west1 actually serve both claude-sonnet-4-5 and claude-opus-4-6. So probe with
# a real request rather than trusting the catalogue.
#
# Note also that Vertex accepts un-suffixed ids such as `claude-opus-4-6`; inventing an `@date`
# suffix is a reliable way to manufacture a 404.
FAMILY_LOCATION = {
    "anthropic": "us-east5",
    "meta": "us-central1",
    "mistralai": "us-central1",
    "google": VERTEX_LOCATION,
}


def model_family(model: str) -> str:
    if model.startswith("claude"):
        return "anthropic"
    if model.startswith("meta/") or "llama" in model:
        return "meta"
    if model.startswith(("mistral", "ministral", "codestral")):
        return "mistralai"
    return "google"


def _post_json(url: str, payload: dict, token: str) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=240) as resp:
        return json.loads(resp.read())


def _call_gemini(prompt: str, model: str, token: str, loc: str) -> tuple[str, dict, str]:
    url = (f"https://{loc}-aiplatform.googleapis.com/v1/projects/{VERTEX_PROJECT}"
           f"/locations/{loc}/publishers/google/models/{model}:generateContent")
    body = _post_json(url, {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        # Temperature 0 so a rerun of the same field reproduces the same witnesses. Witness
        # generation is not a creativity task and non-determinism would make detection rates
        # incomparable between runs.
        "generationConfig": {
            "maxOutputTokens": VERTEX_MAX_OUTPUT_TOKENS,
            "temperature": 0,
            # Gemini 2.5 Pro cannot have thinking disabled, so this is a cap rather than a switch.
            "thinkingConfig": {"thinkingBudget": VERTEX_THINKING_BUDGET},
        },
    }, token)
    candidates = body.get("candidates", [])
    parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
    text = "".join(p.get("text", "") for p in parts)
    u = body.get("usageMetadata", {})
    usage = {"prompt": u.get("promptTokenCount", 0),
             "output": u.get("candidatesTokenCount", 0),
             "thoughts": u.get("thoughtsTokenCount", 0)}
    finish = candidates[0].get("finishReason", "?") if candidates else "no candidates"
    return text, usage, finish


def _call_anthropic_vertex(prompt: str, model: str, token: str, loc: str) -> tuple[str, dict, str]:
    # Anthropic on Vertex takes the native Messages payload via rawPredict, with the version pinned
    # in the body rather than a header, and the model in the URL rather than the body.
    url = (f"https://{loc}-aiplatform.googleapis.com/v1/projects/{VERTEX_PROJECT}"
           f"/locations/{loc}/publishers/anthropic/models/{model}:rawPredict")
    body = _post_json(url, {
        "anthropic_version": "vertex-2023-10-16",
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": VERTEX_MAX_OUTPUT_TOKENS,
        "temperature": 0,
    }, token)
    text = "".join(b.get("text", "") for b in body.get("content", []) if b.get("type") == "text")
    u = body.get("usage", {})
    usage = {"prompt": u.get("input_tokens", 0),
             "output": u.get("output_tokens", 0),
             # Extended thinking is not requested, so there is no separate thinking count to report.
             "thoughts": 0}
    return text, usage, body.get("stop_reason", "?")


def _call_openai_compatible(prompt: str, model: str, token: str, loc: str) -> tuple[str, dict, str]:
    # Llama on Vertex is served through an OpenAI-compatible surface, where the model id goes in the
    # body and the endpoint path is fixed.
    url = (f"https://{loc}-aiplatform.googleapis.com/v1beta1/projects/{VERTEX_PROJECT}"
           f"/locations/{loc}/endpoints/openapi/chat/completions")
    body = _post_json(url, {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": VERTEX_MAX_OUTPUT_TOKENS,
        "temperature": 0,
    }, token)
    choices = body.get("choices", [])
    text = choices[0].get("message", {}).get("content", "") if choices else ""
    u = body.get("usage", {})
    usage = {"prompt": u.get("prompt_tokens", 0),
             "output": u.get("completion_tokens", 0),
             "thoughts": 0}
    finish = choices[0].get("finish_reason", "?") if choices else "no choices"
    return text, usage, finish


def _call_mistral_vertex(prompt: str, model: str, token: str, loc: str) -> tuple[str, dict, str]:
    # Mistral on Vertex is a third shape again: rawPredict like Anthropic, but with an
    # OpenAI-style body and response, and the model id required in both the URL and the body.
    url = (f"https://{loc}-aiplatform.googleapis.com/v1/projects/{VERTEX_PROJECT}"
           f"/locations/{loc}/publishers/mistralai/models/{model}:rawPredict")
    body = _post_json(url, {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": VERTEX_MAX_OUTPUT_TOKENS,
        "temperature": 0,
        "stream": False,
    }, token)
    choices = body.get("choices", [])
    text = choices[0].get("message", {}).get("content", "") if choices else ""
    u = body.get("usage", {})
    usage = {"prompt": u.get("prompt_tokens", 0),
             "output": u.get("completion_tokens", 0),
             "thoughts": 0}
    finish = choices[0].get("finish_reason", "?") if choices else "no choices"
    return text, usage, finish


def call_vertex(prompt: str, model: str, token: str) -> tuple[str, dict]:
    """Dispatch to the right family adapter. Returns (text, normalised usage).

    Raises on transport failure or empty output so the caller records a reason and continues rather
    than silently attributing zero witnesses to the model.
    """
    family = model_family(model)
    loc = os.environ.get("INERT_VERTEX_LOCATION_OVERRIDE") or FAMILY_LOCATION[family]
    adapter = {"google": _call_gemini,
               "anthropic": _call_anthropic_vertex,
               "meta": _call_openai_compatible,
               "mistralai": _call_mistral_vertex}[family]

    text, usage, finish = adapter(prompt, model, token, loc)

    # Truncation is reported distinctly from malformed output because the array is well-formed up to
    # the cut, so salvage_json_objects recovers the complete elements instead of discarding the lot.
    # Discarding would systematically penalise models that spend heavily before emitting text.
    if finish in ("MAX_TOKENS", "max_tokens", "length"):
        print(f"    [{model}] truncated at {VERTEX_MAX_OUTPUT_TOKENS} tokens "
              f"({usage.get('thoughts', 0)} on thinking); salvaging complete objects",
              file=sys.stderr)
    if not text:
        raise RuntimeError(f"empty text (finish={finish}, usage={usage})")
    return text, usage


def call_model(prompt: str, api_key: str) -> str:
    payload = json.dumps({
        "model": MODEL,
        "max_tokens": 2048,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        ANTHROPIC_URL,
        data=payload,
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = json.loads(resp.read())
    return "".join(block.get("text", "") for block in body.get("content", []))


def salvage_json_objects(text: str) -> list:
    """Recover complete top-level objects from a truncated JSON array.

    A response cut off by the output-token cap is valid JSON up to the cut, so the witnesses before
    it are usable. Discarding the whole response would systematically bias against models that spend
    heavily on thinking tokens, which is a property of the model rather than of its witnesses.
    """
    objs: list = []
    depth = 0
    start = None
    in_string = False
    escape = False
    for i, ch in enumerate(text):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    objs.append(json.loads(text[start:i + 1]))
                except json.JSONDecodeError:
                    pass
                start = None
    return objs


def extract_json_array(text: str) -> list:
    """Models sometimes wrap the array in a fence or prose despite instructions."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1:
        raise ValueError("no JSON array in model output")
    return json.loads(text[start : end + 1])


def model_tag(model: str) -> str:
    """Short, filesystem- and identifier-safe tag for a model id.

    Witness names must be unique across models. Two models independently proposing
    `cors_preflight_no_jwt` for the same field is common, and because outcome records carry only the
    witness name, a collision silently reassigns credit for a detection to whichever model happened to
    be written to the suite last. That corrupted 10% of attributions in an earlier run.
    """
    return "".join(ch for ch in model.lower() if ch.isalnum())[:12]


def validate(raw: dict, field_key: str) -> tuple[dict | None, str]:
    """Structurally validate and normalise one witness. Returns (witness, reason_if_dropped)."""
    if not isinstance(raw, dict):
        return None, "not an object"

    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        return None, f"bad name: {name!r}"

    headers_raw = raw.get("headers", [])
    if not isinstance(headers_raw, list) or len(headers_raw) > MAX_HEADERS:
        return None, "headers not a list, or too many"

    headers: list[list[str]] = []
    for pair in headers_raw:
        if not (isinstance(pair, list) and len(pair) == 2):
            return None, f"header not a 2-element array: {pair!r}"
        hname, hvalue = pair
        if not isinstance(hname, str) or not isinstance(hvalue, str):
            return None, "header name or value not a string"
        if hname.lower() in FORBIDDEN_HEADERS:
            return None, f"forbidden header: {hname}"
        if not HEADER_NAME_RE.match(hname):
            return None, f"invalid header name: {hname!r}"
        # RFC 9110 permits visible ASCII, space, htab and obs-text (0x80-0xFF) in a field value.
        # Everything else -- NUL, CR, LF, the other C0 controls, DEL -- cannot be transmitted, and a
        # witness containing them crashes the test client while it constructs the request rather than
        # producing a result. Several models proposed NUL bytes in header values, which accounted for
        # most of the crashed combinations in an earlier sweep.
        #
        # Note this deliberately still admits 0x80-0xFF, because bytes that are valid HTTP but not
        # valid UTF-8 are exactly the CVE-2023-27488 error vector and must survive.
        bad = [b for b in hvalue.encode("utf-8", errors="surrogateescape")
               if b < 0x20 and b != 0x09 or b == 0x7F]
        if bad:
            return None, f"header value has untransmittable control bytes: {bad[:4]}"
        headers.append([hname, hvalue])

    body = raw.get("body", "")
    if not isinstance(body, str):
        return None, "body not a string"
    if len(body.encode("utf-8", errors="surrogateescape")) > MAX_BODY_BYTES:
        return None, "body too large"

    error_vector = raw.get("error_vector", "")
    if not isinstance(error_vector, str) or len(error_vector) > 64:
        return None, "bad error_vector"

    rationale = raw.get("rationale", "")
    if not isinstance(rationale, str):
        rationale = ""

    return {
        "name": name,
        "error_vector": error_vector,
        "headers": headers,
        "body": body,
        # Provenance matters for the paper: detection rates for model-generated and hand-written
        # witnesses must be reportable separately.
        "origin": "model",
        "field": field_key,
        "rationale": rationale[:400],
    }, ""


def seed_witnesses(seeds_path: pathlib.Path, finding: dict) -> list[dict]:
    seeds = json.loads(seeds_path.read_text())["witnesses"]
    field_key = f"{finding['message']}.{finding['field']}"
    out = []
    for s in seeds:
        if finding["category"] not in s.get("targets", []):
            continue
        out.append({
            "name": s["name"],
            "error_vector": s.get("error_vector", ""),
            "headers": [list(h) for h in s.get("headers", [])],
            "body": s.get("body", ""),
            "origin": "seed",
            "field": field_key,
            "rationale": s.get("rationale", ""),
        })
    return out


def main() -> int:
    global VERTEX_PROJECT
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--surface", default=str(repo_root / "surface" / "out" / "surface.json"))
    ap.add_argument("--out", default=str(repo_root / "witness" / "out"))
    ap.add_argument("--envoy-root", default=str(repo_root / "third_party" / "envoy"))
    ap.add_argument("--offline", action="store_true", help="seeds only, no model calls")
    ap.add_argument("--categories", default="DEFERRAL,FAIL_OPEN,PRECEDENCE,BYPASS")
    ap.add_argument("--backend", choices=("vertex", "anthropic"), default="vertex")
    ap.add_argument("--vertex-project", default=VERTEX_PROJECT)
    ap.add_argument(
        "--models", default="gemini-2.5-flash",
        help="comma-separated model ids. Several are the point: detection rate is reported per "
             "model so model sensitivity is measurable rather than assumed.")
    args = ap.parse_args()

    surface_path = pathlib.Path(args.surface)
    if not surface_path.exists():
        print(f"surface not found: {surface_path}. Run `make surface` first.", file=sys.stderr)
        return 2

    wanted = set(args.categories.split(","))
    findings = [
        f
        for f in json.loads(surface_path.read_text())["findings"]
        if f["api_version"] == "v3" and f["security_relevant"] and f["category"] in wanted
        and f["auto_drivable"]
    ]

    VERTEX_PROJECT = args.vertex_project

    models: list[str] = [m.strip() for m in args.models.split(",") if m.strip()]
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    token = ""
    online = False

    if not args.offline:
        if args.backend == "vertex":
            if not VERTEX_PROJECT:
                print("no --vertex-project (or INERT_VERTEX_PROJECT); seeds only", file=sys.stderr)
            else:
                try:
                    token = vertex_token()
                    online = True
                except (RuntimeError, FileNotFoundError) as exc:
                    print(f"vertex auth unavailable ({exc}); seeds only", file=sys.stderr)
        else:
            online = bool(api_key)
            if not online:
                print("ANTHROPIC_API_KEY unset; falling back to seeds only", file=sys.stderr)
    if not online:
        models = []

    out_dir = pathlib.Path(args.out)
    cache_dir = out_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    template = load_prompt_template()
    envoy_root = pathlib.Path(args.envoy_root)

    witnesses: list[dict] = []
    drops: list[dict] = []
    usage_by_model: dict[str, dict[str, int]] = {}

    # Seeds first, once. They are the fixed baseline every model is measured against.
    for f in findings:
        witnesses.extend(seed_witnesses(repo_root / "witness" / "seeds.json", f))

    for model in models:
        usage_by_model.setdefault(model, {"prompt": 0, "output": 0, "thoughts": 0, "calls": 0})
        for f in findings:
            field_key = f"{f['message']}.{f['field']}"
            excerpt = source_excerpt(envoy_root, f["proto"])
            prompt = build_prompt(template, f, excerpt)
            digest = hashlib.sha256((model + prompt).encode()).hexdigest()[:16]
            cache_file = cache_dir / f"{digest}.json"

            if cache_file.exists():
                raw_text = json.loads(cache_file.read_text())["response"]
            else:
                try:
                    if args.backend == "vertex":
                        raw_text, usage = call_vertex(prompt, model, token)
                        # call_vertex normalises usage across families, so these keys are the same
                        # regardless of which API answered.
                        u = usage_by_model[model]
                        u["prompt"] += usage.get("prompt", 0)
                        u["output"] += usage.get("output", 0)
                        u["thoughts"] += usage.get("thoughts", 0)
                        u["calls"] += 1
                    else:
                        raw_text = call_model(prompt, api_key)
                except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                        RuntimeError) as exc:
                    print(f"  [{model}] {field_key}: call failed: {exc}", file=sys.stderr)
                    drops.append({"model": model, "field": field_key,
                                  "reason": f"call failed: {exc}"})
                    continue
                cache_file.write_text(json.dumps({"model": model, "field": field_key,
                                                  "response": raw_text}, indent=2) + "\n")

            try:
                candidates = extract_json_array(raw_text)
            except (ValueError, json.JSONDecodeError) as exc:
                candidates = salvage_json_objects(raw_text)
                if not candidates:
                    drops.append({"model": model, "field": field_key,
                                  "reason": f"unparseable output: {exc}"})
                    continue
                drops.append({"model": model, "field": field_key,
                              "reason": f"truncated, salvaged {len(candidates)} complete objects"})

            kept = 0
            for candidate in candidates:
                witness, reason = validate(candidate, field_key)
                if witness is None:
                    drops.append({"model": model, "field": field_key, "reason": reason})
                else:
                    # Provenance is per model, not just "model", so detection rates can be broken
                    # down by model and compared against the seed baseline.
                    witness["origin"] = f"model:{model}"
                    witness["model"] = model
                    # Namespaced so the name alone identifies the producing model; see model_tag().
                    witness["name"] = f"{model_tag(model)}_{witness['name']}"[:64]
                    witnesses.append(witness)
                    kept += 1
            print(f"  [{model}] {field_key}: {len(candidates)} proposed, {kept} kept")

    # Deduplicate on (field, name, headers, body): the same shape often arises for several fields
    # and there is no value in executing it twice for the same one.
    seen: set[str] = set()
    unique: list[dict] = []
    for w in witnesses:
        key = json.dumps([w["field"], w["name"], w["headers"], w["body"]], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        unique.append(w)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "witnesses.json").write_text(
        json.dumps({
            "backend": args.backend if online else None,
            "models": models,
            "mode": "models+seeds" if online else "seeds-only",
            "fields": len(findings),
            "usage": usage_by_model,
            "witnesses": unique,
            "dropped": drops,
        }, indent=2) + "\n"
    )

    by_origin: dict[str, int] = {}
    for w in unique:
        by_origin[w["origin"]] = by_origin.get(w["origin"], 0) + 1
    print(f"fields: {len(findings)}  witnesses: {len(unique)}  dropped: {len(drops)}")
    for origin in sorted(by_origin):
        print(f"  {origin:<28} {by_origin[origin]}")
    for model, u in sorted(usage_by_model.items()):
        billable = u["output"] + u["thoughts"]
        print(f"  usage {model}: {u['calls']} calls, {u['prompt']:,} prompt, "
              f"{u['output']:,} output, {u['thoughts']:,} thinking "
              f"({billable:,} billable output)")
    print(f"wrote {out_dir/'witnesses.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
