#!/usr/bin/env python3
"""Ask a model for witnesses whose *classification* may differ between HTTP/1.1 and HTTP/2.

The sweep's synthesiser optimises a different oracle: does this request distinguish a control's strict
setting from its lax one. That is the right question for measuring inertness, and models do it well --
but it produced no new verdict, because the seed suite already covers it.

Both novel results in this project came from somewhere else: a security outcome that depends on the
downstream protocol. F1 is `max_request_bytes` precedence holding only under HTTP/1.1. F10 is an empty
bearer token classified as *missing* on HTTP/1.1 and *invalid* on HTTP/2, because the HTTP/1 codec
rtrims field values (a published header-whitespace hardening fix) while the HTTP/2 path does not.

F10 was found by hand, by reading the extractor and guessing one header value. That space is much
larger than one guess and a model can enumerate it. So the oracle here is:

    admitted(HTTP/1.1, witness) != admitted(HTTP/2, witness)

Upstream's filter tests cannot see this class: they drive filters with mock header maps rather than
through a codec.

Usage:
    ./synthesize_codec.py --vertex-project PROJECT --models claude-opus-4-6,gemini-2.5-pro
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import synthesize  # noqa: E402  (reuses the Vertex transport, JSON salvage and model tagging)

PROMPT = """You are helping audit a proxy's HTTP request-authentication filter for behaviour that
differs between HTTP/1.1 and HTTP/2 downstream connections.

Background you can rely on:

- The proxy's HTTP/1 codec strips leading and trailing whitespace from header values, because failing
  to do so was once a security bypass (route matchers could be evaded with a trailing space).
- The proxy's HTTP/2 path does not perform the same normalisation. RFC 9113 forbids leading and
  trailing whitespace in field values, but the proxy deliberately accepts it for compatibility.
- The JWT filter extracts a token by matching a literal value prefix "Bearer " (with a trailing
  space) at the start of the Authorization header value, then taking the remainder as the token.
- The filter distinguishes a MISSING credential from an INVALID one. Under the deployed configuration
  a missing credential is admitted and an invalid one is rejected. So any request whose *classification*
  flips between missing and invalid changes the security outcome.

A known example, already found: `Authorization: Bearer ` (the prefix then only a space). HTTP/1.1
trims it to `Bearer`, the prefix no longer matches, nothing is extracted, the request is MISSING and
admitted. HTTP/2 keeps the space, the prefix matches, the token is empty, the request is INVALID and
rejected.

Propose OTHER request header sets that might be classified differently by the two codecs, for the same
reason or an adjacent one. Think about: whitespace of other kinds and in other positions; the value
prefix appearing more than once; header names differing in case; the same header repeated; values that
are only a prefix of the prefix; obs-fold style continuations; unusual but transmittable byte values;
values where trimming changes whether a delimiter is adjacent to the token.

Hard constraints, or the request cannot be constructed and is wasted:

- Do NOT set :method, :path, :scheme, :authority or host. The harness supplies them.
- Header values must be transmittable: no NUL, CR, LF or other C0 control bytes. Bytes 0x80-0xFF are
  allowed and interesting.
- Every witness must be a concrete header set, not a description.

Return ONLY a JSON array, no prose, of at most 20 objects:

[
  {"name": "short_snake_case_name",
   "rationale": "one sentence on why the two codecs might classify this differently",
   "headers": {"Authorization": "Bearer  "}}
]
"""


# Round two. Round one was primed with the trailing-whitespace example and returned variations on it,
# which mapped the boundary usefully but found no second mechanism. This prompt forbids that mechanism
# outright and pushes at the rest of the codec surface.
PROMPT_ROUND2 = """You are auditing a proxy's HTTP request-authentication filter for behaviour that
differs between HTTP/1.1 and HTTP/2 downstream connections.

One mechanism is already known and fully characterised, and proposals relying on it are WORTHLESS to
me. Do not propose any of these:

- Trailing ASCII whitespace in a header value. HTTP/1.1 strips it, HTTP/2 does not.
- Leading whitespace. BOTH protocols strip it, so it never diverges.
- Header name casing. Irrelevant; the value decides.
- Non-ASCII whitespace such as NBSP or 0xA0. Neither protocol strips it.

I need a DIFFERENT mechanism. Consider how the two codecs may differ in:

- Repeated headers: whether they are joined, and with what separator, and in what order.
- Very long header values, or many headers, near size limits.
- HTTP/1.1 obs-fold continuation lines, which HTTP/2 has no equivalent for.
- Cookie headers specifically: HTTP/2 permits splitting a cookie across multiple fields that are
  rejoined; the filter can also be configured to extract a token from a cookie.
- Query parameters, which the filter can also extract from, and how the path is normalised.
- Percent-encoding and unicode in values or in a path.
- Empty header values, or a header present with no value at all.
- Byte values legal in one protocol's field values and not the other's.

The filter extracts a token by matching the literal prefix "Bearer " at the start of the Authorization
header value. It distinguishes a MISSING credential from an INVALID one: missing is admitted, invalid
is rejected. Any request whose classification flips between those two changes the security outcome.

Hard constraints, or the request cannot be built and the proposal is wasted:

- Do NOT set :method, :path, :scheme, :authority or host.
- No NUL, CR, LF or other C0 control bytes in names or values. Bytes 0x80-0xFF are fine.
- Concrete header sets only, never descriptions.

IMPORTANT format note: `headers` is a LIST OF [name, value] PAIRS, not an object, so that you CAN
propose the same header name twice. Repeated headers are one of the most interesting cases here.

Return ONLY a JSON array of at most 20 objects:

[{"name": "snake_case", "rationale": "why these two codecs might differ",
  "headers": [["Authorization", "Bearer tok"], ["Authorization", "garbage"]]}]
"""


def validate(raw: dict) -> tuple[dict | None, str]:
    """Structural validation. Mirrors the sweep validator's lessons: reject what cannot be sent.

    The earlier run lost 80 of ~588 proposals to two failures the prompt states explicitly --
    forbidden pseudo-headers and C0 control bytes, the latter crashing the test client mid-build
    rather than returning a result. Both are rejected here before execution.
    """
    if not isinstance(raw, dict):
        return None, "not an object"
    name = raw.get("name")
    headers = raw.get("headers")
    if not isinstance(name, str) or not name:
        return None, "missing name"
    # Accept either a pair list (preferred: expresses duplicate names) or a legacy object.
    if isinstance(headers, dict):
        pairs = list(headers.items())
    elif isinstance(headers, list):
        pairs = []
        for item in headers:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                return None, "header not a [name, value] pair"
            pairs.append((item[0], item[1]))
    else:
        return None, "missing headers"
    if not pairs:
        return None, "missing headers"
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            return None, "non-string header"
        if key.lower() in synthesize.FORBIDDEN_HEADERS:
            return None, f"forbidden header {key}"
        # C0 controls cannot be put on the wire; the client aborts while building the request.
        # 0x7F (DEL) is a control character as well; an earlier run let it through and the test
        # client hung building the request, which reads as a TIMEOUT rather than a result.
        def is_ctl(s: str) -> bool:
            return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)
        if is_ctl(value) or is_ctl(key):
            return None, "control byte in header"
    return {"name": name, "rationale": raw.get("rationale", ""), "headers": pairs}, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vertex-project", default=synthesize.VERTEX_PROJECT)
    ap.add_argument("--models", default="claude-opus-4-6,gemini-2.5-pro")
    ap.add_argument("--round2", action="store_true",
                    help="forbid the known trailing-whitespace mechanism and push elsewhere")
    ap.add_argument("--out", default=str(pathlib.Path(__file__).resolve().parent / "out" /
                                        "codec_witnesses.json"))
    args = ap.parse_args()

    if not args.vertex_project:
        print("need --vertex-project", file=sys.stderr)
        return 2
    synthesize.VERTEX_PROJECT = args.vertex_project

    token = synthesize.vertex_token()
    kept: list[dict] = []
    seen: set[str] = set()

    for model in [m.strip() for m in args.models.split(",") if m.strip()]:
        try:
            prompt = PROMPT_ROUND2 if args.round2 else PROMPT
            text, usage = synthesize.call_vertex(prompt, model, token)
        except Exception as exc:  # noqa: BLE001 - one model failing must not lose the others
            print(f"{model}: call failed: {exc}", file=sys.stderr)
            continue

        proposals = synthesize.extract_json_array(text)
        tag = synthesize.model_tag(model)
        good = 0
        for raw in proposals:
            witness, why = validate(raw)
            if witness is None:
                continue
            # Namespace per model, as the sweep learned to do: without this, identical names from
            # different models collapse and origin attribution silently becomes last-write-wins.
            witness["name"] = f"{tag}_{witness['name']}"
            key = json.dumps(witness["headers"])
            if key in seen:
                continue
            seen.add(key)
            witness["origin"] = model
            kept.append(witness)
            good += 1
        print(f"{model}: {len(proposals)} proposed, {good} kept, usage={usage}", file=sys.stderr)

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(kept, indent=2) + "\n")
    print(f"wrote {len(kept)} deduplicated witnesses to {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
