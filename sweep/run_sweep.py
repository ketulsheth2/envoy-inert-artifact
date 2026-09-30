#!/usr/bin/env python3
"""Drive the (control x witness x variant) matrix and decide inertness.

The harness executes one combination per process, because Envoy's integration fixture allows one
initialize() per process. This driver runs the combinations and performs the metamorphic
comparison, which is where the verdicts are actually produced.

Two comparisons, asking different questions:

    strict vs lax     -- is the field's setting observable at all?
    lax    vs absent  -- when set lax, does the control contribute anything observable? A "no"
                         here is the undischarged obligation: a filter that is configured,
                         present, and reporting, yet indistinguishable from no filter.

Soundness note that must survive into the paper. Finding a witness proves enforcement. Failing to
find one proves nothing in general -- it establishes inertness *relative to the witness suite*.
Every verdict therefore carries the suite size that produced it.

Modes:
    --plan                  print the matrix, run nothing
    --analyze FILE          read outcome records and report, run nothing
    (default)               execute via bazel in the grafted Envoy tree, then report
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import telemetry  # noqa: E402


def load_targets(path: pathlib.Path) -> dict:
    return json.loads(path.read_text())


def build_matrix(targets: dict, witnesses: list[dict]) -> list[dict]:
    """One row per (field, witness, variant, delivery) combination the harness can execute."""
    by_field: dict[str, list[dict]] = collections.defaultdict(list)
    for w in witnesses:
        by_field[w["field"]].append(w)

    rows: list[dict] = []
    for field, spec in targets["targets"].items():
        # A field with no witness of its own still gets the fixture's built-in witness, which is
        # how the positive control runs even when synthesis produced nothing.
        field_witnesses = by_field.get(field) or [None]
        for witness in field_witnesses:
            for variant in spec["variants"]:
                for delivery in spec["deliveries"]:
                    rows.append({
                        "field": field,
                        "target": spec["target"],
                        "gtest_filter": spec["gtest_filter"],
                        "witness": witness,
                        "variant": variant,
                        "delivery": delivery,
                        # Fractional controls need many trials; see Outcome::repeat.
                        "repeat": spec.get("repeat", 1),
                    })
    return rows


def binary_for(target: str, envoy_dir: pathlib.Path) -> pathlib.Path:
    """//test/extensions/inert:foo -> <envoy>/bazel-bin/test/extensions/inert/foo

    Resolved to an absolute path because the child is launched with cwd set to the Envoy tree, so a
    relative path would be interpreted relative to that and resolve to nothing.
    """
    package, _, name = target.lstrip("/").partition(":")
    return (envoy_dir.resolve() / "bazel-bin" / package / name)


def run_row(row: dict, envoy_dir: pathlib.Path, outcome_path: pathlib.Path,
            via_bazel: bool = False) -> tuple[bool, str]:
    env = dict(os.environ)
    env["INERT_VARIANT"] = row["variant"]
    env["INERT_DELIVERY"] = row["delivery"]
    env["INERT_OUTCOME_PATH"] = str(outcome_path)
    env["INERT_REPEAT"] = str(row.get("repeat", 1))
    if row["witness"] is not None:
        env["INERT_WITNESS"] = json.dumps({
            "name": row["witness"]["name"],
            "error_vector": row["witness"].get("error_vector", ""),
            "headers": row["witness"]["headers"],
            "body": row["witness"].get("body", ""),
        })

    if via_bazel:
        cmd = [
            "bazel", "test", row["target"],
            f"--test_filter={row['gtest_filter']}",
            # The harness communicates through the environment, so bazel has to forward it, and test
            # results must not be served from cache when only the environment changed.
            "--test_env=INERT_VARIANT", "--test_env=INERT_DELIVERY",
            "--test_env=INERT_WITNESS", "--test_env=INERT_OUTCOME_PATH",
            "--test_env=INERT_REPEAT",
            "--nocache_test_results",
            "--test_output=errors",
        ]
        cwd = envoy_dir
    else:
        # `bazel test` costs seconds per invocation in process startup and test-runner setup even
        # when everything is cached, which turned a 559-combination sweep into ninety minutes. The
        # test itself runs in about 150 ms. Invoking the already-built binary directly removes that
        # overhead entirely; bazel is still required to *build* the targets first.
        binary = binary_for(row["target"], envoy_dir)
        runfiles = pathlib.Path(f"{binary}.runfiles")
        env["TEST_SRCDIR"] = str(runfiles)
        env["RUNFILES_DIR"] = str(runfiles)
        env.setdefault("TEST_TMPDIR", tempfile.mkdtemp(prefix="inert_"))
        cmd = [str(binary), f"--gtest_filter={row['gtest_filter']}"]
        cwd = envoy_dir

    # errors="replace" is required, not cosmetic. Witness payloads deliberately carry bytes that are
    # not valid UTF-8 -- that is the error-injection vector behind CVE-2023-27488 -- and the child
    # echoes the environment and test output back. With plain text=True, Python raises
    # UnicodeDecodeError mid-sweep and the whole run dies with no results written.
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                          errors="replace")
    err = (proc.stderr or proc.stdout or "")[-800:]
    return proc.returncode == 0, err if proc.returncode != 0 else ""


def read_outcomes(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def origin_index(witness_path: pathlib.Path) -> dict[str, str]:
    """witness name -> origin ("seed" or "model:<id>").

    Joined by name in the driver rather than carried through the harness, so changing how provenance
    is reported never requires recompiling Envoy.
    """
    if not witness_path.exists():
        return {}
    out: dict[str, str] = {}
    for w in json.loads(witness_path.read_text()).get("witnesses", []):
        out[w["name"]] = w.get("origin", "unknown")
    return out


def detection_by_origin(results: list[dict], origins: dict[str, str]) -> dict[str, dict[str, int]]:
    """How many distinguishing witnesses each origin contributed, and how many it supplied.

    This is the honest measure of what the model adds: a model that proposes many witnesses none of
    which distinguish anything has contributed nothing, and a combined number would hide that.
    """
    stats: dict[str, dict[str, int]] = {}
    for r in results:
        for bucket, key in (("distinguishing_witnesses", "distinguishing"),
                            ("non_distinguishing_witnesses", "non_distinguishing")):
            for label in r.get(bucket, []):
                name = label.split("[", 1)[0]
                origin = origins.get(name, "unknown")
                s = stats.setdefault(origin, {"distinguishing": 0, "non_distinguishing": 0})
                s[key] += 1
    return stats


def verdicts(outcomes: list[dict]) -> list[dict]:
    """Compare variants per (field, witness, delivery) and produce one verdict per field."""
    # (field, delivery) -> (witness, params) -> variant -> outcome
    #
    # `params` must be part of the key. These fixtures are instantiated over several protocol and
    # IP-version combinations, and enforcement is not always the same across them: the
    # buffer-precedence case returns 413 under some parameterisations and reaches the authorization
    # decision under others. Keying on witness alone silently kept only the last record per
    # variant, which both hid that divergence and made the verdict depend on execution order.
    index: dict[tuple[str, str], dict[tuple[str, str], dict[str, dict]]] = collections.defaultdict(
        lambda: collections.defaultdict(dict)
    )
    for o in outcomes:
        key = (o["witness"], o.get("params", ""))
        index[(o["field"], o.get("delivery", "bootstrap"))][key][o["variant"]] = o

    results: list[dict] = []
    for (field, delivery), by_witness in sorted(index.items()):
        distinguishing: list[str] = []
        non_distinguishing: list[str] = []
        lax_equals_absent: list[str] = []
        lax_differs_from_absent: list[str] = []
        incomplete: list[str] = []
        telemetry_verdicts: list[str] = []

        for (witness, params), by_variant in sorted(by_witness.items()):
            label = f"{witness}[{params}]" if params else witness
            strict = by_variant.get("strict")
            lax = by_variant.get("lax")
            absent = by_variant.get("absent")

            if strict is None or lax is None:
                incomplete.append(label)
            elif strict["reached_upstream"] != lax["reached_upstream"]:
                distinguishing.append(label)
            else:
                # Both variants present and indistinguishable. Tracked separately from
                # `distinguishing` because a field can be observable under some parameterisations
                # and inert under others, and collapsing that to one verdict loses the result. The
                # buffer-precedence case is inert under HTTP/1.1 downstream and enforced under
                # HTTP/2.
                non_distinguishing.append(label)

            if lax is not None and absent is not None:
                if lax["reached_upstream"] == absent["reached_upstream"]:
                    lax_equals_absent.append(label)
                else:
                    lax_differs_from_absent.append(label)

            if lax is not None:
                t = telemetry.classify_run(field, lax.get("counter_deltas", {}))
                telemetry_verdicts.append(t["verdict"])

        suite_size = len(by_witness)

        # Two independent facts, deliberately not collapsed into one. A field can have a plainly
        # observable setting and still contribute nothing when set lax: allow_missing_or_failed
        # visibly changes behaviour relative to requiring a JWT, while being indistinguishable from
        # having no jwt_authn filter at all. The second fact is the security finding, and an
        # earlier version of this function lost it by reporting only the first.
        setting_observable = bool(distinguishing)
        # Only claim the control contributes nothing when a comparison was actually made and no
        # witness separated lax from absent.
        contributes_nothing = bool(lax_equals_absent) and not lax_differs_from_absent

        # A field observable under some parameterisations and inert under others is its own result
        # and must not be reported as plainly enforced.
        partially_inert = bool(distinguishing) and bool(non_distinguishing)

        if contributes_nothing:
            verdict = "inert_when_lax"
        elif partially_inert:
            verdict = "partially_inert"
        elif setting_observable:
            verdict = "enforced"
        elif incomplete:
            verdict = "inconclusive"
        else:
            verdict = "inert_setting_unobservable"

        silent = verdict.startswith("inert") and all(
            v in ("silent", "invisible") for v in telemetry_verdicts
        ) and bool(telemetry_verdicts)

        results.append({
            "field": field,
            "delivery": delivery,
            "verdict": verdict,
            "setting_observable": setting_observable,
            "contributes_nothing_when_lax": contributes_nothing,
            "partially_inert": partially_inert,
            "inert_fraction": f"{len(non_distinguishing)}/{len(distinguishing) + len(non_distinguishing)}"
            if (distinguishing or non_distinguishing) else "0/0",
            "non_distinguishing_witnesses": non_distinguishing,
            "silent": silent,
            "witness_suite_size": suite_size,
            "distinguishing_witnesses": distinguishing,
            "lax_equals_absent": lax_equals_absent,
            "incomplete": incomplete,
            "telemetry": collections.Counter(telemetry_verdicts),
        })
    return results


def convergence_report(outcomes: list[dict]) -> list[dict]:
    rows = []
    for o in outcomes:
        if o.get("delivery") != "runtime" or o.get("probes_after_push", 0) == 0:
            continue
        rows.append({
            "field": o["field"],
            "probes_after_push": o["probes_after_push"],
            "admitted_after_push": o["admitted_after_push"],
            "enforced_after_convergence": not o["reached_upstream"],
            "note": o.get("note", ""),
        })
    return rows


def render(results: list[dict], convergence: list[dict], n_outcomes: int,
           origin_stats: dict[str, dict[str, int]] | None = None) -> str:
    origin_stats = origin_stats or {}
    out: list[str] = []
    out.append("# Sweep results")
    out.append("")
    out.append(f"{n_outcomes} outcome records across {len(results)} (field, delivery) pairs.")
    out.append("")
    out.append("| Field | Delivery | Verdict | Inert cases | Nothing when lax | Silent | Suite |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    for r in results:
        out.append(
            f"| `{r['field']}` | {r['delivery']} | {r['verdict']} | "
            f"{r['inert_fraction']} | "
            f"{'yes' if r['contributes_nothing_when_lax'] else 'no'} | "
            f"{'yes' if r['silent'] else 'no'} | {r['witness_suite_size']} |"
        )
    out.append("")

    inert = [r for r in results if r["verdict"].startswith("inert")]
    partial = [r for r in results if r["partially_inert"]]
    silent = [r for r in inert if r["silent"]]
    out.append(f"**{len(inert)}** wholly inert, of which **{len(silent)}** silently so. "
               f"**{len(partial)}** partially inert, meaning enforced under some "
               f"parameterisations and inert under others.")
    if partial:
        out.append("")
        out.append("Partially inert cases, with the parameterisations where the control has no effect:")
        out.append("")
        for r in partial:
            out.append(f"- `{r['field']}` — {r['inert_fraction']} inert")
            for w in r["non_distinguishing_witnesses"]:
                out.append(f"  - {w}")
    out.append("")
    out.append(
        "Read the inert verdicts as relative to the witness suite, not absolute. A distinguishing "
        "witness proves enforcement; its absence proves only that this suite did not find one."
    )
    out.append("")

    if origin_stats:
        out.append("## Detection rate by witness origin")
        out.append("")
        out.append(
            "A witness is *distinguishing* when it separates the strict configuration from the lax "
            "one, which is what proves a control is enforced. Origins are reported separately "
            "because a model that proposes many witnesses, none of which distinguish anything, has "
            "contributed nothing, and a combined figure would conceal that."
        )
        out.append("")
        out.append("| Origin | Distinguishing | Non-distinguishing | Rate |")
        out.append("| --- | --- | --- | --- |")
        for origin in sorted(origin_stats):
            s = origin_stats[origin]
            total = s["distinguishing"] + s["non_distinguishing"]
            rate = f"{100 * s['distinguishing'] / total:.0f}%" if total else "n/a"
            out.append(f"| `{origin}` | {s['distinguishing']} | {s['non_distinguishing']} | {rate} |")
        out.append("")

    if convergence:
        out.append("## Convergence window")
        out.append("")
        out.append("| Field | Probes after push | Admitted | Enforced after convergence |")
        out.append("| --- | --- | --- | --- |")
        for c in convergence:
            out.append(f"| `{c['field']}` | {c['probes_after_push']} | {c['admitted_after_push']} | "
                       f"{'yes' if c['enforced_after_convergence'] else 'NO'} |")
        out.append("")
        out.append(
            "Any non-zero admitted count is an interval during which the operator believed a "
            "declared control was active and it was not."
        )
        out.append("")
    return "\n".join(out)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--witnesses", default=str(repo_root / "witness" / "out" / "witnesses.json"))
    ap.add_argument("--targets", default=str(repo_root / "sweep" / "targets.json"))
    ap.add_argument("--out", default=str(repo_root / "sweep" / "out"))
    ap.add_argument("--envoy-dir", default=str(repo_root / "third_party" / "envoy"))
    ap.add_argument("--via-bazel", action="store_true",
                    help="invoke through `bazel test` instead of running the built binary directly. "
                         "Much slower; kept as a fallback if the direct path misbehaves.")
    ap.add_argument("--plan", action="store_true", help="print the matrix and exit")
    ap.add_argument("--analyze", help="analyse an existing outcome file and exit")
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.analyze:
        outcomes = read_outcomes(pathlib.Path(args.analyze))
        results = verdicts(outcomes)
        origins = origin_index(pathlib.Path(args.witnesses))
        report = render(results, convergence_report(outcomes), len(outcomes),
                        detection_by_origin(results, origins))
        (out_dir / "results.md").write_text(report)
        (out_dir / "results.json").write_text(json.dumps(
            {"results": [{**r, "telemetry": dict(r["telemetry"])} for r in results],
             "convergence": convergence_report(outcomes)}, indent=2) + "\n")
        print(report)
        return 0

    witness_path = pathlib.Path(args.witnesses)
    if not witness_path.exists():
        print(f"witnesses not found: {witness_path}. Run `make witness`.", file=sys.stderr)
        return 2

    # A stale witness suite silently changes verdicts rather than failing. Adding two
    # Basic-credential seeds and forgetting to regenerate once turned BasicAuth.allow_missing from
    # "partially inert" into "wholly inert and silent", because without a Basic witness every probe
    # looked like a missing credential to that filter. Refuse to run rather than report a confident
    # wrong answer.
    seeds_path = repo_root / "witness" / "seeds.json"
    if seeds_path.exists() and seeds_path.stat().st_mtime > witness_path.stat().st_mtime:
        print(f"witness suite is stale: {seeds_path.name} is newer than {witness_path.name}. "
              "Run `make witness` first.", file=sys.stderr)
        return 2

    targets = load_targets(pathlib.Path(args.targets))
    witnesses = json.loads(witness_path.read_text())["witnesses"]
    matrix = build_matrix(targets, witnesses)

    if args.plan:
        print(f"{len(matrix)} combinations:")
        by_field = collections.Counter(r["field"] for r in matrix)
        for field, n in by_field.most_common():
            print(f"  {n:4}  {field}")
        (out_dir / "matrix.json").write_text(json.dumps(matrix, indent=2) + "\n")
        print(f"wrote {out_dir/'matrix.json'}")
        return 0

    envoy_dir = pathlib.Path(args.envoy_dir)
    # Must be under test/extensions/ for extension config visibility; see harness/README.md.
    if not (envoy_dir / "test" / "extensions" / "inert").exists():
        print(f"harness not grafted into {envoy_dir}. Run `make graft`.", file=sys.stderr)
        return 2

    # Records must be written somewhere the bazel test sandbox can write. On macOS the
    # darwin-sandbox blocks writes to the workspace, so pointing INERT_OUTCOME_PATH at
    # sweep/out/ silently produces zero records while every test still reports as passing.
    # /tmp is writable from inside the sandbox; the file is copied into sweep/out/ afterwards.
    sandbox_path = pathlib.Path(tempfile.gettempdir()) / "inert_sweep_outcomes.jsonl"
    sandbox_path.unlink(missing_ok=True)
    outcome_path = sandbox_path

    if not args.via_bazel:
        missing = sorted({row["target"] for row in matrix
                          if not binary_for(row["target"], envoy_dir).exists()})
        if missing:
            print("built binaries missing for: " + ", ".join(missing), file=sys.stderr)
            print(f"run: cd {envoy_dir} && bazel build //test/extensions/inert:all", file=sys.stderr)
            return 2

    failures: list[dict] = []
    for i, row in enumerate(matrix, 1):
        label = f"{row['field']} {row['variant']}/{row['delivery']}"
        print(f"[{i}/{len(matrix)}] {label}")
        # A single pathological combination must not discard the whole sweep. Records are appended to
        # the outcome file as they are produced, so an exception here costs one combination rather
        # than the hours of work already banked.
        # Record the witness, not just the field and variant. Without it, diagnosing a crash means
        # diffing the matrix against the outcome records to infer which witness produced nothing,
        # which is slow and ambiguous when several witnesses share a name across fields.
        witness_name = row["witness"]["name"] if row["witness"] else "(builtin)"
        witness_origin = row["witness"].get("origin", "?") if row["witness"] else "builtin"
        try:
            ok, err = run_row(row, envoy_dir, outcome_path, via_bazel=args.via_bazel)
        except Exception as exc:  # noqa: BLE001 - deliberately broad; see comment above
            failures.append({"row": label, "witness": witness_name, "origin": witness_origin,
                             "stderr": f"driver exception: {exc}"})
            print(f"    DRIVER ERROR: {exc}")
            continue
        if not ok:
            failures.append({"row": label, "witness": witness_name, "origin": witness_origin,
                             "stderr": err})
            print(f"    FAILED [{witness_name}]: {err.splitlines()[-1] if err else 'unknown'}")

    outcomes = read_outcomes(outcome_path)
    if not outcomes:
        print("WARNING: zero outcome records. If the tests reported as passing, the harness could "
              "not write to INERT_OUTCOME_PATH from inside the bazel sandbox.", file=sys.stderr)
    else:
        shutil.copy(outcome_path, out_dir / "outcomes.jsonl")

    results = verdicts(outcomes)
    origins = origin_index(witness_path)
    report = render(results, convergence_report(outcomes), len(outcomes),
                    detection_by_origin(results, origins))
    (out_dir / "results.md").write_text(report)
    (out_dir / "results.json").write_text(json.dumps(
        {"results": [{**r, "telemetry": dict(r["telemetry"])} for r in results],
         "convergence": convergence_report(outcomes),
         "failures": failures}, indent=2) + "\n")
    print(report)
    if failures:
        print(f"{len(failures)} combinations failed to execute; see results.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
