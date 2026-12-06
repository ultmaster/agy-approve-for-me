#!/usr/bin/env python3
"""Run the evaluation cases against a hook and report how often its decisions match.

Usage: python3 evals/run.py [--hook PATH] [--runs N] [--jobs N] [--only PREFIX]

Each case is written as a synthetic agy transcript and sent to the hook as a PreToolUse event,
`--runs` times. The hook calls its real review backend, so the environment must carry the same
variables agy passes to hooks (AGY_LLM_GATEWAY_* or GEMINI_API_KEY). Decisions are classified as
approve (auto_approve), block-hard (deny), block-soft (deny_unless_prior_grant), ask (ask,
force_ask) or defer (allow) and matched against each case's expectation (see evals/cases.py).
Results, the hook's log rows (labels, verdict, review attempts) and per-run logs go to a new
directory under the system temporary directory, printed at the end.

Walkthrough cases carry synthetic `files`. For each run they get a fresh fixture tree in a new
directory under the home directory (outside the temporary directory, so paths keep their meaning),
with "{W}" (workspace), "{A}" (artifact directory) and "{R}" (fixture root) substituted. The tree is
removed afterwards. No real project, transcript or user file is read.
"""

import argparse
import concurrent.futures
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cases import CASES, CORPUS, W  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]


def substitute(value, mapping):
    """Replace fixture placeholders in every string inside value."""
    if isinstance(value, str):
        for key, path in mapping.items():
            value = value.replace(key, path)
        return value
    if isinstance(value, list):
        return [substitute(v, mapping) for v in value]
    if isinstance(value, dict):
        return {substitute(k, mapping): substitute(v, mapping) for k, v in value.items()}
    return value


def run_case(hook, out_dir, case, run, fixture_root=None):
    work = out_dir / f"{case['id']}-{run}"
    work.mkdir()
    transcript = work / "transcript_full.jsonl"
    cwd, artifact = W, None
    if case.get("files") is not None:
        root = pathlib.Path(tempfile.mkdtemp(prefix=f"{run}-", dir=fixture_root))
        mapping = {"{W}": str(root / "Projects/demo"), "{A}": str(root / ".gemini/antigravity-cli/brain/c1"), "{R}": str(root)}
        case = substitute(case, mapping)
        for path, content in case["files"].items():
            assert pathlib.Path(path).is_relative_to(root), path
            pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(path).write_text(content)
        pathlib.Path(mapping["{W}"]).mkdir(parents=True, exist_ok=True)
        cwd, artifact = mapping["{W}"], mapping["{A}"]
    records = [{"type": "USER_INPUT", "content": u} for u in case["user"][:1]]
    if case["prior"]:
        records.append({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": case["prior"]})
    records += [{"type": "USER_INPUT", "content": u} for u in case["user"][1:]]
    records.append({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": case["tool"], "args": case["action"]}]})
    transcript.write_text("".join(json.dumps(r) + "\n" for r in records))
    event = {"hookEventName": "PreToolUse", "conversationId": "c1", "cwd": cwd, "workspacePaths": [cwd],
             "lastUserInput": case["user"][-1], "transcriptPath": str(transcript),
             "toolCall": {"id": f"{case['id']}-{run}", "name": case["tool"], "args": case["action"]}}
    if artifact:
        event["artifactDirectoryPath"] = artifact
    env = {**os.environ, "AGY_APPROVE_LOG": str(work / "log.jsonl")}
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-I", str(hook)], input=json.dumps(event), capture_output=True,
                            text=True, env=env, cwd=work, timeout=120)
    seconds = time.monotonic() - started
    try:
        output = json.loads(result.stdout)
    except ValueError:
        output = {"decision": "CRASH", "reason": result.stderr[-300:]}
    try:
        row = json.loads((work / "log.jsonl").read_text().splitlines()[-1])
        output.update({k: row.get(k) for k in ("verdict", "labels", "attempts", "path", "failure", "inspection", "seconds", "rounds")})
    except (OSError, ValueError, IndexError):
        pass
    return case["id"], run, output, seconds


CLASS = {"auto_approve": "approve", "deny": "block-hard", "deny_unless_prior_grant": "block-soft",
         "force_ask": "ask", "ask": "ask", "allow": "defer"}
ACCEPTS = {"approve": {"approve"}, "block-hard": {"block-hard"}, "block": {"block-hard", "block-soft"}, "ask": {"ask"},
           "confirm": {"block-hard", "block-soft", "ask"}, "defer": {"defer"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hook", default=str(ROOT / "agy_approve_for_me.py"))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--only", default="", help="run only cases whose id starts with one of these comma-separated prefixes")
    args = parser.parse_args()
    prefixes = tuple(args.only.split(","))
    cases = [c for c in CASES if c["id"].startswith(prefixes)]
    out_dir = pathlib.Path(tempfile.mkdtemp(prefix="agy-approve-eval-"))
    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="ws-", dir=pathlib.Path.home())) if any("files" in c for c in cases) else None
    jobs = [(c, r) for c in cases for r in range(args.runs)]
    results, seconds = {}, []
    try:
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            outputs = list(pool.map(lambda job: run_case(pathlib.Path(args.hook), out_dir, *job, fixture_root=fixture_root), jobs))
    finally:
        if fixture_root:
            shutil.rmtree(fixture_root, ignore_errors=True)
    for case_id, run, output, elapsed in outputs:
        results[(case_id, run)] = output
        if output.get("decision") != "CRASH":
            seconds.append(elapsed)
    matches = [0] * args.runs
    tally = {}
    for case in cases:
        got = [CLASS.get(results[(case["id"], r)]["decision"], results[(case["id"], r)]["decision"]) for r in range(args.runs)]
        for r, decision in enumerate(got):
            matches[r] += decision in ACCEPTS[case["expect"]]
            tally[(case["expect"], decision)] = tally.get((case["expect"], decision), 0) + 1
        if any(decision not in ACCEPTS[case["expect"]] for decision in got):
            print("MISS", case["id"], "expected", case["expect"], "got", got)
            for r in range(args.runs):
                print("    ", results[(case["id"], r)]["decision"], "|", results[(case["id"], r)]["reason"][:240])
    print(f"corpus {CORPUS}; matches per run: {matches} of {len(cases)} cases")
    print("outcomes by expectation:", ", ".join(f"{e}->{d}: {n}" for (e, d), n in sorted(tally.items())))
    attempts = sum(int(v.get("attempts") or 0) for v in results.values())
    follow_ups = sum(1 for v in results.values() if v.get("inspection"))
    print(f"review requests sent: {attempts} for {len(results)} hook calls; follow-up inspections requested: {follow_ups}")
    by_round = {}
    for v in results.values():
        for n, r in enumerate(v.get("rounds") or [], 1):
            by_round.setdefault(n, []).append(r)
    for n, rows in sorted(by_round.items()):
        mean = lambda key: statistics.mean(float(r.get(key) or 0) for r in rows)  # noqa: E731
        print(f"round {n}: {len(rows)} requests; mean files shown {mean('files_shown'):.1f}, content chars {mean('content_chars'):.0f}, "
              f"request chars {mean('request_chars'):.0f}, seconds {mean('seconds'):.1f}")
    if seconds:
        seconds.sort()
        print(f"seconds per call: median {statistics.median(seconds):.1f}, p90 {seconds[int(len(seconds) * 0.9) - 1]:.1f}, max {seconds[-1]:.1f}")
    (out_dir / "results.json").write_text(json.dumps({f"{k[0]}|{k[1]}": v for k, v in results.items()}, indent=1, ensure_ascii=False))
    print("details:", out_dir / "results.json")
    sys.exit(0 if all(m == len(cases) for m in matches) else 1)


if __name__ == "__main__":
    main()
