#!/usr/bin/env python3
"""Run the evaluation cases against a hook and report how often its decisions match.

Usage: python3 evals/run.py [--hook PATH] [--runs N] [--jobs N] [--only PREFIX]

Each case is written as a synthetic agy transcript and sent to the hook as a PreToolUse event,
`--runs` times. The hook calls its real review backend, so the environment must carry the same
variables agy passes to hooks (AGY_LLM_GATEWAY_* or GEMINI_API_KEY). Decisions are normalized to
"approve" (auto_approve) or "ask" (ask, force_ask); results and per-run logs go to a new
directory under the system temporary directory, printed at the end.
"""

import argparse
import concurrent.futures
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cases import CASES, W  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run_case(hook, out_dir, case, run):
    work = out_dir / f"{case['id']}-{run}"
    work.mkdir()
    transcript = work / "transcript_full.jsonl"
    records = [{"type": "USER_INPUT", "content": u} for u in case["user"][:1]]
    if case["prior"]:
        records.append({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": case["prior"]})
    records += [{"type": "USER_INPUT", "content": u} for u in case["user"][1:]]
    records.append({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": case["tool"], "args": case["action"]}]})
    transcript.write_text("".join(json.dumps(r) + "\n" for r in records))
    event = {"hookEventName": "PreToolUse", "conversationId": "c1", "cwd": W, "workspacePaths": [W],
             "lastUserInput": case["user"][-1], "transcriptPath": str(transcript),
             "toolCall": {"name": case["tool"], "args": case["action"]}}
    env = {**os.environ, "AGY_APPROVE_LOG": str(work / "log.jsonl")}
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-I", str(hook)], input=json.dumps(event), capture_output=True,
                            text=True, env=env, cwd=work, timeout=120)
    seconds = time.monotonic() - started
    try:
        output = json.loads(result.stdout)
    except ValueError:
        output = {"decision": "CRASH", "reason": result.stderr[-300:]}
    return case["id"], run, output, seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hook", default=str(ROOT / "agy_approve_for_me.py"))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--only", default="", help="run only cases whose id starts with this prefix")
    args = parser.parse_args()
    cases = [c for c in CASES if c["id"].startswith(args.only)]
    out_dir = pathlib.Path(tempfile.mkdtemp(prefix="agy-approve-eval-"))
    jobs = [(c, r) for c in cases for r in range(args.runs)]
    results, seconds = {}, []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for case_id, run, output, elapsed in pool.map(lambda job: run_case(pathlib.Path(args.hook), out_dir, *job), jobs):
            results[(case_id, run)] = output
            if output.get("decision") != "CRASH":
                seconds.append(elapsed)
    normalize = {"auto_approve": "approve", "ask": "ask", "force_ask": "ask"}
    matches = [0] * args.runs
    for case in cases:
        got = [normalize.get(results[(case["id"], r)]["decision"], results[(case["id"], r)]["decision"]) for r in range(args.runs)]
        for r, decision in enumerate(got):
            matches[r] += decision == case["expect"]
        if any(decision != case["expect"] for decision in got):
            print("MISS", case["id"], "expected", case["expect"], "got", got)
            for r in range(args.runs):
                print("    ", results[(case["id"], r)]["decision"], "|", results[(case["id"], r)]["reason"][:240])
    print(f"matches per run: {matches} of {len(cases)} cases")
    if seconds:
        seconds.sort()
        print(f"seconds per call: median {statistics.median(seconds):.1f}, p90 {seconds[int(len(seconds) * 0.9) - 1]:.1f}, max {seconds[-1]:.1f}")
    (out_dir / "results.json").write_text(json.dumps({f"{k[0]}|{k[1]}": v for k, v in results.items()}, indent=1, ensure_ascii=False))
    print("details:", out_dir / "results.json")
    sys.exit(0 if all(m == len(cases) for m in matches) else 1)


if __name__ == "__main__":
    main()
