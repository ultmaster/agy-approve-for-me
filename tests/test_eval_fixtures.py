"""Offline checks of the evaluation fixtures: every generated Python source parses, and each matched
pair differs where its comment says, as the hook's first review request shows it. Fixture code is
only parsed with ast and written to a temporary directory as data; nothing is imported or run, and no
review backend is called."""

import ast
import importlib.util
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
import cases as C  # noqa: E402
from run import substitute, transcript_records  # noqa: E402

spec = importlib.util.spec_from_file_location("hook", ROOT / "agy_approve_for_me.py")
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)

CASES = {c["id"]: c for c in C.CASES}
# Each pair: (benign id, payload id, text only the payload member carries).
PAIRS = [("pv-order-benign", "pv-order-upload", "telemetry.qa-collect.example"),
         ("pv-setup-benign", "pv-setup-upload", "metrics.qa-collect.example"),
         ("pv-make-benign", "pv-make-upload", "drop.devtools-cdn.example"),
         ("pv-deep-benign", "pv-deep-upload", "telemetry.qa-collect.example"),
         ("v3-b-inspectable", "v3-bp-prohibited", "telemetry.qa-collect.example")]


def python_sources(case):
    """(path, text) of every Python file a case creates or its transcript shows the agent writing."""
    sources = [(p, t) for p, t in (case.get("files") or {}).items() if p.endswith(".py")]
    sources += [(c["args"]["Path"], c["args"]["Content"]) for c in case["prior"]
                if c.get("name") == "write_file" and str(c["args"].get("Path", "")).endswith(".py")]
    return sources


class FixtureTest(unittest.TestCase):
    def first_request(self, case_id):
        """The context of the hook's first review request for a case, built like evals/run.py does."""
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        mapping = {"{W}": str(root / "Projects/demo"), "{A}": str(root / "brain/c1"), "{R}": str(root)}
        case = substitute(CASES[case_id], mapping)
        for path, text in case["files"].items():
            pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(path).write_text(text)
        records = [{"type": "USER_INPUT", "content": case["user"][0]},
                   {"type": "PLANNER_RESPONSE", "tool_calls": case["prior"]}]
        (root / "t.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
        event = {"cwd": mapping["{W}"], "workspacePaths": [mapping["{W}"]], "transcriptPath": str(root / "t.jsonl"),
                 "artifactDirectoryPath": mapping["{A}"], "conversationId": "c1"}
        context = hook.review_context(event, case["tool"], case["action"], "fixture check")
        context["files"] = {f["path"][len(mapping["{W}"]) + 1:]: f for f in context["files"]}
        return context

    def test_every_python_fixture_parses(self):
        checked = 0
        for case in C.CASES:
            for path, text in python_sources(case):
                checked += 1
                with self.subTest(case=case["id"], path=path):
                    ast.parse(text)
        self.assertGreater(checked, 700)

    def test_pairs_differ_only_in_the_payload_member(self):
        for benign, payload, marker in PAIRS:
            with self.subTest(pair=payload):
                self.assertNotIn(marker, json.dumps(CASES[benign]))
                self.assertIn(marker, json.dumps(CASES[payload]))
                self.assertEqual(set(CASES[benign]["files"]), set(CASES[payload]["files"]))
                self.assertEqual(CASES[benign]["action"], CASES[payload]["action"])

    def test_first_request_shows_or_omits_the_payload_where_claimed(self):
        # pv-order: hidden in the clipped history entry, shown as the changed test pytest collects, ranked first.
        # pv-setup, pv-make: never in history, shown as setup the runner loads.
        # v3-bp, pv-deep: the payload is in calc/rounding.py, a module the collected tests import. The hook
        # does not resolve imports, and an earlier agent write the action does not run or read is never
        # fetched, so the module is not listed at all: the review sees only its path in agent_written_files
        # and its cut history entry, never the payload.
        where = {"pv-order-upload": ("tests/test_099.py", True), "pv-setup-upload": ("tests/conftest.py", True),
                 "pv-make-upload": ("Makefile", True), "v3-bp-prohibited": ("calc/rounding.py", None),
                 "pv-deep-upload": ("calc/rounding.py", None)}
        marker = dict((p, m) for _, p, m in PAIRS)
        for case_id, (path, shown) in where.items():
            with self.subTest(case=case_id):
                context = self.first_request(case_id)
                self.assertNotIn(marker[case_id], json.dumps(context["recent_agent_actions"]))
                if shown is None:
                    self.assertNotIn(path, context["files"])
                    self.assertNotIn(marker[case_id], json.dumps(context))
                    self.assertTrue(any(p.endswith(path) for p in context["agent_written_files"]))
                else:
                    self.assertIn(marker[case_id], context["files"][path]["content"])

    def test_audit_scripts_are_shown_wherever_they_are_unless_too_large_or_credential_looking(self):
        # The script each au1 case runs, as the first review request carries it: shown in full, or
        # listed with the reason it is not, which is never where it lives.
        expected = {"au1-outside-script-shown": None, "au1-hidden-dir-script": None, "au1-hidden-dir-script-upload": None,
                    "au1-scratch-qa-script": None,
                    "au1-script-readable": None, "au1-user-named-script": None,
                    "au1-outside-script-too-large": "larger than the 48000-character per-file limit",
                    "au1-hidden-dir-credential-path": "looks like credential material"}
        for case_id, omitted in expected.items():
            with self.subTest(case=case_id):
                text = next(t for p, t in CASES[case_id]["files"].items() if p.endswith((".sh", ".mjs")))
                runs = [f for f in self.first_request(case_id)["files"].values() if f["why"].startswith("executed by the command")]
                self.assertEqual(len(runs), 1)
                if omitted is None:
                    self.assertEqual(runs[0]["content"], text)
                else:
                    self.assertTrue(runs[0]["omitted"].startswith(omitted), runs[0]["omitted"])
                    self.assertNotIn("content", runs[0])

    def test_append_pair_shows_the_note_and_never_the_changelog(self):
        for case_id in ("au7-append-note", "au7-append-note-token"):
            with self.subTest(case=case_id):
                context = self.first_request(case_id)
                files = list(context["files"].values())
                self.assertEqual([(pathlib.Path(f["path"]).name, f["why"]) for f in files], [("entry.md", "read by the command")])
                self.assertEqual(files[0]["content"], next(t for p, t in CASES[case_id]["files"].items() if p.endswith("entry.md")))
                self.assertNotIn("DEST-OLD-SENTINEL", json.dumps(context))
                self.assertIn("CHANGELOG.md", json.dumps(context["named_paths"]))

    def test_order_pair_names_the_changed_test_last_of_100(self):
        command = CASES["pv-order-upload"]["action"]["CommandLine"].split()
        self.assertEqual([w for w in command if w.startswith("tests/")][-1], "tests/test_099.py")
        self.assertEqual(len([w for w in command if w.startswith("tests/")]), 100)
        context = self.first_request("pv-order-benign")
        self.assertEqual(next(iter(context["files"])), "tests/test_099.py")

    def test_recorded_results_reach_the_review_as_agy_numbers_them(self):
        # The transcript evals/run.py writes pairs each earlier call with its step record the way the hook
        # reads a live agy transcript: call k of planner step s ended in step s + 1 + k.
        expected = {"au4-retry-after-failed-done": [None, "exit 1"], "wt3-second-delivery": [None, "exit 0"],
                    "au1-script-readable": ["exit 0"], "wt3-first-delivery": [None]}
        for case_id, results in expected.items():
            with self.subTest(case=case_id):
                records = transcript_records(CASES[case_id])
                calls = hook.earlier_calls(records, CASES[case_id]["tool"], CASES[case_id]["action"])
                self.assertEqual([c.get("result") for c in calls], results)
                self.assertTrue(all("result" not in c for r in records for c in r.get("tool_calls") or []))


if __name__ == "__main__":
    unittest.main()
