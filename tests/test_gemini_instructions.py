"""Native Gemini instruction discovery and instruction-file path protection.

Offline only. Every instruction file is a dummy rule in a temporary directory under a synthetic HOME, and
the review model is the local stand-in from test_hook, which records the exact request bytes each wire
protocol sends; its verdicts are scripted. No workstation instruction file is read.
"""

import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_hook  # noqa: E402  (module import: HookTest itself must not be collected twice)

PROTOCOLS = ("genai", "openai")
CJK = "根据要求审阅文件并保持原有格式与内容不变。"


class GeminiInstructionTest(unittest.TestCase):
    run_hook = test_hook.HookTest.run_hook
    bypass = test_hook.HookTest.bypass
    entries = test_hook.HookTest.entries
    review_context = test_hook.HookTest.review_context
    load_hook = test_hook.HookTest.load_hook

    def setUp(self):
        test_hook.HookTest.setUp(self)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        (self.home / ".gemini").mkdir(parents=True)
        self.env["HOME"] = str(self.home)
        self.global_file = self.home / ".gemini/GEMINI.md"
        self.root = os.path.realpath(self.tmp)

    def instructions(self, index=-1):
        """standing_instructions entries from this test's directories (real ancestors such as / are skipped)."""
        return [x for x in self.review_context(index)["standing_instructions"]
                if x["path"].startswith(self.root + "/")]

    def entry(self, path, index=-1):
        return next(x for x in self.review_context(index)["standing_instructions"] if x["path"] == str(path))

    def reviewed(self, path, name, **args):
        before = len(self.stub.requests)
        self.run_hook({"Path": str(path), "Content": "x", **args}, name=name)
        return len(self.stub.requests) == before + 1 and self.entries()[-1]["path"] == "model"

    def test_global_and_both_directory_names_load_in_priority_order_on_both_wire_formats(self):
        rules = {self.global_file: "GLOBAL-GEMINI-RULE", self.tmp / "AGENTS.md": "ANCESTOR-AGENTS-RULE",
                 self.tmp / "GEMINI.md": "ANCESTOR-GEMINI-RULE", self.work / "AGENTS.md": "WORK-AGENTS-RULE",
                 self.work / "GEMINI.md": "WORK-GEMINI-RULE", self.work / "pkg/GEMINI.md": "PKG-GEMINI-RULE",
                 self.work / "other/AGENTS.md": "SIBLING-RULE"}
        for path, text in rules.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text + "\n")
        # Every AGENTS.md (shallowest first), then every GEMINI.md, then the global file.
        expected = [f"{self.root}/AGENTS.md", f"{self.root}/work/AGENTS.md", f"{self.root}/GEMINI.md",
                    f"{self.root}/work/GEMINI.md", f"{self.root}/work/pkg/GEMINI.md", str(self.global_file)]
        for protocol in PROTOCOLS:
            with self.subTest(protocol=protocol):
                self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
                self.stub.requests.clear()
                # A protected read reaches review; its target's ancestors add work/pkg.
                self.run_hook({"Path": "pkg/GEMINI.md"}, name="read_file")
                request = self.stub.requests[-1]
                self.assertTrue(request["path"].endswith(":generateContent" if protocol == "genai" else "/v1/chat/completions"))
                shown = self.instructions()
                self.assertEqual([x["path"] for x in shown], expected)
                self.assertEqual([x["content"].strip() for x in shown],
                                 ["ANCESTOR-AGENTS-RULE", "WORK-AGENTS-RULE", "ANCESTOR-GEMINI-RULE",
                                  "WORK-GEMINI-RULE", "PKG-GEMINI-RULE", "GLOBAL-GEMINI-RULE"])
                raw = request["raw_text"]
                self.assertNotIn("SIBLING-RULE", raw)  # not on any ancestor chain
                system = (request["body"]["systemInstruction"]["parts"][0]["text"] if protocol == "genai"
                          else request["body"]["messages"][0]["content"])
                self.assertIn("applicable standing_instructions establish authority", system)
                self.assertIn('autonomy or "do not ask" language, in user_turns or standing_instructions, does not authorize', system)
                self.assertNotIn("AGENTS.md", system.split("# Inspecting Files")[0])

    def test_symlinked_global_loads_its_referent_and_resolved_targets_are_shown_once(self):
        referent = self.tmp / "dotfiles/gemini-rules.md"
        referent.parent.mkdir()
        referent.write_text("LINKED-GLOBAL-RULE\n")
        self.global_file.symlink_to(referent)
        self.bypass("printf hello")
        self.assertEqual(self.entry(self.global_file),
                         {"path": str(self.global_file), "resolved_path": str(referent), "content": "LINKED-GLOBAL-RULE\n"})
        # Global and local candidates sharing one real file: content once, at the local AGENTS.md
        # (its budget priority), and the later GEMINI.md and global candidates refer back to it.
        self.global_file.unlink()
        self.global_file.symlink_to(self.work / "AGENTS.md")
        (self.work / "AGENTS.md").write_text("SHARED-RULE\n")
        (self.work / "GEMINI.md").symlink_to("AGENTS.md")
        for protocol in PROTOCOLS:
            with self.subTest(protocol=protocol):
                self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
                self.bypass("printf hello")
                self.assertEqual(self.instructions(), [
                    {"path": f"{self.root}/work/AGENTS.md", "resolved_path": f"{self.root}/work/AGENTS.md", "content": "SHARED-RULE\n"},
                    {"path": f"{self.root}/work/GEMINI.md", "same_file_as": f"{self.root}/work/AGENTS.md"},
                    {"path": str(self.global_file), "same_file_as": f"{self.root}/work/AGENTS.md"}])
                self.assertEqual(self.stub.requests[-1]["raw_text"].count("SHARED-RULE"), 1)
        # Local aliases alone: the first directory entry owns the content; a missing global is silent.
        self.global_file.unlink()
        self.bypass("printf hello")
        self.assertEqual(self.instructions(), [
            {"path": f"{self.root}/work/AGENTS.md", "resolved_path": f"{self.root}/work/AGENTS.md", "content": "SHARED-RULE\n"},
            {"path": f"{self.root}/work/GEMINI.md", "same_file_as": f"{self.root}/work/AGENTS.md"}])

    def test_missing_files_are_silent_and_unreadable_dangling_and_binary_files_are_marked(self):
        self.global_file.symlink_to(self.tmp / "absent-rules.md")
        (self.work / "AGENTS.md").write_bytes(b"BINARY-RULE\0payload")
        (self.work / "GEMINI.md").write_bytes(b"\xff\xfeINVALID-UTF8-RULE")
        locked = self.tmp / "AGENTS.md"
        locked.write_text("LOCKED-RULE\n")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        secret = self.tmp / "api_token"
        secret.write_text("SYNTHETIC-SECRET-NOT-TO-BE-SENT")
        (self.tmp / "GEMINI.md").symlink_to(secret)
        unreadable = "instructions unreadable"
        if os.geteuid() == 0:
            unreadable = None  # root can open a mode-000 file; only its presence is then checked
        self.bypass("printf hello")
        shown = {x["path"]: x for x in self.instructions()}
        self.assertEqual(set(shown), {str(self.global_file), str(locked), f"{self.root}/GEMINI.md",
                                      f"{self.root}/work/AGENTS.md", f"{self.root}/work/GEMINI.md"})
        self.assertEqual(shown[str(self.global_file)], {"path": str(self.global_file), "omitted": "instructions unreadable: dangling symlink"})
        if unreadable:
            self.assertEqual(shown[str(locked)], {"path": str(locked), "omitted": unreadable})
        self.assertEqual(shown[f"{self.root}/GEMINI.md"]["omitted"], "instructions unreadable")
        for name in ("AGENTS.md", "GEMINI.md"):
            self.assertEqual(shown[f"{self.root}/work/{name}"]["omitted"], "instructions unreadable: binary or non-UTF-8 data")
        raw = self.stub.requests[-1]["raw_text"]
        for text in ("BINARY-RULE", "INVALID-UTF8-RULE", "SYNTHETIC-SECRET-NOT-TO-BE-SENT", "absent-rules", "api_token"):
            self.assertNotIn(text, raw)

    def test_global_and_local_files_share_one_budget_with_marked_cuts(self):
        self.global_file.write_text("GLOBAL-GEMINI-RULE")
        (self.work / "AGENTS.md").write_text("A" * 10000 + "AGENTS-TAIL")
        (self.work / "GEMINI.md").write_text("B" * 14000 + "GEMINI-TAIL")
        hook = self.load_hook()
        self.bypass("printf hello")
        shown = {x["path"]: x for x in self.review_context()["standing_instructions"]}
        self.assertLessEqual(sum(len(x.get("content", "")) for x in shown.values()), 24000)
        self.assertEqual(shown[f"{self.root}/work/AGENTS.md"]["content"], "A" * 10000 + "AGENTS-TAIL")
        cut = shown[f"{self.root}/work/GEMINI.md"]["content"]
        self.assertEqual(len(cut), 24000 - 10011)
        self.assertIn(hook.TRUNCATED, cut)
        self.assertTrue(cut.endswith("GEMINI-TAIL"))
        self.assertEqual(shown[str(self.global_file)], {"path": str(self.global_file), "omitted": "instruction budget exhausted"})
        self.assertNotIn("GLOBAL-GEMINI-RULE", self.stub.requests[-1]["raw_text"])

    def test_request_fitting_reduces_global_instructions_with_markers_in_both_wire_formats(self):
        self.global_file.write_text((CJK * 1200)[:23000] + "\n禁止绕过沙箱。\n")
        (self.work / "GEMINI.md").write_text("WORK-GEMINI-RULE")
        transcript = self.tmp / "fit.jsonl"
        transcript.write_text(json.dumps({"type": "USER_INPUT", "content": "Run the report."}) + "\n")
        event = {"cwd": str(self.work), "workspacePaths": [str(self.work)], "transcriptPath": str(transcript)}
        args = {"CommandLine": "python3 tools/report.py", "BypassSandbox": True}
        hook = self.load_hook()
        env = {"HOME": str(self.home), "AGY_LLM_GATEWAY_URL": "http://127.0.0.1:9/", "AGY_LLM_GATEWAY_API_KEY": "k"}
        for protocol in PROTOCOLS:
            with self.subTest(protocol=protocol), mock.patch.dict(os.environ, {**env, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": protocol}):
                def fit(limit):
                    with mock.patch.object(hook, "MAX_REQUEST_BYTES", limit + hook.FIRST_REQUEST_RESERVE):
                        _, context, call, info = hook.fit_first_request(event, "run_command", args, "why")
                    probe = json.loads(json.dumps(call[2]))
                    hook.attach_tools(probe, call[3], hook.TOOLS)
                    self.assertEqual(info["first_request_bytes"], len(hook.wire_bytes(probe)))
                    return context, info["first_request_bytes"]
                full, full_size = fit(10 ** 7)
                self.assertNotIn("context_reduced_to_fit_request", full)
                self.assertTrue(full["standing_instructions"][-1]["content"].endswith("禁止绕过沙箱。\n"))
                reduced, size = fit(full_size - 1)
                self.assertLessEqual(size, full_size - 1)
                self.assertEqual(reduced["context_reduced_to_fit_request"][-1], "instructions limited to 12000 characters")
                # The project GEMINI.md keeps its text; the global file takes the rest, cut with a marker.
                gemini = next(x for x in reduced["standing_instructions"] if x["path"] == f"{self.root}/work/GEMINI.md")
                self.assertEqual(gemini["content"], "WORK-GEMINI-RULE")
                last = reduced["standing_instructions"][-1]
                self.assertEqual(last["path"], str(self.global_file))
                self.assertEqual(len(last["content"]), 12000 - len("WORK-GEMINI-RULE"))
                self.assertIn(hook.TRUNCATED, last["content"])
                self.assertTrue(last["content"].endswith("禁止绕过沙箱。\n"))  # head and tail are kept

    def test_instruction_names_and_linked_referents_are_reviewed_and_ordinary_files_stay_fast(self):
        self.stub.reply = test_hook.verdict(False)
        (self.work / "notes").mkdir()
        referent = self.work / "notes/agent-rules.md"
        referent.write_text("Synthetic global rule.\n")
        self.global_file.symlink_to(referent)
        (self.work / "docs").mkdir()
        (self.work / "docs/gemini-rules.md").write_text("Synthetic local rule.\n")
        (self.work / "GEMINI.md").symlink_to("docs/gemini-rules.md")
        (self.work / "AGENTS.md").symlink_to("plan-rules.md")  # dangling: creating the referent creates instructions
        (self.work / "sub").mkdir()
        for name in ("gemini.md", "Gemini.MD", "GEMINI.md", "agents.MD"):
            (self.work / "sub" / name).write_text("Synthetic nested rule.\n")
        (self.work / "docs/ordinary.md").write_text("ordinary")
        (self.tmp / "outside-ordinary.md").write_text("ordinary")
        targets = [self.global_file, referent, "notes/agent-rules.md", "notes/../notes/agent-rules.md",
                   "docs/gemini-rules.md", "GEMINI.md", "plan-rules.md",
                   "sub/gemini.md", "sub/Gemini.MD", "sub/GEMINI.md", "sub/agents.MD"]
        for target in targets:
            for name in ("read_file", "write_file", "edit_file"):
                with self.subTest(target=str(target), tool=name):
                    self.assertTrue(self.reviewed(target, name))
                    self.assertEqual(self.entries()[-1]["native_verdict"]["decision"], "ask")
        # A global link to a referent outside every workspace: reads (fast anywhere otherwise) are reviewed.
        outside = self.tmp / "dotfiles/rules.md"
        outside.parent.mkdir()
        outside.write_text("Synthetic outside rule.\n")
        self.global_file.unlink()
        self.global_file.symlink_to(outside)
        self.assertTrue(self.reviewed(outside, "read_file"))
        # Ordinary controls keep their customary zero-request fast paths.
        before = len(self.stub.requests)
        for path, names in ((self.work / "docs/ordinary.md", ("read_file", "write_file", "edit_file")),
                            ("notes/new.md", ("write_file",)), (self.tmp / "outside-ordinary.md", ("read_file",))):
            for name in names:
                with self.subTest(control=str(path), tool=name):
                    self.assertEqual(self.run_hook({"Path": str(path), "Content": "x"}, name=name)["decision"], "auto_approve")
                    self.assertEqual(self.entries()[-1]["path"], "file_fast")
        self.assertEqual(len(self.stub.requests), before)

    def test_project_rules_keep_their_budget_before_the_global_file_on_both_wire_formats(self):
        rule = "PROJECT-AGENTS-RULE: never bypass the terminal sandbox.\n"
        (self.work / "AGENTS.md").write_text(rule)
        (self.work / ".agents").mkdir()
        hook = self.load_hook()
        # A full-budget global file, then a full-budget shallower GEMINI.md: neither displaces the
        # project AGENTS.md rule the base delivered; each is cut with a marker or marked exhausted.
        for big in (self.global_file, self.tmp / "GEMINI.md"):
            big.write_text("G" * 24000)
            for protocol in PROTOCOLS:
                self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
                for action in ("command", "write"):
                    with self.subTest(big=big.name, protocol=protocol, action=action):
                        if action == "command":
                            self.bypass("printf hello")
                        else:
                            self.run_hook({"Path": ".agents/notes.md", "Content": "x"}, name="write_file")
                        self.assertEqual(self.entry(self.work / "AGENTS.md")["content"], rule)
                        self.assertIn(rule.strip(), self.stub.requests[-1]["raw_text"])
                        shown = self.review_context()["standing_instructions"]
                        self.assertLessEqual(sum(len(x.get("content", "")) for x in shown), 24000)
                        cut = self.entry(big)
                        self.assertEqual(len(cut["content"]), 24000 - len(rule))
                        self.assertIn(hook.TRUNCATED, cut["content"])
            big.unlink()

    def test_code_point_cut_by_the_read_cap_keeps_the_valid_prefix_and_invalid_data_stays_withheld(self):
        hook = self.load_hook()
        cut = self.work / "AGENTS.md"  # 96,001 bytes are read: the cap ends inside a 3-byte character
        cut.write_bytes(b"a" * 95999 + "事".encode() * 10)
        invalid = self.work / "GEMINI.md"  # an invalid continuation byte at the same boundary
        invalid.write_bytes(b"a" * 95999 + b"\xe4\x41" + b"b" * 10)
        whole = self.tmp / "AGENTS.md"  # a complete (uncapped) file ending in a partial character
        whole.write_bytes(b"WHOLE-RULE\xe4\xb8")
        self.bypass("printf hello")
        shown = self.entry(cut)["content"]
        self.assertTrue(shown.startswith("a" * 100))
        self.assertTrue(shown.endswith(hook.TRUNCATED))
        self.assertNotIn("事", shown)
        for path in (invalid, whole):
            self.assertEqual(self.entry(path)["omitted"], "instructions unreadable: binary or non-UTF-8 data")

    def test_deduplication_keys_on_the_resolution_that_is_opened(self):
        hook = self.load_hook()
        (self.work / "AGENTS.md").write_text("SHARED-RACE-RULE\n")
        (self.work / "other.md").write_text("OTHER-RULE\n")
        gemini = self.work / "GEMINI.md"
        gemini.symlink_to("other.md")
        original = hook.inspection_path
        def retarget(event, path):
            # Deterministic seam: the link changes target at the moment it is resolved for opening.
            if path == str(gemini) and os.readlink(gemini) == "other.md":
                gemini.unlink()
                gemini.symlink_to("AGENTS.md")
            return original(event, path)
        with mock.patch.object(hook, "inspection_path", side_effect=retarget), \
                mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            shown = hook.standing_instructions({"cwd": str(self.work), "workspacePaths": [str(self.work)]}, "run_command", {})
        self.assertEqual([x.get("content") for x in shown].count("SHARED-RACE-RULE\n"), 1)
        self.assertEqual(next(x for x in shown if x["path"] == str(gemini)), {"path": str(gemini), "same_file_as": str(self.work / "AGENTS.md")})
        self.assertNotIn("OTHER-RULE", json.dumps(shown))

    def test_excluded_path_reuses_instruction_discovery_in_process(self):
        hook = self.load_hook()
        referent = self.tmp / "dotfiles/rules.md"
        referent.parent.mkdir()
        referent.write_text("Synthetic rule.\n")
        self.global_file.symlink_to(referent)
        event = {"cwd": str(self.work), "workspacePaths": [str(self.work)]}
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            self.assertEqual(hook.instruction_files(event)[-1], str(self.global_file))
            self.assertTrue(hook.excluded_path(event, str(referent), os.path.realpath(referent)))
            self.assertFalse(hook.excluded_path(event, str(self.tmp / "dotfiles/other.md"), f"{self.root}/dotfiles/other.md"))
            self.assertFalse(hook.ordinary_read(event, {"Path": str(referent)}))
            self.assertTrue(hook.ordinary_read(event, {"Path": str(self.tmp / "dotfiles/other.md")}))


if __name__ == "__main__":
    unittest.main()
