"""Same-conversation reuse of an approved complete write, through the real hook entry point against a
local stand-in for the review model. State and files live in a private temporary directory."""

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hook import FAKE_HOME, HOOK, Stub, read, verdict  # noqa: E402

CONV = "11111111-2222-4333-8444-555555555555"
OTHER = "99999999-8888-4777-8666-555555555555"
MARKER = "UNIQUE_SCRIPT_BODY_MARKER_7f3a"
SCRIPT = ("import matplotlib\n# " + MARKER + "\n"
          + "".join(f"def panel_{i}():\n    return {i}\n" for i in range(40)))


def load_hook():
    spec = importlib.util.spec_from_file_location("hook_reuse", HOOK)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    return hook


def decision(answer, reason="Test."):
    return [{"name": "submit_verdict", "args": {"decision": answer, "file_read_error": False, "reason": reason}}]


class ReuseTest(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        threading.Thread(target=self.stub.serve_forever, daemon=True).start()
        self.addCleanup(self.stub.server_close)
        self.addCleanup(self.stub.shutdown)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.work = self.tmp / "work"
        self.work.mkdir()
        # Outside the workspace, so writes there are reviewed rather than fast-approved.
        self.scratch = self.tmp / "scratch"
        self.scratch.mkdir()
        self.state_home = self.tmp / "state"
        self.state = self.state_home / "agy-approve-for-me/reviewed-files"
        self.log = self.tmp / "log/decisions.jsonl"
        self.env = {"PATH": os.environ["PATH"], "HOME": str(FAKE_HOME), "XDG_STATE_HOME": str(self.state_home),
                    "AGY_LLM_GATEWAY_URL": f"http://127.0.0.1:{self.stub.server_port}/",
                    "AGY_LLM_GATEWAY_API_KEY": "test-key", "AGY_APPROVE_LOG": str(self.log)}
        self.script = self.scratch / "svg_figs.py"

    def run_hook(self, args, name="run_command", conversation=CONV, **fields):
        event = {"hookEventName": "PreToolUse", "conversationId": conversation, "cwd": str(self.work),
                 "workspacePaths": [str(self.work)], "lastUserInput": "Generate the figures.",
                 "transcriptPath": str(self.tmp / "none.jsonl"),
                 "toolCall": {"name": name, "id": "call_1", "args": args}, **fields}
        result = subprocess.run([sys.executable, "-I", str(HOOK)], input=json.dumps(event), env=self.env,
                                cwd=self.tmp, capture_output=True, text=True, timeout=60, check=True)
        return json.loads(result.stdout)["decision"]

    def write(self, content=SCRIPT, path=None, answer="approve", conversation=CONV, **extra):
        self.stub.replies = [decision(answer)]
        args = {"Path": str(path or self.script), "Content": content, "Overwrite": True, **extra}
        return self.run_hook(args, name="write_file", conversation=conversation)

    def run_script(self, command=None, replies=None, conversation=CONV):
        self.stub.requests.clear()
        self.stub.replies = replies if replies is not None else [verdict()]
        return self.run_hook({"CommandLine": command or f"python3 {self.script}", "BypassSandbox": True},
                             conversation=conversation)

    def entry(self):
        return json.loads(self.log.read_text().splitlines()[-1])

    def context(self, index=0):
        return json.loads(self.stub.requests[index]["body"]["contents"][0]["parts"][0]["text"])

    def responses(self, index=-1):
        body = self.stub.requests[index]["body"]
        return [p["functionResponse"]["response"] for m in body["contents"] for p in m["parts"] if "functionResponse" in p]

    def sent(self):
        return "".join(r["raw_text"] for r in self.stub.requests)

    def memo(self, conversation=CONV):
        return json.loads((self.state / (conversation + ".json")).read_text())["files"]

    def record_and_land(self, content=SCRIPT):
        """An approved complete write, then the host's actual write of the same bytes."""
        self.assertEqual(self.write(content), "auto_approve")
        self.assertEqual(self.entry()["reviewed_file_memo"], "recorded")
        self.script.write_bytes(content.encode("utf-8"))

    # --- recording ---------------------------------------------------------------------------

    def test_approved_complete_write_records_only_path_and_digest_in_private_state(self):
        self.record_and_land()
        files = self.memo()
        self.assertEqual(list(files), [os.path.realpath(self.script)])
        self.assertEqual(files[os.path.realpath(self.script)]["sha256"], hashlib.sha256(SCRIPT.encode()).hexdigest())
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.state / (CONV + ".json")).stat().st_mode), 0o600)
        self.assertNotIn(MARKER, (self.state / (CONV + ".json")).read_text())
        self.assertNotIn(MARKER, self.log.read_text())
        self.assertEqual([p.name for p in self.state.iterdir() if p.name.endswith(".tmp")], [])

    def test_unapproved_unsupported_or_anonymous_writes_are_not_recorded(self):
        for answer, expected in (("ask", "force_ask"), ("deny", "deny")):
            with self.subTest(answer=answer):
                self.assertEqual(self.write(answer=answer), expected)
                self.assertNotIn("reviewed_file_memo", self.entry())
        self.assertFalse(self.state.exists())
        for extra in ({"Append": True}, {"Description": "unknown argument"}, {"TargetFile": str(self.scratch / "x.py")}):
            with self.subTest(extra=extra):
                self.assertEqual(self.write(**extra), "auto_approve")
                self.assertEqual(self.entry()["reviewed_file_memo"], "not recorded: not a complete-content write_file")
        self.stub.replies = [verdict()]
        self.assertEqual(self.run_hook({"Path": str(self.script), "Content": SCRIPT}, name="edit_file"), "auto_approve")
        self.assertNotIn("reviewed_file_memo", self.entry())
        for conversation in ("conv-1", "", None, "../" + CONV):
            with self.subTest(conversation=conversation):
                self.assertEqual(self.write(conversation=conversation), "auto_approve")
                self.assertNotIn("reviewed_file_memo", self.entry())
        self.assertFalse(self.state.exists())
        # A tool approval is not proof of mutation: nothing landed on disk, so there is nothing to reuse.
        self.assertEqual(self.write(), "auto_approve")
        self.assertEqual(self.run_script(), "auto_approve")
        self.assertNotIn("previously_reviewed_files", self.context())

    def test_symlink_target_is_not_recorded(self):
        real = self.scratch / "real.py"
        real.write_text(SCRIPT)
        self.script.symlink_to(real)
        self.assertEqual(self.write(), "auto_approve")
        self.assertEqual(self.entry()["reviewed_file_memo"], "not recorded: symlink or unsupported target")

    def test_paged_write_is_recorded_only_when_every_character_was_delivered(self):
        hook = load_hook()
        content = "".join(f"line {i:05d} " + "x" * 88 + "\n" for i in range(800))  # 80,000 characters
        self.assertGreater(len(json.dumps({"Content": content})), hook.MAX_ACTION_CHARS)
        view = hook.PROPOSED_PREFIX + "Content"
        at = hook.continuation(content, hook.PROPOSED_INLINE_CHARS)
        rest = read(view, StartLine=at["StartLine"], StartChar=at["StartChar"])
        partial = read(view, StartLine=at["StartLine"], StartChar=at["StartChar"], EndLine=at["StartLine"] + 5)
        unseen = "not recorded: complete content was not shown to the review"
        for case, replies, expected in (("head only", [verdict()], unseen),
                                        ("partial remainder", [[partial], verdict()], unseen),
                                        ("whole remainder", [[rest], verdict()], "recorded")):
            with self.subTest(case=case):
                self.stub.requests.clear()
                self.stub.replies = replies
                self.assertEqual(self.run_hook({"Path": str(self.script), "Content": content}, name="write_file"), "auto_approve")
                shown = self.context()["action"]["args"]["Content"]
                self.assertEqual(len(shown["inline_head"]), hook.PROPOSED_INLINE_CHARS)
                self.assertEqual(self.entry()["reviewed_file_memo"], expected)
        self.script.write_text(content)
        self.assertEqual(self.run_script(), "auto_approve")
        self.assertEqual(self.context()["previously_reviewed_files"]["files"][0]["path"], os.path.realpath(self.script))

    # --- reuse -------------------------------------------------------------------------------

    def test_same_conversation_unchanged_file_is_announced_not_resent_and_the_command_is_still_reviewed(self):
        self.record_and_land()
        self.assertEqual(self.run_script(), "auto_approve")
        self.assertEqual(len(self.stub.requests), 1)
        context = self.context()
        listed = context["previously_reviewed_files"]
        self.assertEqual(listed["files"], [{"path": os.path.realpath(self.script),
                                            "sha256": hashlib.sha256(SCRIPT.encode()).hexdigest(),
                                            "bytes": len(SCRIPT.encode())}])
        self.assertIn("not approval of this action", listed["note"])
        # The command itself is the reviewed action, with its ordinary evidence.
        self.assertEqual(context["action"], {"tool": "run_command", "args": {"CommandLine": f"python3 {self.script}", "BypassSandbox": True}})
        self.assertEqual(context["why_reviewed"], "command runs outside the terminal sandbox")
        self.assertNotIn(MARKER, self.sent())
        entry = self.entry()
        self.assertEqual((entry["path"], entry["verdict"]), ("model", "approve"))
        self.assertEqual(entry["reviewed_files_reused"], {"listed": 1, "view_notices": 0})
        # Reuse is content evidence only: the model's verdict on the command still decides.
        for answer, expected in (("deny", "deny"), ("ask", "force_ask")):
            with self.subTest(answer=answer):
                self.assertEqual(self.run_script(replies=[decision(answer)]), expected)
                self.assertIn("previously_reviewed_files", self.context())
        # A failed review is not rescued by a hit either.
        self.stub.requests.clear()
        self.stub.replies = []
        self.stub.reply = "no verdict"
        self.assertEqual(self.run_hook({"CommandLine": f"python3 {self.script}", "BypassSandbox": True}), "force_ask")

    def test_requested_view_gets_a_notice_first_and_content_when_asked_again(self):
        self.record_and_land()
        self.assertEqual(self.run_script("make figures", [[read(self.script)], [read(self.script)], verdict()]), "auto_approve")
        self.assertNotIn("previously_reviewed_files", self.context(0))
        notice = self.responses(1)[0]
        self.assertTrue(notice["previously_reviewed"])
        self.assertNotIn("content", notice)
        self.assertNotIn(MARKER, self.stub.requests[1]["raw_text"])
        self.assertIn(MARKER, self.responses(2)[1]["content"])  # a repeated request is ordinary inspection
        self.assertEqual(self.entry()["reviewed_files_reused"], {"listed": 0, "view_notices": 1})
        # A listed file is already announced, so viewing it returns its content.
        self.assertEqual(self.run_script(replies=[[read(self.script)], verdict()]), "auto_approve")
        self.assertIn(MARKER, self.responses(1)[0]["content"])

    def test_both_protocols_announce_without_resending(self):
        self.record_and_land()
        for protocol in ("genai", "openai"):
            with self.subTest(protocol=protocol):
                self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
                self.assertEqual(self.run_script("make figures", [[read(self.script)], verdict()]), "auto_approve")
                self.assertIn("previously_reviewed", self.stub.requests[1]["raw_text"])
                self.assertNotIn(MARKER, self.sent())

    # --- misses fall back to ordinary inspection ---------------------------------------------

    def assert_ordinary(self, path=None):
        """No listing, and a requested read returns the actual content."""
        self.assertEqual(self.run_script(f"python3 {path or self.script}", [[read(path or self.script)], verdict()]), "auto_approve")
        self.assertNotIn("previously_reviewed_files", self.context())
        return self.responses(1)[0]

    def test_modified_file_misses(self):
        self.record_and_land()
        for changed in (SCRIPT + "print('changed')\n", SCRIPT.replace("return 7", "return 8")):
            with self.subTest(same_size=len(changed) == len(SCRIPT)):
                self.script.write_text(changed)
                self.assertIn(MARKER, self.assert_ordinary()["content"])
                self.assertNotIn("reviewed_files_reused", self.entry())
                # The view request is a miss too, not only the listing.
                self.assertEqual(self.run_script("make figures", [[read(self.script)], verdict()]), "auto_approve")
                self.assertIn(MARKER, self.responses(1)[0]["content"])

    def test_distinct_conversation_misses(self):
        self.record_and_land()
        self.assertEqual(self.run_script(replies=[[read(self.script)], verdict()], conversation=OTHER), "auto_approve")
        self.assertNotIn("previously_reviewed_files", self.context())
        self.assertIn(MARKER, self.responses(1)[0]["content"])
        self.assertEqual(self.run_script(replies=[[read(self.script)], verdict()], conversation="conv-x"), "auto_approve")
        self.assertIn(MARKER, self.responses(1)[0]["content"])

    def test_symlinks_missing_and_special_files_miss(self):
        self.record_and_land()
        alias = self.scratch / "alias_figs.py"
        alias.symlink_to(self.script)
        self.assertIn(MARKER, self.assert_ordinary(alias)["content"])  # requested path is itself a symlink
        # The recorded path replaced by a symlink to identical bytes is not the reviewed regular file.
        moved = self.scratch / "moved.py"
        self.script.rename(moved)
        self.script.symlink_to(moved)
        self.assertEqual(self.run_script(replies=[verdict()]), "auto_approve")
        self.assertNotIn("previously_reviewed_files", self.context())
        self.script.unlink()
        self.assertEqual(self.assert_ordinary()["error_type"], "FileNotFoundError")
        os.mkfifo(self.script)
        self.assertEqual(self.assert_ordinary()["error_type"], "NotRegular")

    def test_corrupt_unreadable_or_shared_state_falls_back_and_is_replaced(self):
        self.record_and_land()
        state = self.state / (CONV + ".json")
        good = state.read_text()
        bad_files = ["{not json", json.dumps([1]), json.dumps({"version": 1, "conversation": OTHER, "files": {}}),
                     good.replace('"version": 1', '"version": 2'), good.replace(hashlib.sha256(SCRIPT.encode()).hexdigest(), "zz"),
                     json.dumps({"version": 1, "conversation": CONV, "files": {"relative/x.py": {"sha256": "0" * 64, "size": 1, "recorded_at": 1}}}),
                     good[:-1] + ', "version": 1}', "x" * (513 * 1024)]
        for text in bad_files:
            with self.subTest(state=text[:40]):
                state.write_text(text)
                self.assertIn(MARKER, self.assert_ordinary()["content"])
                self.assertEqual(self.entry()["reviewed_file_state"], "corrupt")
        state.unlink()
        state.mkdir()
        self.assertIn(MARKER, self.assert_ordinary()["content"])
        state.rmdir()
        # A state directory other users can read is not trusted.
        state.write_text(good)
        self.state.chmod(0o755)
        self.assertIn(MARKER, self.assert_ordinary()["content"])
        self.state.chmod(0o700)
        # Corrupt state is replaced by the next recorded approval, never trusted.
        state.write_text("{not json")
        self.record_and_land()
        self.assertEqual(self.run_script(), "auto_approve")
        self.assertIn("previously_reviewed_files", self.context())

    def test_expired_entries_are_ignored(self):
        hook = load_hook()
        self.record_and_land()
        state = self.state / (CONV + ".json")
        data = json.loads(state.read_text())
        for entry in data["files"].values():
            entry["recorded_at"] -= hook.MEMO_TTL_S + 1
        state.write_text(json.dumps(data))
        self.assertIn(MARKER, self.assert_ordinary()["content"])

    # --- state durability and concurrency ----------------------------------------------------

    def module(self):
        hook = load_hook()
        patcher = mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        return hook

    def test_concurrent_recorders_lose_no_entries(self):
        hook = self.module()
        paths = [f"/tmp/agy-reuse-test/file{i}.py" for i in range(24)]
        errors = []

        def record(path):
            try:
                hook.memo_record(CONV, path, hashlib.sha256(path.encode()).hexdigest(), 1)
            except Exception as error:  # surfaced below
                errors.append(error)
        threads = [threading.Thread(target=record, args=(p,)) for p in paths]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(self.memo()), sorted(paths))
        self.assertEqual([p.name for p in self.state.iterdir() if p.name.endswith(".tmp")], [])
        # Concurrent hook processes recording the same conversation also keep every entry.
        targets = [self.scratch / f"fig{i}.py" for i in range(4)]
        self.stub.reply = verdict()
        procs = []
        for target in targets:
            event = {"hookEventName": "PreToolUse", "conversationId": CONV, "cwd": str(self.work), "workspacePaths": [str(self.work)],
                     "toolCall": {"name": "write_file", "args": {"Path": str(target), "Content": SCRIPT}}}
            procs.append(subprocess.Popen([sys.executable, "-I", str(HOOK)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          env=self.env, text=True))
            procs[-1].stdin.write(json.dumps(event))
            procs[-1].stdin.close()
        for proc in procs:
            self.assertEqual(json.loads(proc.stdout.read())["decision"], "auto_approve")
            proc.wait(60)
            proc.stdout.close()
        self.assertTrue({os.path.realpath(t) for t in targets} <= set(self.memo()))

    def test_held_lock_skips_recording_within_its_bound(self):
        hook = self.module()
        hook.memo_record(CONV, "/tmp/agy-reuse-test/a.py", "0" * 64, 1)
        import fcntl
        fd = os.open(self.state / ".lock", os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            with mock.patch.object(hook, "MEMO_LOCK_WAIT_S", .2):
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    hook.memo_record(CONV, "/tmp/agy-reuse-test/b.py", "1" * 64, 1)
                self.assertLess(time.monotonic() - started, 2)
        finally:
            os.close(fd)
        self.assertEqual(list(self.memo()), ["/tmp/agy-reuse-test/a.py"])

    def test_failed_replace_keeps_previous_state_and_leaves_no_temporary_file(self):
        hook = self.module()
        hook.memo_record(CONV, "/tmp/agy-reuse-test/a.py", "0" * 64, 1)
        before = (self.state / (CONV + ".json")).read_bytes()
        with mock.patch.object(hook.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                hook.memo_record(CONV, "/tmp/agy-reuse-test/b.py", "1" * 64, 1)
        self.assertEqual((self.state / (CONV + ".json")).read_bytes(), before)
        self.assertEqual([p.name for p in self.state.iterdir() if p.name.endswith(".tmp")], [])

    def test_state_is_bounded_and_cleaned(self):
        hook = self.module()
        with mock.patch.object(hook, "MEMO_MAX_ENTRIES", 3):
            for i in range(5):
                hook.memo_record(CONV, f"/tmp/agy-reuse-test/{i}.py", "0" * 64, 1)
            self.assertEqual(sorted(self.memo()), [f"/tmp/agy-reuse-test/{i}.py" for i in (2, 3, 4)])
        old = time.time() - hook.MEMO_TTL_S - 10
        stale = self.state / (OTHER + ".json")
        stale.write_text("{}")
        os.utime(stale, (old, old))
        abandoned = self.state / f".{OTHER}.1.abcd.tmp"
        abandoned.write_text("partial")
        os.utime(abandoned, (old, old))
        unrelated = self.state / "keep-me.txt"
        unrelated.write_text("x")
        with mock.patch.object(hook, "MEMO_MAX_CONVERSATIONS", 3):
            others = [f"{i:08d}-0000-4000-8000-000000000000" for i in range(4)]
            for n, conversation in enumerate(others):
                (self.state / (conversation + ".json")).write_text("{}")
                os.utime(self.state / (conversation + ".json"), (time.time() - 100 + n, time.time() - 100 + n))
            hook.memo_record(CONV, "/tmp/agy-reuse-test/z.py", "0" * 64, 1)
        names = sorted(p.name for p in self.state.iterdir())
        self.assertEqual(names, sorted([".lock", CONV + ".json", "keep-me.txt"] + [c + ".json" for c in others[2:]]))


if __name__ == "__main__":
    unittest.main()
