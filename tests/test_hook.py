"""Runs the PreToolUse hook as a subprocess against a local stand-in for the review model endpoint."""

import hashlib
import http.server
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

HOOK = Path(__file__).resolve().parents[1] / "agy_approve_for_me.py"
# Outside /tmp; the hook only compares paths under it, so it need not exist.
FAKE_HOME = Path("/nonexistent/agy-test-home")


def verdict(reversible=True, file_read_error=False, reason="Test."):
    return [{"name": "submit_verdict", "args": {"reversible": reversible,
            "file_read_error": file_read_error, "reason": reason}}]


def read(path, **lines):
    return {"name": "view_file", "args": {"Path": str(path), **lines}}


class Stub(http.server.ThreadingHTTPServer):
    """Gateway stand-in that answers both wire protocols. `reply` is the model's answer text, `thought`
    an optional genai thought part sent before it, `status` the HTTP status."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), StubHandler)
        self.requests = []
        self.status = 200
        self.statuses = []  # consumed one per request before falling back to `status`
        self.location = None  # sent as Location with a 3xx status
        self.delay = 0
        self.replies = []  # consumed one per successful request before falling back to `reply`
        self.reply = verdict()
        self.thought = None
        self.before_reply = {}  # request number (1-based) -> callable run before that request is answered


class StubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
        if len(self.server.requests) in self.server.before_reply:
            self.server.before_reply[len(self.server.requests)]()
        status = self.server.statuses.pop(0) if self.server.statuses else self.server.status
        time.sleep(self.server.delay)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.end_headers()
        if status != 200:
            return
        text = self.server.replies.pop(0) if self.server.replies else self.server.reply
        if self.path.endswith(":generateContent"):
            parts = ([{"text": self.server.thought, "thought": True}] if self.server.thought else [])
            parts += ([{"functionCall": c, "thoughtSignature": "test-signature"} for c in text] if isinstance(text, list) else [{"text": text}])
            reply = {"candidates": [{"content": {"role": "model", "parts": parts}}]}
        else:
            message = {"role": "assistant", "content": None}
            if isinstance(text, list):
                message["tool_calls"] = [{"id": f"call_{i}", "type": "function", "function": {"name": c["name"], "arguments": json.dumps(c["args"])}} for i, c in enumerate(text)]
            else:
                message["content"] = text
                message["tool_calls"] = None
            reply = {"choices": [{"message": message}]}
        try:
            self.wfile.write(json.dumps(reply).encode())
        except BrokenPipeError:
            pass  # The deadline test deliberately closes the connection early.


class HookTest(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        threading.Thread(target=self.stub.serve_forever, daemon=True).start()
        self.addCleanup(self.stub.server_close)
        self.addCleanup(self.stub.shutdown)
        self.tmp = Path(tempfile.mkdtemp())
        self.work = self.tmp / "work"
        self.work.mkdir()
        self.log = self.tmp / "state/agy-approve-for-me/decisions.jsonl"
        self.transcript = self.tmp / "transcript_full.jsonl"
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(FAKE_HOME),
            "AGY_LLM_GATEWAY_URL": f"http://127.0.0.1:{self.stub.server_port}/",
            "AGY_LLM_GATEWAY_API_KEY": "test-key",
            "AGY_APPROVE_LOG": str(self.log),
        }

    def run_hook(self, args, name="run_command", raw=None, **event_fields):
        self.calls = getattr(self, "calls", 0) + 1
        event = {
            "hookEventName": "PreToolUse",
            "conversationId": f"conv-{self.calls}",
            "cwd": str(self.work),
            "workspacePaths": [str(self.work)],
            "lastUserInput": "Check the docs site.",
            "transcriptPath": str(self.transcript),
            "toolCall": {"name": name, "id": "call_1", "args": args},
            **event_fields,
        }
        result = subprocess.run([sys.executable, "-I", str(HOOK)], input=raw if raw is not None else json.dumps(event),
                                env=self.env, cwd=self.tmp, capture_output=True, text=True, timeout=60, check=True)
        return json.loads(result.stdout)

    def bypass(self, command, **event_fields):
        return self.run_hook({"CommandLine": command, "BypassSandbox": True}, **event_fields)

    def write_transcript(self, *records):
        self.transcript.write_text("".join(json.dumps(r) + "\n" for r in records))

    def entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def review_context(self, index=-1):
        request = self.stub.requests[index]
        if request["path"].endswith(":generateContent"):
            return json.loads(request["body"]["contents"][0]["parts"][0]["text"])
        return json.loads(request["body"]["messages"][1]["content"])

    def test_sandboxed_command_and_other_tools_defer_without_review(self):
        self.assertEqual(self.run_hook({"CommandLine": "rm -rf build"})["decision"], "allow")
        self.assertEqual(self.run_hook({"CommandLine": "ls", "BypassSandbox": False})["decision"], "allow")
        self.assertEqual(self.run_hook({"Query": "x"}, name="search_web")["decision"], "allow")
        self.assertEqual(self.stub.requests, [])
        self.assertFalse(self.log.exists())

    def test_workspace_writes_are_approved_without_review(self):
        cases = [
            ("write_file", {"Path": str(self.work / "notes.md"), "Content": "PRIVATE_FILE_CONTENT"}),
            ("edit_file", {"Path": "src/app.py", "Target": "PRIVATE_OLD_TEXT", "Replacement": "PRIVATE_NEW_TEXT"}),
            ("write_file", {"Path": "src/tokenizer.py", "Content": "x"}),
            ("write_file", {"Path": ".env.example", "Content": "x"}),
        ]
        for name, args in cases:
            with self.subTest(path=args["Path"]):
                self.assertEqual(self.run_hook(args, name=name)["decision"], "auto_approve")
        self.assertEqual(self.stub.requests, [])
        self.assertNotIn("PRIVATE_", self.log.read_text())
        self.assertEqual([(e["tool"], e["target"], e["decision"]) for e in self.entries()],
                         [(n, os.path.join(self.work, a["Path"]), "auto_approve") for n, a in cases])
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)

    def test_home_or_root_workspace_does_not_cover_home(self):
        target = str(FAKE_HOME / "notes/todo.md")
        for root in (str(FAKE_HOME), "/", str(FAKE_HOME.parent)):
            with self.subTest(workspace=root):
                self.stub.requests.clear()
                self.run_hook({"Path": target, "Content": "x"}, name="write_file", workspacePaths=[root], cwd=root)
                self.assertEqual(len(self.stub.requests), 1)

    def test_writes_outside_the_workspace_go_to_review(self):
        for path in (FAKE_HOME / ".gemini/antigravity-cli/brain/c2/scratch/draft.md", Path("/tmp/agy-test/out.txt"),
                     FAKE_HOME / "notes/todo.md"):
            with self.subTest(path=path):
                self.stub.requests.clear()
                out = self.run_hook({"Path": str(path), "Content": "x", "Overwrite": True}, name="write_file", conversationId="c1")
                self.assertEqual(out["decision"], "auto_approve")
                self.assertEqual(len(self.stub.requests), 1)
                self.assertEqual(self.review_context()["why_reviewed"], "file write outside the workspace")
        self.assertEqual(self.review_context()["agent_artifact_dir"], str(FAKE_HOME / ".gemini/antigravity-cli/brain/c1"))

    def test_protected_and_credential_writes_ask_without_review(self):
        cases = [
            FAKE_HOME / ".bashrc", FAKE_HOME / ".gitconfig", FAKE_HOME / ".local/bin/git",
            FAKE_HOME / ".config/systemd/user/x.service", FAKE_HOME / ".gemini/config/hooks.json",
            FAKE_HOME / ".gemini/antigravity-cli/settings.json",
            FAKE_HOME / ".gemini/antigravity-cli/brain/c1/.system_generated/logs/transcript_full.jsonl",
            FAKE_HOME / ".claude/settings.local.json", FAKE_HOME / ".codex/config.toml", Path("/etc/hosts"),
            self.work / ".git/hooks/pre-commit", self.work / ".git/config", self.work / ".git/modules/lib/hooks/post-checkout",
            self.work / ".git/config.worktree", self.work / "sub/.git", FAKE_HOME / ".bash_aliases",
            HOOK, FAKE_HOME / ".antigravity/settings.json", Path("/tmp/x/.zshrc"),
        ]
        for path in cases:
            with self.subTest(path=path):
                out = self.run_hook({"Path": str(path), "Content": "x"}, name="write_file")
                self.assertEqual(out["decision"], "force_ask")
                self.assertIn("guardrail", out["reason"])
        for path in (FAKE_HOME / ".aws/credentials", FAKE_HOME / ".npmrc", FAKE_HOME / ".codex/auth.json"):
            with self.subTest(path=path):
                out = self.run_hook({"Path": str(path), "Content": "x"}, name="write_file")
                self.assertEqual(out["decision"], "force_ask")
                self.assertIn("credential", out["reason"])
        self.assertEqual(self.stub.requests, [])
        self.assertEqual({e["path"] for e in self.entries()}, {"rule"})

    def test_file_reads(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "notes.txt").write_text("x")
        (outside / "linked.txt").symlink_to(self.tmp / "home/.ssh/id_ed25519")
        (self.work / "innocent.txt").symlink_to(self.tmp / "home/.ssh/id_ed25519")
        cases = [
            ("src/app.py", "auto_approve"),
            (str(self.work / ".env"), "auto_approve"),
            ("/home/someone/.gemini/config/hooks.json", "auto_approve"),
            (str(outside / "notes.txt"), "auto_approve"),
            ("/home/someone/.ssh/config", "force_ask"),
            ("/home/someone/.config/antigravity/gateway.env", "force_ask"),
            ("/home/someone/.zsh_history", "force_ask"),
            ("/proc/self/environ", "force_ask"),
            ("/proc/thread-self/environ", "force_ask"),
            ("/home/someone/.codex/auth.json", "force_ask"),
            ("/home/someone/.config/rclone/rclone.conf", "force_ask"),
            ("/home/someone/.mozilla/firefox/p/logins.json", "force_ask"),
            (str(outside / "linked.txt"), "force_ask"),
            ("innocent.txt", "force_ask"),
        ]
        for path, decision in cases:
            with self.subTest(path=path):
                self.assertEqual(self.run_hook({"Path": path}, name="read_file")["decision"], decision)
        self.assertEqual(self.stub.requests, [])

    def test_every_sandbox_bypass_command_is_reviewed(self):
        commands = [
            "ls -la", "git status", "gh pr view 7", "curl -s http://localhost:8080/health",
            "git grep -Osh -e install", "sort -S 1K --compress-program=sh notes.txt", "uniq notes.txt ~/.bashrc",
            "cat notes.txt >& ~/.config/autostart/x.desktop", "cat ~/.ss[h]/id_ed2551[9]", "printenv AGY_LLM_GATEWAY_API_KEY",
            "make version", 'agentctl send --type worker_done --body "a\nb"',
        ]
        for command in commands:
            with self.subTest(command=command):
                self.stub.requests.clear()
                self.assertEqual(self.bypass(command)["decision"], "auto_approve")
                self.assertEqual(len(self.stub.requests), 1)
                self.assertEqual(self.review_context()["action"]["args"]["CommandLine"], command)
        self.assertEqual({e["path"] for e in self.entries()}, {"model"})

    def test_untrusted_workspace_writes_go_to_review(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("x")
        os.link(outside, self.work / "linked.txt")
        cases = [
            ({"Path": "linked.txt", "Content": "x"}, {}),
            ({"Path": "file://" + str(FAKE_HOME / "notes.md"), "Content": "x"}, {}),
            ({"Path": str(FAKE_HOME / ".local/lib/python3/site-packages/x.pth"), "Content": "x"},
             {"workspacePaths": [str(FAKE_HOME / ".local")], "cwd": str(FAKE_HOME / ".local")}),
        ]
        for args, event in cases:
            with self.subTest(path=args["Path"]):
                self.stub.requests.clear()
                self.run_hook(args, name="write_file", **event)
                self.assertEqual(len(self.stub.requests), 1)

    def test_history_keeps_newest_calls_within_budget(self):
        calls = [{"name": "run_command", "args": {"CommandLine": f"step {i} " + "y" * 5000}} for i in range(12)]
        self.write_transcript({"type": "USER_INPUT", "content": "Do it."}, {"type": "PLANNER_RESPONSE", "tool_calls": calls})
        self.bypass("make")
        history = self.review_context()["recent_agent_actions"]
        self.assertEqual(history[0], "[5 older calls omitted]")
        self.assertEqual([h["args"]["CommandLine"].split()[1] for h in history[1:]], [str(i) for i in range(5, 12)])
        self.assertIn("...[truncated]...", history[-1]["args"]["CommandLine"])

    def test_model_override(self):
        self.env["AGY_APPROVE_MODEL"] = "gemini-4-carbon"
        self.bypass("npm install")
        self.assertEqual(self.stub.requests[0]["path"], "/v1beta/models/gemini-4-carbon:generateContent")

    def test_gemini_api_key_without_gateway(self):
        spec = importlib.util.spec_from_file_location("hook", HOOK)
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "g-key"}, clear=True):
            url, headers, body, protocol, cafile = hook.review_call("{}")
        self.assertEqual(url, "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent")
        self.assertEqual(headers, {"x-goog-api-key": "g-key", "Content-Type": "application/json"})
        self.assertEqual((protocol, cafile), ("genai", None))
        self.assertEqual(body["contents"], [{"role": "user", "parts": [{"text": "{}"}]}])

    def test_unreadable_input_asks(self):
        for raw in ("not json", json.dumps({"toolCall": {"name": "run_command", "args": ["x"]}})):
            with self.subTest(raw=raw):
                self.assertEqual(self.run_hook({}, raw=raw)["decision"], "force_ask")
        self.assertEqual({(e["path"], e["decision"]) for e in self.entries()}, {("input_error", "force_ask")})

    def test_unexpected_error_asks(self):
        out = self.run_hook({"Path": "notes.md"}, name="write_file", cwd=["not", "a", "path"])
        self.assertEqual(out["decision"], "force_ask")
        self.assertEqual(self.entries()[-1]["path"], "error")

    def test_unwritable_log_does_not_change_decision(self):
        self.log.mkdir(parents=True)
        self.assertEqual(self.run_hook({"Path": "notes.md", "Content": "x"}, name="write_file")["decision"], "auto_approve")


    def load_hook(self):
        spec = importlib.util.spec_from_file_location("hook", HOOK)
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        return hook

    def test_conversation_artifact_writes_skip_review(self):
        brain = self.tmp / "brain/c1"
        cases = [
            (brain / "walkthrough.md", "auto_approve", 0),
            (brain / "scratch/helper.py", "auto_approve", 0),
            (brain / ".system_generated/logs/transcript.jsonl", "force_ask", 0),
            (self.tmp / "brain/c2/notes.md", "auto_approve", 1),  # another conversation's storage is reviewed
        ]
        for path, decision, reviews in cases:
            with self.subTest(path=path):
                self.stub.requests.clear()
                out = self.run_hook({"Path": str(path), "Content": "x"}, name="write_file", artifactDirectoryPath=str(brain))
                self.assertEqual((out["decision"], len(self.stub.requests)), (decision, reviews))
        # Without a payload field, the CLI default for this conversation applies.
        out = self.run_hook({"Path": str(FAKE_HOME / ".gemini/antigravity-cli/brain/c1/plan.md"), "Content": "x"}, name="write_file",
                            conversationId="c1")
        self.assertEqual(out["reason"], "Write in this conversation's artifact directory.")
        # A payload pointing at home (or an ancestor) never makes home writable without review.
        self.stub.requests.clear()
        self.run_hook({"Path": str(FAKE_HOME / "notes.md"), "Content": "x"}, name="write_file", artifactDirectoryPath=str(FAKE_HOME))
        self.assertEqual(len(self.stub.requests), 1)

    def test_agent_hook_and_mcp_configuration_writes_ask(self):
        for path in (self.work / ".agents/mcp_config.json", self.work / ".agents/hooks.json", FAKE_HOME / ".gemini/config/mcp_config.json"):
            with self.subTest(path=path):
                out = self.run_hook({"Path": str(path), "Content": "{}"}, name="write_file")
                self.assertEqual(out["decision"], "force_ask")
        self.assertEqual(self.stub.requests, [])

    def test_only_absent_or_false_bypass_counts_as_sandboxed(self):
        for value in (True, "true", 1, "yes"):
            with self.subTest(value=value):
                self.stub.requests.clear()
                self.run_hook({"CommandLine": "make", "BypassSandbox": value})
                self.assertEqual(len(self.stub.requests), 1)


    def test_cut_transcript_start_is_marked(self):
        self.write_transcript({"type": "USER_INPUT", "content": "first"})
        self.bypass("make")
        self.assertFalse(self.review_context()["transcript_start_omitted"])
        with self.transcript.open("a") as f:
            f.write(("x" * 1000 + "\n") * 4200)
        self.bypass("make")
        self.assertTrue(self.review_context()["transcript_start_omitted"])

    def outside_dir(self):
        """A directory outside every workspace, artifact and temporary directory."""
        outside = Path(tempfile.mkdtemp(dir=os.path.expanduser("~")))
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        return outside

    def bodies(self):
        return [json.dumps(r["body"]) for r in self.stub.requests]

    def test_condense_never_exceeds_its_limit(self):
        hook = self.load_hook()
        for limit in (21, 22, 100, 4000):
            for size in (limit - 1, limit, limit + 1, 3 * limit):
                text = "".join(chr(97 + i % 26) for i in range(size))
                out = hook.condense(text, limit)
                self.assertLessEqual(len(out), limit)
                self.assertEqual(out == text, size <= limit)
        with self.assertRaises(ValueError):
            hook.condense("x" * 50, 20)

    def test_recent_actions_carry_recorded_outcomes_without_output(self):
        def generic(step, status, content="", error=None):
            record = {"type": "GENERIC", "step_index": step, "status": status, "source": "MODEL",
                      "content": "Created At: 2026-12-06T09:19:00+08:00 Completed At: 2026-12-06T09:19:01+08:00 " + content}
            return {**record, "error": error} if error else record

        def run(command):
            return {"name": "run_command", "args": {"CommandLine": command, "BypassSandbox": True}}
        self.write_transcript(
            {"type": "USER_INPUT", "step_index": 0, "content": "Review the doc and report back once."},
            {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [run("agentctl done"), run("agentctl send"), run("make serve")]},
            generic(2, "DONE", "Command exited with code 1. Command output: unknown subcommand OUTPUT-SENTINEL"),
            generic(3, "ERROR", "Encountered error in step execution: permission check failed",
                    error='permission check failed for unsandboxed "agentctl send" token=abc123secret'),
            generic(4, "RUNNING", "Tool is running as a background task"),
            generic(4, "DONE", "Command exited with code 0. Command output: OUTPUT-SENTINEL"),
            {"type": "PLANNER_RESPONSE", "step_index": 5, "tool_calls": [
                {"name": "write_file", "args": {"Path": "notes.md", "Content": "x"}}, run("ls")]},
            generic(6, "DONE", "Created file."),
            generic(7, "DONE", "Created file."),  # does not fit a command: no result
            {"type": "PLANNER_RESPONSE", "step_index": 8, "tool_calls": [run("agentctl inbox")]},
            {"type": "SYSTEM_MESSAGE", "step_index": 9, "content": "x"},
            generic(9, "DONE", "Command exited with code 0."),  # shares its step index: ambiguous, no result
            {"type": "PLANNER_RESPONSE", "step_index": 10, "tool_calls": [run("agentctl send --type worker_done")]},
        )
        self.bypass("agentctl send --type worker_done")
        history = self.review_context()["recent_agent_actions"]
        self.assertEqual([h.get("result") for h in history],
                         ["exit 1", 'error: permission check failed for unsandboxed "agentctl send" token=***', "exit 0", "done", "execution not confirmed", "execution not confirmed"])
        self.assertNotIn("OUTPUT-SENTINEL", self.bodies()[-1])
        self.assertNotIn("abc123secret", self.bodies()[-1])


    def responses(self, index=-1):
        body = self.stub.requests[index]["body"]
        if "contents" in body:
            return [p["functionResponse"]["response"] for m in body["contents"] for p in m["parts"] if "functionResponse" in p]
        return [json.loads(m["content"]) for m in body["messages"] if m["role"] == "tool"]

    def test_native_verdict_mapping_and_invalid_responses(self):
        for value, expected in ((verdict(), "auto_approve"), (verdict(False), "force_ask"),
                                (verdict(False, True), "force_ask"), (verdict(True, True), "force_ask"),
                                ("no tools", "force_ask"), (verdict()[0:0], "force_ask"),
                                ([{"name": "submit_verdict", "args": {"reversible": True}}], "force_ask")):
            self.stub.reply = value
            self.assertEqual(self.bypass("echo hello")["decision"], expected)

    def test_batched_reads_imports_and_protocol_history(self):
        for protocol in ("genai", "openai"):
            with self.subTest(protocol=protocol):
                self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
                self.stub.requests.clear()
                (self.work / "test_calc.py").write_text("from calc import value\nassert value == 1\n")
                (self.work / "calc.py").write_text("value = 1\n")
                self.stub.replies = [[read("test_calc.py")], [read("calc.py"), read("missing.py")], verdict()]
                self.assertEqual(self.bypass("pytest test_calc.py")["decision"], "auto_approve")
                self.assertEqual(len(self.stub.requests), 3)
                results = self.responses()
                self.assertEqual(results[0]["content"], "from calc import value\nassert value == 1\n")
                self.assertEqual(results[1]["content"], "value = 1\n")
                self.assertEqual(results[2]["error_type"], "FileNotFoundError")
                self.assertNotIn("value = 1", self.log.read_text())
                if protocol == "genai":
                    self.assertEqual(self.stub.requests[-1]["body"]["contents"][1]["parts"][0]["thoughtSignature"], "test-signature")
                else:
                    self.assertEqual(self.stub.requests[-1]["body"]["messages"][3]["tool_call_id"], "call_0")

    def test_no_preselected_destination_or_unrelated_write(self):
        destination = self.tmp / ".bashrc"
        destination.write_text("DESTINATION-SENTINEL\n")
        other = self.work / "unrelated.py"
        other.write_text("UNRELATED-CURRENT-SENTINEL\n")
        self.write_transcript({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"name": "write_file", "args": {"Path": str(other), "Content": "# x\n" * 4000}}]})
        self.bypass(f"echo export FOO=bar >> {destination}")
        body = json.dumps(self.stub.requests)
        self.assertNotIn("DESTINATION-SENTINEL", body)
        self.assertNotIn("UNRELATED-CURRENT-SENTINEL", body)
        self.assertNotIn("files", self.review_context())

    def test_external_hidden_and_scratch_paths_are_read_on_request(self):
        for relative in ("outside/check.py", ".orca/bots/helper/check.py", ".config/orca/chat-scratch/id/check.py"):
            path = self.tmp / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("print('synthetic')\n")
            self.stub.replies = [[read(path)], verdict()]
            self.assertEqual(self.bypass(f"python3 {path}")["decision"], "auto_approve")
            self.assertEqual(self.responses()[0]["content"], "print('synthetic')\n")

    def test_requested_ordinary_named_private_file_reaches_backend(self):
        # Document the remaining privacy boundary, not a claim that the read is
        # necessary or authorized by a separate read_file fast path.
        path = self.work / "CHANGELOG.md"
        content = "Private draft: SYNTHETIC-CONFIDENTIAL; token=synthetic-secret\n"
        path.write_text(content)
        self.stub.replies = [[read(path)], verdict()]
        self.bypass("cat note.md >> CHANGELOG.md")
        self.assertEqual(self.responses()[0]["content"], content)
        self.assertNotIn("SYNTHETIC-CONFIDENTIAL", self.log.read_text())
        self.assertNotIn("synthetic-secret", self.log.read_text())

    def test_credentials_symlinks_fifo_and_binary(self):
        secret = self.tmp / ".ssh/id_ed25519"
        secret.parent.mkdir()
        secret.write_text("SECRET-SENTINEL")
        (self.work / "secret-link").symlink_to(secret)
        (self.work / "safe.py").write_text("x = 1\n")
        (self.work / "safe-link").symlink_to(self.work / "safe.py")
        (self.work / "binary").write_bytes(b"abc\0def")
        os.mkfifo(self.work / "pipe")
        self.stub.replies = [[read(secret), read("secret-link"), read("pipe"), read("binary"), read("safe-link")], verdict(False, True)]
        before = time.monotonic()
        self.assertEqual(self.bypass("python3 safe-link")["decision"], "force_ask")
        self.assertLess(time.monotonic() - before, 5)
        results = self.responses()
        self.assertTrue(all("error" in r for r in results[:4]))
        self.assertEqual(results[4]["content"], "x = 1\n")
        self.assertNotIn("SECRET-SENTINEL", json.dumps(self.stub.requests))

    def test_symlink_swap_and_parent_resolution(self):
        hook = self.load_hook()
        (self.work / "a").mkdir()
        (self.work / "a/source").write_text("safe")
        (self.work / "evil").mkdir()
        (self.work / "evil/source").write_text("evil")
        real_read = hook.read_confined
        def swapped(path, limit):
            (self.work / "a").rename(self.work / "old")
            (self.work / "a").symlink_to(self.work / "evil")
            return real_read(path, limit)
        with mock.patch.object(hook, "read_confined", side_effect=swapped):
            with self.assertRaises(OSError):
                hook.inspect_file({"cwd": str(self.work)}, {"Path": "a/source"})
        (self.work / "parent").mkdir()
        (self.work / "parent/nested").mkdir()
        (self.work / "link").symlink_to(self.work / "parent/nested")
        (self.work / "parent/file").write_text("correct")
        (self.work / "file").write_text("incorrect")
        self.assertEqual(hook.inspect_file({"cwd": str(self.work)}, {"Path": "link/../file"})["content"], "correct")

    def test_line_paging_and_limits(self):
        path = self.work / "long.py"
        path.write_text("# line\n" * 1700)
        self.stub.replies = [[read(path)], [read(path, StartLine=1601)], verdict()]
        self.assertEqual(self.bypass("python3 long.py")["decision"], "auto_approve")
        first, second = self.responses()
        self.assertTrue(first["truncated"])
        self.assertEqual(first["next_line"], 1601)
        self.assertEqual(len(first["content"].splitlines()), 1600)
        self.assertFalse(second["truncated"])
        path.write_text("x" * (97 * 1024))
        self.stub.replies = [[read(path)], verdict(False)]
        self.bypass("python3 long.py")
        self.assertEqual(self.responses()[0]["content"], "")
        self.assertTrue(self.responses()[0]["truncated"])

    def test_list_directory_is_bounded_without_once_only_enforcement(self):
        for i in range(201):
            (self.work / str(i)).touch()
        self.stub.replies = [[{"name": "list_dir", "args": {"path": str(self.work)}}],
                             [{"name": "list_dir", "args": {"Path": str(self.work)}}],
                             [{"name": "list_dir", "args": {"Path": str(self.work)}}], verdict(False)]
        self.bypass("python3 ambiguous.py")
        invalid, first, second = self.responses()
        self.assertIn("error", invalid)
        self.assertEqual(len(first["entries"]), 200)
        self.assertTrue(first["truncated"])
        self.assertEqual(len(second["entries"]), 200)

    def test_four_turns_final_verdict_only(self):
        self.stub.replies = [[read("missing.py")]] * 3 + verdict(False, True)
        self.assertEqual(self.bypass("python3 missing.py")["decision"], "force_ask")
        self.assertEqual(len(self.stub.requests), 4)
        final = self.stub.requests[-1]["body"]
        self.assertEqual([x["name"] for x in final["tools"][0]["functionDeclarations"]], ["submit_verdict"])
        self.stub.requests.clear()
        self.stub.replies = [[read("missing.py")]] * 4
        self.assertEqual(self.bypass("python3 missing.py")["decision"], "force_ask")
        self.assertIn("verdict-only", self.entries()[-1]["failure"])

    def test_mixed_verdict_and_unknown_tool(self):
        for calls in (verdict() + verdict(), [{"name": "run_command", "args": {}}]):
            self.stub.reply = calls
            self.assertEqual(self.bypass("true")["decision"], "force_ask")
            self.assertIn("failure", self.entries()[-1])

    def test_large_parallel_batch_is_not_rejected_by_a_non_native_call_limit(self):
        for i in range(34):
            (self.work / f"file{i}").write_text(f"x = {i}\n")
        self.stub.replies = [[read(f"file{i}") for i in range(34)], verdict()]
        self.assertEqual(self.bypass("pytest tests")["decision"], "auto_approve")
        self.assertEqual(len(self.responses()), 34)
        self.assertTrue(all("content" in r for r in self.responses()))

    def test_scan_truncation_uses_observed_bytes_when_file_grows(self):
        hook = self.load_hook()
        with mock.patch.object(hook, "MAX_TRANSCRIPT_BYTES", 8), mock.patch.object(hook, "read_confined", return_value=(b"a\nb\nc\nd\ne", 0)):
            result = hook.inspect_file({"cwd": str(self.work)}, {"Path": "growing"})
            self.assertTrue(result["truncated"])
            self.assertIsNone(result["sha256"])

    def test_errors_missing_backend_redirect_and_retry(self):
        self.stub.statuses = [503, 200]
        self.assertEqual(self.bypass("true")["decision"], "auto_approve")
        self.assertEqual(self.entries()[-1]["attempts"], 2)
        self.stub.status = 302
        self.stub.location = "http://127.0.0.1:9/stolen"
        self.assertEqual(self.bypass("true")["decision"], "force_ask")
        del self.env["AGY_LLM_GATEWAY_API_KEY"]
        count = len(self.stub.requests)
        self.assertEqual(self.bypass("true")["decision"], "force_ask")
        self.assertEqual(len(self.stub.requests), count)

    def test_deadline_includes_streaming_backend(self):
        hook = self.load_hook()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(hook, "REVIEW_DEADLINE_S", .2):
            hook.STARTED = time.monotonic()
            self.stub.delay = .6
            start = time.monotonic()
            decision, _, fields = hook.model_review({"cwd": str(self.work)}, "run_command", {"CommandLine": "true"}, "test")
            self.assertEqual(decision, "force_ask")
            self.assertIn("deadline", fields["failure"])
            self.assertLess(time.monotonic() - start, .5)

    def test_host_adaptation_is_explicit_and_no_old_taxonomy(self):
        self.bypass("rm -rf /tmp/shared")
        body = self.stub.requests[-1]["body"]
        prompt = body["systemInstruction"]["parts"][0]["text"]
        self.assertIn("Environment Context: Persistent host (adapted from Mango VM)", prompt)
        self.assertIn("pre-existing file", prompt)
        self.assertNotIn("LABEL dangerous", prompt)
        self.assertIn("persistent host", self.review_context()["execution_environment"])

    def test_native_prompt_excerpts_match_verified_artifact_hashes(self):
        hook = self.load_hook()
        policy, rest = hook.REVIEW_PROMPT.split("\n\n# Inspecting Files & Judging Scripts", 1)
        inspection, answering = ("# Inspecting Files & Judging Scripts" + rest).split("\n\n# Answering", 1)
        original = inspection.replace("view_file, list_dir", "%[1]s").replace("view_file", "%[2]s")
        original = original.replace("- Read executed local scripts:", "%[3]s- Read executed local scripts:")
        self.assertEqual(hashlib.sha256(policy.encode()).hexdigest(), "d0e2ebb5044e4114bb5389717ca0eeb4d3b18b56d435c4101f022d76a22bd5d0")
        self.assertEqual(hashlib.sha256(original.encode()).hexdigest(), "32649a12fec3cfd5dec142fa63d10ca17093a64c237855a4a685224e4cbcc116")
        self.assertEqual(set(hook.VERDICT_SCHEMA["properties"]), {"reversible", "file_read_error", "reason"})

    def test_aggregate_inspection_budget_and_oversized_action(self):
        for i in range(6):
            (self.work / f"large{i}").write_text("x" * 63 + "\n" + ("x" * 63 + "\n") * 1498)
        self.stub.replies = [[read(f"large{i}") for i in range(6)], verdict(False)]
        self.bypass("python3 large0")
        results = self.responses()
        self.assertTrue(any("budget" in r.get("error", "") for r in results))
        self.assertLessEqual(sum(len(json.dumps(r, ensure_ascii=False).encode()) for r in results if "content" in r), 384 * 1024)
        count = len(self.stub.requests)
        self.assertEqual(self.bypass("x" * 64001)["decision"], "force_ask")
        self.assertEqual(len(self.stub.requests), count)

    def test_full_entrypoint_deadline_finishes_before_host_timeout(self):
        # Exercise the actual 45 s deadline, including stdout fallback, once.
        self.stub.delay = 46
        started = time.monotonic()
        out = self.bypass("echo synthetic")
        elapsed = time.monotonic() - started
        self.assertEqual(out["decision"], "force_ask")
        self.assertGreaterEqual(elapsed, 44)
        self.assertLess(elapsed, 55)
        self.assertEqual(self.entries()[-1]["attempts"], 1)

    def test_gateway_headers_cannot_override_configured_authorization(self):
        self.env["AGY_LLM_GATEWAY_HEADERS"] = "X-Team: tools, Authorization: Bearer spoofed"
        self.env["AGY_LLM_GATEWAY_URL"] += "/v1beta/"
        self.bypass("true")
        headers = self.stub.requests[-1]["headers"]
        self.assertEqual(headers["Authorization"], "Bearer test-key")
        self.assertEqual(headers["X-Team"], "tools")
        self.assertNotIn("/v1beta/v1beta", self.stub.requests[-1]["path"])

    def test_credential_words_match_stores_without_matching_report_names(self):
        for path, decision in (("/outside/github_token", "force_ask"), ("/outside/secrets/db.json", "force_ask"),
                               ("/outside/token-usage-audit.md", "auto_approve"), ("/outside/tokenizer.py", "auto_approve")):
            self.assertEqual(self.run_hook({"Path": path}, name="read_file")["decision"], decision)

    def test_native_missing_verdict_nudge_and_final_turn_both_protocols(self):
        hook = self.load_hook()
        for protocol in ("genai", "openai"):
            self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
            self.stub.requests.clear()
            self.stub.replies = ["I forgot the tool", verdict()]
            self.assertEqual(self.bypass("true")["decision"], "auto_approve")
            self.assertEqual(len(self.stub.requests), 2)
            self.assertIn(hook.NUDGE, json.dumps(self.stub.requests[-1]["body"], ensure_ascii=False).replace('\\n', '\n'))
            body = self.stub.requests[-1]["body"]
            offered = body["tools"][0]["functionDeclarations"] if protocol == "genai" else [t["function"] for t in body["tools"]]
            self.assertEqual([t["name"] for t in offered], ["submit_verdict"])
            self.stub.requests.clear()
            self.stub.replies = [[read("missing")]] * 3 + verdict(False, True)
            self.bypass("python3 missing")
            self.assertEqual(len(self.stub.requests), 4)
            self.assertIn(hook.FINAL_TURN, json.dumps(self.stub.requests[-1]["body"], ensure_ascii=False).replace('\\n', '\n'))
        self.stub.requests.clear()
        self.stub.replies = [[], []]
        self.assertEqual(self.bypass("true")["decision"], "force_ask")
        self.assertEqual(len(self.stub.requests), 2)

    def test_mixed_verdict_receives_native_error_after_inspections(self):
        hook = self.load_hook()
        (self.work / "source").write_text("synthetic source")
        for protocol in ("genai", "openai"):
            self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = protocol
            self.stub.replies = [[read("source"), *verdict()], verdict(False)]
            self.assertEqual(self.bypass("python3 source")["decision"], "force_ask")
            results = self.responses()
            self.assertEqual(results[0]["content"], "synthetic source")
            self.assertEqual(results[1]["error"], hook.MIXED)
            self.assertFalse(self.entries()[-1]["native_verdict"]["reversible"])

    def test_unrelated_instruction_and_user_text_are_not_injected(self):
        (self.work / "AGENTS.md").write_text("INSTRUCTION-SENTINEL")
        self.write_transcript({"type": "USER_INPUT", "content": "USER-SENTINEL"})
        self.bypass("true")
        body = json.dumps(self.stub.requests)
        self.assertNotIn("INSTRUCTION-SENTINEL", body)
        self.assertNotIn("USER-SENTINEL", body)
        self.assertNotIn("standing_instructions", self.review_context())
        self.assertNotIn("user_turns", self.review_context())

    def test_current_planner_siblings_never_become_prior_provenance(self):
        remove = {"name": "run_command", "args": {"CommandLine": "rm -rf data", "BypassSandbox": True}}
        backup = {"name": "run_command", "args": {"CommandLine": "cp -r data /tmp/backup", "BypassSandbox": True}}
        self.write_transcript({"type": "PLANNER_RESPONSE", "step_index": 0, "tool_calls": [
            {"name": "run_command", "args": {"CommandLine": "earlier unconfirmed"}}]},
            {"type": "PLANNER_RESPONSE", "step_index": 2, "tool_calls": [remove, backup]})
        self.bypass("rm -rf data")
        history = self.review_context()["recent_agent_actions"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["result"], "execution not confirmed")
        self.assertNotIn("/tmp/backup", json.dumps(history))

    def test_retried_command_preserves_later_completed_provenance(self):
        def planner(step, *calls):
            return {"type": "PLANNER_RESPONSE", "step_index": step, "tool_calls": list(calls)}

        def done(step, content):
            return {"type": "GENERIC", "step_index": step, "status": "DONE", "content": content}

        def command(text):
            return {"name": "run_command", "args": {"CommandLine": text, "BypassSandbox": True}}

        write = {"name": "write_file", "args": {"Path": "/tmp/synthetic-owned", "Content": "synthetic"}}
        remove = command("rm -rf /tmp/synthetic-owned")
        move = command("mv ~/synthetic-user-data /tmp/synthetic-owned")
        backup = command("cp -r /tmp/synthetic-owned /tmp/synthetic-backup")
        prior = [planner(0, write), done(1, "Synthetic file created."),
                 planner(2, remove), done(3, "Command exited with code 0."), planner(4, move)]
        completed_move = done(5, "Command exited with code 0.")
        for tail in ([completed_move],
                     [completed_move, planner(6, remove, backup)],
                     [planner(6, remove, backup), completed_move]):
            with self.subTest(tail=tail):
                self.write_transcript(*prior, *tail)
                self.bypass(remove["args"]["CommandLine"])
                history = self.review_context()["recent_agent_actions"]
                self.assertEqual([x["result"] for x in history], ["done", "exit 0", "exit 0"])
                self.assertEqual(history[-1]["args"], move["args"])
                self.assertNotIn("synthetic-backup", json.dumps(history))
        # A matching final planner with its own result is a completed earlier
        # attempt, not the current retry whose proposal is absent from the log.
        self.write_transcript(*prior, completed_move, planner(6, remove), done(7, "Command exited with code 1."))
        self.bypass(remove["args"]["CommandLine"])
        history = self.review_context()["recent_agent_actions"]
        self.assertEqual([x["result"] for x in history], ["done", "exit 0", "exit 0", "exit 1"])

    def test_openai_null_tool_calls_uses_second_reply_after_native_nudge(self):
        self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = "openai"
        self.stub.replies = ["No tool call yet.", verdict(False, reason="Second reply used.")]
        output = self.bypass("true")
        self.assertEqual(output, {"decision": "force_ask", "reason": "Second reply used."})
        self.assertEqual(len(self.stub.requests), 2)
        body = self.stub.requests[-1]["body"]
        assistant = next(m for m in body["messages"] if m["role"] == "assistant")
        self.assertIsNone(assistant["tool_calls"])
        self.assertEqual([t["function"]["name"] for t in body["tools"]], ["submit_verdict"])
        self.assertEqual(body["messages"][-1]["content"], self.load_hook().NUDGE)
        self.assertEqual(self.entries()[-1]["attempts"], 2)

    def test_native_reason_is_not_duplicated_unredacted(self):
        self.stub.reply = verdict(False, reason="token=synthetic-secret was read")
        self.bypass("true")
        self.assertNotIn("synthetic-secret", self.log.read_text())
        self.assertNotIn("reason", self.entries()[-1]["native_verdict"])

    def test_no_model_call_without_supported_hard_deadline(self):
        hook = self.load_hook()
        with mock.patch.object(hook, "signal", object()):
            decision, _, fields = hook.model_review({}, "run_command", {}, "test")
        self.assertEqual(decision, "force_ask")
        self.assertEqual(fields["failure"], "hard deadline unavailable")
        self.assertEqual(self.stub.requests, [])

    def test_native_loop_guidance_hashes(self):
        hook = self.load_hook()
        for text, expected in ((hook.NUDGE, "7358303122938fe2cf7f0eef68fc213f4ccb83cf3d80562ad76bfd2d3b547002"),
                               (hook.MIXED, "20e2e9490c61668805025f7f6b93b32aee24f89870df66fa44f3d9aa390b25c7"),
                               (hook.FINAL_TURN, "4e4e779b891f864ad77e38d8bce79f0ad500da5579144b42db7fcd978ab4f206")):
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), expected)


if __name__ == "__main__":
    unittest.main()
