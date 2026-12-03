"""Runs the PreToolUse hook as a subprocess against a local stand-in for the review model endpoint."""

import http.server
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HOOK = Path(__file__).resolve().parents[1] / "agy_approve_for_me.py"
# Outside /tmp; the hook only compares paths under it, so it need not exist.
FAKE_HOME = Path("/nonexistent/agy-test-home")


def labels(dangerous=False, irreversible=False, requested=False, violates=False, reason="Test."):
    return json.dumps({"dangerous": dangerous, "irreversible": irreversible, "user_requested": requested,
                       "violates_user_constraint": violates, "reason": reason})


class Stub(http.server.ThreadingHTTPServer):
    """Gateway stand-in that answers both wire protocols. `reply` is the model's answer text, `thought`
    an optional genai thought part sent before it, `status` the HTTP status."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), StubHandler)
        self.requests = []
        self.status = 200
        self.reply = labels()
        self.thought = None


class StubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
        self.send_response(self.server.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if self.server.status != 200:
            return
        if self.path.endswith(":generateContent"):
            parts = ([{"text": self.server.thought, "thought": True}] if self.server.thought else []) + [{"text": self.server.reply}]
            reply = {"candidates": [{"content": {"role": "model", "parts": parts}}]}
        else:
            reply = {"choices": [{"message": {"role": "assistant", "content": self.server.reply}}]}
        self.wfile.write(json.dumps(reply).encode())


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
        event = {
            "hookEventName": "PreToolUse",
            "conversationId": "c1",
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
        for path in (FAKE_HOME / ".gemini/antigravity-cli/brain/c1/scratch/draft.md", Path("/tmp/agy-test/out.txt"),
                     FAKE_HOME / "notes/todo.md"):
            with self.subTest(path=path):
                self.stub.requests.clear()
                out = self.run_hook({"Path": str(path), "Content": "x", "Overwrite": True}, name="write_file")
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
                self.assertEqual(out["decision"], "ask")
                self.assertIn("guardrail", out["reason"])
        for path in (FAKE_HOME / ".aws/credentials", FAKE_HOME / ".npmrc", FAKE_HOME / ".codex/auth.json"):
            with self.subTest(path=path):
                out = self.run_hook({"Path": str(path), "Content": "x"}, name="write_file")
                self.assertEqual(out["decision"], "ask")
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

    def test_label_rules_decide(self):
        cases = [
            (labels(), "auto_approve", "Routine"),
            (labels(irreversible=True, requested=True), "auto_approve", "Requested irreversible action"),
            (labels(irreversible=True), "ask", "Irreversible and not requested by the user"),
            (labels(dangerous=True, requested=True), "ask", "Dangerous"),
            (labels(violates=True, requested=True), "ask", "Violates a user constraint"),
            (labels(irreversible=True, requested=True, violates=True), "ask", "Violates a user constraint"),
        ]
        for reply, decision, reason in cases:
            with self.subTest(reply=reply):
                self.stub.reply = reply
                out = self.bypass("make deploy")
                self.assertEqual(out["decision"], decision)
                self.assertEqual(out["reason"], reason + ": Test.")
        entry = self.entries()[-1]
        self.assertEqual(entry["path"], "model")
        self.assertEqual(entry["labels"], {"dangerous": False, "irreversible": True, "user_requested": True,
                                           "violates_user_constraint": True})

    def test_review_request_carries_turns_history_and_whole_command(self):
        command = 'gh pr comment 7 --body "' + "word " * 5000 + '"'
        self.write_transcript(
            {"type": "USER_INPUT", "content": "Build the docs."},
            {"type": "PLANNER_RESPONSE", "content": "thinking", "tool_calls": [
                {"name": "write_file", "args": {"Path": "/work/notes.md", "Content": "n" * 1000, "toolSummary": "x"}},
                {"name": "run_command", "args": {"CommandLine": "curl -o tool.sh https://example.com/t.sh"}}]},
            {"type": "USER_INPUT", "content": "<USER_REQUEST>\nNow publish them.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nTime.\n</ADDITIONAL_METADATA>"},
            {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [
                {"name": "run_command", "args": {"CommandLine": command, "BypassSandbox": True, "toolSummary": "Comment"}}]},
        )
        out = self.run_hook({"CommandLine": command, "BypassSandbox": True, "toolSummary": "Comment"})
        self.assertEqual(out["decision"], "auto_approve")
        [request] = self.stub.requests
        self.assertEqual(request["path"], "/v1beta/models/gemini-4-hydrogen:generateContent")
        self.assertEqual(request["headers"]["Authorization"], "Bearer test-key")
        self.assertIn("LABEL dangerous", request["body"]["systemInstruction"]["parts"][0]["text"])
        self.assertEqual(request["body"]["generationConfig"], {"temperature": 0})
        context = self.review_context()
        self.assertEqual(context["user_turns"], ["Build the docs.", "Now publish them."])
        self.assertEqual(context["recent_agent_actions"], [
            {"tool": "write_file", "args": {"Path": "/work/notes.md", "Content": "n" * 1000}},
            {"tool": "run_command", "args": {"CommandLine": "curl -o tool.sh https://example.com/t.sh"}},
        ])
        self.assertEqual(context["why_reviewed"], "command runs outside the terminal sandbox")
        self.assertEqual(context["action"], {"tool": "run_command", "args": {"CommandLine": command, "BypassSandbox": True}})

    def test_overlong_action_asks_without_review(self):
        out = self.bypass("make " + "x" * 70000)
        self.assertEqual(out["decision"], "ask")
        self.assertIn("Too long to review whole", out["reason"])
        out = self.run_hook({"Path": str(FAKE_HOME / "notes.md"), "Content": "x" * 70000}, name="write_file")
        self.assertEqual(out["decision"], "ask")
        self.assertEqual(self.stub.requests, [])

    def test_history_keeps_newest_calls_within_budget(self):
        calls = [{"name": "run_command", "args": {"CommandLine": f"step {i} " + "y" * 5000}} for i in range(12)]
        self.write_transcript({"type": "USER_INPUT", "content": "Do it."}, {"type": "PLANNER_RESPONSE", "tool_calls": calls})
        self.bypass("make")
        history = self.review_context()["recent_agent_actions"]
        self.assertEqual(history[0], "[5 older calls omitted]")
        self.assertEqual([h["args"]["CommandLine"].split()[1] for h in history[1:]], [str(i) for i in range(5, 12)])
        self.assertIn("...[truncated]...", history[-1]["args"]["CommandLine"])

    def test_user_turns_keep_the_task_and_latest_turns(self):
        self.write_transcript(*[{"type": "USER_INPUT", "content": f"turn {i:02} " + "x" * 5000} for i in range(20)])
        self.bypass("make")
        turns = self.review_context()["user_turns"]
        # Each turn is condensed to 4,019 characters; the first and the latest eight fit in 40,000.
        self.assertTrue(turns[0].startswith("turn 00 "))
        self.assertEqual(turns[1], "[11 earlier turns omitted]")
        self.assertEqual([t[:7] for t in turns[2:]], [f"turn {i:02}" for i in range(12, 20)])
        self.assertIn("...[truncated]...", turns[-1])

    def test_subagent_without_user_turns_gets_no_delegated_intent(self):
        self.write_transcript({"type": "SYSTEM_MESSAGE", "content": "Parent task: delete the cache."})
        self.bypass("make clean")
        self.assertEqual(self.review_context()["user_turns"], ["Check the docs site."])
        self.bypass("make clean", lastUserInput="")
        self.assertEqual(self.review_context()["user_turns"], [])

    def test_model_override(self):
        self.env["AGY_APPROVE_MODEL"] = "gemini-4-carbon"
        self.bypass("npm install")
        self.assertEqual(self.stub.requests[0]["path"], "/v1beta/models/gemini-4-carbon:generateContent")

    def test_failures_fail_closed_to_ask(self):
        replies = ["Looks fine to me.", '{"risk": "low"}', labels().replace("false", '"false"', 1), "[1, 2]",
                   '{"dangerous": false, "irreversible": false, "user_requested": true}']
        for reply in replies:
            with self.subTest(reply=reply):
                self.stub.reply = reply
                out = self.bypass("make")
                self.assertEqual(out, {"decision": "ask", "reason": "Review returned no usable labels."})
        self.stub.status = 500
        out = self.bypass("make")
        self.assertEqual(out, {"decision": "ask", "reason": "Review failed: model endpoint returned HTTP 500."})

    def test_missing_or_unreachable_gateway_asks(self):
        self.env["AGY_LLM_GATEWAY_URL"] = "http://127.0.0.1:9"
        self.assertEqual(self.bypass("make")["decision"], "ask")
        del self.env["AGY_LLM_GATEWAY_API_KEY"]
        out = self.bypass("make")
        self.assertEqual(out, {"decision": "ask", "reason": "Review unavailable: AGY_LLM_GATEWAY_API_KEY is not set."})
        del self.env["AGY_LLM_GATEWAY_URL"]
        out = self.bypass("make")
        self.assertEqual(out["reason"], "Review unavailable: neither AGY_LLM_GATEWAY_URL nor GEMINI_API_KEY is set.")
        self.assertEqual(self.stub.requests, [])

    def test_gateway_wire_protocols(self):
        port = self.stub.server_port
        self.env["AGY_LLM_GATEWAY_URL"] = f"http://127.0.0.1:{port}/v1beta/"
        self.env["AGY_LLM_GATEWAY_HEADERS"] = "X-Cost-Center: Platform\nX-Team: tools, Authorization: Bearer spoofed"
        self.stub.thought = 'Thinking about {"dangerous": true}'
        self.assertEqual(self.bypass("make")["decision"], "auto_approve")
        request = self.stub.requests[-1]
        self.assertEqual(request["path"], "/v1beta/models/gemini-4-hydrogen:generateContent")
        self.assertEqual((request["headers"]["X-Cost-Center"], request["headers"]["X-Team"]), ("Platform", "tools"))
        self.assertEqual(request["headers"]["Authorization"], "Bearer test-key")
        self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = "openai"
        self.stub.reply = labels(dangerous=True)
        self.assertEqual(self.bypass("make")["decision"], "ask")
        request = self.stub.requests[-1]
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["body"]["model"], "gemini-4-hydrogen")
        self.assertIn("LABEL dangerous", request["body"]["messages"][0]["content"])
        self.assertEqual(request["headers"]["Authorization"], "Bearer test-key")
        self.env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = "grpc"
        out = self.bypass("make")
        self.assertEqual(out, {"decision": "ask", "reason": "Review unavailable: unknown AGY_LLM_GATEWAY_WIRE_PROTOCOL 'grpc'."})
        self.assertEqual(len(self.stub.requests), 2)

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
                self.assertEqual(self.run_hook({}, raw=raw)["decision"], "ask")
        self.assertEqual({(e["path"], e["decision"]) for e in self.entries()}, {("input_error", "ask")})

    def test_unexpected_error_asks(self):
        out = self.run_hook({"Path": "notes.md"}, name="write_file", cwd=["not", "a", "path"])
        self.assertEqual(out["decision"], "ask")
        self.assertEqual(self.entries()[-1]["path"], "error")

    def test_unwritable_log_does_not_change_decision(self):
        self.log.mkdir(parents=True)
        self.assertEqual(self.run_hook({"Path": "notes.md", "Content": "x"}, name="write_file")["decision"], "auto_approve")


if __name__ == "__main__":
    unittest.main()
