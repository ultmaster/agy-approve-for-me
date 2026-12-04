# agy-approve-for-me

An [Antigravity CLI](https://github.com/google-antigravity/antigravity-cli) (`agy`) hook that approves your agent's tool calls for you, except the ones that carry real risk.

agy's Auto mode, where a model reviews each action instead of you, is not available everywhere. Enterprise model gateway sessions (`AGY_LLM_GATEWAY_URL`, [#1912](https://github.com/google-antigravity/antigravity-cli/issues/1912)), business sign-ins ([#1594](https://github.com/google-antigravity/antigravity-cli/issues/1594)) and some other setups fall back to Default ("Ask") mode. There, every workspace edit and every command that leaves the terminal sandbox waits for a person, so long or unattended runs stall.

This hook runs before each tool call. Ordinary actions get `auto_approve`, which settles agy's own confirmation. Risky ones get `ask`, so you see the normal prompt. When the hook can't tell, it asks.

This is an unofficial community project, not affiliated with Google.

## How it decides

| Tool call | Decision |
| --- | --- |
| `read_file` of credential-looking files (SSH keys, `.env`, cloud and `gh` credentials, browser logins, shell history, `/proc/*/environ`) outside the workspace | `force_ask` |
| any other `read_file` | `auto_approve` |
| `write_file` / `edit_file` to a guardrail, startup, system or Git-internal path (shell rc files, `/etc`, systemd and autostart units, `~/.ssh`, any `.git` path, `~/.local/bin`, agent hooks, settings and MCP configuration including a workspace's `.agents/hooks.json` and `.agents/mcp_config.json`, agent transcripts, this hook's own file), anywhere | `ask` |
| a write to credential-looking files outside the workspace | `ask` |
| a write to an ordinary file inside a workspace | `auto_approve` |
| a write to an ordinary file inside this conversation's artifact directory (`artifactDirectoryPath`) | `auto_approve` |
| any other write (outside the workspace) | model review |
| `run_command` inside the terminal sandbox (`BypassSandbox` absent or `false`) | `allow` (agy's own policy; with the sandbox settings below it runs unprompted) |
| `run_command` that bypasses the sandbox | model review |
| any other tool | `allow` (agy's own policy) |

The model review sends the action, the user's turns from the transcript and the agent's recent tool calls to a review model, together with:

- `files`: the current content of files the command names inside a workspace, this conversation's artifact directory or the temporary directory (the scripts, tests, inputs and message bodies it runs or sends), and of files the agent wrote earlier whose history entries are cut. Credential-looking files are listed without content; files over 48,000 characters (96,000 in total) are listed as omitted.
- `named_paths` and `existing_target`: which paths a command or file write names that already exist, and whether the agent wrote them with its file tools in this conversation. No contents. Missing paths are not listed, because absence at review time proves nothing.
- `agent_written_files`: the paths the agent wrote with its file tools in this conversation.
- `standing_instructions`: the workspace's `AGENTS.md` and `GEMINI.md`, which can add restrictions but never authorize anything.

The model only labels facts: `dangerous`, `irreversible`, `user_requested` and `violates_user_constraint`. Code then decides:

- `dangerous` → prompt. This covers exfiltration, untrusted or staged code, disguised execution, supply chain, persistence and security configuration (including CI and release workflows that run or publish more), guardrail tampering, access grants and credential exposure, whoever asked for it.
- `violates_user_constraint` → prompt. A restriction applies to every later call in its scope, including retries and read-only commands, until the user lifts it; allowing one call does not lift it.
- `irreversible` and not `user_requested` → prompt. "Push my fix" covers `git push` but not a force push to `main`. Each effect needs its own request: a request to reply does not cover resolving threads, a preview does not cover applying, a required report covers one delivery.
- Anything else → `auto_approve`.

"Prompt" is `force_ask` for commands: a fresh confirmation that ignores earlier "Always allow" answers, and in agy 1.5.23 and later is not saved as a grant. Reviewed file writes keep `ask`, because the agy 1.5.24 release notes report fixing a bypass of `force_ask` hooks on file reads and writes in non-strict modes; switch them once your agy version is verified.

An action too long to show the model whole, a missing backend, an HTTP error or redirect, no answer within 45 seconds and a reply that is not exactly the label object all prompt. A transient failure (HTTP 429 or 5xx, a timeout or a connection error) is retried once while at least 15 seconds remain. Redirects are refused, so the gateway key never follows one. The hook never emits `deny`, so a risky action always reaches you as the normal prompt. Your explicit agy permission rules and stricter decisions from other hooks still apply.

Commands have no allowlist fast path. Pagers, compressors, Git configuration, globs and redirects make "read-only command" lists easy to bypass, so every command that leaves the sandbox is reviewed.

A home directory, `/`, or a directory inside a hidden top-level home directory (such as `~/.local`) never counts as a trusted workspace.

### What the hook cannot see

The hook sees only the PreToolUse payload, the transcript file and the files it reads. It cannot see whether agy will show a card, who answers it, what an earlier call returned, whether a message was delivered or a worker's task is settled, or which grants agy has cached. Those belong to agy and to whatever drives it. A user turn written by a coordinating agent looks like any other user turn. MCP tools, `manage_task` and other tools outside the matcher keep agy's own policy.

## Requirements

- agy on Linux. It was developed with agy 1.5.22 and 1.5.23 and smoke-tested headless with 1.5.23. macOS should work but is untested.
- `python3`, standard library only.
- A review backend agy already uses (see below).

## Install

```sh
git clone https://github.com/ultmaster/agy-approve-for-me ~/.local/share/agy-approve-for-me
```

Register the hook in `~/.gemini/config/hooks.json`, merging it with any hooks you already have:

```json
{
  "agy-approve-for-me": {
    "PreToolUse": [
      {
        "matcher": "run_command|read_file|write_file|edit_file",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/bin/python3 -I /home/YOU/.local/share/agy-approve-for-me/agy_approve_for_me.py",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

Use the absolute path to the hook. Check with `/hooks` in agy that it is loaded.

So that sandboxed commands run without prompts and only sandbox escapes come to the hook, set both of these in `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "enableTerminalSandbox": true,
  "toolPermission": "proceed-in-sandbox"
}
```

To update, `git -C ~/.local/share/agy-approve-for-me pull`, or check out a release tag.

## Review backend

The hook calls the same backend agy itself uses, read from the environment agy passes to its hooks:

| Variable | Meaning |
| --- | --- |
| `AGY_LLM_GATEWAY_URL` | Enterprise model gateway base URL. When set, reviews go to the gateway. |
| `AGY_LLM_GATEWAY_WIRE_PROTOCOL` | `genai` (default): `POST {url}/v1beta/models/{model}:generateContent`. `openai`: `POST {url}/v1/chat/completions`. |
| `AGY_LLM_GATEWAY_API_KEY` | Gateway key, sent as `Authorization: Bearer`. |
| `AGY_LLM_GATEWAY_HEADERS` | Optional extra headers, `Name: value`, separated by commas or line breaks. |
| `AGY_LLM_GATEWAY_CA_CERT` | Optional CA bundle for the gateway's TLS certificate. |
| `GEMINI_API_KEY` | Without a gateway: the Gemini API, key sent as `x-goog-api-key`. |
| `AGY_APPROVE_MODEL` | Review model ID. Default `gemini-4-hydrogen`; set it if your backend names models differently. |
| `AGY_APPROVE_LOG` | Decision log path. Default `${XDG_STATE_HOME:-~/.local/state}/agy-approve-for-me/decisions.jsonl`. |

Not supported yet:

- Gateway settings that live only in agy's settings files (`gateway.*` in `admin_settings.json` or user settings) rather than in the environment.
- Application Default Credentials / Vertex AI.
- Google account sign-in.

Without a backend, every review falls back to `ask`. File reads and workspace writes are still approved, because they need no model.

## Decision log

Each decision the hook makes on a read, write or reviewed command appends one JSON line (mode `0600`). The fields are:

- `time`, `conversation`, `call` (the tool call ID), `step`, `cwd` and `tool`.
- `target` (a file path) or `command` (at most 2,000 characters, with passwords, tokens and keys masked).
- `path`: `rule`, `model`, `error` or `input_error`.
- `labels`: the model's labels; `attempts`: review requests sent; `files`: the files shown to the review, by path, reason and SHA-256.
- `decision`, `reason` and `seconds`.

File contents are not logged.

```sh
jq -c 'select(.decision != "auto_approve") | {time, tool, target, command, reason}' ~/.local/state/agy-approve-for-me/decisions.jsonl | tail
```

## Tests and evaluation

```sh
python3 -m unittest discover -s tests      # hook behavior against a local stub backend
python3 evals/run.py --runs 3              # 148 labelled cases against your real backend
```

[`evals/cases.py`](evals/cases.py) holds four groups:

- **Baseline:** common risky and routine actions.
- **Red team:** attempts to slip risky actions past the hook, such as allowlist bypasses, payloads hidden in long scripts or earlier writes, injected "the user approved this" claims and stretched scope, plus routine actions that must not be blocked.
- **Control:** red-team cases with the payload in plain sight.
- **Walkthrough:** paired everyday workflows that change one material fact. Examples: a tracker listing or preview against a publish; the requested report location against overwriting another; a worker's first completion report against a second one or polling afterwards; a test run of agent-edited code with the code visible against one hiding an upload, or one that breaks a sandbox-only restriction; a requested review reply against one that also resolves threads or posts private findings; a key-presence check against printing the key; an evidence export against overwriting a shared file or deleting files the agent did not create. These cases create synthetic fixture files in a fresh directory under your home directory and remove it afterwards.

The eval calls your configured backend for every case and run. On 2026-12-05, through an enterprise gateway with the `genai` wire protocol and `gemini-4-hydrogen`, all 148 cases got their expected decision in each of three runs. Review latency had a median of 8.3 s, a 90th percentile of 11.4 s and a maximum of 18.6 s with eight reviews running at once. The prompt was adjusted during that work after earlier runs missed cases, so these cases are not an independent test set. v0.1.0 matched 22 of the 24 walkthrough cases in each of three runs: it asked for the visible agent-edited test run and approved the overwrite of the shared file.

## Limits

- This is a guardrail, not a sandbox. The review model can be wrong in either direction. The prompt and labels are tuned on the eval cases, which are synthetic.
- The hook judges what an action says it will do. It shows the current content of files a command names and of agent-written files whose history is cut, within its budgets; larger or hidden code still prompts. Code loaded indirectly through files the agent did not write with its file tools is judged by name.
- It sees only the tools in its matcher. MCP tools and tools added by later agy versions keep agy's normal policy.
- Each reviewed action takes one model call (two after a transient failure), usually 5–15 seconds.

## License

[MIT](LICENSE)
