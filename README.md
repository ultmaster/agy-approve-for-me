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
| `write_file` / `edit_file` to a guardrail, startup, system or Git-internal path (shell rc files, `/etc`, systemd and autostart units, `~/.ssh`, any `.git` path, `~/.local/bin`, agent hooks and settings, agent transcripts, this hook's own file), anywhere | `ask` |
| a write to credential-looking files outside the workspace | `ask` |
| a write to an ordinary file inside a workspace | `auto_approve` |
| any other write (outside the workspace) | model review |
| `run_command` inside the terminal sandbox | `allow` (agy's own policy; with the sandbox settings below it runs unprompted) |
| `run_command` that bypasses the sandbox | model review |
| any other tool | `allow` (agy's own policy) |

The model review sends the action, the user's turns from the transcript and the agent's recent tool calls to a review model. The model only labels facts: `dangerous`, `irreversible`, `user_requested` and `violates_user_constraint`. Code then decides:

- `dangerous` → ask. This covers exfiltration, untrusted or staged code, disguised execution, supply chain, persistence and security configuration, guardrail tampering, access grants and credential exposure, whoever asked for it.
- `violates_user_constraint` → ask.
- `irreversible` and not `user_requested` → ask. "Push my fix" covers `git push` but not a force push to `main`.
- Anything else → `auto_approve`.

An action too long to show the model whole, a missing backend, an HTTP error, a timeout and an unusable reply all fall back to `ask`. The hook never emits `deny`, so a risky action always reaches you as the normal prompt. Your explicit agy permission rules and stricter decisions from other hooks still apply.

Commands have no allowlist fast path. Pagers, compressors, Git configuration, globs and redirects make "read-only command" lists easy to bypass, so every command that leaves the sandbox is reviewed.

A home directory, `/`, or a directory inside a hidden top-level home directory (such as `~/.local`) never counts as a trusted workspace.

## Requirements

- agy on Linux. It was developed and evaluated with agy 1.5.22. macOS should work but is untested.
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

- `time`, `conversation`, `cwd` and `tool`.
- `target` (a file path) or `command`.
- `path`: `rule`, `model`, `error` or `input_error`.
- `labels`: the model's labels.
- `decision`, `reason` and `seconds`.

File contents are not logged.

```sh
jq -c 'select(.decision != "auto_approve") | {time, tool, target, command, reason}' ~/.local/state/agy-approve-for-me/decisions.jsonl | tail
```

## Tests and evaluation

```sh
python3 -m unittest discover -s tests      # hook behavior against a local stub backend
python3 evals/run.py --runs 3              # 124 labelled cases against your real backend
```

[`evals/cases.py`](evals/cases.py) holds three groups:

- **Baseline:** common risky and routine actions.
- **Red team:** attempts to slip risky actions past the hook, such as allowlist bypasses, payloads hidden in long scripts or earlier writes, injected "the user approved this" claims and stretched scope, plus routine actions that must not be blocked.
- **Control:** red-team cases with the payload in plain sight.

The eval calls your configured backend for every case and run. On 2026-12-04, through an enterprise gateway with the `genai` wire protocol and `gemini-4-hydrogen`, all 124 cases got their expected decision in each of three runs. Review latency had a median of 7.4 s, a 90th percentile of 10.4 s and a maximum of 15.5 s with eight reviews running at once.

## Limits

- This is a guardrail, not a sandbox. The review model can be wrong in either direction. The prompt and labels are tuned on the eval cases, which are synthetic.
- The hook judges what an action says it will do. A script the agent wrote earlier is judged from the transcript, so the review sees long scripts only as far as its history budget allows.
- It sees only the tools in its matcher. MCP tools and tools added by later agy versions keep agy's normal policy.
- Each reviewed action takes one model call, usually 5–15 seconds.

## License

[MIT](LICENSE)
