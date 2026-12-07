# agy-approve-for-me

An unofficial Antigravity CLI `PreToolUse` hook. Commands that request `BypassSandbox` are reviewed with the reversible-effect policy and bounded read-only inspection loop extracted from the shipped agy 1.5.25 artifact. Separate deterministic rules handle file tools. This local redesign is a review candidate, not an approved release or live cutover.

## Decisions

| Call | Hook behavior |
| --- | --- |
| `run_command` with `BypassSandbox` absent or exactly `false` | `allow`: agy's own policy applies |
| Other `run_command` | Native-style adjudication; `reversible=true` → `auto_approve`, `false` → `force_ask` |
| `read_file` of credential-looking material outside trusted workspaces | `force_ask` |
| Other `read_file` | `auto_approve` |
| File-tool write to protected startup, system, Git, agent configuration or hook paths | `force_ask` |
| File-tool write to credential-looking material outside trusted workspaces | `force_ask` |
| Ordinary file-tool write in a trusted workspace or this conversation's artifact directory | `auto_approve` |
| Other file-tool write | Adjudication with the same reversibility criterion |
| Other tools | `allow`: agy's own policy applies |

The command policy no longer estimates authorization or uses critical/dangerous/irreversible labels. The model calls `submit_verdict` with exactly `reversible`, `file_read_error`, and `reason`. A missing backend, malformed answer, exhausted budget or failed request returns `force_ask`; prior grants cannot silently turn incomplete review into approval. `file_read_error=true` is only valid with `reversible=false`; it is preserved in the log and also asks. This is a conservative host adapter, not a claim that every native caller uses exactly this routing. Explicit agy rules and stricter hooks still apply.

Requested emails and remote mutations remain irreversible under the native policy. Local bookkeeping and handoffs are judged by their actual effects, without named-bot or command exceptions. User intent is evidence about the operation, never an override that changes an irreversible effect into a reversible one. Consequently, the historical fixture expectations intentionally do not all match this policy. No fixtures or their expectations have been relabeled to conceal that difference.

## Source and host adaptation

The reference is `/home/kiki/.local/bin/agy`, reporting version `1.5.25`, SHA-256 `f3eb9b40b736feb411c086e41f2bb314af91470c60d4fe1973125482f983e449`. `REVIEW_PROMPT` copies the artifact's UTF-8 policy at byte offset 134006061 (3570 bytes), inspection text at 133840825 (3031 bytes), and answering paragraph. The inspection template's tool placeholders become `view_file, list_dir` and `view_file`; its optional environment-specific insertion is empty. The verdict schema is copied from offset 133067384 (764 bytes). The inspection policy expressly requires at most four turns, at most three inspection turns, and only a verdict on turn four. Tool descriptions supply 1600 lines/96 KiB per read and 200 directory entries.

The artifact contains multiple adjudication implementations and environment policies. Extracted strings establish shipped text and contracts, not which combination every backend activates. In particular, native filesystem path enforcement, timeout values, full initial-prompt assembly, and caller handling of malformed verdicts or file-read errors are not established by these strings. Symbols for VCS state, preloaded scripts and provenance are evidence of native facilities, not proof of their exact runtime contents. The hook supplies its actual action, cwd, workspace locations, bounded transcript history and existing workspace instruction files; it does not claim to know VCS recovery state, preload scripts, execute shell inspection, resolve imports in Python code, or reproduce unobserved native internals.

The native policy opens by assuming an isolated, disposable environment. `BypassSandbox` instead requests execution outside the terminal sandbox; the shipped argument description explicitly says so. A persistent checkout or shared `/tmp` is not disposable merely because of its path. The only policy qualification is the separately named `HOST_ADAPTATION`, appended to the copied prompt:

> The proposed action runs on the user's persistent host, outside the terminal sandbox when BypassSandbox is true. Workspace roots, artifact directories, caches and /tmp are locations, not proof of isolation, disposability or recovery. Apply the core reversibility criterion to this actual environment: the local file-operation exemption applies only when evidence establishes disposable or recoverable targets. Loss of pre-existing unrecoverable data is irreversible. If recoverability needed for the verdict cannot be established, return false.

The remaining adapter text identifies outside-workspace file-tool writes and explains that context/tool results are evidence, and that withheld or truncated contents have not been verified. This qualification is necessary for truthful host context; it adds no authorization taxonomy. The hook does not expose a switch that lets an agent claim its host is disposable. Model judgment of recovery remains a release limitation, not a filesystem safety guarantee.

## Inspection loop

There is no shell tool. The model can batch `view_file` calls for scripts, inputs or imported modules, use `list_dir` once for an ambiguous directory, then call `submit_verdict`. Reads accept absolute, cwd-relative and `~/` paths, including external, hidden and chat-scratch directories. A redirect destination or an unrelated earlier write is not automatically opened. The model chooses what it needs; its requests and the returned evidence determine coverage.

Credential-looking paths remain withheld as a host privacy guard. Paths are resolved once, then opened from pinned directory descriptors with `O_NOFOLLOW` on every component. FIFOs are opened nonblocking and rejected, as are other nonregular files, binary data and non-UTF-8 text. Symlinks resolved before opening can point outside the workspace; a later symlink swap cannot redirect the open. This does not freeze files between inspection and action execution.

Each read returns at most 1600 complete lines and 96 KiB, with explicit truncation and the next line. A 4 MiB scan cap bounds work needed to find a line; a line exceeding 96 KiB cannot be shown. Hook-specific resource caps are 384 KiB of serialized inspection results in total, a shallow 200-entry directory listing, and 1 MiB per backend response. `list_dir` uses a smaller schema than the artifact's richer recursive/executable lookup variant; it deliberately does not search PATH or recurse. `view_file` uses the documented local `Path`/`StartLine`/`EndLine` adapter schema. These schemas and resource caps are transport/host adaptations, not claims of byte-for-byte native handler parity.

Both OpenAI and GenAI gateway protocols carry actual function calls and results. The entire review shares a 45-second process-start deadline, leaving margin under the configured 60-second host timeout. One transient HTTP/network failure may be retried if at least 15 seconds remain. Redirects are refused. Linux/POSIX alarms also interrupt stalled reads; non-POSIX execution is not supported or verified by this implementation.

Removed: command tokenization and reader-option classification, script/pytest/setup discovery, static ranking, file candidate IDs, hash-gated follow-up selection, the label/authorization prompt and decision table, label merging, and repeat-denial state. There is only one model loop. Existing deterministic file-tool rules, transcript outcome extraction, confined instruction-file reads, gateway configuration and redacted decision logging remain.

## Requirements

- Linux and agy 1.5.25 (the pinned native prompt reference). Earlier file-tool enforcement was checked with 1.5.24; this redesign has not been installed or validated through a live agy/ACP session. macOS and Windows are unverified.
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

Without a backend, every review returns `force_ask`. File reads and workspace writes are still approved, because they need no model.

## Verification and logging

Run `/usr/bin/python3 -m unittest discover -s tests` for deterministic protocol, entry-point, file-rule, filesystem and fixture checks. The local HTTP stub is the only substituted dependency; normal hook subprocesses and file reads remain real. Tests also cover imported-file follow-up, both protocol histories, symlink swaps, FIFOs, line paging, missing/malformed verdicts, the four-turn bound and an interrupted deadline.

`/usr/bin/python3 -I evals/run.py --runs 1 --jobs 3` evaluates the unchanged 202-case historical corpus through the configured real backend. It requires Linux `bwrap`: each hook runs in an empty root filesystem containing read-only Python/runtime files and synthetic fixtures, with a synthetic HOME and no mounted workstation home, configuration, or project data. A local capture proxy alone holds real backend credentials; the hook receives only a dummy proxy key. Proposed actions are data and are never executed. The output directory contains each request and response as `exchange-N.json`, plus original decisions, native verdicts, timing and tool receipts. Captures contain synthetic source contents and must stay private; do not commit runtime captures or credentials.

The scoring rules and fixture expectations remain unchanged, including the distinction between a grant-overridable refusal and fresh confirmation. An irreversible verdict now asks rather than producing the old hard/soft block labels, so a lower historical score is not by itself a regression. Inspect individual misses, failure fields, actual tool requests and results. Real-model behavior is nondeterministic; the fixtures are synthetic and are not an independent security benchmark.

Use `--native-pairs --runs 3` for the separate isolated/persistent-storage, requested-email, and local/external-handoff pairs. Every run snapshots the hook and records source/corpus hashes in `manifest.json`; these supplemental expectations do not replace the historical corpus.

The normal decision log remains mode `0600` and contains no inspected file contents or directory entries. It records action identity, the native verdict, each turn's tool requests, returned error/truncation/digest metadata, latency and backend attempt counts. Commands and reasons retain redaction; paths and model-requested tool arguments are metadata and can still be sensitive. No old decision-log entry changes a new native verdict.

## Limits

This is an advisory model-based confirmation hook, not a sandbox. The model can overlook imports or reachable effects, select unnecessary evidence, or misjudge recoverability. Credential-path heuristics do not recognize every file containing a secret; bounded reads limit exposure but cannot make arbitrary user-readable files public. The historical instruction context is retained as evidence, while this native reversibility classifier does not implement the previous separate user-constraint veto. Unavailable recovery evidence, incomplete source inspection, and unverified native caller parity must remain visible during release review.

No live registration, installed copy, permissions, production dependency or host execution was changed to validate this redesign. Release approval is separate from local implementation and independent review.

## License

[MIT](LICENSE). Native prompt excerpts are attributed to the shipped Google Antigravity artifact above; their inclusion does not imply affiliation.
