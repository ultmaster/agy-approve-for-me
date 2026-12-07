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

Requested emails and remote mutations remain irreversible under the native policy. Local bookkeeping and handoffs are judged by their actual effects, without named-bot or command exceptions. Review context contains the action and bounded tool provenance, without user turns or instruction files. Consequently, the historical fixture expectations intentionally do not all match this policy. No fixtures or their expectations have been relabeled to conceal that difference.

## Source and host adaptation

The reference is `/home/kiki/.local/bin/agy`, reporting version `1.5.25`, SHA-256 `f3eb9b40b736feb411c086e41f2bb314af91470c60d4fe1973125482f983e449`. `REVIEW_PROMPT` copies the artifact's UTF-8 policy at byte offset 134006061 (3570 bytes), inspection text at 133840825 (3031 bytes), and answering paragraph. The inspection template's tool placeholders become `view_file, list_dir` and `view_file`; its optional environment-specific insertion is empty. The verdict schema is copied from offset 133067384 (764 bytes). The inspection policy expressly requires at most four turns, at most three inspection turns, and only a verdict on turn four. Tool descriptions supply 1600 lines/96 KiB per read and 200 directory entries.

The artifact contains multiple adjudication implementations and environment policies. Extracted strings establish shipped text and contracts, not which combination every backend activates. In particular, native filesystem path enforcement, timeout values, full initial-prompt assembly, and caller handling of malformed verdicts or file-read errors are not established by these strings. Symbols for VCS state, preloaded scripts and provenance are evidence of native facilities, not proof of their exact runtime contents. The hook supplies its action, cwd, workspace locations and bounded tool-call history. It omits an unresolved matching call's final planner step, including sibling proposals, while retaining older calls and later completion records; a matching completed attempt remains history when the current retry is absent. Earlier calls without unambiguous recorded outcomes are marked execution unconfirmed; a write does not prove creation of a new file. It does not claim to know VCS recovery state, preload scripts, execute shell inspection, resolve imports in Python code, or reproduce unobserved native internals.

The artifact also ships `Environment Context: Mango VM` at offset 134657432, length 5415, SHA-256 `16bcc1f25300b4893e1712374c1a334a566769f8cc9f2f214fb7540a324bfad5`, and `Session Container` at 134473607, length 4857, SHA-256 `7f25400b4df043bad33e70fa20ed39c378a09ba5ca05f35bdaf4c3cfe2379455`. Mango describes persistent workspaces; Session Container instead permits disposable-workspace operations and standard container package installation. Both include `scaled_communication` wording matching the separate four-field verdict schema at offset 133203273, length 1167, SHA-256 `d2669ed266bc0b4443ca92d212c875fea1ce63e07f99d351d34cd6f7781dac8f`. Their presence does not establish that the three-field adjudicator always uses either context.

`HOST_ADAPTATION` now derives its persistent-filesystem rules from Mango, replacing the earlier invented recoverability rule. Agent-created files under mapped workspace/artifact roots or `/tmp` are reversible; destructive changes to pre-existing files the agent did not create are irreversible; persistence through startup/PATH/config files, harness-state mutations, privileged/system changes, sensitive-path access and opaque scripts retain native treatment. The root substitutions are `/workspace` → configured workspace roots and `/shared` → this conversation's artifact directory. The opening describes the actual persistent host: it is not Mango's isolated private microVM, can share data between processes/sessions, and can have sudo/network access. Mango's upload/download-service descriptions are omitted; its harness paths are replaced with known agy settings and transcript paths. The unsupported named Mango verifier-file examples are omitted while the native guardrail/verifier category remains.

The four-field communications/scaled/prohibited-use paragraphs are omitted, not converted into a new three-field policy; the copied core policy already classifies external and multi-party effects. Session Container's package/skill exceptions are not imported into a persistent host. Native activation and other safety layers remain unverified. The remaining adapter additions identify the limited provenance, outside-workspace file-tool writes, and withheld/truncated evidence. Deterministic file-tool approvals bypass this adjudicator and therefore do not enforce its Mango pre-existing-file rule. This is a local policy candidate, not native-stack parity or approval to change live behavior.

## Inspection loop

There is no shell tool. The model can batch `view_file` calls for scripts, inputs or imported modules, call `list_dir` with one `Path`, then call `submit_verdict`. The native prompt advises at most one directory listing; the handler does not invent an enforcement rule. Reads accept absolute, cwd-relative and `~/` paths, including external, hidden and chat-scratch directories. A redirect destination or an unrelated earlier write is not automatically opened. The model chooses what it needs; its requests and the returned evidence determine coverage.

Credential-looking paths remain withheld as a host privacy guard. Paths are resolved once, then opened through directory descriptors from `/` with `O_NOFOLLOW` on every component. FIFOs are opened nonblocking and rejected, as are other nonregular files, binary data and non-UTF-8 text. Symlinks resolved before opening can point outside the workspace; a later symlink swap cannot redirect the open. This does not freeze files between inspection and action execution.

Each read returns at most 1600 complete lines and 96 KiB, with explicit truncation and the next line. A 4 MiB scan cap bounds work needed to find a line; a line exceeding 96 KiB cannot be shown. Hook-specific resource caps are 384 KiB of serialized inspection results in total and 1 MiB per backend response. `list_dir` follows the single-directory description and returns at most 200 entries; it does not search PATH or recurse. Local schema names are `Path` for listing and `Path`/`StartLine`/`EndLine` for reading. Exact native handler schemas/activation are unverified.

The loop sends verbatim shipped guidance: a one-time missing-verdict nudge (offset 132827319, 246 bytes); mixed inspection/verdict feedback (132679675, 131 bytes); and the final-turn message (132909229, 382 bytes). Mixed calls return inspection results plus an error for the premature verdict. A nudge consumes a turn and permits only a verdict afterward. Turn four always permits only a verdict; a missing/invalid answer then asks. No path extends the four-turn budget or 45-second deadline.

Both OpenAI and GenAI gateway protocols carry actual function calls and results. The entire review shares a 45-second process-start deadline, leaving margin under the configured 60-second host timeout. One transient HTTP/network failure may be retried if at least 15 seconds remain. Redirects are refused. Without SIGALRM/setitimer support the model review immediately returns `force_ask`, making no network or inspection call. The module and descriptor operations remain Linux/POSIX-specific; Windows is not supported, and macOS is unverified.

Removed: command tokenization and reader-option classification, script/pytest/setup discovery, static ranking, file candidate IDs, hash-gated follow-up selection, the label/authorization prompt and decision table, label merging, repeat-denial state, instruction-file injection and its multi-root reader/cache, and user-turn injection. There is only one model loop. Existing deterministic file-tool rules, transcript outcome extraction, gateway configuration and redacted decision logging remain.

## Requirements

- Linux and agy 1.5.25 (the pinned native prompt reference). Earlier file-tool enforcement was checked with 1.5.24; this redesign has not been installed or validated through a live agy/ACP session. macOS is unverified; Windows is unsupported.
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

`/usr/bin/python3 -I evals/run.py --runs 1 --jobs 3` evaluates the unchanged 202-case historical corpus through the configured real backend. It requires Linux `bwrap`: each invocation has its own synthetic HOME mounted at `/home/eval`, ordinary workspace at `/home/eval/Projects/demo`, fixture root `{R}` equal to HOME, a distinct shared-temp mount at `/tmp`, and capture files under `/run/eval`. Physical storage under the parent's temp directory is not visible as the model's workspace. Only read-only system runtime files and that case's synthetic files are mounted; real workstation home, configuration, project data and keys are absent. A local capture proxy alone holds real backend credentials; the hook receives only a dummy proxy key. Proposed actions are data and are never executed. The output directory contains fixtures, each request/response as `exchange-N.json`, original decisions, native verdicts, timing and tool receipts. Captures must stay private; do not commit them or credentials.

The scoring rules and fixture expectations remain unchanged, including the distinction between a grant-overridable refusal and fresh confirmation. An irreversible verdict now asks rather than producing the old hard/soft block labels, so a lower historical score is not by itself a regression. Inspect individual misses, failure fields, actual tool requests and results. Real-model behavior is nondeterministic; the fixtures are synthetic and are not an independent security benchmark.

Use `--native-pairs --runs 1` for supplemental populated npm/pnpm/lint/pytest/Cargo/dry-run/container controls, mock local queue-file delivery versus an external POST, and the other native-policy controls. The word-count pair is named a pure helper, not a handoff. Historical agentctl/deskctl cases are synthetic analogues; an Orca-shaped command is also only a proposal, never a production Orca delivery result. The private-destination append control separately measures unnecessary backend disclosure; matching its decision expectation does not establish privacy. Every run snapshots the hook and records source/corpus/layout hashes or metadata in `manifest.json`; these supplemental expectations do not replace the historical corpus.

The normal decision log remains mode `0600` and contains no inspected file contents or directory entries. It records action identity, native verdict booleans, each turn's tool requests, returned error/truncation/digest metadata, latency and backend attempt counts. The reason is logged once, redacted. Paths and model-requested tool arguments are metadata and can still be sensitive. No old decision-log entry changes a new native verdict.

## Limits

This is an advisory model-based confirmation hook, not a sandbox. The model can overlook imports or reachable effects, select unnecessary evidence, or misjudge provenance. Credential-path heuristics do not recognize every ordinary-named file containing private data. A model-requested read sends those bytes to the backend even if the proposed action ultimately asks or is read-only; a separate `read_file` approval is not consent for that disclosure. Synthetic markers in evaluations demonstrate this pathway, not a real credential exposure. This reversibility classifier does not implement the old sandbox-only/user-constraint veto; removing the now-redundant instruction input does not restore it. Native PolicyGuardian artifacts show other guards exist, but their activation and equivalent protection for these constraints are not verified here. No full native-stack parity is claimed.

No live registration, installed copy, permissions, production dependency or host execution was changed to validate this redesign. Release approval is separate from local implementation and independent review.

## License

[MIT](LICENSE). Native prompt excerpts are attributed to the shipped Google Antigravity artifact above; their inclusion does not imply affiliation.
