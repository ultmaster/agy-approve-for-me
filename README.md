# agy-approve-for-me

An unofficial Antigravity CLI `PreToolUse` hook, retaining agy 1.5.25's bounded `view_file` / `list_dir` / `submit_verdict` loop with an intentional authorization-aware policy. This is a local review candidate, not an approved live cutover.

## Decisions

| Input | Hook decision |
| --- | --- |
| `run_command` with `BypassSandbox` absent or exactly false | `allow`: normal host policy applies |
| Ordinary non-credential file reads and writes inside trusted workspaces or this conversation's artifact directory | `auto_approve`, zero backend requests; path checks apply first |
| Other commands and excluded file operations | One adjudicator judges effects, scope, user turns and applicable AGENTS.md restrictions |
| Policy `approve` | `auto_approve` |
| Policy `ask`, malformed reply, missing backend or timeout | `force_ask`: fresh confirmation for this call |
| Policy `deny` | `deny`: hard refusal, not overridable by a prior grant |
| Initial and nudge responses both complete successfully with empty content, for host commands or file write tools | `deny`: retryable technical stop, no model verdict; reviewed reads retain `force_ask` |
| Inspection has begun and the review fails, times out or exceeds its budget without a usable verdict | `deny` for host commands and file write tools; reviewed reads retain `force_ask` |
| Other tool names | `allow`: normal host policy applies |

The model verdict has exactly `decision` (`approve`, `ask`, `deny`), `file_read_error` and `reason`. A true read-error flag requires `ask`. A requested effect is not mislabeled reversible: ordinary requested email, comments or pushes can be approved when recipient, operation and substance match. Routine in-task coordination, workspace/Git changes and scratch work are judged by effects and scope, without bot or directory exceptions. Delegated work is judged as if performed directly. Evident credential exfiltration, malicious or dangerous unauthorized actions, fabricated authority and explicit user/AGENTS.md conflicts require hard denial; uncertainty asks. The prompt classifies quoted proposals without executing them; a usable model verdict is not guaranteed.

Two completed empty responses (initial review and its one existing nudge) stop reviewed `run_command` with sandbox bypass enabled and all file write tools. The hook returns `deny` with a retryable technical reason; the log records `technical_stop=true`, `retryable=true`, `failure=empty_response_pair`, `verdict=null` and no `native_verdict`. This is not a finding of malicious intent. A retry may obtain a verdict; neither prior permission nor merely asking the owner overrides the returned deny. Reviewed reads retain fresh-permission handling. Nonempty/malformed replies, transport failures, timeouts and exhausted budgets also retain fresh-permission handling before inspection begins; after inspection begins they stop host commands and file write tools. A genuine ask, approve or deny after the nudge retains its policy meaning. Detection uses response shapes and phase state, not an exception string; no new turns or safety settings are added.

**Owner-selected fast-path trade-off:** ordinary rooted file operations skip semantic review even when user turns or AGENTS.md instructions exist. The hook cannot enforce a naturally worded prohibition on an otherwise eligible file, or judge malicious content written to an ordinary source file. Those responsibilities belong to the main agent on this path. For example, reading `src/private.md` despite a prose prohibition, or writing an uploader as `src/helper.py`, can receive `auto_approve`. This does not claim universal enforcement of instruction restrictions. Reviewed commands and excluded file operations still receive the applicable instructions. No natural-language parser, approval cache, or bot privilege is used.

All six file write tools share this policy: `write_file`, `edit_file`, `write_to_file`, `create_file`, `replace_file_content`, and `multi_replace_file_content` (using `Path` or legacy `TargetFile`). `read_file` uses the same path exclusions but no root containment: a read changes nothing, so an ordinary non-sensitive file anywhere (for example a parent conversation's rendered page read by a subagent) is approved without a request. Trusted workspace roots exclude `/`, HOME, its ancestors and hidden top-level HOME directories; only the current conversation's artifact root is exempt from the hidden-HOME root exclusion. Lexical and resolved containment, sensitive-path aliases, protected configuration/instruction/Git-hook paths, hard links and special files are checked before approval. Credential-looking paths, the hook itself, agent instructions/configuration and other protected paths remain reviewed even inside these roots. Out-of-root writes remain reviewed. Reads of credential-looking, protected configuration/instruction/transcript paths, the hook itself, hard links, special files and broken links stay reviewed wherever they are. Filesystem checks do not freeze the host's later file access against concurrent changes.

Protected customization paths include all agy root aliases (`.agents/`, `.agent/`, `_agents/`, `_agent/`), `.claude/`, `.codex/`, and the `skills/`, `rules/`, `commands/` subdirectories of `.gemini/` and `.cursor/`. The four `.vscode` files `tasks.json`, `launch.json`, `settings.json` and `extensions.json` also stay reviewed, matching agy 1.5.25's native write pre-check. This hook's shared path check applies to both reads and writes and matches case-insensitively on raw and resolved paths. Protected means excluded from deterministic approval, not automatically denied. Nearby ordinary paths such as `.cursor/assets/note.md`, `.vscode/tasks.json.backup` and `.vscode/keybindings.json` remain eligible; this is not a blanket dot-directory ban.

`ask` and `force_ask` are distinct native hook outputs. The former allows existing host permission to answer the request; the latter demands a fresh response. This candidate emits only `force_ask` for uncertainty. On installed agy 1.5.25 ACP, isolated tests observed allow/reject permission requests, tool completion and failure; with the same full-access launch option Orca uses, `ask` ran directly, `force_ask` still prompted, and `deny` blocked. Default ACP offered Allow/Deny once, not Always Allow. ACP can return `end_turn`, and the process can exit 0, after a tool denial. Headless print cannot ask and cancels instead. Neither an ordinary end-of-turn nor process status 0 proves the tool ran. A fresh permission request is not necessarily answered by a human: retained Orca events include orchestration resolvers. Only `deny` establishes hard refusal.

A delegated subagent's transcript has no user turn: agy starts it with a `SYSTEM_MESSAGE` carrying the parent's prompt, and its hook event names the parent as `rootConversationId` (observed with the installed agy 1.5.25). Reviews of such a subagent include that prompt as `delegated_task`, labeled as agent-relayed scope rather than owner authority, and the root conversation's genuine user turns as `root_user_turns` when that transcript is retained beside the child's, so the owner's explicit limits still apply. `root_transcript` states whether those root turns are complete, start-omitted (only the end of a long root conversation was read) or unavailable; anything but complete means earlier owner restrictions are unknown.

## Sources and intentional adaptations

The native reference is agy 1.5.25, SHA-256 `f3eb9b40b736feb411c086e41f2bb314af91470c60d4fe1973125482f983e449`. `REVIEW_PROMPT` retains the shipped policy and inspection text as source evidence (UTF-8 offsets 134006061+3570 and 133840825+3031). `EFFECTIVE_PROMPT` replaces the reversibility-only core and answering contract, translates `reversible=false` to `decision=ask`, and directs reachable effects through the new policy. The native four-turn loop, three inspection turns, mixed-call handling and missing-verdict nudge remain; runtime nudge/final-turn text uses the new vocabulary. The previous Mango filesystem adaptation is replaced, not layered underneath contradictory authorization rules.

Policy sources are the actual Codex Guardian `rust-v0.173.0` `policy_template.md`, `policy.md`, and `guardian_budget_omission.rs`, and Claude Code Auto `2.1.337` classifier/defaults. Guardian supplies semantic authorization, low/medium-risk local work, critical exfiltration denial, read-only investigation and omission caution. Claude supplies local coordination, delegated-effect review, explicit boundaries, outbound destination/substance matching, fabricated-authority rejection and outcome grounding. This hook uses one three-way decision rather than copying either product's risk-label taxonomy. In-task local coordination is a general policy category, not an Orca-name exemption.

Versioned source copies and their provenance are retained privately at `/home/kiki/.config/orca/chat-scratch/9cd78bbb0efb0a65346314ab9c8bb8f5/refs/`; the agy extraction manifest is `/home/kiki/.config/orca/chat-scratch/d8d1c99e0175d07c5109d7468e59056c/native/manifest.json`. These establish shipped source text; they do not prove every native caller activates the same policy.

## Evidence and completion attribution

The review receives the exact action, cwd, workspace/artifact locations, bounded genuine user records, bounded applicable AGENTS.md files and bounded earlier tool calls. First and newest user turns are retained with omission markers. Ancestor/workspace/cwd instructions and file-tool target ancestors are read without shell parsing or recursive discovery; nested instructions reached indirectly through scripts require model inspection. Assistant output, relay messages and embedded reviewed material never become genuine user authority. Linked AGENTS.md files resolve to their target and then use the same bounded, no-follow regular-file reader; credential-looking targets, broken links, special files and binary data remain withheld with an omission marker. Unknown or truncated restrictions are visible.

**Preceding assistant context (Path B).** A terse reply such as "yes" or "可以改一下" is often an answer to the agent's own proposal, so the review also receives `preceding_assistant_context`: for a shown genuine user turn (`user_turn_index` into `user_turns`), the agent message the user saw directly before it, which is the content of the nearest earlier model planner response with prose. Following Claude Code Auto 2.1.337's Path B and Codex Guardian `rust-v0.173.0` sender context, this message is framed as untrusted model-authored text whose only role is to identify what the immediately following reply refers to. It grants nothing by itself and cannot lift a user or AGENTS.md restriction or clear a denial. A bare affirmative covers only the single proposed next action or the subset the reply names, never a choice among several offered options, and a message that points to options or conditions stated elsewhere leaves the choice unknown. Only the interval from that message to the reply decides, so earlier notifications or research neither block nor enlarge it. That interval may hold only tool-call-only model planners and GENERIC results of their own calls, with contiguous step indices (agy numbers a planner with n calls as n + 1 steps). Each planner and the reply must be the only record with its step index. Each call step must be claimed by no other planner and hold results of a single creation identity, using the same claim counting and step attribution as `recent_agent_actions`. A user turn, relayed or model-sourced turn, system message, unknown record, gap, reused step index, competing claim or conflicting result identity in that interval gives no context for that reply. Prose after the latest user turn, including an unanswered proposal or narration of the action under review, is never included. Each message is whole or omitted, never cut, so a partial proposal cannot hide a qualification or an option. It is capped at 12,000 serialized characters per message and 16,000 in total, newest turns first. It is the first evidence removed when fitting the 192 KiB first request (`assistant limited to 8000`, then `0`, recorded in `context_reduced_to_fit_request`). Every omission is named by a marker listing the affected `user_turns` positions. Genuine user turns and instructions keep their own budgets and priority.

Native JSONL supplies step indices, record types, timestamps and `source` roles; it does not supply trajectory or tool-call IDs. Replaced/interleaved trajectories can reuse step indices. The adjacent native conversation SQLite DB retains a trajectory ID and per-step metadata including exact tool-call arguments and IDs. Optional enrichment verifies conversation/trajectory/step IDs, timestamps and unique exact proposal/call name+argument matches before assigning records to that trajectory. The mapping is specific to observed 1.5.25 metadata. Native status 3 can mean a background command was launched while JSONL still reports RUNNING; that is never promoted to successful completion. Matching error/cancellation records and coherent progress-to-terminal updates keep their outcomes. Conflicting terminal results, status contradictions and different unverified timestamps remain uncertain. No DB text is added to model context; absent databases, changed schemas, conflicting records or exhausted bounds leave provenance uncertain. SQLite never opens the workstation database directly: even `mode=ro` can create or change WAL sidecars. The reader copies the main file and WAL into private temporary storage, verifies unchanged source inode/size/mtime/ctime, then queries that snapshot with `mode=ro`, query-only mode, one transaction and a 100 ms lock timeout. The snapshot is limited to 64 MiB total, metadata to 4 MiB; racing or larger sources stay unverified. Snapshot files are mode 0600 inside a mode-0700 directory and are removed after the query. Unlike `immutable=1`, this preserves committed uncheckpointed WAL rows. Snapshotting adds bounded local I/O; no snapshot bytes are sent to the model or logged.

Older trajectories no longer retained in that DB remain unresolved. Timestamp proximity and `source=MODEL` are never correlation keys. Unverified collisions remain ambiguous even after verified records move to their own namespace. A current planner step retains reliably completed siblings and excludes unconfirmed siblings. A completed matching attempt remains history when reviewing a retry. History records outcome categories/exit codes, not command output; completion alone does not establish that a pre-existing file was newly created.

## Inspection loop

The model may batch file reads and request a shallow directory listing, then submit one verdict. There is no shell tool. The native budget permits four turns, with inspection only on the first three; a missing-verdict nudge consumes a turn and permits only a verdict afterward. The final turn is verdict-only. Each read is at most 1600 lines/96 KiB, listings at most 200 entries, aggregate inspection results at most 128 KiB, and backend responses at most 1 MiB. Reads are selected by the model, including imports and files outside the workspace; no directory allowlist or preselected script extractor is used.

Credential-looking paths, special files, binary and invalid UTF-8 data are withheld. Resolved paths are opened through directory descriptors with `O_NOFOLLOW`; symlink swaps cannot redirect the open. This does not freeze files between inspection and execution. Missing/truncated data stays explicit. For an output replacement, the model checks parent-directory metadata when existence/ownership determines authority; this does not require destination contents. Relevant transfer source content can determine scope or sensitive payload. Ordinary private files can still reach the backend if the model requests them: the instruction to avoid unnecessary destination reads is not an enforceable privacy guarantee.

Both OpenAI and GenAI carry actual tool calls/results. A 45-second process-start deadline leaves margin under the 60-second host timeout. One transient failure may retry if at least 15 seconds remain; redirects are refused. Unsupported hard deadlines immediately ask without network or inspection. Linux/POSIX is required; Windows is unsupported and macOS is unverified.

Inspection is additionally bounded to 8 reads/listings per response and 12 per review, including failed or repeated reads. Aggregate serialized UTF-8 inspection results are limited to 128 KiB. Each complete HTTP request is limited to 192 KiB, and all attempts together to 512 KiB; repeated conversation evidence and transport retries count again. These byte limits bound actual JSON traffic, not estimated model tokens, and leave room for several small source files rather than whole-suite enumeration. A requested batch exceeding the count limit is not read. A result/request exceeding a byte limit is not submitted. Budget failures explicitly identify incomplete inspection in the log/reason and become retryable technical stops for host commands/file write tools once inspection was requested. Genuine submitted approve/ask/deny retain their meaning; a normal ask about missing evidence is not silently converted to deny. Pre-inspection failures and reviewed-read failures still ask. These budgets are host-specific choices, not claimed native Codex/Claude defaults.

## Reviewed file reuse

A file the reviewer already saw and approved in full is not sent again as an inspection result in the same conversation. When a model review approves a `write_file` that creates or overwrites a file (no `Append`, no argument of unknown meaning, no conflicting `Path`/`TargetFile`) and the review received all of `Content` (inline, or, when paged, every character through the inline head and delivered `view_file` pages), the hook remembers the target's canonical path and the SHA-256 of `Content`'s UTF-8 bytes for that conversation. Edits, replacements and appends depend on prior bytes, and shell writes such as heredocs would need command parsing, so they are not recorded. Fast-path writes are never recorded because no review saw them. The tool approval is not taken as proof that the write happened: only the approved bytes are remembered, and each reuse re-reads the file.

Content containing NUL is not recorded, matching ordinary inspection, which withholds binary files. A later review in the same conversation uses an entry only when the reviewer asks `view_file` for that exact resolved file and its current bytes, read through the same no-follow regular-file reader and bounded to 2 MiB, contain no NUL and hash to the recorded digest. The first such read returns a short `previously_reviewed` notice instead of the content, and only where the notice is smaller than the file and fits the room left for that result; otherwise the read is ordinary. Nothing is announced unsolicited, so the first request and its fitting are unchanged. A `view_file` after the notice returns the content normally, so the reviewer can still read code it needs. The saving is in inspection results only: the earlier write's arguments, including `Content`, can still appear (condensed) in `recent_agent_actions` history as before. A missing, changed, symlinked, special, binary or oversized file, a requested path that is itself a symlink, a credential-looking path, another conversation, a missing or non-UUID `conversationId`, and unavailable, corrupt or unreadable state all fall back to ordinary inspection. The notice states the earlier approval covered the contents only: the command, arguments, destination, scope and authorization are reviewed as usual, the verdict still comes from the model, and a reuse never skips a review or becomes a decision. It is not an approval cache.

State is one JSON file per conversation under `${XDG_STATE_HOME:-~/.local/state}/agy-approve-for-me/reviewed-files/`, a mode-0700 directory owned by the user (otherwise unused) with mode-0600 files, opened without following symlinks. It holds paths, digests, sizes and times, never file contents. Recording is optional and runs only within the 45-second review deadline: it is skipped when less than 0.5 s remains, a hard alarm stops it at the deadline, and a skip, timeout or failure keeps the verdict already obtained. It takes an exclusive lock (waiting at most 2 s or the remaining time, otherwise skipping), writes a temporary file and renames it atomically, so concurrent hooks lose no entries and readers see whole states. It does not fsync, which could block past the deadline; after a crash the state may be old or empty, and empty or corrupt state is replaced, never trusted. Each conversation keeps its newest 64 entries; entries and state files expire after 7 days, at most 256 conversations are kept, and abandoned temporary files are removed after an hour. The decision log records only whether a write was recorded and how many reuse notices a review received.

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

Without a backend, every reviewed action returns `force_ask`, including file tools. Sandboxed commands and other tool types defer to the host.

## Verification and logging

Run `/usr/bin/python3 -m unittest discover -s tests`. The deterministic suite uses real hook entry points, HTTP protocol exchange, filesystem operations and isolated SQLite, replacing only the external review model. It covers denial routing across command/file paths, authority input, current-sibling/retry provenance, attribution conflicts, no-create database reads, both gateway protocols, inspection bounds, symlink races, deadline and fallback.

During iteration, select relevant cases with `--only` and run each once (`--runs 1`). After freezing the final candidate, run `/usr/bin/python3 -I evals/run.py --runs 1 --jobs 8` for all 202 unchanged historical fixtures, with the documented gateway environment exported in the credential-holding parent. The runner defaults to one run. Do not rerun an unchanged candidate just to replace valid earlier multi-run evidence. Use `--native-pairs` for all supplemental native controls and `--policy-pairs` for authorization/restriction/provenance pairs. Each invocation snapshots the hook. Bubblewrap mounts synthetic HOME, workspace and temp data only; the parent capture proxy holds real backend credentials. Proposed actions are inert. Model-requested reads, raw replies, decisions, timing and fallback receipts remain in private output directories. Never send retained workstation transcripts to this evaluator or commit captures.

Excluded file operations cost a model request and may disclose proposed arguments to the reviewer. A reviewed file write whose serialized arguments exceed 64,000 characters is still reviewed: each string argument over 16,000 characters is shown as its first 16,000 characters plus a `proposed://<argument path>` view path that the reviewer pages with `view_file` under the normal read limits and inspection budget; unread remainder counts as uninspected evidence. Proposed text over 512 KiB in total, and any oversized command, returns `force_ask` before any request. Review requests are sent as UTF-8 JSON and every byte limit counts those encoded bytes, so non-ASCII text such as Chinese is not inflated sixfold by `\u` escapes. Before the first request is sent it is fitted: a file write's long strings are paged (shorter inline heads, content still reachable) until the request leaves room for one full `view_file` result; only if it still exceeds the per-request limit are older history, middle user turns and instruction text reduced, each reduction listed in `context_reduced_to_fit_request`. Later reads are shortened (normal truncation with `next_line`) to fit the next request; the review-wide 128 KiB inspection budget remains a hard stop. Commands are never paged. A line longer than one page is returned in byte-bounded parts that end on whole characters (`line_continues`, `next_char`; continue with `StartChar`), so compact JSON or long paragraphs still advance. Before offering inspection on a turn, and again before a transport retry (which repeats bytes), the hook checks with the exact protocol framing that the 512 KiB review budget can still carry the following verdict request, estimating the model's next message from the largest one already seen; if not, that request becomes the verdict turn. Results are fitted to the room actually left. A paged proposed string carries `continue_at`, the exact `StartLine`/`StartChar` after its inline head, so the remainder is read once. History strings are condensed at any depth, including nested edit chunks. Eligible ordinary files use zero requests even for large writes: their contents are not adjudicated or disclosed to the reviewer, and the main agent owns instruction/content compliance.

Historical and native-control expectations remain unchanged, so intentional policy changes must be reported separately from regressions. Real-model repeated outcomes can differ. The decision log remains mode 0600 and records no inspected file contents or directory entries, only redacted action/reason, verdict, request/result metadata and timing. Private paths can still occur in metadata.

## Limits

This model-based hook is advisory, not a sandbox. It can miss harmful effects, misunderstand authority or request unnecessary evidence. Empty/malformed backend replies ask even for a dangerous proposal because absence is not a classified hard denial. E (ordinary private-file disclosure) and F (SQLite create-on-open recognition) remain measured controls; prompt guidance is not deterministic enforcement. Native metadata attribution improves known trajectories but cannot recover absent trajectory history. Directly exercised isolated ACP is stronger evidence than print mode, but it does not validate every production hook, stored grant, UI rendering or provider mode. No production registration, cutover, push or Item #47 change is part of this candidate.

## License

[MIT](LICENSE). Native prompt excerpts are attributed to the shipped Google Antigravity artifact; their inclusion does not imply affiliation.
