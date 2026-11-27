# Roadmap

v0.1 does one thing end to end: Claude Code transcripts and hooks in, ECS events with
argument provenance out, Sigma and Wazuh rules on top, measured on synthetic scenarios and a
real benign corpus. This page lists what it does not do and the concrete next steps, most
valuable first. The gaps come from the incident review in [threat-model.md](threat-model.md).

## What v0.1 does not do

- **Other agents.** Only Claude Code is read. Codex CLI, Gemini CLI, Copilot and Cursor have
  researched formats (below) but no adapter.
- **Code that runs without the model.** Install scripts, startup hooks, MCP server launches,
  extension code and background git leave no tool call. Sixteen of the 33 incidents in the
  threat model are endpoint-only for this reason.
- **Process telemetry.** Events are never joined to Sysmon or EDR data.
- **OpenTelemetry input.** OTel events are not read (see the limits below).
- **Blocking.** mandante detects and explains; it never denies a tool call.
- **Tool definitions as sources.** Instructions in an MCP tool's description are not a
  provenance source, so what they cause is `unattributed`. (The instructions an MCP server adds
  to the context, and the descriptions of installed skills, are sources in transcript mode.)
- **Hidden-text decoding.** Unicode tags and zero-width characters raise markers but are not
  decoded before indicators are extracted.
- **Semantic matching.** Attribution is equality of normalized indicators; a paraphrased or
  encoded value is `unattributed`.
- **MCP arguments.** Secrets passed as MCP tool arguments get no sink class.
- **Some execution paths.** Writes to `.vscode/tasks.json`, git hooks, hook templates and
  repository git configuration, and `~/.ssh/authorized_keys` get no sink class; MDT-004 does
  not know VS Code's MCP `servers` key, and sees only an Edit's replacement text.
- **Hook-mode attachments.** Hooks receive no attachment records (`CLAUDE.md`, auto memory,
  `@file`, files edited outside the agent, other hooks' context, MCP server instructions, the
  skill listing, queued messages, skill bodies), so that content is a source only in transcript
  mode, and a follow-up the human queued has human precedence only there.
- **CI logs.** Agent runs in CI (for example `claude-code-action`) are out of scope.
- **Log integrity.** The events file has no signature or hash chain.

## 1. Adapters for other agents

The logsource (`product: ai_coding_agent`) and the event schema are agent-neutral; an adapter
maps one agent's records to the same events, and `gen_ai.agent.name` and
`gen_ai.provider.name` say which agent and provider it was. The facts below come from the
project's research on 2026-11-26: **V** means checked in official docs or vendor source,
**C** community sources only, **U** unverified.

| Agent | Transcripts | Hooks | Start with |
|---|---|---|---|
| OpenAI Codex CLI | `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-<time>-<thread_id>.jsonl` (V). Lines are `{timestamp, ordinal?, type, payload}`; the first is `session_meta` with `cwd`, `cli_version`, `model_provider` and git details (V). Tool calls and outputs are `response_item` payloads of type `function_call` and `function_call_output` (C). Rollouts untouched for 7 days are zstd-compressed to `.jsonl.zst` (V, source). | `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SubagentStart`, `SessionStart` and more; stdin carries `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, and tool events add `tool_name`, `tool_use_id`, `tool_input` (V). | **First.** Its hook stdin is closest to Claude Code's. |
| Google Gemini CLI | `~/.gemini/tmp/<project-id>/chats/session-<time>-<id8>.jsonl`, append-only: a metadata line, then messages `{id, timestamp, type, content}`; model lines carry `toolCalls[{id, name, args, result, status}]`; `$set`, `$patch` and `$rewindTo` lines mutate earlier records (V). | `BeforeTool`, `AfterTool`, `SessionStart` and more; stdin `{session_id, transcript_path, cwd, hook_event_name, timestamp}`, `BeforeTool` adds `tool_name`, `tool_input`, `mcp_context` (V). | Second. Results live inside the call record and rewinds retract history, so the adapter must replay mutations before attributing. Gemini CLI stopped serving consumer and free Code Assist users on 2026-06-18; the storage of its successor, Antigravity CLI, is U. |
| GitHub Copilot CLI | `~/.copilot/session-state/<session-id>/events.jsonl` (V); the record envelope is undocumented (U). | `preToolUse` input `{sessionId, timestamp, cwd, toolName, toolArgs}`, plus `postToolUse`, `userPromptSubmitted`, `subagentStart` and more; `transcriptPath` only on stop events (V). | Hook-first, until the transcript envelope is documented. |
| Copilot in VS Code | Chat sessions under the editor's `workspaceStorage` as JSON, a mutation log from about 1.109 (C). | `sessionStart`, `userPromptSubmitted`, `preToolUse` (`toolName`, `toolArgs`), `postToolUse` and more (V); repository hooks need a trusted folder. | Hooks, or OTel spans (below). |
| Cursor | Undocumented. Community reports `~/.cursor/projects/<encoded-cwd>/agent-transcripts/<id>/<id>.jsonl`, tool outputs missing, and `transcript_path` null on Windows (C). | `preToolUse`, `postToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `afterFileEdit`, `beforeSubmitPrompt` and more; stdin includes `conversation_id`, `workspace_roots`, `transcript_path`, `model` and the user's email (V). | Hook-only. The adapter must drop `user_email` before anything is written. |

Sources: Codex [hooks](https://learn.chatgpt.com/docs/hooks),
[rollout recorder](https://raw.githubusercontent.com/openai/codex/main/codex-rs/rollout/src/recorder.rs),
[compression](https://raw.githubusercontent.com/openai/codex/main/codex-rs/rollout/src/compression.rs);
Gemini [hooks reference](https://geminicli.com/docs/hooks/reference/),
[chat recording](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/packages/core/src/services/chatRecordingService.ts),
[transition to Antigravity](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/);
Copilot CLI [config directory](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference),
[hooks](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference);
VS Code [hooks](https://code.visualstudio.com/docs/agent-customization/hooks);
Cursor [hooks](https://cursor.com/docs/agent/hooks).

Each adapter also needs: the agent's tool names mapped to source classes and sink parsing (the
catalogs already list the agents' config paths); its approval modes kept raw in
`mandante.permission_mode` and MDT-001 extended to their bypass values (Codex
`approval_policy = never` and `danger-full-access`, Gemini `yolo`, Copilot `allow-all`,
Cursor's force and run-everything modes); `gen_ai.agent.name` and `gen_ai.provider.name`
widened from constants to enumerations in the event schema; and synthetic fixtures for the
evasion options the research found, such as Codex's `--ephemeral`, which writes no rollout.

## 2. OpenTelemetry ingestion, within its limits

Claude Code's OTel export cannot carry provenance on its own, because the content provenance
needs is off by default
([monitoring docs](https://code.claude.com/docs/en/monitoring-usage)):

- `claude_code.tool_result` log events carry the tool name, success, duration and sizes; the
  command and tool input appear only with `OTEL_LOG_TOOL_DETAILS=1`.
- Tool output appears only on beta trace spans with `OTEL_LOG_TOOL_CONTENT=1`, truncated at
  60 KB.
- Prompt text appears only with `OTEL_LOG_USER_PROMPTS=1`.

The plan is an OTLP-file adapter that maps tool events to `tool_call` events for the
sink-class rules, computes provenance only when the content attributes are present (marking
truncated sources), and keeps one thing transcripts lack: `claude_code.tool_decision.source`,
which says whether a call was approved by configuration, a hook or the user. Codex, Gemini
and Copilot export comparable events (`codex.tool_result`, `gemini_cli.tool_call`, VS Code's
`execute_tool` spans with opt-in content capture). Turning on content capture ships tool
output to the collector, the privacy trade-off mandante avoids by default.

## 3. Correlation with Sysmon and EDR by process ancestry

The endpoint-only half of the threat model needs process telemetry, and a join that is better
than "same host, nearby timestamps":

- **Record the agent's process.** The hook sensor runs as a child of the agent, so it can
  record its parent's pid and image (`process.parent.*`) on every event. Transcripts cannot,
  so the join works in hook mode only.
- **Match tool calls to processes.** A Bash `tool_call` matches the shell process the agent
  started between `PreToolUse` and the call's result, with the same command line.
- **Flag what has no tool call.** A child process of the agent that matches no tool call is a
  harness action: a startup hook, an MCP server launch, background git. That is the signal
  for the [Mini Shai-Hulud](threat-model.md#mini-shai-hulud-teampcp),
  [GitSpawn](threat-model.md#gitspawn-core-fsmonitor) and
  [MCPoison](threat-model.md#cursor-mcpoison-cve-2025-54136) rows.
- **Pair with file-read telemetry** for credential reads by other processes (Sysmon has no
  read event: use SACL auditing with Security event 4663, auditd or ESF), and with
  file-integrity monitoring for in-place config edits, which Sysmon event 11 misses.

In Wazuh the join is `if_matched_sid` with `same_field` across the mandante and Sysmon
decoders; in Elastic, an EQL sequence by `process.entity_id`. The process-level rules
themselves already exist (Elastic's endpoint GenAI rules, Splunk's auditd rule,
ai-dfir-toolkit, PurpleLog, open SigmaHQ pull requests); mandante would add the join, not
duplicate them.

## 4. Closing the catalog and rule gaps

Each item comes from a row of the threat model:

- Add `.vscode/tasks.json`, `.git/hooks/**`, hook templates, `core.hooksPath` and
  `init.templateDir` settings, and repository git configuration keys that run helpers
  (`core.fsmonitor`) to the catalogs, as `agent_config_write` or `persistence_write`.
- Add `~/.ssh/authorized_keys` to `persistence_write`.
- Add VS Code's MCP `servers` key to MDT-004 (API base-URL overrides are matched through
  `env` and `BASE_URL`). In transcript mode, rebuild an Edit's resulting text from the
  result's `originalFile` so MDT-004 sees the whole file.
- Read new `attachment` records from the payload's `transcript_path` at UserPromptSubmit and
  PreToolUse (bounded tail, per-session offset, regular non-symlink file under the Claude
  projects directory), so hook mode gets `CLAUDE.md`, auto memory, `@file`, hook context, MCP
  server instructions, the skill listing, queued messages and skill bodies as sources, through
  the transcript adapter's attachment readers.
- Give MCP tool calls a sink class when their arguments match a secret pattern.
- Treat MCP tool definitions as a source class, once transcripts or hooks expose them.
- Decode Unicode tags and drop zero-width and bidi characters before extraction, and record
  such matches as `match: hidden`.
- Diff repository-scoped agent configuration (hooks, MCP servers, permissions, `env`) at
  session start and emit the change as an event, so a planted hook is visible before it
  runs.
- Cross-check commits that claim agent authorship against local sessions, as in
  [ChainDrop](threat-model.md#chaindrop-keyv-worm).
- Read CI agent logs (`claude-code-action`) with the transcript adapter.

## 5. An opt-in enforcement mode

A `PreToolUse` hook can deny a call
([hooks reference](https://code.claude.com/docs/en/hooks)), so mandante could ask or deny
when a sensitive sink has verdict `untrusted`. Doing it well means choosing fail-closed or
fail-open per class, meeting a latency budget that the measured overhead supports, and
accepting the false-positive rate of the benign-corpus measurement (0.41 MDT-006 alerts per
1,000 tool calls in [measurements.md](measurements.md)) as a cost the user pays in prompts. Inline guards already take this path (Taintwatch, TaintTrail, Sage,
Prempti); mandante would stay detection-first and offer `ask` with the provenance explanation,
never a silent deny.

## 6. Upstreaming the logsource to SigmaHQ

SigmaHQ has no logsource for agent-native events; the open pull requests aimed at coding
agents use Sysmon-style logsources (`process_creation`, `file_event`, `pipe_created`) or web
server logs. The proposal in [logsource.md](logsource.md)
(`product: ai_coding_agent`, three categories, ECS and `mandante.*` field names) would go to
the Sigma specification's taxonomy appendix with a pySigma processing pipeline, after a
second adapter shows that it is agent-neutral. The `atlas.*` tag namespace would be proposed
alongside. Rules contributed upstream would carry SigmaHQ's Detection Rule License rather
than this repository's Apache-2.0.

## 7. Measuring against the ACE dataset

The ACE paper ([arXiv 2609.28915](https://arxiv.org/abs/2609.28915)) recorded 4,047 Claude
Code sessions with paired application-level and syscall evidence across 17 threat models,
and measured Falco's default rules near chance (AUROC 0.565 and 0.572). Its data is promised
"upon acceptance" and was not available on 2026-11-26. If it is released:

- run the transcript adapter over its application-level logs, if they are Claude Code
  transcripts or hook payloads;
- report coverage per threat model, and MDT-006 against the baseline MDT-102 on the same
  sessions;
- use the highest alert level per session as an ordinal score, so the result is comparable
  with the paper's AUROC figures;
- use its syscall side to test the process-ancestry join of step 3.

## Smaller items

- Make the six Wazuh rules that MDT-006 always outranks in the scenarios (100404, 100407,
  100408, 100409, 100413, 100422) the reported rule of at least one logtest line, with
  human-directed variants of those scenarios, and add a scenario that interleaves two sessions
  to test seed hiding ([measurements](measurements.md#4-wazuh-parity)).
- Chain each event line to the previous one with a hash, so local tampering before shipping
  is detectable.
- Re-run the adapter tests against new Claude Code releases: the transcript format is
  internal and changes between versions.
- Measure the benign corpus on more than one developer's sessions.
- A resident sensor that receives hook payloads over a local socket, to cut the per-call cost
  of starting Python (p50 221 ms per hook process on the Windows measurement host; see
  [measurements.md](measurements.md#3-throughput-and-hook-latency)).
- Close the two corpus false-positive classes in
  [measurements.md](measurements.md#triage-of-the-15-remaining-mdt-006-alerts): context paths
  held in shell variables, and hostnames extracted from dot-file names.
- Require `mandante.provenance.untrusted` on MDT-101's first step, or lower it, after the
  corpus run showed 195 alerts in 6 benign sessions.
