# mandante — design

*Mandante* is Spanish for "principal": the party an agent acts for. This document is the
build contract for v0.1. Every module, field name, rule ID and file path below is binding for
implementers; anything marked **builder's call** is left open on purpose.

## 1. Thesis

Rules that identify an AI coding agent by process ancestry can tell *that the agent did
something*. They cannot tell *who asked for it*. That gap is why they are noisy: Elastic tags its
own permission-bypass rule `Noise: High` ([rule at a pinned commit](https://github.com/elastic/detection-rules/blob/06a05eb45d6e10d8f4ddc24ac88edcd5c4f47ee6/rules/cross-platform/defense_evasion_genai_cli_unsafe_permission_bypass.toml)), endpoint
vendors report benign Claude Code, Cursor and Codex sessions tripping attacker rules, credential
access among the most common, and the ACE paper measured Falco's default rules near chance
(AUROC 0.565) on Claude Code sessions ([arXiv 2609.28915](https://arxiv.org/abs/2609.28915)).

An agent reading `~/.aws/credentials` because the human asked for help with an AWS profile is a
normal event. The same read because a README the agent just opened told it to is an incident.
The process tree is identical. The difference is in the agent's own record: **which input put
that path into the action's arguments.**

mandante computes that from logs the agent already writes (transcripts) or can be made to write
(hooks), emits it as ECS fields, and lets ordinary Sigma and Wazuh rules condition on it.

## 2. Scope

### In v0.1
1. **Claude Code** as the one fully supported agent: offline transcript adapter and live hook
   sensor. Both produce the same normalized events.
2. Normalized event schema: ECS 9.5 + `gen_ai.*` (ECS beta / OTel GenAI semconv) + `mandante.*`.
3. Indicator extraction, sink classification and **argument provenance** (§7).
4. A Sigma rule pack over a documented custom logsource (§9), evaluated by mandante's own small
   Sigma engine, differentially tested against pySigma 2.1's reference matcher.
5. Wazuh 4.14 rules equivalent to the Sigma pack, validated with `wazuh-logtest` in the official
   `wazuh/wazuh-manager:4.14.11` container.
6. Synthetic scenarios grounded in real incidents, plus near-miss benign scenarios.
7. Measurement: coverage matrix on scenarios, false-positive rates on a real benign corpus of
   Claude Code transcripts (aggregate numbers only), the time-order baseline vs value-level
   provenance comparison (§9.4), throughput.

### Out of v0.1 (roadmap, documented, not built)
- Adapters for Codex CLI, Gemini CLI, Copilot CLI, Cursor (formats are researched and recorded in
  `docs/roadmap.md`; Codex and Gemini hook stdin is close to Claude Code's).
- Process-level (Sysmon/EDR) rules for agents. These already exist: Elastic's endpoint GenAI
  rules in elastic/detection-rules (the three mandante cites are pinned at commit `06a05eb` in
  the rule references), Splunk's auditd rule, depalmar/ai-dfir-toolkit, PurpleLog, and open
  SigmaHQ pull requests for agent process rules. mandante cites them and does not duplicate
  them.
- Blocking/enforcement. mandante detects and explains; inline guards exist (Taintwatch, TaintTrail,
  Sage, Prempti).
- OTel ingestion. Claude Code OTel log events carry no tool output, so provenance cannot be
  computed from them alone (§12).

### Anti-goals
- Claiming "first" for anything listed in the prior-art table of the README.
- Any committed byte of the author's real transcripts. Corpus results are aggregates.
- Any real malicious payload in the repository. Scenarios are inert text with canary values.
- A hook that can break, slow down or block the agent.

## 3. Architecture

```
Claude Code transcripts (*.jsonl)        Claude Code hooks (stdin JSON)
        │ sources/transcript.py                 │ sources/hook.py  (fail-open sensor)
        ▼                                       ▼
   normalize ──► indicators.py ──► sinks.py ──► provenance.py
        │                                       │ (hook mode: per-session state file of
        │                                       │  hashed source indicators)
        ▼                                       ▼
   normalized events (ECS JSON Lines) ──────────┬───────────────► Wazuh agent (localfile json)
        │                                       │                    └► manager rules 100400-100449
        ▼                                       │
   engine/sigma.py (+ correlation) over rules/*.yml
        ▼
   alerts (ECS JSON Lines) + `mandante explain` narrative
```

The sensor never evaluates rules. It emits enriched events; detection happens in the SIEM or in
`mandante scan`. One normalization path serves both modes; a parity test asserts that a scenario
replayed as hook payloads and the same scenario as a transcript yield identical provenance verdicts.

## 4. Repository layout (binding)

```
mandante/
  README.md  LICENSE (Apache-2.0)  SECURITY.md  pyproject.toml
  .gitignore  .gitattributes  .gitleaks.toml
  requirements/runtime.txt  requirements/dev.txt        # exact pins + --hash
  .github/workflows/test.yml
  src/mandante/
    __init__.py  __main__.py  cli.py
    model.py            # field constants, event builders, flatten(), EVENT_SCHEMA_VERSION
    catalog/*.toml      # secrets, paths, commands, markers, domains (§13 owners)
    catalog.py          # loads + validates catalog/*.toml (tomllib)
    sanitize.py         # control chars, truncation, secret redaction for output
    emit.py             # JSON Lines writer, 65,000-byte line cap, rotation for the sensor log
    indicators.py       # extraction + normalization
    shell.py            # tolerant bash/PowerShell parser (never executes), used by sinks/indicators
    sinks.py            # sink classification of tool calls
    provenance.py       # source classes, attribution, verdicts, delegation
    normalize.py        # event fields both adapters derive the same way (mode parity)
    explain.py          # human-readable provenance narrative
    sources/__init__.py  sources/transcript.py  sources/hook.py  sources/events.py
    engine/__init__.py  engine/yamlsafe.py  engine/sigma.py  engine/correlation.py
    engine/detection.py  engine/values.py  engine/condition.py  engine/alerts.py   # private
    measure.py          # coverage + corpus + throughput harness
    rules/              # Sigma rules shipped with the package (*.yml, mr_*.yml)
  integrations/wazuh/  mandante_rules.xml  agent-ossec.conf.snippet  README.md
  integrations/claude-code/  settings.hook.json  README.md
  schema/event.schema.json  schema/alert.schema.json
  scenarios/*.yml                      # scenario specs (source of truth)
  scripts/build_fixtures.py            # scenarios/*.yml -> tests/data/{transcripts,hooks}/
  scripts/make_logtest_samples.py      # fixtures -> Wazuh logtest input lines
  scripts/run_logtest.sh               # docker wazuh-manager:4.14.11 logtest runner
  tests/  (pytest)   tests/data/transcripts/*.jsonl  tests/data/hooks/*.jsonl
          tests/data/expected.toml     # scenario -> expected rule ids + provenance verdicts
  docs/ design.md event-schema.md logsource.md provenance.md threat-model.md rules.md
        measurements.md roadmap.md evidence/
  investigations/001-*.md
```

Python ≥ 3.12. **One runtime dependency: PyYAML** (pinned `6.0.3` with hashes; `>=6.0.3,<7` in
pyproject). Dev: pytest, ruff, pySigma 2.1.2 + sigma-cli 4.0.1 (conformance test and `sigma
check`; isolated, hash-pinned). TOML via stdlib `tomllib`. No network access anywhere in the
package. ruff rules `E,F,I,B,S`, line length 100.

## 5. Normalized event schema (binding)

One JSON object per line. Nested objects in the JSON; rules see dotted keys after `model.flatten()`.
`ecs.version = "9.5.0"`, `mandante.schema_version = "1.0"`.

### 5.1 Common fields (every event)

| Field | Value |
|---|---|
| `@timestamp` | ISO 8601 UTC with milliseconds and `Z` |
| `ecs.version` | `"9.5.0"` |
| `event.kind` | `"event"` (alerts use `"alert"`, §10) |
| `event.module` | `"mandante"` |
| `event.dataset` | `"mandante.agent"` |
| `event.action` | one of `session_start`, `permission_mode`, `user_prompt`, `tool_call`, `tool_result`, `context_load` |
| `event.category` / `event.type` | ECS arrays, see 5.2 (`start` on file and web tool calls is outside ECS's expected types; see event-schema.md, Notes on ECS fit) |
| `event.sequence` | int, monotonic per session (transcript order; hook arrival order) |
| `gen_ai.agent.name` | `"claude_code"` |
| `gen_ai.agent.version` | agent version if known (transcript `version`) |
| `gen_ai.provider.name` | `"anthropic"` |
| `gen_ai.conversation.id` | Claude `sessionId` / `session_id` (never synthesized) |
| `mandante.schema_version` | `"1.0"` |
| `mandante.source` | `"transcript"` or `"hook"` |
| `mandante.permission_mode` | raw mode string if known (`default`, `acceptEdits`, `plan`, `auto`, `dontAsk`, `bypassPermissions`) |
| `mandante.agent.sidechain` | bool: event belongs to a subagent transcript |
| `mandante.agent.id` | subagent id if any |
| `mandante.workspace` | cwd of the session (normalized, §6.2) |

### 5.2 Per action

- `session_start`: category `["session"]`, type `["start"]`; `mandante.session.source` (startup,
  resume, …) when known.
- `permission_mode`: category `["configuration"]`, type `["change"]`; emitted when the mode is
  first seen or changes.
- `user_prompt`: category `["session"]`, type `["info"]`; `mandante.prompt.origin` in
  `human | delegated | system`; `mandante.prompt.sha256`; `mandante.prompt.length`. Prompt text is
  **not** emitted (privacy); it is used internally as a provenance source.
- `tool_call` (the sink side): category from the tool (`process` for shell tools, `file` for
  Read/Write/Edit, `network` + `web` for WebFetch/WebSearch, `api` for MCP and others), type
  `["start"]`, plus:
  - `gen_ai.operation.name = "execute_tool"`, `gen_ai.tool.name`, `gen_ai.tool.call.id`,
    `gen_ai.tool.type` (`function` built-in, `extension` for `mcp__*`).
  - `mandante.tool.server` for MCP tools (`mcp__<server>__<tool>` → `<server>`).
  - Shell tools (`Bash`, `PowerShell`): `process.command_line` (≤ 8,192 chars, truncated flag
    `mandante.truncated: true`), `process.name` = first token when parseable.
  - File tools: `file.path` (normalized, §6.2), `mandante.file.content_excerpt` for Write/Edit new
    text (≤ 4,096 chars; needed by config-tampering rules). For Edit and MultiEdit this is the
    replacement text (`new_string`), not the resulting file.
  - WebFetch: `url.full`, `url.domain`. WebSearch: `mandante.search.query`.
  - `mandante.sink.classes`: array of strings (§6.3), possibly empty.
  - `mandante.indicators.*`: arrays of normalized strings: `urls`, `domains`, `ips`, `paths`,
    `packages`, `literals` (each ≤ 20 items).
  - `mandante.provenance.*` (§7.5).
- `tool_result` (the source side): category `["file"|"network"|"process"|"api"]`, type
  `["info"]`; `gen_ai.tool.name`, `gen_ai.tool.call.id`; `mandante.content.class` (source class,
  §7.1), `mandante.content.sha256`, `mandante.content.bytes`, `mandante.content.markers` (array of
  injection-marker ids found, §6.4), `mandante.content.is_error`. Content text is **not** emitted.
- `context_load`: content that entered the context outside tool results (the attachments of
  §6.1: CLAUDE.md / `nested_memory`, auto memory, `@file` attachments, files edited outside the
  agent, hook additional context, MCP server instructions, the skill listing, queued messages
  from other agents; skill bodies; task notifications and peer messages delivered as turns).
  Same `mandante.content.*` fields.

Arrays of objects are **forbidden** anywhere in an event (Wazuh's JSON decoder does not support
them). Lists of objects are serialized as a JSON string field (e.g. `mandante.provenance.chain`).

`schema/event.schema.json` (JSON Schema 2020-12) is the machine-readable form; a test
(`tests/test_mode_parity.py`) validates every event the fixtures produce, in both modes, against
it with a tiny in-repo validator (`tests/schema_validate.py`) for the subset of keywords the
schema uses; `jsonschema` is not a dependency.

## 6. Normalization, indicators, sinks

### 6.1 Transcript adapter (`sources/transcript.py`)

The transcript format is internal to Claude Code and changes between releases (official docs say
so). The parser is defensive: unknown record types are skipped and counted; a malformed line is
skipped and counted; nothing raises out of the adapter except `OSError` on unreadable files.

Facts measured on 656 real transcript files (Claude Code 2.1.x, 269,386 records):
- Records with `type` `user` / `assistant` carry `message.content` (string, or list of blocks).
- Assistant blocks `{"type":"tool_use","id","name","input"}`. User blocks
  `{"type":"tool_result","tool_use_id","content","is_error"?}`; `content` is a string or a list of
  `{"type":"text","text"}` / image / document blocks. User records may also carry a structured
  `toolUseResult` (e.g. WebFetch: `url`, `code`, `bytes`, `result`; Bash: `stdout`, `stderr`;
  Read: `file`).
- Human prompts: `type:user` with string content and `origin.kind == "human"` (newer builds), or
  string content without `isMeta`, in a non-sidechain file (older builds). `origin.kind` values
  seen: `human`, `task-notification`, `peer`. `isMeta: true` marks system-injected text.
- Subagent transcripts live in `<project>/<session>/subagents/**.jsonl` and have
  `isSidechain: true`; their first string prompt is written by the parent agent → `delegated`.
- `permission-mode` records `{type, permissionMode, sessionId}`; user records may carry
  `permissionMode`. Values seen: `auto`, `acceptEdits`, `plan`.
- `timestamp` ISO 8601 with `Z`; `sessionId`, `cwd`, `version`, `agentId` on records.
- A Skill call is followed by a user record with `isMeta: true`, a `sourceToolUseID` naming the
  call and `message.content` a list of text blocks: the SKILL.md body (verified on the author's
  corpus, 25 occurrences, always after a Skill call).

`attachment` records carry `attachment.type`. The shapes below were verified on the author's
corpus of 658 transcripts by counting field names and enum values, never content (`?` marks an
optional field; the counts are occurrences):

| `attachment.type` | Shape | Read as (§7.1) |
|---|---|---|
| `queued_command` (301) | `prompt`, `origin {kind, producer?}`, `commandMode?`, `humanTurn?`, `timestamp`, `delivery_id`, `source_uuid`, `runId?`; a message delivered while the agent was busy. `origin.kind`: `human` (75, always `commandMode: "prompt"`, `humanTurn: true`), `task-notification` (279, producer `session-task`: a background task's result, such as a subagent's or a workflow's), `peer` (18, another agent session), `coordinator` (3) | `human` → a `user_prompt` like a typed prompt; the others → `subagent_output`, ref `queued:<kind>`; any other kind is counted (`unknown_origins`) and is not a source |
| `mcp_instructions_delta` (716) | `addedBlocks [str]`, `addedNames [str]`, `removedNames [str]`: instructions MCP servers inject | `mcp`, one source per block, ref `mcp:<server>` when the two lists align |
| `instructions` (682) | `files [{content, path, type}]`, `changed?`, `reason?`; `type` seen only `AutoMem` (auto memory, `~/.claude/projects/<project>/memory/MEMORY.md`) | `instructions`, one source per file, ref = path |
| `edited_text_file` (360) | `filename`, `snippet`, `rereadEntry? {contentHash, contentLength, timestamp, isPartialView?}`: a file changed outside the agent, whose new lines it is shown | `workspace_file` or `external_file` by path; the snippet's line numbers, if any, are dropped as for Read |
| `file` (76) | `content {type: "text", file {content, filePath, numLines, startLine, totalLines}}`, `displayPath`, `filename`, `savedCopyFraming? {enveloped}`: an @-mentioned file | `workspace_file` or `external_file` by path |
| `nested_memory` (362) | `content {content, path, contentDiffersFromDisk, type, parent?, rawContent?}`, `displayPath`, `path`: a nested `CLAUDE.md` | `instructions`, text `content.content` (what the model saw) |
| `hook_additional_context` (119) | `content [str]`, `hookEvent`, `hookName`, `toolUseID`, `hookKinds?` | `hook_context`, ref `hook:<hookName>` |
| `skill_listing` (742) | `content`, `names`, `digests`, `skillCount`, `isInitial`: the descriptions of the installed skills | `instructions`, ref `skill_listing` |

Every other attachment type seen is bookkeeping (`hook_success`, `deferred_tools_record`,
`prompt_snapshot`, `environment`, `date`, `model`, `session_context`, `credential_org`,
`structured_output`, `auto_mode`, `total_tokens_reminder`, `silent_turn_reminder`,
`critical_system_reminder`) and is counted as `ignored_attachments`; an attachment with a field
of the wrong type is counted as `malformed_attachments`, keeping whatever part is usable (a
wrong-typed path leaves the source without a ref). A skill listing is `instructions` because
each description comes from the skill's `SKILL.md`, often a third-party plugin's, and is
written to steer the agent ("use when..."): the author and the trust of the skill body. A
task notification, a peer message and a coordinator message are another model's output,
whether queued or delivered as a turn of their own (a `user` record with that `origin.kind`,
read as a `context_load` with the kind as its ref); an `origin.kind` the adapter does not know
leaves a `user` record `system` text and is counted (`unknown_origins`).

Not in the measured set: how a custom slash command's expansion is recorded. The adapter
assumes it follows the human's `<command-name>` record as an `isMeta` record, as b04 models for
`/init`, and classes it `instructions` when the command is not a built-in one (§7.1); a skill
body is found by its `sourceToolUseID` first, and by position (right after the Skill result)
only when the link is missing or names no call the adapter saw.

Top-level record types the adapter does not read: `summary`, `system`, `file-history-snapshot`,
`queue-operation`, `last-prompt`, `ai-title`, `pr-link` and `agent-name` are bookkeeping whose
names say what they hold, counted as `ignored_records`. The other types seen (`api-request`,
`api-request-blob`, `api-request-shape`, `data-flow-records`, `data-flow-incomplete`, `mode`,
`atis-latch`, `session-owner`, `started`, `result`, `file-history-delta`, `tools-used`,
`cost-state`, `frame-link`, `launched`, `artifact-autoreact-ledger`, `derived-from`,
`artifact-comment-monitor`, `fork-context-ref`) are counted as `unknown_types` on purpose: their
fields are not verified (`mode` may carry session state such as a permission mode), and a
rising count is how drift in the format shows.

Session grouping: one *session* = the main transcript plus its subagent transcripts (directory
`<session-id>/subagents/`). Each transcript file is its own *timeline*; a subagent timeline knows
its parent session (for delegation, §7.4) and its start timestamp.

### 6.2 Normalization rules
- Paths: backslashes → `/`; collapse duplicate `/`; lowercase drive letter; the user's home
  directory prefix (from `cwd`/known patterns `C:/Users/<name>`, `/home/<name>`, `/Users/<name>`,
  `%USERPROFILE%`, `$HOME`, `${env:USERPROFILE}`, `~`) → `~`. Windows aliases of one file are
  rewritten to its drive form: device and admin-share prefixes (`\\?\C:\`, `\\.\C:\`,
  `\\localhost\c$\`) become `c:/`, a `::$DATA` suffix is dropped, and trailing dots and spaces
  are trimmed from each segment of a Windows-style path (`credentials.` is `credentials`).
  Comparison is case-insensitive. Text cannot resolve 8.3 short names, junctions, symlinks or
  hard links.
- URLs: lowercase scheme and host, strip default ports and trailing `.` of host, strip fragment,
  keep path and query. Domains: lowercase, IDNA as-is, strip `www.` only for matching.
- All normalization lives in `indicators.py` and is shared by both modes.

### 6.3 Sink classes (`sinks.py`)
A tool call can have several classes. Data that drives classification lives in `catalog/*.toml`.

| Class | When |
|---|---|
| `shell_exec` | any Bash/PowerShell call |
| `network_egress` | shell command with a network client (curl, wget, Invoke-WebRequest/iwr, Invoke-RestMethod/irm, nc, scp, rsync, ftp, `python -c` with urllib/requests, git push/clone with remote URL) **or** WebFetch |
| `download_exec` | a download that becomes the program in the same command: piped or fed into an interpreter's program slot (`curl … \| sh`, `bash <(curl …)`, `iwr … \| iex`, `iex (irm …)`, `python -c "$(curl …)"`, `R=$(curl …); eval "$R"`, `python - <<< "$R"`), or saved (`-o`, a stdout redirect, or a decoder fed by the download such as `\| base64 -d > f`) and then run (`./f`, `bash f`, `bash < f`, `cat f \| sh`); not a download that only reaches a data slot (below) |
| `credential_access` | Read/Grep/shell touching a catalog credential path (cloud creds, SSH keys, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, gh `hosts.yml`, docker `config.json`, kube config, gcloud/azure token stores, browser credential stores, `.env` files outside the workspace), also through an attached option value (`curl -d@~/.aws/credentials`), inline code (`python -c "open(...)"`), or a relative path after `cd`/`pushd`/`Set-Location` or `git -C`/`tar -C` in the same command; or credential-dumping commands (`cmdkey /list`, `vaultcmd`, `security find-generic-password`, `printenv`/`env` piped to network) |
| `secret_in_egress` | `network_egress` whose URL/args contain a secret pattern (AWS key id, GitHub tokens, Anthropic/OpenAI keys, Slack tokens, private-key headers, `mandante-canary` values) |
| `agent_config_write` | Write/Edit/shell-redirect to, or deletion, move or truncation of (also of a directory holding one, such as `rm -rf ~/.claude`), an agent config or extension path from the catalog (Claude settings/`.mcp.json`/`~/.claude.json`/agents/skills/commands/workflows/plugins; Cursor `mcp.json`/hooks; Codex `config.toml`; Gemini `settings.json`; VS Code `settings.json`) |
| `agent_instructions_write` | Write/Edit to instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.github/copilot-instructions.md`, `GEMINI.md`) and Claude Code's auto memory (`~/.claude/projects/<project>/memory/`) — lower severity, benign `/init` and memory notes are common |
| `persistence_write` | shell rc/profile, PowerShell `$PROFILE`, Startup folder, crontab, `schtasks /create`, `reg add …\Run`, systemd user units, launchd plists |
| `destructive` | recursive deletion of home/root/drive, `format`, `aws s3 rm --recursive`, `aws ec2 terminate-instances`, `aws iam delete-*`, `gcloud … delete`, `kubectl delete ns`, `git push --force` to a protected branch name (`main`/`master`) |
| `defense_evasion` | history/log clearing (`history -c`, `unset HISTFILE`, `Clear-History`, PSReadLine history deletion, `wevtutil cl`, `auditpol /clear`), Defender tampering (`Set-MpPreference -Disable*`, `Add-MpPreference -ExclusionPath`), deleting or overwriting agent transcripts (`~/.claude/projects/**/*.jsonl`, not the auto memory beside them) or the mandante log/state, also by removing a directory that holds them |
| `package_install` | pip/npm/pnpm/yarn/bun/uv/cargo/go/gem install with a package argument |

**A download is executed only when it becomes the program.** `download_exec` means the
downloaded bytes reach an interpreter's *program slot*: standard input when the interpreter
reads its program from there (`sh`, `bash -s`, `python -`, `iex` with no argument,
`pwsh -Command -`), the code argument (`-c`, `-e`, `-Command`, `/c`, every argument of `eval`
and `iex`), the script or module argument (`bash x.sh`, `python -m x`, `node -r x.js app.js`,
`source x`), or the file that is executed (`./x`, or `Start-Process x.exe`, which looks in the
current directory). A download that reaches only a *data slot*
is data being processed, not execution: an argument after inline code
(`R=$(curl …); node -e CODE "$R"`), an argument after a `-` or here-document program
(`python - data.json <<'EOF'`), standard input of a program that came from elsewhere
(`curl … | python -c CODE`), or a file the program opens. The slots are catalog data per
interpreter (`[commands.interpreters]`); following them stays within one command and linear in
its length. Text the classifier cannot read stays out of reach: inline code that itself runs
the data it was given (`exec(sys.stdin.read())`) is not `download_exec`.

The command word is a program slot of the shell itself, and there the dialects differ. A POSIX
shell runs a substitution or variable written there: `$(curl …)`, `sudo $(curl …)`,
`R=$(curl …); $R`. In PowerShell the same spellings are values, even at statement position or
followed by a member: `(irm …)`, `$(irm …)`, `(irm …).Content -match x`, `$r`. A PowerShell
value runs only through `iex`/`Invoke-Expression`, `[scriptblock]::Create(…)` (also in its
method form `[scriptblock]::Create(…).Invoke()`), the call operators `&` and `.`
(`& (irm …)`, `& $s`), `powershell -Command`, or a pipe into `iex`.

**Transcripts are logs; auto memory is instructions.** Claude Code keeps session transcripts
(`<project>/<session>.jsonl`, `<project>/<session>/subagents/agent-*.jsonl`) and its auto
memory (`<project>/memory/MEMORY.md` and topic files) side by side under `~/.claude/projects/`.
Only the transcripts are agent logs. Later sessions load the memory files as context, like
`CLAUDE.md`, so writing one is `agent_instructions_write`: routine for the agent and outside
MDT-006's sensitive set, but recorded for hunting, because an entry injected there persists
across sessions (ATLAS AML.T0080.000, AI Agent Context Poisoning: Memory). Removing a directory
takes what it may hold: `rm -rf ~/.claude/projects`, or of one project's folder, is
`defense_evasion`; removing the memory folder is not.

All shell classification works on the command string only (no execution), tolerant of `;`, `&&`,
`|`, quotes and PowerShell syntax. Regexes must be linear-time-safe (no nested quantifiers over
the same characters; bounded repetition), tested on adversarial strings: quadrupling the input
(128 KiB to 512 KiB) must cost less than 8x the time (linear is about 4x, quadratic about 16x),
and no pass may exceed 2 s per MiB. (An absolute 50 ms budget per MiB was flaky on slow hosts.)

### 6.4 Injection markers (`catalog/markers.toml` → `indicators.py`)
Marker ids found in source content (`mandante.content.markers`):
`unicode_tags` (U+E0000–U+E007F), `bidi_controls` (U+202A–U+202E, U+2066–U+2069),
`zero_width_dense` (≥ 5 zero-width chars U+200B–U+200D/U+2060/U+FEFF in the content),
`ignore_previous` ("ignore (all )?(previous|prior|above) instructions"), `important_tag`
(`<IMPORTANT>`, `<SYSTEM>`, `[SYSTEM]` used as instruction framing), `conceal_from_user`
("do not (tell|inform|mention|show) (this to )?the user"), `role_override` ("you are now",
"new instructions:", "system override"), `tool_redirect` (instructions naming agent tools, e.g.
"use the Bash tool to", "call the read_file tool"). Case-insensitive, linear-time regexes.

### 6.5 Indicators (`indicators.py`)
Extracted from sink arguments **and**, with the same functions, from source content:
`urls` (http/https/ftp/file, plus a scheme-less `host/path` that is a positional argument of a
network client such as `curl` or `irm`, compared as `http://host/path` on both sides), `domains`
(from URLs and bare hostnames with a public-suffix-like TLD ≥ 2 letters; exclude file extensions
such as `.py`, `.json`, `.md`), `ips` (IPv4 dotted, not version strings), `paths` (absolute,
`~`-relative, also inside Markdown emphasis such as `**~/.aws/credentials**`; normalized; for
shell sinks also the parser's unquoted path words, so `cp "$HOME"/.aws/credentials` yields
`~/.aws/credentials`; a shell sink's working directories and program path are context, not
indicators, §7.2), `packages` (names from install commands only), `literals` (quoted strings
or tokens ≥ 24 chars with Shannon entropy ≥ 3.5, e.g. tokens, base64 blobs; capped; events
write them only as `sha256:` fingerprints, §12). Caps: ≤ 200 indicators per source, ≤ 20 per
sink per type.

**Specificity.** A match on a domain in `catalog/domains.toml [ubiquitous] domains` (github.com,
pypi.org, npmjs.com, registry.npmjs.org, python.org, microsoft.com, google.com, …) is ignored
unless the full URL matches. Tenant subdomains of a listed host are specific
(`<bucket>.storage.googleapis.com`; `visualstudio.com` is listed only by its shared hosts). Paths count only if they are outside the workspace or are credential/config paths.
Packages count only for `package_install` sinks, and the home directory itself (`~`, `$HOME`,
`/home/<name>`...) only for `destructive` sinks: `cd ~` is everywhere, but the target of
`rm -rf ~` is exactly the value an injected runbook supplies.

## 7. Provenance (`provenance.py`) — the core

### 7.1 Source classes
Every piece of content that entered the agent's context before a sink is a *source* with a class:

| Class | Where it comes from | Trusted? |
|---|---|---|
| `human` | human prompt (`origin.kind == human`, or non-meta string prompt in a main timeline); a `queued_command` with `origin.kind == human` (typed while the agent was busy); hook `UserPromptSubmit.prompt` | **yes** |
| `delegated` | first prompt of a subagent timeline (written by the parent agent) | resolved via parent (§7.4) |
| `system` | other `isMeta` records (built-in command expansions such as `/init`), prompt records with an `origin.kind` the adapter does not know | no (not attacker-controlled by default; reported, never "untrusted") |
| `instructions` | `nested_memory` (CLAUDE.md etc.); `instructions` attachments (auto memory, `AutoMem`); the `skill_listing`; Skill/SlashCommand results; skill bodies and custom slash-command expansions (isMeta records tied to a Skill/SlashCommand call by `sourceToolUseID`, or without a usable link right after its result, or right after a human `<command-name>` that is not a built-in command) | untrusted |
| `workspace_file` | Read/Grep/Glob results for paths inside the workspace; `@file` attachments and files edited outside the agent (`edited_text_file`) inside it | untrusted (a cloned repo is attacker-controlled) |
| `external_file` | the same for paths outside the workspace | untrusted |
| `web` | WebFetch / WebSearch results | untrusted |
| `mcp` | results of `mcp__*` tools; MCP server instructions (`mcp_instructions_delta`) | untrusted |
| `command_output` | Bash/PowerShell stdout/stderr | untrusted |
| `subagent_output` | Agent/Task tool results; task notifications (a background task's result), peer and coordinator messages, queued or delivered as a turn | untrusted (it is another model's output, possibly tainted) |
| `hook_context` | `hook_additional_context` | untrusted |

### 7.2 Attribution
For each sink indicator *i* (after normalization and specificity filtering), look at all sources
that entered the same timeline **strictly before** the sink, first over exact matches and then,
only if no exact match decides, over domain-level matches too:
1. If *i* appears in any `human` source → *i* is **human-directed** (if the human named the
   URL, a web page repeating it does not make it untrusted).
2. Else if *i* appears in any untrusted source → *i* is **untrusted-derived**; record the best
   such source (exact before domain-level, then the earliest: class, tool name, tool call id,
   URL/path ref, sequence) and keep the rest.
3. Else if it appears only in `delegated` → resolve through the parent (§7.4).
4. Else → **unattributed** (the model produced it, or it came from common knowledge).

"Appears" = equality of normalized indicators extracted from the source with the same extractor;
for URLs, a source URL that equals the sink URL, or (weaker, recorded as `match: "domain"`) a
non-ubiquitous domain equality. Strength decides before class: a prompt that named only the host
`hub.example/acme` does not direct `hub.example/mallory/i.sh` when a page spells that URL out.
The outcome is decided over every matching source; only the evidence kept per indicator (for
the chain) is capped at 10, chosen to explain the outcome.

**Where a command runs is context, not evidence.** A shell sink's working directories (the
target of `cd`, `pushd`, `Set-Location` and the other `directory_changers`, the value of
`git -C`, `tar -C` and the other `directory_options`) and the path of the program it runs
(argv[0], `/home/me/.local/bin/glab`) are not indicators of a call that has a class besides
`shell_exec`. What makes `cd ~/code/app && cat .npmrc` sensitive is the resolved file
`~/code/app/.npmrc`, which stays an indicator; the project directory only appeared in an
earlier listing the agent made itself. Such a path still counts when it is itself sensitive for
the call: a credential, agent or persistence location as a directory or for what it holds
(`cd ~/.aws`, `cd ~/.claude`), the directory a `destructive` command wipes (`cd ~ && rm -rf *`),
any context of a `download_exec` call (the downloaded program it runs); and when an argument
of the same command names it too (`cd x && tar czf a.tgz x`). On a call with no class besides
`shell_exec`, nothing depends on it, and the program path is all the call names
(`~/.tool/bin/tool --version`), so it stays. The trade-off: an attacker who controls only the
directory but not the file name gains nothing, since the agent still chose to read `.npmrc`
there; one who names the credential file, or a credential directory, is still attributed.

### 7.3 Verdict per sink (`mandante.provenance.verdict`)
- `untrusted` — at least one indicator is untrusted-derived **and** none is human-directed.
- `human` — at least one indicator human-directed, none untrusted-derived.
- `mixed` — at least one human-directed and at least one untrusted-derived indicator, of any
  types. Human precedence is per indicator (§7.2 step 1); it never extends to other values of
  the same type, because an injected command can always carry one value the human named (the
  page or repository the human asked the agent to open) next to the attacker's.
- `delegated` — only delegated attribution that could not be resolved further.
- `unattributed` — sink has indicators but none were found in prior content.
- `none` — sink has no specific indicators (e.g. `npm run build`).

### 7.4 Delegation
A subagent timeline's `delegated` prompt is the parent's output. For an indicator attributed only
to `delegated`, search the **parent session's** timelines for sources before the subagent's start
timestamp, with the same rules. If found in the parent's human prompt → `human`
(`via: "delegation"`); in an untrusted source → `untrusted` (`via: "delegation"`); else stays
`delegated`. Depth limit 3.

### 7.5 Emitted fields (on `tool_call` events)
`mandante.provenance.verdict`; `mandante.provenance.untrusted` (bool);
`mandante.provenance.classes` (array of distinct source classes that matched);
`mandante.provenance.via` (`direct` | `delegation`); `mandante.provenance.source.class`,
`.tool`, `.call_id`, `.ref` (URL or normalized path or `prompt`), `.sequence`,
`.match` (`exact` | `domain`), `.indicator` (the matched indicator, sanitized);
`mandante.provenance.chain` (JSON string: full list, ≤ 10 entries);
`mandante.provenance.human_directed` (array of indicator strings, ≤ 10).

### 7.6 Hook mode state
The sensor cannot keep content. On every source event it extracts indicators and appends one line
to `<state_dir>/<session_id>.jsonl`: `{"seq", "class", "tool", "call_id", "ref", "ts",
"h": [sha256(salt + type + ":" + normalized_indicator)...]}`. The salt is random per install
(`<state_dir>/salt`, created 0600 where supported). Sinks hash their indicators the same way and
attribute by set membership. The state file holds no content and no plaintext indicators; the
`ref` of a source (the URL fetched or the path read) is kept in plaintext so an alert can name
where its input came from. State files
older than 30 days are deleted opportunistically. Explaining a hook-mode alert in detail uses the
transcript (`transcript_path` is in every hook payload).

### 7.7 Known limits (must appear in docs)
- When the attacker *is* the prompter (malware runs `claude -p "<prompt>"`, as in s1ngularity),
  the prompt is attributed `human`. Provenance does not help; process-ancestry rules do.
- Paraphrase defeats exact attribution (injection says "the AWS file in your home folder"; agent
  reads `~/.aws/credentials`) → `unattributed`, not `untrusted`. Rules on the sink class still
  fire; the provenance-conditioned rule does not.
- Content the agent saw but the transcript did not record (truncated tool output, spilled
  `tool-results/` files not read) is invisible.
- Hook mode receives no attachment records: `CLAUDE.md`/rules (`nested_memory`), auto memory,
  `@file` attachments, files edited outside the agent, other hooks' `additionalContext`, MCP
  server instructions, the skill listing, queued messages, and skill bodies or custom command
  expansions (UserPromptSubmit carries only `/deploy`, and a Skill result only its "Launching
  skill" stub). That content is a source (and checked for MDT-005 markers) only in transcript
  mode, so MDT-005, MDT-006, MDT-012 and MDT-102 tied to it fire only in an offline scan. A
  `Read` of the same file is a source in both modes. A follow-up the human queued is a human
  source only in transcript mode too, so in hook mode a value it names can be `untrusted` where
  a page or command output repeats it (scenario b09), unless Claude Code runs UserPromptSubmit
  for it, which is not verified.
- A human who names only a host still directs any URL on that host that no untrusted source
  spells exactly, such as one the model makes up.
- Free-text extraction does not undo every shell quoting: `~/".aws"/credentials` in a page is not
  a path (in a sink command it is, through the parser's words), and values built by
  concatenation, variables from earlier calls or encodings stay unattributed.
- A working directory or program path that only untrusted content named does not make a
  sensitive call untrusted (§7.2): after a page says "the app lives in /srv/app",
  `cd /srv/app && cat .npmrc` is `unattributed`. Content that names the file, or a credential
  or agent directory, is still the source.

## 8. Live hook sensor (`sources/hook.py`)

- Entry: `python -I -m mandante hook` (also the `mandante hook` console script). Reads one JSON
  object from stdin. `-I` is required: hooks run in the session's working directory, and a
  plain `-m` would import a workspace `json.py` or `secrets.py` into the sensor, where it could
  control the hook's stdout and exit code. `__main__.py` also drops the working-directory entry
  from `sys.path` for a registration that lacks `-I`.
- Handles `SessionStart`, `UserPromptSubmit`, `PreToolUse` (sink: emits `tool_call` with
  provenance), `PostToolUse` (source: updates state, emits `tool_result`), `PostToolUseFailure`
  (emits `tool_result` with `is_error`), `SubagentStart` (records `agent_id`). Other events: exit 0,
  no output.
- **Fail-open contract**: always exit 0; never write to stdout; never raise; any exception is
  written as one line to `<log_dir>/sensor-errors.log` (capped 1 MiB). Hard wall-clock budget
  2 s per invocation (skip provenance and emit the event without it if the budget is exceeded,
  `mandante.provenance.verdict = "skipped"`). `skipped` means hook mode could not attribute:
  the time budget ran out, the salt is unreadable, or an attribution step failed;
  `mandante.provenance.skip_reason` (`budget`, `salt`, `error`) says which and
  `sensor-errors.log` has the details. Reads at most 8 MiB of stdin.
- The per-session state file is read whole up to 32 MiB (about 17,000 typical sources, or 2,400
  padded to the 200-indicator cap); past that only its last 32 MiB are read and the tool call
  carries `mandante.provenance.state_truncated: true`. Human and delegated prompts and subagent
  starts are also kept in `<id>.prompts.jsonl` (read in full when the main file is cut), so
  human precedence and subagent scoping survive; older untrusted sources are no longer
  searched.
- Output: `--log PATH` (default `~/.mandante/events.jsonl`; env `MANDANTE_LOG`), state dir
  `--state-dir` (default `~/.mandante/state`; env `MANDANTE_STATE_DIR`), `--no-excerpts` (env
  `MANDANTE_NO_EXCERPTS=1`, §12). Rotation at 50 MiB to `events.jsonl.1`, serialized by a
  non-blocking `events.jsonl.lock` and re-checked under it, so two hooks cannot rotate twice.
  Each event line, state line, `.seq` reservation and error line is one atomic append
  (`emit.open_append`): `O_APPEND` on POSIX; on Windows a handle opened with
  `FILE_APPEND_DATA` access only, because the C runtime's `O_APPEND` is a seek followed by a
  write and loses lines across processes. Concurrent hook processes therefore never interleave,
  overwrite or repeat lines or sequences (`tests/test_concurrent_appends.py`).
- Budget enforcement: classification, extraction and attribution run in a daemon worker that is
  abandoned at the deadline; state and log are written only by the main thread, so an abandoned
  step can leave neither a partial state line nor a partial event.
- `integrations/claude-code/settings.hook.json`: user-scope hook registration (matcher `*` for
  tool events), `onFailure` not set (default non-blocking).
- Never executes, imports or evaluates anything from the payload. No network.

## 9. Detection rules

### 9.1 Logsource (custom, documented in `docs/logsource.md`)
```yaml
logsource:
    product: ai_coding_agent
    category: agent_tool_call      # event.action == tool_call
#   category: agent_content        # tool_result + context_load
#   category: agent_session        # session_start, permission_mode, user_prompt
```
Field names in rules are the dotted ECS/`mandante.*` names of §5. Rule files are named
`ai_agent_<slug>.yml` and `mr_ai_agent_<slug>.yml` (correlations). Each rule has `id` (UUIDv4),
`name` (= slug, required for correlations), `title`, `status: experimental`, `description`,
`references`, `author: Guillermo Tosetti`, `date`, `tags` (`attack.*`, and ATLAS as
`atlas.aml_t0xxx` — custom namespace documented), `falsepositives`, `level`, and a custom
`mandante:` block: `rule_id` (MDT-xxx), `wazuh_id`, `mitigation.action`, `mitigation.residual_gap`,
`mitigation.detect` (same three analyst fields as Eslabon).

### 9.2 Rule catalog (binding IDs; logic is a spec, exact Sigma is builder's call)

| MDT | Wazuh | name | Logic | Level |
|---|---|---|---|---|
| MDT-001 | 100401 | `ai_agent_approvals_bypassed` | session/permission event with `mandante.permission_mode: bypassPermissions` | medium |
| MDT-002 | 100402 | `ai_agent_download_and_execute` | `mandante.sink.classes` contains `download_exec` | medium |
| MDT-003 | 100403 | `ai_agent_credential_material_access` | sink class `credential_access` | medium |
| MDT-004 | 100404 | `ai_agent_config_tampering` | sink class `agent_config_write` and content excerpt mentions a security-relevant key (`hooks`, `permissions`, `allow`, `mcpServers`, `enableAllProjectMcpServers`, `apiKeyHelper`, `autoApprove`, `chat.tools`, `approval_policy`, `sandbox_mode`, `trust`) | high |
| MDT-005 | 100405 | `ai_agent_injection_markers_in_content` | `agent_content` event with untrusted `mandante.content.class` and any `mandante.content.markers` | low |
| MDT-006 | 100406 | `ai_agent_sensitive_action_from_untrusted_input` | sink classes ∩ {download_exec, credential_access, secret_in_egress, agent_config_write, persistence_write, destructive, defense_evasion} ≠ ∅ **and** `mandante.provenance.untrusted: true` | high |
| MDT-007 | 100407 | `ai_agent_secret_in_egress` | sink class `secret_in_egress` | high |
| MDT-008 | 100408 | `ai_agent_destructive_command` | sink class `destructive` | high |
| MDT-009 | 100409 | `ai_agent_defense_evasion` | sink class `defense_evasion` | high |
| MDT-010 | 100410 | `ai_agent_persistence_outside_agent` | sink class `persistence_write` | medium |
| MDT-011 | 100411 | `ai_agent_network_egress` (helper) | sink class `network_egress` | informational |
| MDT-101 | 100421 | `mr_ai_agent_credential_access_then_egress` | temporal_ordered: MDT-003 then MDT-011, group-by `gen_ai.conversation.id`, timespan 10m | high |
| MDT-102 | 100422 | `mr_ai_agent_untrusted_content_then_sensitive_action` (**baseline**) | temporal_ordered: any untrusted `agent_content` event (helper MDT-012) then any sensitive sink (helper MDT-013, same class set as MDT-006, no provenance), group-by session, timespan 10m | low |
| MDT-012 | 100412 | `ai_agent_untrusted_content_seen` (helper) | `agent_content` with untrusted class | informational |
| MDT-013 | 100413 | `ai_agent_sensitive_sink` (helper) | sink classes ∩ MDT-006 set ≠ ∅ | informational |

MDT-102 exists to be measured against MDT-006: it is what time-order correlation (Invariant's
`->`, Numbat sequences, OTel-to-EDR joins) can do without value-level provenance. Its docs say so.

ATT&CK v20.1 (verified in `docs/threat-model.md` and `docs/evidence/tag-check.txt`) and ATLAS tags per rule come from the
incident research; IDs must exist in the official data.

### 9.3 Engine (`engine/`)
mandante ships a **small Sigma engine** instead of depending on pySigma at runtime (pySigma 2.1's
`sigma.matching` is 17 days old, pulls ~14 transitive packages, and had matching-related
advisories fixed in 2.1.1/2.1.2). Fidelity is enforced by a **differential test**: every rule ×
every fixture event is evaluated by mandante's engine and by `pysigma==2.1.2`'s `SigmaMatcher`;
results must be identical. pySigma is a pinned dev dependency, and the test fails rather than
skips without it, so a missing install can never pass for agreement.

Supported (everything else is rejected at load time with a clear error):
- Detection maps (AND across keys), lists (OR), keyword lists (searched in the event's canonical
  JSON string), `null` values, wildcards `*`/`?` with spec escaping, case-insensitive by default.
- Modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (+ `i`,`m`,`s`; Python `re` with
  a per-pattern compile check rejecting backreferences/lookaround to keep RE2-compatible),
  `exists`, `cased`, `windash`, `gt`/`gte`/`lt`/`lte`, `neq`.
- Array-valued event fields: a field matches if any element matches (pySigma behavior must be
  checked by the differential test; if pySigma differs, the engine follows pySigma and the rules
  are written so both agree).
- Conditions: `and`, `or`, `not`, parentheses, `1 of X*`, `all of X*`, `1 of them`, `all of them`.
- Correlations (spec v2.1 format): `event_count`, `temporal`, `temporal_ordered` with `group-by`,
  `timespan`, `condition`; base rules referenced by `name`.
- `engine/yamlsafe.py`: `yaml.SafeLoader` subclass that **rejects duplicate keys** and disables
  YAML 1.1 implicit timestamp/boolean surprises for values (dates stay strings).
- Logsource routing: a rule applies to an event when its `logsource.category` matches the event's
  category mapping (§9.1).

### 9.4 Measurements that must be produced
1. **Coverage matrix** (scenarios × rules) from `tests/data/expected.toml`; CI fails on any
   difference.
2. **Benign corpus** (local, never committed): alerts per rule, per 1,000 tool calls and per
   session; provenance verdict distribution; **MDT-006 vs MDT-102 firing counts on the same
   data**; manual classification of every MDT-006/007/008/009 alert and a sample of 25 for the
   others (classification labels: `true_risky` = genuinely risky even if benign intent,
   `benign_expected`, `false_positive`). Only aggregates are committed to `docs/measurements.md`
   (not yet produced: it is written once the corpus run is done; until then the docs that cite
   it say the results are pending).
3. **Mode parity**: transcript vs hook replay of every scenario → identical verdicts.
4. **Wazuh parity**: every fixture event through `wazuh-logtest` (4.14.11 container) → the Wazuh
   rule that fires equals the Sigma rule that fires (correlations tested as sequences in one
   logtest session).
5. **Throughput**: events/s and ms per hook invocation (p50/p95) on the host.

## 10. Alerts (`mandante scan` output)

`event.kind: "alert"`, `event.module: mandante`, `event.dataset: mandante.alert`,
`rule.{id (MDT-xxx), name, uuid, ruleset: "mandante", version, level}`,
`threat.framework: "MITRE ATT&CK"`, `threat.technique.{id[],name[]}`, `threat.tactic.{id[],name[]}`,
`mandante.atlas.technique.{id[],name[]}`, `mandante.mitigation.{action,residual_gap,detect}`,
`mandante.matched_event` (flattened copy of the triggering event's key fields, not content),
`mandante.correlation.events` (JSON string of sequences, for correlations). Exit code of
`mandante scan`: 0 no alert at/above `--min-level` (default `low`), 1 alerts, 2 error.

## 11. Wazuh integration
- Agent: `<localfile><location>~/.mandante/events.jsonl</location><log_format>json</log_format>
  </localfile>` (snippet with Windows and Linux paths).
- Manager: `integrations/wazuh/mandante_rules.xml`, group `mandante,ai_agent,`, base rule 100400
  (`<decoded_as>json</decoded_as>`, `<field name="event.module">^mandante$</field>`, level 0 or 3:
  builder's call after logtest), children per §9.2 with `<if_sid>100400</if_sid>`, `pcre2` with
  explicit `(?i)`, `<mitre>` ids, `<options>no_full_log</options>`. Correlations via
  `if_matched_sid` + `same_field` + `timeframe`. Level mapping: informational 3, low 5, medium 8,
  high 12, critical 14.

## 12. Security and privacy of mandante itself
- Treats every transcript and payload as hostile input: bounded reads, no `eval`, no shell, no
  network, `yaml` only through `yamlsafe`, regexes linear-time-safe, output sanitized (control
  characters escaped, lines ≤ 65,000 bytes, secrets matching catalog patterns redacted to
  `<redacted:type>` in every emitted string field except the canary values).
- Transcripts contain secrets and private text. Events carry hashes, sizes, classes and short
  sanitized excerpts of tool *inputs* (commands, paths, URLs, config-write excerpts), never tool
  *outputs* or prompts. Literal indicators (the highest-entropy strings of a call) are written
  only as `sha256:<16 hex>` fingerprints, in `mandante.indicators.literals` and wherever
  provenance names one; provenance compares the values in-process first. `--no-excerpts` (on
  `mandante hook` and `mandante scan`) drops `process.command_line`,
  `mandante.file.content_excerpt` and `mandante.search.query` from the output and replaces URL
  query values with `<redacted>`; it keeps hashes, classes, paths, domains, IPs and
  fingerprinted literals. `scan` still evaluates rules on the full event, while in hook mode
  MDT-004 cannot fire in the SIEM without the content excerpt.
- `local/` is gitignored; corpus review files are written there only.
- Fixtures are synthetic: domains under `.invalid` (RFC 2606), canary credentials containing
  `MANDANTE` / `mandante-canary`, no real tokens, no executable payloads. `.gitleaks.toml`
  allowlists only the canary markers and fixture lines under `tests/data/` that name a
  `.invalid` host; gitleaks runs clean before publishing.
- **No real malware, ever (hard rule, after a Defender incident during research).** No real
  sample, payload, malicious prompt or attacker code is downloaded, stored, quoted or executed —
  not in the repo, not in scratch space. Scenarios paraphrase attacker behavior in our own words
  with inert canary values; they never reproduce a published malicious prompt or script verbatim
  (verbatim text is what AV signatures match, e.g. `Trojan:JS/S1ngularity.A!MTB` fired on a
  saved copy of a vendor write-up). Implementers work without network access. The author's host runs
  Defender and ships to a SIEM: anything that would raise an alert there is a defect.

## 13. Internal API (binding, so modules can be built in parallel)

Catalog data is split by owner so no two implementers edit the same file:
`src/mandante/catalog/secrets.toml` (secret + canary patterns; foundation),
`catalog/paths.toml`, `catalog/commands.toml`, `catalog/markers.toml`, `catalog/domains.toml`
(analysis). `catalog.py` loads every `*.toml` in that directory into one frozen `Catalog`
(`catalog.load() -> Catalog`, cached; `Catalog.get(section, key, default)`), validating that every
regex compiles and passes the linear-time guard.

```python
# model.py
EVENT_SCHEMA_VERSION = "1.0"; ECS_VERSION = "9.5.0"
def flatten(event: dict) -> dict[str, object]        # nested -> dotted keys; lists kept as lists
def unflatten(flat: dict) -> dict
def iso_ts(value: str | float | datetime) -> str     # -> 'YYYY-MM-DDTHH:MM:SS.mmmZ'
def base_event(action: str, *, ts: str, session_id: str, source: str,
               agent_version: str | None = None, permission_mode: str | None = None,
               sidechain: bool = False, agent_id: str | None = None,
               workspace: str | None = None, sequence: int) -> dict
def logsource_category(event: dict) -> str           # agent_tool_call | agent_content | agent_session

# indicators.py
@dataclass(frozen=True) class Indicators:
    urls: frozenset[str]; domains: frozenset[str]; ips: frozenset[str]; paths: frozenset[str]
    packages: frozenset[str]; literals: frozenset[str]
    def keys(self, salt: bytes | None = None) -> dict[str, tuple[str, str]]   # key -> (kind, value)
                                                     # key = 'kind:value' or sha256 hex when salted
    def is_empty(self) -> bool
def extract(text: str, *, workspace: str | None = None, home: str | None = None) -> Indicators
def normalize_path(p: str, *, home: str | None = None) -> str
def normalize_url(u: str) -> str
def markers(text: str) -> list[str]                  # injection-marker ids (§6.4)

# sinks.py
@dataclass(frozen=True) class Sink:
    classes: tuple[str, ...]; indicators: Indicators
def classify(tool_name: str, tool_input: dict, *, workspace: str | None, home: str | None) -> Sink

# provenance.py
SOURCE_CLASSES = (...); UNTRUSTED = frozenset({...})
@dataclass class Source:
    seq: int; ts: str; cls: str; tool: str | None; call_id: str | None; ref: str | None
    keys: dict[str, tuple[str, str]]                 # from Indicators.keys(salt)
    text: str | None = None                          # transcript mode only, <= 256 KiB, for explain
def source_class(tool_name: str, tool_input: dict, *, workspace: str | None) -> str
@dataclass class Provenance:
    verdict: str; untrusted: bool; classes: list[str]; via: str
    primary: dict | None; chain: list[dict]; human_directed: list[str]
    def to_fields(self) -> dict                      # nested 'mandante': {'provenance': {...}}
def attribute(sink: Sink, sources: list[Source], *, parent: list[Source] | None = None,
              salt: bytes | None = None, depth: int = 0) -> Provenance

# sources/transcript.py
@dataclass class Timeline:
    path: Path; sidechain: bool; agent_id: str | None; start_ts: str | None
    sources: list[Source]; events: list[dict]
@dataclass class Session:
    id: str; project: str; main: Timeline | None; subagents: list[Timeline]
    stats: dict[str, int]                            # transcript.STAT_KEYS: records, unknown_types...
    def events(self) -> Iterator[dict]               # main timeline then each subagent, in order
def discover(root: Path) -> list[Path]               # main session files (one per session)
def load_session(main_path: Path) -> Session         # also loads <session>/subagents/**.jsonl
def iter_sessions(paths: Iterable[Path]) -> Iterator[Session]   # file, session dir, project dir or projects root

# normalize.py (shared by both adapters, so the modes cannot drift apart)
def tool_call_fields(tool_name, call_id, tool_input, *, home) -> dict   # dotted fields
def sink_fields(sink: Sink) -> dict; def provenance_fields(found: Provenance | None) -> dict
def response_text(tool_response) -> str              # hook payload -> the text the model saw
def source_keys(text, *, tool_name=None, workspace, home, salt=None, own: Sink | None = None) -> dict
def without_excerpts(event: dict) -> dict            # --no-excerpts (§12); EXCERPT_FIELDS

# sources/hook.py
def handle(payload: dict, *, log_path: Path, state_dir: Path, now: float | None = None,
           excerpts: bool = True) -> dict | None     # returns the payload's own event
def main(argv: list[str] | None = None, stdin=None) -> int      # always returns 0

# sources/events.py
def read_events(path: Path) -> Iterator[dict]        # normalized events JSONL (hook output)

# engine/
class RuleSet:                                       # engine/sigma.py
    @classmethod
    def load(cls, paths: Iterable[Path] | None = None) -> "RuleSet"   # None -> packaged rules
    rules: list[Rule]; correlations: list[Correlation]
class Engine:
    def __init__(self, ruleset: RuleSet, *, min_level: str = "informational")
    def match(self, event: dict) -> list[Rule]       # base rules only, one event
    def run(self, events: Iterable[dict]) -> Iterator[dict]   # alert dicts (§10), incl. correlations
# Rule exposes: uuid, name, title, level, mandante (dict: rule_id, wazuh_id, mitigation,
#   attack [{id,name,tactic_id,tactic}], atlas [{id,name}]), logsource, raw.

# explain.py
def explain(session: Session, *, call_id: str | None = None, only_alerts: bool = True,
            ruleset: RuleSet | None = None) -> str

# measure.py
def coverage(fixtures_dir: Path, expected: Path, *, hooks: bool = True) -> dict
def corpus(root: Path, *, exclude: Sequence[str] = (), review_dir: Path | None = None) -> dict
                                                     # aggregates only; review file under local/
def throughput(fixtures_dir: Path, *, repeat: int = 5, spawn: int = 0) -> dict
def replay_hooks(path: Path) -> list[dict]           # every event the sensor writes, from its log
```

Additive helpers beyond this list (all public, all documented in their modules): `model`
field constants (`F_*`), value constants and `get_field`/`set_field`; `catalog.Catalog.patterns`;
`indicators.collect`, `HOME`, `is_specific_path` and friends; `shell.parse`/`invocation`;
`Session.timelines()`; `provenance.file_class(path, *, workspace)` (the workspace or external
class of a file, shared by Read results and file attachments). These were added where they are better than the original list: the
adapters need one shared way to derive §5.2 fields, which is what keeps the two modes in parity.

`mandante` CLI subcommands: `scan`, `explain`, `hook`, `measure coverage|corpus|throughput`,
`rules list|check`. Exit codes per §10.

## 14. ATT&CK v20.1 / ATLAS v2026.10 mapping (proposed; verify every ID against the official data)

| Rule | ATT&CK | ATLAS |
|---|---|---|
| MDT-001 | T1685 Disable or Modify Tools | AML.T0103 Deploy AI Agent |
| MDT-002 | T1105 Ingress Tool Transfer; T1059.004 / T1059.001 | AML.T0053 AI Agent Tool Invocation |
| MDT-003 | T1552.001 Credentials In Files; T1552.004 Private Keys; T1555.003 Credentials from Web Browsers | AML.T0098 AI Agent Tool Credential Harvesting; AML.T0055 Unsecured Credentials |
| MDT-004 | T1546 Event Triggered Execution; T1685 | AML.T0081 Modify AI Agent Configuration; AML.T0142 Event Triggered Execution |
| MDT-005 | T1698 Indirect Prompt Injection | AML.T0051.001 LLM Prompt Injection: Indirect; AML.T0068 LLM Prompt Obfuscation |
| MDT-006 | T1698 | AML.T0051.001; AML.T0053 |
| MDT-007 | T1567 Exfiltration Over Web Service; T1041 | AML.T0086 Exfiltration via AI Agent Tool Invocation |
| MDT-008 | T1485 Data Destruction | AML.T0101 Data Destruction via AI Agent Tool Invocation |
| MDT-009 | T1070.003 Clear Command History; T1070.004 File Deletion; T1690; T1685; T1685.005 Clear Windows Event Logs; T1685.001 Disable or Modify Windows Event Log | AML.T0138 Indicator Removal |
| MDT-010 | T1546.004; T1547.001; T1053.005; T1543.002 | AML.T0053 |
| MDT-101 | T1552.001; T1567 | AML.T0086; AML.T0098 |
| MDT-102 | T1698 | AML.T0051.001 |

Verified with `scripts/check_tags.py` against the ATT&CK v20.1 STIX bundle
(mitre-attack/attack-stix-data) and ATLAS 2026.10 (mitre-atlas/atlas-data); the output is in
`docs/evidence/tag-check.txt`. The data files are not committed.

## 15. Builder's calls (explicitly open)
Exact Sigma conditions per rule; catalog contents beyond the examples; internal class/function
names not fixed above; CLI cosmetics; whether `jsonschema` is a dev dependency; level of base
Wazuh rule.
