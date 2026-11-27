# Logsource: `ai_coding_agent`

mandante's rules run over a custom Sigma logsource, because SigmaHQ has none for what an AI
coding agent records about its own work. This page is the proposal: the categories, how events
are routed to them, the field names rules may use, and the conventions the shipped rules follow.

## Definition

```yaml
logsource:
    product: ai_coding_agent
    category: agent_tool_call   # or agent_content, agent_session
```

| Category | `event.action` | What the event is | Rules |
|---|---|---|---|
| `agent_tool_call` | `tool_call` | The sink: one tool call the agent made, with its arguments, sink classes, indicators and provenance. | MDT-002 to 004, 006 to 011, 013 |
| `agent_content` | `tool_result`, `context_load` | The source: content that entered the agent's context (tool output, CLAUDE.md, attached files, hook context). Class, hash, size and markers only, never the text. | MDT-005, MDT-012 |
| `agent_session` | `session_start`, `permission_mode`, `user_prompt` | Session start and permission mode; prompts appear as hash and length only. | MDT-001 |

Routing lives in one function, `mandante.model.logsource_category()`, which the engine and the
pySigma differential test both use. `product` is the same for every agent; the agent itself is
the field `gen_ai.agent.name` (`claude_code` in v0.1).

## Why not SigmaHQ's names

- SigmaHQ has no AI-agent logsource or taxonomy. A search of the SigmaHQ repository on
  2026-11-26 found nothing for claude, gen_ai, llm, mcp or copilot.
- `process_creation` and `file_event` describe operating-system telemetry with Sysmon field
  names. A tool call is not a process creation: Read, WebFetch and MCP tools start no process,
  one Bash call can start many, and the fields these rules need (sink classes, provenance,
  content class) have no Sysmon equivalent. Rules about the agent's processes already exist
  (Elastic, Splunk, open SigmaHQ pull requests) and belong to those logsources.
- `product: claude_code` would tie every rule to one vendor, although the event schema is
  agent-neutral.
- `category: application` plus a product, SigmaHQ's precedent for application logs, would put
  three different event shapes behind one category, and every rule would have to filter
  `event.action` itself.

## Field names

Rules use the dotted names of the normalized event (design section 5), as produced by
`model.flatten()`. The field dictionary is [event-schema.md](event-schema.md); the
machine-readable form is [`schema/event.schema.json`](../schema/event.schema.json). The shipped
rules use these fields:

| Field | Type | Values | Used by |
|---|---|---|---|
| `event.action` | keyword | the six actions above | routing, MDT-001 |
| `mandante.permission_mode` | keyword | `default`, `acceptEdits`, `plan`, `auto`, `dontAsk`, `bypassPermissions` | MDT-001 |
| `mandante.sink.classes` | array of keyword | the 11 sink classes of design section 6.3 | MDT-002 to 004, 006 to 011, 013 |
| `mandante.file.content_excerpt` | text, up to 4,096 characters | new content of a Write; replacement text (`new_string`) of an Edit or MultiEdit, not the resulting file | MDT-004 |
| `mandante.provenance.untrusted` | boolean | | MDT-006 |
| `mandante.content.class` | keyword | the 11 source classes of design section 7.1 | MDT-005, MDT-012 |
| `mandante.content.markers` | array of keyword | the 8 marker ids of design section 6.4 | MDT-005 |
| `gen_ai.conversation.id` | keyword | the Claude Code session id | correlation `group-by` |

The untrusted content classes are `instructions`, `workspace_file`, `external_file`, `web`,
`mcp`, `command_output`, `subagent_output` and `hook_context`. `human` and `delegated` are
prompts, not content; `system` (meta messages and other text Claude Code writes) is reported but
not treated as attacker-controlled.

## Conventions for rule authors

- **Array fields take `|contains`.** pySigma 2.1.2's matcher compares `str(value)` of a field,
  so a list never equals a plain string; `contains` gives the same answer in pySigma, in
  mandante's engine (any element) and in Wazuh's decoded JSON. It is exact only because no
  sink class or marker id is a substring of another, and `tests/test_rules_static.py` fails if a
  new id breaks that.
- **Booleans are YAML booleans** (`true`), not strings.
- **Prefer field conditions to keyword searches.** A keyword search runs over the serialized
  event (hashes and ids included), and pySigma and the engine serialize it differently.
- **Conditions are ANDs of selections.** Anything richer is valid Sigma but has no one-rule
  Wazuh equivalent; the static test enforces the simple form for the shipped pack.
- **Correlations reference base rules by `name`** (pySigma routes by name, not id), group by
  `gen_ai.conversation.id`, and set `generate: true` inside the `correlation` block so that
  `sigma convert` still emits the referenced base rules. pySigma 2.1.2 reads `generate` there;
  the Sigma v2.1 JSON schema lists it at the top level, so the two disagree.

## Tags

`attack.*` tags follow SigmaHQ: technique ids in lower case (`attack.t1059.004`) and tactic
short names (`attack.credential-access`, and since ATT&CK v19 `attack.stealth` and
`attack.defense-impairment`). Sigma has no ATLAS namespace, so mandante defines one:
`atlas.aml_t0051_001` stands for AML.T0051.001 (lower case, dots replaced by underscores).
Helper rules carry SigmaHQ's `detection.threat-hunting` instead of technique tags.

`sigma check` reports the `atlas` namespace through its `namespace_tag` validator; the
validation configuration in [rules.md](rules.md#validating-the-pack) excludes that validator
and the two that download MITRE data.

## Using the rules with another backend

A pySigma processing pipeline for another SIEM has to add the routing that mandante's engine
does itself:

| Category | Conditions to add |
|---|---|
| `agent_tool_call` | `event.module: mandante`, `event.kind: event`, `event.action: tool_call` |
| `agent_content` | the same, with `event.action` in `tool_result`, `context_load` |
| `agent_session` | the same, with `event.action` in `session_start`, `permission_mode`, `user_prompt` |

The field names are already ECS, so an Elasticsearch backend needs no field mapping. v0.1 does
not ship such a pipeline.
