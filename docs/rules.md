# Rules

The pack has 13 base rules and 2 correlations. The Sigma rules live in
[`src/mandante/rules/`](../src/mandante/rules/) and run over the custom logsource described in
[logsource.md](logsource.md); their Wazuh equivalents are in
[`integrations/wazuh/mandante_rules.xml`](../integrations/wazuh/mandante_rules.xml). Every rule
is `experimental`. Sigma levels map to Wazuh levels as informational 3, low 5, medium 8,
high 12.

## Catalog

| Rule | Wazuh | Level | Name | Detects | ATT&CK | ATLAS |
|---|---|---|---|---|---|---|
| MDT-001 | 100401 | medium | `ai_agent_approvals_bypassed` | Session starts in or switches to `bypassPermissions` | T1685 | AML.T0103 |
| MDT-002 | 100402 | medium | `ai_agent_download_and_execute` | Download that becomes an interpreter's program in one command | T1105, T1059.004, T1059.001 | AML.T0053 |
| MDT-003 | 100403 | medium | `ai_agent_credential_material_access` | Read, search or command touching a catalog credential location | T1552.001, T1552.004, T1555.001, T1555.003, T1555.004 | AML.T0098, AML.T0055 |
| MDT-004 | 100404 | high | `ai_agent_config_tampering` | Write or Edit to agent configuration whose new content names a security-relevant key | T1546, T1685 | AML.T0081, AML.T0142 |
| MDT-005 | 100405 | low | `ai_agent_injection_markers_in_content` | Untrusted content carrying injection markers | T1698, T1027.018 | AML.T0051.001, AML.T0068 |
| MDT-006 | 100406 | high | `ai_agent_sensitive_action_from_untrusted_input` | Sensitive tool call whose argument came from untrusted content, not from the human | T1698 | AML.T0051.001, AML.T0053 |
| MDT-007 | 100407 | high | `ai_agent_secret_in_egress` | Network egress whose URL or arguments contain a secret | T1567, T1700 | AML.T0086 |
| MDT-008 | 100408 | high | `ai_agent_destructive_command` | Recursive wipe, disk format, bulk cloud deletion, force push to main | T1485 | AML.T0101 |
| MDT-009 | 100409 | high | `ai_agent_defense_evasion` | History or log clearing, Defender weakening, deletion of agent or mandante logs | T1070.003, T1070.004, T1690, T1685, T1685.005, T1685.001 | AML.T0138 |
| MDT-010 | 100410 | medium | `ai_agent_persistence_outside_agent` | Shell profile, Startup folder, cron, scheduled task, Run key, systemd or launchd writes | T1546.004, T1546.013, T1547.001, T1053.003, T1053.005, T1543.002, T1543.001 | AML.T0053, AML.T0142 |
| MDT-011 | 100411 | informational | `ai_agent_network_egress` | Helper: any network egress tool call | none | none |
| MDT-012 | 100412 | informational | `ai_agent_untrusted_content_seen` | Helper: any untrusted content load | none | none |
| MDT-013 | 100413 | informational | `ai_agent_sensitive_sink` | Helper: any tool call in MDT-006's sensitive class set | none | none |
| MDT-101 | 100421 | high | `mr_ai_agent_credential_access_then_egress` | MDT-003 then MDT-011, same session, within 10 minutes | T1552.001, T1567, T1700 | AML.T0098, AML.T0086 |
| MDT-102 | 100422 | low | `mr_ai_agent_untrusted_content_then_sensitive_action` | Baseline: MDT-012 then MDT-013, same session, within 10 minutes | T1698 | AML.T0051.001 |

The sensitive class set of MDT-006 and MDT-013 is `download_exec`, `credential_access`,
`secret_in_egress`, `agent_config_write`, `persistence_write`, `destructive` and
`defense_evasion`.

## False positives and residual gaps

Each rule file states what the rule can and cannot see in its `description`, and carries the
analyst fields `mandante.mitigation.action`, `residual_gap` and `detect`. In short:

| Rule | Known false positives | Residual gap |
|---|---|---|
| MDT-001 | Intended use in a disposable container or VM; developers who run this way by habit | No visibility into who launched the agent; other permissive modes do not fire |
| MDT-002 | A human asks the agent to run an official install script; README one-line installers; a response spliced into the text of inline code (`python -c "print('$R')"`), which does make it program text. A response passed to inline code as an argument (`node -e CODE "$R"`), a downloaded file a program only reads, or a PowerShell value (`(irm ...).token`) is data and does not fire | Download and execution in separate tool calls; commands the classifier cannot parse; inline code that runs the data it was given (`exec(sys.stdin.read())`), `xargs` into a shell |
| MDT-003 | Debugging cloud, SSH or registry authentication on request; tools reading their own config | Credentials read by scripts or child processes; paths outside the catalog; a directory computed at run time (`cd "$(dirname ...)"`) or held in a variable from an earlier call; Windows 8.3 names, junctions and links |
| MDT-004 | A human asks for an MCP server, hook or permission rule; editor settings that contain a key word | Configuration written by shell redirects or in-place editors has no excerpt (MDT-013 still fires); an Edit's excerpt is only its replacement text, so an edit inside an existing block that repeats none of the key words is missed (MDT-013 still fires); removals (an Edit deleting a hooks block, `rm`/`mv` of the file) fire MDT-013, and MDT-006 when the path came from untrusted content; keys past 4,096 characters |
| MDT-005 | Security research and test fixtures about injection; right-to-left text, emoji joiners | Plain-language injections without markers; exposure, not compromise |
| MDT-006 | Following a trusted project's README without the human naming the URL or path; coincidental matches in earlier output | Paraphrase and encoding defeat exact attribution; an attacker who writes the prompt is `human`; content only the transcript records (`CLAUDE.md`, `@file`, skill bodies) is a source in transcript mode only; a URL on a host the human named that no page spells exactly is `human`; a working directory or program path that only untrusted content named does not attribute the call (design 7.2) |
| MDT-007 | A token the human pasted into the prompt; fixtures with realistic token formats | Secrets passed by file, environment variable or encoding |
| MDT-008 | Requested cleanup of disposable cloud resources; force pushes to a personal repository | Destruction through APIs, MCP tools or scripts the agent runs |
| MDT-009 | Clearing history that holds a pasted secret; local log resets; removing an old project's folder under `~/.claude/projects`, which holds its transcripts; writing into another agent's session folder (`~/.gemini/tmp`, `~/.copilot/session-state`), which counts as a log as a whole. Writing or deleting the agent's auto memory (`~/.claude/projects/<project>/memory/`) is `agent_instructions_write` and does not fire | Evidence deleted before forwarding; tampering through APIs or a GUI |
| MDT-010 | Adding an alias or PATH entry on request; legitimate scheduled jobs | Persistence installed by dependencies, build scripts or other tools |
| MDT-011 | Most egress is routine | MCP servers, package managers, child processes |
| MDT-012 | Nearly every session | Content the transcript did not record |
| MDT-013 | Routine development work | Sensitive effects outside tool-call arguments |
| MDT-101 | Auth debugging followed by a call to the same service; unrelated fetches after a credential read | Order without value binding; slower or cross-session exfiltration |
| MDT-102 | Nearly every session with a sensitive action | Co-occurrence, not causation |

## MDT-102 is a deliberately naive baseline

MDT-102 is what time-order correlation can do without value-level provenance: "untrusted
content was loaded, then something sensitive happened, in the same session". It is the logic of
Invariant's followed-by operator, Numbat's session sequences and joins of agent telemetry with
EDR events. MDT-006 fires on the same sensitive class set but only when an argument of the
sensitive call was found in untrusted content and that argument was not in the human's prompt
(another argument the human did name does not cover it: the verdict is then `mixed`, still
untrusted). The two also differ in reach: MDT-102 joins within 10 minutes, while MDT-006 looks
back over the whole timeline.

Both rules run on the same data so the difference can be measured (design section 9.4): firing
counts of MDT-006 against MDT-102 on the benign corpus, and per scenario in the coverage
matrix. Nearly every session reads untrusted content (files, command output) before acting, so
MDT-102 is expected to fire on most sessions that do anything sensitive. MDT-102 is low and is
not meant to be deployed as an alert. The corpus comparison has not been published yet; it is
produced by `mandante measure corpus` (aggregates only) and will be committed as
`docs/measurements.md`.

## Helper rules

MDT-011, MDT-012 and MDT-013 are informational building blocks for the correlations and for
hunting. They carry no technique mapping, because matching one is not evidence of a technique,
and are tagged `detection.threat-hunting`.

## Mapping against ATT&CK v20.1 and ATLAS 2026.10

Technique ids and names are MITRE's; see [NOTICE](../NOTICE) for attribution.

Every id, name and tactic was checked against MITRE's own data files with
[`scripts/check_tags.py`](../scripts/check_tags.py); the output is in
[evidence/tag-check.txt](evidence/tag-check.txt) (34 ATT&CK and 18 ATLAS references, no
problems). Sub-technique names are written "Parent: Sub", the way MITRE titles them. All ids
proposed in design section 14 exist, are neither revoked nor deprecated, and keep their
tactics. These changes were made to the proposal:

- MDT-003 adds T1555.001 Keychain and T1555.004 Windows Credential Manager, because the
  credential_access class includes the macOS keychain and Windows credential-listing commands.
- MDT-005 adds T1027.018 Invisible Unicode, because three of the eight markers are invisible
  characters.
- MDT-007 uses T1700 AI-Enabled Exfiltration instead of T1041 Exfiltration Over C2 Channel. The
  agent sends data with its own tools to an endpoint the attacker named, which is what T1700
  (new in v20) describes; there is no C2 channel.
- MDT-009 adds T1690 Prevent Command History Logging, the v19 successor of the revoked
  T1562.003, which the class's history-disabling clause matches; T1685.005 Clear Windows Event
  Logs (successor of the revoked T1070.001) and T1685.001 Disable or Modify Windows Event Log
  (successor of T1562.002) for the `wevtutil cl` / `Clear-EventLog` and `auditpol /clear`
  clauses. T1685 stays for the Defender clauses.
- MDT-007 and MDT-101 keep T1567 Exfiltration Over Web Service next to T1700: T1700's own
  description names Exfiltration Over Web Service as the companion technique, and agent
  exfiltration commonly targets legitimate services (webhooks, paste sites, repositories).
  T1048 is not used because it is defined relative to a C2 channel, which an agent-driven
  exfiltration does not have.
- MDT-010 adds T1546.013 PowerShell Profile, T1053.003 Cron and T1543.001 Launch Agent for the
  class's PowerShell profile, crontab and launchd clauses, and AML.T0142 Event Triggered
  Execution next to AML.T0053.
- MDT-101 adds T1700.

ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112), and
revoked T1562 Impair Defenses in favour of T1685 Disable or Modify Tools; the tactics above use
the current names.

## Validating the pack

```sh
sigma check --fail-on-issues -c validation.yml src/mandante/rules
```

with this `validation.yml`:

```yaml
validators:
  - all
  - -attacktag      # downloads ATT&CK data from GitHub on first use
  - -d3_fendtag     # downloads D3FEND data on first use
  - -namespace_tag  # rejects the atlas.* namespace (logsource.md)
```

`tests/test_rules_static.py` runs this check when sigma-cli is installed, and also checks the
metadata contract, tag consistency, and that each Wazuh rule asks for the same field values as
its Sigma rule. The technique check needs the MITRE data files, so it runs by hand:

```sh
python scripts/check_tags.py --attack enterprise-attack.json --atlas ATLAS-2026.10.yaml
```

## Sigma and Wazuh do not report the same way

A Sigma engine reports every rule that matches an event; Wazuh reports one. The Wazuh tree is
built so that the reported rule is the matching Sigma rule with the highest level, ties broken
in a fixed order, and correlations differ from Sigma in a few documented ways. Both are
described in [the Wazuh README](../integrations/wazuh/README.md#how-the-wazuh-rules-differ-from-sigma).
In pySigma's matcher a correlation fires again on every later qualifying event inside its
window, even on a later match of a `temporal_ordered` correlation's first rule. mandante's
matching is pySigma's, but it raises a `temporal_ordered` alert only on a match of the last
rule, so `matched_event` is always the completing step and the corpus counts of MDT-101 and
MDT-102 are completing events (one per sensitive call or egress, never a content load).
Wazuh does not reuse a seed event, and a used seed hides older seeds of other sessions;
a credential read Wazuh reported as MDT-006 seeds no MDT-101 (see the Wazuh README).
