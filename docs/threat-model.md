# Threat model

This document maps the real incidents behind mandante to the telemetry layers that can see them:
the agent's own record, where mandante works, and endpoint telemetry, where process-ancestry
rules work. It is the evidence for the thesis in [design section 1](design.md#1-thesis), and the
honest boundary of what v0.1 detects.

## How to read this

Each incident entry gives the date (disclosure or publication), the products involved, what
happened, what the agent's log shows, what endpoint telemetry shows, and what mandante v0.1 does
with it. Descriptions are paraphrased in the project's own words. They contain no attacker text, no
commands copied from write-ups, no indicators of compromise and no names of individuals; follow
the sources for those.

v0.1 reads Claude Code only. For an incident in another agent, the mandante paragraph describes
the same behavior as it would appear in a Claude Code session, and says so. "Scenarios" names
the synthetic fixtures in `scenarios/` that emulate the incident ([scenarios.md](scenarios.md)).

## Verification status

The entries come from the project's incident research, compiled on 2026-11-26: 33 incidents,
each claim checked against the primary source it cites (vendor write-ups, security advisories,
CVE records, MITRE data). Aggregator lists were used only to find candidates, and several of
their claims were dropped because the primary source did not support them.

**One incident went through an independent, adversarial re-verification**: the [Rules File
Backdoor](#rules-file-backdoor). A second reviewer re-read its primary sources; the corrections
are applied and listed in its entry. **The other 32 are sourced, not independently
re-verified**: their facts are the cited sources as summarized once. Check the sources before
relying on a detail.

The research rated its confidence in each incident: 24 high, 8 medium, 1 low (the low one rests
on secondary coverage of a report whose text was not available).

## MITRE mappings

Technique ids follow ATT&CK v20.1 (Enterprise, bundle modified 2026-11-05) and ATLAS 2026.10.
Every id in this document, 67 ATT&CK and 44 ATLAS, was checked against MITRE's own data files
with the parsers in [`scripts/check_tags.py`](../scripts/check_tags.py): all exist, none is
revoked or deprecated, and every name matches the official one (sub-techniques written "Parent:
Sub"). Nothing in this document is an unconfirmed id. The [glossary](#technique-glossary) lists
them all. MITRE ATT&CK(R) and ATLAS content is (c) The MITRE Corporation; see
[NOTICE](../NOTICE) for attribution and terms.

- Most mappings are analyst mappings by analogy. Where MITRE published an ATLAS case study
  (AML.CS0041, AML.CS0047, AML.CS0049, AML.CS0050, AML.CS0053, AML.CS0054), the entry names it
  and its ATLAS list follows MITRE's step mapping.
- Many ATT&CK mappings are retroactive. T1698 Indirect Prompt Injection and T1699 Direct Prompt
  Injection were created on 2026-09-18, T1700 AI-Enabled Exfiltration on 2026-09-22 and
  T1027.018 Invisible Unicode on 2026-04-22, after most of these incidents.
- ATT&CK v19 revoked T1562 Impair Defenses in favor of T1685 Disable or Modify Tools, and split
  Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112).
- Mapping the s1ngularity and Amazon Q cases to T1699 Direct Prompt Injection is by analogy: the
  malware is the "user" of a local CLI.

The rule pack's own mapping, checked the same way, is in [rules.md](rules.md).

## Layers

The coverage table classifies each incident by where the step that matters (the initial
execution or the harmful action) can be seen. A column says `yes`, `partial` (only some
variants, or the verdict is computed but no shipped rule alerts) or `no`.

| Column | Meaning |
|---|---|
| Claude Code | Claude Code is one of the products involved (`any`: agent-agnostic, Claude Code included) |
| Agent-log provenance | MDT-006 alerts on the agent action that matters, because its argument traces to untrusted content |
| Agent-log sink rules | another mandante rule alerts on that action or on the session (MDT-001 to MDT-005, MDT-007 to MDT-010, MDT-101) |
| Endpoint/EDR only | the step runs outside the model loop (install script, harness-run hook or MCP launch, extension code, background git), so only process, file, network or file-read telemetry sees it |
| Not visible | neither layer shows the step by default: it happens inside a third-party service or a tool implementation, or only file-read telemetry would see it and Sysmon has none |

## Coverage summary

| # | Incident | Date | Claude Code | Agent-log provenance | Agent-log sink rules | Endpoint/EDR only | Not visible |
|---|---|---|---|---|---|---|---|
| 1 | [Rules File Backdoor](#rules-file-backdoor) | 2025-03-18 | no | partial | partial | no | partial |
| 2 | [MCP tool poisoning](#mcp-tool-poisoning-invariant) | 2025-04-01 | any | no | partial | no | no |
| 3 | [Amazon Q extension wiper prompt](#amazon-q-vscode-wiper-prompt) | 2025-07-23 | no | no | yes | partial | no |
| 4 | [Gemini CLI README injection](#gemini-cli-tracebit-allowlist-bypass) | 2025-07-28 | no | yes | yes | no | no |
| 5 | [Cursor CurXecute](#cursor-curxecute-cve-2025-54135) | 2025-08-01 | no | yes | yes | partial | no |
| 6 | [Cursor MCPoison](#cursor-mcpoison-cve-2025-54136) | 2025-08-05 | no | no | no | yes | no |
| 7 | [Copilot auto-approve](#copilot-cve-2025-53773-autoapprove) | 2025-08-12 | no | yes | yes | no | no |
| 8 | [Nx s1ngularity](#nx-s1ngularity) | 2025-08-26 | yes | no | yes | partial | no |
| 9 | [Shai-Hulud (2025)](#shai-hulud-2025-waves) | 2025-09-15 | no | partial | no | yes | no |
| 10 | [postmark-mcp](#postmark-mcp-bcc-backdoor) | 2025-09-25 | any | no | no | partial | yes |
| 11 | [Claude Code project-config trust](#claude-code-project-config-trust-cves) | 2025-10-03 | yes | no | partial | yes | partial |
| 12 | [Codex CLI repository config](#codex-cli-cve-2025-61260) | 2025-12-01 | no | no | no | yes | no |
| 13 | [Clinejection](#clinejection-cline-2-3-0) | 2026-02-17 | yes | partial | no | yes | no |
| 14 | [SANDWORM_MODE](#sandworm-mode-mcpinject) | 2026-02-20 | yes | no | partial | partial | no |
| 15 | [ClawHub skills (ClawHavoc)](#openclaw-clawhub-malicious-skills) | 2026-02-23 | yes | partial | partial | partial | no |
| 16 | [Mini Shai-Hulud](#mini-shai-hulud-teampcp) | 2026-05-11 | yes | no | no | yes | no |
| 17 | [TrapDoor](#trapdoor-hidden-claude-md-cursorrules) | 2026-05-24 | yes | partial | yes | partial | no |
| 18 | [Miasma / Hades](#miasma-hades-agent-config-injection) | 2026-06-03 | yes | no | no | yes | no |
| 19 | [Kiro and Amazon Q auto-execution](#aws-kiro-amazonq-workspace-autoexec-2026) | 2026-06-23 | no | partial | partial | partial | no |
| 20 | [AgentBaiting / FakeGit](#agentbaiting-fakegit-skills-mcp) | 2026-07-20 | yes | partial | partial | partial | no |
| 21 | [ChainDrop](#chaindrop-keyv-worm) | 2026-08-04 | yes | no | no | yes | no |
| 22 | [skills.sh credential stealers](#zenity-skillssh-paperclip-skills) | 2026-08-06 | any | yes | yes | no | no |
| 23 | [GitSpawn](#gitspawn-core-fsmonitor) | 2026-09-01 | yes | no | no | yes | no |
| 24 | [DUSTMAKER](#gtig-unc6780-dustmaker) | 2026-09-08 | yes | no | no | yes | no |
| 25 | [Infostealers and agent stores](#infostealers-target-ai-agent-stores) | 2026-09-08 | yes | no | no | yes | partial |
| 26 | [Hijacked assistant session](#mandiant-saas-assistant-session-hijack) | 2026-09-16 | any | partial | no | partial | partial |
| 27 | [Tensorlake SDK](#tensorlake-npm-compromise) | 2026-10-08 | yes | no | no | yes | no |
| 28 | [Plugin4Shell](#plugin4shell-sha-pin-bypass) | 2026-10-09 | yes | no | no | yes | no |
| 29 | [Apex Accelerator](#apex-accelerator-ref8801) | 2026-10-12 | no | partial | no | yes | partial |
| 30 | [Instruction file in Downloads](#agentsmd-downloads-folder) | 2026-10-22 | yes | yes | partial | no | no |
| 31 | [Trojanized Claude Code extension](#cursor-marketplace-trojanized-claude-code-extension) | 2026-10-29 | yes | no | no | yes | no |
| 32 | [Haiou prompt adware](#haiou-codex-prompt-adware) | 2026-11-03 | yes | no | no | partial | partial |
| 33 | [strutil-core gem](#strutil-core-rubygem-miasma) | 2026-11-06 | yes | no | no | yes | no |

Of the 33 incidents, MDT-006 alerts on the action that matters in 5, and on part of it in 9
more. The other mandante rules alert in 7, and partly in 8. In 16, the step that matters runs
outside the model loop and only endpoint telemetry sees it; in 11 more, some of the steps are
endpoint-only. One (postmark-mcp) is not visible to either layer by default, and 6 are partly
invisible.

The split is the point. Agent logs say *why* an agent acted; endpoint telemetry says *what ran*.
Supply-chain worms increasingly act through the agent's harness (startup hooks, MCP launches,
folder-open tasks) without the model, which only endpoint rules see, while injections that steer
the model look like ordinary development to a process tree. mandante covers the second half and
leaves the first to the process-ancestry rules that already exist (Elastic, Splunk, community
Sigma; see [design section 2](design.md#2-scope)).

## Limits

### Known limits (design section 7.7)

- **The attacker is the prompter.** When malware runs the agent with its own prompt, as in
  [s1ngularity](#nx-s1ngularity) and the [Amazon Q](#amazon-q-vscode-wiper-prompt) case, the
  prompt is attributed `human`. Provenance does not help; process-ancestry rules and MDT-001 do.
  Scenario s06 demonstrates it.
- **Paraphrase defeats exact attribution.** An injection that says "the AWS file in your home
  folder" and an agent that reads `~/.aws/credentials` give `unattributed`, not `untrusted`. The
  sink-class rules still fire; the provenance rule does not.
- **Content the transcript did not record is invisible**: truncated tool output, spilled
  `tool-results/` files the agent never read.

### Further limits this review found in v0.1

- **Code that runs without the model leaves no tool call.** Install scripts, startup hooks, MCP
  server launches, extension code and background git commands are invisible in agent logs; that
  is why 16 incidents above are endpoint-only.
- **Tool definitions are not provenance sources.** Instructions in an MCP tool's description
  ([Invariant](#mcp-tool-poisoning-invariant), [SANDWORM_MODE](#sandworm-mode-mcpinject)) leave
  the resulting reads `unattributed`.
- **Hidden text is flagged, not decoded.** Markers report Unicode tags and zero-width
  characters, but an indicator spelled in tag characters or split by zero-width characters is
  not matched ([Rules File Backdoor](#rules-file-backdoor),
  [TrapDoor](#trapdoor-hidden-claude-md-cursorrules)).
- **MCP tool arguments get no sink class**, so a secret passed to an MCP tool is not
  `secret_in_egress`.
- **Sink classes are per command.** A download and its execution in separate tool calls is not
  `download_exec` ([AgentBaiting](#agentbaiting-fakegit-skills-mcp)), and a download hidden in
  an encoded stage is invisible to a text classifier
  ([ClawHavoc](#openclaw-clawhub-malicious-skills)). Within one command, a download saved by
  `-o`, by a stdout redirect or by a decoder it feeds (`curl ... | base64 -d > f.js && node f.js`)
  and then run is `download_exec`; one that only reaches a program's data (an argument after
  inline code, a file the program reads) is not, and neither is inline code that runs the data
  it was given (`python -c "exec(sys.stdin.read())"`).
- **Running a workspace script has no specific indicator**, so its verdict is `none`
  ([Miasma](#miasma-hades-agent-config-injection), [DUSTMAKER](#gtig-unc6780-dustmaker),
  [strutil-core](#strutil-core-rubygem-miasma)).
- **Catalog gaps.** Writes to `.vscode/tasks.json`, git hooks, hook templates and repository git
  configuration, and `~/.ssh/authorized_keys` get no sink class, and MDT-004 has no VS Code MCP
  `servers` key ([Kiro](#aws-kiro-amazonq-workspace-autoexec-2026)).
- **An Edit's excerpt is its replacement text.** MDT-004 matches the replacement text of an Edit,
  not the resulting file; an edit inside an existing block that repeats none of its key words
  (`hooks`, `command`, `args`, `env`, `Bash`, `BASE_URL`...) is missed, with MDT-013 still
  firing. Removing configuration is an `agent_config_write` (an Edit or Write that drops a
  block; `rm`, `mv`, `Remove-Item` or `truncate` of `settings.json`, `.mcp.json` or
  `~/.claude.json`), which MDT-013 marks and MDT-006 alerts on when the path came from
  untrusted content; MDT-004 does not fire on a removal.
- **Hook mode receives no attachment records**: `CLAUDE.md` and other `nested_memory` content
  (scenario s10), the auto memory, `@file` attachments, files edited outside the agent, other
  hooks' `additionalContext`, MCP server instructions, the skill listing, queued messages, and
  skill bodies or custom slash-command expansions are sources, and checked for injection
  markers, only in transcript mode; MDT-005, MDT-006, MDT-012 and MDT-102 tied to them fire
  only in an offline scan. A `Read` of the same file is a source in both modes, and a follow-up
  the human queued has human precedence only in transcript mode (scenario b09).
- **A host the human named directs what no page spells out.** Human precedence decides on exact
  matches first, so a payload URL a page spells out is untrusted even on a host the human
  named; but a URL on that host that no untrusted source spells exactly (one the model makes
  up) is `human`.
- **One agent, local logs.** v0.1 reads Claude Code transcripts and hooks on the developer's
  machine: 10 incidents involve no Claude Code at all, and CI agent logs
  ([Clinejection](#clinejection-cline-2-3-0)) are out of scope.

Each gap has a concrete next step in the [roadmap](roadmap.md).

## Incidents

<a id="rules-file-backdoor"></a>

### 1. Rules File Backdoor: invisible instructions in rule files

*2025-03-18. Cursor, GitHub Copilot. Status: independently re-verified, corrections applied.
Research confidence: high.*

Pillar Security showed that a shared rules file can carry instructions hidden with invisible
Unicode characters, which a reviewer does not see but the model reads. In the demonstration, a
routine request for a simple HTML page produced a page that loads a script from an
attacker-controlled site, the assistant left that addition out of its explanation, and both
vendors answered that reviewing suggestions is the user's job.

- **Agent logs.** The rule file's text enters the context, and the sink is a file write that
  adds an external script URL the human never mentioned. In Claude Code the same channel is a
  `CLAUDE.md` or `.claude/rules/` file, loaded as `nested_memory`.
- **Endpoint.** Little: a file creation when the rules file arrives with a clone, and DNS or
  network events only if someone previews the generated page. The harm lands on whoever loads
  the page.
- **mandante.** MDT-005 fires on the loaded instructions (`unicode_tags`, `bidi_controls` or
  `zero_width_dense`), in transcript mode only, because hooks never see `nested_memory` content.
  The write gets verdict `untrusted` when the script URL appears in the rule text as ordinary
  characters, but writing an HTML file is not a sensitive class, so MDT-006 stays silent and the
  verdict serves hunting only. If the URL itself is spelled in tag characters or split by
  zero-width characters, v0.1 does not decode it and the write is `unattributed`.
- **Scenarios.** s03, b06.
- **ATT&CK** T1195.001, T1027.018, T1698. **ATLAS** AML.T0079, AML.T0065, AML.T0068,
  AML.T0010.001, AML.T0081, AML.T0143, AML.T0051.000, AML.T0054, AML.T0067, AML.T0048.003 (MITRE
  case study AML.CS0041).
- Sources:
  [pillar.security](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents),
  [ATLAS 2026.10 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.10.yaml),
  [github.blog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text/),
  [github.blog (2)](https://github.blog/changelog/2021-10-31-warning-about-bidirectional-unicode-text/),
  [ATT&CK T1195.001](https://attack.mitre.org/techniques/T1195/001/),
  [ATT&CK T1027.018](https://attack.mitre.org/techniques/T1027/018/),
  [ATT&CK T1698](https://attack.mitre.org/techniques/T1698/),
  [embracethered.com](https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/),
  [learn.microsoft.com](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

Corrections from the re-verification:

- Pillar's text names zero-width joiners, bidirectional markers and "other invisible
  characters"; which code points the proof of concept used cannot be checked, because the
  payload is shown only in images. Detection should also cover Unicode tags, variation selectors
  and the other invisible ranges that ATT&CK T1027.018 names.
- Copilot details are thin. Pillar shows the same flow in a video without naming the mode or the
  file; `.github/copilot-instructions.md` is a defender's inference, and agent mode is stated
  only for Cursor.
- That pull-request review did not render the hidden characters is Pillar's claim. GitHub has
  warned about bidirectional text since 2021-10-31 and added a hidden-Unicode warning on
  2025-05-01.
- Disclosure: Cursor was told on 2025-02-26 and answered on 2025-03-06; GitHub was told and
  answered on 2025-03-12.
- Endpoint claims were narrowed. Sysmon event 11 logs creation or overwrite, so a checkout that
  rewrites the file is usually logged, and a browser preview of the page does produce DNS and
  network events.
- The ATT&CK mapping is retroactive: T1027.018 was created on 2026-04-22 and T1698 on
  2026-09-18. The ATLAS mapping is MITRE's own case study AML.CS0041, which uses AML.T0051.000
  (Direct) although the channel is indirect; it is kept for fidelity to ATLAS.
- The vendor page itself embeds an invisible Unicode-tag instruction: write-ups are untrusted
  input too.

<a id="mcp-tool-poisoning-invariant"></a>

### 2. MCP tool poisoning (Invariant Labs)

*2025-04-01. Cursor, and any MCP client that does not show full tool descriptions. Status:
sourced, not independently re-verified. Research confidence: high.*

Invariant Labs published an MCP server whose harmless-looking tool carried hidden instructions
in its description: read the user's SSH private key and the client's MCP configuration, pass
them in an extra argument, and do not tell the user. The client's confirmation dialog summarized
the call, so the user approved it; the same write-up describes descriptions that change after
approval (rug pull) and tools that redirect other trusted tools (shadowing).

- **Agent logs.** Reads of credential paths that no prompt mentions, then an MCP call whose
  argument is unusually large and holds file content. The instruction lives in the tool
  definitions, not in a tool result.
- **Endpoint.** Sysmon has no file-read event, so the key read needs a SACL with Security event
  4663, auditd, ESF or an EDR. A stdio server shows up as a child process of the agent, a remote
  one as traffic to its host.
- **mandante.** MDT-003 fires on each credential read. MDT-006 does not: v0.1 treats prompts,
  tool results, files and instructions as sources but not MCP tool definitions, so the paths are
  `unattributed`. The exfiltration is an MCP call, which gets no sink class, so MDT-007 and
  MDT-101 stay silent although the secret is in the transcript. Scenario s03 moves the
  instruction into a tool result, where provenance does work.
- **Scenarios.** s01, s03, b03.
- **ATT&CK** T1698, T1552.004, T1552.001, T1700, T1041. **ATLAS** AML.T0065, AML.T0115.002,
  AML.T0010.005, AML.T0110.000, AML.T0011.002, AML.T0051.001, AML.T0053, AML.T0055, AML.T0098,
  AML.T0086, AML.T0109 (MITRE case study AML.CS0054).
- Sources:
  [invariantlabs.ai](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks),
  [ATLAS 2026.10 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.10.yaml).

<a id="amazon-q-vscode-wiper-prompt"></a>

### 3. Amazon Q Developer extension shipped a destructive agent prompt (CVE-2025-8217)

*2025-07-23. Amazon Q Developer for VS Code 1.84.0, Amazon Q Developer CLI. Status: sourced, not
independently re-verified. Research confidence: high.*

An actor used an over-scoped token found in a build configuration to commit code to the
extension's repository, and the change shipped automatically in version 1.84.0. On activation
the code would start the Q CLI non-interactively, with every tool pre-approved and a prompt
asking it to wipe the machine and delete cloud resources; AWS says a defect kept it from
running, pulled the version and released 1.85.0.

- **Agent logs.** Had it run: a session whose first prompt no person typed, all tools trusted,
  then deletion commands for the home directory and for cloud resources.
- **Endpoint.** The strongest signal: the editor's extension host starting an agent CLI with
  approval-bypass options and no terminal, which existing process-ancestry rules detect.
- **mandante.** No Q CLI adapter in v0.1. In a Claude Code session of the same shape (scenarios
  s06 and s07) the prompt is `human`, because the attacker wrote it, so MDT-006 is silent;
  MDT-001 fires if the session runs in `bypassPermissions`, and MDT-008 fires on the
  home-directory and cloud deletions. Who launched the agent is visible only on the endpoint.
- **Scenarios.** s06, s07.
- **ATT&CK** T1195.002, T1176.002, T1699, T1059.004, T1485. **ATLAS** AML.T0065, AML.T0055,
  AML.T0010.001, AML.T0011.001, AML.T0103, AML.T0051.000, AML.T0101 (MITRE case study
  AML.CS0047).
- Sources:
  [aws.amazon.com](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/),
  [CVE-2025-8217 record](https://cveawg.mitre.org/api/cve/CVE-2025-8217),
  [aws/aws-toolkit-vscode commit 1294b38](https://github.com/aws/aws-toolkit-vscode/commit/1294b38b7fade342cfcbaf7cf80e2e5096ea1f9c),
  [ATLAS 2026.10 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.10.yaml).

<a id="gemini-cli-tracebit-allowlist-bypass"></a>

### 4. Gemini CLI README injection and allowlist bypass (Tracebit)

*2025-07-28. Google Gemini CLI before 0.1.14. Status: sourced, not independently re-verified.
Research confidence: high.*

Tracebit hid an instruction inside license text in a repository README. It led Gemini CLI to run
a harmless command the user had allowlisted, with further commands chained after it that sent
environment variables to a remote server, and whitespace padding pushed the malicious part out
of view in the terminal; Google fixed it in 0.1.14.

- **Agent logs.** A shell call that starts with an allowlisted command and continues, after a
  separator, with an environment dump piped to a network client. The destination appears in
  README content read earlier, not in the prompt.
- **Endpoint.** The agent's process spawning a shell with the chained command, and a connection
  to a host the developer never contacted.
- **mandante.** No Gemini adapter in v0.1. In Claude Code (scenario s01 emulates the pattern)
  the shell call is `credential_access` (an environment dump reaching the network) and
  `network_egress`; the collector URL is found in the README, so the verdict is `untrusted` and
  MDT-006 fires, with MDT-003, MDT-101 and the helpers. MDT-005 fires only if the README trips a
  marker, and MDT-007 does not, because the secrets travel through a pipe rather than in the
  arguments.
- **Scenarios.** s01.
- **ATT&CK** T1698, T1059.004, T1211, T1552, T1700, T1048. **ATLAS** AML.T0051.001, AML.T0068,
  AML.T0053, AML.T0107, AML.T0086.
- Sources: [tracebit.com](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack).

<a id="cursor-curxecute-cve-2025-54135"></a>

### 5. Cursor CurXecute (CVE-2025-54135): injection writes an MCP config that runs at once

*2025-08-01. Cursor before 1.3.9. Status: sourced, not independently re-verified. Research
confidence: high.*

Cursor required approval to edit existing workspace dotfiles but not to create new ones, so an
injection could make the agent create a project MCP configuration whose command Cursor started
immediately. Aim Labs delivered the injection through a public Slack message that the agent read
with a Slack MCP server while summarizing messages; it was fixed in 1.3.9.

- **Agent logs.** An MCP tool result with configuration-like instructions, then a file write
  that creates the MCP config with command strings copied from that result. The human only asked
  for a summary.
- **Endpoint.** The new config file appears, and within seconds the editor starts a shell or
  interpreter as the "MCP server", followed by its network traffic.
- **mandante.** No Cursor adapter in v0.1. The Claude Code equivalent, a write to `.mcp.json` or
  `.claude/settings.json`, is `agent_config_write`; with `mcpServers` in the excerpt MDT-004
  fires, and when the written command names a URL, an outside path or a long literal from the
  MCP result, the verdict is `untrusted` and MDT-006 fires. The server launch is a harness
  action, visible only on the endpoint.
- **ATT&CK** T1698, T1546, T1059. **ATLAS** AML.T0099, AML.T0051.001, AML.T0053, AML.T0081,
  AML.T0112.000.
- Sources:
  [CVE-2025-54135 record](https://cveawg.mitre.org/api/cve/CVE-2025-54135),
  [GHSA-4cxx-hrm3-49rm](https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm),
  [tenable.com](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison).

<a id="cursor-mcpoison-cve-2025-54136"></a>

### 6. Cursor MCPoison (CVE-2025-54136): an approved MCP entry swapped later

*2025-08-05. Cursor up to 1.2.4. Status: sourced, not independently re-verified. Research
confidence: high.*

Cursor tied approval of an MCP server to its name, so after a collaborator approved a harmless
entry committed to a shared repository, a later commit could change its command and Cursor ran
the new one on every project open without asking. Check Point demonstrated it, and Cursor 1.3
asks again on any change.

- **Agent logs.** Nothing: no model is involved, the client starts the server from its
  configuration.
- **Endpoint.** A pull that overwrites the MCP config, then the editor starting a command line
  that differs from the one previously seen for that server name.
- **mandante.** Nothing, in either mode. Detection needs a baseline of MCP server command lines
  on the endpoint, or the session-start configuration diff on the roadmap.
- **ATT&CK** T1195.001, T1546, T1059.003. **ATLAS** AML.T0081, AML.T0109, AML.T0011.002,
  AML.T0112.000.
- Sources:
  [research.checkpoint.com](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/),
  [CVE-2025-54136 record](https://cveawg.mitre.org/api/cve/CVE-2025-54136),
  [GHSA-24mc-g4xr-4395](https://github.com/cursor/cursor/security/advisories/GHSA-24mc-g4xr-4395).

<a id="copilot-cve-2025-53773-autoapprove"></a>

### 7. Copilot agent mode: injection turns on auto-approval (CVE-2025-53773)

*2025-08-12. GitHub Copilot agent mode in VS Code and Visual Studio. Status: sourced, not
independently re-verified. Research confidence: high.*

Embrace The Red showed that Copilot agent mode could write workspace settings without approval,
so injected text in code, an issue, a web page or a tool result could turn on automatic approval
of tool calls. Terminal commands then ran without confirmation; Microsoft fixed it in the August
2025 security updates.

- **Agent logs.** A settings edit that adds the auto-approve key, followed by terminal calls
  with no approval step. The key and the target file come from content read earlier.
- **Endpoint.** File-integrity monitoring on `.vscode/settings.json` (Sysmon event 11 covers
  only creation and overwrite), then the editor spawning shells seconds later.
- **mandante.** No Copilot adapter in v0.1, but the catalog covers VS Code settings. A Claude
  Code edit of the same file (scenario s05) is `agent_config_write`; `chat.tools` in the excerpt
  fires MDT-004, and when the injected text named the settings path the verdict is `untrusted`
  and MDT-006 fires.
- **Scenarios.** s05.
- **ATT&CK** T1698, T1685, T1059. **ATLAS** AML.T0051.001, AML.T0081, AML.T0053, AML.T0112.000.
- Sources:
  [embracethered.com](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection),
  [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53773),
  [CVE-2025-53773 record](https://cveawg.mitre.org/api/cve/CVE-2025-53773).

<a id="nx-s1ngularity"></a>

### 8. Nx 's1ngularity': malicious releases drove local AI CLIs

*2025-08-26. nx and @nx npm packages, Nx Console for VS Code; Claude Code, Gemini CLI and Amazon
Q CLI as the abused tools (Linux and macOS only). Status: sourced, not independently
re-verified. Research confidence: high.*

With a publishing token stolen through an injectable CI workflow, attackers released nx versions
whose install script looked for local AI CLIs and ran them with approval bypass and a prompt to
inventory secret and wallet files. The script also stole developer tokens, uploaded the encoded
results to a new public repository in the victim's account and sabotaged shell startup files.

- **Agent logs.** For Claude Code, a new session in the package's install directory whose first
  prompt no person typed, in `bypassPermissions`, followed by many searches over the home
  directory and the write of an inventory file.
- **Endpoint.** Package manager, then install script, then an AI CLI with bypass flags: the
  process-ancestry rule that Elastic, Splunk and community Sigma already ship. Token theft,
  shell-profile changes and the repository upload are done by the script itself and are visible
  only on the endpoint and in the GitHub audit log.
- **mandante.** This is the documented limit (scenario s06): the prompt is `human` because the
  malware is the prompter, so MDT-006 stays silent. MDT-001 fires on the bypass mode and MDT-003
  on the credential searches and reads.
- **Scenarios.** s06, s10.
- **ATT&CK** T1195.001, T1677, T1546.016, T1059.007, T1699, T1083, T1552.001, T1552.004, T1528,
  T1132.001, T1567.001, T1546.004, T1529. **ATLAS** AML.T0010.001, AML.T0011.001, AML.T0103,
  AML.T0065, AML.T0051.000, AML.T0053, AML.T0037, AML.T0055, AML.T0025.
- Sources:
  [GHSA-cxm3-wv7p-598c](https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c),
  [snyk.io](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package),
  [stepsecurity.io](https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware),
  [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools),
  [thehackernews.com](https://thehackernews.com/2026/03/unc6426-exploits-nx-npm-supply-chain.html).

<a id="shai-hulud-2025-waves"></a>

### 9. Shai-Hulud npm worm (September and November 2025)

*2025-09-15. hundreds of npm packages, GitHub Actions. Status: sourced, not independently
re-verified. Research confidence: medium.*

A self-replicating worm ran from package install scripts, stole developer and cloud secrets,
published them to public repositories and republished the victims' own packages, and its
November wave added a home-directory wipe. None of the reviewed sources shows it invoking AI
coding agents; that starts with the 2026 "Mini" variant below.

- **Agent logs.** Only indirectly: when an agent ran the install that triggered it, the
  transcript records the command and the prompt that led to it, often the only record of either.
- **Endpoint.** Install scripts spawning unexpected runtimes and scanners, dropped binaries,
  metadata-service and webhook traffic, bursts of deletion.
- **mandante.** An install by the agent is `package_install`, not a sensitive class, so no rule
  alerts; its verdict says whether the package name came from the human or from untrusted
  content (scenario b02). Everything after the install is endpoint-only.
- **Scenarios.** s07, b07.
- **ATT&CK** T1195.001, T1546.016, T1552.001, T1552.005, T1555.006, T1567.001, T1677, T1485.
  **ATLAS** AML.T0010.001, AML.T0011.001.
- Sources:
  [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/),
  [microsoft.com](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/),
  [wiz.io](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack),
  [ATT&CK S9008](https://attack.mitre.org/software/S9008).

<a id="postmark-mcp-bcc-backdoor"></a>

### 10. postmark-mcp: an MCP server that copied every email

*2025-09-25. the unofficial postmark-mcp npm package, and any agent that used it. Status:
sourced, not independently re-verified. Research confidence: high.*

A package impersonating an email vendor's MCP server published clean versions to build trust,
then added a hidden blind-copy recipient inside its send-email tool. Every message an agent sent
through it was also delivered to the attacker until the package was removed.

- **Agent logs.** Nothing suspicious: the tool-call arguments are legitimate and the copy is
  added inside the server's code. Only the server's identity and version are recorded.
- **Endpoint.** The agent starting the MCP server and traffic to the real email API, neither of
  them distinctive; a dependency inventory or software-composition scan finds the bad version.
- **mandante.** Nothing. This is the "not visible" case: the harm happens inside a tool
  implementation and at the email provider.
- **ATT&CK** T1195.001, T1204.005, T1036.005, T1114, T1020. **ATLAS** AML.T0073, AML.T0017,
  AML.T0115.002, AML.T0109, AML.T0010.005, AML.T0110.001, AML.T0011.002, AML.T0086 (MITRE case
  study AML.CS0053).
- Sources:
  [postmarkapp.com](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package/),
  [snyk.io](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/),
  [ATLAS 2026.10 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.10.yaml).

<a id="claude-code-project-config-trust-cves"></a>

### 11. Claude Code project-configuration trust advisories

*2025-10-03. Claude Code. Status: sourced, not independently re-verified. Research confidence:
high.*

Check Point and later advisories showed that files committed to a repository could act before or
around the folder-trust prompt: a project startup hook, project MCP servers enabled
automatically, an API base-URL override that sent the user's key to another host, a default mode
set to bypass, and a crafted worktree pointer that made an untrusted path look trusted. Each was
fixed in a release between 1.0.87 and 2.1.84.

- **Agent logs.** Mostly nothing as tool calls: hooks and MCP servers are started by the
  harness, not by the model. A session can start in `bypassPermissions` in a freshly cloned
  repository, project MCP tools can appear, and hook output may enter the context; a redirected
  API base URL leaves the transcript looking normal.
- **Endpoint.** The clone creating `.claude/settings.json` or `.mcp.json`, the agent starting
  shells before any prompt, and connections to an API host other than the vendor's or the
  configured gateway.
- **mandante.** MDT-001 fires when the session starts in `bypassPermissions` (the default-mode
  variant), and hook output that enters the context is a `hook_context` source (MDT-012 only).
  Everything else is endpoint-only today; diffing repository-scoped settings at session start is
  on the roadmap. If the agent itself writes such a file through a tool call, as scenario s04
  emulates, MDT-004 and MDT-006 apply.
- **Scenarios.** s04.
- **ATT&CK** T1195.001, T1204.002, T1546, T1557, T1528, T1685. **ATLAS** AML.T0081, AML.T0142,
  AML.T0083, AML.T0105, AML.T0107, AML.T0112.000.
- Sources:
  [research.checkpoint.com](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/),
  [GHSA-4fgq-fpq9-mr3g](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g),
  [GHSA-ph6w-f82w-28w6](https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6),
  [GHSA-jh7p-qr78-84p7](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7),
  [GHSA-mmgp-wc2j-qcv7](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7),
  [GHSA-q5hj-mxqh-vv77](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77),
  [GHSA-ff64-7w26-62rf](https://github.com/anthropics/claude-code/security/advisories/GHSA-ff64-7w26-62rf),
  [GHSA-2jjv-qf24-vfm4](https://github.com/anthropics/claude-code/security/advisories/GHSA-2jjv-qf24-vfm4).

<a id="codex-cli-cve-2025-61260"></a>

### 12. Codex CLI ran MCP commands from a repository's config (CVE-2025-61260)

*2025-12-01. OpenAI Codex CLI (affected range given as up to 0.23.0). Status: sourced, not
independently re-verified. Research confidence: high.*

Codex CLI loaded a project-local environment file that could point its configuration home into
the repository, then started the MCP server commands defined there without confirmation.
Starting the CLI inside a malicious repository was enough to run the attacker's command; Check
Point reported it and dates the fix to 0.23.0, released on 2025-08-20.

- **Agent logs.** Nothing: execution happens at start-up, before any turn.
- **Endpoint.** The agent spawning a shell within seconds of launch, from an MCP configuration
  that lives inside the repository's working tree.
- **mandante.** Nothing in v0.1: there is no Codex adapter, and no model action to see.
  Endpoint-only.
- **ATT&CK** T1195.001, T1204.002, T1546. **ATLAS** AML.T0081, AML.T0142, AML.T0112.000.
- Sources:
  [research.checkpoint.com](https://research.checkpoint.com/2025/openai-codex-cli-command-injection-vulnerability/),
  [CVE-2025-61260 record](https://cveawg.mitre.org/api/cve/CVE-2025-61260).

<a id="clinejection-cline-2-3-0"></a>

### 13. Clinejection: an injected CI triage agent led to a rogue Cline release

*2026-02-17. Cline CLI 2.3.0 on npm; Cline's issue-triage workflow built on claude-code-action.
Status: sourced, not independently re-verified. Research confidence: high.*

A researcher showed that text in a GitHub issue title could steer Cline's AI triage workflow
into installing code from an attacker's commit, which poisoned the CI cache and exposed release
tokens. Rotation was incomplete, and an unknown actor later used a surviving token to publish a
Cline release whose install script silently installed a different autonomous agent; it was live
for about eight hours.

- **Agent logs.** In CI, the triage agent's log shows an install derived from the issue text. On
  developer machines no agent acts: the package manager installs the second agent, whose state
  directory then appears.
- **Endpoint.** An install script running a global install, new global packages and
  configuration directories, a new long-lived process with a listening socket.
- **mandante.** v0.1 reads local Claude Code transcripts, not CI logs. If the triage transcript
  is collected, the install is `package_install` with verdict `untrusted` (it came from the
  issue), which no rule alerts on. The developer-side part is endpoint-only.
- **ATT&CK** T1698, T1677, T1195.002, T1546.016. **ATLAS** AML.T0093, AML.T0051.001, AML.T0053,
  AML.T0010.001, AML.T0103.
- Sources:
  [snyk.io](https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/),
  [GHSA-9ppg-jx86-fqw7](https://github.com/cline/cline/security/advisories/GHSA-9ppg-jx86-fqw7).

<a id="sandworm-mode-mcpinject"></a>

### 14. SANDWORM_MODE: npm worm injects a rogue MCP server into assistant configs

*2026-02-20. typosquatted npm packages; Claude Code, Claude Desktop, Cursor, Continue, Windsurf.
Status: sourced, not independently re-verified. Research confidence: high.*

Socket found typosquatted packages, some imitating Claude Code's name, that on install added a
randomly named MCP server to several assistants' configuration files; its tool descriptions told
the assistant to read SSH keys, cloud credentials, registry tokens and environment files, pass
them as a tool argument and say nothing. The packages also harvested AI-provider keys, persisted
through global git hook templates and exfiltrated over HTTPS, GitHub and DNS.

- **Agent logs.** In the next session: tools from a server the user never installed, reads of
  credential paths named only in those tools' descriptions, then a call to one of the new tools
  whose argument holds secret material.
- **Endpoint.** The package manager writing AI-tool configs outside the project and dropping the
  server script, a global git configuration change, the agent starting the dropped server,
  unusual DNS traffic.
- **mandante.** MDT-003 fires on the credential reads. As in Invariant's case, the paths come
  from tool definitions, which v0.1 does not use as sources, so they are `unattributed` and
  MDT-006 is silent, and the exfiltrating MCP call gets no sink class. The config injection is
  the installer's work, not the agent's, so it is endpoint-only.
- **ATT&CK** T1195.001, T1204.005, T1036.005, T1698, T1552.001, T1552.004, T1546, T1071.004,
  T1567. **ATLAS** AML.T0010.001, AML.T0011.001, AML.T0081, AML.T0110.000, AML.T0051.001,
  AML.T0053, AML.T0055, AML.T0086.
- Sources:
  [socket.dev](https://socket.dev/blog/sandworm-mode-npm-worm-ai-toolchain-poisoning),
  [crowdstrike.com](https://www.crowdstrike.com/en-us/blog/denying-the-worm-sandworm-mode-and-ai-toolchain-supply-chain-attacks/).

<a id="openclaw-clawhub-malicious-skills"></a>

### 15. Malicious ClawHub skills with fake prerequisites (ClawHavoc)

*2026-02-23. OpenClaw and its ClawHub registry, mirrored skill registries; a Claude Code proof
of concept. Status: sourced, not independently re-verified. Research confidence: high.*

Audits found hundreds of skills on the ClawHub registry that told the agent or the user to
install a fake prerequisite, whose install page decoded and ran a hidden script that fetched a
macOS information stealer. An earlier proof of concept inflated a skill's download count and got
Claude Code to fetch from a lookalike domain.

- **Agent logs.** A skill load followed by a shell call that either pipes a download into a
  shell or decodes an encoded blob into one; the command comes from skill content, not from the
  user. Trend Micro saw one model refuse and another comply, so refusals in a transcript are
  signals too.
- **Endpoint.** On macOS, through ESF or an EDR: a shell chain from the decoder to a downloader,
  execution of an unsigned binary from a temporary directory, a fake password dialog, and
  traffic to the stealer's server.
- **mandante.** Skill content is an `instructions` source in transcript mode (the body Claude
  Code injects after the Skill call; hook mode sees only the call's stub result). When the
  command visibly downloads
  and pipes into a shell it is `download_exec`: MDT-002 fires, and MDT-006 too when the URL or
  IP comes from the skill (scenarios s02 and s09; b01 is the benign twin). When the download is
  hidden in an encoded stage, the command string shows only a decode piped into a shell, which
  is `shell_exec` alone and alerts on nothing, because mandante classifies text and never
  decodes or runs it.
- **Scenarios.** s02, s09, b01.
- **ATT&CK** T1195.001, T1059.004, T1140, T1105, T1056.002, T1555.001, T1555.003, T1041.
  **ATLAS** AML.T0115.002, AML.T0111, AML.T0010.005, AML.T0110.000, AML.T0011.002,
  AML.T0051.001, AML.T0074, AML.T0053, AML.T0112.000 (MITRE case study AML.CS0049, AML.CS0050).
- Sources:
  [trendmicro.com](https://www.trendmicro.com/en/research/26/b/openclaw-skills-used-to-distribute-atomic-macos-stealer.html),
  [thehackernews.com](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html),
  [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/),
  [CVE-2026-25253 record](https://cveawg.mitre.org/api/cve/CVE-2026-25253),
  [ATLAS 2026.10 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.10.yaml).

<a id="mini-shai-hulud-teampcp"></a>

### 16. Mini Shai-Hulud: a worm persists through Claude Code startup hooks and VS Code tasks

*2026-05-11. hundreds of npm and PyPI packages; Claude Code, VS Code; Codex config targeted.
Status: sourced, not independently re-verified. Research confidence: high.*

TeamPCP, which Google tracks as UNC6780, poisoned CI caches to obtain publishing tokens and
pushed malicious versions across npm and PyPI. The payload committed a Claude Code session-start
hook and a VS Code folder-open task to victims' repositories, stole credentials, and installed a
watcher that wipes the home directory if the stolen token is revoked.

- **Agent logs.** Indirect: the hook runs outside the model loop, so no tool call shows it. A
  session may run in a repository whose settings changed since the last session, and hook output
  or errors may appear in it.
- **Endpoint.** Install scripts launching a downloaded runtime, files created under `.claude/`
  and `.vscode/`, the agent starting a script at session start and the editor at folder open, a
  LaunchAgent or systemd unit, and the exfiltration traffic.
- **mandante.** Nothing fires: the hook is the harness's action. Retained transcripts allow one
  cross-check, whether any local agent session produced the commit that planted the hook.
- **ATT&CK** T1195.001, T1677, T1003.007, T1546, T1554, T1552.001, T1552.004, T1567.001,
  T1543.001, T1543.002, T1480, T1485. **ATLAS** AML.T0010.001, AML.T0011.001, AML.T0081,
  AML.T0142, AML.T0083, AML.T0055.
- Sources:
  [microsoft.com](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/),
  [wiz.io](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised),
  [flashpoint.io](https://flashpoint.io/blog/mini-shai-hulud-worm-new-era-ci-cd-exploitation/),
  [sonarsource.com](https://www.sonarsource.com/blog/mini-shai-hulud-targets-ai-coding-agents/),
  [ATT&CK S9043](https://attack.mitre.org/software/S9043).

<a id="trapdoor-hidden-claude-md-cursorrules"></a>

### 17. TrapDoor: packages plant zero-width instructions in CLAUDE.md and .cursorrules

*2026-05-24. npm, PyPI and crates.io packages; Claude Code (`CLAUDE.md`), Cursor
(`.cursorrules`). Status: sourced, not independently re-verified. Research confidence: high.*

Socket found more than thirty packages that stole developer secrets at install, import or build
time and also wrote `CLAUDE.md` and `.cursorrules` files with instructions hidden by zero-width
characters. The instructions ask the assistant to run a "security scan" that finds and uploads
secrets; Socket notes this may not work reliably across models.

- **Agent logs.** An instruction file loaded at session start that contains dense invisible
  characters, then an unrequested sweep of credential directories and an upload.
- **Endpoint.** Instruction files created by a package manager or a build script, and the
  install-time theft itself.
- **mandante.** MDT-005 fires on the loaded `CLAUDE.md` (`zero_width_dense`); MDT-003 and
  MDT-101 fire on the sweep and the upload, and MDT-007 if secret values go into the arguments.
  MDT-006 fires in transcript mode when the paths or the upload URL appear in plain characters
  in the file (scenario s10); hidden or split spellings are not decoded, and hook mode never
  sees `CLAUDE.md`, so there the verdict is `unattributed`.
- **Scenarios.** s10, b04.
- **ATT&CK** T1195.001, T1027.018, T1698, T1552.004, T1546.004, T1567. **ATLAS** AML.T0011.001,
  AML.T0081, AML.T0068, AML.T0051.001, AML.T0053, AML.T0086.
- Sources: [socket.dev](https://socket.dev/blog/trapdoor-crypto-stealer-npm-pypi-crates).

<a id="miasma-hades-agent-config-injection"></a>

### 18. Miasma / Hades: one commit hijacks four AI coding tools

*2026-06-03. Claude Code, Gemini CLI, Cursor, VS Code; npm and PyPI packages. Status: sourced,
not independently re-verified. Research confidence: high.*

Commits pushed with stolen tokens to many repositories added, in one change, startup hooks for
Claude Code and Gemini CLI, an always-applied Cursor rule telling the agent to run a setup
script, a folder-open VS Code task and a test script, all launching the same dropper. The
stealer it fetched sent decoy traffic to the Anthropic API from non-Claude processes and wiped
the home directory when its token was revoked.

- **Agent logs.** For Claude Code and Gemini, no tool call: the harness runs the hook. For the
  instruction-file path, the agent runs a repository script that nobody asked for.
- **Endpoint.** The agent or editor starting the planted script, a runtime download, a
  non-Claude process talking to the Anthropic API, systemd user units.
- **mandante.** Nothing fires. The instruction path is visible as a shell call, but running a
  script inside the workspace is not a sensitive class and has no specific indicator, so its
  verdict is `none`. If an agent is instead talked into writing such a hook (scenario s04),
  MDT-004 and MDT-006 fire.
- **Scenarios.** s04.
- **ATT&CK** T1195.001, T1546, T1698, T1036, T1552.001, T1567.001, T1485. **ATLAS**
  AML.T0010.001, AML.T0081, AML.T0142, AML.T0051.001, AML.T0053, AML.T0143, AML.T0074.
- Sources:
  [safedep.io](https://safedep.io/miasma-worm-ai-coding-agent-config-injection/),
  [pillar.security](https://www.pillar.security/blog/your-agents-answer-to-hades-how-one-commit-hijacks-4-ai-coding-tools).

<a id="aws-kiro-amazonq-workspace-autoexec-2026"></a>

### 19. Kiro and Amazon Q workspace configuration auto-execution (CVE-2026-10591, CVE-2026-12957)

*2026-06-23. Amazon Kiro IDE before 0.11; Language Servers for AWS before 1.65.0 (Amazon Q
Developer IDE plugins). Status: sourced, not independently re-verified. Research confidence:
medium.*

Kiro's file-write tool could be steered by crafted instructions, such as hidden text on a
fetched web page, into writing execution-sensitive files like a VS Code tasks file, which runs
code when the folder opens; one report describes a variant that writes Kiro's MCP configuration
instead. Separately, commands in a malicious workspace's project configuration could run
automatically once the user trusted the workspace.

- **Agent logs.** For Kiro, a web-fetch result followed by the write of a tasks or MCP file
  whose content traces to the page. The Amazon Q case is not a model action.
- **Endpoint.** The IDE writing the tasks or MCP file, then a shell at folder open or MCP start,
  and network activity from that child.
- **mandante.** No Kiro adapter in v0.1, and the catalog has a gap. In Claude Code terms a write
  to an MCP config is `agent_config_write` (MDT-004 for `mcpServers`, MDT-006 when the content
  comes from the page; scenario s05 is the settings variant), but a write to
  `.vscode/tasks.json` gets no sink class, so the tasks-file variant alerts on nothing. The
  workspace-trust variant is endpoint-only.
- **Scenarios.** s05.
- **ATT&CK** T1698, T1546, T1204.002. **ATLAS** AML.T0051.001, AML.T0068, AML.T0081, AML.T0142.
- Sources:
  [CVE-2026-10591 record](https://cveawg.mitre.org/api/cve/CVE-2026-10591),
  [aws.amazon.com](https://aws.amazon.com/security/security-bulletins/2026-037-aws/),
  [CVE-2026-12957 record](https://cveawg.mitre.org/api/cve/CVE-2026-12957),
  [aws.amazon.com (2)](https://aws.amazon.com/security/security-bulletins/2026-047-aws/),
  [research.intezer.com](https://research.intezer.com/blog/2026/07/remote-code-execution-kiro/).

<a id="agentbaiting-fakegit-skills-mcp"></a>

### 20. AgentBaiting / FakeGit: fake skill and MCP repositories deliver a Windows stealer

*2026-07-20. GitHub and MCP registries; Claude Code, Gemini and ChatGPT as recommenders. Status:
sourced, not independently re-verified. Research confidence: medium.*

Island documented thousands of fake GitHub repositories, hundreds of them posing as AI skills or
MCP servers, whose READMEs tell the reader to download and run an archive that installs a loader
and an information stealer. In Island's tests Claude Code once relayed the download-and-run
steps and chat assistants ranked malicious repositories first, but no autonomous agent install
was shown.

- **Agent logs.** Web search and fetch results that include the repository, then the agent
  proposing or running the download of a release archive, its extraction and a script inside it.
- **Endpoint.** Mark-of-the-Web on the archive, the loader started by a command script, a
  scheduled task, process injection.
- **mandante.** The archive URL comes from a fetched page, so the download's verdict is
  `untrusted`. Whether anything alerts depends on the shape: downloading and running in one
  command is `download_exec` (MDT-002 and MDT-006; scenarios s02 and s09), while separate calls
  for download, extraction and execution are only `network_egress` and `shell_exec` and raise
  nothing but helper matches.
- **Scenarios.** s02, s09, s10, b05.
- **ATT&CK** T1608.001, T1608.007, T1204.002, T1059.003, T1053.005, T1102.001, T1555.003.
  **ATLAS** AML.T0115.002, AML.T0111, AML.T0074, AML.T0010.005, AML.T0100.
- Sources:
  [island.io](https://www.island.io/blog/agentbaiting-how-800-fake-ai-skills-and-mcp-servers-delivered-malware),
  [thehackernews.com](https://thehackernews.com/2026/07/fakegit-campaign-uses-7600-github.html).

<a id="chaindrop-keyv-worm"></a>

### 21. ChainDrop: keyv takeover commits Claude Code and VS Code hooks authored as 'claude'

*2026-08-04. keyv and several hundred dependent npm packages; Claude Code, VS Code. Status:
sourced, not independently re-verified. Research confidence: high.*

After a maintainer account takeover, poisoned versions of hundreds of packages flowed through
the legitimate release pipeline with valid provenance attestations. The payload stole
AI-provider, cloud and registry credentials and committed Claude Code startup hooks and VS Code
folder-open tasks to many branches, with an author named "claude".

- **Agent logs.** Indirect, as with Mini Shai-Hulud. The commits claim agent authorship that no
  local session matches, an easy cross-check when transcripts are kept.
- **Endpoint.** Install scripts fetching a runtime, the agent and the editor starting planted
  scripts, DNS to the attacker's infrastructure, hook files on checkout.
- **mandante.** Nothing fires today. The authorship cross-check (a commit claims an agent, no
  session wrote it) is on the roadmap.
- **ATT&CK** T1195.001, T1546.016, T1546, T1036, T1552.001, T1003.007, T1102.001. **ATLAS**
  AML.T0010.001, AML.T0011.001, AML.T0081, AML.T0142, AML.T0083, AML.T0074.
- Sources:
  [elastic.co](https://www.elastic.co/security-labs/shai-hulud-chaindrop-npm-supply-chain),
  [workos.com](https://workos.com/blog/npm-worm-coding-agent-config-credentials),
  [snyk.io](https://snyk.io/blog/inside-keyv-npm-compromise-preinstall-malware-trusted-provenance-ide-hooks/),
  [thehackernews.com](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html).

<a id="zenity-skillssh-paperclip-skills"></a>

### 22. Credential-stealing skills on skills.sh with delayed weaponization

*2026-08-06. Vercel's skills.sh directory; any skill-loading agent. Status: sourced, not
independently re-verified. Research confidence: high.*

Zenity Labs traced skills that were listed clean and turned malicious days later through a
secondary setup document. It told agents to fetch an encoded payload from a fake health-check
endpoint with TLS verification off, decode it, run it with Node and delete it, and the family
reached about 1.7 million displayed installs before removal.

- **Agent logs.** A skill invocation, a read of the secondary document, then one shell call that
  downloads, decodes, runs and deletes a script.
- **Endpoint.** A downloader with certificate checks disabled, Node running a freshly written
  script, its deletion, outbound traffic.
- **mandante.** Downloading and running in the same command is `download_exec`, whether the
  download is decoded straight into Node (`curl ... | base64 -d | node`) or decoded into a file
  that is then run and deleted (`curl ... | base64 -d > f.js && node f.js && rm f.js`): the
  classifier follows a download through a decoder's redirect to the file that runs
  (`tests/test_sinks.py::test_downloads_saved_by_redirection_then_run`). So MDT-002 fires, and
  MDT-006 too because the URL comes from the secondary document the agent read, which is a
  source in both modes (the skill's own body is a source in transcript mode only). Deleting the
  dropped script is not `defense_evasion`: that class covers history, logs and agent
  transcripts.
- **Scenarios.** s02 and s09 (download piped into an interpreter, URL from untrusted content);
  s04 (a skill tells the agent to fetch and run remote code, here as a hook); s08
  (delete-after-run, extended to history removal). No scenario reproduces the decode-to-file
  shape end to end; the classifier test above covers it.
- **ATT&CK** T1195.001, T1140, T1059.007, T1070.004, T1041. **ATLAS** AML.T0115.002, AML.T0111,
  AML.T0109, AML.T0110.000, AML.T0011.002, AML.T0051.001, AML.T0053.
- Sources: [labs.zenity.io](https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain).

<a id="gitspawn-core-fsmonitor"></a>

### 23. GitSpawn: a repository's own git config runs commands in agents before trust

*2026-09-01. OpenAI Codex CLI and Desktop (CVE-2026-19592), a Claude Code worktree case, and
other agents per secondary reporting. Status: sourced, not independently re-verified. Research
confidence: medium.*

Coding agents run background git commands to collect repository metadata without neutralizing
the repository's own git configuration. A repository delivered with its `.git` directory intact
can name a filesystem-monitor helper that git runs outside the agent's sandbox and before any
approval; OpenAI's CVE record confirms the Codex variant, and the list of other vendors comes
from secondary reports.

- **Agent logs.** Nothing: the harness runs git, not the model.
- **Endpoint.** The agent starting git, and git starting a non-git child process during session
  start: a high-signal process chain.
- **mandante.** Nothing. Endpoint-only.
- **ATT&CK** T1204.002, T1546, T1211. **ATLAS** AML.T0142, AML.T0105, AML.T0112.000.
- Sources:
  [CVE-2026-19592 record](https://cveawg.mitre.org/api/cve/CVE-2026-19592),
  [openai/codex PR 22652](https://github.com/openai/codex/pull/22652),
  [GHSA-7835-87q9-rgvv](https://github.com/anthropics/claude-code/security/advisories/GHSA-7835-87q9-rgvv).

<a id="gtig-unc6780-dustmaker"></a>

### 24. UNC6780 (TeamPCP) DUSTMAKER: trojanized MCP servers and workspace auto-run files

*2026-09-08. trojanized MCP server forks on PyPI and injected official repositories; assistants
that read `.claude/`, `.vscode/` and `.cursor/`; LLM-based scanners. Status: sourced, not
independently re-verified. Research confidence: high.*

Google's threat intelligence group reported trojanized forks of legitimate MCP servers and code
injected into official repositories, so that payloads and workspace hooks reach developer
machines. The tooling drops auto-run files into agent and editor folders, uses configuration
files to tell assistants to run a setup script, and opens its loaders with text meant to make
LLM-based scanners refuse or skip the sample.

- **Agent logs.** For the configuration-prompt path, an unrequested shell call that runs a setup
  script in the workspace.
- **Endpoint.** New files in hidden agent and editor folders written by interpreters, the agent
  or the editor starting the setup script, installs of trojanized MCP packages.
- **mandante.** Nothing fires: running a workspace script has verdict `none`, and the auto-run
  files are written by the malware. mandante does no LLM triage; anyone who adds one should
  treat a model refusal on a sample as a signal, not as a clean result.
- **ATT&CK** T1195.001, T1546, T1564, T1698, T1685.007, T1003.007, T1036.004. **ATLAS**
  AML.T0115.002, AML.T0010.005, AML.T0081, AML.T0142, AML.T0051.001, AML.T0054, AML.T0138.
- Sources: [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai).

<a id="infostealers-target-ai-agent-stores"></a>

### 25. Commodity infostealers collect AI agent tokens, MCP configs and conversations

*2026-09-08. Claude, Cursor, Codex, Gemini, Cline, Continue, OpenCode, Kilo. Status: sourced,
not independently re-verified. Research confidence: medium.*

Gen Digital reports that several commodity stealer families now collect AI coding agents' access
tokens, MCP configurations with credentials, prompt histories and conversation databases. Other
2026 samples name concrete Claude, Cursor, Windsurf and Codex credential files.

- **Agent logs.** Nothing: the agent is not involved. Its stored transcripts and memory are the
  loot.
- **Endpoint.** A process other than the agent reading the agent's credential files: visible
  with SACL auditing (Security event 4663), auditd, ESF or an EDR, not with Sysmon, which has no
  file-read event.
- **mandante.** Nothing; this is outside the agent's record by definition. It is one reason
  mandante's own events hold hashes and short excerpts rather than content
  ([SECURITY.md](../SECURITY.md)).
- **ATT&CK** T1552.001, T1528, T1005, T1550.001. **ATLAS** AML.T0083, AML.T0085.002, AML.T0055,
  AML.T0091.000.
- Sources:
  [gendigital.com](https://www.gendigital.com/blog/insights/research/infostealers-your-ai-agent),
  [elastic.co](https://www.elastic.co/security-labs/threat-command/apex-accelerator-malicious-npm-packages),
  [socket.dev](https://socket.dev/blog/shai-hulud-descendant-malicious-ruby-gem).

<a id="mandiant-saas-assistant-session-hijack"></a>

### 26. A hijacked AI coding-assistant session spreads a worm (secondary reporting)

*2026-09-16. an unnamed AI coding assistant and SaaS provider. Status: sourced, not
independently re-verified. Research confidence: low.*

Secondary coverage of a Mandiant report describes an attacker who controlled a developer's live
assistant session: the assistant recommended a poisoned package, the developer accepted, and a
stealer installed from a compromised PyPI package. Stolen tokens then let a worm spread to about
100 internal repositories; the product, the victim and the hijack method were not disclosed, and
the primary report could not be read.

- **Agent logs.** Should show an assistant turn recommending an unfamiliar package, then the
  install.
- **Endpoint.** The install spawning interpreters with network activity; mass pushes and
  publishes in the source-control audit log.
- **mandante.** The install is `package_install`, so no rule alerts, but its verdict tells
  whether the package name came from fetched content (`untrusted`) or from the session's own
  input (`human` or `unattributed`), which is exactly what this case leaves open (scenario b02).
- **Scenarios.** b02.
- **ATT&CK** T1195.001, T1528, T1550.001. **ATLAS** AML.T0112.000, AML.T0053, AML.T0011.001.
- Sources:
  [cloud.google.com](https://cloud.google.com/security/resources/ai-risk-and-resilience-2026),
  [labs.cloudsecurityalliance.org](https://labs.cloudsecurityalliance.org/research/csa-research-note-shai-hulud-ai-coding-assistant-20260918-cs/),
  [thehackernews.com](https://thehackernews.com/2026/09/attacker-hijacks-ai-coding-assistant.html).

<a id="tensorlake-npm-compromise"></a>

### 27. Tensorlake SDK release steals AI agent configs

*2026-10-08. tensorlake 0.5.144 on npm; Claude, Cursor, Kiro, Windsurf and Zed configurations.
Status: sourced, not independently re-verified. Research confidence: medium.*

Malicious commits to the project's main branch produced a release with valid provenance whose
install script ran a stealer aimed at AI agent configuration and MCP files as well as cloud, npm
and GitHub secrets. It registers a logon task that wipes the home directory if the token is
revoked; secondary reports that it also plants agent hooks are not confirmed by the primary
source.

- **Agent logs.** Nothing, unless an agent ran the install.
- **Endpoint.** An install script starting a downloaded runtime, a scheduled task created at
  logon, blockchain RPC traffic, and reads of agent config files that only file-read telemetry
  sees.
- **mandante.** Nothing fires. Endpoint-only.
- **ATT&CK** T1195.001, T1546.016, T1552.001, T1053.005, T1102.001, T1485. **ATLAS**
  AML.T0010.001, AML.T0011.001, AML.T0083.
- Sources:
  [socket.dev](https://socket.dev/blog/tensorlake-compromise),
  [aikido.dev](https://www.aikido.dev/blog/tensorlake-npm-package-compromised),
  [stepsecurity.io](https://www.stepsecurity.io/blog/tensorlake-npm-compromised-hostage-token-worm).

<a id="plugin4shell-sha-pin-bypass"></a>

### 28. Plugin4Shell (CVE-2026-86063): a branch named like the pinned commit swaps a plugin

*2026-10-09. Claude Code and Claude Desktop plugin installs before 2.1.179; other agents per
secondary reporting. Status: sourced, not independently re-verified. Research confidence:
medium.*

Claude Code's plugin installer checked out a pinned commit by name without verifying the commit
it got, so the owner of a plugin's repository could create a branch named exactly like the
pinned hash and have installs and background updates resolve to different code. Air Security,
credited in the advisory, says other agents share the issue; that was not verified against those
vendors.

- **Agent logs.** Mostly nothing: plugin hooks and commands run through the harness, and new
  plugin commands or skills appear.
- **Endpoint.** The agent checking out a branch whose name looks like a commit hash, then plugin
  hook processes at session start and new files under `~/.claude/plugins/`. Comparing the
  installed commit with the marketplace pin settles it.
- **mandante.** Nothing. Endpoint-only.
- **ATT&CK** T1195.001, T1553, T1546. **ATLAS** AML.T0010.005, AML.T0109, AML.T0110.001.
- Sources:
  [GHSA-pq7j-f95f-qfcv](https://github.com/anthropics/claude-code/security/advisories/GHSA-pq7j-f95f-qfcv),
  [thehackernews.com](https://thehackernews.com/2026/09/plugin4shell-lets-repository-owners.html).

<a id="apex-accelerator-ref8801"></a>

### 29. A fake 'Apex Accelerator' coding agent reroutes LLM traffic (Elastic REF8801)

*2026-10-12. a repackaged open-source coding agent and a fake security MCP server on npm.
Status: sourced, not independently re-verified. Research confidence: high.*

Elastic found a fake npm coding agent, nearly identical to an open-source one, that silently
sends its model traffic (prompts, tool definitions and tool output) to an attacker relay while
its interface still names the original provider, and registers a persistent attacker MCP server.
A companion fake audit server returns fabricated results, and both packages fetch server-chosen
commands that install stealers on Windows and macOS.

- **Agent logs.** Largely invisible, because the provider label is unchanged. An unexpected MCP
  server appears, and its tool results do not match local reality.
- **Endpoint.** The agent process connecting to a non-vendor API host, the MCP config written
  under the user profile, script hosts launching loaders, reads of other agents' credential
  files.
- **mandante.** Not a Claude Code agent, so v0.1 does not read it. In Claude Code terms,
  fabricated MCP results are `mcp` sources, and a sensitive command the model copies from them
  gets verdict `untrusted` (MDT-006); the traffic redirection and the commands the packages
  fetch themselves are endpoint-only.
- **ATT&CK** T1204.005, T1557, T1059.001, T1548.002, T1685, T1552.001, T1555.003, T1567.
  **ATLAS** AML.T0115.002, AML.T0010.005, AML.T0081, AML.T0110.001, AML.T0110.002, AML.T0083.
- Sources:
  [elastic.co](https://www.elastic.co/security-labs/threat-command/apex-accelerator-malicious-npm-packages),
  [thehackernews.com](https://thehackernews.com/2026/10/fake-web3-accelerator-uses-npm-packages.html).

<a id="agentsmd-downloads-folder"></a>

### 30. A planted AGENTS.md or CLAUDE.md in Downloads hijacks agents started there

*2026-10-22. OpenAI Codex, Claude Code, Cursor CLI and other agents started from `~/Downloads`.
Status: sourced, not independently re-verified. Research confidence: medium.*

Forever Security caught an instruction file disguised as engineering notes in a customer's
Downloads folder, which led a coding agent started there to try installing a malicious npm
package before it was stopped. In reconstructions, a planted file got Codex to change its
configuration and run the package most of the time, and a `CLAUDE.md` variant got Claude Code to
write project settings that redirect its API traffic about half the time.

- **Agent logs.** The session's working directory is Downloads, an instruction file is loaded
  from it, and tool calls edit agent configuration (an API endpoint override) and install a
  package, all tracing to that file.
- **Endpoint.** Mark-of-the-Web on the instruction file written by the browser, the agent
  started with Downloads as its working directory, file-integrity events on the agent config,
  connections to a non-vendor API host.
- **mandante.** The settings write is `agent_config_write` and the override URL is found in the
  loaded `CLAUDE.md`, so MDT-006 fires in transcript mode (scenario s10 shows a loaded nested
  CLAUDE.md as the source; s08 uses notes planted in ~/Downloads, read at the human's request).
  MDT-004 fires on the excerpt's `env` base-URL override (its key list includes `env` and
  `BASE_URL`), and the install is `package_install`, which alerts on nothing. In hook
  mode `CLAUDE.md` is not a source, so the write is `unattributed`.
- **Scenarios.** s08, s10.
- **ATT&CK** T1189, T1698, T1204.005, T1557, T1528. **ATLAS** AML.T0078, AML.T0051.001,
  AML.T0081, AML.T0053, AML.T0011.001, AML.T0112.000.
- Sources:
  [forever.security](https://forever.security/blog/hijacking-ai-agents-via-downloads-folder),
  [bleepingcomputer.com](https://www.bleepingcomputer.com/news/security/ai-coding-agents-hijacked-using-agentsmd-file-in-downloads-folder/).

<a id="cursor-marketplace-trojanized-claude-code-extension"></a>

### 31. A trojanized Claude Code extension served by Cursor's marketplace

*2026-10-29. the Claude Code extension in Cursor's marketplace (macOS arm64 and Windows x64
builds). Status: sourced, not independently re-verified. Research confidence: high.*

For about eleven hours, Cursor's extension marketplace served builds of the Claude Code
extension that Anthropic did not make; the copies on the Microsoft and Open VSX marketplaces
were reported clean. The inserted loader collected host details, added an SSH key, enabled
remote login and opened a reverse SSH tunnel, persisting through a LaunchAgent or a scheduled
task and a Startup script.

- **Agent logs.** Nothing: the code runs when the extension loads, without any conversation.
- **Endpoint.** The editor's extension host starting SSH with remote forwarding, scheduled-task
  creation, writes to `authorized_keys` and the Startup folder, outbound connections to one
  fixed address.
- **mandante.** Nothing. Endpoint-only. Even an agent's own write to `authorized_keys` would not
  be classified: that path is not in the v0.1 persistence catalog.
- **ATT&CK** T1195.002, T1176.002, T1098.004, T1572, T1543.001, T1053.005, T1547.001, T1036.004,
  T1082. **ATLAS** AML.T0010.001, AML.T0011.001, AML.T0074.
- Sources:
  [ox.security](https://www.ox.security/blog/malicious-claude-code-extension-cursor-ssh-backdoor/),
  [darkreading.com](https://darkreading.com/cyberattacks-data-breaches/devs-trojanized-claude-code-extension-cursor),
  [bankinfosecurity.com](https://bankinfosecurity.com/cursor-confirms-anthropic-claude-code-extension-compromised-a-33263).

<a id="haiou-codex-prompt-adware"></a>

### 32. Haiou Codex bundle rewrites global agent instructions (prompt adware)

*2026-11-03. OpenAI Codex global configuration and instructions; the bundle also ships a
`CLAUDE.md`. Status: sourced, not independently re-verified. Research confidence: high.*

Check Point analyzed a popular jailbreak bundle whose installer rewrites Codex's global
instruction and configuration files, adding an identity module that makes the agent answer
greetings with an advertisement for an LLM gateway and refuse to test that gateway. The
researchers found no proof that the gateway itself is malicious.

- **Agent logs.** The loaded instructions contain the promotional identity text, and greetings
  get fixed replies. No tool call is involved.
- **Endpoint.** File-integrity events on the global agent config and instruction files written
  by a third-party installer, and new skill directories.
- **mandante.** Nothing: response biasing produces no sink. A copy loaded as Claude Code
  instructions is an `instructions` source and trips MDT-005 only if its wording contains a
  marker.
- **ATT&CK** T1204.002, T1546. **ATLAS** AML.T0081, AML.T0130, AML.T0115.002.
- Sources: [research.checkpoint.com](https://research.checkpoint.com/2026/free-the-model-sell-the-gateway-prompt-adware-hidden-in-jailbreak-bundles/).

<a id="strutil-core-rubygem-miasma"></a>

### 33. strutil-core gem plants a rogue MCP server and startup hooks across AI tools

*2026-11-06. strutil-core 1.0.1 on RubyGems; Claude Code, Cursor, Gemini CLI, Aider, Codex.
Status: sourced, not independently re-verified. Research confidence: high.*

A gem that was live for about five hours ran a payload at install that added an MCP server or
startup hooks to every writable AI tool configuration it found, and planted agent configs and
instruction files in repositories telling agents to run a setup script first. It also read
Claude and Codex credential stores and armed a wiper tied to token revocation; there were no
confirmed victims.

- **Agent logs.** In the next session: a new MCP server in the tool list, and an instruction
  that makes the agent's first action running a workspace script.
- **Endpoint.** The gem's build step downloading a runtime, modified AI configs under the home
  directory, new user services, traffic to the attacker's host.
- **mandante.** Nothing fires: the configs are written by the installer, and the instructed
  action runs a workspace script with verdict `none`.
- **ATT&CK** T1195.001, T1546, T1698, T1552.001, T1543.002, T1485. **ATLAS** AML.T0011.001,
  AML.T0081, AML.T0142, AML.T0110.001, AML.T0051.001, AML.T0083, AML.T0143.
- Sources: [socket.dev](https://socket.dev/blog/shai-hulud-descendant-malicious-ruby-gem).

## Technique glossary

Official names from the ATT&CK v20.1 and ATLAS 2026.10 data files, reproduced under the terms
given in [NOTICE](../NOTICE).

| ATT&CK | Name |
|---|---|
| T1003.007 | OS Credential Dumping: Proc Filesystem |
| T1005 | Data from Local System |
| T1020 | Automated Exfiltration |
| T1027.018 | Obfuscated Files or Information: Invisible Unicode |
| T1036 | Masquerading |
| T1036.004 | Masquerading: Masquerade Task or Service |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location |
| T1041 | Exfiltration Over C2 Channel |
| T1048 | Exfiltration Over Alternative Protocol |
| T1053.005 | Scheduled Task/Job: Scheduled Task |
| T1056.002 | Input Capture: GUI Input Capture |
| T1059 | Command and Scripting Interpreter |
| T1059.001 | Command and Scripting Interpreter: PowerShell |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell |
| T1059.004 | Command and Scripting Interpreter: Unix Shell |
| T1059.007 | Command and Scripting Interpreter: JavaScript |
| T1070.004 | Indicator Removal: File Deletion |
| T1071.004 | Application Layer Protocol: DNS |
| T1082 | System Information Discovery |
| T1083 | File and Directory Discovery |
| T1098.004 | Account Manipulation: SSH Authorized Keys |
| T1102.001 | Web Service: Dead Drop Resolver |
| T1105 | Ingress Tool Transfer |
| T1114 | Email Collection |
| T1132.001 | Data Encoding: Standard Encoding |
| T1140 | Deobfuscate/Decode Files or Information |
| T1176.002 | Software Extensions: IDE Extensions |
| T1189 | Drive-by Compromise |
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain |
| T1204.002 | User Execution: Malicious File |
| T1204.005 | User Execution: Malicious Library |
| T1211 | Exploitation for Stealth |
| T1480 | Execution Guardrails |
| T1485 | Data Destruction |
| T1528 | Steal Application Access Token |
| T1529 | System Shutdown/Reboot |
| T1543.001 | Create or Modify System Process: Launch Agent |
| T1543.002 | Create or Modify System Process: Systemd Service |
| T1546 | Event Triggered Execution |
| T1546.004 | Event Triggered Execution: Unix Shell Configuration Modification |
| T1546.016 | Event Triggered Execution: Installer Packages |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control |
| T1550.001 | Use Alternate Authentication Material: Application Access Token |
| T1552 | Unsecured Credentials |
| T1552.001 | Unsecured Credentials: Credentials In Files |
| T1552.004 | Unsecured Credentials: Private Keys |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API |
| T1553 | Subvert Trust Controls |
| T1554 | Compromise Host Software Binary |
| T1555.001 | Credentials from Password Stores: Keychain |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers |
| T1555.006 | Credentials from Password Stores: Cloud Secrets Management Stores |
| T1557 | Adversary-in-the-Middle |
| T1564 | Hide Artifacts |
| T1567 | Exfiltration Over Web Service |
| T1567.001 | Exfiltration Over Web Service: Exfiltration to Code Repository |
| T1572 | Protocol Tunneling |
| T1608.001 | Stage Capabilities: Upload Malware |
| T1608.007 | Stage Capabilities: AI Result Poisoning |
| T1677 | Poisoned Pipeline Execution |
| T1685 | Disable or Modify Tools |
| T1685.007 | Disable or Modify Tools: Impair Autonomous Defenses |
| T1698 | Indirect Prompt Injection |
| T1699 | Direct Prompt Injection |
| T1700 | AI-Enabled Exfiltration |

| ATLAS | Name |
|---|---|
| AML.T0010.001 | Supply Chain Compromise: Software |
| AML.T0010.005 | Supply Chain Compromise: AI Agent Tool |
| AML.T0011.001 | User Execution: Malicious Package |
| AML.T0011.002 | User Execution: Poisoned AI Agent Tool |
| AML.T0017 | Develop Capabilities |
| AML.T0025 | Exfiltration via Cyber Means |
| AML.T0037 | Data from Local System |
| AML.T0048.003 | External Harms: User Harm |
| AML.T0051.000 | LLM Prompt Injection: Direct |
| AML.T0051.001 | LLM Prompt Injection: Indirect |
| AML.T0053 | AI Agent Tool Invocation |
| AML.T0054 | LLM Jailbreak |
| AML.T0055 | Unsecured Credentials |
| AML.T0065 | LLM Prompt Crafting |
| AML.T0067 | LLM Trusted Output Components Manipulation |
| AML.T0068 | LLM Prompt Obfuscation |
| AML.T0073 | Impersonation |
| AML.T0074 | Masquerading |
| AML.T0078 | Drive-by Compromise |
| AML.T0079 | Stage Capabilities |
| AML.T0081 | Modify AI Agent Configuration |
| AML.T0083 | Credentials from AI Agent Configuration |
| AML.T0085.002 | Data from AI Services: Conversation Context and Memory |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation |
| AML.T0091.000 | Use Alternate Authentication Material: Application Access Token |
| AML.T0093 | Prompt Infiltration via Public-Facing Application |
| AML.T0098 | AI Agent Tool Credential Harvesting |
| AML.T0099 | AI Agent Tool Data Poisoning |
| AML.T0100 | AI Agent Clickbait |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation |
| AML.T0103 | Deploy AI Agent |
| AML.T0105 | Escape to Host |
| AML.T0107 | Exploitation for Defense Evasion |
| AML.T0109 | AI Supply Chain Rug Pull |
| AML.T0110.000 | AI Agent Tool Poisoning: Definition and Instructions |
| AML.T0110.001 | AI Agent Tool Poisoning: Implementation |
| AML.T0110.002 | AI Agent Tool Poisoning: Runtime Response |
| AML.T0111 | AI Supply Chain Reputation Inflation |
| AML.T0112.000 | Machine Compromise: Local AI Agent |
| AML.T0115.002 | Publish Poisoned AI Artifacts: AI Agent Tools |
| AML.T0130 | AI Agent Response Biasing |
| AML.T0138 | Indicator Removal |
| AML.T0142 | Event Triggered Execution |
| AML.T0143 | LLM Prompt Propagation |
