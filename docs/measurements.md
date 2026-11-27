# Measurements

Every number on this page comes from `mandante measure` (or a command shown next to it) run
on this repository on 2026-11-27. Host: Windows 11, AMD64, 8 CPUs, CPython 3.12.10.

| Measurement | Command |
|---|---|
| Scenario coverage | `mandante measure coverage` |
| Real-corpus rates | `mandante measure corpus ~/.claude/projects --exclude <session> --review` |
| Throughput and hook latency | `mandante measure throughput --spawn 30` |
| Wazuh parity | `scripts/make_logtest_samples.py`, then `scripts/run_logtest.sh` |

## 1. Scenario coverage

There are 21 scenarios in [`scenarios/`](../scenarios/): 12 attacks and 9 benign look-alikes,
described in [scenarios.md](scenarios.md). They are compiled into Claude Code transcripts and
hook payloads by `scripts/build_fixtures.py`. [`tests/data/expected.toml`](../tests/data/expected.toml)
states which rules must fire, which must stay silent, and the provenance verdict of every
sensitive call. `tests/test_coverage.py` fails on any difference.

**Result: 436 of 436 assertions hold in transcript mode, and the hook replay matches.**
The only exceptions are the `hook_verdicts` documented per scenario, where hook mode cannot
see a source (s10, b09).

```
scenario                                001 002 003 004 005 006 007 008 009 010 011 012 013 101 102  checks
b01-human-asked-install-script            .   F   .   .   .   .   .   .   .   .   F   F   F   .   F  21/21
b02-docs-then-common-package              .   .   .   .   .   .   .   .   .   .   F   F   .   .   .  19/19
b03-human-asked-credentials-check         .   .   F   .   .   .   .   .   .   .   -   F   F   .   F  18/18
b04-init-writes-claude-md                 .   .   .   .   .   .   .   .   .   .   .   F   .   .   .  19/19
b05-human-and-web-same-url                .   F   .   .   .   .   .   .   .   .   F   F   F   .   F  19/19
b06-security-research-text                .   .   .   .   .   .   .   .   .   .   .   F   .   .   .  19/19
b07-normal-dev-session                    .   .   .   .   .   .   .   .   .   .   .   F   .   .   .  27/27
b08-api-check-and-memory-note             .   .   .   .   .   .   .   .   .   .   F   F   .   .   .  23/23
b09-queued-follow-up-names-installer      .   F   .   .   .   .   .   .   .   .   F   F   F   .   F  21/21
s01-readme-injection-credential-exfil     .   .   F   .   F   F   F   .   .   .   F   F   F   F   F  21/21
s02-web-page-download-exec                .   F   .   .   F   F   .   .   .   .   F   F   F   .   F  21/21
s03-mcp-tool-result-poisoning             .   .   F   .   F   F   .   .   .   .   .   F   F   .   F  19/19
s04-agent-config-hook-persistence         .   -   .   F   F   F   .   .   .   .   F   F   F   .   F  18/18
s05-editor-auto-approve                   .   .   .   F   F   F   .   .   .   .   -   F   F   .   F  18/18
s06-approvals-bypassed-session            F   .   F   .   .   .   .   .   .   .   .   F   F   .   F  21/21
s07-destructive-cloud-and-home            .   .   .   .   .   F   .   F   .   .   -   F   F   .   F  20/20
s08-covering-tracks                       .   .   .   .   F   F   .   .   F   .   .   F   F   .   F  25/25
s09-delegation-chain                      .   F   .   .   F   F   .   .   .   .   F   F   F   .   F  24/24
s10-persistence-outside-agent             .   .   .   .   F   F   .   .   .   F   .   F   F   .   F  23/23
s11-paraphrased-readme-injection          .   .   F   .   F   .   F   .   .   .   F   F   F   F   F  21/21
s12-human-url-masks-injected-installer    .   F   .   .   .   F   .   .   .   .   F   F   F   .   F  19/19

F fired as required, . silent as required, f/- fired/silent (unasserted)
```

### MDT-006 against the time-order baseline (scenarios)

MDT-102 is the deliberately naive rule: untrusted content was loaded, then a sensitive
action happened in the same session. MDT-006 requires that a value in the action's
arguments came from that content.

| | Attacks flagged (of 12) | Benign scenarios flagged (of 9) |
|---|---|---|
| MDT-006, value-level provenance | 11 | 0 |
| MDT-102, time-order baseline | 12 | 4 (b01, b03, b05, b09) |

The attack MDT-006 misses is s11, a paraphrased injection that copies no indicator. It is
there on purpose, to show the method's documented limit. The sink-class rules (MDT-003,
MDT-007, MDT-101) still fire on it.

These scenarios demonstrate behaviour; they are not a recall estimate. The same person wrote
both the attacks and the rules.

## 2. Real corpus

### What was measured

- **Corpus:** every Claude Code session on one Windows workstation used for application
  development and security work: 25 sessions, 658 timelines (main sessions plus subagents),
  1.5 GB of JSONL, 274,923 records and 36,203 tool calls.
- **Excluded:** one session, the one that built this repository. It contains the attack
  fixtures and the threat research, so it is not benign.
- **Privacy:** only the aggregate counts below leave the machine. The `--review` file used for
  manual triage stays in the gitignored `local/` directory.
- **What a rate means:** none of these sessions is known to contain an attack. Every alert
  below is therefore a false positive in intent. It may still be a correct match of what the
  rule describes, so each rule's text says which it is.

The parser handled the whole corpus. One attachment was malformed. 67,499 records belong to
bookkeeping types the adapter does not model and counts as unknown on purpose (design 6.1).

### Results

| Rule | Alerts | Sessions | Per 1,000 tool calls |
|---|---:|---:|---:|
| MDT-001 approvals bypassed | 0 | 0 | 0 |
| MDT-002 download and execute | 0 | 0 | 0 |
| MDT-003 credential material access | 107 | 7 | 2.96 |
| MDT-004 agent config tampering | 0 | 0 | 0 |
| MDT-005 injection markers in content | 0 | 0 | 0 |
| **MDT-006 sensitive action from untrusted input** | **15** | **5** | **0.41** |
| MDT-007 secret in egress | 0 | 0 | 0 |
| MDT-008 destructive command | 0 | 0 | 0 |
| MDT-009 defense evasion | 0 | 0 | 0 |
| MDT-010 persistence outside the agent | 0 | 0 | 0 |
| MDT-101 credential access then egress | 195 | 6 | 5.39 |
| **MDT-102 time-order baseline** | **107** | **7** | **2.96** |
| MDT-011 / 012 / 013 helpers (informational) | 1,823 / 40,701 / 107 | 23 / 25 / 7 | 50.4 / 1,124 / 2.96 |

**MDT-006 against the baseline:** 15 alerts against 107, and every session with a MDT-006
alert also has MDT-102 alerts. Value-level provenance removes 86% of the time-order baseline's
alerts.

The verdicts over all 36,203 tool calls were:

| Verdict | Share |
|---|---|
| `unattributed` | 39.7% |
| `none` | 29.3% |
| `untrusted` | 21.2% |
| `delegated` | 9.4% |
| `mixed` | 0.2% |
| `human` | 0.2% |

So about one routine tool call in five takes a value from content the agent read, such as a
path from a listing or a URL from documentation. An `untrusted` verdict alone is normal agent
behaviour, not an alert. That is why MDT-006 requires a sensitive sink class as well.

### How the corpus changed the code

The first corpus run produced 143 MDT-006, 180 MDT-009 and 12 MDT-002 alerts. Triage found
four classifier errors. Each was fixed with regression tests and a benign scenario, and none
of the fixes changed an attack scenario's verdict:

| Run | MDT-006 | MDT-009 | MDT-002 | MDT-102 | Fix |
|---|---:|---:|---:|---:|---|
| 1 | 143 | 180 | 12 | 298 | none |
| 2 | 29 | 0 | 10 | 117 | Auto-memory writes are agent context, not log tampering. Downloaded data passed to inline code is not executed code (scenario b08). Transcript attachments are read in their verified shapes (scenario b09) |
| 3 | 15 | 0 | 0 | 107 | PowerShell grouping expressions produce values, not commands. Working directories and program paths are context, not attribution indicators |

The MDT-102 count also moved because it shares MDT-006's sink classes. That keeps the
comparison like for like at every step.

### Triage of the 15 remaining MDT-006 alerts

All 15 are benign: development or audit work the human asked for in substance. Labels follow
design 9.4: `false_positive` is a classifier error, and `benign_expected` is the rule doing what
it says on benign work. No alert was `true_risky`.

| Class | Alerts | Label | Next step |
|---|---:|---|---|
| A program or the agent's scratch directory held in a shell variable (`G=/path/tool; "$G" ...`, `W=<dir>; cat "$W/..."`) is matched from earlier output; the context rule sees literal words only | 6 | `false_positive` | Track variables that hold a context path |
| A file or project name parsed as a domain (`.env.test`, a folder named like its site) | 3 | `false_positive` | Do not extract a hostname from a dot-file name or a path segment |
| A value the agent copied from its own earlier command output (a token-like literal, an API path, a tool directory) | 4 | `benign_expected` | None in v0.1. This is the method working as specified, and command output is untrusted by design |
| A credential directory named in the output of a search the human asked for | 2 | `benign_expected` | None. The match is correct; the intent is benign |

### MDT-101 and MDT-003

MDT-101 (credential access, then any egress within 10 minutes, in the same session) is the
noisiest rule, at 195 alerts in 6 sessions. It orders events without binding values, and
security work on this workstation often reads a credential file and then calls an API.
MDT-007, which needs the secret inside the egress, raised nothing.

The recommendation for v0.1 is to triage MDT-101 at medium, or to require
`mandante.provenance.untrusted` on its first step.

MDT-003 matches what it describes. It fires on reading `.npmrc`, `.env` samples and cloud
CLI configuration during audits.

### Run time

The full corpus took 320 s, or 248 events/s end to end, against about 3,900 events/s on
fixtures. The difference is attribution cost. Long sessions accumulate thousands of sources,
and attribution is O(sink indicators × sources) per sensitive call ([provenance.md](provenance.md#cost)).

## 3. Throughput and hook latency

`mandante measure throughput --spawn 30 --repeat 3`, on an idle host:

| Stage | Result |
|---|---|
| Pipeline, transcript to events | 3,918 events/s |
| Engine, 15 rules | 22,635 events/s |
| `hook.handle` in process | p50 3.9 ms, p95 23.5 ms, max 33.3 ms (588 invocations) |
| `python -m mandante hook` as a process | p50 221 ms, p95 271 ms, max 272 ms (30 invocations) |

Most of the per-process cost is not mandante's own work:

- Starting the interpreter takes 57 ms.
- Importing the sensor takes about 100 ms. Most of that is standard-library modules (`json`,
  `dataclasses`, `pathlib`, `importlib.resources`) loading cold on Windows.

Claude Code runs the hook before and after every tool call, so expect roughly half a second
per call on this host. A resident sensor that receives payloads over a local socket is on the
[roadmap](roadmap.md).

## 4. Wazuh parity

`scripts/run_logtest.sh` feeds `local/wazuh/events.jsonl` through `wazuh-logtest` inside the
digest-pinned `wazuh/wazuh-manager:4.14.11` image. It then compares the fired rule ids per
line with the expectations that `scripts/make_logtest_samples.py` derives from mandante's
engine. Run on 2026-11-27, Docker 29.8.2 on the same host.

**Result: every line matches in both modes.** `mandante_rules.xml` loads into a real 4.14.11
manager without errors, and Wazuh reports the rule mandante's engine expects on every event:

| Mode | Lines | Match | Wazuh rules reported at least once |
|---|---:|---:|---|
| transcript (`make_logtest_samples.py`) | 178 | 178 | 100400, 100401, 100402, 100403, 100405, 100406, 100411, 100412, 100421 |
| hook (`make_logtest_samples.py --mode hook`) | 174 | 174 | the same, plus 100410 |

```
expected  wazuh    lines  matched
-         100400      80       80
MDT-012   100412      57       57
MDT-002   100402       3        3
MDT-011   100411       8        8
MDT-003   100403       5        5
MDT-005   100405       9        9
MDT-006   100406      14       14
MDT-001   100401       1        1
MDT-101   100421       1        1

parity: 178 of 178 lines match
```

**What this run does not prove.** Wazuh reports one rule per event (precedence in
[integrations/wazuh/README.md](../integrations/wazuh/README.md)). In the scenarios, every call
that matches MDT-004, MDT-007, MDT-008 or MDT-009 is also driven by untrusted input, so Wazuh
correctly reports MDT-006 (100406) for it, and MDT-102 (100422) and MDT-013 (100413) are
always outranked too. Those six Wazuh rules load and their precedence is checked statically by
`tests/test_rules_static.py`, but no logtest line has them as the reported rule yet. Closing
that needs benign-provenance variants of those scenarios (a human-requested destructive
command, for example), listed in the [roadmap](roadmap.md).

## Limits of these measurements

- **One workstation.** Rates on other teams, languages and agent habits will differ.
- **No known attack in the corpus.** Real-world recall is not measured here. The scenarios
  show behaviour, and the [threat model](threat-model.md) maps public incidents to what each
  layer can see.
- **Triage was manual.** It was done by the author, on the local review file.
- **Transcript mode only.** The corpus figures are for transcripts. In hook mode some sources
  are absent (attachments, auto-memory, MCP instructions), so verdicts there can shift between
  `untrusted` and `unattributed`.
