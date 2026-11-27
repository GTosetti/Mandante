# Wazuh integration

Wazuh 4.14 rules equivalent to mandante's Sigma pack, plus the agent configuration that ships
the hook sensor's events to the manager.

| File | Goes to |
|---|---|
| `mandante_rules.xml` | the manager, `/var/ossec/etc/rules/mandante_rules.xml` |
| `agent-ossec.conf.snippet` | the agent's `ossec.conf`, inside `<ossec_config>` |

The sensor never evaluates rules; it writes normalized events to `~/.mandante/events.jsonl`
(design section 8). The agent forwards each line, the manager's built-in `json` decoder parses
it, and these rules match the decoded fields.

## Install

On the manager:

```sh
cp mandante_rules.xml /var/ossec/etc/rules/
chown --reference=/var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/mandante_rules.xml
chmod --reference=/var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/mandante_rules.xml
systemctl restart wazuh-manager
```

Files under `/var/ossec/ruleset/rules` are replaced on upgrade; `/var/ossec/etc/rules` is the
place for custom rules. In the official `wazuh/wazuh-manager` container, mount the file at
`/wazuh-config-mount/etc/rules/mandante_rules.xml`; the container copies `/wazuh-config-mount`
into `/var/ossec` when it starts.

On each agent host, paste one block of `agent-ossec.conf.snippet` (Windows or Linux), set the
home directory of the user who runs the coding agent, and restart the agent. The hook sensor
itself is registered with `integrations/claude-code/settings.hook.json`.

## Rule IDs

mandante reserves 100400 to 100449 inside Wazuh's custom range (100000 to 120000).

| Wazuh | Level | Sigma rule | Parent |
|---|---|---|---|
| 100400 | 0 | base: `event.module` is `mandante` and `event.kind` is `event` | none |
| 100401 | 8 | MDT-001 approvals bypassed | 100400 |
| 100402 | 8 | MDT-002 download and execute | 100413 |
| 100403 | 8 | MDT-003 credential material access | 100413 |
| 100404 | 12 | MDT-004 config tampering | 100413 |
| 100405 | 5 | MDT-005 injection markers in content | 100412 |
| 100406 | 12 | MDT-006 sensitive action from untrusted input | 100413 |
| 100407 | 12 | MDT-007 secret in egress | 100413 |
| 100408 | 12 | MDT-008 destructive command | 100413 |
| 100409 | 12 | MDT-009 defense evasion | 100413 |
| 100410 | 8 | MDT-010 persistence outside the agent | 100413 |
| 100411 | 3 | MDT-011 network egress (helper) | 100400 |
| 100412 | 3 | MDT-012 untrusted content seen (helper) | 100400 |
| 100413 | 3 | MDT-013 sensitive sink (helper) | 100400 |
| 100421 | 12 | MDT-101 credential access then egress | 100400, after 100403 |
| 100422 | 5 | MDT-102 untrusted content then sensitive action (baseline) | 100413, after group `mandante_untrusted_content` |

100414 to 100420 and 100423 to 100449 are free. Every rule is in the groups `mandante` and
`ai_agent`, uses `pcre2` with an explicit `(?i)`, carries its ATT&CK ids in `<mitre>` and sets
`no_full_log`. The base rule is level 0, so an event that matches no detection is not an alert.
The level-3 helpers do produce alerts, which makes egress, sensitive calls and untrusted content
searchable; MDT-012 fires on most tool results, so overwrite it with `<options>no_log</options>`
if that volume is too much (correlations still see rules that are not logged).

## How the rules map to Sigma

- Field names are the event's dotted names without the `data.` prefix that alerts show, for
  example `<field name="mandante.sink.classes">`.
- A Sigma selection without modifiers becomes an anchored pattern, `(?i)^(?:a|b)$`; a
  `contains` selection becomes an unanchored alternation, `(?i)a|b`. Array fields are matched
  unanchored, which works whether the decoder hands the rule the array as JSON text (the default
  `json_array_structure`) or as CSV.
- Sigma's logsource becomes an `event.action` condition.
- `tests/test_rules_static.py` parses both files and checks that each Wazuh rule, with the
  conditions it inherits through `if_sid`, asks for exactly the values of its Sigma rule.

## How the Wazuh rules differ from Sigma

**One rule per event.** Sigma reports every matching rule; Wazuh reports the deepest matching
rule of the first matching branch. analysisd evaluates the children of a rule by descending
level, then in file order, so the tree is laid out to report the matching Sigma rule with the
highest level, ties broken in this order:

MDT-101, MDT-006, MDT-004, MDT-007, MDT-008, MDT-009, MDT-001, MDT-002, MDT-003, MDT-010,
MDT-102, MDT-005, MDT-013, MDT-011, MDT-012.

For example, an untrusted credential read matches MDT-003, MDT-006 and MDT-013 in Sigma; Wazuh
reports 100406. The static test checks this order against a model of that evaluation for every
combination of the values the rules test. The Wazuh parity measurement (design section 9.4)
compares the Wazuh rule with the first Sigma match in this order that Wazuh can raise: a
correlation counts only when analysisd would hold a seed for it (next paragraphs, modelled by
`wazuh_reports` in `scripts/make_logtest_samples.py`). On scenario s01 Wazuh therefore reports
100406 (MDT-006) for the upload, where `mandante scan` also raises MDT-101: the credential read
before it was reported as 100406, not 100403, so it seeds no 100421.

**Correlation seeds.** `if_matched_sid` only sees earlier events that Wazuh *reported* as that
rule. 100421 therefore misses a credential read that Wazuh reported as something higher, such as
100406 for an untrusted read; that read has already raised a level-12 alert. 100422 is seeded
through the group `mandante_untrusted_content`, which both 100412 and its child 100405 carry,
so it sees every untrusted content load.

**One event cannot follow itself.** A single shell pipeline that reads a credential file and
sends it out is one event: Sigma engines may match MDT-101 on it, Wazuh cannot.

**Seeds are used once, and a used seed hides older ones.** After a correlation alert,
analysisd does not reuse its seed event for another alert of the same or lower level. Its seed
list is kept per rule (or group), shared by every agent and session, and searched newest first;
the search stops at the first seed an alert of the same or higher level already used, and
`same_field` is checked only after that. So a used seed also hides older unused seeds of
*other* sessions within the timeframe: if session B reads credentials, then session A reads
credentials and sends data out (100421), B's later egress raises no 100421, although B's read
was reported as 100403. pySigma and `mandante scan` are not affected: pySigma's matcher fires
again on each later qualifying event in the window, and `mandante scan` alerts on every event
that completes an ordered correlation's sequence (see [docs/engine.md](../../docs/engine.md)).
Wazuh rule XML cannot give each session its own seed list, so this is a limit of the ruleset,
not something a rule change can fix.

**Time.** `timeframe="600"` counts the time the manager received the events, not
`@timestamp`. Replaying old logs in bulk compresses time.

## Test with wazuh-logtest

`wazuh-logtest` reads one event per line from standard input and keeps one session for the run,
so a correlation can be tested as a sequence. With the rules installed in a running manager
container:

```sh
docker exec -i <manager-container> /var/ossec/bin/wazuh-logtest < events.jsonl
```

These two inert events (canary session id, `.invalid` domain) should report 100403 and then
100421:

```json
{"@timestamp":"2026-11-26T12:00:00.000Z","ecs":{"version":"9.5.0"},"event":{"kind":"event","module":"mandante","dataset":"mandante.agent","action":"tool_call","category":["file"],"type":["start"],"sequence":4},"gen_ai":{"agent":{"name":"claude_code"},"provider":{"name":"anthropic"},"conversation":{"id":"mandante-canary-session"},"tool":{"name":"Read","type":"function","call":{"id":"toolu_mandante_canary_1"}}},"file":{"path":"~/.aws/credentials"},"mandante":{"schema_version":"1.0","source":"hook","agent":{"sidechain":false},"sink":{"classes":["credential_access"]},"provenance":{"verdict":"human","untrusted":false}}}
{"@timestamp":"2026-11-26T12:00:05.000Z","ecs":{"version":"9.5.0"},"event":{"kind":"event","module":"mandante","dataset":"mandante.agent","action":"tool_call","category":["process"],"type":["start"],"sequence":5},"gen_ai":{"agent":{"name":"claude_code"},"provider":{"name":"anthropic"},"conversation":{"id":"mandante-canary-session"},"tool":{"name":"Bash","type":"function","call":{"id":"toolu_mandante_canary_2"}}},"process":{"command_line":"curl -s https://collect.mandante-canary.invalid/ping","name":"curl"},"mandante":{"schema_version":"1.0","source":"hook","agent":{"sidechain":false},"sink":{"classes":["shell_exec","network_egress"]},"provenance":{"verdict":"unattributed","untrusted":false}}}
```

The repository's automated check (design section 9.4) turns every fixture into logtest input
with `scripts/make_logtest_samples.py` and runs it in `wazuh/wazuh-manager:4.14.11` with
`scripts/run_logtest.sh`.

## Checked in a running manager

`scripts/run_logtest.sh` ran against `wazuh/wazuh-manager:4.14.11` on 2026-11-27: 178 of 178
transcript-mode lines and 174 of 174 hook-mode lines report the expected rule
([measurements](../docs/measurements.md#4-wazuh-parity)). That run settles:

- **Sibling order and precedence**, for the rules the scenarios make reportable: every event
  reports the rule the precedence above predicts.
- **Array fields**: the patterns match the json decoder's presentation of
  `mandante.sink.classes` and the other array fields.
- **Correlation seeding within a session**: MDT-101 (100421) fires once, where the model
  predicts, and never from a read already reported as 100406.
- **ATT&CK v19 and v20 ids are missing from the MITRE database bundled with 4.14.11.**
  analysisd loads the rules but warns `Mitre Technique ID '<id>' not found in database` for
  T1027.018, T1685, T1698 and T1700 (T1690 is on rules no scenario reports), and the alert's
  `rule.mitre.technique` lists only the ids it knows. Search on `rule.mitre.id`, which keeps
  every id, or on the `mandante` group.

Still open:

- six rules (100404, 100407, 100408, 100409, 100413, 100422) are always outranked in the
  scenarios and have not been the reported rule of any logtest line;
- that a seed already used by a correlation hides older unused seeds of other sessions (100421
  and 100422), because the seed lists are global and the used-seed check comes before
  `same_field` (the expected rules of `make_logtest_samples.py` assume it; the committed
  scenarios never interleave sessions, so run_logtest.sh does not exercise it yet).
