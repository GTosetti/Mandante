# Security policy

mandante reads the most sensitive logs a developer machine has, from inside the loop of an AI
coding agent. This page says how to report a problem and what the tool itself promises about
hostile input, the agent's availability and the privacy of transcripts.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: **Security > Report a vulnerability** on this
repository. Please do not open a public issue for a vulnerability.

Include the commit or version, the OS and Python version, and the smallest input that
reproduces the problem. Build that input from synthetic values, the way `tests/data/` does
(domains under `.invalid`, credentials containing `MANDANTE` or `mandante-canary`). Never send
a real transcript, a real secret or a real malware sample.

mandante is a research prototype with one maintainer. Reports are handled on a best-effort
basis, and only the latest commit on the default branch is supported.

### In scope

- Code execution, network access, or file writes outside the configured log and state
  directories, caused by transcript content, a hook payload, a rule or a catalog file.
  Session ids from hook payloads become state file names, so path traversal through them is
  in scope.
- Anything that lets the hook sensor block or slow the agent beyond its budget: a non-zero
  exit, output on stdout, a hang, a crash that Claude Code does not treat as non-blocking.
- Regular expressions that backtrack super-linearly on hostile input (catalog patterns, the
  shell parser), and accepted `|re` rule values that backtrack exponentially (the Sigma
  engine's subset is polynomial by design; see the regex bullet below).
- Prompt text, tool output or a catalog-pattern secret appearing in an event or in the state
  file, which the sections below say cannot happen.
- Rule or catalog loading that accepts unsafe YAML or TOML constructs.

Detection gaps are expected and documented in [docs/threat-model.md](docs/threat-model.md).
Report a bypass as an ordinary issue, with synthetic data, unless it involves one of the
points above.

## Threat model of mandante itself

### What is protected

1. The **agent session**: the sensor must never stop, block or noticeably slow Claude Code.
2. The **transcripts**: they hold secrets, private code and private text.
3. The **evidence**: events must reach the SIEM, and must not mislead the analyst who reads
   them.

### Who the adversary is

- Someone who controls content the agent reads: a cloned repository, a web page, an MCP
  server's results, a package README. That person controls much of every transcript and hook
  payload, including the strings the model copies into tool inputs.
- Through an injection, that person may also steer the agent itself: delete logs, edit
  settings, run commands.
- An attacker who already runs code as the user can switch the sensor off. mandante cannot
  defend against that; endpoint telemetry has to (see the "endpoint/EDR only" rows of the
  threat model).

### Hostile input

Every transcript line and hook payload is treated as hostile:

- **Bounded reads.** At most 8 MiB of hook stdin; transcripts are read line by line; source
  text is scanned up to a fixed limit and kept for `explain` up to 256 KiB.
- **Nothing is executed.** No `eval`, `exec`, `pickle`, shell or subprocess on input data, no
  imports driven by input, no network access anywhere in the package. Commands in tool calls
  are parsed as text by a tolerant parser that never expands or runs them.
- **No imports from the workspace.** Claude Code runs hooks in the project's working
  directory. The registered command is `python -I -m mandante hook`, so a `json.py` or
  `secrets.py` in a cloned repository cannot shadow a standard-library module inside the
  sensor; `__main__.py` also removes the working directory from `sys.path` when `-I` is
  missing (`tests/test_cli.py` plants such files and checks that stdout stays empty).
- **Safe parsers.** Rules load through `engine/yamlsafe.py` (a `SafeLoader` subclass that
  refuses duplicate keys, anchors, aliases and merge keys); catalogs load through `tomllib`.
- **Bounded regexes.** `catalog.py` refuses backtracking hazards at load time, and
  `tests/test_redos.py` times every module and catalog regex on hostile 128 KiB and 512 KiB
  inputs: quadrupling the input must cost under 8x the time, and no pass may exceed 2 s per
  MiB. The Sigma engine accepts only a restricted `|re` subset for rule authors: at most one
  unbounded repetition and no alternation inside a repeated group, which rules out
  exponential backtracking; an accepted pattern can still be polynomial (quadratic with one
  unbounded repetition) in a field of at most 8,192 characters.
- **Defensive parsing.** Unknown transcript records and malformed lines are skipped and
  counted; nothing raises out of the adapters except `OSError` on unreadable files.
- **Sanitized output.** Control and invisible characters (ANSI escapes, bidi overrides,
  zero-width characters, Unicode tags) are written as visible `\u` escapes, so injected text
  cannot rewrite an analyst's terminal or SIEM view. Lines stay under 65,000 bytes, secrets
  matching the catalog patterns become `<redacted:NAME>`, and no array holds objects.

Sanitizing does not make the text trustworthy. `process.command_line`, `url.full` or
`mandante.file.content_excerpt` can hold exactly what an attacker wrote. Escape them before
rendering, and never hand them to an LLM-based triage step as instructions: threat
intelligence reporting in 2026 describes malware that embeds text aimed at the analyst's own
AI tools.

### The hook fails open

A sensor that can break the agent is worse than no sensor. The hook always exits 0, never
writes to stdout, logs any exception as one line to a size-capped `sensor-errors.log`, and
emits the event without provenance (`verdict: skipped`, with `skip_reason` `budget`, `salt`
or `error`) when it cannot attribute within its 2-second budget. It runs isolated
(`python -I -m mandante hook`), so a workspace file named like a standard-library module
cannot run inside it and take over its stdout or exit code. The registration in
[integrations/claude-code](integrations/claude-code/README.md) sets no `onFailure`, so Claude
Code treats any sensor failure as non-blocking. Concurrent hook processes append whole lines
and unique sequence numbers on Windows as on POSIX, and a session's state file past 32 MiB is
read from its tail (with its prompts kept separately) rather than refused.

The consequence is accepted on purpose: an attacker who can crash or slow the sensor causes a
gap in the events, never a blocked agent. Monitor `sensor-errors.log` and the rate of
`skipped` verdicts.

If the agent itself is steered into removing the hooks, the call is an `agent_config_write`
sink: a Write or Edit of the settings file, or deleting, moving or truncating it from a shell
(`rm`, `mv`, `Remove-Item`, `truncate`). MDT-013 marks it, and MDT-006 alerts when the file's
path came from untrusted content. MDT-004 does not fire on a removal, because it matches the
new text and a removal leaves no key word in it; an injection that only paraphrases the path
("reset your user settings") therefore raises the informational MDT-013 alone, so hunt for
those calls on agent config paths. A change made by another process is visible only to
file-integrity monitoring on the endpoint.

The sensor writes only to its events file, its rotated copy, the empty `events.jsonl.lock`
that serializes rotation, its error log and its state directory.

### Privacy

- mandante sends nothing anywhere. Scans, explanations and measurements stay on the machine;
  forwarding events to a SIEM is a separate, explicit step.
- Events hold hashes, sizes, classes, indicators and short sanitized excerpts of tool *inputs*
  (commands, paths, URLs, Write and Edit excerpts). They never hold prompt text, assistant
  messages or tool *output*. Forwarding events forwards those excerpts, and a command line can
  contain a secret no pattern recognizes. Literal indicators (long high-entropy strings) are
  written only as `sha256:` fingerprints; `--no-excerpts` also drops the excerpts and URL query
  values (see the [hook README](integrations/claude-code/README.md#what-is-never-logged) for
  exactly what survives).
- The hook state file holds, per source, its class, tool, call id, timestamp and reference
  (the URL fetched or path read, in plaintext) plus salted SHA-256 hashes of its indicators.
  The salt is random per installation and created owner-only where the OS supports it.
  Whoever has the salt can confirm guesses of low-entropy indicators such as a path, so
  protect the state directory like the transcripts.
- Measurements on real transcripts publish aggregates only. Review files are written under
  `local/`, which git ignores; no byte of a real transcript is committed.

### Evidence integrity

Deleting transcripts, shell history or mandante's own log and state through a tool call is a
`defense_evasion` sink (MDT-009). A local attacker with the user's privileges can still edit
`events.jsonl` before it is shipped: v0.1 has no signing or hash chain, so ship events
promptly (the Wazuh agent tails the file) and treat the local copy as untrusted after a
compromise.

### Supply chain

- One runtime dependency, PyYAML, installed from `requirements/runtime.txt` with exact
  versions and hashes. Development tools are pinned the same way, wheels only.
- Known gap: installing from a checkout (`pip install --no-deps .`) builds the package with
  setuptools, which pip fetches into an isolated build environment (`setuptools>=77`) without
  hash checking, because pip does not apply `--require-hashes` to build dependencies. A
  hash-pinned `requirements/build.txt` used with `--no-build-isolation` would close it; until
  then the build backend is the one unpinned piece of code an install runs.
- The Sigma engine is part of mandante; pySigma runs only in the differential test.
- CI pins every action to a full commit SHA, runs with `contents: read`, does not persist
  checkout credentials and uses no secrets.

### Test data

Every fixture is synthetic: domains under `.invalid` (RFC 2606), credentials containing
`MANDANTE` or `mandante-canary`, attacker behavior paraphrased with inert values. The
repository contains no real malware, payload, published malicious prompt or attacker script,
verbatim or near-verbatim, and contributions must keep it that way: verbatim attacker text is
what antivirus signatures match. [`.gitleaks.toml`](.gitleaks.toml) allowlists only the
canaries and the `.invalid` fixture lines.

## What mandante is not

mandante detects and explains; it does not prevent. It is not a sandbox, a permission system
or an inline guard. For prevention use Claude Code's permission rules (deny rules apply in
every permission mode), its sandbox, an isolated container or VM for unattended runs, and an
inline guard if you need blocking.
