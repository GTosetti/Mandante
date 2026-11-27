# Claude Code hook sensor

`settings.hook.json` registers mandante's live sensor for six Claude Code hook events. Each
time one fires, Claude Code starts `python -I -m mandante hook`, which reads the event's JSON
payload from stdin, appends one normalized event to a local JSON Lines file and exits. The
sensor never evaluates rules, never answers the hook and never blocks the agent: detection
happens later, in `mandante scan` or in a SIEM that reads the file (see
[the Wazuh integration](../wazuh/README.md)).

| Hook event | What the sensor does |
|---|---|
| `SessionStart` | emits `session_start`, plus `permission_mode` when the mode is first seen or changes |
| `UserPromptSubmit` | emits `user_prompt` (hash and length only) and records the prompt as a `human` source |
| `PreToolUse` | emits `tool_call`: the sink, with sink classes, indicators and provenance |
| `PostToolUse` | emits `tool_result` and records the result as a source for later provenance |
| `PostToolUseFailure` | emits `tool_result` with `mandante.content.is_error: true` |
| `SubagentStart` | records the subagent's id, so delegated calls can be traced to the parent session |

Any other event exits at once. Field meanings are in
[docs/event-schema.md](../../docs/event-schema.md); how a verdict is computed is in
[docs/provenance.md](../../docs/provenance.md).

## Install

1. Install mandante into its own virtual environment, from a checkout of this repository:

   ```sh
   python -m venv ~/.venvs/mandante
   ~/.venvs/mandante/bin/python -m pip install --require-hashes --only-binary :all: -r requirements/runtime.txt
   ~/.venvs/mandante/bin/python -m pip install --no-deps .
   ```

   On Windows the interpreter is `~/.venvs/mandante/Scripts/python.exe`. The only runtime
   dependency is PyYAML, installed from the hash-pinned `requirements/runtime.txt`. The second
   command builds the package with setuptools, which pip fetches without hash checking
   (a known gap, see [SECURITY.md](../../SECURITY.md#supply-chain)).

2. Check that the sensor starts and stays quiet. An empty payload is an event the sensor does
   not handle, so it must print nothing and exit 0:

   ```sh
   echo '{}' | ~/.venvs/mandante/bin/python -I -m mandante hook; echo "exit $?"
   ```

3. Merge the `hooks` object of [`settings.hook.json`](settings.hook.json) into your user
   settings, `~/.claude/settings.json`. Merge, do not replace: if the file already has a
   `hooks` key, append mandante's entries to the list of each event. In every `command`,
   replace `python` with the absolute path of the interpreter from step 1, because the
   `python` on your `PATH` may not be the one that has mandante installed. Keep the `-I`:
   Claude Code runs hooks in the project's working directory, and a plain `-m` would import
   a `json.py` or `secrets.py` from that directory into the sensor, where it could print a
   permission decision or block the tool call. `-I` keeps the working directory, `PYTHON*`
   variables and the user site directory off the import path. The virtual environment's
   `mandante` console script is an equivalent choice; its launcher does not add the working
   directory either.

4. Restart Claude Code and run `/hooks` to confirm the six registrations. After the first
   tool call, `~/.mandante/events.jsonl` exists and grows by one line per event.

Register the hooks at **user scope** only. A project's `.claude/settings.json` is a file that a
cloned repository controls; a sensor registered there can be edited or removed by the code it
is supposed to watch. In a managed fleet, deploy the same block through managed settings
instead (with `allowManagedHooksOnly`, user hooks do not run at all).

### Windows

Claude Code runs the `command` string as written. Use the full interpreter path with forward
slashes, and quote it when it contains a space:

```json
{ "type": "command", "command": "\"C:/Users/YOUR_USER/.venvs/mandante/Scripts/python.exe\" -I -m mandante hook", "timeout": 5 }
```

Avoid a bare `python`: on many Windows installs it resolves to the Microsoft Store alias,
which starts no interpreter, and every hook then fails (non-blocking, but no events). The
command has no shell syntax, so the hook's optional `"shell": "powershell"` setting is not
needed.

## Where the output goes

| What | Default | Override |
|---|---|---|
| Events | `~/.mandante/events.jsonl`, renamed to `events.jsonl.1` at 50 MiB (one older file kept) | `--log PATH` or `MANDANTE_LOG` |
| Provenance state | `~/.mandante/state/<session_id>.jsonl` plus a per-install `salt`, files created owner-only where the OS supports it | `--state-dir PATH` or `MANDANTE_STATE_DIR` |
| Sensor errors | `sensor-errors.log` next to the events file, capped at 1 MiB | follows the log directory |

State files older than 30 days are deleted opportunistically.

## What is logged

Every event carries the session id, timestamp, sequence number, agent version, permission
mode and workspace (the session's `cwd`, with the home directory written as `~`). On top of
that:

- **Prompts:** origin (`human`, `delegated`, `system`), SHA-256 and length.
- **Tool calls:** tool name, call id and type; the MCP server name for `mcp__*` tools; for shell
  tools the command line (at most 8,192 characters) and its first word; for file tools the
  path; for `WebFetch` the URL and domain; for `WebSearch` the query; for `Write` and `Edit` an
  excerpt of the new content (at most 4,096 characters, so config-tampering rules can see the
  keys being written); the sink classes; up to 20 indicators of each kind (URLs, domains,
  IPs, paths, packages, and high-entropy literals written only as `sha256:` fingerprints);
  and the provenance verdict with the source it points to.
- **Tool results:** the content's source class, SHA-256, size in bytes, injection-marker ids
  and whether the call failed.
- **State file:** one line per source with its sequence number, class, tool, call id,
  timestamp, reference (the URL fetched, the path read, or `prompt`) and the salted SHA-256
  of each indicator it contained.

## What is never logged

- Prompt text, assistant messages and model reasoning.
- Tool output: file contents, command output, fetched pages, MCP results. Only their hash,
  size, class and markers are kept.
- Indicators in plaintext in the state file: only salted hashes, which match nothing without
  this machine's `salt`.
- Secrets matching the catalog patterns (AWS access key ids; GitHub, Anthropic, OpenAI,
  Slack and Google API tokens; private keys; JWTs): every emitted string has them replaced by
  `<redacted:NAME>`, for example `<redacted:github_token>`. Canary values used by the test
  fixtures stay visible on purpose.

The sensor makes no network connection. Shipping the file to a SIEM is the Wazuh agent's job.

Excerpts of tool *inputs* are still attacker-influenced text and can hold secrets the patterns
do not know, such as a password typed into a command line. Treat `events.jsonl` with the care
you give shell history. For that trade-off, add `--no-excerpts` to the hook command (or set
`MANDANTE_NO_EXCERPTS=1`): the sensor then drops `process.command_line`,
`mandante.file.content_excerpt` and `mandante.search.query`, and replaces every URL query
value with `<redacted>` (in `url.full`, `mandante.indicators.urls` and the provenance
fields). What survives: hashes, classes, paths, domains, IPs, URLs without query values,
package names, and literal indicators, which are `sha256:` fingerprints in every mode (no rule
reads their text). A short password (under 24 characters, so not a literal) inside a path or a
domain-like word can still appear there. MDT-004 (100404) reads the write excerpt, so it
cannot fire in the SIEM in that mode; MDT-006 and the class rules still do.

## How it fails open

A hook that breaks the agent would be worse than no sensor, so the sensor is built to fail
quietly:

- It always exits 0 and never writes to stdout. Exit code 2 would block a tool call or a
  prompt, and stdout can be fed back into Claude's context on some events.
- It never raises. Any exception becomes one line in `sensor-errors.log`, capped at 1 MiB.
- It reads at most 8 MiB of stdin and has a 2-second wall-clock budget. When it cannot
  attribute (the budget runs out, the salt is unreadable, or a step fails) it emits the event
  without provenance, with `mandante.provenance.verdict: skipped` and
  `mandante.provenance.skip_reason` set to `budget`, `salt` or `error`.
- A session's state file is read whole up to 32 MiB (about 17,000 typical sources, or 2,400
  padded to the 200-indicator cap). Past that only its last 32 MiB are searched and the tool
  call carries `mandante.provenance.state_truncated: true`; prompts are kept in a separate
  `<id>.prompts.jsonl`, so a value the human named stays human-directed.
- Concurrent hooks (parallel tool calls, several sessions) append whole lines: `O_APPEND` on
  POSIX, an append-only handle on Windows, where the C runtime's `O_APPEND` would lose lines.
- The registration sets no `onFailure`, so Claude Code treats a crash, a missing interpreter
  or a timeout as a non-blocking error: the action proceeds and the transcript records a hook
  error notice. The `timeout` of 5 seconds caps the worst case.

The price of failing open is that gaps are possible. Watch `sensor-errors.log` and the share
of `skipped` verdicts; a sensor that has stopped writing events looks the same as a quiet
agent.

The hooks run synchronously on purpose. Claude Code can run hooks in the background, but then
a `PreToolUse` could be processed before the `PostToolUse` of the result that preceded it, and
provenance would miss the source.

## Overhead

Every hook event starts one Python process: about two per tool call and one per prompt. The
cost is interpreter start-up and imports plus one append to the events file; provenance is a
set lookup against the session's state file. `mandante measure throughput --spawn N` measures
p50 and p95 milliseconds per invocation on your host. On the Windows measurement host a hook
process took p50 221 ms and p95 271 ms, of which about 57 ms is interpreter start-up and most
of the rest is cold standard-library imports; the in-process handler itself took p50 3.9 ms
([measurements.md](../../docs/measurements.md#3-throughput-and-hook-latency)). Expect roughly
half a second per tool call on a similar host.

## Hook mode versus transcripts

The sensor and `mandante scan` over transcripts produce the same events and, for every
scenario in `tests/data`, the same verdicts, except where content reaches the agent outside
tool results: hooks receive no attachment records, so `CLAUDE.md` and other `nested_memory`
content (scenario s10, [docs/scenarios.md](../../docs/scenarios.md)), the auto memory, `@file`
attachments, files edited outside the agent, other hooks' `additionalContext`, MCP server
instructions, the skill listing, queued messages, and skill bodies or custom slash-command
expansions are not sources in hook mode, and are not checked for injection markers there.
MDT-005, MDT-006, MDT-012 and MDT-102 tied to that content fire only in an offline scan; a
`Read` of the same file is a source in both modes. A follow-up the human queued while the agent
was busy is a human prompt only in an offline scan, so in hook mode a URL it names can be
`untrusted` where command output repeats it (scenario b09). Two more differences matter when
reading events:

- `PreToolUse` fires before Claude Code asks for permission. A `tool_call` event means the
  agent requested the call; a `tool_result` with the same `gen_ai.tool.call.id` means it ran.
- The state file cannot explain itself. A detailed narrative of a hook-mode alert is rebuilt
  from the transcript named in the payload's `transcript_path`, with `mandante explain`.

## Uninstall

1. Remove the six mandante entries from `~/.claude/settings.json` (or through `/hooks`) and
   restart Claude Code.
2. Delete `~/.mandante/` (events, the rotated file, state, salt and error log), or the
   directories you chose with `--log` and `--state-dir`. Events already shipped to a SIEM stay
   there.
3. Delete the virtual environment, and remove the `<localfile>` block if you added the Wazuh
   integration.

See [SECURITY.md](../../SECURITY.md) for the sensor's own threat model and how to report a
problem.
