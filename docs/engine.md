# The Sigma engine

`mandante.engine` evaluates Sigma rules over mandante's normalized events (design section 9.3).
It implements a deliberately small subset of Sigma, refuses everything else when a rule loads,
and is held to one property: **a rule that loads matches exactly the events that pySigma
2.1.2's reference matcher (`sigma.matching.SigmaMatcher`) matches.** A differential test checks
that property for every test rule and every packaged rule.

| Module | Role |
|---|---|
| `engine/yamlsafe.py` | YAML loader: no duplicate keys, aliases or merge keys; YAML 1.1 booleans and dates stay text |
| `engine/sigma.py` | Rule and correlation documents, metadata validation, `RuleSet`, `Engine` |
| `engine/detection.py` | A `detection:` block compiled into one predicate; modifiers; keywords |
| `engine/values.py` | Value matchers: exact text, wildcards, `\|re`, numbers, booleans, null, exists |
| `engine/condition.py` | Condition parser (`or` < `and` < `not` < `1 of`/`all of` < `( )`) |
| `engine/correlation.py` | `event_count`, `temporal`, `temporal_ordered` over base-rule matches |
| `engine/alerts.py` | Alert documents (design section 10, `schema/alert.schema.json`) |

## Why mandante does not depend on pySigma at runtime

- **Age and churn.** `sigma.matching` first shipped in pySigma 2.1.0 on 2026-11-09, 17 days
  before this engine was written, and matching-related advisories (a ReDoS among them) were
  fixed in 2.1.1 and 2.1.2 (pySigma 2.1.1 and 2.1.2 release notes and GitHub security
  advisories).
- **Weight.** pySigma 2.1.2 pulls in 14 packages (counted from its installed metadata):
  certifi, charset-normalizer, diskcache-community, google-re2, idna, jinja2, jq, markupsafe,
  packaging, pyparsing, pyyaml, requests, types-pyyaml and urllib3, including native
  extensions (google-re2 has no CPython 3.15 wheel yet). mandante's runtime budget is PyYAML
  alone.
- **Generated code.** pySigma compiles each rule into Python source and runs it with `exec`
  (`sigma/matching/compiler.py:79-83`). mandante treats rules as input like any other and never
  executes text derived from input (design section 12).
- **Purpose.** pySigma's matching guide says the matcher is not designed for high-throughput
  production workloads.

pySigma stays a pinned dev dependency: it is the reference the differential test compares
against, and `sigma check` validates the packaged rules.

## Supported subset

| Construct | Notes |
|---|---|
| Detection maps (AND), lists of maps (OR), value lists (OR) | |
| Keyword strings (list = OR) | searched in the event's canonical JSON (below) |
| `null`, `true`/`false`, integers, floats, strings | numbers compare with `==` on the raw value |
| Wildcards `*`, `?`; escapes `\*`, `\?`, `\\` | a backslash before anything else stays literal |
| `contains`, `startswith`, `endswith` | at most one per key |
| `all` | needs a list of two or more values |
| `cased` | after `windash` if both are used |
| `windash` | `-`, `/`, en dash, em dash, horizontal bar; at most three dashes per value |
| `re` with `i`, `m`, `s` | spec subset only; `re` first; see "Regular expressions" |
| `gt`, `gte`, `lt`, `lte` | numbers only |
| `exists` | `true`/`false`, alone |
| `neq` | negates the whole key (see behavior 9) |
| Conditions | `and`, `or`, `not`, parentheses, `1 of`/`all of` with `*` patterns or `them`, a list of conditions (OR) |
| Correlations | `event_count`, `temporal`, `temporal_ordered`; `rules` by name, `group-by`, `timespan` in `s`/`m`/`h`/`d`, `condition`, `generate` |
| Logsource | `product: ai_coding_agent`, optional `category` (`agent_tool_call`, `agent_content`, `agent_session`); a rule without a category applies to every event |

Every rule must also carry the mandante metadata the alerts need: a UUIDv4 `id`, a `name`
(lower-case letters, digits, underscores), `title`, `level` and a `mandante:` block with
`rule_id` (`MDT-nnn`), `wazuh_id`, `mitigation.{action,residual_gap,detect}` and optional
`attack` (`id`, `name`, `tactic_id`, `tactic`) and `atlas` (`id`, `name`) lists. Names, ids,
`rule_id` and `wazuh_id` must be unique across the loaded set.

## Refused at load time

Each refusal names the file, the document (`file.yml#3` in multi-document files) and the
construct. `RuleError.errors` lists every problem found, not just the first.

| Construct | Why |
|---|---|
| `base64`, `base64offset`, `wide`/`utf16*`, `cidr`, `expand`, `fieldref`, time-part modifiers, long flag aliases | outside the subset |
| Unknown or repeated modifiers; two position modifiers; two comparisons | ambiguous |
| Modifiers on keywords (`'\|contains': x`) | outside the subset |
| `re` not first, or combined with anything but `i`/`m`/`s`/`all`/`neq` | pySigma applies `re` to unmodified values only (`modifiers.py:458`) |
| `cased` before `windash` | pySigma drops case sensitivity in that order (behavior 14) |
| `exists` with other modifiers | pySigma accepts only an unmodified boolean (`modifiers.py:585`) |
| `all` on a single value; `null` inside a list; an empty list | spec; pySigma reads `[]` as null (`rule/detection.py:243`) |
| An escaped `*`/`?` in a value without a wildcard | pySigma compares the re-escaped text (behavior 11) |
| On array fields: anything but `contains` with plain text | pySigma compares `str(list)` (behavior 3) |
| Empty value with `contains`/`startswith`/`endswith`; empty keyword | matches every event, almost certainly a mistake |
| Keywords with `"`, `\` or control characters | JSON escapes them in the searched text, so they never match |
| A wildcard keyword ending in a literal `$` | pySigma's anchor stripping corrupts it (behavior 13) |
| Numeric keywords | pySigma compiles them to `False` (`compiler.py:244`) |
| Line breaks in wildcard values; NUL anywhere; U+0130/U+0131 in case-insensitive values | see "Wildcards" and "Case folding" |
| Plain `yes`/`no`/`on`/`off` and unquoted dates in a rule (outside `date`/`modified`) | pySigma's YAML 1.1 loader reads them as booleans and dates (behavior 17) |
| Duplicate keys, anchors, aliases, merge keys | YAML surprises; aliases enable expansion bombs |
| `any of`, upper-case operators, the pipe syntax | not in the spec; pySigma rejects the last two too |
| Unused detections; detection names that are condition keywords | almost certainly mistakes |
| Collection actions (`action: global`), `taxonomy` other than `sigma`, unknown top-level keys | outside the subset; catches typos |
| `value_count`, `value_sum`, `value_avg`, `value_percentile`, `aliases`, chained correlations, references by id | outside the subset; pySigma routes matches by name only (behavior 19) |
| A `temporal`/`temporal_ordered` condition other than `gte: <number of rules>` | pySigma ignores the count and requires every rule (behavior 19) |
| `timespan` in `w`, `M` or `y`; a missing `group-by` | spec allows only `s`, `m`, `h`, `d`; mandante always groups |

## pySigma 2.1.2 behaviors, and what mandante does about each

Line numbers refer to the installed pySigma 2.1.2 sources (`sigma/...`). "Agrees" means
mandante implements the same behavior, so the engines cannot disagree on it.

1. **Flat fields, missing reads as `''`.** Rules read `data.get(field)` on a flat dict, and
   string matches compare against `str(data.get(field, ''))` (`matching/compiler.py:186-198`),
   so `Field: ''` also matches a missing field. *Agrees*: mandante flattens with
   `model.flatten` and reads values the same way (`values.as_text`).
2. **Null text.** A field present with value null reads as the text `None` for string
   matches (same lines): `Field: 'none'` matches it. *Agrees.*
3. **Arrays are `str(list)`.** `mandante.sink.classes: download_exec` compares
   `"['shell_exec', 'download_exec']"` with `download_exec` and never matches; `endswith`
   fails on the closing `']`; `contains` matches across element boundaries. *Agrees* on every
   field; on the twelve fields the event schema defines as arrays (`detection.ARRAY_FIELDS`,
   tested against `schema/event.schema.json`) only `contains` with text free of
   `' " [ ] , \` and wildcards is accepted, which makes "contains" mean "an element contains
   it" in both engines.
4. **Numbers use `==`** (`compiler.py:164`): `Field: 42` does not match `"42"`, but does
   match `true` (Python's `True == 1`); a quoted `'42'` matches the integer through `str()`.
   *Agrees.*
5. **Booleans use identity** (`compiler.py:109`): `true` matches only JSON `true`. *Agrees.*
6. **Null** is "missing or null" (`compiler.py:105`). *Agrees.*
7. **`exists`** tests key presence, null included (`compiler.py:113`). *Agrees.*
8. **Comparisons read a missing field as 0** (`compiler.py:139`), so `|lt: 10` matches an
   event without the field. A string, list or null value raises `TypeError` inside pySigma.
   *Agrees* on numbers and missing fields; mandante answers "no match" where pySigma raises.
   This is the one divergence the differential test tolerates, and only as that exact
   `TypeError` on a rule using `gt`/`lt`.
9. **`neq` negates the whole key.** pySigma maps `neq` to `SigmaNegateModifier`
   (`modifiers.py:668`), which wraps the key's condition in NOT (`modifiers.py:525`,
   `rule/detection.py:273`): `Field|neq: [a, b]` means "neither a nor b", and a missing field
   matches. It is not the numeric `!=` of the spec's numeric list. *Agrees.*
10. **Two notions of case.** Plain values compare with `str.lower()` on both sides
    (`compiler.py:190-191`); values with wildcards (including every `contains`,
    `startswith`, `endswith`) go through RE2 with case-insensitive matching
    (`compiler.py:194-198`; the default policy is RE2, `policy/__init__.py:25`,
    `policy/profiles.py:6`). They differ: `file.path: '~/ΣΑΣ.txt'` does not match
    `~/σας.txt`, because `str.lower()` turns that Σ into σ rather than the final ς, while
    `file.path|contains: 'ΣΑΣ'` does, because RE2 folds Σ, σ and ς together. *Agrees*:
    mandante uses `str.lower()` for plain values and RE2-equivalent folding for the rest;
    `tests/data/engine_rules/engine_strings.yml` covers both.
11. **Escaped wildcards in plain values.** A value without wildcards is compared as
    `str(SigmaString)` (`compiler.py:186`), which re-escapes literal `*` and `?`
    (`types.py:426`): `Field: 'a\*b'` matches the text `a\*b`, backslash included, not `a*b`.
    With a wildcard present the value goes through the regex path and the escape works.
    *Refused* where it would differ.
12. **Wildcards and line breaks.** `*` becomes `.*` and `?` becomes `.` without DOTALL
    (`compiler.py:207-209`), anchored at whichever end has no `*` (`compiler.py:213-215`), and
    RE2's `$` is the end of the text. So wildcards never cross a line break and `endswith`
    fails on a value with a trailing newline. *Agrees*: `values.Glob` implements these rules
    directly, finding each `*`-separated piece leftmost on one line, in linear time and
    without backtracking, rather than compiling `.*` regexes for Python's backtracking engine.
13. **Keywords.** Plain keywords are lower-cased substrings of the raw text
    (`compiler.py:222-223`); wildcard keywords have their anchors removed with
    `lstrip("^").rstrip("$")` (`compiler.py:227`), which also strips an escaped `\$` and
    leaves an invalid pattern. Without an explicit raw text, pySigma searches
    `json.dumps(data)` (`matching/event.py:36`), where non-ASCII becomes `\uXXXX`. *Agrees*,
    with one definition made explicit: mandante searches the canonical JSON of the flattened
    event (`detection.keyword_text`: sorted keys, compact separators, non-ASCII kept), and the
    differential test hands pySigma that same text as `raw`.
14. **`windash`.** Dashes and slashes matching `\B[-/]\b` in literal text become five
    alternatives (`modifiers.py:430`), at most three per value (`modifiers.py:421`). The
    expansion builds plain `SigmaString`s (`types.py:559`), so `cased|windash` silently loses
    case sensitivity while `windash|cased` keeps it. *Agrees*, with `cased|windash` refused.
15. **Modifier order.** `re` and `exists` must come first (`modifiers.py:458, 585`).
    *Agrees* (mandante requires `exists` to be alone).
16. **Conditions.** Operators are lower-case keywords (`conditions.py:334`); `1`, `any` and
    `all` are quantifiers (`conditions.py:323`); `them` and patterns without a leading `_` skip
    `_`-prefixed detections (`conditions.py:255, 271`); the pipe syntax is rejected
    (`conditions.py:371`). Only pyparsing's default whitespace (space, tab, CR, LF) separates
    tokens; a non-breaking or other Unicode space, or `\v`, `\f`, `\x1c`, fails the load in
    both engines (`test_a_condition_loads_in_mandante_exactly_when_it_loads_in_pysigma`).
    *Agrees*, except that `any of` is refused (not in the spec).
17. **YAML.** `SigmaCollection.from_yaml` uses `yaml.safe_load_all` (`collection.py:282`):
    YAML 1.1, where a plain `yes` is a boolean, `2026-11-26` is a date and duplicate keys keep
    the last value (duplicates are refused only by `SigmaRule.from_yaml`, `rule/base.py:23-31,
    536`). *Refused*: `yamlsafe` rejects duplicates, keeps YAML 1.1 booleans and dates as text
    (`Yaml11Scalar`), and rule loading refuses them outside `date`/`modified`.
18. **Regular expressions** run on RE2 with flags as an inline prefix
    (`policy/regex_engine.py:76`). Python's `re` differs from RE2 on `$` before a final
    newline, `{,n}` (a repetition in Python, literal text in RE2), `\d`/`\w`/`\s`/`\b`
    (Unicode in Python, ASCII in RE2), possessive quantifiers, lookaround, backreferences and
    the case folding of U+0130/U+0131. *Agrees* after translation: see below.
19. **Correlations.** Matches route to correlations by the base rule's `name`
    (`matching/matcher.py:75, 94`), and only base matches route, so correlations do not chain
    (`matcher.py:98`). Each group keeps a deque appended in arrival order and evicted from the
    left while an entry is older than the window (`<`, so the boundary stays;
    `matching/state.py:22, 35`), which assumes time-ordered input. `event_count` counts the
    window's matches (`correlation_matcher.py:158`); `temporal` ignores its condition and
    requires every rule (`correlation_matcher.py:275`; the default condition is `gte` the
    number of rules, `correlations.py:730-733`); `temporal_ordered` walks the window in time
    order for the listed sequence (`correlation_matcher.py:316`). Every incoming match
    re-evaluates its group, so a correlation fires again on each later match while its
    condition holds, including, for `temporal_ordered`, a later match of its *first* rule.
    mandante matches the same way but raises a `temporal_ordered` alert only on a match of
    the correlation's last rule, so `matched_event` is always the step that completes the
    sequence (a second credential read after an egress is not "credentials then egress");
    the differential test compares every firing (`Engine.run(..., pysigma_refires=True)`). Group keys come from `data.get` (`correlation_matcher.py:70`) and a list
    value crashes the state dict with `TypeError: unhashable type`. Timespans accept `w`, `M`
    and `y` (`correlations.py:372`); the condition takes exactly one operator
    (`correlations.py:123`); `generate` is read inside `correlation:` (`correlations.py:625`)
    although the v2.1 JSON schema puts it at the top level. *Agrees*, with these choices:
    input is sorted by timestamp (ties in arrival order) before evaluation, a list group value
    groups by its JSON text, timespans are limited to the spec's units, and `generate` is
    accepted in either place but not both.
20. **Dispatch order.** pySigma keeps one rule list per logsource, in first-seen order
    (`matcher.py:65, 116`), after `SigmaCollection._referenced_first` has moved the rules a
    correlation uses up to just before it (`collection.py:116-119`). The order decides which
    of two matches of the same event arrives first, which matters to `temporal_ordered`.
    *Agrees*: `RuleSet` orders base rules the same way (`tests/data/engine_rules/engine_order.yml`
    fails without it).
21. **Lone surrogates.** A string with an unpaired surrogate (JSON allows `"\ud800"`) cannot
    be encoded for RE2, so pySigma raises `UnicodeEncodeError` on every wildcard or regex
    match against it. mandante's matchers handle such strings; fixtures and the conformance
    events contain none.

## Case folding, measured

RE2 matches case-insensitively by Unicode simple case folding; Python's `re.IGNORECASE`
uses its own tables. A probe built every case orbit from `str.lower/upper/casefold/title`,
`_sre.unicode_tolower` and `re._casefix._EXTRA_CASES`, then compared both engines on all 5,876
ordered pairs of single characters inside those orbits. They differ on exactly 10 pairs, all
within {`I`, `i`, U+0130 `İ`, U+0131 `ı`}: Python treats the four as one letter, RE2 keeps
`İ` and `ı` apart from `i`/`I`. (For contrast, `str.lower()` equality, pySigma's plain-value
path, differs from RE2 on 94 of those pairs; behavior 10.)

mandante closes the gap without RE2: rule text compared case-insensitively may not contain
U+0130/U+0131 (use `|cased`), and before a case-insensitive regex runs, the event text has
those two characters replaced by NUL, which no rule text may contain. A replaced character is
then matched only by `.`, `?`, `*` gaps and negated classes, exactly the constructs that match
it in RE2. `test_glob_agrees_with_re2_on_random_cases` (4,000 cases) and
`test_regex_agrees_with_re2_on_random_texts` (7,200 cases) check this against RE2 itself,
including both characters and NUL in the texts.

## Regular expressions

`|re` accepts the spec's subset (`. ^ $ * + ? {n,m} [..] [^..] | ()`) plus `(?:`, lazy
quantifiers, escaped ASCII punctuation, `\n`, `\r`, `\t` and `\xHH` (not `\x00`).
`values.translate_regex` rewrites `$` to `\Z` unless `m` is set, refuses everything else
(`\d`, lookaround, inline flags, `{,n}`, possessive quantifiers, POSIX classes, class set
operations, repetition counts above 1,000), and applies the Turkish-I rules above when `i` is
set. The result then passes the catalog's backtracking guard (`catalog.compile_guarded`: no
group repeated more than once that contains a variable-length repetition, no backreferences
or lookaround), at most one repetition may be unbounded, and no group that contains `|`
(directly or in a nested group) may be repeated more than once: `(a|a)+x` or
`(?:%[0-9a-f]{2}|[a-z%._-])+` backtrack exponentially in Python's `re` (about 40 hostile
characters take hours), so they are refused with a pointer to a character class or to
separate `|re` values. Python's `re` still backtracks, so an accepted pattern can take time
polynomial in the field length: quadratic with one unbounded repetition, of higher degree with
several large bounded ones (command lines are capped at 8,192 characters).
`test_accepted_regexes_stay_polynomial_on_hostile_input` times accepted shapes on hostile
fields. Wildcards and `contains` are linear; prefer them, and use `|re` only when they
cannot express the rule.

## Correlations in mandante

`Engine.run` emits base-rule alerts as events arrive, buffers the matches of rules that
correlations reference, and evaluates every correlation once the input ends, in timestamp
order with ties in arrival order. That makes the result independent of input order
(transcript adapters yield the main timeline before its subagents), at the cost of holding
those matches in memory and emitting correlation alerts last. Per-match work is O(number of
referenced rules): counts and ordered-run starts are kept incrementally rather than by
re-walking the window. Events without a valid `@timestamp` still produce base alerts (stamped
`1970-01-01T00:00:00.000Z`) but never feed a correlation.

`generate` follows the spec: when every correlation that references a rule leaves it false
(the default), that rule's own alerts are suppressed and only the correlation alerts. A
correlation that should keep its building blocks alerting, as MDT-101 and MDT-102 do, sets
`generate: true`. `min_level` filters what `run` yields, never what correlations see, so an
informational helper rule still feeds a high-level correlation.

A correlation alert copies the triggering match's key fields into `mandante.matched_event`
and lists its window in `mandante.correlation.events`, a JSON array serialized as a string
(Wazuh cannot decode arrays of objects). Each entry has the base rule's `rule` name,
`@timestamp`, and when present `event.action`, `event.sequence`, `gen_ai.tool.name` and
`gen_ai.tool.call.id`. A window longer than 20 matches keeps its first and last 10, with
`{"omitted": n}` between them.

## Alerts

`alerts.rule_alert` and `alerts.correlation_alert` build the document of design section 10:
`rule.{id,name,uuid,ruleset,version,level}` (`version` is the rule's `modified` date, else
its `date`), `threat` from `mandante.attack` (technique and tactic ids de-duplicated in
order), `mandante.atlas` from `mandante.atlas`, the three mitigation fields, and
`mandante.matched_event`: the event's key fields (`alerts.KEY_FIELDS`), never content,
excerpts, indicator lists or the provenance chain. Tests validate alerts against
`schema/alert.schema.json`.

## Differential testing

`tests/test_conformance_pysigma.py` (pySigma is a pinned dev dependency; the test fails, never
skips, without it):

- **Rules.** `tests/data/engine_rules/*.yml` (41 base rules and 7 correlations written to
  exercise each supported construct, each one required to both match and miss somewhere, and
  each correlation required to fire) and `src/mandante/rules/*.yml` (every packaged rule).
  mandante loads them with `RuleSet.load`; pySigma loads the same files with
  `SigmaCollection.from_yaml` and `merge`, so YAML parsing is compared too.
- **Events.** The 67 hand-built events of `tests/data/engine_events.jsonl`, each in six
  variants: as written, case-swapped, with a trailing newline, with a leading newline,
  retyped (numbers as text, digit strings as numbers, lists as text, text as one-element
  lists) and thinned (every other field removed): 402 events. Events produced from the
  committed transcript fixtures (`tests/data/transcripts`) and hook fixtures
  (`tests/data/hooks`) are compared by `test_fixture_events_agree_with_pysigma`.
- **Base rules** are compared rule by rule and event by event, each rule in its own
  `SigmaMatcher`, so one rule's `TypeError` (behavior 8) cannot hide another's result.
- **Correlations** are compared as multisets of (correlation, triggering event): pySigma is
  fed the events in timestamp order, mandante in file order. Events on which pySigma fails
  (behavior 8's `TypeError`, a list in a group-by field) are left out for both engines.
- **Engine-level checks** compare `values.Glob` and `values.Regex` with RE2 directly on
  randomized inputs (`tests/test_engine_values.py`).

At the time of writing the test compares 402 events against 41 test rules and 13 packaged
rules with no difference, and 152 (test) plus 77 (packaged) correlation firings, also without
a difference. Disabling the dispatch-order mirroring (behavior 20) makes it fail on exactly
the case `engine_order.yml` was written for.

## Performance

Measured on the author's laptop (Windows 11, CPython 3.12.10), with the 15 packaged rules
(13 base rules and 2 correlations), nested events as the adapters produce them, flattening
included, best of three runs over 100,000 events:

| Workload | `Engine.match` | `Engine.run` |
|---|---|---|
| Benign mix (shell, file read, workspace content, prompts) | 42,900 events/s | 32,600 events/s |
| `engine_events.jsonl` repeated (0.8 alerts per event, every event in a correlation window) | 45,700 events/s | 22,800 events/s |

Rules compile once at load time; matching an event flattens it, looks up its category's
rules and evaluates prebuilt matcher objects, with no parsing. The common
`contains`/`startswith`/`endswith` case costs one `str` method call on ASCII text. CI does not
assert these numbers, which depend on the host; the throughput measurement of design section
9.4 reports them per host.
