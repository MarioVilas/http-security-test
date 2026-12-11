# SARIF Output Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Promote `sarif` out of `writers.RESERVED` into a working third output format for `hst scan`, a pure projection of the run document onto SARIF 2.1.0.

**Architecture:** A new leaf `cli/sarif.py` exports `log(document, blobs=True) -> dict`, mirroring `text.render(document, ...) -> str`; `writers.py` serialises it. Two enabling changes come first: `--raw` stops gating capture in `live.py` and becomes a writer-side filter, and `source.method` joins the run envelope. No analyser module changes; the library gains one constant in `cli/meta.py` only.

**Tech Stack:** Python 3.9+, standard library only. No new dependencies, runtime or test.

**Spec:** `docs/designs/2026-09-10-sarif-output.md` — read it first. Every decision below argues from it, and several were made against the SARIF specification text rather than from intuition.

## Global Constraints

- **`requires-python = ">=3.9"`.** No `match`, no `X | Y` annotations, no `dict | dict`.
- **Standard library only.** No runtime dependency and no test dependency. The spec rejected schema validation for exactly this reason; assertions are structural.
- **Every source file carries the GPL-3.0-or-later notice.** Copy the 17-line header verbatim from `http_security_test/cli/text.py`.
- **`ruff check` must stay clean. Do NOT run `ruff format`** — the human runs it.
- **DO NOT RUN ANY GIT COMMAND THAT WRITES STATE.** This overrides the writing-plans skill's default task template, which ends each task with `git add` + `git commit`. In this repository the human owns the git workflow entirely: no `add`, `commit`, `stash`, `push`, and no `checkout -- <path>`, `restore`, `reset --hard`, `clean`. Each task below ends with a verification step and a handoff, never a commit. To restore a file you broke on purpose during mutation testing, copy it back from a scratch directory outside the repo — never from git.
- **Assume other agents are editing this tree.** Prefer `Edit` over `Write`; never `sed -i`, `>`, `cp` or `mv` onto a file you did not create in this session.
- **Output order is deterministic.** Never iterate a set into output. Build a set if you like, return `sorted()` — `_references()` and `taxonomy()` are the pattern.
- **Naming rule:** a module and an exported callable must not share a name. The module is `sarif.py` and the function is `log()` — never `sarif.sarif()`.
- **Layering:** `cli/` may import core (`from .. import X`); nothing outside `cli/` may import `cli`. `tests/test_cli_structure.py` pins it.
- **Markdown gets `mdformat --number`**, and only on files you created.

______________________________________________________________________

### Task 1: `--raw` stops deciding what the run records

`cli/live.py` builds the raw heads only `if options.raw`, which lets an output flag decide what the *document knows* rather than what a file contains. The flag's own help text already says "**include** the base64 raw blobs". After this task capture is unconditional and the writers filter, which is what makes the SARIF header projection available without `--raw`.

Three facts make it safe, all verified during design: nothing in the analysis path reads `Response.raw` (the `.raw` hits elsewhere are *requests'* unrelated attribute in `adaptors.py` and a cookie's own raw string in `cookies.py`); `text.py` renders no blobs at all; and `live.py` already carries a comment asserting the same principle one layer in — re-parsing the blob "would let `--raw` change the analysis".

**Files:**

- Modify: `http_security_test/cli/run.py` (add `without_blobs()`)
- Modify: `http_security_test/cli/writers.py` (`write()` gains `blobs`)
- Modify: `http_security_test/cli/live.py:233-234` (drop the two conditionals)
- Modify: `http_security_test/cli/commands.py` (two `writers.write()` call sites)
- Test: `tests/test_cli_writers.py`, `tests/test_cli_live.py`

**Interfaces:**

- Consumes: nothing from earlier tasks.

- Produces: `run.without_blobs(document) -> dict` (a deep copy with `raw`/`fidelity` removed and an emptied `request` block deleted); `writers.write(name, document, stream, blobs=True) -> None`; every `_WRITERS` entry now has the signature `(document, stream, blobs)`.

- [ ] **Step 1: Write the failing writer tests**

Add to `tests/test_cli_writers.py`, after `test_json_writer_emits_the_document_unchanged`:

```python
BLOB = "SFRUUC8xLjEgMjAwIE9L"  # base64 of "HTTP/1.1 200 OK"


def _document_with_blobs():
    return {
        "schema": 1,
        "results": [
            {
                "outcome": "ok",
                "target": "example.com",
                "source": {"kind": "live", "url": "https://example.com/", "hops": []},
                "report": {
                    "response": {
                        "findings": [],
                        "inventory": {},
                        "references": {"headers": [], "taxonomy": []},
                        "raw": BLOB,
                        "fidelity": "reconstructed",
                    },
                    "request": {"raw": BLOB, "fidelity": "reconstructed"},
                },
            }
        ],
    }


def test_json_writer_withholds_blobs_unless_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_blobs(), stream, blobs=False)
    report = json.loads(stream.getvalue())["results"][0]["report"]
    assert "raw" not in report["response"]
    assert "fidelity" not in report["response"]
    # Absent beats empty on the way out too: a request block whose only
    # content was the blob goes away rather than becoming {}, which is what
    # keeps a no---raw file byte-identical to what capture-time gating gave.
    assert "request" not in report


def test_json_writer_keeps_blobs_when_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_blobs(), stream, blobs=True)
    report = json.loads(stream.getvalue())["results"][0]["report"]
    assert report["response"]["raw"] == BLOB
    assert report["request"]["raw"] == BLOB


def test_withholding_blobs_does_not_mutate_the_document():
    # -oA renders ONE document N times. A writer that stripped in place would
    # silently empty the blobs for every writer after it.
    document = _document_with_blobs()
    writers.write("json", document, io.StringIO(), blobs=False)
    assert document["results"][0]["report"]["response"]["raw"] == BLOB


def test_no_writer_leaks_a_blob_when_blobs_are_withheld():
    # Every registered format, so a writer added later cannot forget. ndjson
    # inherits this guard the day it leaves RESERVED.
    document = _document_with_blobs()
    for name in writers.FORMATS:
        stream = io.StringIO()
        writers.write(name, document, stream, blobs=False)
        assert BLOB not in stream.getvalue(), name
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_cli_writers.py -k blob -v`
Expected: FAIL — `TypeError: write() got an unexpected keyword argument 'blobs'`.

- [ ] **Step 3: Add `without_blobs()` to `cli/run.py`**

Add `import copy` beside the existing `import datetime`, and append this function:

```python
def without_blobs(document):
    """The document with every raw blob and fidelity claim removed.

    `--raw` names an output concern -- its help says "include the base64 raw
    blobs" -- so the stripping belongs here, at write time, rather than in
    live.py at capture time. A writer that needs the bytes to derive something
    it does not itself emit (the SARIF header projection) can still read them.

    A deep copy, because `-oA` renders one document several times and a writer
    that stripped in place would empty the blobs for every writer after it.

    Absent beats empty: a `request` block whose only content was the blob is
    deleted rather than left as `{}`, which is what keeps a file written
    without `--raw` byte-identical to what capture-time gating produced.
    """
    stripped = copy.deepcopy(document)
    for result in stripped.get("results", []):
        report = result.get("report")
        if not report:
            continue
        for message in ("response", "request"):
            block = report.get(message)
            if block is None:
                continue
            block.pop("raw", None)
            block.pop("fidelity", None)
            if not block:
                del report[message]
    return stripped
```

- [ ] **Step 4: Give the writers the `blobs` policy**

In `http_security_test/cli/writers.py`, add `run` to the existing relative import (`from . import text` becomes `from . import run, text`) and replace the three writer functions and `write()`:

```python
def _write_json(document, stream, blobs):
    if not blobs:
        document = run.without_blobs(document)
    json.dump(document, stream, indent=2)
    stream.write("\n")


def _write_text(document, stream, blobs):
    # `blobs` is accepted and ignored: the text report renders no raw bytes in
    # any mode, so there is nothing for the policy to withhold. Uniform
    # signatures are what let write() dispatch without special-casing.
    del blobs
    # A file is evidence, so it is the complete rendering: no colour, no
    # --min-level floor, inventories and codes included. Terminal flags shape
    # the terminal only.
    stream.write(text.render(document, color=False, quiet=False, codes=True))


_WRITERS = {"json": _write_json, "text": _write_text}


def write(name, document, stream, blobs=True):
    """Render the document to an open stream in the named format.

    `blobs=False` withholds the base64 raw heads -- what `--raw` controls. It
    is a property of the file being written, not of the run: the document
    always carries them.
    """
    _WRITERS[name](document, stream, blobs)
```

Note `import os` and `import json` already exist at the top of the file; no import changes beyond adding `run`.

- [ ] **Step 5: Run the writer tests**

Run: `python -m pytest tests/test_cli_writers.py -v`
Expected: PASS, all of them, including the pre-existing ones.

- [ ] **Step 6: Write the failing capture test**

In `tests/test_cli_live.py`, replace `test_raw_blobs_are_absent_unless_asked_for` (currently at line 176) entirely with:

```python
def test_raw_blobs_are_always_captured_and_the_writer_withholds_them():
    # --raw names an output concern ("include the base64 raw blobs"), so it
    # cannot also decide what the run records. The SARIF header projection is
    # derived from a head that a file written without --raw never contains.
    opener = FakeOpener(FakeResponse("https://example.com/"))
    _facts, item = live.fetch("https://example.com/", OPTIONS, opener=opener)[0]
    assert item.response.raw.startswith("HTTP/1.1 200 OK")
    assert item.request.raw.startswith("GET / HTTP/1.1")
    # Reconstructed, never "capture": urllib does not expose wire bytes, so
    # raw_head()/raw_request() rebuild an approximation. That was already true
    # under --raw and is unchanged by capturing unconditionally.
    assert item.response.fidelity == "reconstructed"
    assert item.request.fidelity == "reconstructed"
```

- [ ] **Step 7: Run it to verify it fails**

Run: `python -m pytest tests/test_cli_live.py -k always_captured -v`
Expected: FAIL — `AttributeError: 'NoneType' object has no attribute 'startswith'`.

- [ ] **Step 8: Make capture unconditional**

In `http_security_test/cli/live.py`, replace the comment block and the two assignments at lines 226-234. The old comment ends "...and only present at all when `--raw` asked for the bytes to be kept" — that clause is now false:

```python
    # live.py never captures wire bytes: urllib does not expose them, and
    # raw_head()/raw_request() rebuild an approximation from what was parsed
    # (see their own docstrings). The rebuild demonstrably differs from what
    # crossed the wire -- the real request carries `Accept-Encoding: identity`
    # (http.client.HTTPConnection.putrequest) and `Connection: close`
    # (urllib.request.AbstractHTTPHandler.do_open), and raw_request() emits
    # neither. So the label is "reconstructed", never "capture".
    #
    # Built unconditionally. `--raw` decides whether a WRITER emits these, not
    # whether the run records them: see writers.write()'s `blobs` argument.
    # A flag named for an output cannot be allowed to decide what the document
    # knows, or a writer can no longer derive anything from bytes it does not
    # itself emit -- which is exactly what the SARIF header projection does.
    raw_response_text = raw_head(response)
    raw_request_text = raw_request(url, options)
```

- [ ] **Step 9: Pass the policy through from the CLI**

In `http_security_test/cli/commands.py`, in `do_scan()`, both `writers.write(...)` call sites gain the flag:

```python
    for name, path in outputs:
        if path == "-":
            writers.write(name, document, sys.stdout, blobs=args.raw)
        else:
            try:
                with open(path, "w", encoding="utf-8") as stream:
                    writers.write(name, document, stream, blobs=args.raw)
            except OSError as error:
                print("error: could not write %s: %s" % (path, error), file=sys.stderr)
                write_failed = True
```

- [ ] **Step 10: Run the whole suite**

Run: `python -m pytest tests/ -q`
Expected: PASS, except for one test that also encodes capture-time gating and must be updated here — **corrected during execution, the original plan named the wrong neighbours**. `test_raw_does_not_change_what_the_request_object_says_was_sent` asserts `plain.request.raw is None`; its thesis (`--raw` must not change what the Request says was sent) survives and gets *stronger*, because the two arms are now identical in every respect. Replace its last four assertions with:

```python
    # --raw now adds nothing here at all: capture is unconditional and the
    # flag only decides whether a WRITER emits the bytes, so the two fetches
    # are identical in every respect. That is this test's own thesis in its
    # strongest form -- an output flag that changes no part of the fetch.
    # Never a capture claim either, per raw_request()'s docstring.
    assert plain.request.raw == captured.request.raw
    assert plain.request.fidelity == captured.request.fidelity == "reconstructed"
    assert plain.request.raw.startswith("GET / HTTP/1.1")
```

Two others genuinely do survive unchanged: `test_raw_does_not_change_what_the_analyser_reads` (both arms now capture; it compares what `analyze()` sees, which is unaffected) and `test_raw_blobs_round_trip_through_the_library_parser`.

- [ ] **Step 11: Mutation-check the leak guard**

The guard is worthless if it passes both ways. Back the file up outside the repo first — never use git to restore it:

```bash
mkdir -p /tmp/claude-scratch && cp http_security_test/cli/writers.py /tmp/claude-scratch/
```

Now break it: in `_write_json`, change `if not blobs:` to `if False:`. Run `python -m pytest tests/test_cli_writers.py -k leak -v` and confirm it **FAILS**. Restore:

```bash
cp /tmp/claude-scratch/writers.py http_security_test/cli/writers.py
```

Re-run `python -m pytest tests/test_cli_writers.py -q` and confirm PASS.

- [ ] **Step 12: Verify and hand off**

Run: `python -m pytest tests/ -q && ruff check`
Expected: all tests pass, ruff clean.

**Do not commit.** Report what changed and stop for review.

______________________________________________________________________

### Task 2: `source.method` joins the run envelope

SARIF's `webRequest.method` has nothing to read today: `live.py` puts `options.method` on the `Request`, but `report()` emits only `raw`/`fidelity` for the request side and `outcome.Run` carries no method. A consumer can currently learn GET-vs-HEAD only by base64-decoding a blob and parsing its start line, and only if `--raw` was given.

Additive, so `SCHEMA_VERSION` stays `1` — consumers ignore keys they do not know.

**Files:**

- Modify: `http_security_test/cli/outcome.py:52`
- Modify: `http_security_test/cli/live.py` (the `outcome.Run(...)` construction)
- Modify: `http_security_test/cli/run.py` (`analysed()`)
- Test: `tests/test_cli_run.py`

**Interfaces:**

- Consumes: nothing from Task 1.

- Produces: `outcome.Run` gains a trailing `method` field defaulting to `None`; `run.analysed()` writes `source["method"]` when the facts carry one.

- [ ] **Step 1: Write the failing envelope tests**

Add to `tests/test_cli_run.py`:

```python
def test_the_envelope_records_the_request_method():
    facts = outcome.Run(
        kind="live",
        target="example.com",
        url="https://example.com/",
        status=200,
        reason="OK",
        method="HEAD",
    )
    result = run.analysed(facts, {"response": {}})
    assert result["source"]["method"] == "HEAD"


def test_a_source_that_names_no_method_carries_no_method_key():
    # Absent beats empty: a source that does not know the method says nothing
    # rather than claiming None, the same rule `raw` follows.
    facts = outcome.Run(
        kind="live",
        target="example.com",
        url="https://example.com/",
        status=200,
        reason="OK",
    )
    result = run.analysed(facts, {"response": {}})
    assert "method" not in result["source"]
```

Check the top of `tests/test_cli_run.py` imports both `outcome` and `run` from `http_security_test.cli`; add whichever is missing.

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/test_cli_run.py -k method -v`
Expected: FAIL — `TypeError: __new__() got an unexpected keyword argument 'method'`.

- [ ] **Step 3: Add the field**

In `http_security_test/cli/outcome.py`, replace the `Run` definition. The new field goes **last** so that any positional construction of the existing fields keeps working:

```python
# `url`, `status` and `reason` duplicate what the analyser's Response often
# already implies, but a source may answer with no representation at all (a
# redirect refused before follow, a HEAD with an empty body) and the run still
# happened -- these are facts about the fetch, kept apart from facts about the
# message so run.analysed() has something to read even when there is no
# message worth analysing.
#
# `method` is last and defaults to None so adding it cannot renumber the
# existing positional fields. A source that does not know its method -- a
# format parser that records only a response -- simply leaves it unset.
Run = collections.namedtuple(
    "Run", "kind target url status reason hops method", defaults=((), None)
)
```

- [ ] **Step 4: Write it into the envelope**

In `http_security_test/cli/run.py`, inside `analysed()`, add the method after `reason` and before `hops`:

```python
    source = {"kind": facts.kind, "url": facts.url}
    if facts.status is not None:
        source["status"] = facts.status
    if facts.reason:
        source["reason"] = facts.reason
    if getattr(facts, "method", None):
        source["method"] = facts.method
    source["hops"] = [_hop(hop) for hop in facts.hops]
```

`getattr` rather than `facts.method`, because the docstring promises `analysed()` reads names off "anything else carrying the same names" — a caller's own facts object predating this field must not break.

Also extend that docstring's list of names it reads, which currently says `kind`, `target`, `url`, `status`, `reason` and `hops`: add `method`, noting it is optional.

- [ ] **Step 5: Have `live.py` supply it**

In `http_security_test/cli/live.py`, the `outcome.Run(...)` construction gains one line:

```python
    facts = outcome.Run(
        kind="live",
        target=target,
        url=url,
        status=status,
        reason=reason,
        hops=tuple(chain.hops) if chain is not None else (),
        method=options.method,
    )
```

- [ ] **Step 6: Run the tests**

Run: `python -m pytest tests/test_cli_run.py tests/test_cli_live.py -q`
Expected: PASS.

- [ ] **Step 7: Verify and hand off**

Run: `python -m pytest tests/ -q && ruff check`
Expected: all pass, ruff clean. The terminal snapshot must be unaffected — `text.py` does not render `source.method`. If `tests/test_cli_text.py -k snapshot` fails, something else changed; investigate rather than regenerating.

**Do not commit.** Report and stop for review.

______________________________________________________________________

### Task 3: `cli/sarif.py` — the log, the driver, the rules

The skeleton and the rule catalog, with no results yet. `rules[]` is a catalog rather than a log: SARIF §3.19.23 says each descriptor describes a rule "supported by the tool component", so every code ships every run.

**Files:**

- Create: `http_security_test/cli/sarif.py`
- Modify: `http_security_test/cli/meta.py` (add `INFORMATION_URI`)
- Test: `tests/test_cli_sarif.py` (create)

**Interfaces:**

- Consumes: nothing from Tasks 1-2 (the results wiring lands in Task 4).

- Produces: `sarif.log(document, blobs=True) -> dict`; module constants `SCHEMA_URI`, `SARIF_VERSION`, `UNFOLDABLE`; helpers `_rules()`, `_rule(code)`, `_tag(identifier)`, `_invocation(document)`.

- [ ] **Step 1: Write the failing driver tests**

Create `tests/test_cli_sarif.py` with the GPL header copied from `tests/test_cli_writers.py`, then:

```python
import pytest

from http_security_test import CODE_HEADER, ESCALATABLE, FINDING_SEVERITY, consequences, header_url, taxonomy
from http_security_test.cli import meta, outcome, sarif

EMPTY = {
    "schema": 1,
    "tool": {"name": "http-security-test", "version": "0.1.0"},
    "run": {"started": "2026-09-14T10:00:00Z", "finished": "2026-09-14T10:00:01Z"},
    "results": [],
}


def test_the_log_declares_the_version_and_one_run():
    log = sarif.log(EMPTY)
    assert log["version"] == "2.1.0"
    assert log["$schema"] == sarif.SCHEMA_URI
    assert len(log["runs"]) == 1


def test_every_code_is_a_rule_in_sorted_order():
    rules = sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    # A floor, not an inventory: every finding code appears. The array is not
    # promised to contain ONLY finding codes -- inventory or pass results would
    # add rules later -- so this asserts containment, never equality of length.
    assert set(FINDING_SEVERITY).issubset(ids)
    assert ids == sorted(ids)


def test_each_rule_carries_its_default_level():
    rules = {r["id"]: r for r in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]}
    for code, level in FINDING_SEVERITY.items():
        assert rules[code]["defaultConfiguration"]["level"] == level


def test_a_rule_points_at_its_header_documentation():
    rules = {r["id"]: r for r in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]}
    csp = rules["csp-unsafe-inline"]
    assert csp["helpUri"] == header_url("Content-Security-Policy")
    assert csp["properties"]["header"] == "Content-Security-Policy"
    # duplicate-headers is about the response, not any one header, so
    # CODE_HEADER is None for it and there is nothing to link. Absent beats
    # empty: no header key, no helpUri.
    assert "helpUri" not in rules["duplicate-headers"]
    assert "header" not in rules["duplicate-headers"]["properties"]


def test_taxonomy_identifiers_become_recognisable_tags():
    rules = {r["id"]: r for r in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]}
    assert "external/cwe/cwe-079" in rules["csp-unsafe-inline"]["properties"]["tags"]
    # Four digits are not padded further.
    assert sarif._tag("CWE-1021") == "external/cwe/cwe-1021"
    assert sarif._tag("CAPEC-63") == "external/capec/capec-063"


def test_every_rule_carries_tags_and_consequences_even_when_empty():
    # The report schema's rule: content this package DERIVED is always there,
    # [] included, so a consumer never tests for the key.
    for rule in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]:
        assert isinstance(rule["properties"]["tags"], list)
        assert isinstance(rule["properties"]["consequences"], list)


def test_escalatable_codes_say_their_level_is_a_floor():
    rules = {r["id"]: r for r in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]}
    for code in ESCALATABLE:
        assert rules[code]["properties"]["escalatable"] is True
    plain = next(c for c in FINDING_SEVERITY if c not in ESCALATABLE)
    assert "escalatable" not in rules[plain]["properties"]


def test_no_result_carries_a_kind():
    # SARIF 3.27.10: a kind other than "fail" forces level to "none", which
    # would erase the published rating. kind stays absent everywhere.
    for result in sarif.log(EMPTY)["runs"][0].get("results", []):
        assert "kind" not in result


def test_every_failure_kind_is_a_declared_notification_descriptor():
    driver = sarif.log(EMPTY)["runs"][0]["tool"]["driver"]
    declared = {entry["id"] for entry in driver["notifications"]}
    assert declared == set(outcome.FAILURE_KINDS)


def test_the_invocation_reports_the_run_window_and_success():
    invocation = sarif.log(EMPTY)["runs"][0]["invocations"][0]
    assert invocation["startTimeUtc"] == "2026-09-14T10:00:00Z"
    assert invocation["endTimeUtc"] == "2026-09-14T10:00:01Z"
    assert invocation["executionSuccessful"] is True
    assert invocation["toolExecutionNotifications"] == []


def test_a_failed_target_becomes_a_tool_execution_notification():
    document = dict(EMPTY, results=[
        {"outcome": "failed", "target": "nope.test",
         "failure": {"kind": "dns", "message": "no such host"}}
    ])
    invocation = sarif.log(document)["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    notification = invocation["toolExecutionNotifications"][0]
    assert notification["descriptor"]["id"] == "dns"
    assert "nope.test" in notification["message"]["text"]
    assert notification["level"] == "error"


@pytest.mark.parametrize("version,expected", [
    ("0.1.0", "0.1.0"),
    ("1.2.3", "1.2.3"),
    ("0+source", None),
    ("0.1", None),
])
def test_semantic_version_is_only_claimed_when_it_is_one(version, expected):
    # tool_version() returns "0+source" when running from a source checkout,
    # which is not semver. semanticVersion promises a format; version does not.
    assert sarif._semantic(version) == expected
```

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/test_cli_sarif.py -v`
Expected: FAIL — `ImportError: cannot import name 'sarif'`.

- [ ] **Step 3: Add the information URI to `cli/meta.py`**

After `TOOL_NAME = "http-security-test"`:

```python
# Where a reader of an output file goes to find out what produced it. SARIF's
# tool.driver.informationUri wants it; nothing else does yet.
INFORMATION_URI = "https://github.com/MarioVilas/http-security-test"
```

- [ ] **Step 4: Create `cli/sarif.py`**

Copy the GPL notice from `cli/text.py`, then:

```python
"""The run document as SARIF 2.1.0.

A projection, not an analysis: everything here is read off the document
`run_document()` built, and no finding is computed, filtered or re-rated on the
way through. `log()` returns a dict for the same reason `report()` does --
`writers.py` owns serialisation, and a dict is what a test can assert against
without parsing text back.

Section numbers are SARIF 2.1.0 errata01. The design and the reasoning behind
every omission live in `docs/designs/2026-09-10-sarif-output.md`; three
decisions are worth repeating where someone might "fix" them:

- **No `kind`.** A kind other than "fail" forces `level` to "none" (3.27.10),
  which would erase the published rating. `note` is a level, not a kind.
- **No `messageStrings` / `arguments`.** SARIF placeholders are positional
  (3.11.5) and `arguments` is strings-only, so a list-valued field would cross
  as a joined string a consumer has to guess apart. `data` rides in a property
  bag instead, structurally unchanged.
- **No taxonomies.** CWE and CAPEC travel as `properties.tags`, because an
  external identifier's value is that another tool can match it.
"""

import base64
import collections
import re

from .. import (
    CODE_HEADER,
    ESCALATABLE,
    FINDING_SEVERITY,
    Request,
    Response,
    consequences,
    header_url,
    taxonomy,
)
from . import meta, outcome

# The OASIS URL for this exact revision, not a mirror: OASIS keeps published
# documents, which is the same permanence test references.py applies.
SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

SARIF_VERSION = "2.1.0"

_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")

# Scheme name -> the tag prefix consumers match on.
_TAG_SCHEMES = {"CWE": "cwe", "CAPEC": "capec"}


def _semantic(version):
    """`version` if it is semver, else None.

    `tool_version()` answers "0+source" from a source checkout, and
    semanticVersion promises Semantic Versioning 2.0 where `version` promises
    only "whatever the component natively provides". Claiming the format for a
    string that does not have it is the kind of false precision principle 4
    exists to stop.
    """
    return version if _SEMVER.match(version) else None


def _tag(identifier):
    """A taxonomy identifier as the tag form other tools match on.

    `CWE-79` becomes `external/cwe/cwe-079`. The three-digit padding follows a
    convention attributed to CodeQL-produced SARIF and is the one detail in
    this module with no primary source behind it -- nothing in SARIF requires
    either form, so drop the padding if it ever proves wrong.
    """
    scheme, _, number = identifier.partition("-")
    prefix = _TAG_SCHEMES.get(scheme, scheme.lower())
    return "external/%s/%s-%s" % (prefix, prefix, number.zfill(3))


def _rule(code):
    """One finding code as a reportingDescriptor."""
    rule = {"id": code, "defaultConfiguration": {"level": FINDING_SEVERITY[code]}}
    header = CODE_HEADER[code]
    url = header_url(header) if header else None
    if url:
        rule["helpUri"] = url
    # tags and consequences are always present, [] included, the same rule the
    # report schema applies to `data`: content this package derived is there
    # whether or not it has anything to say.
    properties = {"tags": [_tag(i) for i in taxonomy(code)]}
    if header:
        properties["header"] = header
    properties["consequences"] = list(consequences(code))
    if code in ESCALATABLE:
        # defaultConfiguration.level cannot say "a floor, not a verdict", and a
        # consumer recomputing from the default reads every laddered finding a
        # rung too quiet.
        properties["escalatable"] = True
    rule["properties"] = properties
    return rule


def _rules():
    """Every code, in the order `explain` with no arguments prints.

    A catalog rather than a log: 3.19.23 describes rules "supported by the
    tool component", so a code that fired nowhere still ships. Sorted, never
    set-ordered -- a set literal here would reorder the file per process.
    """
    return [_rule(code) for code in sorted(FINDING_SEVERITY)]


def _notification(result):
    """A target that could not be fetched, as a runtime condition.

    A failure is not a finding: nothing was analysed, so there is no result to
    rate. `message.text` is the string urllib produced, which is data rather
    than prose this package authored.
    """
    failure = result["failure"]
    return {
        "level": "error",
        "descriptor": {"id": failure["kind"]},
        "message": {"text": "%s: %s" % (result["target"], failure["message"])},
    }


def _invocation(document):
    """The run window, and what went wrong while it was open.

    No `exitCode`: it is decided after the writers have run, and
    executionSuccessful carries the fact that matters.
    """
    failed = [r for r in document.get("results", []) if r.get("outcome") == "failed"]
    run_window = document.get("run", {})
    return {
        "startTimeUtc": run_window.get("started"),
        "endTimeUtc": run_window.get("finished"),
        "executionSuccessful": not failed,
        "toolExecutionNotifications": [_notification(r) for r in failed],
    }


def _driver(document, rules):
    """Who produced this, and every rule it knows.

    Takes the already-built rules rather than calling `_rules()` itself, so
    the catalog is built once per log even when `log()` also needs it to
    resolve each result's `ruleIndex`.
    """
    tool = document.get("tool", {})
    version = tool.get("version") or meta.tool_version()
    driver = {
        "name": tool.get("name") or meta.TOOL_NAME,
        "version": version,
        "informationUri": meta.INFORMATION_URI,
    }
    semantic = _semantic(version)
    if semantic:
        driver["semanticVersion"] = semantic
    driver["rules"] = rules
    driver["notifications"] = [{"id": kind} for kind in outcome.FAILURE_KINDS]
    return driver


def log(document, blobs=True):
    """The whole run as a SARIF log.

    `blobs=False` withholds the base64 raw heads, which is what `--raw`
    controls. The header projection is built either way: it is derived from a
    head the file itself need not carry.
    """
    rules = _rules()
    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": _driver(document, rules)},
                "invocations": [_invocation(document)],
            }
        ],
    }
```

**Imports for this task, exactly** — `base64`, `collections`, `Request` and
`Response` arrive in Task 4 and would fail `ruff check` as F401 if added now:

```python
import re

from .. import (
    CODE_HEADER,
    ESCALATABLE,
    FINDING_SEVERITY,
    consequences,
    header_url,
    taxonomy,
)
from . import meta, outcome
```

- [ ] **Step 5: Run the tests**

Run: `python -m pytest tests/test_cli_sarif.py -v`
Expected: PASS.

- [ ] **Step 6: Check the layering test still holds**

Run: `python -m pytest tests/test_cli_structure.py -v`
Expected: PASS. `cli/sarif.py` importing core is downhill and allowed; the test would fail if the import direction were wrong.

- [ ] **Step 7: Verify and hand off**

Run: `python -m pytest tests/ -q && ruff check`

**Do not commit.** Report and stop for review.

______________________________________________________________________

### Task 4: Results, provenance, and the header projection

One result per finding per target, plus the per-target request/response cached once at run level and referenced by index.

The header projection is the subtle part. SARIF's `headers` object is `{name: string}` — one value per name — which cannot hold a repeated header. **Fold every repeated header with `", "`; `[n]`-suffix `Set-Cookie` alone.** RFC 9110 §5.2 defines a repeated field's combined value as exactly that comma-concatenation, §5.3 lets a recipient fold "without changing the semantics of the message" and says "For consistency, use comma SP", and §5.3's own Note names `Set-Cookie` as the exception. The grammar restriction in §5.3 binds *senders*, not recipients.

**Files:**

- Modify: `http_security_test/cli/sarif.py`
- Test: `tests/test_cli_sarif.py`

**Interfaces:**

- Consumes: `sarif.log()`, `_rules()` from Task 3; `source.method` from Task 2; `blobs` from Task 1.

- Produces: `_headers(pairs) -> OrderedDict`, `_pairs(blob, url=None) -> tuple`, `_web_request(result, blobs)`, `_web_response(scanned, blobs)`, `_results(document, blobs, rule_index)` returning `(results, requests, responses)`, and `_result(finding, scanned, index, rule_index)`.

- [ ] **Step 1: Write the failing projection tests**

Add to `tests/test_cli_sarif.py`:

```python
def test_repeated_headers_fold_with_comma_space():
    # RFC 9110 5.2: a repeated field's combined value IS the comma
    # concatenation. 5.3: "For consistency, use comma SP."
    pairs = [("Content-Security-Policy", "default-src 'self'"),
             ("Content-Security-Policy", "script-src 'none'")]
    assert sarif._headers(pairs) == {
        "Content-Security-Policy": "default-src 'self', script-src 'none'"
    }


def test_set_cookie_is_suffixed_rather_than_folded():
    # RFC 9110 5.3 names Set-Cookie the exception that cannot be combined, and
    # path-value admits a comma (RFC 6265 4.1.1), so no rewriting saves it.
    pairs = [("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")]
    assert sarif._headers(pairs) == {
        "Set-Cookie": "a=1; Path=/",
        "Set-Cookie [2]": "b=2; Path=/",
    }


def test_the_suffix_cannot_collide_with_a_real_header_name():
    # tchar includes "#" (RFC 9110 5.6.2), so `Set-Cookie#2` would be a legal
    # field name and therefore ambiguous. A space and brackets are not tchar.
    key = list(sarif._headers([("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]))[1]
    assert " [" in key and "#" not in key


def test_folding_is_case_insensitive_but_keeps_the_first_spelling():
    pairs = [("X-Thing", "one"), ("x-thing", "two")]
    assert sarif._headers(pairs) == {"X-Thing": "one, two"}


def test_the_projection_round_trips_every_header_back():
    """Lossless in the sense a {name: string} object can be.

    Every (name, value) pair survives and a name's values keep their relative
    order. Interleaving BETWEEN names does not survive and cannot: an object
    has one slot per key, so folding puts all of a name's values at its first
    appearance. The comparison is therefore per name, not over the flat list --
    the input below is deliberately interleaved to pin that distinction.
    """
    pairs = [
        ("Server", "nginx"),
        ("Content-Security-Policy", "default-src 'self'"),
        ("Set-Cookie", "a=1"),
        ("Content-Security-Policy", "script-src 'none'"),
        ("Set-Cookie", "b=2"),
    ]
    recovered = {}
    for key, value in sarif._headers(pairs).items():
        name = key.split(" [")[0].lower()
        if name in sarif.UNFOLDABLE:
            recovered.setdefault(name, []).append(value)
        else:
            recovered[name] = value.split(", ")
    expected = {}
    for name, value in pairs:
        expected.setdefault(name.lower(), []).append(value)
    assert recovered == expected
```

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/test_cli_sarif.py -k header -v`
Expected: FAIL — `AttributeError: module has no attribute '_headers'`.

- [ ] **Step 3: Implement the projection**

Add `import collections` to `cli/sarif.py`'s imports, then:

```python
# The one header a recipient may not fold. RFC 9110 5.3 makes folding
# semantics-preserving for a repeated field and names Set-Cookie as the
# exception -- "Since it cannot be combined into a single field value" -- and
# `path-value` admits a comma (RFC 6265 4.1.1), so rewriting dates would not
# make it safe either. Set-Cookie2 is absent deliberately: RFC 2965 quotes its
# attribute values and carries no unquoted dates, which is why Chromium leaves
# it out of IsNonCoalescingHeader() too.
#
# A POSITIVE exception list, so an unrecognised repeated header FOLDS, which
# is what RFC 9110 5.2 says its value already is. The suffix is the special
# case, not the default.
UNFOLDABLE = ("set-cookie",)


def _headers(pairs):
    """A SARIF headers object that does not lose a repeated header.

    The field is {name: string} -- one value per name -- so a header sent twice
    has no representation. Folding is the recipient's canonical view of a
    repeated field, so everything folds except `Set-Cookie`, which takes an
    `[n]` suffix on its second and later occurrences.

    The separator is a space and brackets rather than `#`: `field-name` is a
    `token` and `tchar` includes `#` (RFC 9110 5.6.2), so `Set-Cookie#2` is a
    syntactically legal field name and would be ambiguous with a real header.
    Nothing in `"(),/:;<=>?@[\\]{}` or SP is a tchar, so `Set-Cookie [2]`
    cannot collide with anything legal.

    The first occurrence keeps the plain name, so a consumer reading
    headers["Set-Cookie"] gets a true value rather than nothing.
    """
    projected = collections.OrderedDict()
    spelling = {}
    counts = collections.Counter()
    for name, value in pairs:
        lowered = name.lower()
        if lowered in UNFOLDABLE:
            counts[lowered] += 1
            seen = counts[lowered]
            projected[name if seen == 1 else "%s [%d]" % (name, seen)] = value
        elif lowered in spelling:
            key = spelling[lowered]
            projected[key] = "%s, %s" % (projected[key], value)
        else:
            spelling[lowered] = name
            projected[name] = value
    return projected


def _pairs(blob, url=None):
    """The header pairs a base64 head carries, or () when there is none.

    Re-parsed through the library's own parser rather than split here: `raw` is
    exactly what the message parsers accept, which is the documented property
    that makes an archived report re-analysable, and a second header parser in
    cli/ would be one to keep in step forever.
    """
    if not blob:
        return ()
    data = base64.b64decode(blob)
    if url is None:
        return Response.from_bytes(data).headers
    return Request.from_bytes(data, url).headers
```

Add `base64`, `Request` and `Response` to the imports now that they are used.

- [ ] **Step 4: Run the projection tests**

Run: `python -m pytest tests/test_cli_sarif.py -k header -v`
Expected: PASS.

- [ ] **Step 5: Write the failing result tests**

Add to `tests/test_cli_sarif.py`:

```python
SCANNED = {
    "schema": 1,
    "tool": {"name": "http-security-test", "version": "0.1.0"},
    "run": {"started": "2026-09-14T10:00:00Z", "finished": "2026-09-14T10:00:01Z"},
    "results": [
        {
            "outcome": "ok",
            "target": "https://example.com",
            "source": {
                "kind": "live",
                "url": "https://www.example.com/",
                "status": 200,
                "reason": "OK",
                "method": "GET",
                "hops": [{"from": "https://example.com", "code": 301,
                          "to": "https://www.example.com/", "followed": True}],
            },
            "report": {
                "response": {
                    "findings": [
                        {"header": "Content-Security-Policy", "code": "csp-unsafe-inline",
                         "level": "error", "data": {"directives": ["script-src"]},
                         "consequences": ["xss"],
                         "message": "present but allows unsafe-inline in script-src"},
                    ],
                    "inventory": {},
                    "references": {"headers": [], "taxonomy": []},
                    "raw": "SFRUUC8xLjEgMjAwIE9LDQpTZXJ2ZXI6IG5naW54DQo=",
                    "fidelity": "reconstructed",
                },
            },
        }
    ],
}


def _only_result(document=SCANNED, blobs=True):
    return sarif.log(document, blobs=blobs)["runs"][0]["results"][0]


def test_one_result_per_finding_naming_its_rule():
    result = _only_result()
    assert result["ruleId"] == "csp-unsafe-inline"
    assert result["level"] == "error"
    rules = sarif.log(SCANNED)["runs"][0]["tool"]["driver"]["rules"]
    assert rules[result["ruleIndex"]]["id"] == "csp-unsafe-inline"


def test_the_message_carries_the_header_as_its_subject():
    # describe() returns a continuation ("present but allows...") that the
    # terminal renders beside a header column. SARIF has no column.
    assert _only_result()["message"]["text"] == (
        "Content-Security-Policy: present but allows unsafe-inline in script-src"
    )


def test_a_finding_with_no_message_falls_back_to_its_code():
    # report(message=False) drops the sentence; text.py falls back the same way.
    document = copy.deepcopy(SCANNED)
    del document["results"][0]["report"]["response"]["findings"][0]["message"]
    assert _only_result(document)["message"]["text"] == (
        "Content-Security-Policy: csp-unsafe-inline"
    )


def test_the_target_asked_for_and_the_url_that_answered_are_both_recorded():
    result = _only_result()
    assert result["analysisTarget"]["uri"] == "https://example.com"
    location = result["locations"][0]["physicalLocation"]["artifactLocation"]
    assert location["uri"] == "https://www.example.com/"


def test_the_finding_data_crosses_structurally_unchanged():
    properties = _only_result()["properties"]
    assert properties["data"] == {"directives": ["script-src"]}
    assert properties["consequences"] == ["xss"]
    assert properties["header"] == "Content-Security-Policy"


def test_the_request_and_response_are_cached_once_and_referenced():
    run_block = sarif.log(SCANNED)["runs"][0]
    result = run_block["results"][0]
    assert run_block["webRequests"][result["webRequest"]["index"]]["method"] == "GET"
    assert run_block["webResponses"][result["webResponse"]["index"]]["statusCode"] == 200
    assert run_block["webResponses"][0]["reasonPhrase"] == "OK"


def test_the_redirect_chain_rides_on_the_request_not_on_every_finding():
    request = sarif.log(SCANNED)["runs"][0]["webRequests"][0]
    assert request["properties"]["kind"] == "live"
    assert request["properties"]["hops"][0]["code"] == 301
    assert "hops" not in sarif.log(SCANNED)["runs"][0]["results"][0]["properties"]


def test_the_response_headers_are_projected_from_the_captured_head():
    response = sarif.log(SCANNED)["runs"][0]["webResponses"][0]
    assert response["headers"]["Server"] == "nginx"


def test_blobs_are_withheld_but_the_projection_survives():
    run_block = sarif.log(SCANNED, blobs=False)["runs"][0]
    response = run_block["webResponses"][0]
    assert "raw" not in response.get("properties", {})
    assert response["headers"]["Server"] == "nginx"


def test_blobs_are_emitted_when_asked():
    response = sarif.log(SCANNED, blobs=True)["runs"][0]["webResponses"][0]
    assert response["properties"]["raw"].startswith("SFRUUC")
    assert response["properties"]["fidelity"] == "reconstructed"


def test_a_failed_target_produces_no_result_and_no_cached_exchange():
    document = dict(SCANNED, results=[
        {"outcome": "failed", "target": "nope.test",
         "failure": {"kind": "dns", "message": "no such host"}}
    ])
    run_block = sarif.log(document)["runs"][0]
    assert run_block["results"] == []
    assert run_block["webRequests"] == []
```

Add `import copy` to the test file's imports.

- [ ] **Step 6: Run to verify failure**

Run: `python -m pytest tests/test_cli_sarif.py -k result -v`
Expected: FAIL — `KeyError: 'results'`, since `log()` emits no results yet.

- [ ] **Step 7: Implement results and provenance**

Add to `cli/sarif.py`:

```python
def _subject(finding):
    """The sentence with the header as its subject.

    `describe()` returns a continuation -- "present but allows..." -- because
    the terminal renders the header as its own column and SARIF has none. The
    subject is the finding's own `header`, matching text.py, which is also the
    right answer for `duplicate-headers`: CODE_HEADER is None for it and the
    lowercased name it carries is what actually repeated.
    """
    return "%s: %s" % (finding["header"], finding.get("message", finding["code"]))


def _result(finding, scanned, index, rule_index):
    """One finding as a SARIF result.

    No `kind`: it defaults to "fail", and any other value forces `level` to
    "none" (3.27.10), erasing the rating. `level` is the finding's own, as the
    envelope already resolved it, so an escalated finding keeps its rung.
    """
    source = scanned["source"]
    return {
        "ruleId": finding["code"],
        "ruleIndex": rule_index,
        "level": finding["level"],
        "message": {"text": _subject(finding)},
        # What was asked for, against what answered: 3.27.13 vs 3.27.12.
        "analysisTarget": {"uri": scanned["target"]},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": source["url"]}}}
        ],
        "webRequest": {"index": index},
        "webResponse": {"index": index},
        "properties": {
            "header": finding["header"],
            "data": finding["data"],
            "consequences": finding["consequences"],
        },
    }


def _web_request(scanned, blobs):
    """The request, cached once per target rather than per finding."""
    source = scanned["source"]
    request = scanned["report"].get("request") or {}
    web = {"target": source["url"]}
    if source.get("method"):
        web["method"] = source["method"]
    pairs = _pairs(request.get("raw"), url=source["url"])
    if pairs:
        web["headers"] = _headers(pairs)
    # The chain and the source kind are facts about this fetch, so they live
    # here and are stored once -- the envelope repeats them per result because
    # an NDJSON line has to stand alone, and SARIF has no such constraint.
    properties = {"kind": source["kind"]}
    if source.get("hops"):
        properties["hops"] = source["hops"]
    if blobs and request.get("raw"):
        properties["raw"] = request["raw"]
        if request.get("fidelity"):
            properties["fidelity"] = request["fidelity"]
    web["properties"] = properties
    return web


def _web_response(scanned, blobs):
    """The response, cached once per target.

    No `protocol` or `version`: the document does not carry the HTTP version,
    and the raw status line already has it when a blob is emitted.
    """
    source = scanned["source"]
    block = scanned["report"]["response"]
    web = {}
    if source.get("status") is not None:
        web["statusCode"] = source["status"]
    if source.get("reason"):
        web["reasonPhrase"] = source["reason"]
    pairs = _pairs(block.get("raw"))
    if pairs:
        web["headers"] = _headers(pairs)
    properties = {}
    if blobs and block.get("raw"):
        properties["raw"] = block["raw"]
        if block.get("fidelity"):
            properties["fidelity"] = block["fidelity"]
    if properties:
        web["properties"] = properties
    return web


def _results(document, blobs, rule_index):
    """Every finding as a result, with the per-target caches beside them."""
    results, requests, responses = [], [], []
    for scanned in document.get("results", []):
        if scanned.get("outcome") != "ok":
            continue  # a failure is a notification, not a result
        index = len(requests)
        requests.append(_web_request(scanned, blobs))
        responses.append(_web_response(scanned, blobs))
        for finding in scanned["report"]["response"]["findings"]:
            results.append(_result(finding, scanned, index, rule_index[finding["code"]]))
    return results, requests, responses
```

Then replace `log()` so it wires them in:

```python
def log(document, blobs=True):
    """The whole run as a SARIF log.

    `blobs=False` withholds the base64 raw heads, which is what `--raw`
    controls. The header projection is built either way: it is derived from a
    head the file itself need not carry.
    """
    rules = _rules()
    rule_index = {rule["id"]: position for position, rule in enumerate(rules)}
    results, requests, responses = _results(document, blobs, rule_index)
    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": _driver(document, rules)},
                "invocations": [_invocation(document)],
                "results": results,
                "webRequests": requests,
                "webResponses": responses,
            }
        ],
    }
```

`_driver(document, rules)` already takes the catalog, so it needs no change here — only `log()` moves, gaining the results and the two caches.

- [ ] **Step 8: Run the tests**

Run: `python -m pytest tests/test_cli_sarif.py -v`
Expected: PASS, including the Task 3 tests. If `test_every_code_is_a_rule_in_sorted_order` now fails, `_driver()` was not updated to take `rules`.

- [ ] **Step 9: Mutation-check the round-trip guard**

```bash
cp http_security_test/cli/sarif.py /tmp/claude-scratch/
```

Break the suffixing: in `_headers`, change `"%s [%d]" % (name, seen)` to just `name`. Run `python -m pytest tests/test_cli_sarif.py -k round_trip -v` and confirm it **FAILS** (the second cookie overwrites the first). Restore:

```bash
cp /tmp/claude-scratch/sarif.py http_security_test/cli/sarif.py
```

Re-run and confirm PASS.

- [ ] **Step 10: Verify and hand off**

Run: `python -m pytest tests/ -q && ruff check`

**Do not commit.** Report and stop for review.

______________________________________________________________________

### Task 5: Promote the format, pin the bytes

`sarif` leaves `RESERVED` and joins `FORMATS`, which changes what `-oA` writes. Three existing tests encode the old state and invert here; one of them carries a comment predicting exactly this change.

**Files:**

- Modify: `http_security_test/cli/writers.py`
- Modify: `tests/test_cli_writers.py:61,86,91` (the three that invert)
- Create: `tests/cli_sarif_snapshot.json`
- Test: `tests/test_cli_sarif.py`

**Interfaces:**

- Consumes: `sarif.log(document, blobs)` from Tasks 3-4; `writers.write(..., blobs)` from Task 1.

- Produces: `writers.FORMATS` gains `sarif`; `writers.RESERVED` is `{"ndjson": ".ndjson"}`.

- [ ] **Step 1: Invert the three writer tests**

In `tests/test_cli_writers.py`:

```python
@pytest.mark.parametrize("spec", ["ndjson:out.ndjson", "out.ndjson"])
def test_reserved_formats_say_not_implemented_rather_than_invalid(spec):
    with pytest.raises(writers.UsageError) as caught:
        writers.resolve(spec)
    assert "not implemented" in str(caught.value)


def test_sarif_resolves_now_that_it_is_implemented():
    assert writers.resolve("sarif:out.sarif") == ("sarif", "out.sarif")
    assert writers.resolve("evidence.sarif") == ("sarif", "evidence.sarif")


def test_all_outputs_covers_every_implemented_format_in_a_stable_order():
    assert writers.all_outputs("run") == [
        ("text", "run.txt"),
        ("json", "run.json"),
        ("sarif", "run.sarif"),
    ]
    assert writers.all_outputs("run") == writers.all_outputs("run")


def test_all_outputs_omits_reserved_formats():
    paths = [path for _, path in writers.all_outputs("run")]
    assert not any(path.endswith(".ndjson") for path in paths)
```

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/test_cli_writers.py -v`
Expected: FAIL — `sarif:out.sarif` still raises "not implemented".

- [ ] **Step 3: Promote the format**

In `http_security_test/cli/writers.py`: add `from . import run, sarif, text` to the imports, extend `FORMATS`, shrink `RESERVED`, and add the writer.

```python
FORMATS = collections.OrderedDict(
    [
        ("text", Format("text", ".txt")),
        ("json", Format("json", ".json")),
        ("sarif", Format("sarif", ".sarif")),
    ]
)

# Named so a user gets "not implemented yet" rather than "invalid choice".
RESERVED = {"ndjson": ".ndjson"}
```

```python
def _write_sarif(document, stream, blobs):
    json.dump(sarif.log(document, blobs=blobs), stream, indent=2)
    stream.write("\n")


_WRITERS = {"json": _write_json, "text": _write_text, "sarif": _write_sarif}
```

`EXTENSIONS` needs no change — `.sarif` is already mapped, which is why `-o out.sarif` resolves today and then fails with "not implemented yet".

- [ ] **Step 4: Run the writer tests**

Run: `python -m pytest tests/test_cli_writers.py -v`
Expected: PASS — including `test_the_format_tables_agree`, which exists precisely to catch a half-done promotion, and `test_no_writer_leaks_a_blob_when_blobs_are_withheld`, which now covers `sarif` automatically.

- [ ] **Step 5: Write the determinism and snapshot tests**

Add to `tests/test_cli_sarif.py` (with `import json`, `import os`, `import pathlib`, `import subprocess`, `import sys` at the top):

```python
SNAPSHOT = pathlib.Path(__file__).parent / "cli_sarif_snapshot.json"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_sarif_bytes_are_identical_across_hash_seeds(tmp_path):
    """Cross-process, because a set iterates the same way twice in one process.

    An in-process double render cannot fail on the bug this guards -- a set of
    strings iterated into the output reorders per process, not per call.
    """
    script = tmp_path / "render.py"
    script.write_text(
        "import json, sys\n"
        "sys.path.insert(0, %r)\n"
        "from tests.test_cli_sarif import SCANNED\n"
        "from http_security_test.cli import sarif\n"
        "json.dump(sarif.log(SCANNED), sys.stdout, indent=2)\n" % str(ROOT),
        encoding="utf-8",
    )
    rendered = set()
    for seed in ("0", "12345"):
        env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(ROOT))
        done = subprocess.run(
            [sys.executable, str(script)], env=env, capture_output=True, check=True
        )
        rendered.add(done.stdout)
    assert len(rendered) == 1


def test_sarif_snapshot_matches():
    """The whole document, pinned, so a key reorder is a diff someone reads.

    Regenerate deliberately:
        UPDATE_SARIF_SNAPSHOT=1 python -m pytest tests/ -k sarif_snapshot
    """
    produced = json.dumps(sarif.log(SCANNED), indent=2) + "\n"
    if os.environ.get("UPDATE_SARIF_SNAPSHOT"):
        SNAPSHOT.write_text(produced, encoding="utf-8")
    assert SNAPSHOT.read_text(encoding="utf-8") == produced
```

- [ ] **Step 6: Generate the snapshot and read the diff**

Run: `UPDATE_SARIF_SNAPSHOT=1 python -m pytest tests/ -k sarif_snapshot`

Then **read `tests/cli_sarif_snapshot.json` before accepting it**. Check by eye: `version` is `2.1.0`; the rules array is sorted and every entry has a `defaultConfiguration.level`; the single result carries `ruleId`, `level`, a message beginning `Content-Security-Policy:`, and no `kind`; `webResponses[0].headers` shows `Server: nginx`.

Run it again without the environment variable and confirm PASS.

- [ ] **Step 7: End-to-end check through the CLI**

```bash
python -m http_security_test.cli scan --help | head -20
```

Then run a real scan against a local file-free target only if one is available; otherwise confirm the writer path with:

```bash
python -c "
import io, json
from http_security_test.cli import writers
from tests.test_cli_sarif import SCANNED
out = io.StringIO(); writers.write('sarif', SCANNED, out, blobs=False)
log = json.loads(out.getvalue())
print(log['version'], len(log['runs'][0]['tool']['driver']['rules']), 'rules')
print('blob withheld:', 'raw' not in log['runs'][0]['webResponses'][0].get('properties', {}))
print('headers kept:', log['runs'][0]['webResponses'][0]['headers'])
"
```

Expected: `2.1.0`, the current code count, `blob withheld: True`, and the projected headers.

- [ ] **Step 8: Verify and hand off**

Run: `python -m pytest tests/ -q && ruff check`
Expected: all pass, ruff clean.

**Do not commit.** Report what changed, including the new test count, and stop for review.

______________________________________________________________________

## Follow-ups this plan deliberately does not do

Recorded so they are not mistaken for oversights. All are argued in the spec.

- **Rule prose.** `shortDescription`, `fullDescription` and `help` stay absent. The parked long-form descriptions are a `catalog.py` task with their own snapshot review, and consequence slugs are what will select them.
- **Inventories, fingerprints, spec-native taxonomies, `messageStrings`.** Rejected with reasons in the spec's *Rejected alternatives*.
- **`kind`.** Never emitted here, deliberately left available: see the spec's *Forward compatibility* for the four future features that each want a different kind, and the two rules that keep the door open.
- **Documentation.** CLAUDE.md's Status section (code counts, the reserved-format list naming `sarif`), its `raw` paragraph saying `live.py` supplies blobs "only under `--raw`", and the CLI contract's format table all describe the old state. Updating them is the human's call and their file to edit.
