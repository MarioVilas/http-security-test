# `--messages` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The `json` writer omits each finding's `message` unless `--messages` is given; `text` and `sarif` always carry the sentence; the engine is untouched.

**Architecture:** Mirror `--raw` exactly. The run document always carries the sentences (`report()` keeps `message=True`). A new `run.without_messages()` deep-copies the document and pops `message` from every finding, and `_write_json` applies it at write time when `messages` is false. The other two writers accept and discard the argument, as `_write_text` already does with `blobs`. The flag's default is off, so the CLI's `json` output loses the key by default while `writers.write()` itself, like `blobs`, defaults to the complete document.

**Tech Stack:** Python standard library only in `cli/`; pytest. The venv lacks pytest, so run tests as `/usr/bin/python3 -m pytest tests/ -q -p no:cacheprovider`.

**Spec:** `docs/designs/2026-08-21-cli-contract.md`, the amendment dated 2026-12-17 under *Output*, and the `--messages` row in the flag table. CLAUDE.md's *run envelope* section carries the one-paragraph summary.

## Global Constraints

- `requires-python = ">=3.9"`; nothing outside the standard library in `cli/`.
- **Never write to git, never discard working-tree content** (CLAUDE.md, *Human's preferences*). This plan has **no commit steps**: the human owns git. For a mutation check, copy the file to `$SCRATCH` first and copy it back; never `git checkout -- <path>`.
- Other agents may be editing this tree. Touch only the files each task names.
- `ruff check` stays clean; do not run `ruff format` (the human does).
- The flag is `--messages`, `action="store_true"`, default off, in the output group directly after `--raw`. The keyword on `writers.write()` is `messages`, default `True`.
- The per-format default lives inline in `_write_json`; no field on `Format`, no table.
- `report()`'s `message=True` default and everything under `http_security_test/*.py` outside `cli/` are not touched.
- A new test is mutation-checked: break the code, see the test fail, restore from the backup.

## Review Focus

Inputs the spec implies but no obvious test exercises, most likely to bite first. Each has a test in the task named.

1. **A failed result** carries `failure.message`, a different key with the same name; the filter must leave it alone (Task 1).
2. **A finding already lacking `message`** (a document from `report(message=False)`, or a file re-rendered later): the filter must not raise (Task 1).
3. **A `request` block carrying `findings`**, which the schema reserves for request analysis: the filter must reach it (Task 1).
4. **`-o json:-`**, the long spelling of `-j`, goes through the same write loop and must follow the same default (Task 3).
5. **The terminal is a renderer, not a writer**: with `-o json:x` and no flag, the terminal must still show the sentence (Task 3).

---

### Task 1: `run.without_messages()`

**Files:**
- Modify: `http_security_test/cli/run.py` (after `without_blobs`, which ends near line 170)
- Test: `tests/test_cli_run.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `without_messages(document) -> dict`, a deep copy of the run document with `message` popped from every finding under `results[*].report.response.findings` and `results[*].report.request.findings`. Everything else, `failure.message` included, is untouched.

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_cli_run.py`:

```python
def _document_with_messages():
    return {
        "schema": 1,
        "results": [
            {
                "outcome": "ok",
                "target": "a.test",
                "source": {"kind": "live", "url": "https://a.test/", "hops": []},
                "report": {
                    "response": {
                        "findings": [
                            {
                                "header": "Referrer-Policy",
                                "code": "rp-missing",
                                "level": "note",
                                "data": {},
                                "consequences": ["data-disclosure"],
                                "message": "missing",
                            }
                        ],
                        "inventory": {},
                        "references": {"headers": [], "taxonomy": []},
                    },
                    # Reserved for request analysis; the filter must already reach it.
                    "request": {
                        "findings": [
                            {"header": "Cookie", "code": "x", "level": "note", "data": {}, "consequences": [], "message": "sent"}
                        ]
                    },
                },
            },
            {"outcome": "failed", "target": "b.test", "failure": {"kind": "dns", "message": "no such host"}},
        ],
    }


def test_without_messages_drops_every_finding_message():
    stripped = run.without_messages(_document_with_messages())
    finding = stripped["results"][0]["report"]["response"]["findings"][0]
    assert "message" not in finding
    assert finding["code"] == "rp-missing"  # everything else survives


def test_without_messages_reaches_request_findings_too():
    stripped = run.without_messages(_document_with_messages())
    assert "message" not in stripped["results"][0]["report"]["request"]["findings"][0]


def test_without_messages_leaves_a_failure_message_alone():
    # failure.message is the run's own record of what went wrong, not a
    # catalog sentence; same key name, different thing.
    stripped = run.without_messages(_document_with_messages())
    assert stripped["results"][1]["failure"]["message"] == "no such host"


def test_without_messages_tolerates_a_finding_that_has_none():
    # report(message=False) already produces such a document.
    document = _document_with_messages()
    del document["results"][0]["report"]["response"]["findings"][0]["message"]
    run.without_messages(document)  # must not raise


def test_without_messages_does_not_mutate_the_document():
    # -oA renders ONE document N times; a filter that stripped in place would
    # empty the sentences for every writer after it.
    document = _document_with_messages()
    run.without_messages(document)
    assert document["results"][0]["report"]["response"]["findings"][0]["message"] == "missing"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `/usr/bin/python3 -m pytest tests/test_cli_run.py -q -p no:cacheprovider -k without_messages`
Expected: 5 failed with `AttributeError: module ... has no attribute 'without_messages'`

- [ ] **Step 3: Implement `without_messages(document)` in `http_security_test/cli/run.py`**

Directly after `without_blobs`. Deep copy; for each result's `report`, for each of `("response", "request")`, `pop("message", None)` on every entry of the block's `findings` list, tolerating an absent block or an absent `findings` key. The docstring says what `without_blobs`'s says, for this key: `--messages` names an output concern, a JSON file is machine input and the key is a predicate the consumer rebuilds as `header: message`, a deep copy because `-oA` renders one document several times, and `failure.message` is not a finding and is not touched.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `/usr/bin/python3 -m pytest tests/test_cli_run.py -q -p no:cacheprovider`
Expected: all pass

- [ ] **Step 5: Mutation check**

```sh
cp http_security_test/cli/run.py "$SCRATCH/run.py"
```

Edit `without_messages` to return the deep copy without popping anything. Run the Step 4 command. Expected: `drops_every_finding_message` and `reaches_request_findings_too` FAIL. Then:

```sh
cp "$SCRATCH/run.py" http_security_test/cli/run.py
```

Run the Step 4 command again. Expected: all pass. Then `ruff check .` clean.

### Task 2: the `messages` keyword on `writers.write()`

**Files:**
- Modify: `http_security_test/cli/writers.py` (`_write_json`, `_write_text`, `_write_sarif`, `write`)
- Test: `tests/test_cli_writers.py`

**Interfaces:**
- Consumes: `run.without_messages(document)` from Task 1.
- Produces: `write(name, document, stream, blobs=True, messages=True)`. Only `_write_json` reads `messages`; `_write_text` and `_write_sarif` accept and discard it.

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_cli_writers.py`, after `test_no_writer_leaks_a_blob_when_blobs_are_withheld`:

```python
SENTENCE = "permits the null origin"


def _document_with_a_finding():
    return {
        "schema": 1,
        "results": [
            {
                "outcome": "ok",
                "target": "example.com",
                "source": {"kind": "live", "url": "https://example.com/", "status": 200, "hops": []},
                "report": {
                    "response": {
                        "findings": [
                            {
                                "header": "Access-Control-Allow-Origin",
                                "code": "acao-null",
                                "level": "error",
                                "data": {},
                                "consequences": ["cors-data-theft"],
                                "message": SENTENCE,
                            }
                        ],
                        "inventory": {},
                        "references": {"headers": [], "taxonomy": []},
                    }
                },
            }
        ],
    }


def _only_finding(stream):
    return json.loads(stream.getvalue())["results"][0]["report"]["response"]["findings"][0]


def test_json_writer_withholds_messages_unless_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream, messages=False)
    finding = _only_finding(stream)
    assert "message" not in finding
    assert finding["code"] == "acao-null"


def test_json_writer_keeps_messages_when_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream, messages=True)
    assert _only_finding(stream)["message"] == SENTENCE


def test_the_writer_itself_defaults_to_the_complete_document():
    # As with blobs: write() defaults to everything, and the CLI flag's
    # default is where the json file loses the key.
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream)
    assert _only_finding(stream)["message"] == SENTENCE


def test_every_other_format_carries_the_sentence_whatever_messages_says():
    # text needs the predicate for its header column; SARIF requires
    # result.message. Neither reads the flag. Every registered format but
    # json, so a format added later cannot forget.
    for name in writers.FORMATS:
        if name == "json":
            continue
        stream = io.StringIO()
        writers.write(name, _document_with_a_finding(), stream, messages=False)
        assert SENTENCE in stream.getvalue(), name


def test_withholding_messages_does_not_mutate_the_document():
    document = _document_with_a_finding()
    writers.write("json", document, io.StringIO(), messages=False)
    assert document["results"][0]["report"]["response"]["findings"][0]["message"] == SENTENCE
```

- [ ] **Step 2: Run them to verify they fail**

Run: `/usr/bin/python3 -m pytest tests/test_cli_writers.py -q -p no:cacheprovider -k "messages or complete_document"`
Expected: `withholds_messages_unless_asked`, `keeps_messages_when_asked`, `every_other_format`, `does_not_mutate` FAIL with `TypeError: ... unexpected keyword argument 'messages'`; `defaults_to_the_complete_document` passes already.

- [ ] **Step 3: Implement in `http_security_test/cli/writers.py`**

- `_write_json(document, stream, blobs, messages)`: after the existing blob gate, `if not messages: document = run.without_messages(document)`. Two deep copies when both are off is acceptable.
- `_write_text(document, stream, blobs, messages)`: `del blobs, messages`, and extend the existing comment: the text report needs the predicate for its header column, so there is nothing for this policy to withhold either.
- `_write_sarif(document, stream, blobs, messages)`: `del messages`, with a comment: SARIF 2.1.0 requires `result.message`, so the sentence always travels.
- `write(name, document, stream, blobs=True, messages=True)`: pass `messages` through; extend the docstring with one sentence mirroring the `blobs` one, naming `--messages`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `/usr/bin/python3 -m pytest tests/test_cli_writers.py tests/test_cli_sarif.py tests/test_cli_text.py -q -p no:cacheprovider`
Expected: all pass

- [ ] **Step 5: Mutation check**

```sh
cp http_security_test/cli/writers.py "$SCRATCH/writers.py"
```

Mutation A: make `_write_json` ignore `messages`. Run Step 4. Expected: `withholds_messages_unless_asked` FAIL. Restore.
Mutation B: make `_write_text` apply `run.without_messages` when `messages` is false. Run Step 4. Expected: `every_other_format_carries_the_sentence` FAIL naming `text`. Restore:

```sh
cp "$SCRATCH/writers.py" http_security_test/cli/writers.py
```

Run Step 4 again. Expected: all pass. `ruff check .` clean.

### Task 3: the `--messages` flag and its plumbing

**Files:**
- Modify: `http_security_test/cli/options.py` (the output group, directly after the `--raw` argument near line 148)
- Modify: `http_security_test/cli/commands.py` (the two `writers.write(...)` calls near lines 249 and 253)
- Test: `tests/test_cli_scan.py`

**Interfaces:**
- Consumes: `writers.write(..., messages=...)` from Task 2.
- Produces: `args.messages`, a bool defaulting to `False`.

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_cli_scan.py`, after `test_json_to_stdout_suppresses_the_terminal_report`. `NO_RP` raises `rp-missing`, whose sentence is the one word `missing`, so each test asserts the findings list is non-empty before asserting about every member.

```python
def _findings_of(text_out):
    return json.loads(text_out)["results"][0]["report"]["response"]["findings"]


def test_json_omits_each_finding_message_by_default(capsys):
    commands.do_scan(
        parse(["scan", "-j", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings
    assert all("message" not in finding for finding in findings)


def test_messages_puts_the_sentence_back_in_json(capsys):
    commands.do_scan(
        parse(["scan", "-j", "--messages", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings
    assert all("message" in finding for finding in findings)
    assert {f["message"] for f in findings if f["code"] == "rp-missing"} == {"missing"}


def test_an_explicit_json_stdout_follows_the_same_default(capsys):
    # -o json:- is the long spelling of -j and goes through the same loop.
    commands.do_scan(
        parse(["scan", "-o", "json:-", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings
    assert all("message" not in finding for finding in findings)


def test_output_all_keeps_the_sentence_everywhere_but_json(tmp_path, capsys):
    prefix = str(tmp_path / "run")
    commands.do_scan(
        parse(["scan", "-oA", prefix, "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    text_file = (tmp_path / "run.txt").read_text(encoding="utf-8")
    assert "Referrer-Policy" in text_file and "missing" in text_file
    sarif_results = json.loads((tmp_path / "run.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert "Referrer-Policy: missing" in {r["message"]["text"] for r in sarif_results}
    json_findings = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))["results"][0]["report"]["response"]["findings"]
    assert json_findings
    assert all("message" not in finding for finding in json_findings)
    # The terminal is a renderer, not a writer, and never reads the flag.
    assert "missing" in capsys.readouterr().out
```

- [ ] **Step 2: Run them to verify they fail**

Run: `/usr/bin/python3 -m pytest tests/test_cli_scan.py -q -p no:cacheprovider -k "message or output_all_keeps or explicit_json"`
Expected: `messages_puts_the_sentence_back` fails at parse time (`SystemExit: 2`, unrecognized argument); the other three FAIL on the `all("message" not in ...)` assertion, because `write()` defaults to the complete document.

- [ ] **Step 3: Implement**

`http_security_test/cli/options.py`, directly after the `--raw` argument:

```python
    output.add_argument(
        "--messages",
        action="store_true",
        help="include each finding's message in json output; text and sarif always carry it",
    )
```

`http_security_test/cli/commands.py`: both `writers.write(...)` calls gain `messages=args.messages` beside `blobs=args.raw`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `/usr/bin/python3 -m pytest tests/test_cli_scan.py -q -p no:cacheprovider`
Expected: all pass

- [ ] **Step 5: Mutation check**

```sh
cp http_security_test/cli/commands.py "$SCRATCH/commands.py"
```

Remove `messages=args.messages` from the stdout call only. Run Step 4. Expected: `json_omits_each_finding_message_by_default` and `explicit_json_stdout` FAIL; `output_all_keeps` still passes (it uses the file path). Restore:

```sh
cp "$SCRATCH/commands.py" http_security_test/cli/commands.py
```

Run Step 4 again. Expected: all pass. `ruff check .` clean.

### Task 4: documentation, and the status lines

**Files:**
- Modify: `README.md` (the output option table near line 128)
- Modify: `CLAUDE.md` (the **CLI:** status paragraph near line 2381; the **Tests:** line near line 2399)

The design itself is already written: the dated amendment under *Output* in `docs/designs/2026-08-21-cli-contract.md`, its row in the flag table, and the paragraph after *One write-time exception* in CLAUDE.md. This task adds the user-facing and status lines only.

- [ ] **Step 1: README output table**

Add one row directly after the `--raw` row, aligned with the table:

```
| `--messages`     | include each finding's `message` sentence in the JSON file; text and SARIF always carry it |
```

- [ ] **Step 2: CLAUDE.md status paragraph**

In the **CLI:** paragraph, after "hints on a 4xx/5xx final status.", add: "Since 2026-12-17 the `json` writer omits each finding's `message` unless `--messages` is given (`run.without_messages()`, the sibling of the `--raw` filter); `text` and `sarif` always carry the sentence."

- [ ] **Step 3: Recount and update the Tests line**

```sh
/usr/bin/python3 -m pytest tests/ -q -p no:cacheprovider | tail -1
grep -h "^def test" tests/*.py | wc -l
grep -h "^def test" tests/test_cli_*.py | wc -l
```

Replace the three numbers in "**Tests:** 1252 passing across 686 test functions, 196 of them CLI." with the output. Expected: 14 more tests than before this plan (5 + 5 + 4), so 1266 passing, 700 functions, 210 CLI, unless another agent's work moved the baseline.

- [ ] **Step 4: Final verification**

```sh
ruff check .
/usr/bin/python3 -m pytest tests/ -q -p no:cacheprovider | tail -2
git status --short
```

Expected: ruff clean; every test passing; `git status` shows only the files this plan names plus whatever was already modified or untracked before it started (`.gitignore`, `CLAUDE.md`, `docs/designs/2026-08-21-cli-contract.md`, `http_security_test/catalog.py`, `http_security_test/reporting.py`, and the four scratch files `req.txt`, `resp.txt`, `hst.json`, `hst.json.txt`). Nothing is committed.
