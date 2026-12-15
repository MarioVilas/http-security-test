# Observatory ports, rules group: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the analyser half of the Observatory design, items 6, 5, 4 and 7 in that order:
- **Item 6:** XFO defects go quiet beside an enforcing `frame-ancestors`.
- **Item 5:** `rp-missing` drops to `note`, and `no-referrer-when-downgrade` earns a code.
- **Item 4:** a wildcard host is recognised however it is spelled, the `csp-plain-scheme` exemption narrows to `'strict-dynamic'`, and a nonce or hash browsers drop stops excusing `'unsafe-inline'` and earns `csp-invalid-nonce-hash`.
- **Item 7:** HSTS that covers a cookie de-escalates `cookie-no-secure`.

**Architecture:** Family-level rules stay in their family module (`csp.py`). Cross-header rules (XFO beside CSP, HSTS beside cookies) go in `response.py`, per CLAUDE.md's boundary. Every new or changed code goes through the existing tables: `FINDING_SEVERITY`, `CODE_HEADER`, `CODE_CONSEQUENCES` and `ESCALATABLE` in `findings.py`, and `MESSAGES` and `_DISPLAY` in `catalog.py`. Each one needs a corpus case in `tests/test_headers.py`, or the bijection tests pass vacuously.

**Tech Stack:** Python stdlib (core layer: stdlib only, plus the optional `hstspreload`), pytest, ruff.

**Spec:** `docs/designs/2026-12-15-observatory-ports.md`: sections 4–7, *Phasing* item 2, *Testing* (items 4, 6, 7), *Decided*, *Open* (both decided).

## Global Constraints

- **Codes.** The count goes 119 → 121: `rp-no-referrer-when-downgrade` (`warning`) and `csp-invalid-nonce-hash` (`warning`, escalatable to `error`). No other code is added. `csp-wildcard` and `csp-plain-scheme` take the new spellings, and no third wildcard code is created (spec §4: the combiner's unit is `(code, directive)`).
- **Ratings move:** `rp-missing` `warning` → `note`. Nothing else changes rating.
- **Analysers hold no prose.** Sentences live in `catalog.py`, and `data` is the contract. A level is always derivable from `data` (`identity()`'s docstring), so every per-finding level has its reason in `data`.
- **Core imports stdlib only** (`ipaddress` is fine). `hstspreload` is used only through `hsts.hstspreload`, which may be `None`.
- **Wildcard scheme rule:** only `http` and `https` count; `chrome-extension://*` and `data://*` stay silent. A wildcard host **with a path** (`https://*/static/`) stays silent.
- **Nonce/hash grammar**, verbatim from the spec: `base64-value = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )`, `hash-algorithm = "sha256" / "sha384" / "sha512"`, case-insensitive. `'sha-256-…'`, `'ed25519-…'` and `'sha1-…'` stay with `csp-invalid-keyword`. **A wrong-length but decodable digest is not malformed.**
- **The HSTS threshold for coverage** is "`_analyze_hsts()` raises none of `hsts-malformed`, `hsts-max-age-zero`, `hsts-max-age-short`" (spec *Decided*: a short max-age does not cover).
- **Snapshots are regenerated deliberately and the diff read**, with `UPDATE_MESSAGE_SNAPSHOT=1`, `UPDATE_CONSEQUENCES_SNAPSHOT=1`, `UPDATE_CLI_SNAPSHOT=1` and `UPDATE_SARIF_SNAPSHOT=1`, each with `-k snapshot`. Every line of the diff must be explained by the task.
- **Run tests with** `/usr/bin/python3 -m pytest tests/ -q -p no:cacheprovider` (the venv's python has no pytest). `ruff check .` must be clean. Do not run `ruff format`.
- **Never write to git.** Mutation tests back the file up to `/tmp/claude-1000/s/980052279952/scratchpad/` and `cp` it back. `./ref` is read-only.
- **Python 3.9 floor:** no `match`, and no `X | None` evaluated at runtime.

## Review Focus

1. **`frame-ancestors` with an empty value (`frame-ancestors;`).** It is present, so XFO is not read, and it allows nothing, so it is not a wildcard. It must suppress `xfo-invalid` and `xfo-missing`, and must not earn `csp-frame-ancestors-wildcard`. *Tests: Task 1, `test_an_empty_frame_ancestors_still_switches_xfo_off`; Task 3, a corpus case.*
2. **Upper-case spellings: `HTTPS://*`, `'NONCE-abc'`, `'SHA256-…'`.** CSP schemes and keywords are case-insensitive, and the new predicates must be too. *Tests: Task 3 and Task 4 parametrised cases.*
3. **A nonce/hash source with no closing quote (`'nonce-abc`).** Today it counts as a nonce because the prefix test ignores the end. Every engine rejects it (spec §4, "What every engine rejects"). It must stop excusing `'unsafe-inline'`, and it is rated `error` (fault `unterminated`). *Test: Task 4.*
4. **One cookie name sent twice, one copy covered and one not.** Findings dedupe by `(header, code, data)`, so two same-named cookies can collapse to one `cookie-no-secure`. The mitigation must apply only when **every** non-`Secure` cookie of that name is covered. *Test: Task 5, `test_a_name_with_one_uncovered_cookie_is_not_mitigated`.*
5. **A `Domain` value with a leading dot, upper case, or non-ASCII (`Domain=.Example.COM`, `Domain=bücher.example`).** Coverage compares normalised names. The preload query IDNA-encodes and must not raise: an encoding failure means "not covered". *Test: Task 5 parametrised cases.*

---

### Task 1: X-Frame-Options goes quiet beside an enforcing `frame-ancestors` (item 6)

**Files:**
- Modify: `http_security_test/response.py`: a new `_names_frame_ancestors(present)`, and `_suppress_redundant()`
- Modify: `http_security_test/catalog.py`: the `csp-frame-ancestors-wildcard` template
- Test: `tests/test_headers.py` (beside `test_allow_from_suppresses_nothing`), `tests/rendered_messages.txt`

**Interfaces:**
- Produces: `response._names_frame_ancestors(present) -> bool`. It is true when any **enforcing** policy (`_csp_policies(present)`) has a `frame-ancestors` key in `parse_csp()`, whatever its value, `*` and empty included. It is deliberately a separate predicate from `_restricts_framing()`, which keeps guarding `xfo-missing` unchanged: spec §6, "two predicates, because they are two questions".

- [ ] **Step 1: Write the failing tests**

```python
def test_frame_ancestors_switches_off_an_allow_from_xfo():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors *",
                           "x-frame-options": "ALLOW-FROM https://a.com"})
    assert codes == ["csp-frame-ancestors-wildcard"]  # XFO is present, so xfo-missing cannot fire

def test_frame_ancestors_switches_off_an_invalid_xfo():
    assert framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors 'none'",
                          "x-frame-options": "ALLOWALL"}) == []

def test_an_empty_frame_ancestors_still_switches_xfo_off():
    assert framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors",
                          "x-frame-options": "ALLOWALL"}) == []

def test_a_report_only_frame_ancestors_switches_nothing_off():
    codes = framing_codes({"content-security-policy": SAFE_CSP,
                           "content-security-policy-report-only": "frame-ancestors 'none'",
                           "x-frame-options": "ALLOW-FROM https://a.com"})
    assert "xfo-allow-from" in codes
```

Also add a wording test: `"exactly as if the directive were absent" not in MESSAGES["csp-frame-ancestors-wildcard"]`.

- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest tests/test_headers.py -q -p no:cacheprovider -k "frame_ancestors or framing or xfo"`. Expected: the new tests FAIL; the existing framing tests pass.

- [ ] **Step 3: Implement.**
  - In `_suppress_redundant()`, when `_names_frame_ancestors(present)` is true, add `xfo-allow-from` and `xfo-invalid` to `suppressed`. Extend the docstring: principle 5's mirror, where the test is *presence* because both engines stop reading XFO then (Chromium `AncestorThrottle::EvaluateXFrameOptions`, Firefox `FramingChecker.cpp`).
  - New template, exact copy: `"present but sets frame-ancestors to *, so any origin can frame the page, and X-Frame-Options cannot help: browsers stop reading it once frame-ancestors is present"`. Task 3 later replaces `*` with `{sources}`.

- [ ] **Step 4:** Regenerate the message snapshot and read its diff: exactly one changed sentence. Then run the full suite and `ruff check .`. Expected: all pass, clean.

- [ ] **Step 5: Mutation.** Back up `response.py`, drop the new `suppressed` lines, and check that `test_frame_ancestors_switches_off_an_invalid_xfo` FAILS. Restore with `cp`.

---

### Task 2: Referrer-Policy weaker than the default (item 5)

**Files:**
- Modify: `http_security_test/findings.py`: `FINDING_SEVERITY` (`rp-missing` → `note`, plus the new code as `warning`), `CODE_HEADER`, `CODE_CONSEQUENCES` (`("data-disclosure",)`)
- Modify: `http_security_test/catalog.py`: the new template, and `rp-unsafe-url` reworded
- Modify: `http_security_test/response.py`: `_analyze_rp()`
- Test: `tests/test_headers.py` (`ANALYZER_CASES`, a severity test), `tests/test_cli_scan.py` (the `WARNS` fixture), all four snapshots

**Interfaces:**
- Produces: code `rp-no-referrer-when-downgrade`, header `Referrer-Policy`, `data` `{}`.

- [ ] **Step 1: Write the failing tests.**

```python
# ANALYZER_CASES, beside the rp-unsafe-url rows
("Referrer-Policy", "no-referrer-when-downgrade", ["rp-no-referrer-when-downgrade"]),
("Referrer-Policy", "strict-origin-when-cross-origin, no-referrer-when-downgrade", ["rp-no-referrer-when-downgrade"]),
("Referrer-Policy", "no-referrer-when-downgrade, strict-origin-when-cross-origin", []),  # the last recognised token wins
("Referrer-Policy", "origin", []),
("Referrer-Policy", "origin-when-cross-origin", []),

def test_an_absent_referrer_policy_is_the_browser_default():
    assert headers.FINDING_SEVERITY["rp-missing"] == "note"
    assert headers.FINDING_SEVERITY["rp-no-referrer-when-downgrade"] == "warning"

def test_referrer_sentences_do_not_claim_every_engine_leaks_every_request():
    for code in ("rp-unsafe-url", "rp-no-referrer-when-downgrade"):
        assert "third-party" not in MESSAGES[code]
        assert "Firefox" in MESSAGES[code]
```

- [ ] **Step 2:** Run the suite. Expected: the new rows FAIL, and so does the completeness test (a template with no rated code, or the reverse).

- [ ] **Step 3: Implement.** In `_analyze_rp`, `effective == "no-referrer-when-downgrade"` returns the new finding. Exact copy:
  - `rp-unsafe-url`: `"present but set to unsafe-url, which sends the full URL, query string included, to other sites, over plaintext HTTP too: on navigation in every browser, and on subresource requests as well outside Firefox, which trims those to the origin"`
  - `rp-no-referrer-when-downgrade`: `"present but set to no-referrer-when-downgrade, weaker than the browser default: the full URL, query string included, goes to other sites over HTTPS, on navigation in every browser, and on subresource requests as well outside Firefox, which trims those to the origin"`

- [ ] **Step 4: Fix the CLI fixtures that leaned on the old rating.** In `tests/test_cli_scan.py`, `WARNS` becomes `HARDENED` with `("Referrer-Policy", "no-referrer-when-downgrade")` in place of `no-referrer`. That keeps it "exactly one warning", from the new code. Update the fixture comment. Grep `tests/` for any other test that counted on `rp-missing` being a warning and give each a one-line reason in the change.

- [ ] **Step 5:** Regenerate all four snapshots and read the diffs. They should show only the `rp-missing` level, the two sentences, the new code's consequence line, and the new rule in the SARIF rule list. Then the full suite and `ruff check .`.

---

### Task 3: A wildcard host however it is spelled (item 4, first half)

**Files:**
- Modify: `http_security_test/csp.py`: a new `_wildcard_host()`, `_analyze_csp()` (the wildcard, plain-scheme and frame-ancestors blocks)
- Modify: `http_security_test/response.py`: `_restricts_framing()`
- Modify: `http_security_test/catalog.py`: `csp-wildcard`, `csp-plain-scheme` and `csp-frame-ancestors-wildcard` templates and displays
- Test: `tests/test_headers.py`, `tests/rendered_messages.txt`

**Interfaces:**
- Produces: `csp._wildcard_host(source) -> Optional[str]`.
  - `"*"` for a host-part of exactly `*` with no scheme: `*`, `*:443`, `*:*`.
  - `"http"` or `"https"` for `http://*`, `https://*`, `https://*:*`, `https://*:443`, case-insensitive.
  - `None` for anything else: a quoted source, another scheme (`chrome-extension://*`, `data://*`), any path (`https://*/x`), `*.example.com`.
- Consumes: Task 1's `csp-frame-ancestors-wildcard` template, which this task rewrites again with `{sources}`.
- Data changes:
  - Each `csp-plain-scheme` `schemes` entry gains `"source"`, the source as written: `{"directive": ..., "scheme": "https:", "source": "https://*"}`. `scheme` keeps its current form (lowercased, with the colon).
  - `csp-frame-ancestors-wildcard` gains `{"sources": [<wildcard sources as written>]}`. It is in `CSP_CODE_DIRECTIVE`, so the combiner is unaffected.
  - `csp-wildcard` keeps `{"directives": [...]}`. `base-uri` can now appear in it.

- [ ] **Step 1: Write the failing tests** (`D = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"`):

```python
@pytest.mark.parametrize("source,expected", [
    ("*", "*"), ("*:443", "*"), ("*:*", "*"),
    ("https://*", "https"), ("HTTPS://*", "https"), ("http://*:*", "http"), ("https://*:8443", "https"),
    ("chrome-extension://*", None), ("data://*", None), ("https://*/static/", None),
    ("*.example.com", None), ("'self'", None), ("https:", None),
])
def test_wildcard_host_spellings(source, expected):
    assert csp._wildcard_host(source) == expected

# ANALYZER_CASES
("Content-Security-Policy", D + "; script-src https://*", ["csp-plain-scheme"]),
("Content-Security-Policy", D + "; img-src *:*", ["csp-wildcard"]),
("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri *", ["csp-wildcard"]),
("Content-Security-Policy", D + "; script-src chrome-extension://*", []),
("Content-Security-Policy", D + "; img-src data://*", []),
("Content-Security-Policy", D + "; script-src https://*/static/", []),
("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors https://*", ["csp-frame-ancestors-wildcard"]),
("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors", []),
# a nonce no longer exempts a scheme; only 'strict-dynamic' does
("Content-Security-Policy", D + "; script-src 'nonce-r4nd0mV4lue=' https:", ["csp-plain-scheme"]),
("Content-Security-Policy", D + "; script-src 'nonce-r4nd0mV4lue=' 'strict-dynamic' https:", []),

def test_https_wildcard_and_https_scheme_are_one_claim_across_policies():
    findings = csp._analyze_csp_all([D + "; script-src https:", D + "; script-src https://*"])
    assert [f.code for f in findings] == ["csp-plain-scheme"]
    assert {e["directive"] for e in findings[0].data["schemes"]} == {"script-src"}

@pytest.mark.parametrize("other", ["script-src https:", "script-src https://*"])
def test_self_beside_either_spelling_reports_nothing(other):
    assert csp._analyze_csp_all([D + "; " + other, D + "; script-src 'self'"]) == []

def test_a_scheme_wildcard_frame_ancestors_earns_no_xfo_suppression():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors https://*"})
    assert codes == ["csp-frame-ancestors-wildcard", "xfo-missing"]

def test_a_specific_frame_ancestors_does_neither():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors https://example.com"})
    assert codes == []
```

Correct the expected lists after a first run wherever an unrelated, already-existing code also fires. Keep each assertion about the codes this task changes.

- [ ] **Step 2:** Run. Expected: the new cases FAIL. The `'nonce-…' https:` case fails because today the nonce exempts it.

- [ ] **Step 3: Implement.**
  - **`csp-wildcard`:** reads `FETCH_DIRECTIVES | {"base-uri"}` and fires when `_wildcard_host(s) == "*"`.
  - **The plain-scheme loop:** collects `(candidate, scheme_token, source)` triples, where `scheme_token` is `source.lower()` for a bare scheme in `CSP_XSS_SCHEMES` and `_wildcard_host(source) + ":"` for a scheme wildcard.
  - **The exemption:** becomes `name.startswith("script-") and _has_keyword(sources, "'strict-dynamic'")`. Replace its comment with the spec's reason: a nonce or hash switches off `'unsafe-inline'`, and only `'strict-dynamic'` switches off the allowlist.
  - **`frame-ancestors`:** `wild = [s for s in frame_ancestors if _wildcard_host(s)]`. Fire with `{"sources": wild}` when non-empty. `response._restricts_framing()` uses the same test: `bool(sources) and not any(_wildcard_host(s) for s in sources)`.
  - **`csp-wildcard` template:** `"present but uses a wildcard host in {directives}, {effect}"`, with a `_DISPLAY` function supplying `effect`:
    - fetch directives only: `"allowing content from any origin"`;
    - `base-uri` only: `"so an injected <base> tag can point every relative URL at any origin"`;
    - both: `"allowing content from any origin, and letting an injected <base> tag point every relative URL anywhere"`.
  - **`csp-plain-scheme` template:** `"present but allows {schemes}, which admits a whole scheme rather than a host: every host on the web for http and https, any attacker-authored payload for data:"`. `_scheme_pairs` renders `item["source"]`.
  - **`csp-frame-ancestors-wildcard`:** `"present but sets frame-ancestors to {sources}, so any origin can frame the page, and X-Frame-Options cannot help: browsers stop reading it once frame-ancestors is present"`.

- [ ] **Step 4:** Regenerate the message snapshot and read the diff: three templates changed, plus new rendered variants. Then the full suite and `ruff check .`.

- [ ] **Step 5: Mutations, each restored with `cp`.**
  - `_wildcard_host` accepts any scheme: the `chrome-extension://*` case must FAIL.
  - Restore the nonce exemption: the `'nonce-…' https:` case must FAIL.
  - `_restricts_framing` back to `"*" in sources`: `test_a_scheme_wildcard_frame_ancestors_earns_no_xfo_suppression` must FAIL.

---

### Task 4: A nonce or hash browsers drop excuses nothing (item 4, second half) + the corpus diff

**Files:**
- Modify: `http_security_test/csp.py`: a new `_nonce_hash_fault()`, `_ignores_unsafe_inline()`, `_is_weak_nonce()`, `_analyze_syntax()`, `CSP_SYNTAX_CODES`
- Modify: `http_security_test/findings.py`: `FINDING_SEVERITY` (`warning`), `CODE_HEADER`, `CODE_CONSEQUENCES` (`("xss",)`), `ESCALATABLE`
- Modify: `http_security_test/catalog.py`: the template plus a `_DISPLAY` entry; `csp-unsafe-inline` stays as worded (see Step 3)
- Test: `tests/test_headers.py`, all four snapshots

**Interfaces:**
- Produces:
  - `csp._nonce_hash_fault(source) -> Optional[str]`. It returns `None` for a source that is not a quoted nonce/hash at all, **or** for one every browser honours. To tell the two apart, callers ask `csp._is_nonce_hash(source) -> bool`, which is a prefix test on `NONCE_HASH_PREFIXES` after an optional leading `'`.
  - Fault vocabulary:
    - **unreadable, rated `error`:** `"empty"`, `"character"` (outside both base64 alphabets and `=`), `"unterminated"` (no closing `'`);
    - **readable but not the grammar, rated `warning`:** `"padding"` (`=` not trailing, or more than two), `"length"` (a hash whose length without padding is 1 mod 4), `"alphabet"` (a hash mixing `+/` with `-_`).
  - Code `csp-invalid-nonce-hash`, header `Content-Security-Policy`. `data` is `{"sources": [{"source": "'nonce-'", "fault": "empty"}, ...]}`, sorted by source. The level is `"error"` if any entry's fault is unreadable, else `"warning"`, always passed explicitly. It goes in `CSP_SYNTAX_CODES`: a syntax defect of one policy's text.
- Consumes: nothing from Task 3, but both edit `_analyze_csp`. Run after Task 3.

- [ ] **Step 1: Write the failing tests.**

```python
UI = D + "; script-src 'self' 'unsafe-inline' "

@pytest.mark.parametrize("source,fault", [
    ("'nonce-'", "empty"), ("'nonce-ab!cd'", "character"), ("'sha256-'", "empty"),
    ("'sha256-ab!cd'", "character"), ("'nonce-abc", "unterminated"),
    ("'nonce-ab=cd'", "padding"), ("'nonce-abc==='", "padding"),
    ("'sha256-abcde'", "length"), ("'sha256-ab+_'", "alphabet"),
    ("'NONCE-r4nd0mV4lue='", None), ("'SHA256-" + "A" * 43 + "='", None),
    ("'sha256-" + "A" * 27 + "='", None),   # wrong length for sha256, decodable: not malformed
    ("'self'", None), ("'sha1-abc='", None),  # not a nonce/hash here; sha1 stays csp-invalid-keyword
])
def test_nonce_hash_faults(source, fault):
    assert csp._nonce_hash_fault(source) == fault

@pytest.mark.parametrize("source,level", [
    ("'nonce-'", "error"), ("'nonce-ab!cd'", "error"), ("'sha256-'", "error"), ("'sha256-ab!cd'", "error"),
    ("'nonce-ab=cd'", "warning"), ("'sha256-abcde'", "warning"),
])
def test_a_dropped_nonce_or_hash_leaves_unsafe_inline_live(source, level):
    findings = {f.code: f for f in csp._analyze_csp(UI + source)}
    assert "csp-unsafe-inline" in findings
    assert findings["csp-invalid-nonce-hash"].level == level
    assert "csp-nonce-weak" not in findings   # absent, not weak

def test_a_wrong_length_digest_still_excuses_unsafe_inline():
    codes = [f.code for f in csp._analyze_csp(UI + "'sha256-" + "A" * 27 + "='")]
    assert "csp-unsafe-inline" not in codes and "csp-invalid-nonce-hash" not in codes

def test_a_short_honoured_nonce_is_still_weak():
    codes = [f.code for f in csp._analyze_csp(UI + "'nonce-abc'")]
    assert "csp-nonce-weak" in codes and "csp-invalid-nonce-hash" not in codes
```

Add `("Content-Security-Policy", UI + "'nonce-'", ["csp-unsafe-inline", "csp-invalid-nonce-hash"])` and a warning-tier row to `ANALYZER_CASES`, so the bijections see the code at both levels. Correct the order after the first run.

- [ ] **Step 2:** Run. Expected: FAIL (`AttributeError: _nonce_hash_fault`).

- [ ] **Step 3: Implement.**
  - **`_ignores_unsafe_inline()`** counts a nonce/hash only when `_is_nonce_hash(s) and _nonce_hash_fault(s) is None`; `'strict-dynamic'` is unchanged. Docstring: all three engines decide from the parsed list after dropping what failed (Chromium `AllowAllInline()`, Firefox `allowsAllInlineBehavior()`, WebKit `allowInline()`), and one engine dropping it is enough (spec *Decided*).
  - **`_is_weak_nonce()`** skips any source with a fault.
  - **`_is_invalid_keyword()`** is unchanged: `'nonce-'` still counts as a known prefix there, because "read as a hostname" is not what happens to it.
  - **Template:** `"present but lists {sources}, which a browser drops rather than reads as a nonce or hash, so it allows nothing and no longer cancels 'unsafe-inline' beside it"`. The display renders each entry as `"<source> (<fault>)"`, joined with `", "`.
  - **`csp-unsafe-inline`'s sentence** already says "defeating most of the cross-site scripting protection a policy provides" and claims nothing about every browser, so it stays.

- [ ] **Step 4:** Regenerate all four snapshots and read the diffs. Then the full suite and `ruff check .`.

- [ ] **Step 5: Mutations, each restored with `cp`.**
  - `_ignores_unsafe_inline` back to the prefix test: `test_a_dropped_nonce_or_hash_leaves_unsafe_inline_live` must FAIL.
  - Drop the `"length"` rule: the `'sha256-abcde'` cases must FAIL.

- [ ] **Step 6: The corpus diff** (spec *Testing*, item 4). The old analyser is `git archive 6f399ef http_security_test | tar -x -C /tmp/claude-1000/s/980052279952/scratchpad/old`, a read-only extraction. Write a script in the scratchpad, run with `-I`, that:
  1. reads `ref/documentation/www-project-secure-headers/subprojects/data/data.db` read-only (`file:...?mode=ro`);
  2. groups every `content-security-policy` value per domain and splits each with `split_policies`;
  3. runs old and new `_analyze_csp_all` on that list;
  4. counts, per code, the domains that gained or lost it.

  Expected, from the spec's prototype numbers:
  - `csp-plain-scheme` is gained on about 24 domains from the wildcard host plus about 88 from the narrowed exemption. The two were measured separately, so report the union and both components.
  - `csp-wildcard` on `base-uri`: 29 domains.
  - `csp-frame-ancestors-wildcard`: 25 domains (24 plus one `http://*:*`).
  - `csp-unsafe-inline`: calyxinstitute.org.
  - `csp-invalid-nonce-hash`: calyxinstitute.org and molendatabase.nl, plus any engine-specific spellings nobody had counted.
  - `csp-nonce-weak` is lost on those two.

  Read every domain outside these sets by hand and record it in the task's report. A count that misses the prototype's by more than the overlap explains is a STOP: report it before continuing.

---

### Task 5: HSTS that covers a cookie (item 7)

**Files:**
- Modify: `http_security_test/response.py`: a new `_hsts_covers()`, `_mitigate_cookie_secure()`, and the call in `analyze()`
- Modify: `http_security_test/catalog.py`: the `cookie-no-secure` template and its display
- Test: `tests/test_headers.py` (`COOKIE_CASES` gains a mitigated case), `tests/test_cookies.py`, the message snapshot

**Interfaces:**
- Produces:
  - `response.PRELOAD_PROBE_LABEL = "hsts-coverage-probe"`. Asking `in_hsts_preload(PRELOAD_PROBE_LABEL + "." + D)` answers "does a preloaded entry cover `D`'s subtree" (spec §7, checked against 95 543 entries).
  - `response._hsts_covers(present, secure, host, domain) -> bool`. `domain` is `None` for a host-only cookie, else the cookie's `Domain` attribute.
  - `response._mitigate_cookie_secure(findings, present, secure, host) -> list`. This returns `findings` with each covered `cookie-no-secure` rewritten as `level="note"` and `data["mitigations"] = ["hsts"]`, and everything else unchanged.
- `_hsts_covers` rule (spec §7):
  - False unless all of these hold:
    - `secure is True`;
    - `host` is not an IP literal (`ipaddress.ip_address(host)` raises);
    - `_sole_value(present, "Strict-Transport-Security")` is not `None`;
    - `_analyze_hsts(value)` emits none of `hsts-malformed`, `hsts-max-age-zero` or `hsts-max-age-short`.
  - Then:
    - **Host-only cookie** (`domain is None`): True.
    - **`Domain=D`**, normalised by stripping a leading `.` and lowercasing: True if `D == host` and `includesubdomains` is in `hsts._parse_directives(value)`.
    - Otherwise True if `hsts.hstspreload` is not `None` and `in_hsts_preload(PRELOAD_PROBE_LABEL + "." + D.encode("idna").decode("ascii"))`. An encoding error means False.
- `_mitigate_cookie_secure` rule:
  - Skip findings already at `error`; those come from typo evidence, and spec §7 says a misspelling is never mitigated.
  - Mitigate a finding only if **every** parsed cookie (`cookies.parse_cookies(present)`) with that name and no `secure` attribute is covered.

- [ ] **Step 1: Write the failing tests** (`HSTS = "max-age=31536000"`, `HSTS_SUB = HSTS + "; includeSubDomains"`; `level_of` from findings):

```python
def _no_secure(present, url="https://example.com/"):
    return [f for f in headers.analyze(_ex(present, url=url)) if f.code == "cookie-no-secure"]

@pytest.mark.parametrize("cookie,hsts,mitigated", [
    ("sid=x", HSTS, True),                                  # host-only, HSTS here
    ("sid=x", HSTS_SUB, True),
    ("sid=x; Domain=example.com", HSTS, False),             # siblings not covered without includeSubDomains
    ("sid=x; Domain=example.com", HSTS_SUB, True),          # response came from D itself
    ("sid=x; Domain=.Example.COM", HSTS_SUB, True),         # normalised
    ("sid=x", "max-age=600", False),                        # short max-age covers nothing
    ("sid=x", "max-age=0", False),
    ("sid=x", "max-age=abc", False),
])
def test_hsts_coverage_cells(cookie, hsts, mitigated): ...
    # one cookie-no-secure finding; mitigated -> level "note" and data["mitigations"] == ["hsts"];
    # not mitigated -> level "warning", no "mitigations" key

def test_a_parent_domain_is_covered_only_by_preload(): ...
    # https://www.example.com/, cookie Domain=example.com, HSTS_SUB:
    # not mitigated without the package; mitigated under
    # mock.patch.object(hsts, "hstspreload", FakePreloadList(response.PRELOAD_PROBE_LABEL + ".example.com"))

def test_a_non_ascii_domain_does_not_raise(): ...  # Domain=bücher.example on https://www.bücher.example/ -> no exception

def test_an_ip_host_is_never_covered(): ...         # https://192.0.2.1/ and https://[2001:db8::1]/ with HSTS -> warning
def test_plaintext_is_never_covered(): ...          # http://example.com/ with HSTS -> warning
def test_a_misspelt_secure_stays_an_error(): ...    # "sid=x; Secrue" with HSTS -> level "error", no mitigations
def test_a_name_with_one_uncovered_cookie_is_not_mitigated(): ...
    # ["sid=x", "sid=y; Domain=example.com"] on https://example.com/ with HSTS (no includeSubDomains) -> not mitigated
def test_repeated_disagreeing_hsts_covers_nothing(): ...  # two different HSTS values -> _sole_value None -> warning
```

Add one mitigated case to `COOKIE_CASES`: `({"Set-Cookie": ["sid=x"], "Strict-Transport-Security": HSTS}, "https://example.com/")`. That way the snapshot renders the mitigated sentence.

- [ ] **Step 2:** Run. Expected: the mitigated cells FAIL; the not-mitigated cells pass already. That is expected, because they pin today's behaviour.

- [ ] **Step 3: Implement.** In `analyze()`: `findings.extend(_mitigate_cookie_secure(cookies.analyze_cookies(present, trustworthy, host), present, secure, host))`.

  The `cookie-no-secure` template becomes `"{cookie} has no Secure attribute, so {exposure}"`. Its display composes `_cookie_subject` with `exposure`:
  - without mitigations: `"the browser will send it over plaintext HTTP to this host"`, so today's sentence is unchanged;
  - with them: `"only Strict-Transport-Security keeps it off plaintext HTTP, and only in browsers that have already seen that policy"`.

- [ ] **Step 4:** Regenerate the message snapshot. Diff: one new sentence. Then the full suite and `ruff check .`.

- [ ] **Step 5: Mutations, each restored with `cp`.**
  - Drop the `D == host` branch: the `Domain=example.com` + `HSTS_SUB` cell must FAIL.
  - Drop the every-cookie rule: `test_a_name_with_one_uncovered_cookie_is_not_mitigated` must FAIL.
  - Accept `hsts-max-age-short`: the `max-age=600` cell must FAIL.

---

### Task 6: Record what landed

**Files:**
- Modify: `CLAUDE.md`
  - **Parked:** the Observatory entry's four analyser bullets move out. Item 7's `cookie-no-secure` paragraph and the XFO paragraph go to **Deliberately decided**, each as a short entry with its engine citations, which are already in the Parked text: keep them. The entry heading becomes "all seven built".
  - **Status:** "119 codes (48 error / 26 warning / 45 note)" becomes **121 (48 / 27 / 46)**, and the consequence count becomes "75 codes carry at least one consequence slug, 46 carry `()`". Check both against `FINDING_SEVERITY` and `CODE_CONSEQUENCES` with a one-line Python count before writing them. Update the test totals.
  - **Principle 5:** one sentence noting its mirror, XFO's *presence* test beside `frame-ancestors`.
- Modify: `docs/designs/2026-12-15-observatory-ports.md`. Status: all seven implemented. Paste the corpus-diff results from Task 4 Step 6 under §4 *Measured*, as "re-measured against the implementation".

- [ ] **Step 1:** Make the edits, asserting each anchor is unique before replacing (CLAUDE.md, "Scripted edits fail silently").
- [ ] **Step 2:** Run the full suite and `ruff check .`.
