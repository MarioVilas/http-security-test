# Observatory ports, fetch group: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land items 1–3 of the Observatory design, all in `cli/`. Item 1: `-H` headers are withheld when a redirect leaves https for http. Item 2: one cookie jar per target, seeded from `-H 'Cookie: …'`. Item 3: a stderr hint when the final status is 4xx or 5xx.

**Architecture:** `_Chain` (the redirect handler in `cli/live.py`) starts remembering the last request it built and strips `-H` headers on a downgrade. `fetch()` builds the request record from that last request rather than from `options`, which both items need. A per-target `CookieJar` with a strict policy is added to the opener. New facts (`Hop.withheld`, `Run.cookie_verbatim`) travel to `commands.py`, which prints the stderr lines. `withheld` also enters the run document as an optional hop key.

**Tech Stack:** Python stdlib only (`urllib.request`, `http.cookiejar`, `http.server`, `ssl`), pytest, ruff.

**Spec:** `docs/designs/2026-12-15-observatory-ports.md`, sections 1–3, *Phasing* item 1, *Testing* (items 1 and 2), *Decided* (first two bullets).

## Global Constraints

- Standard library only. No new dependency, not even in tests (the TLS fixture is a checked-in PEM, not generated at test time).
- Python floor 3.9 (the release workflow tests 3.9–3.11). No `match`, and no `X | None` evaluated at runtime.
- Nothing outside `cli/` changes. Layering: `test_imports_only_ever_run_downhill` must stay green.
- **Never write to git.** No `add`/`commit`/`stash`/`checkout -- <path>`/`restore`. The human commits. Mutation tests back the file up to `/tmp/claude-1000/s/980052279952/scratchpad/` and `cp` it back.
- `ruff check` clean; do not run `ruff format`.
- Every new source file carries the GPL-3.0-or-later notice (the PEM fixture is data, not source).
- No test touches the network except loopback `http.server`. That exception is already recorded in CLAUDE.md.
- The run document gains one **optional** hop key, `withheld` (an int), written only when it is non-zero, as `refused` is written only when it applies. The change is additive, so `SCHEMA_VERSION` stays 1 (consumers ignore keys they do not know). `test_hops_serialise_with_wire_names` must pass unmodified, because a hop that withheld nothing gains no key. SARIF carries it with no change to `sarif.py`, since `properties.hops` is `source["hops"]` verbatim.
- A `Cookie` header is **not** reproduced byte for byte (decided 2026-12-15, overriding spec §2). The jar is kept unless it would lose a `name=value` pair, which in practice means a repeated name. A tester who needs exact bytes gets a raw-request input later, not a jar that refuses to normalise.
- stderr lines name the hop and a count, **never a header name or value** (spec §1).
- Exit codes are unchanged by all three items.
- Flag name, verbatim from the spec: `--send-headers-over-http`.
- Item 3 sentence, verbatim from the spec: `"%s: HTTP %s -- the headers analysed are this error response's, which may differ from the application's"`.
- Cookie policy, verbatim from the spec: `DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)`.

## Review Focus

1. **A lower-case `-H 'cookie: a=1'`.** It must seed the jar exactly as `Cookie:` does. Header names are case-insensitive, and a tester types whatever they type. *Test: Task 2, `test_a_lowercase_cookie_header_seeds_the_jar`.*
2. **`-H 'Cookie: a=1;b=2'` (no space after the semicolon).** It seeds the jar, goes out as `a=1; b=2`, and prints no note: the pairs are intact, and only the spacing changed. *Test: Task 2, `test_respelling_alone_keeps_the_jar`.*
3. **Empty pieces: `a=1;;b=2`, a trailing `;`, `Cookie:` with no value.** An empty piece is skipped, never seeded as an empty-named cookie, and an empty header seeds nothing and still gets the jar. *Test: Task 2, `test_empty_cookie_pieces_are_skipped`.*
4. **`-H 'User-Agent: x'` across a downgrade.** urllib stores both under `User-agent`, so withholding the `-H` one would strip the agent entirely. It must come back as the `-A` value, never be absent. *Test: Task 1, `test_a_downgrade_restores_the_configured_user_agent`.*
5. **http → https → http.** The second leg is an https → http hop, so it withholds, even though the target was typed `http://`. "A target typed http:// still gets them" covers its first request only. *Test: Task 1, `test_withheld_headers_stay_withheld_and_an_http_target_keeps_its_own`.*

---

### Task 1: Withhold `-H` headers on an https → http redirect

**Files:**
- Create: `tests/loopback.pem` (self-signed cert + key in one file, CN `127.0.0.1`)
- Modify: `http_security_test/cli/live.py` (`Options`, `_Chain`, `build_opener`, `request_headers`, `raw_request`, `fetch`)
- Modify: `http_security_test/cli/outcome.py` (`Hop`)
- Modify: `http_security_test/cli/run.py` (`_hop`), `http_security_test/cli/text.py` (`_source_lines`)
- Modify: `http_security_test/cli/options.py` (`--send-headers-over-http` in the `request` group)
- Modify: `http_security_test/cli/commands.py` (pass the flag; print one line per withholding hop)
- Test: `tests/test_cli_live.py`, `tests/test_cli_scan.py`, `tests/test_cli_run.py`, `tests/test_cli_text.py`, `tests/test_cli_sarif.py`

**Interfaces:**
- Produces:
  - `live.Options` gains a last field `send_headers_over_http`, `defaults=(False,)`. Existing keyword constructions keep working.
  - `outcome.Hop` = `"origin code destination followed refused withheld"`, `defaults=(True, None, 0)`. `withheld` is an int: how many `-H` headers this hop dropped.
  - `run._hop()` writes `"withheld": n` when `hop.withheld` is non-zero. `text._source_lines()` appends `"   (withheld: %d -H header(s))"` to that hop's line, after any `refused` suffix.
  - `live._Chain(patterns, follow=True, limit=10, withhold=(), user_agent=None)`. `withhold` holds urllib-capitalised header names (`name.strip().capitalize()`). `_Chain.last` is the most recent `urllib.request.Request` it returned, or `None`.
  - `live.request_headers(url, options, sent=None) -> tuple[(name, value), ...]` and `live.raw_request(url, options, sent=None) -> str`. `sent` is the `urllib.request.Request` actually sent last. `None` means "everything in options", today's behaviour.
- Consumes: nothing new.

- [ ] **Step 1: Create the TLS fixture**

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj /CN=127.0.0.1 \
  -keyout /tmp/claude-1000/s/980052279952/scratchpad/k.pem -out /tmp/claude-1000/s/980052279952/scratchpad/c.pem
cat /tmp/claude-1000/s/980052279952/scratchpad/c.pem /tmp/claude-1000/s/980052279952/scratchpad/k.pem > tests/loopback.pem
```

The client fetches with `insecure=True`, so expiry and the name never matter. A private key in a test fixture is normal here: it protects nothing.

- [ ] **Step 2: Add a loopback helper to `tests/test_cli_live.py` and write the failing tests**

Helper, used by Tasks 1 and 2: `_serve(routes, tls=False)` is a context manager yielding the base URL (`http://127.0.0.1:PORT` or `https://…`). It runs a `ThreadingHTTPServer` with daemon threads. `routes` maps a path to `(status, [(name, value), ...])`. Every request is appended to a list `received` (`(path, {lower-name: value})`) exposed on the yielded object. TLS wraps the socket with `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` and `load_cert_chain("tests/loopback.pem")`, resolved relative to `__file__`. Shutdown and join go in `finally`, as `test_max_redirects_above_ten_is_honoured_past_urllibs_own_ceiling` does.

```python
def test_a_redirect_to_plaintext_withholds_every_extra_header():
    # Reproduces the leak first: before the fix the plaintext server receives both.
    with _serve({"/x": (200, [])}) as plain, _serve({"/": (302, [("Location", plain.url + "/x")])}, tls=True) as tls:
        options = OPTIONS._replace(insecure=True, patterns=("127.0.0.1",),
                                   headers=["Authorization: Bearer s3cret", "X-Api-Key: k"])
        facts, item = live.fetch(tls.url + "/", options)[0]
    path, got = plain.received[-1]
    assert "authorization" not in got and "x-api-key" not in got
    assert got["user-agent"] == "test-agent"
    assert facts.hops[-1].withheld == 2
    names = {n.lower() for n, _ in item.request.headers}
    assert "authorization" not in names and "x-api-key" not in names   # the record does not lie

def test_send_headers_over_http_restores_the_old_behaviour(): ...
    # same servers, send_headers_over_http=True -> got["authorization"] == "Bearer s3cret", withheld == 0

def test_an_https_to_https_redirect_keeps_the_headers(): ...
    # _Chain unit test: https://example.com/ -> https://www.example.com/, Authorization survives, withheld == 0

def test_withheld_headers_stay_withheld_and_an_http_target_keeps_its_own(): ...
    # _Chain unit test, patterns ("example.com",):
    # http://example.com/ -> http://example.com/a keeps Authorization (withheld 0);
    # https://example.com/ -> http://example.com/b drops it (withheld 1);
    # feeding that new request through http://example.com/b -> https://example.com/c: still absent, withheld 0

def test_a_downgrade_restores_the_configured_user_agent(): ...
    # _Chain(withhold=("User-agent",), user_agent="cfg"): request carrying User-agent "from-H"
    # https -> http: new request's get_header("User-agent") == "cfg"

def test_the_request_record_matches_what_the_server_received():
    # plain loopback, /a 302 -> /b, headers=["X-Test: yes"]
    # for every (name, value) in item.request.headers: received["/b"][name.lower()] == value
    # and every received header except accept-encoding and connection is in the record
```

In `tests/test_cli_scan.py`:

```python
def test_a_withheld_hop_is_reported_by_count_never_by_name(capsys):
    hop = outcome.Hop("https://a.test/", 302, "http://a.test/x", True, None, 2)
    commands.do_scan(parse(["scan", "-H", "Authorization: Bearer s3cret", "https://a.test/"]),
                     source=source_of(ok("https://a.test/", hops=(hop,))))
    err = capsys.readouterr().err
    assert "http://a.test/x" in err and "2" in err
    assert "Authorization" not in err and "s3cret" not in err

def test_send_headers_over_http_reaches_the_fetcher(capsys): ...
    # capture the options the fake source receives; .send_headers_over_http is True with the flag, False without
```

In `tests/test_cli_run.py`, `tests/test_cli_text.py` and `tests/test_cli_sarif.py`:

```python
def test_a_withholding_hop_records_the_count():
    hops = (outcome.Hop("https://a/", 302, "http://a/x", True, None, 2),)
    assert run.analysed(_facts(hops=hops), REPORT)["source"]["hops"][0]["withheld"] == 2

def test_a_withholding_hop_is_annotated_on_the_terminal(): ...
    # a document whose hop carries "withheld": 2 renders a line containing "(withheld: 2 -H header(s))"

def test_sarif_carries_withheld_on_the_hop(): ...
    # through sarif.log(), the webRequest's properties["hops"][0]["withheld"] == 2
```

- [ ] **Step 3: Run them and see them fail**

Run: `python -m pytest tests/test_cli_live.py tests/test_cli_scan.py -q`
Expected: the new tests FAIL. The first one fails on `"authorization" not in got`, which is the leak reproduced. Old tests pass.

- [ ] **Step 4: Implement**

- `Hop`: add `withheld` as above.
- `_Chain.redirect_request`: after the existing refusal checks, call `super()`. If `urlsplit(origin).scheme == "https"` and `urlsplit(newurl).scheme == "http"`, delete every name in `self.withhold` present in `new.headers`. If `self.user_agent` is set, set `new.headers["User-agent"] = self.user_agent`. Append the `Hop` with `withheld=` that count. Set `self.last = new` and return it. The refusal paths leave `last` alone.
- `build_opener`: `withhold = () if options.send_headers_over_http else tuple(h.partition(":")[0].strip().capitalize() for h in options.headers)` and `user_agent=options.user_agent`.
- `request_headers(url, options, sent=None)`: Host, then User-Agent as today. Then each `-H` pair, kept only if `sent is None or sent.has_header(name.capitalize())`. Task 2 adds the jar's `Cookie` here.
- `raw_request(url, options, sent=None)` passes `sent` through.
- `fetch`: `sent = chain.last if chain is not None and chain.last is not None else request`, passed to both record builders.
- `options.py`: `request.add_argument("--send-headers-over-http", action="store_true", help="keep sending -H headers after a redirect from https to http")`.
- `commands.py`: pass `send_headers_over_http=args.send_headers_over_http`. After a successful fetch, for each hop with `withheld`, print `"%s: redirect to %s leaves https for http -- %d -H header(s) withheld (--send-headers-over-http sends them)" % (facts.target, hop.destination, hop.withheld)` to stderr.

- [ ] **Step 5: Run the whole suite**

Run: `python -m pytest tests/ -q && ruff check .`
Expected: all pass (958 + new). `test_hops_serialise_with_wire_names` is unmodified and green. ruff is clean.

- [ ] **Step 6: Mutation-test the guard**

Back up `live.py` to the scratchpad. Delete the header-removal loop, then run `python -m pytest tests/test_cli_live.py -q -k "withhold or plaintext"`. Expected: FAIL. `cp` the backup back and rerun. Expected: PASS.

- [ ] **Step 7: Leave uncommitted.** Report the diff to the human.

---

### Task 2: One cookie jar per target, seeded from `-H 'Cookie: …'`

**Files:**
- Modify: `http_security_test/cli/live.py` (`new_jar`, `cookie_header`, `seed_jar`, `build_opener`, `request_headers`, `fetch`)
- Modify: `http_security_test/cli/outcome.py` (`Run`)
- Modify: `http_security_test/cli/commands.py` (one stderr line on fallback)
- Test: `tests/test_cli_live.py`, `tests/test_cli_scan.py`

**Interfaces:**
- Consumes: `_serve` and `_Chain.last` / `request_headers(…, sent)` from Task 1.
- Produces:
  - `live.new_jar() -> http.cookiejar.CookieJar` under the spec's policy.
  - `live.cookie_header(headers) -> str | None` returns the value of the **last** `-H` whose name is `cookie`, case-insensitively, stripped. It is the last because urllib's `add_header` keeps only the last today.
  - `live._cookie_pairs(header) -> list[(name, value-or-None)]` splits on `;`, strips each piece, skips empty ones, and partitions on the first `=`. A piece with no `=` is `(piece, None)`.
  - `live.seed_jar(target, header) -> CookieJar | None` returns `None` when the jar's rendering for `target`, run back through `_cookie_pairs`, differs from `_cookie_pairs(header)`. That means a pair was lost.
  - `live.build_opener(options, jar=None)`: adds `urllib.request.HTTPCookieProcessor(jar)` when `jar` is not `None`. It still returns `(opener, chain)`.
  - `outcome.Run` gains last field `cookie_verbatim`, `defaults=((), None, False)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_cookie_set_on_a_redirect_is_sent_on_the_next_hop():
    # plain loopback: /a -> 302 Location /b, Set-Cookie "s=1; Path=/"; /b -> 200
    # received["/b"]["cookie"] == "s=1"

def test_a_seeded_cookie_is_replaced_by_a_set_cookie_of_its_name():
    # headers=["Cookie: s=old; k=v"], same routes: received["/a"]["cookie"] == "s=old; k=v",
    # received["/b"]["cookie"] == "s=1; k=v"   (in place: insertion order survives replacement)

@pytest.mark.parametrize("header", ['a=1', 'x="q,1"; s=2', '%41=b=c', 'nameless', 'a=1; nameless; b=2'])
def test_the_seeded_jar_sends_every_pair_as_given(header):
    request = urllib.request.Request("https://example.com/")
    live.seed_jar("https://example.com/", header).add_cookie_header(request)
    assert request.get_header("Cookie") == header

def test_respelling_alone_keeps_the_jar():
    request = urllib.request.Request("https://example.com/")
    live.seed_jar("https://example.com/", "a=1;b=2").add_cookie_header(request)
    assert request.get_header("Cookie") == "a=1; b=2"

@pytest.mark.parametrize("header,sent", [("a=1;;b=2", "a=1; b=2"), ("a=1;", "a=1"), ("", None)])
def test_empty_cookie_pieces_are_skipped(header, sent): ...
    # seed_jar is not None; the rendered Cookie equals `sent` (no header at all when None)

def test_a_repeated_cookie_name_is_sent_verbatim():
    assert live.seed_jar("https://example.com/", "a=1; a=2") is None
    # and end to end on loopback: received["/a"]["cookie"] == "a=1; a=2", facts.cookie_verbatim is True

def test_a_seeded_cookie_is_host_only_and_secure_on_https():
    jar = live.seed_jar("https://example.com/", "a=1")
    for url in ("https://www.example.com/", "http://example.com/"):
        r = urllib.request.Request(url); jar.add_cookie_header(r)
        assert not r.has_header("Cookie")

def test_a_host_only_set_cookie_is_not_sent_to_a_subdomain():
    # jar = live.new_jar(); jar.extract_cookies(<fake response whose info() carries Set-Cookie: a=1>,
    #                                           Request("http://example.com/"))
    # Request("http://www.example.com/") gets no Cookie. Mutation target: drop the strict policy.

def test_a_lowercase_cookie_header_seeds_the_jar():
    assert live.cookie_header(["X: y", "cookie: a=1"]) == "a=1"

def test_two_targets_do_not_share_a_jar():
    # loopback /set -> 200 Set-Cookie a=1; /echo -> 200
    # fetch(base + "/set"), then fetch(base + "/echo"): received["/echo"] has no "cookie"

def test_the_request_record_carries_the_jars_cookie():
    # set-and-redirect routes; ("Cookie", "s=1") is in item.request.headers and matches received["/b"]
```

In `tests/test_cli_scan.py`, `test_a_verbatim_cookie_is_noted_on_stderr`: a `Run` with `cookie_verbatim=True` prints one line containing the target, and the cookie's value never appears.

- [ ] **Step 2: Run them and see them fail**

Run: `python -m pytest tests/test_cli_live.py tests/test_cli_scan.py -q`
Expected: new tests FAIL (`AttributeError: ... has no attribute 'seed_jar'`, then no `cookie` received on `/b`).

- [ ] **Step 3: Implement**

- `seed_jar`: for each pair from `_cookie_pairs(header)` (a `None` value is emitted bare by the stdlib), build `http.cookiejar.Cookie(0, name, value, None, False, erhn, False, False, "/", False, secure, None, True, None, None, {})`, where `erhn = http.cookiejar.eff_request_host(urllib.request.Request(target))[1]` and `secure = scheme == "https"`. Then render through `add_cookie_header` on a fresh `Request(target)`. Return the jar only if `_cookie_pairs(rendered or "") == _cookie_pairs(header)`. Verified 2026-12-15: version-0 cookies emit verbatim, in insertion order, and a replaced name keeps its position.
- `fetch`, only when it builds its own opener (an injected opener keeps today's behaviour, so the `FakeOpener` tests stand): `header = cookie_header(options.headers)`. `jar = new_jar()` if `header is None`, else `seed_jar(target, header)`. `verbatim = header is not None and jar is None`. Build the opener with `jar`. When the add-headers loop runs with a seeded jar, it skips the `-H` named `cookie`. In verbatim mode the jar is `None` and the header goes as today. Set `cookie_verbatim=verbatim` on the `Run`.
- `request_headers`: after the `-H` pairs, append `("Cookie", sent.unredirected_hdrs["Cookie"])` when `sent` is not `None` and that key exists. A verbatim `-H Cookie` lives in `sent.headers` and is already covered by the `-H` loop, so it is never doubled.
- `commands.py`: on `facts.cookie_verbatim`, print `"%s: the Cookie header repeats a name, which a cookie jar cannot hold, so it is sent as given and cookies set along the redirect chain are not sent back" % facts.target`.

- [ ] **Step 4: Run the whole suite**

Run: `python -m pytest tests/ -q && ruff check .`
Expected: all pass, ruff clean.

- [ ] **Step 5: Mutation-test both guards**

Back up `live.py` each time and restore it with `cp`.
- `new_jar()` returns `CookieJar()` (default policy). `test_a_host_only_set_cookie_is_not_sent_to_a_subdomain` must FAIL.
- `seed_jar` skips the reproduction check. The `a=1; a=2` case must FAIL.

- [ ] **Step 6: Leave uncommitted.**

---

### Task 3: A stderr hint for a 4xx or 5xx final status

**Files:**
- Modify: `http_security_test/cli/commands.py` (`_rate_limited` → `_status_note`)
- Test: `tests/test_cli_scan.py`

**Interfaces:**
- Produces: `commands._status_note(facts, item) -> str | None`. 429 and 503 return the existing Retry-After sentence, unchanged. Any other `status >= 400` returns the spec's sentence. Anything else returns `None`.

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize("status", [400, 404, 500])
def test_an_error_status_prints_the_hint_and_exits_zero(status, capsys):
    code = commands.do_scan(parse(["scan", "https://a.test/"]),
                            source=source_of(ok("https://a.test/", status=status)))
    err = capsys.readouterr().err
    assert ("https://a.test/: HTTP %d -- the headers analysed are this error response's, "
            "which may differ from the application's" % status) in err
    assert code == 0

@pytest.mark.parametrize("status", [200, 302, 399])
def test_a_non_error_status_prints_no_hint(status, capsys): ...   # "error response" not in err

def test_a_rate_limited_status_prints_only_the_retry_note(capsys): ...
    # 429: "come back later" in err, "error response" not in err
```

The existing `test_a_rate_limited_response_echoes_retry_after` stays as it is.

- [ ] **Step 2: Run and see them fail**

Run: `python -m pytest tests/test_cli_scan.py -q -k "status or rate"`
Expected: the error-status cases FAIL; the rest pass.

- [ ] **Step 3: Implement.** Rename the function, update the docstring (two cases now), add the branch, update the call site. `facts.status` can be `None` from a non-live source: guard with `isinstance(status, int)`.

- [ ] **Step 4: Run the whole suite**

Run: `python -m pytest tests/ -q && ruff check .`
Expected: all pass, ruff clean.

- [ ] **Step 5: Leave uncommitted.**

---

### Task 4: Record what landed

**Files:**
- Modify: `CLAUDE.md`. In *Parked*, remove the three CLI bullets (`-H` headers, cookie jar, terminal hint) from the Observatory entry and change "seven changes agreed" to four. Under *The CLI*, add a short paragraph: downgrade withholding with its flag, the per-target jar with its strict policy, seeding and verbatim fallback, and the 4xx/5xx hint. Update *Status* (test count, the new flag). Under *The run envelope*, one sentence on the optional `withheld` hop key and why it is optional, as `refused` is. Under *Failure kinds* or the CLI section, add one line: the TLS loopback fixture `tests/loopback.pem` exists and why.
- Modify: `docs/designs/2026-12-15-observatory-ports.md`. Status line: fetch group implemented. Under *Not verified*, item 1 is now verified. It was reproduced against TLS and plaintext loopback servers on 2026-12-15, and Task 1's first test is the reproduction. Item 2 (an application that fails without the jar) stays unverified. In §2, replace the byte-identical paragraph with the 2026-12-15 decision: pairs are kept and spelling is not; the fallback is for a repeated name only; exact bytes are a future raw-request input. Under §1's *What the user sees*, add the optional `withheld` hop key. Add both to *Decided*.

- [ ] **Step 1: Edit both files.** Verify each anchor is unique before replacing (CLAUDE.md, *Scripted edits fail silently*).
- [ ] **Step 2:** `python -m pytest tests/ -q` still passes, `ruff check .` clean.
- [ ] **Step 3: Leave uncommitted.**
