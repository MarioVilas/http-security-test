# What the Observatory comparison changes

2026-12-15. Status: design agreed, nothing implemented. The four decisions it
needed are recorded at the end. Six facts are still unverified and listed
under *Not verified*; the prevalence one needs the OWASP corpus, which was not
on the machine this was written on, and the rest are quicker with the
reference tree to hand.

Seven changes that came out of reading `security/mdn-http-observatory` against
this package. Three are in the CLI's fetch and four are analyser rules. An
eighth, the plaintext-upgrade check, was designed and then parked the same day;
its design is kept at the end so the work is not redone. The seven share a
document because they share a source and a verification pass, not because they
depend on each other: the order under *Phasing* is the only coupling.

Browser citations were read from each engine's `main` branch online on
2026-12-15, because no checkout was on disk. Every line number is therefore
omitted; the function name is the reference.

## What lands

CLI, in `cli/live.py` and `cli/commands.py`:

1. `-H` headers are withheld when a redirect leaves https for http.
2. A cookie jar per target, seeded from `-H 'Cookie: …'`, so a cookie set on
   one hop is sent on the next.
3. A stderr hint when the final status is 4xx or 5xx.

Analyser:

4. A wildcard host is recognised whatever scheme or port is written round it
   (`https://*`, `*:*`), and `base-uri *` stops being silent.
5. `rp-missing` drops to `note`; `no-referrer-when-downgrade` earns a code.
6. X-Frame-Options defects go quiet beside an enforcing `frame-ancestors`.
7. HSTS that *covers* a cookie de-escalates `cookie-no-secure` on it.

Code count goes from 119 to 120: `rp-no-referrer-when-downgrade`.

## What does not, and why

- **No status-code gate.** Decided; see CLAUDE.md. Item 3 is the CLI's whole
  share of it.
- **No certificate facts.** HSTS on a connection with certificate errors is
  parked as an optional, caller-supplied fact. Nothing here reads `-k`.
- **No redirect rules and no `--probe plaintext`.** Parked 2026-12-15. The
  rules hang findings on `Location`, which is in no inventory table, and that
  fires the trigger CLAUDE.md records for the deferred seventh inventory key.
  That is a schema change and gets its own session. The design is under
  *Parked: redirects that do not upgrade*.
- **No `--all-hops`.** Item 2 *sends* cookies from intermediate hops; nothing
  here analyses a chain.
- **No preload excuse for `hsts-missing`.** Observatory passes a preloaded host
  that sends no header. hstspreload.org requires the header to keep being
  served, so its absence on a preloaded host is still a fact worth reporting.
  Not proposed, not discussed further.
- **No `robots.txt` fetch, no `<meta http-equiv>`.** Parked.

## 1. `-H` headers and the downgrade redirect

**The defect.** `HTTPRedirectHandler.redirect_request` rebuilds the request
with every header except `Content-Length` and `Content-Type`. `scope` matches
hostnames only. So `hst scan -H 'Authorization: Bearer …' https://example.com`
sends the token in cleartext if the site answers with a redirect to
`http://example.com/…`. Read from CPython's source; not reproduced live, and
reproducing it against a loopback server is the first task.

**The rule.** When `_Chain.redirect_request` follows a hop whose origin is
https and whose destination is http, the new request carries no header that
came from `-H`. `User-Agent` stays. Three details:

- **All `-H` headers, not a guessed subset.** Picking out `Authorization` and
  `Cookie` is guessing at secrets, which this project already refused to do for
  the run envelope's command line. `X-Api-Key` is as secret as either.
- **Withheld stays withheld.** A later hop back to https does not get the
  headers back. urllib copies from the redirected request, so this falls out of
  the implementation; it is also the honest behaviour, since the chain has
  passed through a point an attacker controls.
- **A target typed as `http://` still gets them.** The user asked for plaintext
  by name. The guard is against a server choosing it for them.

**Host changes are deliberately not covered.** curl withholds `Authorization`
on any host change. Here the user has *declared* the hosts a redirect may reach,
the default scope is the target and its subdomains, and `example.com →
www.example.com` is the most common redirect there is; withholding on it would
break most authenticated scans.

**The request record must not lie.** `request_headers(url, options)` rebuilds
what was sent from `options` alone, so after a withheld hop the `request` block
would still list `Authorization`. `_Chain` keeps the last request it built, and
`fetch()` reads the headers off that instead. This is the same fix item 2 needs.

**`Cookie` is the exception, and a stricter one.** Item 2 takes a user's
`Cookie` header out of the `-H` set and into the jar, where it is bound to the
target host and to https.

**What the user sees.** One stderr line per withheld hop, naming the hop and
the count of headers, never their names or values. `--send-headers-over-http`
restores the old behaviour; the name is Observatory's.

## 2. A cookie jar per target

**The defect.** Nothing in `cli/` holds cookies. An application that sets a
cookie and redirects, expecting it back, either loops until `--max-redirects`
or lands on an error page, and that page's headers are what gets analysed. Not
reproduced against a live target; the mechanism is certain, the prevalence is
not measured.

**The change.** `build_opener()` adds an `HTTPCookieProcessor` over a
`CookieJar`. `fetch()` builds one opener per target, so the jar's lifetime is
one target's chain and targets stay independent.

**The policy is not the stdlib default.** Tested 2026-12-15: under
`DefaultCookiePolicy()` a host-only cookie for `example.com` is also sent to
`www.example.com`, which no browser does. The jar is built with
`DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)`,
under which the same cookie goes to `example.com` only. The policy already
refuses a `Secure` cookie over http. It knows nothing of `SameSite` or
prefixes, which do not matter for a chain this tool drives itself.

### A user's `Cookie` header seeds the jar

Left alone, the stdlib would make `-H 'Cookie: …'` switch the jar off:
`CookieJar.add_cookie_header` adds its header only
`if not request.has_header("Cookie")`. A tester who pastes a session cookie and
then watches the tool ignore every `Set-Cookie` on the way would not guess
that, so the header is not sent as a header at all. Before the first request
each `name=value` pair in it becomes a cookie in the jar:

- **Host-only, for the target's host, path `/`.** So it is sent to the target
  and not to another in-scope host a redirect reaches. Today it is forwarded to
  every hop; this is narrower, and it is what a browser holding that cookie
  would do.
- **Marked `Secure` when the target is https.** The jar then never sends it
  over http, which is item 1's rule reached by a second route.
- **A `Set-Cookie` of the same name replaces it.** That is session rotation,
  and following it is the point: the tool continues the session the tester
  started, as their browser would.

**The request it produces is byte-identical to the header given**, tested for
ordinary pairs, quoted values, commas, percent-encoding, a nameless cookie and
an `=` inside a value. Cookies are created as version 0, which the stdlib emits
verbatim and in insertion order.

**One input does not survive: a repeated name.** `Cookie: a=1; a=2` comes back
as `a=2`, because the jar is keyed by name. Sending the same name twice is a
real test technique, so that input is not degraded silently. The seeded jar's
output for the target URL is compared with the header as given; if they differ
the header is sent verbatim as today, the jar is left out for that target, and
one stderr line says so. Refusing the input would be worse than accepting it.

Two consequences, both decided:

- **The request record shows the jar's cookies.** They were sent, so
  `request.raw` and the SARIF `webRequest` carry them. That is one more
  credential in a blob that already carries credentials, and the existing
  warning covers it.
- **Nothing new is analysed.** Only the final response's `Set-Cookie` reaches
  `analyze()`, as today. Cookies set by intermediate hops are sent and not
  judged until `--all-hops`.

No flag to turn the jar off.

## 3. A hint for 4xx and 5xx

`commands._rate_limited()` already prints a stderr note for 429 and 503. It
becomes `_status_note()` and gains a second case: any other final status of 400
or above prints

```
example.com: HTTP 404 -- the headers analysed are this error response's, which may differ from the application's
```

stderr only, never in a document, never affecting the exit code. The analysis
runs regardless. `source.status` already carries the fact for any consumer that
wants to decide for itself.

## 4. The wildcard host, however it is spelled

**The defect.** `csp-wildcard` fires on a source equal to `*` and nothing else.
`script-src https://*` reports nothing, and neither does `*:*`.

**Verified.** A host-part of `*` is a wildcard with or without a scheme:

- Chromium parses `"https://*"` to scheme `https`, empty host,
  `is_host_wildcard` (`content_security_policy_unittest.cc`), and
  `SourceAllowHost()` in `csp_source.cc` returns true for exactly that.
- Firefox's `nsCSPHostSrc::permits` (`dom/security/nsCSPUtils.cpp`) takes its
  early return for `mHost == "*"` only when there is no scheme; with one it
  goes on to match scheme and port. The grammar comment in `nsCSPParser.cpp`
  is `host-part = "*" / [ "*." ] 1*host-char …`, and the port may also be `*`.

**The rule.** A source whose host-part is exactly `*` is one of two existing
claims, decided by whether it names a scheme:

| Written | Is | Code |
| --- | --- | --- |
| `*`, `*:443`, `*:*` | every host | `csp-wildcard` |
| `https://*`, `https://*:*`, `http://*` | every host on that scheme | `csp-plain-scheme` |

No new code, and that is the point: the combiner's unit is `(code, directive)`,
and a policy saying `script-src https:` beside one saying `script-src
https://*` are agreeing about the same claim. A third code would make them two
claims that never intersect. `csp-plain-scheme` keeps its `'strict-dynamic'`
exemption and its directive set; its data entry keeps `scheme` as the bare
scheme and gains `source`, the text as written, so the sentence can quote it.

A wildcard host with a **path** (`https://*/static/`) is left alone. The path
is a real restriction and the two are not equivalent.

**`base-uri *`.** `csp-wildcard` reads `FETCH_DIRECTIVES` only, so `base-uri *`
earns nothing while an absent `base-uri` earns a warning. `base-uri` joins the
directives `csp-wildcard` reads. This one follows from source-list matching and
was **not** read in an engine; reading it is a task, not an assumption.

**Not measured.** OWASP's corpus was not on this machine. Before shipping, count
how many of the 27 222 distinct CSP values gain a finding, and read a sample —
this is a rule that turns silence into an `error`, which is the direction
principle 4 is about.

## 5. Referrer-Policy

**`rp-missing` becomes `note`.** Absence gets the browser default, and the
default is `strict-origin-when-cross-origin` in all three engines:

- Chromium: `ReferrerUtils::GetDefaultNetReferrerPolicy()` returns
  `REDUCE_GRANULARITY_ON_TRANSITION_CROSS_ORIGIN`
  (`third_party/blink/common/loader/referrer_utils.cc`).
- Firefox: `network.http.referer.defaultPolicy` is `2`
  (`modules/libpref/init/StaticPrefList.yaml`).
- WebKit: `ReferrerPolicy::Default = StrictOriginWhenCrossOrigin`
  (`Source/WebCore/platform/ReferrerPolicy.h`).
- BCD: `default_strict-origin-when-cross-origin` is Chrome 85, Firefox 87,
  Safari 15.

The header stays in `SECURITY_HEADERS` and in the `missing` inventory. Only the
rating moves, to sit beside `pp-missing` and `coep-missing`.

**`rp-no-referrer-when-downgrade`, `warning`.** If absence is fine because of
the default, a value weaker than the default is the finding. This one sends the
full URL, query string included, to any https origin; it was the default until
2020, so it is usually a setting nobody revisited. `warning` rather than
`rp-unsafe-url`'s `error`, because it still does what its name says on a
downgrade.

`origin` and `origin-when-cross-origin` earn nothing. They send an origin, not
a URL.

**Both sentences must allow for Firefox.** Firefox ships
`network.http.referer.disallowCrossSiteRelaxingDefault = true`, whose comment
says it ignores `unsafe-url`, `no-referrer-when-downgrade` and
`origin-when-cross-origin` for cross-site requests; a sibling pref exempts
top-level navigations outside private browsing. So the leak is real in Chromium
and WebKit and partial in Firefox. The new template says so, and
`rp-unsafe-url`'s existing one — "leaks the full URL … to third-party origins"
— is reworded to match. `ReferrerInfo.cpp` was not read; the pref comment is
the source, and reading the code is a task.

## 6. X-Frame-Options beside `frame-ancestors`

**The rule.** When any enforcing policy carries a `frame-ancestors` directive,
`xfo-allow-from` and `xfo-invalid` are suppressed.

**Why presence and not effectiveness.** Both engines stop reading XFO the
moment the directive exists:

- Chromium: `AncestorThrottle::EvaluateXFrameOptions` proceeds whenever
  `HeadersContainFrameAncestorsCSP()`, which asks for any `kEnforce` policy
  with the directive.
- Firefox: `FramingChecker.cpp`, "Ignore x-frame-options if CSP with
  frame-ancestors exists", via `GetEnforcesFrameAncestors`.

So this is not `_restricts_framing()`. That predicate asks whether framing is
*restricted* and stays exactly as it is, guarding `xfo-missing`. The new one
asks whether XFO is *read at all*, and `frame-ancestors *` answers yes to it.
Two predicates, because they are two questions.

A report-only policy does not count; both engines ask for an enforcing one.

**A wording fix this exposes.** `csp-frame-ancestors-wildcard` says the page
can be framed "exactly as if the directive were absent". That understates it:
`frame-ancestors *` beside `X-Frame-Options: DENY` makes the page framable,
because the directive's presence switches XFO off. The finding already fires at
`error`; the sentence should say the header no longer helps.

## 7. HSTS that covers a cookie

**The rule.** `cookie-no-secure` on a cookie that looks important is a
`warning` today. It returns to `note` when HSTS covers every host the cookie is
sent to. The finding is never dropped, and its `data` gains
`"mitigations": ["hsts"]`.

**Coverage, not presence.**

- **A cookie with no `Domain`** is sent to this host only. HSTS on this same
  response covers it. A browser that holds the cookie received the policy with
  it, so the first-visit gap preload exists to close does not apply.
- **A cookie with `Domain=D`** is sent to `D` and everything under it. This
  response's HSTS covers that only if the response came from `D` itself and
  says `includeSubDomains`. Otherwise it is covered only if `D` is preloaded
  with `includeSubDomains`, which needs the `[preload]` extra; without the
  extra the cookie simply stays at `warning`, as today.

**HSTS counts only when a browser would honour it:** the response arrived over
https, the host is not an IP address (Chromium's
`ProcessStrictTransportSecurityHeader` returns early for one), `_sole_value()`
yields one value, and `_analyze_hsts()` raises neither `hsts-malformed`,
`hsts-max-age-zero` nor `hsts-max-age-short`. The last is a judgement: one
rule, HSTS with no finding against its strength, rather than arithmetic against
a cookie lifetime nobody can see for a session cookie.

**A misspelling is never mitigated.** `typo:secure` reaches `error` because the
author asked for `Secure` and did not get it. HSTS does not change what they
asked for.

**Where it lives.** `response.py`, as a pass over the cookie findings after
`analyze_cookies()` returns. `cookies.py` answers what is wrong with a cookie
and knows no sibling header; this is what a sibling makes of it.
`cookies.evidence_for()` and `_level_from()` are untouched.

**To verify first.** `hstspreload.in_hsts_preload(host)` is documented as true
for a host under a preloaded parent with `includeSubDomains`. If so, asking it
about a made-up label under `D` answers "does `D` cover its subdomains" without
a second API. The package was not installed here, so this is unverified.

## Phasing

Two independent groups; within each, the order given.

1. **Fetch**: items 1, 2, 3. Items 1 and 2 share the "last request built"
   mechanism, so they land together.
2. **Rules**: 6, 5, 4, 7. Smallest and best-verified first. Item 4 waits on the
   corpus measurement; item 7 on the `hstspreload` check.

## Testing

The standing rules apply and are not restated: every new code needs a corpus
case, a rating, a template and a `CODE_HEADER` entry or the bijections fail;
the snapshot is regenerated deliberately and the diff read; every new guard is
mutation-tested with a backup outside the repo, never with git.

What is specific here:

- **Item 1** is tested against the loopback `http.server` the redirect-limit
  test already uses: a server that records the headers each hop received is the
  only way to assert a header was *not* sent. Mutation: remove the withholding,
  the test must fail.
- **Item 2**, same server: set a cookie and redirect, assert the next request
  carried it; a seeded cookie is replaced by a `Set-Cookie` of its name and is
  not sent to a second host; a repeated name falls back to the verbatim header;
  two targets do not share a jar. Mutation: drop the strict policy, and the
  host-only test must fail.
- **Items 1 and 2**: the `request` block of the report matches what the server
  recorded, header for header.
- **Item 4**: the two-policy case — `script-src https:` beside `script-src
  https://*` — must report one claim, and `'self'` beside either must report
  none. Plus the corpus diff, old against new, with every changed value read.
- **Item 6**: `frame-ancestors *` beside `ALLOW-FROM` suppresses the XFO
  finding and keeps `csp-frame-ancestors-wildcard`; a report-only
  `frame-ancestors` suppresses nothing.
- **Item 7**: the four coverage cells (host-only or `Domain`, HSTS with or
  without `includeSubDomains`), an IP host, plaintext, and a `typo:secure`
  cookie that must stay `error`.

## Decided

All four on 2026-12-15, by the human, each against a stated alternative.

- **Only an https → http redirect withholds `-H` headers.** Not every change of
  host, as curl does: that breaks an authenticated scan on the apex → `www`
  redirect, between hosts the user declared in scope.
- **No switch for the cookie jar** until someone needs one.
- **`rp-no-referrer-when-downgrade` is a `warning`.** Not `error` to match
  `rp-unsafe-url`, and not `note` on the strength of Firefox overriding it.
- **A short `max-age` does not cover a cookie.** The alternative, any value
  above zero, lets a five-minute policy silence a warning on a cookie that
  outlives it.

## Verified, with sources

Read online from `main`, 2026-12-15.

| Claim | Source |
| --- | --- |
| `https://*` parses to a host wildcard | Chromium `content_security_policy_unittest.cc` |
| A host wildcard with empty host matches any host | Chromium `csp_source.cc`, `SourceAllowHost()` |
| Same, Firefox, with scheme and port then checked | `dom/security/nsCSPUtils.cpp`, `nsCSPHostSrc::permits` |
| Default referrer policy | Chromium `referrer_utils.cc`; Firefox `StaticPrefList.yaml`; WebKit `ReferrerPolicy.h`; BCD `Referrer-Policy.json` |
| Firefox ignores relaxed policies cross-site | `StaticPrefList.yaml`, pref comment only |
| XFO ignored beside enforcing `frame-ancestors` | Chromium `ancestor_throttle.cc`; Firefox `FramingChecker.cpp` |
| HSTS ignored on IP hosts and on certificate errors | Chromium `url_request_http_job.cc` |
| urllib forwards request headers on redirect | CPython `urllib.request.HTTPRedirectHandler.redirect_request` |
| A user `Cookie` header suppresses the jar's | CPython `http.cookiejar.CookieJar.add_cookie_header` |
| The default policy sends a host-only cookie to subdomains; `DomainStrictNonDomain` does not | run against CPython's `http.cookiejar`, 2026-12-15 |
| A version-0 seeded jar reproduces a `Cookie` header exactly, except a repeated name | same |

## Not verified

Each is a task before the item it belongs to.

- Item 1: the header leak, reproduced live against a loopback server.
- Item 2: an application that actually fails without the jar.
- Item 4: `base-uri *` in an engine.
- Item 4: prevalence. How many of the 27 222 distinct CSP values in OWASP's
  corpus gain a finding, with a sample read.
- Item 5: Firefox's relaxing-default behaviour in `ReferrerInfo.cpp`, beyond
  the pref comment.
- Item 7: `hstspreload.in_hsts_preload()` on a subdomain of a preloaded parent.

## Parked: redirects that do not upgrade

Designed 2026-12-15 and parked the same day, on scope. Kept whole, because the
split it arrives at is the part worth not rediscovering: the rules need one
exchange and no chain, and the only new traffic is one named probe. Nothing in
an engine was read for it; the rules rest on what a redirect is and on HSTS
being per-host. Three questions were left open and are at the end.

Two parts: rules the analyser applies to any one exchange, and a CLI request
that produces the exchange worth applying them to.

### The rules

All three read one exchange: the request URL's scheme and host, the status, and
`Location` resolved against the request URL with `urllib.parse.urljoin`.

| Code | Fires when | Level |
| --- | --- | --- |
| `loc-plaintext` | a 3xx whose `Location` resolves to `http:` | `error` from https, `warning` from http |
| `loc-upgrade-off-host` | an http request redirected to https on a different host | `note` |
| `loc-no-upgrade` | an http request answered 2xx | `warning` |

- **`loc-plaintext`** covers both directions with one fact — the next request
  is plaintext — and uses a per-finding level, as the cookie codes do, for the
  difference: from https it is a downgrade, from http it is an upgrade that did
  not happen. It joins `ESCALATABLE`. This is also the finding `scope.py`
  defers to when it says a downgrade "is the analyser's business".
- **`loc-upgrade-off-host`** is the subtle one. `http://example.com` →
  `https://www.example.com` never gives `example.com` a response over https, so
  it never sets HSTS for the name the user typed. `note`: nothing is exposed by
  the redirect itself.
- **`loc-no-upgrade`** fires on 2xx only. A 4xx over plaintext is a server
  refusing, and a 5xx says nothing.

All three are suppressed when the request host is preloaded, with the
`[preload]` extra: a browser never sends the plaintext request.

They need no chain. Each hop of a chain is an exchange, so `--all-hops` runs
them per hop the day it ships and nothing here changes.

**`Location` becomes the second analysed header no inventory carries.** It is
in none of the six tables today. CLAUDE.md names exactly this as the trigger
for the deferred seventh inventory key: "a second analysed-but-not-security
header". The key was designed on 2026-08-24; this document does not redesign
it, and this should not ship without that decision being made.

### `--probe plaintext`

`--probe LIST` is reserved for requests beyond the one the user asked for.
`plaintext` is its first value.

For each https target on the default port, after the ordinary scan, the CLI
sends one more request: the same path over `http://`, redirects **not**
followed, **no `-H` headers** (item 1's rule, applied without a redirect to
trigger it), a fresh cookie jar. The response is analysed as an ordinary
exchange and the three rules above do the judging.

- **It travels as a second result for the same target.** The envelope already
  allows it — "one target can yield several results". Its `source` is
  `{"kind": "live", "probe": "plaintext", …}`, so a consumer can tell the
  result it asked for from the one the probe added.
- **A failed probe is not a failed target.** Port 80 refusing the connection is
  the best possible answer. It is recorded as `outcome: "failed"` with its
  `failure.kind`, the probe marker on it, and it does **not** set exit code 3.
  This is a change to a frozen contract's wording, though not its intent: exit
  3 means a *target* could not be reached.
- **A non-default port is skipped**, with a stderr line. `https://host:8443`
  has no knowable plaintext twin.
- **`--min-level` and `--fail-on` treat its findings like any others.**

Opt-in, not default.

### Open when this is picked up

- **`Location` and the inventories.** Build the seventh key with `Content-Type`
  and `Location` as its members (recommended, and the reason this is parked);
  or leave `Location` in no table as a second exception; or attach the codes to
  `Strict-Transport-Security`, which avoids the question and misnames the
  findings.
- **`loc-no-upgrade` on 4xx and 5xx.** 2xx only (recommended), or any non-3xx
  as Observatory does, which also fires on a server correctly answering 400 to
  plaintext on a TLS port.
- **Is the probe opt-in?** Opt-in (recommended): the flag was reserved for
  this, a default-on probe doubles every scan's requests, and a scan that
  quietly talks plaintext is a surprise in a security tool. Default-on reaches
  users who never read the help.
