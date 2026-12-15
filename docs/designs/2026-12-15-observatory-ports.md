# What the Observatory comparison changes

2026-12-15. Status: all seven implemented the same day — the fetch group
(items 1–3) per `docs/superpowers/plans/2026-12-15-observatory-fetch-group.md`,
the rules group (items 4–7) per
`docs/superpowers/plans/2026-12-15-observatory-rules-group.md`. The four decisions it
needed are recorded at the end. The corpus measurement then found two
neighbouring false negatives, described at the end of section 4, and both
were taken into item 4. No decision is open. Two
facts are still unverified, both live reproductions.

Written on a machine without the reference tree. The browser citations in
sections 4 to 6 were first read online; a second session with the tree and the
OWASP corpus on disk then ran the measurement and the three source checks this
document had left open. Its results are folded in below and marked as such.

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

Code count goes from 119 to 121: `rp-no-referrer-when-downgrade` and
`csp-invalid-nonce-hash`. Later the same day, outside these seven items, two
standing rules were set and every suppression audited against one of them;
that added `coop-partial-support` and the count stands at 122. See *Decided
after the build*, below.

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
restores the old behaviour; the name is Observatory's. The hop also carries
`withheld` (the count) in the run document, written only when non-zero, the
way `refused` is written only when it applies (decided 2026-12-15, below).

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

**Pairs are kept; spelling is not** (decided 2026-12-15, replacing the
byte-identical rule this section first had). The jar emits `a=1; b=2` for
`a=1;b=2`, and that is accepted: the CLI does not promise exact bytes, and a
tester who needs them gets a separate raw-request input someday rather than a
jar that refuses to normalise. Empty pieces (`a=1;;b=2`, a trailing `;`) are
skipped. Cookies are created as version 0, which the stdlib emits verbatim and
in insertion order, and a replaced name keeps its position.

**One input does not survive: a repeated name.** `Cookie: a=1; a=2` comes back
as `a=2`, because the jar is keyed by name. Sending the same name twice is a
real test technique, so that input is not degraded silently. The seeded jar's
output for the target URL is compared, pair by pair, with the header as
given; if a pair was lost the header is sent verbatim as today, the jar is left
out for that target, and one stderr line says so. Refusing the input would be
worse than accepting it.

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

**The rule.** A source whose host-part is exactly `*`, with no path, is one of
two existing claims, decided by whether it names a scheme:

| Written | Is | Code |
| --- | --- | --- |
| `*`, `*:443`, `*:*` | every host | `csp-wildcard` |
| `https://*`, `https://*:*`, `http://*` | every host on that scheme | `csp-plain-scheme` |

No new code, and that is the point: the combiner's unit is `(code, directive)`,
and a policy saying `script-src https:` beside one saying `script-src
https://*` are agreeing about the same claim. A third code would make them two
claims that never intersect. `csp-plain-scheme` keeps its directive set; its
data entry keeps `scheme` as the bare scheme and gains `source`, the text as
written, so the sentence can quote it.

**Only `http` and `https` count as a scheme here.** Two reasons, both from the
corpus:

- `chrome-extension://*` in `script-src` is a correct configuration on
  vercel.com, now.sh and nextjs.org (3 values, 8 domains). Reading any scheme
  as "every host" would rate it `error`.
- `data://*` is **not a host wildcard** — and the first ruling here, "not
  `data:`, it matches nothing", was superseded the same day. Firefox's
  `nsCSPHostSrc::permits` refuses a `*` host for data, blob and filesystem
  URLs before it looks at the scheme
  (`if (aUri->SchemeIs("blob") || aUri->SchemeIs("data") || aUri->SchemeIs("filesystem")) { return false; }`),
  so it matches nothing *there*. Chromium was then traced, in the principle 8
  audit: both matchers — network `csp_source.cc` `SourceAllowHost()` and
  Blink `csp_source.cc` `HostMatches()` — pass an empty host for a
  non-standard URL, and a `*` host-part with no host of its own matches it
  unconditionally, so `script-src data://*` runs any `data:` script in
  Chromium. One engine open is enough. It is a `csp-plain-scheme` claim on
  `data:` since 2026-12-15 (`_scheme_wildcard()`), for the XSS directives
  only, and never a framing wildcard: a `data:` document cannot be a
  top-level ancestor. It appears 7 times in the corpus, in `font-src` and
  `img-src` only, so zero domains change.

A wildcard host with a **path** (`https://*/static/`) is left alone. The path
is a real restriction and the two are not equivalent. Ten values in the corpus
have one; seven are real paths and three are malformed.

**`base-uri *`.** `csp-wildcard` reads `FETCH_DIRECTIVES` only, so `base-uri *`
earns nothing while an absent `base-uri` earns a warning. `base-uri` joins the
directives `csp-wildcard` reads. Confirmed in both engines by the second
session: Chromium's `CSPSourceListAllows` (`source_list_directive.cc`) allows
any http-family URL when `allow_star`, and also the page's own scheme; Firefox
turns a bare `*` into `nsCSPHostSrc("*")`, whose `permits` returns true for an
empty scheme. Both drop `data:` and `javascript:` base URLs before the check,
so `*` admits every base URL that can reach it.

`csp-wildcard`'s sentence says "allowing content from any origin", which does
not read right for `base-uri`. The template needs a second wording.

### Measured

Against OWASP's corpus, by swapping the rule into `_analyze_csp` and comparing
what `_analyze_csp_all` reports before and after, so the numbers are what a
report would show and not a count of matching strings. 27 222 distinct CSP
values, 43 476 domains.

| | values | domains |
| --- | --- | --- |
| A host-part of `*` that is not the bare `*` | 163 | 187 |
| of those, without a path | 153 | 177 |
| gain `csp-plain-scheme` | 24 | 24 |
| gain `csp-wildcard` from `*:port` or `*:*` | 0 | 0 |
| gain `csp-wildcard` on `base-uri` | 25 | 29 |

- **Every one of the 24 already earns `csp-unsafe-inline` and
  `csp-unsafe-eval`.** The change fixes a real false negative and, in this
  corpus, adds a second `error` to policies that already have one. No correct
  configuration gains a finding.
- **The unschemed spellings have no case at all.** `*:443` and `*:*` stay in
  the rule because both engines parse them, and they need a test case written
  by hand since the corpus cannot supply one.
- **Most wildcard hosts sit where neither code looks**: `img-src` 70 values,
  `frame-src` 40, `connect-src` 30, against `script-src` 31.
- **`base-uri *` nearly always sits beside `script-src * 'unsafe-inline'`.**
  Two domains, uoou.cz and uoou.gov.cz, carry a script nonce, which is the case
  `base-uri` exists to protect.

### Re-measured against the implementation

Same corpus, same method, 2026-12-15, the implementation against the
analyser at `8ea1498`, each run in its own process over `data.db` opened
read-only. Counted at the claim, `(code, directive)`, as the prototype was:

| | domains | prototype |
| --- | --- | --- |
| gain a `csp-plain-scheme` claim from a wildcard host | 24 | 24 |
| gain a `csp-plain-scheme` claim from the narrowed exemption | 88 | 88 |
| gain `csp-wildcard` on `base-uri` | 29 | 29 |
| gain `csp-frame-ancestors-wildcard` | **8** | 24, plus one `http://*:*` |
| gain `csp-unsafe-inline` | 1 (calyxinstitute.org) | 1 |
| gain `csp-invalid-nonce-hash` | 2, both `'nonce-'`, both `error` | 2 |
| lose `csp-nonce-weak` | the same 2 | — |

No other code moved on any domain, and no engine-specific nonce or hash
spelling turned up. **The `frame-ancestors` figure below was wrong**: a
direct count of `data.db` finds the scheme-wildcard spellings in
`frame-ancestors` 10 times over 8 domains (`https://*` ×8, `http://*` ×1,
`http://*:*` ×1), and the implementation flags exactly those 8. The 24 was
probably carried over from the `csp-plain-scheme` row.

### Two neighbours the measurement found

Neither was in the original scope. Both are the same shape of bug as this
section and both were reproduced here. Both are now part of item 4.

**`frame-ancestors https://*` passes as a restriction.** 
`csp-frame-ancestors-wildcard` and `_restricts_framing()` both test
`"*" in sources`. So a page any https origin may frame reports nothing, and it
*earns the `xfo-missing` suppression* as well: `default-src 'self';
frame-ancestors https://*` yields neither `csp-frame-ancestors-wildcard` nor
`xfo-missing`. That is principle 5 failing in the direction it exists to
prevent. 24 domains in the corpus, plus one `http://*:*`. The fix is the same
host-part test, used by both.

**`csp-plain-scheme` is exempted by a nonce or a hash, not only by
`'strict-dynamic'`.** The exemption calls `_ignores_unsafe_inline(sources,
True)`, which is true for any of the three, while the comment beside it gives
the reason for one: "'strict-dynamic' makes the allowlist inert". That helper
answers a different question. A nonce or hash switches off `'unsafe-inline'`;
only `'strict-dynamic'` switches off the allowlist. So `script-src 'nonce-…'
https:` allows every https host and reports nothing.

Both engines confirm it, read by the second session:

- Chromium, the tail of `CheckSource()` in `csp_directive_list.cc`: a
  source-list match is returned as allowed unless `CheckDynamic()`, which is
  `allow_dynamic` and nothing else.
- Firefox, `nsCSPDirective::permits` (`nsCSPUtils.cpp`): the
  `hasStrictDynamicKeyword` branch returns either way, so the source loop is
  reached only without it. `MaybeWarnAboutIgnoredSources` in the parser warns
  about ignored host and scheme sources only under `'strict-dynamic'`.
- `data:` is not a special case. Web Platform Tests'
  `securitypolicyviolation/source-file-data-scheme.html` runs a `data:` script
  with no nonce under `script-src 'nonce-abc' data:` and expects it to execute.

**Measured**, the narrowed rule swapped in and each domain's lines combined:

| | domains |
| --- | --- |
| gain a `csp-plain-scheme` claim | 88 of 43 476 |
| of those, already carrying an `error` | 51 |
| of those, moving from `warning` to `error` | 37 |
| moving from nothing above `note` to `error` | 0 |

- **No correct configuration is caught.** All 88 send one policy in one header.
  Google's strict-CSP pattern carries `'strict-dynamic'` and stays exempt; the
  three domains with that pattern *minus* `'strict-dynamic'` have a live
  `https:` fallback and are true positives.
- **`data:` and `https:` are not treated differently.** 45 domains by `https:`
  alone, 36 by `data:` alone. `data:` is the stronger case, since it costs an
  attacker no hosting.
- **The 37 are few templates, not 37 opinions.** Ten are one Broadcom template
  (vmware, symantec, ca.com, …), and four more pairs share one each.
- **Two domains are a near false positive**, fkpscorpio.com and southside.de:
  their `script-src-elem` carries `'strict-dynamic'` and their `script-src`
  does not, so in a current browser the `script-src` list governs no fetch.
  That is an existing modelling gap this change merely reaches, recorded below.

The earlier census said 90 values on 91 domains. The difference is structural:
two already earn the claim through `object-src`'s fallback to `default-src`,
which was never exempt, and one is closed by a second policy.

### Three gaps found on the way, one of them fixed here

Each exists today and none is caused by anything here. The second is fixed
with item 4; the other two stay out of scope.

- **`script-src` is judged as if `script-src-elem` did not exist.** Where a
  policy sets `-elem` (and `worker-src`), `script-src` decides nothing in a
  browser that knows them — BCD: Chrome 75, Firefox 108, Safari 15.4 — and a
  finding on it describes only older browsers. Applies with or without a nonce.
- **A nonce or hash that does not parse still counts as one.**
  `_ignores_unsafe_inline()` tests the prefix (`NONCE_HASH_PREFIXES`) and
  nothing after it. All three engines decide from the *parsed* source list,
  after dropping what failed: Chromium `AllowAllInline()`
  (`csp_source_list.cc`) checks `hashes.empty() && nonces.empty()`, Firefox
  `allowsAllInlineBehavior()` (`nsCSPUtils.cpp`) walks parsed sources, WebKit
  `allowInline()` (`ContentSecurityPolicySourceList.h`) checks
  `m_hashes.isEmpty() && m_nonces.isEmpty()`. So a source no engine parses
  leaves `'unsafe-inline'` live, and here it excuses `csp-unsafe-inline`.
  - **What every engine rejects.** The rule that ships is wider — one engine
    dropping a source is enough, see *Decided* — and this is its floor. A nonce:
    an empty value, a character outside `A-Za-z0-9+/-_=`, a missing closing
    quote. A hash: an algorithm other than `sha256`/`sha384`/`sha512`, an
    empty value, a character outside that set, a third trailing `=`, a
    missing closing quote. Matching is case-insensitive throughout.
  - **Where they disagree.** WebKit's `parseNonceSource()`
    takes `=` anywhere and in any number (`'nonce-ab=cd'`), where Chromium
    `IsBase64()` and Firefox `isValidBase64Value()` allow two, trailing.
    Firefox keeps a hash string undecoded, so a length of 1 mod 4 passes
    there; only WebKit rejects a mixed base64/base64url hash; only Chromium
    accepts `sha-256-` and `ed25519-`. **A wrong-length digest is accepted
    everywhere** — no engine checks it against the algorithm (WebKit caps at
    64 bytes) — so `'sha256-<20 bytes>'` is correctly a hash here.
  - **Reproduced here.** `script-src 'self' 'unsafe-inline' 'nonce-'` reports
    `csp-nonce-weak`, a `warning`, and no `csp-unsafe-inline`, the `error`
    that is true of it. `'sha256-'` and `'sha256-ab!cd'` in its place report
    **nothing at all**: `_is_invalid_keyword()` checks the prefix only, so a
    malformed hash is quieter than a malformed nonce.
  - **Measured.** Of 43,476 domains, 16,569 carry a nonce or hash source and
    two carry one no engine accepts — `'nonce-'` on both. One changes:
    calyxinstitute.org, `script-src 'self' https: 'unsafe-inline' 'nonce-'`,
    warning to error. molendatabase.nl has `'nonce-'` without
    `'unsafe-inline'` and is unaffected. No malformed hash, no nonce only
    WebKit accepts, no correct configuration caught. Script and style were
    not reported separately.
  - **The fix.** One predicate answers "is this a nonce or a hash every
    browser honours" — the CSP3 grammar, and for a hash a string that is
    really base64 — and
    `_ignores_unsafe_inline()` asks it instead of testing the prefix. A source
    that fails it excuses nothing. It is still not `csp-invalid-keyword`:
    that code says "read as a hostname", which is not what happens here.
  - **A new code reports the source itself**, and `csp-nonce-weak` keeps its
    meaning. Widening was agreed first and reversed the same day:
    `csp-nonce-weak` says "guessable" and carries `nonces`, and a source
    browsers drop is not weak but absent, and may be a hash. The malformed
    hash is silent today. An unsupported algorithm stays with
    `csp-invalid-keyword`, which already reports `'sha1-…'`. Name, rating and
    how far the rule reaches are under *Decided*.

  A correctness fix that one site in the corpus would see.
- **The combiner keys a claim by the directive the source was written in.** Two
  policies that both allow https script, one through `script-src` and one
  through `default-src`, do not intersect on `script-src`. Cosmetic in the one
  case found.

### Amended after the build: what a surviving claim carries

The combiner kept the *first* policy's finding for a code and narrowed its
directives to the survivors, so `script-src https:` beside `script-src
https://*` listed one source, and the sibling's — the one a reader still has
to fix — vanished. `csp-invalid-nonce-hash` had a merger of its own because
its level is per finding. Fixed 2026-12-15 as a deferred minor: `_merged()`
unions every policy's data lists, sorted as one policy sorts its own, and
takes the worst level any policy earned, for every code, syntax codes
included. Codes and levels are unchanged; only `data` grows.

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

**Both sentences must allow for Firefox, and say the right thing about it.**
Read in `ReferrerInfo::ShouldIgnoreLessRestrictedPolicies`
(`dom/security/ReferrerInfo.cpp`) by the second session. For exactly these
three policies — `unsafe-url`, `no-referrer-when-downgrade`,
`origin-when-cross-origin` — Firefox substitutes the default on a cross-site
request:

| Cross-site request | Normal browsing | Private browsing |
| --- | --- | --- |
| Subresources and iframes | policy ignored, origin only | ignored, origin only |
| Top-level navigation | **honoured, full URL sent** | ignored, origin only |

So the classic leak, a user clicking a link to another site, still happens in
Firefox in normal browsing. What Firefox trims is subresources and iframes.
Three more details the sentences must not get wrong:

- The test is **cross-site**, by base domain, not cross-origin. A sibling
  subdomain gets the full URL in every engine, so `rp-unsafe-url`'s "to
  third-party origins" is too narrow as well as too broad.
- A site the user has switched tracking protection off for is exempt.
- Requests triggered by the system or an extension are exempt.

The new template, and `rp-unsafe-url`'s reworded one, first said the full URL
goes to other sites on navigation in every engine and on subresource requests
outside Firefox; the whole-branch review made that "every browser but Firefox
in private browsing". Then principle 9 — no report sentence names a browser —
took the names out again: both now read "on navigation, and in some browsers
on subresource requests as well", and the table above lives in the comment
beside them, where it can be re-checked. The finding's rating did not move.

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

**Amended after the build, the same day.** Three things the rule met once it
ran:

- **An empty `Domain=` is host-only; `Domain=.` is not.** rfc6265bis's storage
  model makes an empty domain-attribute a host cookie, and Chromium's
  `GetCookieDomainWithString()` agrees, so `sid=x; Domain=` is covered as a
  host-only cookie is. A bare dot is a different case, and was first read
  wrongly as the same one: Firefox's `CookieParser.cpp` strips a leading dot
  "but not if it's otherwise an empty host", Chromium canonicalises it to no
  registrable domain, and both refuse the cookie — so `cookie-domain-mismatch`
  on it is correct and it never reaches this rule.
- **A cookie no browser stores earns tier 1 only.** It began with the
  prefixed case — `__Secure-sid=x` without `Secure` got the softened sentence
  though the browser refuses it outright — and the human widened it to every
  refusal: `cookies.COOKIE_REFUSED_CODES` names the tier-1 codes whose
  refusal rfc6265bis mandates, and a cookie carrying one gets no
  `cookie-no-secure`, `-no-httponly`, `-no-samesite`, `-persistent`,
  `-domain-broad` or `-samesite-none`, every one of which describes a stored
  cookie. It replaced two narrower gates that did this for one code each.
- **The bar for that table is every browser, never most** (principle 8,
  below). `cookie-samesite-none-insecure` is *not* in it — BCD
  `none_requires_secure` is Safari `false`, so Safari stores the cookie and
  the tier-2 facts are true there — and the two prefix codes count only for
  `__Secure-` and `__Host-` (`http_host-http_prefixes` is Safari `false`).
  Not by equality, though, after the second review: every engine matches a
  prefix with `startswith`, so a `__Host-Http-` cookie is a `__Host-` cookie
  to the engine that does not know the longer one, and failing a rule the
  shorter prefix makes too (`Secure`, `Path`, `Domain`) refuses it everywhere;
  only failing `HttpOnly` alone is a some-browsers refusal.

**Where it lives.** `response.py`, as a pass over the cookie findings after
`analyze_cookies()` returns. `cookies.py` answers what is wrong with a cookie
and knows no sibling header; this is what a sibling makes of it.
`cookies.evidence_for()` and `_level_from()` are untouched.

**One call answers the preload question.** Read in `hstspreload/__init__.py`
by the second session, and checked against all 95 543 `force-https` entries in
Chromium's `transport_security_state_static.json`: `in_hsts_preload(host)` is
true for a preloaded host with or without `includeSubDomains`, true for a
subdomain of one preloaded *with* it, and false for a subdomain of one
preloaded without. So `in_hsts_preload(D)` alone cannot tell whether `D` covers
its subtree, and asking about a made-up label under `D` can: it is true exactly
when `D`, an ancestor of `D`, or `D`'s TLD covers the subtree, and any of those
covers `D` too. `g.co` and `gmail.com` are true for `D` and false for a label
under it.

Two things the caller must do: IDNA-encode the `Domain` value, because the
function raises `UnicodeEncodeError` on non-ASCII input, and strip a leading
`.`. And one limit to state: the packed list lags Chromium's. One entry of the
95 543 disagreed, added two days after the installed snapshot.

## Phasing

Two independent groups; within each, the order given.

1. **Fetch**: items 1, 2, 3. Items 1 and 2 share the "last request built"
   mechanism, so they land together.
2. **Rules**: 6, 5, 4, 7. Smallest first. Nothing in this group is waiting on
   a verification any more.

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
  none. `chrome-extension://*` and `https://*/path/` must each report
  nothing; `script-src data://*` must report `csp-plain-scheme` on `data:` and
  `img-src data://*` nothing (amended with the principle 8 audit — the first
  draft had `data://*` reporting nothing). `*:443` and `*:*` need hand-written cases. `frame-ancestors
  https://*` must earn `csp-frame-ancestors-wildcard` and must not suppress
  `xfo-missing`; `frame-ancestors https://example.com` must do neither.
  `'nonce-'`, `'nonce-ab!cd'`, `'sha256-'` and `'sha256-ab!cd'` beside
  `'unsafe-inline'` must each report `csp-unsafe-inline` and an `error`
  `csp-invalid-nonce-hash`; `'nonce-ab=cd'` and a hash of length 1 mod 4 must
  report the same pair with the new code at `warning`; a `sha256-` digest of
  the wrong but decodable length must still excuse `'unsafe-inline'` and
  report nothing. Across the corpus, calyxinstitute.org must change; any
  other domain that does is an engine-specific spelling nobody has counted,
  and each is read by hand. The corpus diff is
  re-run against the real implementation and must match the 24 and the 25/29
  measured from the prototype.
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

Two more by the human while planning the fetch group, the same day:

- **`withheld` enters the run document** as an optional hop key, rather than
  living on stderr alone.
- **A `Cookie` header need not be reproduced byte for byte.** Pairs are kept
  and spelling is not; only a lost pair (a repeated name) falls back to the
  verbatim header. Exact bytes are a future raw-request input's job.

And one more the same day, after the corpus measurement:

- **`frame-ancestors https://*` is fixed with item 4.** It is the same
  host-part test, and parking it would ship a helper two other call sites
  visibly need.
- **The `csp-plain-scheme` exemption narrows to `'strict-dynamic'`, with item
  4.** Not as a later change: the reason to wait was that the affected values
  had not been read, and they have. The two near-false-positive domains are
  left as they fall; excusing `script-src` when `script-src-elem` is set is a
  separate design.
- **A nonce or hash that any engine drops stops excusing `'unsafe-inline'`,
  with item 4.** Same function. "Only what all three reject" was the first
  rule and was reversed: a policy open in two engines of three must not pass
  in silence. The rule is the CSP3 grammar plus real base64 for a hash, so
  the package holds no table of engines. One domain of 43,476 changes by the
  all-three floor; the engine-specific spellings were not all counted.
- **A nonce or hash browsers drop gets a code of its own,
  `csp-invalid-nonce-hash`.** Widening `csp-nonce-weak` was agreed first and
  reversed: its sentence and its data key both describe a guessable nonce,
  which this is not. `data` carries each source with its fault. It is a
  `warning`, escalated to `error` when no parser can read the source at all
  (empty, or a character in neither base64 alphabet) — tiered by fault, never
  by engine. `csp-unsafe-inline` stays `error` in both tiers.

### Decided after the build, the same day

Two standing rules, now CLAUDE.md principles 8 and 9, and what each moved.

- **A suppression needs every browser, never most.** "If only some browsers
  are unprotected, we still report the issue" — lower the rating when the
  exposure is narrow, never drop the finding. Raised over
  `cookie-samesite-none-insecure`, which had been treated as a refusal on the
  strength of two engines. Every suppression in the analyser was then audited
  against it. Kept, each spec-mandated and read in all three engines: XFO
  defects moot beside an enforcing `frame-ancestors` (item 6, with WebKit's
  `overridesXFrameOptions()` added to the two citations), `xfo-missing` beside
  an effective one, `csp-no-frame-ancestors` beside an effective XFO,
  `'unsafe-inline'` beside a nonce, hash or `'strict-dynamic'`,
  `acao-wildcard` beside `ACAC: true`, HSTS over plaintext. Changed, four:
  `fp-wildcard` was dropped whenever Permissions-Policy was present, but
  Chromium *merges* the two headers and keeps every feature the new one does
  not name (`PermissionsPolicyParser::ParseHeader`), so it is narrowed per
  feature — and, after the second review, only against a header Blink keeps:
  it parses the header as an RFC 8941 dictionary and drops it whole on any
  error, so `policies._is_sf_dictionary()` now decides `pp-invalid`, the
  narrowing and `fp-conflicts` alike (144 corpus values on 207 domains change
  verdict, all toward Blink; 168 of those domains send a header Blink drops
  and were silent before); reporting endpoints the engines disagree about — a
  plaintext loopback URL, a relative one without a leading slash — were left
  alone *because* they disagree, and are now `re-`/`rt-endpoint-undeliverable`
  at `note` with the groups some browser still delivers to named in a
  `partial` list and, after the second review, those every browser still
  reaches by another endpoint in a `delivered` list — a group's reach is its
  best endpoint's in both engines, and Report-To resolves no relative URL in
  Firefox, so a path is Chromium-only there; `noopener-allow-popups` was
  accepted as valid and is now
  `coop-partial-support`, a `note` (BCD: Firefox `false`, and an engine that
  does not know a COOP value treats it as `unsafe-none`); and `data://*`,
  above. Not browser suppressions and outside the bar: `REPRESENTATION_HEADERS`,
  `coep-missing`, the infrastructure-name cookie skip, the `__Host-` Domain
  tolerance on an IP host.
- **No report sentence names a browser.** "Some browsers" or "not every
  browser", never which: a report cannot be re-issued when an engine changes
  its mind, and one sentence (`xdpc-nonstandard`, "Chrome-only") had already
  been wrong for four months while CLAUDE.md recorded the correction. Eleven
  sentences were reworded — items 5's two among them — and
  `test_no_report_sentence_names_a_browser` scans every template, consequence
  and rendered sentence. Engine detail moved into the comment beside each
  sentence.
- **The three deferred minors were fixed** rather than left: the combiner's
  first-policy-only data (item 4), the empty `Domain=` (item 7), and the
  prefixed-cookie sentence that grew into the refused-cookie rule (item 7).
- **A second fresh review ran on everything after the first**, and found no
  Critical, three Important and seven Minor. The three Important were fixed
  in one pass, each test-first, and are folded into the bullets above: the
  prefix lattice (`__Host-Http-` ⊃ `__Host-`), the structured-field grammar
  for Permissions-Policy, and reporting group reach by best endpoint with
  Report-To's relative URLs. The seven Minors were then fixed too, by
  request, each test-first: the undeliverable sentence qualifies each group
  kind by its own consequence, so "discarded" is never said of a group whose
  reports arrive; a refused namesake no longer blocks HSTS mitigation of a
  stored cookie (`cookies.stored_cookies()`); an endpoint URL naming no host
  (`https://`, `//`) is `nowhere`; repeated Permissions-Policy headers are
  read joined with `, `, as Chromium joins them; `_merged()` keeps absent
  data absent; the two COOP sentences name the loss as the opener's window
  reference rather than "isolation"; and the counts were brought current.
  Still open from the review: whether Firefox *delivers* Report-To reports to
  a plaintext non-loopback endpoint (its parse checks no trust); `nowhere` is
  kept there on the spec and Chromium.

## Verified, with sources

Read online from `main`, 2026-12-15.

| Claim | Source |
| --- | --- |
| `https://*` parses to a host wildcard | Chromium `content_security_policy_unittest.cc` |
| A host wildcard with empty host matches any host | Chromium `csp_source.cc`, `SourceAllowHost()` |
| Same, Firefox, with scheme and port then checked | `dom/security/nsCSPUtils.cpp`, `nsCSPHostSrc::permits` |
| Default referrer policy | Chromium `referrer_utils.cc`; Firefox `StaticPrefList.yaml`; WebKit `ReferrerPolicy.h`; BCD `Referrer-Policy.json` |
| Firefox ignores relaxed policies cross-site | `StaticPrefList.yaml`, pref comment only |
| XFO ignored beside enforcing `frame-ancestors` | Chromium `ancestor_throttle.cc`; Firefox `FramingChecker.cpp`; WebKit `ContentSecurityPolicy.cpp`, `overridesXFrameOptions()` (on disk, principle 8 audit) |
| HSTS ignored on IP hosts and on certificate errors | Chromium `url_request_http_job.cc` |
| urllib forwards request headers on redirect | CPython `urllib.request.HTTPRedirectHandler.redirect_request` |
| A user `Cookie` header suppresses the jar's | CPython `http.cookiejar.CookieJar.add_cookie_header` |
| The default policy sends a host-only cookie to subdomains; `DomainStrictNonDomain` does not | run against CPython's `http.cookiejar`, 2026-12-15 |
| A version-0 seeded jar reproduces a `Cookie` header exactly, except a repeated name | same |

Read or measured by the second session, on disk:

| Claim | Source |
| --- | --- |
| `base-uri *` allows any base URL | Chromium `source_list_directive.cc`, `CSPSourceListAllows`; Firefox `HTMLSharedElement.cpp` and `nsCSPHostSrc::permits` |
| A `*` host never matches data, blob or filesystem URLs in Firefox | `dom/security/nsCSPUtils.cpp`, `nsCSPHostSrc::permits` |
| What Firefox does with a relaxed referrer policy | `dom/security/ReferrerInfo.cpp`, `ShouldIgnoreLessRestrictedPolicies` |
| `in_hsts_preload()` on a subdomain | `hstspreload/__init__.py`, checked against Chromium's `transport_security_state_static.json` |
| Prevalence of every wildcard spelling | OWASP `data.db`, through `_analyze_csp_all` |
| `frame-ancestors https://*` earns the `xfo-missing` suppression; a nonce exempts `csp-plain-scheme` | run against this package, 2026-12-15 |
| Only `'strict-dynamic'` disables the source allowlist | Chromium `csp_directive_list.cc`, `CheckSource()`; Firefox `nsCSPUtils.cpp`, `nsCSPDirective::permits` |
| A `data:` script runs beside a nonce | WPT `content-security-policy/securitypolicyviolation/source-file-data-scheme.html` |
| Prevalence of the narrowed exemption | OWASP `data.db`, through `_analyze_csp_all` |
| A nonce needs a non-empty base64 value | Chromium `content_security_policy.cc`, `ParseNonce()` and `IsBase64()`; Firefox `nsCSPParser.cpp`, `nonceSource()` and `isValidBase64Value()`; read online 2026-12-15 |
| What each engine accepts as a nonce and as a hash, and that a rejected one is dropped | Chromium `ParseNonce()`, `ParseUnquotedHash()`, `IsBase64()`; Firefox `isValidBase64Value()`, `ExtractAlgorithmAndHash()`; WebKit `parseNonceSource()` (`ContentSecurityPolicySourceList.cpp`), `parseCryptographicDigest()` (`ResourceCryptographicDigest.cpp`) |
| Prevalence of a nonce or hash no engine parses | OWASP `data.db`, through `_analyze_csp_all` with `_ignores_unsafe_inline` monkeypatched |

Read on disk in the principle 8 audit, later the same day:

| Claim | Source |
| --- | --- |
| A `*` host with no host of its own matches a hostless (`data:`) URL in Chromium, at both layers | network `services/network/public/cpp/content_security_policy/csp_source.cc`, `SourceAllowHost()`; Blink `third_party/blink/renderer/core/frame/csp/csp_source.cc`, `HostMatches()` |
| Chromium merges Feature-Policy into Permissions-Policy, keeping features the new header does not name | `third_party/blink/renderer/core/permissions_policy/permissions_policy_parser.cc`, `ParseHeader()` |
| Chromium drops a reporting endpoint that is not cryptographic, and a relative one without exactly one leading slash | `net/reporting/reporting_header_parser.cc`, `ProcessEndpointURLString()` and `IsAbsolutePath()` |
| `__Secure-`/`__Host-` are enforced everywhere; `__Http-`/`__Host-Http-` and `SameSite=None`-requires-`Secure` are not Safari | BCD `http/headers/Set-Cookie.json`: `host_secure_prefixes`, `http_host-http_prefixes`, `SameSite.none_requires_secure` |
| An empty `Domain=` is a host cookie; a bare `Domain=.` is refused | Chromium `net/cookies/cookie_util.cc`, `GetCookieDomainWithString()`; Firefox `netwerk/cookie/CookieParser.cpp` ("not if it's otherwise an empty host") |
| `data://*` changes no corpus domain | OWASP `data.db`, through `_analyze_csp_all`, old branch against new |

Read on disk after the second review, the same day:

| Claim | Source |
| --- | --- |
| Blink drops a Permissions-Policy header whole on any structured-field parse error, and reads a bare key as an empty allowlist | `third_party/blink/renderer/core/permissions_policy/permissions_policy_parser.cc`, `ParsePermissionsPolicyToIR()` and its `process_item` |
| Firefox resolves a Report-To endpoint with no base URL and no trust check; Reporting-Endpoints gets both | `dom/reporting/ReportingHeader.cpp`, `ParseReportToHeader` (`NS_NewURI(uri, endpointString)`) against the Reporting-Endpoints loop (`NS_NewURI(..., baseURL)`, `IsPotentiallyTrustworthyOrigin`) |
| Chromium keeps a reporting group while any endpoint parses | `net/reporting/reporting_header_parser.cc`, `ProcessEndpointGroup` (`if (endpoints.empty())`) |
| Every engine matches a cookie prefix with startswith | Chromium `net/cookies/cookie_util.cc` `kPrefixes`; WebKit `Source/WebCore/platform/network/curl/CookieJarDB.cpp` |
| Permissions-Policy verdicts that change under the real grammar | OWASP `data.db`, 2 620 distinct values through old and new `_analyze_pp` |

## Open

Nothing. Both questions below were decided on 2026-12-15 and are under
*Decided*; the reasoning is kept here.

**How far the rule reaches (decided).** The engines disagree on four
spellings, and a source one engine drops leaves `'unsafe-inline'` live in
that engine:

| Source | Dropped by | CSP3 grammar |
| --- | --- | --- |
| nonce with `=` mid-value, or more than two | Chromium, Firefox | invalid |
| `sha-256-…`, `ed25519-…` | Firefox, WebKit | invalid |
| hash of length 1 mod 4 | Chromium, WebKit | valid, but no base64 encoder emits it |
| hash mixing `+/` with `-_` | WebKit | valid, but no base64 encoder emits it |

The grammar was read from the editor's draft on 2026-12-15: `base64-value =
1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )`, `hash-algorithm =
"sha256" / "sha384" / "sha512"`.

- **Any engine dropping it is enough (recommended).** The excuse for
  `'unsafe-inline'` is a suppression, and principle 5 asks that it be earned;
  a nonce Chromium drops has not earned it for Chromium's users. The rule
  needs no table of engines: the CSP3 grammar, and for a hash a string that
  is really base64. No correct configuration can fail it — the first two
  rows are invalid by the spec, the last two cannot be a digest. This
  replaces "only what every engine rejects" above, which read principle 4
  the wrong way round.
- **Only what every engine drops.** Leaves a policy unflagged that is open in
  two engines of three.

One code either way. A second code for "some browsers" would need the
per-engine table in the package, which is curated data that ages.

Unmeasured: the corpus count found no nonce only WebKit accepts, and did not
count the three hash rows.

**Name and rating (decided as proposed).** The human's steer: every engine dropping a
source may deserve more than some dropping it, and neither may be silent.
Telling the two apart by engine would be the table. Telling them apart by
*fault* is not:

- **No parser can read it**: an empty value, or a character that is in
  neither base64 alphabet. That is a fact about base64, checked in three
  engines.
- **Readable, but not what the grammar asks**: misplaced or surplus `=`, a
  hash whose length or mixed alphabet no encoder produces.

Agreed: `csp-invalid-nonce-hash`, named beside
`csp-invalid-keyword`; `data` carries each source with its fault; a
`warning` by default and escalated to `error` for the first kind, through
`ESCALATABLE`. `csp-unsafe-inline` stays `error` in both, since the policy
is open to injection for whoever's browser drops the source, and its
sentence should not claim that is every browser. `sha-256-` and `ed25519-`
stay with `csp-invalid-keyword`.

## Not verified

Each is a task before the item it belongs to.

- ~~Item 1: the header leak, reproduced live against a loopback server.~~
  Verified 2026-12-15: `Authorization` reached a plaintext loopback server
  after a TLS loopback redirect to it.
  `test_a_redirect_to_plaintext_withholds_every_extra_header` is that
  reproduction, and it failed on exactly that before the fix.
- Item 2: an application that actually fails without the jar.
- ~~Item 4: what Chromium does with `data://*`. Only Firefox was read; the rule
  does not depend on the answer, since `data` is excluded either way.~~
  Verified 2026-12-15 in the principle 8 audit, and the premise was wrong
  twice: Chromium matches every `data:` URL, so the rule *did* depend on the
  answer, and `data` is no longer excluded — see item 4.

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
